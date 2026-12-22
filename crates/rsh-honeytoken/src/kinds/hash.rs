//! Password hashes computed over a honey password, so that cracking the hash yields a
//! tracked password.
//!
//! Salted schemes carry a second envelope in the salt: the hash is attributable on sight,
//! without cracking. Unsalted schemes (NTLM, MySQL native, plain digests) cannot carry one;
//! their hash string is recognised by exact match through the registry / active set, and the
//! cracked password through its own carrier.

use std::sync::Arc;

use base64::Engine as _;
use base64::alphabet::BCRYPT;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD, STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::envelope::Tier;
use crate::error::{HoneytokenError, Result};
use crate::format::{Case, SecretFormat, SegmentDef};
use crate::kind::{
    AssembleContext, Assembled, Carrier, CarrierDomain, Extracted, TokenKind, check_ident,
};
use crate::kinds::crypt;
use crate::spec::{FormatSpec, NamedAlphabet, PolicyRules};
use crate::types::KindClass;

/// bcrypt version prefix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BcryptVariant {
    /// `$2a$`
    #[serde(rename = "2a")]
    TwoA,
    /// `$2b$`
    #[default]
    #[serde(rename = "2b")]
    TwoB,
    /// `$2y$`
    #[serde(rename = "2y")]
    TwoY,
}

fn default_sha_salt() -> usize {
    16
}

fn default_pbkdf2_salt() -> usize {
    22
}

fn default_salt_bytes() -> usize {
    16
}

fn default_yescrypt_n_log2() -> u32 {
    12
}

fn default_yescrypt_r() -> u32 {
    32
}

fn default_one() -> u32 {
    1
}

fn default_argon2_output() -> usize {
    32
}

/// Argon2 variant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Argon2Variant {
    /// `$argon2id$`
    #[default]
    Argon2id,
    /// `$argon2i$`
    Argon2i,
    /// `$argon2d$`
    Argon2d,
}

impl Argon2Variant {
    fn prefix(self) -> &'static str {
        match self {
            Argon2Variant::Argon2id => "$argon2id$",
            Argon2Variant::Argon2i => "$argon2i$",
            Argon2Variant::Argon2d => "$argon2d$",
        }
    }
}

/// Largest memory a hash computation may use when minting (bytes).
const MAX_HASH_MEMORY: u64 = 256 * 1024 * 1024;

/// Hash scheme and parameters (the persona's choice; nothing here is a product default).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case")]
pub enum HashScheme {
    /// `$6$[rounds=N$]salt$hash`; salt of `salt_len` (1..=16) crypt64 characters.
    Sha512Crypt {
        /// Explicit rounds (written out); absent means 5000, not written.
        #[serde(default)]
        rounds: Option<u32>,
        /// Salt length.
        #[serde(default = "default_sha_salt")]
        salt_len: usize,
    },
    /// `$5$[rounds=N$]salt$hash`; salt of `salt_len` (1..=16) crypt64 characters.
    Sha256Crypt {
        /// Explicit rounds (written out); absent means 5000, not written.
        #[serde(default)]
        rounds: Option<u32>,
        /// Salt length.
        #[serde(default = "default_sha_salt")]
        salt_len: usize,
    },
    /// `$1$salt$hash`; 8-character crypt64 salt.
    Md5Crypt,
    /// libxcrypt yescrypt `$y$<params>$salt$hash` (native read-write mode); the salt is
    /// `salt_bytes` bytes in yescrypt's little-endian crypt64 encoding.
    Yescrypt {
        /// log2 of N (default 12, libxcrypt's default `j9T`).
        #[serde(default = "default_yescrypt_n_log2")]
        n_log2: u32,
        /// Block size r (default 32).
        #[serde(default = "default_yescrypt_r")]
        r: u32,
        /// Parallelism p (default 1).
        #[serde(default = "default_one")]
        p: u32,
        /// Salt length in bytes (default 16, as libxcrypt generates).
        #[serde(default = "default_salt_bytes")]
        salt_bytes: usize,
    },
    /// PHC-format Argon2 `$argon2id$v=19$m=M,t=T,p=P$salt$hash`, unpadded base64.
    Argon2 {
        /// Variant.
        #[serde(default)]
        variant: Argon2Variant,
        /// Memory cost in KiB.
        m_cost: u32,
        /// Iterations.
        t_cost: u32,
        /// Lanes.
        #[serde(default = "default_one")]
        p_cost: u32,
        /// Salt length in bytes (default 16).
        #[serde(default = "default_salt_bytes")]
        salt_bytes: usize,
        /// Hash length in bytes (default 32).
        #[serde(default = "default_argon2_output")]
        output_len: usize,
    },
    /// `$2b$NN$` + 22-character salt + 31-character hash.
    Bcrypt {
        /// Cost (4..=31).
        cost: u32,
        /// Version prefix.
        #[serde(default)]
        variant: BcryptVariant,
    },
    /// Django-style `pbkdf2_sha256$iterations$salt$base64(dk)`; alphanumeric salt.
    Pbkdf2Sha256 {
        /// Iterations.
        iterations: u32,
        /// Salt length (12..=64).
        #[serde(default = "default_pbkdf2_salt")]
        salt_len: usize,
    },
    /// MD4 of UTF-16LE, lower-case hex (unsalted).
    Ntlm,
    /// `*` + SHA1(SHA1(p)) upper-case hex (unsalted).
    MysqlNative,
    /// MD5 hex (unsalted).
    Md5Hex,
    /// SHA-1 hex (unsalted).
    Sha1Hex,
    /// SHA-256 hex (unsalted).
    Sha256Hex,
}

/// Descriptor of a password-hash kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHashSpec {
    /// Kind id.
    pub id: String,
    /// Scheme.
    pub hash: HashScheme,
    /// Format of the honey password.
    pub password: FormatSpec,
    /// Policy rules the password must satisfy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<PolicyRules>,
    /// Force the password carrier's tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_tier: Option<Tier>,
}

/// The password-hash kind.
#[derive(Debug)]
pub struct PasswordHashKind {
    spec: PasswordHashSpec,
    carriers: Vec<Carrier>,
    salted: bool,
}

fn chars(alphabet: &str, len: usize) -> SegmentDef {
    SegmentDef::Chars {
        alphabet: alphabet.as_bytes().to_vec(),
        len,
    }
}

impl PasswordHashKind {
    /// Validates the descriptor.
    pub fn new(spec: &PasswordHashSpec) -> Result<Self> {
        check_ident("kind id", &spec.id)?;
        let err = |m: &str| {
            Err(HoneytokenError::Descriptor(format!(
                "hash `{}`: {m}",
                spec.id
            )))
        };
        let crypt64 = NamedAlphabet::Crypt64.chars();
        let salt: Option<SecretFormat> = match &spec.hash {
            HashScheme::Sha512Crypt { salt_len, .. } => {
                if !(1..=16).contains(salt_len) {
                    return err("sha512_crypt salt length must be 1..=16");
                }
                Some(SecretFormat::build(
                    vec![vec![chars(crypt64, *salt_len)]],
                    Case::Sensitive,
                )?)
            }
            HashScheme::Sha256Crypt { salt_len, .. } => {
                if !(1..=16).contains(salt_len) {
                    return err("sha256_crypt salt length must be 1..=16");
                }
                Some(SecretFormat::build(
                    vec![vec![chars(crypt64, *salt_len)]],
                    Case::Sensitive,
                )?)
            }
            HashScheme::Md5Crypt => Some(SecretFormat::build(
                vec![vec![chars(crypt64, 8)]],
                Case::Sensitive,
            )?),
            HashScheme::Yescrypt {
                n_log2,
                r,
                p,
                salt_bytes,
            } => {
                if !(1..=30).contains(n_log2) || *r == 0 || *p == 0 || *p > 16 {
                    return err("yescrypt needs n_log2 in 1..=30, r ≥ 1 and p in 1..=16");
                }
                let memory = 128u64
                    .saturating_mul(u64::from(*r))
                    .saturating_mul(1u64 << *n_log2)
                    .saturating_mul(u64::from(*p).max(1));
                if memory > MAX_HASH_MEMORY {
                    return err("yescrypt parameters need more than 256 MiB");
                }
                if yescrypt_params(*n_log2, *r, *p).is_none() {
                    return err("yescrypt rejects these parameters");
                }
                if !(4..=64).contains(salt_bytes) {
                    return err("yescrypt salt must be 4..=64 bytes");
                }
                Some(packed_salt_format(crypt64, *salt_bytes, LsbTail)?)
            }
            HashScheme::Argon2 {
                m_cost,
                t_cost,
                p_cost,
                salt_bytes,
                output_len,
                ..
            } => {
                if u64::from(*m_cost).saturating_mul(1024) > MAX_HASH_MEMORY {
                    return err("argon2 memory cost above 256 MiB");
                }
                if !(1..=64).contains(t_cost) || !(1..=16).contains(p_cost) {
                    return err("argon2 needs t_cost in 1..=64 and p_cost in 1..=16");
                }
                if *m_cost < 8u32.saturating_mul(*p_cost) {
                    return err("argon2 memory cost must be at least 8 × p_cost KiB");
                }
                if !(8..=64).contains(salt_bytes) || !(16..=64).contains(output_len) {
                    return err("argon2 salt must be 8..=64 bytes and output 16..=64 bytes");
                }
                Some(packed_salt_format(
                    NamedAlphabet::Base64.chars(),
                    *salt_bytes,
                    MsbTail,
                )?)
            }
            HashScheme::Bcrypt { cost, .. } => {
                if !(4..=31).contains(cost) {
                    return err("bcrypt cost must be 4..=31");
                }
                // 16 salt bytes = 21 full characters + one carrying 2 bits (low 4 bits zero).
                Some(SecretFormat::build(
                    vec![vec![
                        chars(NamedAlphabet::Bcrypt64.chars(), 21),
                        chars(".Oeu", 1),
                    ]],
                    Case::Sensitive,
                )?)
            }
            HashScheme::Pbkdf2Sha256 {
                iterations,
                salt_len,
            } => {
                if *iterations == 0 {
                    return err("pbkdf2 iterations must be ≥ 1");
                }
                if !(12..=64).contains(salt_len) {
                    return err("pbkdf2 salt length must be 12..=64");
                }
                Some(SecretFormat::build(
                    vec![vec![chars(NamedAlphabet::Base62.chars(), *salt_len)]],
                    Case::Sensitive,
                )?)
            }
            _ => None,
        };
        let password = spec.password.build()?;
        if let Some(r) = &spec.rules {
            r.check(&password)?;
        }
        if matches!(spec.hash, HashScheme::Bcrypt { .. }) && password.max_len() > 72 {
            return err("bcrypt passwords are limited to 72 bytes");
        }
        let mut carriers = Vec::new();
        let salted = salt.is_some();
        if let Some(s) = salt {
            carriers.push(Carrier {
                role: "salt".into(),
                domain: CarrierDomain::Text(s),
                tier: None,
                free_text: false,
            });
        }
        carriers.push(Carrier {
            role: "password".into(),
            domain: CarrierDomain::Text(password),
            tier: spec.password_tier,
            free_text: true,
        });
        Ok(Self {
            spec: spec.clone(),
            carriers,
            salted,
        })
    }

    /// Whether the scheme carries an envelope in its salt.
    pub fn is_salted(&self) -> bool {
        self.salted
    }
}

impl TokenKind for PasswordHashKind {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn class(&self) -> KindClass {
        KindClass::PasswordHash
    }

    fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    fn value_case_insensitive(&self) -> bool {
        matches!(
            self.spec.hash,
            HashScheme::Ntlm
                | HashScheme::MysqlNative
                | HashScheme::Md5Hex
                | HashScheme::Sha1Hex
                | HashScheme::Sha256Hex
        )
    }

    fn has_extractor(&self) -> bool {
        self.salted
    }

    /// Finds salted hash strings by their scheme prefix and verifies the salt carrier.
    fn extract(&self, layer: &[u8], out: &mut Vec<Extracted>) {
        let Some(salt_fmt) = self.carriers.first().and_then(|c| c.domain.format()) else {
            return;
        };
        let crypt64 = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'/';
        let b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
        let prefixes: &[&[u8]] = match self.spec.hash {
            HashScheme::Sha512Crypt { .. } => &[b"$6$"],
            HashScheme::Sha256Crypt { .. } => &[b"$5$"],
            HashScheme::Md5Crypt => &[b"$1$"],
            HashScheme::Bcrypt { .. } => &[b"$2a$", b"$2b$", b"$2y$"],
            HashScheme::Pbkdf2Sha256 { .. } => &[b"pbkdf2_sha256$"],
            HashScheme::Yescrypt { .. } => &[b"$y$"],
            HashScheme::Argon2 { variant, .. } => match variant {
                Argon2Variant::Argon2id => &[b"$argon2id$"],
                Argon2Variant::Argon2i => &[b"$argon2i$"],
                Argon2Variant::Argon2d => &[b"$argon2d$"],
            },
            _ => return,
        };
        let mut found = 0usize;
        for prefix in prefixes {
            for pos in memchr::memmem::find_iter(layer, prefix) {
                if found >= MAX_HASH_MATCHES {
                    return;
                }
                found += 1;
                let mut i = pos + prefix.len();
                let at = |i: usize| layer.get(i).copied();
                let salt: (usize, usize);
                match self.spec.hash {
                    HashScheme::Yescrypt { .. } => {
                        // Parameters, salt and hash are crypt64 fields separated by `$`.
                        let n = span(layer, i, 48, |b| b != b'$' && crypt64(b));
                        if n == 0 || at(i + n) != Some(b'$') {
                            continue;
                        }
                        i += n + 1;
                        let n = span(layer, i, 128, |b| b != b'$' && crypt64(b));
                        if at(i + n) != Some(b'$') {
                            continue;
                        }
                        salt = (i, i + n);
                        i += n + 1;
                        i += span(layer, i, 128, crypt64);
                    }
                    HashScheme::Argon2 { .. } => {
                        let b64_np = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
                        if layer.get(i..).is_some_and(|r| r.starts_with(b"v=")) {
                            i += 2;
                            i += span(layer, i, 10, |b| b.is_ascii_digit());
                            if at(i) != Some(b'$') {
                                continue;
                            }
                            i += 1;
                        }
                        let n = span(layer, i, 96, |b| {
                            b.is_ascii_alphanumeric() || b == b'=' || b == b','
                        });
                        if n == 0 || at(i + n) != Some(b'$') {
                            continue;
                        }
                        i += n + 1;
                        let n = span(layer, i, 128, b64_np);
                        if at(i + n) != Some(b'$') {
                            continue;
                        }
                        salt = (i, i + n);
                        i += n + 1;
                        i += span(layer, i, 128, b64_np);
                    }
                    HashScheme::Sha512Crypt { .. }
                    | HashScheme::Sha256Crypt { .. }
                    | HashScheme::Md5Crypt => {
                        if layer.get(i..).is_some_and(|r| r.starts_with(b"rounds=")) {
                            i += 7;
                            i += span(layer, i, 10, |b| b.is_ascii_digit());
                            if at(i) != Some(b'$') {
                                continue;
                            }
                            i += 1;
                        }
                        let n = span(layer, i, 16, |b| b != b'$' && crypt64(b));
                        if at(i + n) != Some(b'$') {
                            continue;
                        }
                        salt = (i, i + n);
                        i += n + 1;
                        i += span(layer, i, 128, crypt64);
                    }
                    HashScheme::Bcrypt { .. } => {
                        let digits = span(layer, i, 2, |b| b.is_ascii_digit());
                        if digits != 2 || at(i + 2) != Some(b'$') {
                            continue;
                        }
                        i += 3;
                        salt = (i, i + 22);
                        i += span(layer, i, 53, crypt64);
                        if i < salt.1 {
                            continue;
                        }
                    }
                    _ => {
                        i += span(layer, i, 10, |b| b.is_ascii_digit());
                        if at(i) != Some(b'$') {
                            continue;
                        }
                        i += 1;
                        let n = span(layer, i, 64, |b| b.is_ascii_alphanumeric());
                        if at(i + n) != Some(b'$') {
                            continue;
                        }
                        salt = (i, i + n);
                        i += n + 1;
                        i += span(layer, i, 128, b64);
                    }
                }
                let Some(salt_bytes) = layer.get(salt.0..salt.1) else {
                    continue;
                };
                for value in salt_fmt.parse(salt_bytes) {
                    out.push(Extracted {
                        carrier: 0,
                        value,
                        start: pos,
                        end: i,
                        transformations: Vec::new(),
                    });
                }
            }
        }
    }

    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled> {
        let fail = |reason: String| HoneytokenError::Assemble {
            kind: self.spec.id.clone(),
            reason,
        };
        let pw = ctx
            .text("password")
            .ok_or_else(|| fail("missing password".into()))?;
        let salt = ctx.text("salt").unwrap_or_default();
        let value = render(&self.spec.hash, pw, salt).map_err(fail)?;
        Ok(Assembled {
            value,
            extra_exact: Vec::new(),
        })
    }
}

/// The hash string of password `pw` under `scheme`; `salt` is the scheme's salt field as it
/// is written (unused by the unsalted schemes).
fn render(scheme: &HashScheme, pw: &str, salt: &str) -> std::result::Result<String, String> {
    Ok(match scheme {
        HashScheme::Sha512Crypt { rounds, .. } => {
            crypt::sha512_crypt(pw.as_bytes(), salt.as_bytes(), *rounds)
        }
        HashScheme::Sha256Crypt { rounds, .. } => {
            crypt::sha256_crypt(pw.as_bytes(), salt.as_bytes(), *rounds)
        }
        HashScheme::Md5Crypt => crypt::md5_crypt(pw.as_bytes(), salt.as_bytes()),
        HashScheme::Yescrypt { n_log2, r, p, .. } => {
            let params = yescrypt_params(*n_log2, *r, *p).ok_or("yescrypt parameters")?;
            let raw = crypt::decode64_le(salt.as_bytes()).ok_or("yescrypt salt encoding")?;
            let mut out = Zeroizing::new([0u8; 32]);
            yescrypt::yescrypt(pw.as_bytes(), &raw, &params, out.as_mut())
                .map_err(|e| format!("yescrypt: {e}"))?;
            format!("$y${params}${salt}${}", crypt::encode64_le(out.as_ref()))
        }
        HashScheme::Argon2 {
            variant,
            m_cost,
            t_cost,
            p_cost,
            output_len,
            ..
        } => {
            let raw = STANDARD_NO_PAD
                .decode(salt)
                .map_err(|e| format!("argon2 salt: {e}"))?;
            let params = argon2::Params::new(*m_cost, *t_cost, *p_cost, Some(*output_len))
                .map_err(|e| format!("argon2 parameters: {e}"))?;
            let algorithm = match variant {
                Argon2Variant::Argon2id => argon2::Algorithm::Argon2id,
                Argon2Variant::Argon2i => argon2::Algorithm::Argon2i,
                Argon2Variant::Argon2d => argon2::Algorithm::Argon2d,
            };
            let engine = argon2::Argon2::new(algorithm, argon2::Version::V0x13, params);
            let mut out = Zeroizing::new(vec![0u8; *output_len]);
            engine
                .hash_password_into(pw.as_bytes(), &raw, out.as_mut())
                .map_err(|e| format!("argon2: {e}"))?;
            format!(
                "{}v=19$m={m_cost},t={t_cost},p={p_cost}${salt}${}",
                variant.prefix(),
                STANDARD_NO_PAD.encode(out.as_slice())
            )
        }
        HashScheme::Bcrypt { cost, variant } => {
            let engine = GeneralPurpose::new(&BCRYPT, NO_PAD);
            let raw = engine
                .decode(salt)
                .map_err(|e| format!("bcrypt salt: {e}"))?;
            let raw: [u8; 16] = raw.try_into().map_err(|_| "bcrypt salt is not 16 bytes")?;
            let parts =
                bcrypt::hash_with_salt(pw.as_bytes(), *cost, raw).map_err(|e| e.to_string())?;
            let v = match variant {
                BcryptVariant::TwoA => bcrypt::Version::TwoA,
                BcryptVariant::TwoB => bcrypt::Version::TwoB,
                BcryptVariant::TwoY => bcrypt::Version::TwoY,
            };
            parts.format_for_version(v)
        }
        HashScheme::Pbkdf2Sha256 { iterations, .. } => {
            let dk = crypt::pbkdf2_sha256(pw.as_bytes(), salt.as_bytes(), *iterations)
                .map_err(|e| e.to_string())?;
            format!("pbkdf2_sha256${iterations}${salt}${}", STANDARD.encode(dk))
        }
        HashScheme::Ntlm => crypt::ntlm(pw),
        HashScheme::MysqlNative => crypt::mysql_native(pw.as_bytes()),
        HashScheme::Md5Hex => crypt::md5_hex(pw.as_bytes()),
        HashScheme::Sha1Hex => crypt::sha1_hex(pw.as_bytes()),
        HashScheme::Sha256Hex => crypt::sha256_hex(pw.as_bytes()),
    })
}

/// Where the significant bits of a partial last character sit.
#[derive(Clone, Copy)]
enum Tail {
    /// Little-endian packing (yescrypt): the last character holds the low bits.
    Lsb,
    /// Big-endian packing (RFC 4648 base64): the last character holds the high bits.
    Msb,
}
use Tail::{Lsb as LsbTail, Msb as MsbTail};

/// The text format of `bytes` bytes packed 6 bits per character of `alphabet`, with the
/// partial last character restricted to the values a canonical encoder writes, so that every
/// string of the format decodes and re-encodes to itself.
fn packed_salt_format(alphabet: &str, bytes: usize, tail: Tail) -> Result<SecretFormat> {
    let full = bytes / 3 * 4;
    let rem = bytes % 3;
    let mut segs = Vec::new();
    let (extra_full, tail_bits) = match rem {
        1 => (1, 2u32),
        2 => (2, 4u32),
        _ => (0, 0u32),
    };
    if full + extra_full > 0 {
        segs.push(chars(alphabet, full + extra_full));
    }
    if tail_bits > 0 {
        let a = alphabet.as_bytes();
        let allowed: Vec<u8> = (0..64u32)
            .filter(|v| match tail {
                Tail::Lsb => *v < (1 << tail_bits),
                Tail::Msb => v % (1 << (6 - tail_bits)) == 0,
            })
            .filter_map(|v| a.get(v as usize).copied())
            .collect();
        segs.push(SegmentDef::Chars {
            alphabet: allowed,
            len: 1,
        });
    }
    SecretFormat::build(vec![segs], Case::Sensitive)
}

/// yescrypt parameters in native read-write mode.
fn yescrypt_params(n_log2: u32, r: u32, p: u32) -> Option<yescrypt::Params> {
    let n = 1u64.checked_shl(n_log2)?;
    yescrypt::Params::new(yescrypt::Mode::Rw, n, r, p).ok()
}

/// Most hash strings examined per layer.
const MAX_HASH_MATCHES: usize = 1024;

/// Length of the run of bytes satisfying `pred` starting at `from`, at most `max`.
fn span(bytes: &[u8], from: usize, max: usize, pred: impl Fn(u8) -> bool) -> usize {
    bytes
        .get(from..)
        .map_or(0, |r| r.iter().take(max).take_while(|b| pred(**b)).count())
}

/// Re-exported so callers can build hash kinds without going through [`crate::spec::KindSpec`].
pub fn build(spec: &PasswordHashSpec) -> Result<Arc<dyn TokenKind>> {
    Ok(Arc::new(PasswordHashKind::new(spec)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One hash of `tests/fixtures/vectors.json` (`make_vectors.py`).
    #[derive(Deserialize)]
    struct Vector {
        scheme: String,
        password: String,
        value: String,
        #[serde(default)]
        salt: String,
        rounds: Option<u32>,
        #[serde(default)]
        m_cost: u32,
        #[serde(default)]
        t_cost: u32,
        #[serde(default)]
        p_cost: u32,
        #[serde(default)]
        output_len: usize,
    }

    #[derive(Deserialize)]
    struct File {
        hashes: Vec<Vector>,
    }

    fn candidates(v: &Vector) -> Vec<HashScheme> {
        let argon = |variant| {
            vec![HashScheme::Argon2 {
                variant,
                m_cost: v.m_cost,
                t_cost: v.t_cost,
                p_cost: v.p_cost,
                salt_bytes: 16,
                output_len: v.output_len,
            }]
        };
        let salt_len = v.salt.len();
        match v.scheme.as_str() {
            "sha256_crypt" => vec![HashScheme::Sha256Crypt {
                rounds: v.rounds,
                salt_len,
            }],
            "sha512_crypt" => vec![HashScheme::Sha512Crypt {
                rounds: v.rounds,
                salt_len,
            }],
            "md5_crypt" => vec![HashScheme::Md5Crypt],
            // The parameter string is libxcrypt's choice; one of these must reproduce it.
            "yescrypt" => [
                (10, 8),
                (11, 8),
                (12, 8),
                (10, 32),
                (11, 32),
                (12, 32),
                (13, 32),
            ]
            .into_iter()
            .map(|(n_log2, r)| HashScheme::Yescrypt {
                n_log2,
                r,
                p: 1,
                salt_bytes: 16,
            })
            .collect(),
            "argon2id" => argon(Argon2Variant::Argon2id),
            "argon2i" => argon(Argon2Variant::Argon2i),
            "argon2d" => argon(Argon2Variant::Argon2d),
            "bcrypt" => vec![HashScheme::Bcrypt {
                cost: 4,
                variant: BcryptVariant::TwoB,
            }],
            "pbkdf2_sha256" => vec![HashScheme::Pbkdf2Sha256 {
                iterations: v.rounds.unwrap_or_default(),
                salt_len,
            }],
            "ntlm" => vec![HashScheme::Ntlm],
            "mysql_native" => vec![HashScheme::MysqlNative],
            other => panic!("unknown scheme {other}"),
        }
    }

    /// libxcrypt, argon2-cffi, python-bcrypt, passlib and impacket agree with `render`.
    #[test]
    fn hashes_agree_with_reference_implementations() {
        let file: File = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/vectors.json"
        )))
        .expect("vectors");
        assert!(file.hashes.len() >= 100);
        let mut wrong = Vec::new();
        for v in &file.hashes {
            let got: Vec<String> = candidates(v)
                .iter()
                .filter_map(|s| render(s, &v.password, &v.salt).ok())
                .collect();
            if !got.contains(&v.value) {
                wrong.push(format!(
                    "{} {:?}: want {}, got {:?}",
                    v.scheme,
                    v.password,
                    v.value,
                    got.first()
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "{}: {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(6)]
        );
    }
}
