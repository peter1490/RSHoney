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
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD, STANDARD};
use serde::{Deserialize, Serialize};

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
    /// `$1$salt$hash`; 8-character crypt64 salt.
    Md5Crypt,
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
            HashScheme::Md5Crypt => Some(SecretFormat::build(
                vec![vec![chars(crypt64, 8)]],
                Case::Sensitive,
            )?),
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
            HashScheme::Md5Crypt => &[b"$1$"],
            HashScheme::Bcrypt { .. } => &[b"$2a$", b"$2b$", b"$2y$"],
            HashScheme::Pbkdf2Sha256 { .. } => &[b"pbkdf2_sha256$"],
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
                    HashScheme::Sha512Crypt { .. } | HashScheme::Md5Crypt => {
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
        let value = match &self.spec.hash {
            HashScheme::Sha512Crypt { rounds, .. } => {
                crypt::sha512_crypt(pw.as_bytes(), salt.as_bytes(), *rounds)
            }
            HashScheme::Md5Crypt => crypt::md5_crypt(pw.as_bytes(), salt.as_bytes()),
            HashScheme::Bcrypt { cost, variant } => {
                let engine = GeneralPurpose::new(&BCRYPT, NO_PAD);
                let raw = engine
                    .decode(salt)
                    .map_err(|e| fail(format!("bcrypt salt: {e}")))?;
                let raw: [u8; 16] = raw
                    .try_into()
                    .map_err(|_| fail("bcrypt salt is not 16 bytes".into()))?;
                let parts = bcrypt::hash_with_salt(pw.as_bytes(), *cost, raw)
                    .map_err(|e| fail(e.to_string()))?;
                let v = match variant {
                    BcryptVariant::TwoA => bcrypt::Version::TwoA,
                    BcryptVariant::TwoB => bcrypt::Version::TwoB,
                    BcryptVariant::TwoY => bcrypt::Version::TwoY,
                };
                parts.format_for_version(v)
            }
            HashScheme::Pbkdf2Sha256 { iterations, .. } => {
                let dk = crypt::pbkdf2_sha256(pw.as_bytes(), salt.as_bytes(), *iterations)?;
                format!("pbkdf2_sha256${iterations}${salt}${}", STANDARD.encode(dk))
            }
            HashScheme::Ntlm => crypt::ntlm(pw),
            HashScheme::MysqlNative => crypt::mysql_native(pw.as_bytes()),
            HashScheme::Md5Hex => crypt::md5_hex(pw.as_bytes()),
            HashScheme::Sha1Hex => crypt::sha1_hex(pw.as_bytes()),
            HashScheme::Sha256Hex => crypt::sha256_hex(pw.as_bytes()),
        };
        Ok(Assembled {
            value,
            extra_exact: Vec::new(),
        })
    }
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
