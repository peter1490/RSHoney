//! Shared fixtures for the integration tests. Every format here is synthetic (generated word
//! lists, neutral prefixes); none describes a real product.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use num_bigint::BigUint;
use rsh_base::{Env, TestEnv};
use rsh_honeytoken::kinds::hash::{BcryptVariant, HashScheme, PasswordHashSpec};
use rsh_honeytoken::kinds::jwt::{ClaimSource, JsonField, JwtAlgorithm, JwtSpec};
use rsh_honeytoken::kinds::pem::{PrivateKeyAlgorithm, PrivateKeySpec};
use rsh_honeytoken::{
    CarrierSpec, Case, ChecksumAlgorithm, FormatSpec, KeyEntry, KeyId, Keyring, KindClass,
    KindSpec, Minter, MinterConfig, NamedAlphabet, PolicyRules, SegmentSpec, WordCase,
};

/// 2026-01-01T00:00:00Z.
pub const START: u64 = 1_767_225_600;

pub fn env(seed: u64) -> Arc<TestEnv> {
    Arc::new(TestEnv::new(START, seed))
}

pub fn keyring(env: &dyn Env) -> Keyring {
    Keyring::new(vec![KeyEntry::generate(KeyId(1), env)]).unwrap()
}

/// Pronounceable synthetic words: `syllables` consonant-vowel pairs, first `count` of them.
pub fn words(syllables: usize, count: usize, offset: usize) -> Vec<String> {
    const C: &[u8] = b"bdfgklmnprstvz";
    const V: &[u8] = b"aeiou";
    let mut out = Vec::with_capacity(count);
    let total = (C.len() * V.len()).pow(syllables as u32);
    for i in offset..(offset + count).min(total) {
        let mut n = i;
        let mut w = String::new();
        for _ in 0..syllables {
            let s = n % (C.len() * V.len());
            n /= C.len() * V.len();
            w.push(char::from(C[s / V.len()]));
            w.push(char::from(V[s % V.len()]));
        }
        out.push(w);
    }
    out
}

fn lists(entries: &[(&str, Vec<String>)]) -> BTreeMap<String, Vec<String>> {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

const SYMBOLS: &str = "!#$%*?";

pub fn human_password_format() -> FormatSpec {
    let sym = SegmentSpec::chars(
        rsh_honeytoken::AlphabetSpec::Set {
            set: SYMBOLS.into(),
        },
        1,
    );
    FormatSpec {
        case: Case::Sensitive,
        word_lists: lists(&[("w", words(2, 4096, 0))]),
        templates: vec![
            vec![
                SegmentSpec::word("w", &[WordCase::Capitalized]),
                SegmentSpec::word("w", &[WordCase::Capitalized]),
                SegmentSpec::chars(NamedAlphabet::Digits, 4),
                sym.clone(),
            ],
            vec![
                SegmentSpec::word("w", &[WordCase::Capitalized]),
                sym,
                SegmentSpec::word("w", &[WordCase::Lower]),
                SegmentSpec::chars(NamedAlphabet::Digits, 3),
            ],
        ],
    }
}

pub fn policy() -> PolicyRules {
    PolicyRules {
        min_length: 12,
        max_length: Some(64),
        require_lower: true,
        require_upper: true,
        require_digit: true,
        require_symbol: true,
    }
}

fn long_password_format() -> FormatSpec {
    FormatSpec {
        case: Case::Sensitive,
        word_lists: lists(&[("w", words(2, 4096, 0))]),
        templates: vec![vec![
            SegmentSpec::word("w", &[WordCase::Capitalized]),
            SegmentSpec::word("w", &[WordCase::Capitalized]),
            SegmentSpec::word("w", &[WordCase::Capitalized]),
            SegmentSpec::chars(NamedAlphabet::Digits, 2),
            SegmentSpec::chars(
                rsh_honeytoken::AlphabetSpec::Set {
                    set: SYMBOLS.into(),
                },
                1,
            ),
        ]],
    }
}

fn local_part(domain: Option<&str>) -> FormatSpec {
    let mut t = vec![
        SegmentSpec::word("first", &[WordCase::Lower]),
        SegmentSpec::literal("."),
        SegmentSpec::word("last", &[WordCase::Lower]),
        SegmentSpec::chars(NamedAlphabet::Digits, 2),
    ];
    if let Some(d) = domain {
        t.push(SegmentSpec::literal(&format!("@{d}")));
    }
    FormatSpec {
        case: Case::Lower,
        word_lists: lists(&[("first", words(2, 4096, 0)), ("last", words(3, 8192, 7))]),
        templates: vec![t],
    }
}

fn single(
    id: &str,
    class: KindClass,
    role: &str,
    format: FormatSpec,
    render: Option<&str>,
) -> KindSpec {
    KindSpec::Template {
        id: id.into(),
        class,
        carriers: vec![CarrierSpec::new(role, format)],
        render: render.map(str::to_owned),
    }
}

fn hash(id: &str, scheme: HashScheme) -> KindSpec {
    KindSpec::PasswordHash(PasswordHashSpec {
        id: id.into(),
        hash: scheme,
        password: human_password_format(),
        rules: Some(policy()),
        password_tier: None,
    })
}

/// One descriptor of every kind family.
pub fn all_specs() -> Vec<KindSpec> {
    let mut pw = CarrierSpec::new("secret", human_password_format());
    pw.rules = Some(policy());
    vec![
        KindSpec::Template {
            id: "pw-human".into(),
            class: KindClass::Password,
            carriers: vec![pw],
            render: None,
        },
        single(
            "pw-long",
            KindClass::Password,
            "secret",
            long_password_format(),
            None,
        ),
        single(
            "user-name",
            KindClass::Username,
            "secret",
            local_part(None),
            None,
        ),
        single(
            "email",
            KindClass::Email,
            "secret",
            local_part(Some("corp-decoy.example")),
            None,
        ),
        single(
            "session-hex32",
            KindClass::SessionId,
            "secret",
            FormatSpec::hex(32),
            None,
        ),
        single(
            "session-alnum26",
            KindClass::SessionId,
            "secret",
            FormatSpec::charset("", NamedAlphabet::AlnumLower, 26, Case::Lower),
            None,
        ),
        single(
            "session-b64",
            KindClass::SessionId,
            "secret",
            FormatSpec::base64(43, true),
            None,
        ),
        single(
            "api-key",
            KindClass::ApiKey,
            "secret",
            FormatSpec::charset("rshk_", NamedAlphabet::Base62, 30, Case::Sensitive).with_checksum(
                ChecksumAlgorithm::Crc32,
                NamedAlphabet::Base62,
                6,
                true,
            ),
            None,
        ),
        KindSpec::Template {
            id: "cloud-pair".into(),
            class: KindClass::CloudAccessKey,
            carriers: vec![
                CarrierSpec::new(
                    "access_key_id",
                    FormatSpec::charset("XKID", NamedAlphabet::Base32, 16, Case::Sensitive),
                ),
                CarrierSpec::new("secret_access_key", FormatSpec::base64(40, false)),
            ],
            render: Some("{access_key_id}".into()),
        },
        KindSpec::Jwt(JwtSpec {
            id: "jwt".into(),
            jti: FormatSpec::hex(32),
            jti_tier: None,
            algorithm: JwtAlgorithm::HS256,
            header: vec![
                JsonField::literal("alg", "HS256".into()),
                JsonField::literal("typ", "JWT".into()),
            ],
            claims: vec![
                JsonField::literal("sub", "svc-backup".into()),
                JsonField::generated("iat", ClaimSource::IssuedAt),
                JsonField::generated("exp", ClaimSource::Expiry),
                JsonField::generated("jti", ClaimSource::Jti),
            ],
            lifetime_secs: 3600,
            signing_secret: None,
            rsa_bits: None,
        }),
        KindSpec::PrivateKey(PrivateKeySpec {
            id: "pem-ed25519".into(),
            algorithm: PrivateKeyAlgorithm::Ed25519Pkcs8,
            line_width: None,
            bits: None,
            comment: None,
            passphrase: None,
            kdf_rounds: None,
        }),
        single(
            "conn-pg",
            KindClass::ConnectionString,
            "password",
            FormatSpec::charset("", NamedAlphabet::Base62, 20, Case::Sensitive),
            Some("postgresql://svc_report:{password}@10.0.12.5:5432/erp"),
        ),
        single(
            "canary-dns",
            KindClass::CanaryDns,
            "label",
            FormatSpec::charset("", NamedAlphabet::AlnumLower, 26, Case::Lower),
            Some("{label}.cdn-telemetry.example"),
        ),
        single(
            "canary-url",
            KindClass::CanaryUrl,
            "label",
            FormatSpec::charset("", NamedAlphabet::Base32Lower, 26, Case::Lower),
            Some("https://assets.example.net/s/{label}/logo.png"),
        ),
        hash(
            "hash-sha512crypt",
            HashScheme::Sha512Crypt {
                rounds: None,
                salt_len: 16,
            },
        ),
        hash("hash-md5crypt", HashScheme::Md5Crypt),
        hash(
            "hash-bcrypt",
            HashScheme::Bcrypt {
                cost: 4,
                variant: BcryptVariant::TwoB,
            },
        ),
        hash(
            "hash-pbkdf2",
            HashScheme::Pbkdf2Sha256 {
                iterations: 1000,
                salt_len: 22,
            },
        ),
        hash("hash-ntlm", HashScheme::Ntlm),
        hash("hash-mysql", HashScheme::MysqlNative),
        single(
            "psk",
            KindClass::PreSharedKey,
            "secret",
            FormatSpec {
                case: Case::Sensitive,
                word_lists: lists(&[("w", words(2, 4096, 0))]),
                templates: vec![vec![
                    SegmentSpec::word("w", &[WordCase::Capitalized]),
                    SegmentSpec::literal("-"),
                    SegmentSpec::word("w", &[WordCase::Capitalized]),
                    SegmentSpec::literal("-"),
                    SegmentSpec::word("w", &[WordCase::Capitalized]),
                    SegmentSpec::chars(NamedAlphabet::Digits, 2),
                ]],
            },
            None,
        ),
        single(
            "community",
            KindClass::CommunityString,
            "secret",
            FormatSpec {
                case: Case::Sensitive,
                word_lists: lists(&[("w", words(2, 4096, 0))]),
                templates: vec![vec![
                    SegmentSpec::word("w", &[WordCase::Lower]),
                    SegmentSpec::literal("-"),
                    SegmentSpec::word("w", &[WordCase::Lower]),
                    SegmentSpec::chars(NamedAlphabet::Digits, 3),
                ]],
            },
            None,
        ),
    ]
}

pub fn minter(env: &dyn Env) -> Minter {
    Minter::from_specs(keyring(env), &all_specs(), MinterConfig::default()).unwrap()
}

/// Kinds whose assembled value carries an envelope the scanner can verify without the
/// active set (unsalted hashes cannot).
pub fn mac_detectable(kind: &str) -> bool {
    !matches!(kind, "hash-ntlm" | "hash-mysql")
}

// --- transformations -------------------------------------------------------------------

pub fn url_encode_all(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

pub fn b64(s: &str) -> String {
    STANDARD.encode(s)
}

pub fn b64url(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s)
}

pub fn hexs(s: &str) -> String {
    hex::encode(s)
}

/// JSON string escaping, also escaping `/` and writing every third byte as a `\u00XX` escape.
pub fn json_escape(s: &str) -> String {
    let bs = char::from(0x5c);
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        match c {
            '"' => {
                out.push(bs);
                out.push('"');
            }
            '\n' => {
                out.push(bs);
                out.push('n');
            }
            '/' => {
                out.push(bs);
                out.push('/');
            }
            c if c == bs => {
                out.push(bs);
                out.push(bs);
            }
            c if i % 3 == 0 && c.is_ascii() => out.push_str(&format!("{bs}u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Uniform-ish random value below `n` from the test environment.
pub fn random_below(env: &dyn Env, n: &BigUint) -> BigUint {
    let len = usize::try_from(n.bits().div_ceil(8)).unwrap() + 8;
    let mut buf = vec![0u8; len];
    env.fill_random(&mut buf);
    BigUint::from_bytes_be(&buf) % n
}
