//! Serde descriptors: everything an attacker could fingerprint about a token's shape
//! (alphabets, lengths, prefixes, word lists, password rules, JWT claims) comes from here,
//! supplied by the persona or a product descriptor (rule R1). The library ships no product
//! formats; named alphabets are standard encodings only.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::envelope::Tier;
use crate::error::{HoneytokenError, Result};
use crate::format::{
    ByteSet, Case, ChecksumAlgorithm, SecretFormat, SegmentDef, WordCase, WordList,
};
use crate::kind::{Carrier, CarrierDomain, TemplateKind, TokenKind};
use crate::kinds::hash::{PasswordHashKind, PasswordHashSpec};
use crate::kinds::jwt::{JwtKind, JwtSpec};
use crate::kinds::pem::{PrivateKeyKind, PrivateKeySpec};
use crate::types::KindClass;

/// Standard encoding alphabets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedAlphabet {
    /// `0-9a-f`
    HexLower,
    /// `0-9A-F`
    HexUpper,
    /// `0-9`
    Digits,
    /// `a-z`
    Lower,
    /// `A-Z`
    Upper,
    /// `A-Za-z`
    Letters,
    /// `0-9a-z`
    AlnumLower,
    /// `0-9A-Z`
    AlnumUpper,
    /// `0-9A-Za-z`
    Base62,
    /// `A-Za-z0-9+/` (RFC 4648 §4)
    Base64,
    /// `A-Za-z0-9-_` (RFC 4648 §5)
    Base64Url,
    /// `A-Z2-7` (RFC 4648 §6)
    Base32,
    /// `a-z2-7`
    Base32Lower,
    /// `./0-9A-Za-z` (crypt(3) salts)
    Crypt64,
    /// `./A-Za-z0-9` (bcrypt)
    Bcrypt64,
}

impl NamedAlphabet {
    /// The characters, in digit order.
    pub fn chars(self) -> &'static str {
        match self {
            NamedAlphabet::HexLower => "0123456789abcdef",
            NamedAlphabet::HexUpper => "0123456789ABCDEF",
            NamedAlphabet::Digits => "0123456789",
            NamedAlphabet::Lower => "abcdefghijklmnopqrstuvwxyz",
            NamedAlphabet::Upper => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            NamedAlphabet::Letters => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            NamedAlphabet::AlnumLower => "0123456789abcdefghijklmnopqrstuvwxyz",
            NamedAlphabet::AlnumUpper => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            NamedAlphabet::Base62 => {
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            }
            NamedAlphabet::Base64 => {
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            }
            NamedAlphabet::Base64Url => {
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            }
            NamedAlphabet::Base32 => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
            NamedAlphabet::Base32Lower => "abcdefghijklmnopqrstuvwxyz234567",
            NamedAlphabet::Crypt64 => {
                "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            }
            NamedAlphabet::Bcrypt64 => {
                "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            }
        }
    }
}

/// An alphabet: a standard name, or explicit characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AlphabetSpec {
    /// A standard encoding alphabet.
    Named(NamedAlphabet),
    /// Explicit characters, in digit order.
    Set {
        /// The characters.
        set: String,
    },
}

impl AlphabetSpec {
    fn bytes(&self) -> Vec<u8> {
        match self {
            AlphabetSpec::Named(n) => n.chars().as_bytes().to_vec(),
            AlphabetSpec::Set { set } => set.as_bytes().to_vec(),
        }
    }
}

impl From<NamedAlphabet> for AlphabetSpec {
    fn from(n: NamedAlphabet) -> Self {
        AlphabetSpec::Named(n)
    }
}

fn default_cases() -> Vec<WordCase> {
    vec![WordCase::AsListed]
}

/// One segment of a template. Written as a one-key map naming the segment type:
///
/// ```yaml
/// - literal: "tok_"
/// - chars: base62          # or { set: "abc…" }
///   len: 36
/// - word: nouns            # a list from `word_lists`
///   cases: [capitalized]
/// - checksum: crc32
///   alphabet: base62
///   len: 6
///   skip_prefix: true
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SegmentSpec {
    /// Fixed text.
    Literal {
        /// The text.
        literal: String,
    },
    /// `len` characters from an alphabet.
    Chars {
        /// Alphabet.
        chars: AlphabetSpec,
        /// Length.
        len: usize,
    },
    /// One word from the named list, in one of `cases` (default: as listed).
    Word {
        /// Name of a list in [`FormatSpec::word_lists`].
        word: String,
        /// Case styles.
        #[serde(default = "default_cases")]
        cases: Vec<WordCase>,
    },
    /// A checksum over the preceding text (last segment only).
    Checksum {
        /// Algorithm.
        checksum: ChecksumAlgorithm,
        /// Output alphabet.
        alphabet: AlphabetSpec,
        /// Output length.
        len: usize,
        /// Exclude a leading literal prefix from the covered text.
        #[serde(default)]
        skip_prefix: bool,
    },
}

impl SegmentSpec {
    /// A literal segment.
    pub fn literal(text: &str) -> Self {
        SegmentSpec::Literal {
            literal: text.to_owned(),
        }
    }

    /// A character-run segment.
    pub fn chars(alphabet: impl Into<AlphabetSpec>, len: usize) -> Self {
        SegmentSpec::Chars {
            chars: alphabet.into(),
            len,
        }
    }

    /// A word segment.
    pub fn word(list: &str, cases: &[WordCase]) -> Self {
        SegmentSpec::Word {
            word: list.to_owned(),
            cases: cases.to_vec(),
        }
    }
}

/// A text format: a union of templates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatSpec {
    /// Case handling of the whole format.
    #[serde(default)]
    pub case: Case,
    /// Word lists referenced by `word` segments.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub word_lists: BTreeMap<String, Vec<String>>,
    /// Templates; a token renders as exactly one of them.
    pub templates: Vec<Vec<SegmentSpec>>,
}

impl FormatSpec {
    /// Validates and builds the format.
    pub fn build(&self) -> Result<SecretFormat> {
        let mut lists: BTreeMap<&str, Arc<WordList>> = BTreeMap::new();
        for (name, words) in &self.word_lists {
            lists.insert(name.as_str(), WordList::new(words)?);
        }
        let mut templates = Vec::with_capacity(self.templates.len());
        for t in &self.templates {
            let mut defs = Vec::with_capacity(t.len());
            for s in t {
                defs.push(match s {
                    SegmentSpec::Literal { literal } => {
                        SegmentDef::Literal(literal.as_bytes().to_vec())
                    }
                    SegmentSpec::Chars { chars, len } => SegmentDef::Chars {
                        alphabet: chars.bytes(),
                        len: *len,
                    },
                    SegmentSpec::Word { word: list, cases } => SegmentDef::Word {
                        list: lists.get(list.as_str()).cloned().ok_or_else(|| {
                            HoneytokenError::Descriptor(format!("unknown word list `{list}`"))
                        })?,
                        cases: cases.clone(),
                    },
                    SegmentSpec::Checksum {
                        checksum,
                        alphabet,
                        len,
                        skip_prefix,
                    } => SegmentDef::Checksum {
                        algorithm: *checksum,
                        alphabet: alphabet.bytes(),
                        len: *len,
                        skip_prefix: *skip_prefix,
                    },
                });
            }
            templates.push(defs);
        }
        SecretFormat::build(templates, self.case)
    }

    /// `prefix` (may be empty) followed by `len` characters of `alphabet`.
    pub fn charset(
        prefix: &str,
        alphabet: impl Into<AlphabetSpec>,
        len: usize,
        case: Case,
    ) -> Self {
        let mut t = Vec::new();
        if !prefix.is_empty() {
            t.push(SegmentSpec::literal(prefix));
        }
        t.push(SegmentSpec::chars(alphabet, len));
        Self {
            case,
            word_lists: BTreeMap::new(),
            templates: vec![t],
        }
    }

    /// Lower-case hexadecimal of `len` digits, matched in any case.
    pub fn hex(len: usize) -> Self {
        Self::charset("", NamedAlphabet::HexLower, len, Case::Lower)
    }

    /// Base64 (standard or URL-safe) of `len` characters, case-sensitive, no padding.
    pub fn base64(len: usize, url_safe: bool) -> Self {
        let a = if url_safe {
            NamedAlphabet::Base64Url
        } else {
            NamedAlphabet::Base64
        };
        Self::charset("", a, len, Case::Sensitive)
    }

    /// Appends a checksum segment to every template.
    pub fn with_checksum(
        mut self,
        algorithm: ChecksumAlgorithm,
        alphabet: impl Into<AlphabetSpec>,
        len: usize,
        skip_prefix: bool,
    ) -> Self {
        let alphabet = alphabet.into();
        for t in &mut self.templates {
            t.push(SegmentSpec::Checksum {
                checksum: algorithm,
                alphabet: alphabet.clone(),
                len,
                skip_prefix,
            });
        }
        self
    }
}

/// Composition rules of a persona password policy, checked against every template so that
/// no rendering violates the policy the decoy claims to enforce.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRules {
    /// Minimum length.
    #[serde(default)]
    pub min_length: usize,
    /// Maximum length.
    #[serde(default)]
    pub max_length: Option<usize>,
    /// At least one lower-case letter.
    #[serde(default)]
    pub require_lower: bool,
    /// At least one upper-case letter.
    #[serde(default)]
    pub require_upper: bool,
    /// At least one digit.
    #[serde(default)]
    pub require_digit: bool,
    /// At least one symbol (printable, not alphanumeric).
    #[serde(default)]
    pub require_symbol: bool,
}

impl PolicyRules {
    /// Checks that every rendering of `format` satisfies the rules.
    pub fn check(&self, format: &SecretFormat) -> Result<()> {
        let err = |m: &str| Err(HoneytokenError::Descriptor(format!("password policy: {m}")));
        for (lo, hi) in format.template_lengths() {
            if lo < self.min_length {
                return err(&format!(
                    "a template can render {lo} characters, below {}",
                    self.min_length
                ));
            }
            if self.max_length.is_some_and(|m| hi > m) {
                return err(&format!(
                    "a template can render {hi} characters, above the maximum"
                ));
            }
        }
        let class = |pred: fn(u8) -> bool| {
            let mut s = ByteSet::default();
            for b in 0x21u8..=0x7e {
                if pred(b) {
                    s.insert(b);
                }
            }
            s
        };
        let checks: [(bool, ByteSet, &str); 4] = [
            (
                self.require_lower,
                class(|b| b.is_ascii_lowercase()),
                "lower-case letter",
            ),
            (
                self.require_upper,
                class(|b| b.is_ascii_uppercase()),
                "upper-case letter",
            ),
            (self.require_digit, class(|b| b.is_ascii_digit()), "digit"),
            (
                self.require_symbol,
                class(|b| !b.is_ascii_alphanumeric()),
                "symbol",
            ),
        ];
        for (required, set, name) in checks {
            if required && !format.always_contains(&set) {
                return err(&format!("not every template guarantees a {name}"));
            }
        }
        Ok(())
    }
}

/// A carrier of a template kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarrierSpec {
    /// Role name (part of the MAC domain).
    pub role: String,
    /// Text format.
    pub format: FormatSpec,
    /// Password-policy rules every rendering must satisfy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<PolicyRules>,
    /// Force an envelope tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
}

impl CarrierSpec {
    /// A carrier with no rules and automatic tier.
    pub fn new(role: &str, format: FormatSpec) -> Self {
        Self {
            role: role.to_owned(),
            format,
            rules: None,
            tier: None,
        }
    }

    /// Builds the carrier.
    pub fn build(&self) -> Result<Carrier> {
        let format = self.format.build()?;
        if let Some(r) = &self.rules {
            r.check(&format)?;
        }
        Ok(Carrier {
            role: self.role.clone(),
            domain: CarrierDomain::Text(format),
            tier: self.tier,
            free_text: true,
        })
    }
}

/// A kind descriptor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KindSpec {
    /// Text carriers assembled by a render template.
    Template {
        /// Kind id.
        id: String,
        /// Family.
        class: KindClass,
        /// Carriers.
        carriers: Vec<CarrierSpec>,
        /// Render template with `{role}` placeholders (default: the first carrier).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        render: Option<String>,
    },
    /// A JSON web token signed with a decoy key.
    Jwt(JwtSpec),
    /// A private-key blob.
    PrivateKey(PrivateKeySpec),
    /// A password hash over a honey password.
    PasswordHash(PasswordHashSpec),
}

impl KindSpec {
    /// A single-carrier template kind (role `secret`).
    pub fn single(id: &str, class: KindClass, format: FormatSpec) -> Self {
        KindSpec::Template {
            id: id.to_owned(),
            class,
            carriers: vec![CarrierSpec::new("secret", format)],
            render: None,
        }
    }

    /// The kind id.
    pub fn id(&self) -> &str {
        match self {
            KindSpec::Template { id, .. } => id,
            KindSpec::Jwt(s) => &s.id,
            KindSpec::PrivateKey(s) => &s.id,
            KindSpec::PasswordHash(s) => &s.id,
        }
    }

    /// Validates and builds the kind.
    pub fn build(&self) -> Result<Arc<dyn TokenKind>> {
        Ok(match self {
            KindSpec::Template {
                id,
                class,
                carriers,
                render,
            } => {
                let carriers = carriers
                    .iter()
                    .map(CarrierSpec::build)
                    .collect::<Result<Vec<_>>>()?;
                Arc::new(TemplateKind::new(id, *class, carriers, render.as_deref())?)
            }
            KindSpec::Jwt(s) => Arc::new(JwtKind::new(s)?),
            KindSpec::PrivateKey(s) => Arc::new(PrivateKeyKind::new(s)?),
            KindSpec::PasswordHash(s) => Arc::new(PasswordHashKind::new(s)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_segments_deserialize() {
        let y = r#"
case: sensitive
word_lists:
  w: [alpha, bravo]
templates:
  - - literal: "tok_"
    - { chars: base62, len: 4 }
    - { word: w, cases: [capitalized] }
    - { chars: { set: "!#" }, len: 1 }
"#;
        let f: FormatSpec = serde_yaml_ng::from_str(y).unwrap();
        let built = f.build().unwrap();
        assert_eq!(
            built.size(),
            &(num_bigint::BigUint::from(62u32).pow(4) * 2u32 * 2u32)
        );
    }

    #[test]
    fn policy_rules_enforced() {
        let f = FormatSpec::charset("", NamedAlphabet::Lower, 12, Case::Sensitive)
            .build()
            .unwrap();
        let rules = PolicyRules {
            min_length: 10,
            require_digit: true,
            ..Default::default()
        };
        assert!(rules.check(&f).is_err());
        let rules = PolicyRules {
            min_length: 10,
            require_lower: true,
            ..Default::default()
        };
        assert!(rules.check(&f).is_ok());
        let rules = PolicyRules {
            min_length: 13,
            ..Default::default()
        };
        assert!(rules.check(&f).is_err());
    }

    #[test]
    fn unknown_list_is_an_error() {
        let f = FormatSpec {
            templates: vec![vec![SegmentSpec::word("nope", &default_cases())]],
            ..Default::default()
        };
        assert!(f.build().is_err());
    }
}
