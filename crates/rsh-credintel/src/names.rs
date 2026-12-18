//! Normalisation of attempted user names.
//!
//! Attackers write the same account in many forms: `jdoe`, `CORP\jdoe`,
//! `jdoe@corp.example`, `JDOE `, or with look-alike characters (`јdое` with Cyrillic letters).
//! [`normalize`] reduces an attempted name to a [`NormalizedName`]:
//!
//! * surrounding whitespace and control characters are trimmed;
//! * the text is put in Unicode NFC and lower-cased;
//! * the down-level form `DOMAIN\user` and the principal-name or e-mail form `user@domain`
//!   are split into a local part and a domain; a separate protocol domain field (NTLM)
//!   counts as a down-level domain;
//! * a UTS #39 confusable skeleton of the local part is computed for the weaker look-alike
//!   match class. Exact matching never uses the skeleton.

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

/// The syntactic form an attempted name was written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameForm {
    /// `jdoe`.
    Bare,
    /// `CORP\jdoe`, or a bare name with a separate domain field.
    DownLevel,
    /// `jdoe@corp.example` (user principal name or e-mail address; they are syntactically
    /// the same).
    PrincipalName,
    /// Empty after trimming.
    Empty,
    /// Not valid UTF-8: never matched.
    NotUtf8,
}

/// An attempted user name in canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedName {
    /// Local part: trimmed, NFC, lower case.
    pub local: String,
    /// Domain part, lower case, when one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Form the name was written in.
    pub form: NameForm,
    /// UTS #39 skeleton of the local part (lower-cased, invisible characters removed).
    pub skeleton: String,
}

impl NormalizedName {
    /// Whether the name can be matched against a directory.
    pub fn is_matchable(&self) -> bool {
        !matches!(self.form, NameForm::Empty | NameForm::NotUtf8) && !self.local.is_empty()
    }

    /// `local@domain` or `local`.
    pub fn full(&self) -> String {
        match &self.domain {
            Some(d) => format!("{}@{}", self.local, d),
            None => self.local.clone(),
        }
    }

    /// Whether the local part looks like an e-mail address local part with an e-mail-style
    /// domain (`a@b.c`).
    pub fn is_email_shaped(&self) -> bool {
        self.form == NameForm::PrincipalName
            && self
                .domain
                .as_deref()
                .is_some_and(|d| d.contains('.') && !d.starts_with('.') && !d.ends_with('.'))
    }
}

/// Maximum number of characters examined (names are already bounded at intake).
const MAX_CHARS: usize = 1024;

fn is_trim_char(c: char) -> bool {
    c.is_whitespace() || c.is_control() || is_invisible(c)
}

/// Default-ignorable characters commonly used to disguise names.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
    )
}

fn canonical_text(s: &str) -> String {
    let trimmed = s.trim_matches(is_trim_char);
    trimmed
        .chars()
        .take(MAX_CHARS)
        .nfc()
        .flat_map(char::to_lowercase)
        // Lower-casing can expand a character (`İ` → `i̇`): bound the output too.
        .take(MAX_CHARS)
        .collect()
}

/// UTS #39 skeleton of `s`, lower-cased, with invisible and control characters removed.
pub fn skeleton(s: &str) -> String {
    // NFKC first folds compatibility forms (full-width letters, ligatures) as well.
    let visible: String = s
        .chars()
        .take(MAX_CHARS)
        .filter(|c| !is_invisible(*c) && !c.is_control() && !c.is_whitespace())
        .nfkc()
        .collect();
    let first: String = unicode_security::skeleton(&visible).collect();
    // Lower-case, then skeleton again: case variants of confusables map together.
    let lowered: String = first.chars().flat_map(char::to_lowercase).collect();
    unicode_security::skeleton(&lowered).collect()
}

/// Normalises an attempted user name and optional protocol domain field.
pub fn normalize(username: &[u8], domain_field: Option<&[u8]>) -> NormalizedName {
    let Ok(raw) = std::str::from_utf8(username) else {
        let lossy = String::from_utf8_lossy(username);
        return NormalizedName {
            local: canonical_text(&lossy),
            domain: None,
            form: NameForm::NotUtf8,
            skeleton: String::new(),
        };
    };
    let text = canonical_text(raw);
    let field_domain = domain_field
        .and_then(|d| std::str::from_utf8(d).ok())
        .map(canonical_text)
        .filter(|d| !d.is_empty());

    let (local, domain, form) = if let Some((d, u)) = text.split_once('\\') {
        let d = d.trim_matches(is_trim_char);
        let u = u.trim_matches(is_trim_char);
        let domain = if d.is_empty() {
            field_domain
        } else {
            Some(d.to_owned())
        };
        (u.to_owned(), domain, NameForm::DownLevel)
    } else if let Some((u, d)) = text.rsplit_once('@') {
        let u = u.trim_matches(is_trim_char);
        let d = d.trim_matches(is_trim_char);
        if d.is_empty() {
            (u.to_owned(), field_domain, NameForm::Bare)
        } else {
            (u.to_owned(), Some(d.to_owned()), NameForm::PrincipalName)
        }
    } else if field_domain.is_some() {
        (text.clone(), field_domain, NameForm::DownLevel)
    } else {
        (text.clone(), None, NameForm::Bare)
    };
    let form = if local.is_empty() {
        NameForm::Empty
    } else {
        form
    };
    let skeleton = skeleton(&local);
    NormalizedName {
        local,
        domain,
        form,
        skeleton,
    }
}

/// The canonical key of a user name used for keyed user hashes and pair hashes: the
/// normalised local part (domains vary freely between attempts on the same account), or the
/// raw bytes when the name is not UTF-8.
pub fn canonical_key(username: &[u8], domain_field: Option<&[u8]>) -> Vec<u8> {
    let n = normalize(username, domain_field);
    match n.form {
        NameForm::NotUtf8 => username.to_vec(),
        _ => n.local.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(u: &str, d: Option<&str>) -> NormalizedName {
        normalize(u.as_bytes(), d.map(str::as_bytes))
    }

    #[test]
    fn normalisation_table() {
        // (input, domain field, local, domain, form)
        // (input, domain field, local, domain, form)
        type Row<'a> = (&'a str, Option<&'a str>, &'a str, Option<&'a str>, NameForm);
        let table: &[Row<'_>] = &[
            ("Administrator", None, "administrator", None, NameForm::Bare),
            ("  admin\t", None, "admin", None, NameForm::Bare),
            ("\u{200B}admin\u{FEFF}", None, "admin", None, NameForm::Bare),
            (
                "CORP\\jdoe",
                None,
                "jdoe",
                Some("corp"),
                NameForm::DownLevel,
            ),
            (
                "corp\\JDoe ",
                None,
                "jdoe",
                Some("corp"),
                NameForm::DownLevel,
            ),
            (
                "jdoe",
                Some("CORP"),
                "jdoe",
                Some("corp"),
                NameForm::DownLevel,
            ),
            (
                "\\jdoe",
                Some("CORP"),
                "jdoe",
                Some("corp"),
                NameForm::DownLevel,
            ),
            (
                "jdoe@corp.example",
                None,
                "jdoe",
                Some("corp.example"),
                NameForm::PrincipalName,
            ),
            (
                "JDoe@Corp.Example",
                None,
                "jdoe",
                Some("corp.example"),
                NameForm::PrincipalName,
            ),
            ("a@b@c", None, "a@b", Some("c"), NameForm::PrincipalName),
            ("jdoe@", None, "jdoe", None, NameForm::Bare),
            ("ÉRIC", None, "éric", None, NameForm::Bare),
            // NFC: "e" + combining acute becomes "é".
            ("e\u{0301}ric", None, "éric", None, NameForm::Bare),
            ("   ", None, "", None, NameForm::Empty),
            ("", None, "", None, NameForm::Empty),
        ];
        for (input, field, local, domain, form) in table {
            let got = n(input, *field);
            assert_eq!(got.local, *local, "local of {input:?}");
            assert_eq!(got.domain.as_deref(), *domain, "domain of {input:?}");
            assert_eq!(got.form, *form, "form of {input:?}");
        }
    }

    #[test]
    fn confusables_share_a_skeleton_but_not_a_local() {
        let latin = n("jdoe", None);
        // Cyrillic je, o and ie.
        let cyr = n("\u{0458}d\u{043E}\u{0435}", None);
        assert_ne!(latin.local, cyr.local);
        assert_eq!(latin.skeleton, cyr.skeleton);
        // Full-width letters.
        let wide = n("\u{FF4A}\u{FF44}\u{FF4F}\u{FF45}", None);
        assert_ne!(latin.local, wide.local);
        assert_eq!(latin.skeleton, wide.skeleton);
    }

    #[test]
    fn invalid_utf8_is_not_matchable() {
        let got = normalize(&[0x61, 0xff, 0x62], None);
        assert_eq!(got.form, NameForm::NotUtf8);
        assert!(!got.is_matchable());
        assert_eq!(canonical_key(&[0x61, 0xff], None), vec![0x61, 0xff]);
    }

    #[test]
    fn email_shape() {
        assert!(n("john.smith@example.org", None).is_email_shaped());
        assert!(!n("CORP\\john", None).is_email_shaped());
        assert!(!n("john@localhost", None).is_email_shaped());
    }
}
