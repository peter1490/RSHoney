//! Naming conventions as data: patterns with typed parts.
//!
//! A pattern is written as text, for example `{site}-{role}{seq:2}` or
//! `{given:1}{surname}{n}`, and parsed into typed [`NamePart`]s. Every generated name is
//! rendered from a pattern, and the checker verifies every name of the world against its
//! pattern with [`NamePattern::matches`].
//!
//! | Part | Meaning | Matches |
//! |---|---|---|
//! | `{site}` | site code | one of the world's site codes |
//! | `{role}` | host role code | one of the convention's role codes |
//! | `{dept}` | department code | one of the world's department codes |
//! | `{seq:N}` | sequence number, zero-padded to N digits | N or more digits |
//! | `{given}`, `{given:N}` | given name, ASCII-folded, first N letters | letters |
//! | `{surname}`, `{surname:N}` | surname, likewise | letters |
//! | `{word}` | a free word (service purpose, group topic) | letters and digits |
//! | `{n}` | disambiguator added on collision (empty or digits) | 0–3 digits |
//! | anything else | literal text | itself |

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::text::alnum_lower;

/// Longest name a pattern may produce or match.
pub const MAX_NAME_LEN: usize = 128;

/// Case applied to the whole rendered name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Case {
    /// Lower case.
    #[default]
    Lower,
    /// Upper case.
    Upper,
    /// Names keep their capitalisation (`Jean.Dupont`).
    Title,
}

/// One typed part of a pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamePart {
    /// Literal text.
    Literal(String),
    /// Site code.
    Site,
    /// Host role code.
    Role,
    /// Department code.
    Department,
    /// Zero-padded sequence number.
    Seq {
        /// Minimum digits.
        width: u8,
    },
    /// Given name, optionally its first `take` letters.
    Given {
        /// Letters kept.
        take: Option<u8>,
    },
    /// Surname, optionally its first `take` letters.
    Surname {
        /// Letters kept.
        take: Option<u8>,
    },
    /// A free word.
    Word,
    /// Disambiguator digits, empty unless needed.
    Disambiguator,
}

/// Why a pattern is invalid or a name cannot be rendered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NamingError {
    /// Syntax error in the pattern.
    #[error("invalid naming pattern `{pattern}`: {reason}")]
    Syntax {
        /// The pattern.
        pattern: String,
        /// What is wrong.
        reason: String,
    },
    /// A part needs a value the caller did not supply.
    #[error("pattern `{pattern}` needs a value for `{part}`")]
    MissingValue {
        /// The pattern.
        pattern: String,
        /// The part.
        part: &'static str,
    },
    /// The rendered name is empty or longer than allowed.
    #[error("pattern `{pattern}` cannot produce a name of at most {max} characters")]
    TooLong {
        /// The pattern.
        pattern: String,
        /// Limit.
        max: usize,
    },
}

/// A naming pattern. Serialised as `{pattern, case, max_len}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamePattern {
    source: String,
    parts: Vec<NamePart>,
    case: Case,
    max_len: usize,
}

/// Values for rendering a pattern. Parts whose value is absent fail to render.
#[derive(Clone, Debug, Default)]
pub struct NameValues<'a> {
    /// Site code.
    pub site: Option<&'a str>,
    /// Role code.
    pub role: Option<&'a str>,
    /// Department code.
    pub department: Option<&'a str>,
    /// Sequence number.
    pub seq: Option<u32>,
    /// Given name (any script; folded when rendered).
    pub given: Option<&'a str>,
    /// Surname.
    pub surname: Option<&'a str>,
    /// Free word.
    pub word: Option<&'a str>,
    /// Disambiguator (0 renders as nothing).
    pub disambiguator: u32,
}

/// The closed sets a name is matched against.
#[derive(Clone, Debug, Default)]
pub struct MatchContext {
    /// Site codes.
    pub sites: Vec<String>,
    /// Role codes.
    pub roles: Vec<String>,
    /// Department codes.
    pub departments: Vec<String>,
}

impl NamePattern {
    /// Parses `source` with a case and a maximum length.
    pub fn parse(source: &str, case: Case, max_len: usize) -> Result<Self, NamingError> {
        let err = |reason: &str| NamingError::Syntax {
            pattern: source.chars().take(80).collect(),
            reason: reason.to_owned(),
        };
        if source.is_empty() || source.len() > 256 {
            return Err(err("must be 1-256 bytes"));
        }
        if max_len == 0 || max_len > MAX_NAME_LEN {
            return Err(err("max_len must be 1-128"));
        }
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut rest = source;
        while let Some(c) = rest.chars().next() {
            if c == '{' {
                let end = rest.find('}').ok_or_else(|| err("unclosed `{`"))?;
                let body = rest.get(1..end).unwrap_or_default();
                if !literal.is_empty() {
                    parts.push(NamePart::Literal(std::mem::take(&mut literal)));
                }
                let (name, arg) = match body.split_once(':') {
                    Some((n, a)) => (n, Some(a)),
                    None => (body, None),
                };
                let num = |a: Option<&str>| -> Result<Option<u8>, NamingError> {
                    match a {
                        None => Ok(None),
                        Some(a) => a
                            .parse::<u8>()
                            .ok()
                            .filter(|n| (1..=32).contains(n))
                            .map(Some)
                            .ok_or_else(|| err("length must be 1-32")),
                    }
                };
                let part = match name {
                    "site" if arg.is_none() => NamePart::Site,
                    "role" if arg.is_none() => NamePart::Role,
                    "dept" if arg.is_none() => NamePart::Department,
                    "word" if arg.is_none() => NamePart::Word,
                    "n" if arg.is_none() => NamePart::Disambiguator,
                    "seq" => NamePart::Seq {
                        width: num(arg)?.unwrap_or(1),
                    },
                    "given" => NamePart::Given { take: num(arg)? },
                    "surname" => NamePart::Surname { take: num(arg)? },
                    _ => return Err(err("unknown part")),
                };
                parts.push(part);
                rest = rest.get(end + 1..).unwrap_or_default();
            } else if c == '}' {
                return Err(err("unopened `}`"));
            } else {
                if !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '$')) {
                    return Err(err(
                        "literals are limited to ASCII letters, digits, - _ . $",
                    ));
                }
                literal.push(c);
                rest = rest.get(c.len_utf8()..).unwrap_or_default();
            }
        }
        if !literal.is_empty() {
            parts.push(NamePart::Literal(literal));
        }
        Ok(Self {
            source: source.to_owned(),
            parts,
            case,
            max_len,
        })
    }

    /// The pattern text.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The typed parts.
    pub fn parts(&self) -> &[NamePart] {
        &self.parts
    }

    /// The case.
    pub fn case(&self) -> Case {
        self.case
    }

    /// The maximum length.
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Whether the pattern uses a part of this kind.
    pub fn uses(&self, probe: fn(&NamePart) -> bool) -> bool {
        self.parts.iter().any(probe)
    }

    /// Renders a name. Name parts (given, surname, word) are shortened, last first, when the
    /// result would exceed `max_len`.
    pub fn render(&self, v: &NameValues<'_>) -> Result<String, NamingError> {
        let missing = |part: &'static str| NamingError::MissingValue {
            pattern: self.source.clone(),
            part,
        };
        let mut pieces: Vec<(String, bool)> = Vec::with_capacity(self.parts.len());
        for part in &self.parts {
            let piece = match part {
                NamePart::Literal(l) => (l.clone(), false),
                NamePart::Site => (v.site.ok_or_else(|| missing("site"))?.to_owned(), false),
                NamePart::Role => (v.role.ok_or_else(|| missing("role"))?.to_owned(), false),
                NamePart::Department => (
                    v.department.ok_or_else(|| missing("dept"))?.to_owned(),
                    false,
                ),
                NamePart::Seq { width } => {
                    let n = v.seq.ok_or_else(|| missing("seq"))?;
                    (format!("{n:0width$}", width = usize::from(*width)), false)
                }
                NamePart::Given { take } => {
                    let g = name_letters(v.given.ok_or_else(|| missing("given"))?, self.case);
                    (take_chars(&g, *take), true)
                }
                NamePart::Surname { take } => {
                    let s = name_letters(v.surname.ok_or_else(|| missing("surname"))?, self.case);
                    (take_chars(&s, *take), true)
                }
                NamePart::Word => (alnum_lower(v.word.ok_or_else(|| missing("word"))?), true),
                NamePart::Disambiguator => {
                    if v.disambiguator == 0 {
                        (String::new(), false)
                    } else {
                        (v.disambiguator.to_string(), false)
                    }
                }
            };
            pieces.push(piece);
        }
        let mut total: usize = pieces.iter().map(|(p, _)| p.len()).sum();
        // Shorten name-like pieces, last first, down to one character each.
        let mut i = pieces.len();
        while total > self.max_len && i > 0 {
            i -= 1;
            if let Some((p, true)) = pieces.get_mut(i) {
                let excess = total - self.max_len;
                let keep = p.len().saturating_sub(excess).max(1);
                total -= p.len() - keep;
                p.truncate(keep);
            }
        }
        let name: String = pieces.into_iter().map(|(p, _)| p).collect();
        let name = match self.case {
            Case::Lower => name.to_ascii_lowercase(),
            Case::Upper => name.to_ascii_uppercase(),
            Case::Title => name,
        };
        if name.is_empty() || name.len() > self.max_len {
            return Err(NamingError::TooLong {
                pattern: self.source.clone(),
                max: self.max_len,
            });
        }
        Ok(name)
    }

    /// Whether `name` could have been produced by this pattern in context `ctx`.
    pub fn matches(&self, name: &str, ctx: &MatchContext) -> bool {
        if name.is_empty() || name.len() > self.max_len || !name.is_ascii() {
            return false;
        }
        match_from(&self.parts, name.as_bytes(), self.case, ctx, 0)
    }
}

fn take_chars(s: &str, take: Option<u8>) -> String {
    match take {
        Some(n) => s.chars().take(usize::from(n)).collect(),
        None => s.to_owned(),
    }
}

/// ASCII letters of a name: folded, with separators removed; capitalised per word in Title case.
fn name_letters(s: &str, case: Case) -> String {
    let folded = crate::text::ascii_fold(s);
    match case {
        Case::Title => {
            let mut out = String::new();
            let mut start = true;
            for c in folded.chars() {
                if c.is_ascii_alphabetic() {
                    if start {
                        out.push(c.to_ascii_uppercase());
                    } else {
                        out.push(c.to_ascii_lowercase());
                    }
                    start = false;
                } else {
                    start = true;
                }
            }
            out
        }
        _ => folded.chars().filter(char::is_ascii_alphabetic).collect(),
    }
}

fn apply_case(s: &str, case: Case) -> String {
    match case {
        Case::Lower => s.to_ascii_lowercase(),
        Case::Upper => s.to_ascii_uppercase(),
        Case::Title => s.to_owned(),
    }
}

fn match_from(parts: &[NamePart], s: &[u8], case: Case, ctx: &MatchContext, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    let Some((part, rest)) = parts.split_first() else {
        return s.is_empty();
    };
    let try_len = |n: usize| -> bool {
        s.get(n..)
            .is_some_and(|tail| match_from(rest, tail, case, ctx, depth + 1))
    };
    let prefix_in = |set: &[String]| -> bool {
        set.iter().any(|v| {
            let v = apply_case(v, case);
            !v.is_empty() && s.starts_with(v.as_bytes()) && try_len(v.len())
        })
    };
    let run = |pred: fn(u8) -> bool, min: usize, max: usize| -> bool {
        let avail = s.iter().take_while(|b| pred(**b)).count().min(max);
        (min..=avail).rev().any(try_len)
    };
    let letter: fn(u8) -> bool = match case {
        Case::Lower => |b| b.is_ascii_lowercase(),
        Case::Upper => |b| b.is_ascii_uppercase(),
        Case::Title => |b| b.is_ascii_alphabetic(),
    };
    let word: fn(u8) -> bool = match case {
        Case::Upper => |b| b.is_ascii_uppercase() || b.is_ascii_digit(),
        _ => |b| b.is_ascii_lowercase() || b.is_ascii_digit(),
    };
    match part {
        NamePart::Literal(l) => {
            let l = apply_case(l, case);
            s.starts_with(l.as_bytes()) && try_len(l.len())
        }
        NamePart::Site => prefix_in(&ctx.sites),
        NamePart::Role => prefix_in(&ctx.roles),
        NamePart::Department => prefix_in(&ctx.departments),
        NamePart::Seq { width } => run(|b| b.is_ascii_digit(), usize::from(*width), 12),
        NamePart::Given { take } | NamePart::Surname { take } => {
            let max = take.map_or(MAX_NAME_LEN, usize::from);
            run(letter, 1, max)
        }
        NamePart::Word => run(word, 1, MAX_NAME_LEN),
        NamePart::Disambiguator => {
            // Empty, or 1-3 digits not starting with 0.
            if try_len(0) {
                return true;
            }
            s.first().is_some_and(|b| (b'1'..=b'9').contains(b))
                && run(|b| b.is_ascii_digit(), 1, 3)
        }
    }
}

impl fmt::Display for NamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatternRepr {
    pattern: String,
    #[serde(default)]
    case: Case,
    max_len: usize,
}

impl Serialize for NamePattern {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        PatternRepr {
            pattern: self.source.clone(),
            case: self.case,
            max_len: self.max_len,
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for NamePattern {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let r = PatternRepr::deserialize(d)?;
        NamePattern::parse(&r.pattern, r.case, r.max_len).map_err(serde::de::Error::custom)
    }
}

/// The naming convention of an organisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamingConvention {
    /// Convention identifier (from the naming pack).
    pub id: String,
    /// Servers and network devices.
    pub server: NamePattern,
    /// Workstations and laptops.
    pub workstation: NamePattern,
    /// User accounts (logon names).
    pub user_account: NamePattern,
    /// Separate administrative accounts of privileged staff, if the organisation uses them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_account: Option<NamePattern>,
    /// Local part of mail addresses.
    pub mail_local: NamePattern,
    /// Service accounts.
    pub service_account: NamePattern,
    /// Groups.
    pub group: NamePattern,
    /// Length of site codes.
    pub site_code_len: u8,
}

impl NamingConvention {
    /// Every pattern with its name, for checks and documentation.
    pub fn patterns(&self) -> Vec<(&'static str, &NamePattern)> {
        let mut v = vec![
            ("server", &self.server),
            ("workstation", &self.workstation),
            ("user_account", &self.user_account),
            ("mail_local", &self.mail_local),
            ("service_account", &self.service_account),
            ("group", &self.group),
        ];
        if let Some(a) = &self.admin_account {
            v.push(("admin_account", a));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> MatchContext {
        MatchContext {
            sites: vec!["par".into(), "lyo".into()],
            roles: vec!["fs".into(), "dc".into(), "fw".into()],
            departments: vec!["fin".into(), "it".into()],
        }
    }

    #[test]
    fn server_pattern() {
        let p = NamePattern::parse("{site}-{role}{seq:2}", Case::Lower, 15).unwrap();
        let name = p
            .render(&NameValues {
                site: Some("PAR"),
                role: Some("fs"),
                seq: Some(3),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(name, "par-fs03");
        assert!(p.matches(&name, &ctx()));
        assert!(p.matches("lyo-dc12", &ctx()));
        assert!(!p.matches("test", &ctx()));
        assert!(!p.matches("par-xx01", &ctx()));
        assert!(!p.matches("par-fs1", &ctx()));
        assert!(!p.matches("PAR-fs01", &ctx()));
    }

    #[test]
    fn account_patterns_and_truncation() {
        let p = NamePattern::parse("{given}.{surname}{n}", Case::Lower, 20).unwrap();
        let v = NameValues {
            given: Some("Éloïse"),
            surname: Some("Van der Berghe-Lefèvre"),
            disambiguator: 2,
            ..Default::default()
        };
        let name = p.render(&v).unwrap();
        assert_eq!(name.len(), 20);
        assert!(name.starts_with("eloise.vanderberghe"));
        assert!(name.ends_with('2'));
        assert!(p.matches(&name, &ctx()));
        assert!(p.matches("ana.diaz", &ctx()));
        assert!(!p.matches("ana.diaz0", &ctx()));
        assert!(!p.matches("ana_diaz", &ctx()));

        let initials = NamePattern::parse("{given:1}{surname:7}", Case::Lower, 20).unwrap();
        let n = initials
            .render(&NameValues {
                given: Some("Marc"),
                surname: Some("Delacroix"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(n, "mdelacro");
        assert!(initials.matches(&n, &ctx()));
        assert!(!initials.matches("mdelacroix", &ctx()));

        let title = NamePattern::parse("{given}.{surname}", Case::Title, 64).unwrap();
        let t = title
            .render(&NameValues {
                given: Some("jean-luc"),
                surname: Some("o'brien"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, "JeanLuc.Obrien");
        assert!(title.matches(&t, &ctx()));
    }

    #[test]
    fn other_parts() {
        let svc = NamePattern::parse("svc_{word}", Case::Lower, 20).unwrap();
        assert_eq!(
            svc.render(&NameValues {
                word: Some("Backup Agent"),
                ..Default::default()
            })
            .unwrap(),
            "svc_backupagent"
        );
        assert!(svc.matches("svc_sql01", &ctx()));
        let grp = NamePattern::parse("GRP_{dept}_{word}", Case::Upper, 64).unwrap();
        let g = grp
            .render(&NameValues {
                department: Some("fin"),
                word: Some("users"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(g, "GRP_FIN_USERS");
        assert!(grp.matches(&g, &ctx()));
        assert!(!grp.matches("GRP_HR_USERS", &ctx()));
        let missing = grp.render(&NameValues::default());
        assert!(matches!(missing, Err(NamingError::MissingValue { .. })));
    }

    #[test]
    fn syntax_errors() {
        for bad in [
            "", "{site", "site}", "{bogus}", "{seq:0}", "{seq:x}", "a b", "{site:2}",
        ] {
            assert!(NamePattern::parse(bad, Case::Lower, 15).is_err(), "{bad}");
        }
        assert!(NamePattern::parse("{site}", Case::Lower, 0).is_err());
        let p: NamePattern =
            serde_json::from_str(r#"{"pattern":"{site}{seq:3}","case":"upper","max_len":15}"#)
                .unwrap();
        assert_eq!(p.case(), Case::Upper);
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"pattern":"{site}{seq:3}","case":"upper","max_len":15}"#
        );
    }
}
