//! Shape features of attempted passwords.
//!
//! Computed once, at intake, from the clear password, so that later analysis (word-list
//! profiling, policy comparisons, "how many attempts used the organisation's name") never
//! needs to decrypt anything. Every working copy of the password made here is zeroised.
//!
//! Word lists (season and month names, organisation terms), keyboard layouts and the
//! character-substitution table are configuration, not constants: operators adapt them to
//! the languages and keyboards of their organisation.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A word recognised in passwords, with the label reported when it is found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelledTerm {
    /// Text to look for (compared case-insensitively, after substitution folding).
    pub token: String,
    /// Label reported in [`ShapeFeatures`].
    pub label: String,
}

/// A keyboard layout as rows of keys, top to bottom. Each row lists the unshifted keys and,
/// optionally, the shifted keys at the same positions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyboardLayout {
    /// Name reported in [`KeyboardWalk::layout`].
    pub name: String,
    /// Unshifted keys per row.
    pub rows: Vec<String>,
    /// Shifted keys per row, same positions as `rows` (may be shorter or empty).
    #[serde(default)]
    pub shifted_rows: Vec<String>,
}

/// Configuration of the shape analysis.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShapeConfig {
    /// Only the first `max_analysed_bytes` bytes are analysed (bounded time). Length and
    /// class counts still describe this prefix only; `analysed_truncated` says so.
    pub max_analysed_bytes: usize,
    /// Organisation-specific terms (company and brand names, city, product names). Supplied
    /// by the operator; empty by default.
    pub org_terms: Vec<String>,
    /// Season and month names to recognise.
    pub season_terms: Vec<LabelledTerm>,
    /// Keyboard layouts for walk detection.
    pub keyboard_layouts: Vec<KeyboardLayout>,
    /// Shortest run of adjacent keys reported as a keyboard walk.
    pub min_keyboard_walk: usize,
    /// Four-digit runs inside this inclusive range are reported as years.
    pub year_min: u16,
    /// Upper bound of the year range.
    pub year_max: u16,
    /// Character substitutions folded before term matching (`@` → `a`, `0` → `o`…).
    pub substitutions: Vec<(char, char)>,
    /// A user name shorter than this is not searched for inside the password.
    pub min_username_len: usize,
}

impl Default for ShapeConfig {
    fn default() -> Self {
        let term = |token: &str, label: &str| LabelledTerm {
            token: token.to_owned(),
            label: label.to_owned(),
        };
        Self {
            max_analysed_bytes: 256,
            org_terms: Vec::new(),
            // English and French season and month names; extend per organisation.
            season_terms: vec![
                term("spring", "spring"),
                term("summer", "summer"),
                term("autumn", "autumn"),
                term("winter", "winter"),
                term("printemps", "spring"),
                term("été", "summer"),
                term("ete", "summer"),
                term("automne", "autumn"),
                term("hiver", "winter"),
                term("january", "january"),
                term("february", "february"),
                term("march", "march"),
                term("april", "april"),
                term("june", "june"),
                term("july", "july"),
                term("august", "august"),
                term("september", "september"),
                term("october", "october"),
                term("november", "november"),
                term("december", "december"),
                term("janvier", "january"),
                term("fevrier", "february"),
                term("février", "february"),
                term("avril", "april"),
                term("juillet", "july"),
                term("juin", "june"),
                term("septembre", "september"),
                term("octobre", "october"),
                term("novembre", "november"),
                term("decembre", "december"),
                term("décembre", "december"),
            ],
            keyboard_layouts: vec![
                KeyboardLayout {
                    name: "qwerty".to_owned(),
                    rows: vec![
                        "1234567890-=".to_owned(),
                        "qwertyuiop[]".to_owned(),
                        "asdfghjkl;'".to_owned(),
                        "zxcvbnm,./".to_owned(),
                    ],
                    shifted_rows: vec![
                        "!@#$%^&*()_+".to_owned(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ],
                },
                KeyboardLayout {
                    name: "azerty".to_owned(),
                    rows: vec![
                        "&é\"'(-è_çà)=".to_owned(),
                        "azertyuiop^$".to_owned(),
                        "qsdfghjklmù*".to_owned(),
                        "wxcvbn,;:!".to_owned(),
                    ],
                    shifted_rows: vec![
                        "1234567890°+".to_owned(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ],
                },
            ],
            min_keyboard_walk: 4,
            year_min: 1950,
            year_max: 2049,
            substitutions: vec![
                ('@', 'a'),
                ('4', 'a'),
                ('3', 'e'),
                ('1', 'i'),
                ('!', 'i'),
                ('0', 'o'),
                ('$', 's'),
                ('5', 's'),
                ('7', 't'),
            ],
            min_username_len: 3,
        }
    }
}

/// Counts of character classes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CharClasses {
    /// ASCII lower-case letters and other lower-case letters.
    pub lower: u32,
    /// Upper-case letters.
    pub upper: u32,
    /// ASCII digits.
    pub digit: u32,
    /// ASCII punctuation and symbols.
    pub symbol: u32,
    /// Whitespace.
    pub space: u32,
    /// Control characters.
    pub control: u32,
    /// Anything else (non-ASCII letters without case, emoji, undecodable bytes).
    pub other: u32,
}

/// Capitalisation pattern of the letters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasePattern {
    /// No cased letters.
    NoLetters,
    /// All lower case.
    Lower,
    /// All upper case.
    Upper,
    /// First letter upper, the rest lower (`Password1`).
    Capitalised,
    /// Anything else.
    Mixed,
}

/// A run of adjacent keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyboardWalk {
    /// Layout name.
    pub layout: String,
    /// Length of the longest walk, in keys.
    pub length: u32,
}

/// Shape features of a clear-text password. Contains no part of the password itself:
/// only counts, a structure pattern made of class letters, and labels from configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShapeFeatures {
    /// Length in bytes (of the full value).
    pub length_bytes: u32,
    /// Length in characters, when the value is valid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length_chars: Option<u32>,
    /// Whether the value is valid UTF-8.
    pub utf8: bool,
    /// Whether only a prefix was analysed.
    pub analysed_truncated: bool,
    /// Character class counts.
    pub classes: CharClasses,
    /// Number of classes present among lower, upper, digit, symbol, other.
    pub class_count: u8,
    /// Collapsed runs of classes: `A` letters, `D` digits, `S` symbols, `W` whitespace,
    /// `X` other. `Password123!` → `ADS`. At most 16 runs, then `+`.
    pub structure: String,
    /// Capitalisation of the letters.
    pub case_pattern: CasePattern,
    /// Longest keyboard walk, when at least `min_keyboard_walk` keys long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard_walk: Option<KeyboardWalk>,
    /// A four-digit year in the configured range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year: Option<u16>,
    /// Label of a season or month name found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub season: Option<String>,
    /// Whether the (local part of the) user name appears in the password.
    pub contains_username: bool,
    /// Organisation terms found (as configured).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub org_terms: Vec<String>,
    /// Whether a term was found only after substitution folding (`G@ler1es`).
    pub substituted: bool,
    /// Longest run of one repeated character.
    pub max_repeat: u32,
}

const MAX_STRUCTURE_RUNS: usize = 16;

/// A key and its (row, column) on a layout.
type KeyPosition = (char, (i32, i32));

/// Compiled [`ShapeConfig`].
#[derive(Clone, Debug)]
pub struct ShapeAnalyzer {
    cfg: ShapeConfig,
    org_terms: Vec<(String, String)>,
    seasons: Vec<(String, String)>,
    layouts: Vec<(String, Vec<KeyPosition>)>,
}

impl ShapeAnalyzer {
    /// Compiles a configuration.
    pub fn new(cfg: ShapeConfig) -> Self {
        let org_terms = cfg
            .org_terms
            .iter()
            .filter(|t| !t.trim().is_empty())
            .map(|t| (t.trim().to_lowercase(), t.clone()))
            .collect();
        let seasons = cfg
            .season_terms
            .iter()
            .filter(|t| !t.token.trim().is_empty())
            .map(|t| (t.token.trim().to_lowercase(), t.label.clone()))
            .collect();
        let layouts = cfg
            .keyboard_layouts
            .iter()
            .map(|l| {
                let mut keys = Vec::new();
                for (r, row) in l.rows.iter().enumerate() {
                    let r = i32::try_from(r).unwrap_or(i32::MAX);
                    for (c, ch) in row.chars().enumerate() {
                        keys.push((ch, (r, i32::try_from(c).unwrap_or(i32::MAX))));
                    }
                }
                for (r, row) in l.shifted_rows.iter().enumerate() {
                    let r = i32::try_from(r).unwrap_or(i32::MAX);
                    for (c, ch) in row.chars().enumerate() {
                        keys.push((ch, (r, i32::try_from(c).unwrap_or(i32::MAX))));
                    }
                }
                (l.name.clone(), keys)
            })
            .collect();
        Self {
            cfg,
            org_terms,
            seasons,
            layouts,
        }
    }

    /// The configuration.
    pub fn config(&self) -> &ShapeConfig {
        &self.cfg
    }

    /// Analyses `password`. `username_local` is the canonical local part of the user name.
    pub fn analyse(&self, password: &[u8], username_local: Option<&str>) -> ShapeFeatures {
        let length_bytes = u32::try_from(password.len()).unwrap_or(u32::MAX);
        let full_utf8 = std::str::from_utf8(password).ok();
        let length_chars = full_utf8.map(|s| u32::try_from(s.chars().count()).unwrap_or(u32::MAX));
        let cut = password.len().min(self.cfg.max_analysed_bytes);
        let analysed_truncated = cut < password.len();
        let prefix = password.get(..cut).unwrap_or_default();
        // Lossy decoding of the analysed prefix; undecodable bytes become U+FFFD (class
        // `other`). The buffer is zeroised on drop.
        let text: Zeroizing<String> = Zeroizing::new(String::from_utf8_lossy(prefix).into_owned());
        let chars: Zeroizing<Vec<char>> = Zeroizing::new(text.chars().collect());

        let mut classes = CharClasses::default();
        let mut structure = String::new();
        let mut runs = 0usize;
        let mut last_run: Option<char> = None;
        let mut max_repeat = 0u32;
        let mut repeat = 0u32;
        let mut prev: Option<char> = None;
        for &c in chars.iter() {
            let run = if c.is_alphabetic() {
                if c.is_lowercase() {
                    classes.lower = classes.lower.saturating_add(1);
                } else if c.is_uppercase() {
                    classes.upper = classes.upper.saturating_add(1);
                } else {
                    classes.other = classes.other.saturating_add(1);
                }
                'A'
            } else if c.is_ascii_digit() {
                classes.digit = classes.digit.saturating_add(1);
                'D'
            } else if c.is_whitespace() {
                classes.space = classes.space.saturating_add(1);
                'W'
            } else if c.is_control() {
                classes.control = classes.control.saturating_add(1);
                'X'
            } else if c.is_ascii_punctuation() {
                classes.symbol = classes.symbol.saturating_add(1);
                'S'
            } else {
                classes.other = classes.other.saturating_add(1);
                'X'
            };
            if last_run != Some(run) {
                if runs < MAX_STRUCTURE_RUNS {
                    structure.push(run);
                } else if runs == MAX_STRUCTURE_RUNS {
                    structure.push('+');
                }
                runs = runs.saturating_add(1);
                last_run = Some(run);
            }
            repeat = if prev == Some(c) {
                repeat.saturating_add(1)
            } else {
                1
            };
            max_repeat = max_repeat.max(repeat);
            prev = Some(c);
        }
        let class_count = [
            classes.lower,
            classes.upper,
            classes.digit,
            classes.symbol,
            classes.other,
        ]
        .iter()
        .filter(|&&n| n > 0)
        .count();

        let case_pattern = case_pattern(&chars);
        let keyboard_walk = self.keyboard_walk(&chars);
        let year = self.year(&chars);

        let lower: Zeroizing<String> = Zeroizing::new(text.to_lowercase());
        let folded: Zeroizing<String> = Zeroizing::new(
            lower
                .chars()
                .map(|c| {
                    self.cfg
                        .substitutions
                        .iter()
                        .find(|(from, _)| *from == c)
                        .map_or(c, |(_, to)| *to)
                })
                .collect(),
        );
        let mut substituted = false;
        let mut find = |token: &str| -> bool {
            // Short tokens (`ete`, `juin`) must stand alone between non-letters, or they
            // would match inside ordinary words (`delete`).
            let boundary = token.chars().count() <= SHORT_TOKEN_CHARS;
            if contains_term(&lower, token, boundary) {
                true
            } else if contains_term(&folded, token, boundary) {
                substituted = true;
                true
            } else {
                false
            }
        };
        let season = self
            .seasons
            .iter()
            .find(|(tok, _)| find(tok))
            .map(|(_, label)| label.clone());
        let org_terms: Vec<String> = self
            .org_terms
            .iter()
            .filter(|(tok, _)| find(tok))
            .map(|(_, original)| original.clone())
            .collect();
        let contains_username = username_local
            .map(|u| u.trim().to_lowercase())
            .filter(|u| u.chars().count() >= self.cfg.min_username_len.max(1))
            .is_some_and(|u| find(&u));

        ShapeFeatures {
            length_bytes,
            length_chars,
            utf8: full_utf8.is_some(),
            analysed_truncated,
            classes,
            class_count: u8::try_from(class_count).unwrap_or(u8::MAX),
            structure,
            case_pattern,
            keyboard_walk,
            year,
            season,
            contains_username,
            org_terms,
            substituted,
            max_repeat,
        }
    }

    fn keyboard_walk(&self, chars: &[char]) -> Option<KeyboardWalk> {
        let mut best: Option<(usize, &str)> = None;
        for (name, keys) in &self.layouts {
            let pos = |c: char| -> Option<(i32, i32)> {
                let lc = c.to_lowercase().next().unwrap_or(c);
                keys.iter()
                    .find(|(k, _)| *k == c || *k == lc)
                    .map(|(_, p)| *p)
            };
            let mut run = 0usize;
            let mut prev: Option<(i32, i32)> = None;
            for &c in chars {
                let p = pos(c);
                run = match (prev, p) {
                    (Some(a), Some(b)) if adjacent(a, b) => run.saturating_add(1),
                    (_, Some(_)) => 1,
                    _ => 0,
                };
                prev = p;
                if run >= self.cfg.min_keyboard_walk.max(2) && best.is_none_or(|(len, _)| run > len)
                {
                    best = Some((run, name));
                }
            }
        }
        best.map(|(len, name)| KeyboardWalk {
            layout: name.to_owned(),
            length: u32::try_from(len).unwrap_or(u32::MAX),
        })
    }

    fn year(&self, chars: &[char]) -> Option<u16> {
        let mut i = 0usize;
        while i < chars.len() {
            if chars.get(i).is_some_and(char::is_ascii_digit) {
                let start = i;
                while chars.get(i).is_some_and(char::is_ascii_digit) {
                    i = i.saturating_add(1);
                }
                if i.saturating_sub(start) == 4 {
                    let mut v: u16 = 0;
                    for c in chars.get(start..i).unwrap_or_default() {
                        let d = u16::try_from(c.to_digit(10).unwrap_or(0)).unwrap_or(0);
                        v = v.saturating_mul(10).saturating_add(d);
                    }
                    if (self.cfg.year_min..=self.cfg.year_max).contains(&v) {
                        return Some(v);
                    }
                }
            } else {
                i = i.saturating_add(1);
            }
        }
        None
    }
}

/// Tokens of at most this many characters match only at letter boundaries.
const SHORT_TOKEN_CHARS: usize = 4;

/// Whether `hay` contains `token`; with `boundary`, only occurrences not preceded or
/// followed by a letter count.
fn contains_term(hay: &str, token: &str, boundary: bool) -> bool {
    if token.is_empty() {
        return false;
    }
    if !boundary {
        return hay.contains(token);
    }
    hay.match_indices(token).any(|(i, m)| {
        let before = hay.get(..i).and_then(|h| h.chars().next_back());
        let after = hay
            .get(i.saturating_add(m.len())..)
            .and_then(|h| h.chars().next());
        !before.is_some_and(char::is_alphabetic) && !after.is_some_and(char::is_alphabetic)
    })
}

/// Two key positions are adjacent on a staggered keyboard: same row and neighbouring
/// columns, or a neighbouring row at the same column or the column that the stagger places
/// next to it.
fn adjacent(a: (i32, i32), b: (i32, i32)) -> bool {
    let dr = b.0.saturating_sub(a.0);
    let dc = b.1.saturating_sub(a.1);
    match dr {
        0 => dc == 1 || dc == -1,
        1 => dc == 0 || dc == -1,
        -1 => dc == 0 || dc == 1,
        _ => false,
    }
}

fn case_pattern(chars: &[char]) -> CasePattern {
    let cased: Vec<bool> = chars
        .iter()
        .filter(|c| c.is_lowercase() || c.is_uppercase())
        .map(|c| c.is_uppercase())
        .collect();
    match cased.split_first() {
        None => CasePattern::NoLetters,
        Some(_) if cased.iter().all(|u| !u) => CasePattern::Lower,
        Some(_) if cased.iter().all(|u| *u) => CasePattern::Upper,
        Some((true, rest)) if rest.iter().all(|u| !u) => CasePattern::Capitalised,
        Some(_) => CasePattern::Mixed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyse(p: &str, user: Option<&str>) -> ShapeFeatures {
        let cfg = ShapeConfig {
            org_terms: vec!["Galaxie".into()],
            ..ShapeConfig::default()
        };
        ShapeAnalyzer::new(cfg).analyse(p.as_bytes(), user)
    }

    #[test]
    fn word_digits_symbol() {
        let f = analyse("Password123!", None);
        assert_eq!(f.structure, "ADS");
        assert_eq!(f.case_pattern, CasePattern::Capitalised);
        assert_eq!(f.classes.digit, 3);
        assert_eq!(f.classes.symbol, 1);
        assert_eq!(f.class_count, 4);
        assert_eq!(f.length_bytes, 12);
    }

    #[test]
    fn season_year_and_org_terms() {
        let f = analyse("Hiver2026", None);
        assert_eq!(f.season.as_deref(), Some("winter"));
        assert_eq!(f.year, Some(2026));
        let g = analyse("G@l4xie!", None);
        assert_eq!(g.org_terms, vec!["Galaxie".to_owned()]);
        assert!(g.substituted);
        assert_eq!(analyse("12345", None).year, None);
        assert_eq!(analyse("Ete2024!", None).season.as_deref(), Some("summer"));
        assert_eq!(analyse("delete99", None).season, None);
    }

    #[test]
    fn keyboard_walks() {
        let f = analyse("qwerty", None);
        assert_eq!(f.keyboard_walk.map(|w| w.length), Some(6));
        let v = analyse("1qaz2wsx", None);
        assert!(v.keyboard_walk.is_some_and(|w| w.length >= 4));
        let a = analyse("azerty", None);
        assert!(a.keyboard_walk.is_some_and(|w| w.length == 6));
        assert!(analyse("Xb9!", None).keyboard_walk.is_none());
    }

    #[test]
    fn username_containment() {
        assert!(analyse("jdoe2026", Some("jdoe")).contains_username);
        assert!(!analyse("jdoe2026", Some("jd")).contains_username);
        assert!(!analyse("secret", Some("jdoe")).contains_username);
    }

    #[test]
    fn non_utf8_and_long_inputs() {
        let cfg = ShapeConfig::default();
        let a = ShapeAnalyzer::new(cfg);
        let f = a.analyse(&[0xff, 0xfe, b'a', b'1'], None);
        assert!(!f.utf8);
        assert_eq!(f.length_chars, None);
        let long = vec![b'a'; 10_000];
        let g = a.analyse(&long, Some("aaa"));
        assert!(g.analysed_truncated);
        assert_eq!(g.length_bytes, 10_000);
        assert_eq!(g.max_repeat, 256);
    }
}
