//! Validation of network path names and Windows wildcard matching.

use crate::fs::SmbPath;
use crate::persona::PathLimitsPersona;

/// Why a name was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameError {
    /// Leading separator or similar structural error.
    InvalidParameter,
    /// Empty component or forbidden character.
    NameInvalid,
    /// `.` or `..` component.
    SyntaxBad,
    /// A `.` component with more of the path behind it, or a parent longer than a path may be.
    PathNotFound,
    /// Named alternate data stream (not served), or a stream type that is not data.
    StreamNotFound,
}

/// Largest number of UTF-16 code units in one component.
const MAX_COMPONENT: usize = 255;
/// Largest number of components, when no persona bounds a path's length (see [`within`]).
const MAX_DEPTH: usize = 128;
/// Largest number of components read from any name; no `CREATE` can hold as many.
const MAX_PARTS: usize = 32_768;

/// `parsed`, refused when it is longer than the persona's names may be. With `limits` their
/// bytes bound the depth of a path; without, its components do.
pub(crate) fn within(
    parsed: Result<SmbPath, NameError>,
    limits: Option<PathLimitsPersona>,
) -> Result<SmbPath, NameError> {
    let path = parsed?;
    let Some(limits) = limits else {
        if path.components().len() > MAX_DEPTH {
            return Err(NameError::NameInvalid);
        }
        return Ok(path);
    };
    let Some((leaf, parents)) = path.components().split_last() else {
        return Ok(path);
    };
    // The parent's components and the separators between them.
    let parent = parents
        .iter()
        .fold(parents.len().saturating_sub(1), |n, c| {
            n.saturating_add(c.len())
        });
    if parent > limits.max_parent_bytes as usize {
        return Err(NameError::PathNotFound);
    }
    let name = leaf.split(':').next().unwrap_or(leaf);
    if name.len() > limits.max_name_bytes as usize {
        return Err(NameError::NameInvalid);
    }
    Ok(path)
}

/// Whether `path` names an alternate data stream (its last component is `file:stream`; a
/// colon appears in no other parsed name).
pub(crate) fn names_stream(path: &SmbPath) -> bool {
    path.name().contains(':')
}

/// The file whose stream `path` names; `path` itself when it names none.
pub(crate) fn without_stream(path: &SmbPath) -> SmbPath {
    match path.name().split_once(':') {
        Some((file, _)) => path.parent().join(file),
        None => path.clone(),
    }
}

/// Whether `name` spells out the unnamed data stream (`…::$DATA`).
pub(crate) fn names_unnamed_stream(name: &str) -> bool {
    let last = name.rsplit('\\').next().unwrap_or(name);
    let tail = last.len().checked_sub(7).and_then(|at| last.get(at..));
    tail.is_some_and(|t| t.eq_ignore_ascii_case("::$DATA"))
}

/// The stream `name`, a rename target that starts with a colon, gives the file of `path`.
pub(crate) fn renamed_stream(path: &SmbPath, name: &str) -> Option<SmbPath> {
    let stream = parse_stream(name.strip_prefix(':').map(|_| name)?).ok()??;
    let file = without_stream(path);
    Some(file.parent().join(&format!("{}:{stream}", file.name())))
}

/// The stream part of a last component, from its first colon on: `Ok(None)` for the unnamed
/// data stream, `Ok(Some(name))` for a named one.
fn parse_stream(spec: &str) -> Result<Option<&str>, NameError> {
    let spec = spec.strip_prefix(':').unwrap_or(spec);
    let (name, kind) = match spec.split_once(':') {
        Some((name, kind)) => (name, Some(kind)),
        None => (spec, None),
    };
    if kind.is_some_and(|k| k.contains(':')) {
        return Err(NameError::NameInvalid);
    }
    if kind.is_some_and(|k| !k.eq_ignore_ascii_case("$DATA")) {
        return Err(NameError::StreamNotFound);
    }
    if name.is_empty() {
        // `file::$DATA` is the unnamed stream; `file:` names nothing.
        return match kind {
            Some(_) => Ok(None),
            None => Err(NameError::NameInvalid),
        };
    }
    // A stream name may hold what a file name may not (MS-FSCC 2.1.5.3).
    if name.encode_utf16().count() > MAX_COMPONENT || name.contains(['\0', '\\', '/']) {
        return Err(NameError::NameInvalid);
    }
    Ok(Some(name))
}

/// Parses a `CREATE` name relative to the share root, for a filesystem without alternate data
/// streams.
pub(crate) fn parse_create_name(name: &str) -> Result<SmbPath, NameError> {
    parse_create_name_with(name, false)
}

/// Parses a `CREATE` name relative to the share root; with `streams`, the last component may
/// name a data stream, which stays part of it as `file:stream`.
pub(crate) fn parse_create_name_with(name: &str, streams: bool) -> Result<SmbPath, NameError> {
    if name.is_empty() {
        return Ok(SmbPath::root());
    }
    if name.starts_with('\\') || name.starts_with('/') {
        return Err(NameError::InvalidParameter);
    }
    let parts: Vec<&str> = name.split('\\').collect();
    if parts.len() > MAX_PARTS {
        return Err(NameError::NameInvalid);
    }
    let last = parts.len().saturating_sub(1);
    let mut out = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let mut part = *part;
        let mut stream = None;
        if i == last
            && let Some(idx) = part.find(':')
        {
            let (base, spec) = part.split_at(idx);
            let upper = spec.to_ascii_uppercase();
            if upper == "::$DATA" || upper == ":$DATA" {
                part = base;
            } else if streams {
                stream = parse_stream(spec)?;
                part = base;
                if stream.is_some() && base.is_empty() {
                    return Err(NameError::NameInvalid);
                }
            } else {
                return Err(NameError::StreamNotFound);
            }
        }
        if part.is_empty() {
            // A trailing separator ("dir\") names the directory itself.
            if i == last && i > 0 {
                continue;
            }
            return Err(NameError::NameInvalid);
        }
        if part == "." || part == ".." {
            return Err(NameError::SyntaxBad);
        }
        if part.encode_utf16().count() > MAX_COMPONENT
            || part.chars().any(|c| {
                (c as u32) < 0x20 || matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | ':' | '/')
            })
        {
            return Err(NameError::NameInvalid);
        }
        match stream {
            Some(s) => out.push(format!("{part}:{s}")),
            None => out.push(part.to_owned()),
        }
    }
    Ok(SmbPath::from_components(out))
}

/// [`parse_create_name_with`] as a POSIX server reads a name: `/` separates too, repeated and
/// trailing separators count once, `..` removes the component before it and `.` is refused.
pub(crate) fn resolve_create_name(name: &str, streams: bool) -> Result<SmbPath, NameError> {
    let parts: Vec<&str> = name.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    if parts.len() > MAX_PARTS {
        return Err(NameError::NameInvalid);
    }
    let last = parts.len().saturating_sub(1);
    let mut out: Vec<&str> = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        match *part {
            "." if i == last => return Err(NameError::NameInvalid),
            "." => return Err(NameError::PathNotFound),
            ".." if out.pop().is_none() => return Err(NameError::SyntaxBad),
            ".." => {}
            part => out.push(part),
        }
    }
    if name.starts_with(['\\', '/']) {
        return Err(NameError::InvalidParameter);
    }
    let resolved = out.join("\\");
    match parse_create_name_with(&resolved, streams) {
        // Without streams a colon is one more forbidden character.
        Err(NameError::StreamNotFound) if !streams => Err(NameError::NameInvalid),
        Ok(_) if !streams && resolved.contains(':') => Err(NameError::NameInvalid),
        other => other,
    }
}

/// Most characters of a pattern that may match nothing (`<`, `>`, `"`): no name is longer, so
/// a client that means something by them sends fewer.
const MAX_SOFT: usize = MAX_COMPONENT;

/// A search pattern (MS-FSA 2.1.4.4), prepared once for a whole directory: `*` and `?`, and
/// the forms Windows clients send for `dir *.` or `dir a??`: `<` (anything up to and with the
/// last period), `>` (one character, or none before a period or at the end) and `"` (a period,
/// or nothing at the end). Checked against Samba 4.23.14.
pub(crate) struct Pattern {
    /// Upper case, runs of `*` collapsed.
    chars: Vec<char>,
    /// Characters a name must have at least; `None` when no name matches.
    shortest: Option<usize>,
}

impl Pattern {
    pub(crate) fn new(pattern: &str) -> Self {
        Self::with_star_dot_star(pattern, true)
    }

    /// With `all`, `*.*` matches every name; without it, only names with a period.
    pub(crate) fn with_star_dot_star(pattern: &str, all: bool) -> Self {
        let mut chars: Vec<char> = pattern.chars().flat_map(char::to_uppercase).collect();
        if all && chars == ['*', '.', '*'] {
            chars.truncate(1);
        }
        chars.dedup_by(|a, b| *a == '*' && *b == '*');
        let soft = chars
            .iter()
            .filter(|c| matches!(c, '<' | '>' | '"'))
            .count();
        let stars = chars.iter().filter(|c| **c == '*').count();
        let shortest = (soft <= MAX_SOFT).then(|| chars.len() - soft - stars);
        Pattern { chars, shortest }
    }

    /// Case-insensitive match. A pattern longer than the name costs nothing, any other one
    /// O(len(name)²), whatever the client sent.
    pub(crate) fn matches(&self, name: &str) -> bool {
        if self.chars == ['*'] {
            return true;
        }
        let n: Vec<char> = name.chars().flat_map(char::to_uppercase).collect();
        if self.shortest.is_none_or(|shortest| shortest > n.len()) {
            return false;
        }
        let end = n.len();
        let after_last_dot = n.iter().rposition(|c| *c == '.').map_or(0, |i| i + 1);
        // at[j] = the pattern so far matches name[..j]
        let mut at = vec![false; end + 1];
        at[0] = true;
        for pc in &self.chars {
            let mut next = vec![false; end + 1];
            match pc {
                '*' | '<' => {
                    let mut seen = false;
                    for j in 0..=end {
                        // `<` that starts before the last period stops behind it.
                        if *pc == '<' && j > 0 && j == after_last_dot + 1 {
                            seen = at[after_last_dot];
                        }
                        seen |= at[j];
                        next[j] = seen;
                    }
                }
                '>' | '"' => {
                    for j in 0..=end {
                        let dot = n.get(j) == Some(&'.');
                        if at[j] && (j == end || (dot && *pc == '>')) {
                            next[j] = true;
                            // A period that ends the name is taken with it.
                            next[end] |= j + 1 == end;
                        } else if at[j] && dot == (*pc == '"') {
                            next[j + 1] = true;
                        }
                    }
                }
                _ => {
                    for j in 1..=end {
                        next[j] = at[j - 1] && (*pc == '?' || *pc == n[j - 1]);
                    }
                }
            }
            at = next;
        }
        at[end]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn matches(pattern: &str, name: &str) -> bool {
        Pattern::new(pattern).matches(name)
    }

    #[test]
    fn a_long_pattern_costs_no_more_than_the_name() {
        let p = Pattern::new(&"*".repeat(30_000));
        assert_eq!(p.chars, ['*']);
        assert!(p.matches("a"));
        let p = Pattern::new(&"*a".repeat(15_000));
        assert_eq!(p.shortest, Some(15_000));
        assert!(!p.matches("aaa"));
        assert!(matches("**a**?*", "xay") && !matches("**a**?*", "xa"));
    }

    #[test]
    fn stream_names() {
        let ok = |n: &str| parse_create_name_with(n, true).map(|p| p.to_string());
        assert_eq!(ok("a\\f:s"), Ok("\\a\\f:s".to_owned()));
        assert_eq!(ok("f:s:$data"), Ok("\\f:s".to_owned()));
        assert_eq!(ok("f::$DATA"), Ok("\\f".to_owned()));
        for bad in [
            "f:",
            "f:s:$INDEX_ALLOCATION",
            "f:a:$DATA:x",
            ":s",
            "a:b\\c",
            "f:a/b",
        ] {
            assert!(ok(bad).is_err(), "{bad}");
        }
        let p = parse_create_name_with("d\\f:s", true).unwrap_or_default();
        assert!(names_stream(&p));
        assert!(names_unnamed_stream("d::$data") && !names_unnamed_stream("d:s:$DATA"));
        let to = |n| renamed_stream(&p, n).map(|p| p.to_string());
        assert_eq!(to(":t:$DATA"), Some("\\d\\f:t".to_owned()));
        assert_eq!(to("::$DATA"), None);
        assert_eq!(to("g"), None);
        assert_eq!(without_stream(&p).to_string(), "\\d\\f");
    }

    proptest! {
        /// Whatever the name, a parsed path holds no separator, no dot component, and a colon
        /// only in a last component that names a stream.
        #[test]
        fn parsed_names_are_contained(name in "[a.:\\\\/$DATA*?]{0,40}|.{0,300}", streams: bool) {
            if let Ok(path) = parse_create_name_with(&name, streams) {
                let parts = path.components();
                for (i, part) in parts.iter().enumerate() {
                    prop_assert!(!part.is_empty() && part != "." && part != "..");
                    prop_assert!(!part.contains(['\\', '/']));
                    let last = i + 1 == parts.len();
                    prop_assert!(!part.contains(':') || (streams && last));
                    if let Some((file, stream)) = part.split_once(':') {
                        prop_assert!(!file.is_empty() && !stream.is_empty());
                        prop_assert!(!stream.contains(':') && file != "." && file != "..");
                    }
                }
            }
        }
    }

    #[test]
    fn resolved_names() {
        let ok = |n: &str| resolve_create_name(n, false).map(|p| p.to_string());
        assert_eq!(ok("d\\\\f\\"), Ok("\\d\\f".to_owned()));
        assert_eq!(ok("d/f"), Ok("\\d\\f".to_owned()));
        assert_eq!(ok("d\\..\\f"), Ok("\\f".to_owned()));
        assert_eq!(ok("d\\.."), Ok("\\".to_owned()));
        assert_eq!(ok("."), Err(NameError::NameInvalid));
        assert_eq!(ok(".\\f"), Err(NameError::PathNotFound));
        assert_eq!(ok("..\\f"), Err(NameError::SyntaxBad));
        assert_eq!(ok("\\."), Err(NameError::NameInvalid));
        assert_eq!(ok("\\.."), Err(NameError::SyntaxBad));
        assert_eq!(ok("\\f"), Err(NameError::InvalidParameter));
        assert_eq!(ok("f::$DATA"), Err(NameError::NameInvalid));
        assert_eq!(ok("f:s"), Err(NameError::NameInvalid));
        assert_eq!(
            resolve_create_name("f:s", true).map(|p| p.to_string()),
            Ok("\\f:s".to_owned())
        );
    }

    #[test]
    fn create_names() {
        assert_eq!(parse_create_name(""), Ok(SmbPath::root()));
        assert_eq!(
            parse_create_name("Finance\\Q3.xlsx"),
            Ok(SmbPath::parse("Finance\\Q3.xlsx"))
        );
        assert_eq!(
            parse_create_name("a.txt::$DATA"),
            Ok(SmbPath::parse("a.txt"))
        );
        assert_eq!(parse_create_name("dir\\"), Ok(SmbPath::parse("dir")));
        assert_eq!(parse_create_name("\\a"), Err(NameError::InvalidParameter));
        assert_eq!(parse_create_name("a\\..\\b"), Err(NameError::SyntaxBad));
        assert_eq!(parse_create_name("a\\\\b"), Err(NameError::NameInvalid));
        assert_eq!(parse_create_name("a*b"), Err(NameError::NameInvalid));
        assert_eq!(
            parse_create_name("a.txt:evil"),
            Err(NameError::StreamNotFound)
        );
        assert_eq!(parse_create_name("a/b"), Err(NameError::NameInvalid));
    }

    #[test]
    fn wildcards() {
        assert!(matches("*", "anything"));
        assert!(matches("*.*", "noext"));
        assert!(matches("*.TXT", "notes.txt"));
        assert!(!matches("*.txt", "notes.doc"));
        assert!(matches("n?tes.*", "Notes.docx"));
        assert!(matches("budget", "BUDGET"));
        assert!(!matches("budget", "budget2"));
        assert!(matches("<.xlsx", "q3.xlsx"));
        // What Samba 4.23.14 lists for these patterns (its 8.3 names left aside).
        let names = [
            "a",
            "ab",
            "abc.txt",
            "a.b.c",
            "noext",
            "UPPER.TXT",
            "x.tx",
            "b[1].txt",
        ];
        for (pattern, listed) in [
            ("<", "a ab noext"),
            ("<.txt", "abc.txt UPPER.TXT b[1].txt"),
            (">", "a"),
            (">>", "a ab"),
            (">>>", "a ab"),
            ("\"", ""),
            ("a\"b*", "a.b.c"),
            ("a<c", "a.b.c"),
            ("*\"txt", "abc.txt UPPER.TXT b[1].txt"),
            ("x>>>", ""),
            ("*.", ""),
            ("???", ""),
        ] {
            assert_eq!(
                matches(pattern, "."),
                [">", ">>", ">>>", "<", "\"", "*."].contains(&pattern)
            );
            let found: Vec<_> = names.into_iter().filter(|n| matches(pattern, n)).collect();
            assert_eq!(found.join(" "), listed, "{pattern}");
        }
        assert!(!matches(&">".repeat(MAX_SOFT + 1), "a"));
        assert!(!matches("", "x"));
        // Pathological pattern stays polynomial.
        let p = "*a".repeat(100);
        assert!(!matches(&p, &"a".repeat(99)));
    }
}
