//! Validation of network path names and Windows wildcard matching.

use crate::fs::SmbPath;

/// Why a name was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameError {
    /// Leading separator or similar structural error.
    InvalidParameter,
    /// Empty component or forbidden character.
    NameInvalid,
    /// `.` or `..` component.
    SyntaxBad,
    /// Named alternate data stream (not served).
    StreamNotFound,
}

/// Largest number of UTF-16 code units in one component.
const MAX_COMPONENT: usize = 255;
/// Largest number of components.
const MAX_DEPTH: usize = 128;

/// Parses a `CREATE` name relative to the share root.
pub(crate) fn parse_create_name(name: &str) -> Result<SmbPath, NameError> {
    if name.is_empty() {
        return Ok(SmbPath::root());
    }
    if name.starts_with('\\') || name.starts_with('/') {
        return Err(NameError::InvalidParameter);
    }
    let parts: Vec<&str> = name.split('\\').collect();
    if parts.len() > MAX_DEPTH {
        return Err(NameError::NameInvalid);
    }
    let last = parts.len().saturating_sub(1);
    let mut out = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let mut part = *part;
        if i == last
            && let Some(idx) = part.find(':')
        {
            let (base, stream) = part.split_at(idx);
            let stream = stream.to_ascii_uppercase();
            if stream == "::$DATA" || stream == ":$DATA" {
                part = base;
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
        out.push(part.to_owned());
    }
    Ok(SmbPath::from_components(out))
}

/// Case-insensitive Windows wildcard match (`*`, `?`, and the DOS forms `<`, `>`, `"` treated
/// as `*`, `?` and `.`). Runs in O(len(pattern) × len(name)).
pub(crate) fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern
        .chars()
        .flat_map(char::to_uppercase)
        .map(|c| match c {
            '<' => '*',
            '>' => '?',
            '"' => '.',
            c => c,
        })
        .collect();
    let n: Vec<char> = name.chars().flat_map(char::to_uppercase).collect();
    if p.len() == 1 && p.first() == Some(&'*') {
        return true;
    }
    if p == ['*', '.', '*'] {
        return true;
    }
    // dp[j] = pattern[..i] matches name[..j]
    let mut dp = vec![false; n.len() + 1];
    dp[0] = true;
    for pc in &p {
        let mut next = vec![false; n.len() + 1];
        if *pc == '*' {
            let mut seen = false;
            for j in 0..=n.len() {
                seen |= dp[j];
                next[j] = seen;
            }
        } else {
            for j in 1..=n.len() {
                next[j] = dp[j - 1] && (*pc == '?' || *pc == n[j - 1]);
            }
        }
        dp = next;
    }
    dp[n.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("*.*", "noext"));
        assert!(wildcard_match("*.TXT", "notes.txt"));
        assert!(!wildcard_match("*.txt", "notes.doc"));
        assert!(wildcard_match("n?tes.*", "Notes.docx"));
        assert!(wildcard_match("budget", "BUDGET"));
        assert!(!wildcard_match("budget", "budget2"));
        assert!(wildcard_match("<.xlsx", "q3.xlsx"));
        assert!(!wildcard_match("", "x"));
        // Pathological pattern stays polynomial.
        let p = "*a".repeat(100);
        assert!(!wildcard_match(&p, &"a".repeat(99)));
    }
}
