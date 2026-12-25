//! Command-line parsing under the persona's tolerance rules. Works on raw bytes; never panics.

use crate::address;
use crate::persona::{EnvelopeSyntax, SyntaxRules};
use crate::sink::MailParam;

/// Longest verb accepted.
const MAX_VERB: usize = 32;
/// Most ESMTP parameters on one command.
const MAX_PARAMS: usize = 16;

/// A command line split into verb and arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerbParse<'a> {
    /// Nothing but whitespace.
    Empty,
    /// A verb (upper case) and the bytes after the single separating space.
    Verb { verb: String, args: &'a [u8] },
    /// Not a command under the persona's rules; `label` is for telemetry.
    Invalid { label: String },
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Trims spaces and tabs at both ends.
pub(crate) fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if is_ws(*first) {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if is_ws(*last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn label_of(s: &[u8]) -> String {
    let end = s
        .iter()
        .position(|b| is_ws(*b))
        .unwrap_or(s.len())
        .min(MAX_VERB);
    String::from_utf8_lossy(s.get(..end).unwrap_or(&[])).to_ascii_uppercase()
}

/// Splits a command line.
pub(crate) fn split_verb<'a>(line: &'a [u8], rules: &SyntaxRules) -> VerbParse<'a> {
    let mut s = line;
    if trim_ws(s).is_empty() {
        return VerbParse::Empty;
    }
    if s.first().is_some_and(|b| is_ws(*b)) {
        if !rules.allow_leading_whitespace {
            return VerbParse::Invalid {
                label: label_of(trim_ws(s)),
            };
        }
        while let [first, rest @ ..] = s {
            if is_ws(*first) {
                s = rest;
            } else {
                break;
            }
        }
    }
    if rules.allow_trailing_whitespace {
        while let [rest @ .., last] = s {
            if is_ws(*last) {
                s = rest;
            } else {
                break;
            }
        }
    }
    let verb_end = s
        .iter()
        .position(|&b| b == b' ' || (rules.tab_separates && b == b'\t'))
        .unwrap_or(s.len());
    let (verb_raw, rest) = s.split_at(verb_end);
    let args = rest.get(1..).unwrap_or(&[]);
    let valid = !verb_raw.is_empty()
        && verb_raw.len() <= MAX_VERB
        && verb_raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
    if !valid {
        return VerbParse::Invalid {
            label: label_of(verb_raw),
        };
    }
    if !rules.verbs_case_insensitive && verb_raw.iter().any(u8::is_ascii_lowercase) {
        return VerbParse::Invalid {
            label: label_of(verb_raw),
        };
    }
    VerbParse::Verb {
        verb: String::from_utf8_lossy(verb_raw).to_ascii_uppercase(),
        args,
    }
}

/// A parsed MAIL FROM or RCPT TO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathArgs {
    /// Address without brackets and without a source route.
    pub address: String,
    /// The address contains non-ASCII characters.
    pub non_ascii: bool,
    /// Its domain does (`EnvelopeSyntax::Tokens`): only `SMTPUTF8` allows that.
    pub domain_non_ascii: bool,
    /// ESMTP parameters (keyword upper case).
    pub params: Vec<MailParam>,
    /// The parameters as sent, in the same order (for `{param}`).
    pub raw_params: Vec<String>,
}

/// Why a MAIL or RCPT argument was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathError {
    /// The keyword (`FROM:`, `TO:`) or the path is missing.
    Command,
    /// The path is there but is not a valid address.
    Address,
    /// The parameters after the path cannot be split.
    Params,
}

/// Parses `FROM:<path> params` or `TO:<path> params`.
///
/// `keyword` is `FROM:` or `TO:`; `null_ok` allows the null path `<>`; `max_path` bounds the
/// path length.
pub(crate) fn parse_path(
    args: &[u8],
    keyword: &[u8],
    rules: &SyntaxRules,
    null_ok: bool,
    max_path: usize,
) -> Result<PathArgs, PathError> {
    let kw = args.get(..keyword.len()).ok_or(PathError::Command)?;
    if !kw.eq_ignore_ascii_case(keyword) {
        return Err(PathError::Command);
    }
    let mut rest = args.get(keyword.len()..).unwrap_or(&[]);
    if rest.first().is_some_and(|b| is_ws(*b)) {
        if !rules.allow_space_after_colon {
            return Err(PathError::Command);
        }
        while let [first, r @ ..] = rest {
            if is_ws(*first) {
                rest = r;
            } else {
                break;
            }
        }
    }
    if trim_ws(rest).is_empty() {
        return Err(PathError::Command);
    }
    if rules.envelope == EnvelopeSyntax::Tokens {
        return parse_tokens_path(rest, rules, null_ok, max_path);
    }
    let (path, after) = if rest.first() == Some(&b'<') {
        let mut inner = rest.get(1..).unwrap_or(&[]);
        let mut depth = 1usize;
        while rules.nested_brackets && depth < 8 && inner.first() == Some(&b'<') {
            inner = inner.get(1..).unwrap_or(&[]);
            depth += 1;
        }
        let close = find_closing_bracket(inner).ok_or(PathError::Address)?;
        let (p, a) = inner.split_at(close);
        let mut a = a.get(1..).unwrap_or(&[]);
        for _ in 1..depth {
            a = a.strip_prefix(b">").ok_or(PathError::Address)?;
        }
        (p, a)
    } else if rules.allow_missing_brackets {
        let end = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
        rest.split_at(end)
    } else {
        return Err(PathError::Address);
    };
    if path.len() > max_path {
        return Err(PathError::Address);
    }
    let path = std::str::from_utf8(path).map_err(|_| PathError::Address)?;
    let address = strip_source_route(path);
    validate_address(address, null_ok, rules.allow_bare_local_part)
        .map_err(|()| PathError::Address)?;
    if !after.is_empty() && after.first() != Some(&b' ') {
        return Err(PathError::Address);
    }
    let (params, raw_params) = parse_params(after).map_err(|()| PathError::Params)?;
    Ok(PathArgs {
        address: address.to_owned(),
        non_ascii: !address.is_ascii(),
        domain_non_ascii: false,
        params,
        raw_params,
    })
}

/// A path and its parameters under `EnvelopeSyntax::Tokens`; `rest` starts with the path.
fn parse_tokens_path(
    rest: &[u8],
    rules: &SyntaxRules,
    null_ok: bool,
    max_path: usize,
) -> Result<PathArgs, PathError> {
    if rest.first() != Some(&b'<') && !rules.allow_missing_brackets {
        return Err(PathError::Address);
    }
    let (path, after) = rest
        .split_at_checked(address::word_end(rest))
        .ok_or(PathError::Address)?;
    if path.len() > max_path {
        return Err(PathError::Address);
    }
    let mailbox = address::read_mailbox(path).map_err(|()| PathError::Address)?;
    if (mailbox.address.is_empty() && !null_ok)
        || (rules.refuse_leading_hyphen && mailbox.address.starts_with('-'))
    {
        return Err(PathError::Address);
    }
    if !rules.allow_bare_local_part
        && !mailbox.address.is_empty()
        && !mailbox.address.contains('@')
        && !mailbox.address.eq_ignore_ascii_case("postmaster")
    {
        return Err(PathError::Address);
    }
    let mut params = Vec::new();
    let mut raw_params = Vec::new();
    for word in address::words(after, MAX_PARAMS).ok_or(PathError::Params)? {
        let (keyword, value) = match word.iter().position(|&b| b == b'=') {
            Some(i) => {
                let (k, v) = word.split_at(i);
                (k, Some(v.get(1..).unwrap_or(&[])))
            }
            None => (word, None),
        };
        params.push(MailParam {
            keyword: String::from_utf8_lossy(keyword).to_ascii_uppercase(),
            value: value.map(|v| String::from_utf8_lossy(v).into_owned()),
        });
        raw_params.push(String::from_utf8_lossy(word).into_owned());
    }
    Ok(PathArgs {
        non_ascii: !mailbox.address.is_ascii(),
        domain_non_ascii: mailbox.domain_non_ascii,
        address: mailbox.address,
        params,
        raw_params,
    })
}

fn find_closing_bracket(s: &[u8]) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (i, &b) in s.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'>' if !quoted => return Some(i),
            _ => {}
        }
    }
    None
}

/// Removes an obsolete source route (`@a,@b:user@c` → `user@c`).
pub(crate) fn strip_source_route(path: &str) -> &str {
    if path.starts_with('@')
        && let Some((_, mailbox)) = path.split_once(':')
    {
        return mailbox;
    }
    path
}

fn validate_address(addr: &str, null_ok: bool, bare_local: bool) -> Result<(), ()> {
    if addr.is_empty() {
        return if null_ok { Ok(()) } else { Err(()) };
    }
    if addr.chars().any(|c| c.is_control()) {
        return Err(());
    }
    if addr.eq_ignore_ascii_case("postmaster") {
        return Ok(());
    }
    let Some((local, domain)) = addr.rsplit_once('@') else {
        let quoted = addr.len() >= 2 && addr.starts_with('"') && addr.ends_with('"');
        return if bare_local && (quoted || !addr.contains([' ', '\t'])) {
            Ok(())
        } else {
            Err(())
        };
    };
    if local.is_empty() || domain.is_empty() {
        return Err(());
    }
    let quoted_local = local.len() >= 2 && local.starts_with('"') && local.ends_with('"');
    if !quoted_local && local.contains([' ', '\t']) {
        return Err(());
    }
    if domain.contains([' ', '\t', '@']) {
        return Err(());
    }
    Ok(())
}

/// Parses ` KEY[=VALUE] KEY[=VALUE]…` after the path. Returns the parameters and their
/// tokens as sent.
pub(crate) fn parse_params(s: &[u8]) -> Result<(Vec<MailParam>, Vec<String>), ()> {
    let mut out = Vec::new();
    let mut raw = Vec::new();
    if s.is_empty() {
        return Ok((out, raw));
    }
    if s.first() != Some(&b' ') {
        return Err(());
    }
    for tok in s.split(|&b| b == b' ').filter(|t| !t.is_empty()) {
        if out.len() >= MAX_PARAMS {
            return Err(());
        }
        let (k, v) = match tok.iter().position(|&b| b == b'=') {
            Some(i) => {
                let (k, v) = tok.split_at(i);
                (k, Some(v.get(1..).unwrap_or(&[])))
            }
            None => (tok, None),
        };
        if k.is_empty()
            || !k.first().is_some_and(u8::is_ascii_alphanumeric)
            || !k.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(());
        }
        let value = match v {
            Some(v) => {
                if v.iter().any(|b| *b < 0x21 || *b == b'=' || *b == 0x7f) {
                    return Err(());
                }
                Some(String::from_utf8(v.to_vec()).map_err(|_| ())?)
            }
            None => None,
        };
        out.push(MailParam {
            keyword: String::from_utf8_lossy(k).to_ascii_uppercase(),
            value,
        });
        raw.push(String::from_utf8_lossy(tok).into_owned());
    }
    Ok((out, raw))
}

/// Decodes RFC 3461 xtext (`+HH` escapes). `None` when it is not valid xtext.
pub(crate) fn xtext_decode(s: &str) -> Option<String> {
    xtext_decode_bytes(s).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The bytes of an xtext value; `None` when it is not xtext.
pub(crate) fn xtext_decode_bytes(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'+' {
            let hex = b.get(i + 1..i + 3)?;
            let hs = std::str::from_utf8(hex).ok()?;
            if !hs
                .bytes()
                .all(|x| x.is_ascii_digit() || (b'A'..=b'F').contains(&x))
            {
                return None;
            }
            out.push(u8::from_str_radix(hs, 16).ok()?);
            i += 3;
        } else if (0x21..=0x7e).contains(&c) && c != b'=' {
            out.push(c);
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

/// Parses `BDAT <size> [LAST]`.
pub(crate) fn parse_bdat(args: &[u8]) -> Result<(u64, bool), ()> {
    let s = std::str::from_utf8(trim_ws(args)).map_err(|_| ())?;
    let mut it = s.split(' ').filter(|t| !t.is_empty());
    let size_s = it.next().ok_or(())?;
    if size_s.is_empty() || size_s.len() > 20 || !size_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let size: u64 = size_s.parse().map_err(|_| ())?;
    let last = match it.next() {
        None => false,
        Some(t) if t.eq_ignore_ascii_case("LAST") => true,
        Some(_) => return Err(()),
    };
    if it.next().is_some() {
        return Err(());
    }
    Ok((size, last))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::LineEnding;
    use proptest::prelude::*;

    fn rules() -> SyntaxRules {
        SyntaxRules {
            verbs_case_insensitive: true,
            allow_leading_whitespace: false,
            allow_trailing_whitespace: true,
            allow_space_after_colon: true,
            allow_missing_brackets: false,
            line_ending: LineEnding::CrlfOnly,
            require_helo: true,
            params_require_ehlo: true,
            require_smtputf8_for_non_ascii: true,
            truncate_at_nul: false,
            strip_trailing_cr: false,
            tab_separates: false,
            allow_bare_local_part: false,
            nested_brackets: false,
            envelope: EnvelopeSyntax::Literal,
            refuse_leading_hyphen: false,
            echo_control_bytes: false,
            reject_at_before_domain: false,
        }
    }

    #[test]
    fn splits_verbs() {
        let r = rules();
        assert_eq!(
            split_verb(b"ehlo x ", &r),
            VerbParse::Verb {
                verb: "EHLO".into(),
                args: b"x"
            }
        );
        assert_eq!(split_verb(b"   ", &r), VerbParse::Empty);
        assert!(matches!(
            split_verb(b" HELO x", &r),
            VerbParse::Invalid { .. }
        ));
        assert!(matches!(
            split_verb(b"\xffQ", &r),
            VerbParse::Invalid { .. }
        ));
        let mut strict = rules();
        strict.verbs_case_insensitive = false;
        assert!(matches!(
            split_verb(b"quit", &strict),
            VerbParse::Invalid { .. }
        ));
    }

    #[test]
    fn parses_paths() {
        let r = rules();
        let p = parse_path(
            b"FROM:<a@b.test> SIZE=10 BODY=8BITMIME",
            b"FROM:",
            &r,
            true,
            256,
        )
        .unwrap();
        assert_eq!(p.address, "a@b.test");
        assert_eq!(p.params.len(), 2);
        assert_eq!(p.params[0].value.as_deref(), Some("10"));
        assert_eq!(
            parse_path(b"from: <>", b"FROM:", &r, true, 256)
                .unwrap()
                .address,
            ""
        );
        assert!(parse_path(b"TO:<>", b"TO:", &r, false, 256).is_err());
        assert!(parse_path(b"FROM:a@b", b"FROM:", &r, true, 256).is_err());
        assert_eq!(
            parse_path(b"TO:<@x,@y:u@d>", b"TO:", &r, false, 256)
                .unwrap()
                .address,
            "u@d"
        );
        assert_eq!(
            parse_path(b"TO:<\"a>b\"@d>", b"TO:", &r, false, 256)
                .unwrap()
                .address,
            "\"a>b\"@d"
        );
        assert!(parse_path(b"TO:<postmaster>", b"TO:", &r, false, 256).is_ok());
        assert!(parse_path(b"FROM:<a@b>X", b"FROM:", &r, true, 256).is_err());
    }

    #[test]
    fn parses_bdat() {
        assert_eq!(parse_bdat(b"10 LAST"), Ok((10, true)));
        assert_eq!(parse_bdat(b"0"), Ok((0, false)));
        assert!(parse_bdat(b"-1").is_err());
        assert!(parse_bdat(b"99999999999999999999999").is_err());
        assert!(parse_bdat(b"1 FIRST").is_err());
    }

    proptest! {
        #[test]
        fn parsers_never_panic(input in proptest::collection::vec(any::<u8>(), 0..300)) {
            let r = rules();
            let _ = split_verb(&input, &r);
            let _ = parse_path(&input, b"FROM:", &r, true, 256);
            let _ = parse_path(&input, b"TO:", &r, false, 256);
            if let Ok(t) = std::str::from_utf8(&input) {
                let _ = xtext_decode(t);
            }
            let _ = parse_bdat(&input);
            let _ = parse_params(&input);
        }
    }
}
