//! What in a request can tell one scanner check from another: the canonical form of a
//! target, the letters that make a path distinctive, and the values of a marker.
//!
//! Field names say nothing on their own: a form posts `username=` and `password=` whoever
//! wrote it, so only what stands for a value counts, and a value identifies a template only
//! when few templates send it.

use std::collections::{HashMap, HashSet};

use memchr::memmem;

use crate::templates::{Alt, Tok, push_tok};
use crate::transform::url_decode;

/// In a query `+`, `%20` and a space are one thing.
fn unspace(l: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(l.len());
    let mut i = 0usize;
    while let Some(&b) = l.get(i) {
        if b == b'+' {
            out.push(b' ');
        } else if b == b'%' && l.get(i + 1..i + 3) == Some(b"20") {
            out.push(b' ');
            i += 2;
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

/// The literal bytes of a parameter's name: `None` when the name is not all literal.
fn name_of(param: &[Tok]) -> Option<Vec<u8>> {
    let mut name = Vec::new();
    for t in param {
        let Tok::Lit(l) = t else {
            return None;
        };
        if let Some(eq) = l.iter().position(|b| *b == b'=') {
            name.extend_from_slice(l.get(..eq).unwrap_or_default());
            return Some(name);
        }
        name.extend_from_slice(l);
    }
    Some(name)
}

/// One canonical form of a request target, for shapes and observations alike, so that what
/// a scanner rewrites does not matter. In the query: `+`, `%20` and a space are one, empty
/// parameters are dropped, so is the `=` of an empty value (`?a=&b` is `?a&b`), and
/// parameters that repeat a name stand together, at the place of the first. A `?` with
/// nothing after it is dropped.
pub(crate) fn canonical_target(toks: Vec<Tok>) -> Vec<Tok> {
    let mut path: Vec<Tok> = Vec::new();
    let mut params: Vec<Vec<Tok>> = Vec::new();
    let mut current: Vec<Tok> = Vec::new();
    let mut in_query = false;
    let push_part = |params: &mut Vec<Vec<Tok>>, current: &mut Vec<Tok>| {
        let empty = current
            .iter()
            .all(|t| matches!(t, Tok::Lit(l) if l.is_empty()));
        if !empty {
            params.push(std::mem::take(current));
        }
        current.clear();
    };
    for t in toks {
        match t {
            Tok::Lit(mut l) => {
                if !in_query {
                    let Some(q) = l.iter().position(|b| *b == b'?') else {
                        path.push(Tok::Lit(l));
                        continue;
                    };
                    let query = l.split_off(q + 1);
                    path.push(Tok::Lit(l));
                    l = query;
                    in_query = true;
                }
                for (i, part) in l.split(|b| *b == b'&').enumerate() {
                    if i > 0 {
                        push_part(&mut params, &mut current);
                    }
                    if !part.is_empty() {
                        current.push(Tok::Lit(unspace(part)));
                    }
                }
            }
            Tok::OneOf(alt) if in_query => {
                let items = alt.items().iter().map(|i| unspace(i)).collect();
                current.push(Alt::new(items).map_or(Tok::Wild, Tok::OneOf));
            }
            other if in_query => current.push(other),
            other => path.push(other),
        }
    }
    push_part(&mut params, &mut current);

    // `name=` is sent as `name`; a `=` inside a value (base64 padding) stays.
    for p in &mut params {
        let signs: usize = p
            .iter()
            .map(|t| match t {
                Tok::Lit(l) => l.iter().filter(|b| **b == b'=').count(),
                _ => 0,
            })
            .sum();
        if signs == 1
            && let Some(Tok::Lit(l)) = p.last_mut()
            && l.last() == Some(&b'=')
        {
            l.pop();
        }
    }
    // `=` alone leaves nothing.
    params.retain(|p| !p.iter().all(|t| matches!(t, Tok::Lit(l) if l.is_empty())));
    // A `?` with nothing behind it is not sent.
    if in_query
        && params.is_empty()
        && let Some(Tok::Lit(l)) = path.last_mut()
    {
        l.pop();
        if l.is_empty() {
            path.pop();
        }
    }
    // Stable grouping by name; a name that is not all literal stays where it is.
    let mut groups: Vec<Vec<Vec<Tok>>> = Vec::new();
    let mut by_name: HashMap<Vec<u8>, usize> = HashMap::new();
    for p in params {
        let name = name_of(&p);
        match name.as_ref().and_then(|n| by_name.get(n)) {
            Some(&g) => {
                if let Some(group) = groups.get_mut(g) {
                    group.push(p);
                }
            }
            None => {
                if let Some(n) = name {
                    by_name.insert(n, groups.len());
                }
                groups.push(vec![p]);
            }
        }
    }

    let mut out: Vec<Vec<Tok>> = vec![Vec::new()];
    for t in &path {
        push_tok(&mut out, t);
    }
    for (i, p) in groups.into_iter().flatten().enumerate() {
        if i > 0 {
            push_tok(&mut out, &Tok::Lit(b"&".to_vec()));
        }
        for t in &p {
            push_tok(&mut out, t);
        }
    }
    out.pop().unwrap_or_default()
}

/// [`canonical_target`] of the bytes of a request.
pub(crate) fn canonical_bytes(target: &[u8]) -> Vec<u8> {
    canonical_target(vec![Tok::Lit(target.to_vec())])
        .into_iter()
        .filter_map(|t| match t {
            Tok::Lit(l) => Some(l),
            Tok::Wild | Tok::Base | Tok::OneOf(_) => None,
        })
        .flatten()
        .collect()
}

/// The byte of a literal at `i` as a server may read it, and the bytes written for it: a
/// `%XX` escape stands for its byte, and an escape of `%` is followed on (`%252e` is `.`).
pub(crate) fn read_byte(l: &[u8], i: usize) -> Option<(u8, usize)> {
    let hex = |at: usize| l.get(at).and_then(|&b| char::from(b).to_digit(16));
    let mut byte = *l.get(i)?;
    let mut taken = 1usize;
    // The digits of the escape of a followed `%` come right after it.
    while byte == b'%' {
        let at = i.saturating_add(taken);
        let (Some(high), Some(low)) = (hex(at), hex(at.saturating_add(1))) else {
            break;
        };
        byte = u8::try_from(high * 16 + low).unwrap_or(b'%');
        taken = taken.saturating_add(2);
    }
    Some((byte, taken))
}

/// `l` with every escape read ([`read_byte`]).
pub(crate) fn read_all(l: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(l.len());
    let mut i = 0usize;
    while let Some((byte, taken)) = read_byte(l, i) {
        out.push(byte);
        i = i.saturating_add(taken);
    }
    out
}

/// Letters and digits of `l`, percent-decoded.
pub(crate) fn alnum(l: &[u8]) -> usize {
    let (mut i, mut count) = (0usize, 0usize);
    while let Some((byte, taken)) = read_byte(l, i) {
        count += usize::from(byte.is_ascii_alphanumeric());
        i = i.saturating_add(taken);
    }
    count
}

/// The templates that send each word, to tell how many send a whole request's words.
#[derive(Default)]
pub(crate) struct Postings(HashMap<Vec<u8>, Vec<u32>>);

impl Postings {
    /// Templates are added in ascending order.
    pub(crate) fn add(&mut self, word: Vec<u8>, template: u32) {
        let list = self.0.entry(word).or_default();
        if list.last() != Some(&template) {
            list.push(template);
        }
    }

    /// Whether more than `max` templates send all of `words` (none, when there is no word).
    pub(crate) fn shared_by_more_than(&self, words: &HashSet<Vec<u8>>, max: usize) -> bool {
        let mut lists: Vec<&[u32]> = words
            .iter()
            .map(|w| self.0.get(w).map_or(&[][..], Vec::as_slice))
            .collect();
        lists.sort_by_key(|l| l.len());
        let Some((first, rest)) = lists.split_first() else {
            return true;
        };
        first
            .iter()
            .filter(|t| rest.iter().all(|l| l.binary_search(t).is_ok()))
            .nth(max)
            .is_some()
    }
}

/// Letters and digits that every target of a canonical shape has in its path and in its
/// query values, percent-decoded: an escaped dot or slash counts nothing. Parameter names do
/// not count: any form or API may use them.
pub(crate) fn distinctive_alnum(toks: &[Tok]) -> usize {
    let (mut count, mut name, mut in_query, mut naming) = (0usize, 0usize, false, false);
    for t in toks {
        match t {
            Tok::Lit(l) => {
                let mut i = 0usize;
                while let Some((b, taken)) = read_byte(l, i) {
                    i = i.saturating_add(taken);
                    if taken > 1 {
                        // What is escaped is a byte of a value, never structure.
                        let one = usize::from(b.is_ascii_alphanumeric());
                        if naming {
                            name += one;
                        } else {
                            count += one;
                        }
                    } else if !in_query {
                        in_query = b == b'?';
                        naming = in_query;
                        count += usize::from(b.is_ascii_alphanumeric());
                    } else if b == b'&' {
                        // A parameter without `=` is a value of its own.
                        count += if naming { name } else { 0 };
                        (name, naming) = (0, true);
                    } else if b == b'=' && naming {
                        (name, naming) = (0, false);
                    } else if naming {
                        name += usize::from(b.is_ascii_alphanumeric());
                    } else {
                        count += usize::from(b.is_ascii_alphanumeric());
                    }
                }
            }
            Tok::OneOf(alt) => {
                let least = alt.items().iter().map(|i| alnum(i)).min().unwrap_or(0);
                if naming {
                    name += least;
                } else {
                    count += least;
                }
            }
            Tok::Wild | Tok::Base => {}
        }
    }
    count + if naming { name } else { 0 }
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') || !b.is_ascii()
}

/// Bracketed parts (`a[b][c]=`) looked through after a word, and the bytes of each.
const MAX_BRACKETS: usize = 8;
const MAX_BRACKET_LEN: usize = 64;

/// Whether the word `start..end` of `data` names a field: of a form, query, cookie, JSON
/// object, header or XML element.
fn is_name(data: &[u8], start: usize, end: usize) -> bool {
    let before = data.get(..start).unwrap_or_default();
    if matches!(before, [.., b'<'] | [.., b'<', b'/'] | [.., b'<', b'?']) {
        return true;
    }
    let mut rest = data.get(end..).unwrap_or_default();
    // `user[password]=`: the whole of it is the name, the words before the brackets too.
    for _ in 0..MAX_BRACKETS {
        let Some(inner) = rest.strip_prefix(b"[") else {
            break;
        };
        let Some(close) = inner.iter().take(MAX_BRACKET_LEN).position(|b| *b == b']') else {
            break;
        };
        rest = inner.get(close + 1..).unwrap_or_default();
    }
    let mut after = rest
        .iter()
        .skip_while(|b| matches!(b, b'"' | b'\'' | b' ' | b'\\' | b']'));
    match after.next() {
        Some(b':') => true,
        // `=` ends a name, not base64 padding, which follows a space or another `=`.
        Some(b'=') => after.next() != Some(&b'=') && !matches!(before.last(), Some(b' ')),
        _ => false,
    }
}

/// Which ends of a literal touch a part of the request that is not known (a wildcard): a word
/// there is only a piece of the word that is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Open {
    pub(crate) start: bool,
    pub(crate) end: bool,
}

/// The words of a percent-decoded literal in order, lower-cased, and whether each names a
/// field. Words cut off at an open end are left out.
fn scan(literal: &[u8], open: Open) -> Vec<(Vec<u8>, bool)> {
    let data = url_decode(literal, usize::MAX);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if !data.get(i).copied().is_some_and(word_byte) {
            i += 1;
            continue;
        }
        let start = i;
        while data.get(i).copied().is_some_and(word_byte) {
            i += 1;
        }
        let word = data.get(start..i).unwrap_or_default();
        let cut = (open.start && start == 0) || (open.end && i == data.len());
        if alnum(word) > 0 && !cut {
            out.push((word.to_ascii_lowercase(), is_name(&data, start, i)));
        }
    }
    out
}

/// The values in a literal, percent-decoded and lower-cased: its whole words, without the
/// names.
pub(crate) fn value_words(literal: &[u8], open: Open) -> HashSet<Vec<u8>> {
    scan(literal, open)
        .into_iter()
        .filter_map(|(w, name)| (!name).then_some(w))
        .collect()
}

/// Every word of a literal, names included, percent-decoded and lower-cased.
pub(crate) fn all_words(literal: &[u8]) -> HashSet<Vec<u8>> {
    scan(literal, Open::default())
        .into_iter()
        .map(|(w, _)| w)
        .collect()
}

/// Whether a field (or placeholder) of this name holds a password or a like secret: one of
/// the parts of the name is one of `fields`, or the name holds one of five letters or more
/// (or `pwd`) anywhere.
pub(crate) fn is_credential(name: &[u8], fields: &[String]) -> bool {
    let name = name.to_ascii_lowercase();
    fields.iter().any(|f| {
        let f = f.as_bytes();
        name.split(|b| !b.is_ascii_alphanumeric()).any(|p| p == f)
            || ((f.len() >= 5 || f == b"pwd") && memmem::find(&name, f).is_some())
    })
}

/// Whether a request template (a body, a query or a header value, as written) sends a
/// password: it has a field of that name, or a placeholder of that name.
pub(crate) fn sends_credential(text: &str, fields: &[String]) -> bool {
    let placeholder = text.split("{{").skip(1).any(|p| {
        p.split("}}")
            .next()
            .unwrap_or_default()
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| is_credential(w.as_bytes(), fields))
    });
    // `name="password"` of a multipart part is a value of `name`, so it is looked for apart.
    let part = text
        .split("name=\"")
        .skip(1)
        .any(|p| is_credential(p.split('"').next().unwrap_or_default().as_bytes(), fields));
    placeholder
        || part
        || scan(text.as_bytes(), Open::default())
            .iter()
            .any(|(w, name)| *name && is_credential(w, fields))
}

/// The words of the values a literal gives to fields that hold a password (`p@ss&w0rd` is
/// two words; a value ends where the next field is named).
pub(crate) fn credential_values(literal: &[u8], open: Open, fields: &[String]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut inside = false;
    for (word, name) in scan(literal, open) {
        if name {
            inside = is_credential(&word, fields);
        } else if inside {
            out.push(word);
        }
    }
    out
}

/// Where a literal stands in a request, which decides what in it marks an exploit: an XML
/// document is full of `<` and `'`, a JSON one of `\`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// The target or a header.
    Line,
    /// A body that is neither XML nor JSON.
    Body,
    Xml,
    Json,
}

impl Place {
    /// The kind of a body, from the way the template writes it.
    pub(crate) fn of_body(body: &str) -> Self {
        let body = body.trim_start();
        if body.starts_with('<') {
            Place::Xml
        } else if (body.starts_with('{') && !body.starts_with("{{")) || body.starts_with('[') {
            Place::Json
        } else {
            Place::Body
        }
    }

    fn ignores(self, mark: &str) -> bool {
        // A body has lines, and an uploaded file has NULs.
        let in_a_body = matches!(mark, "\r" | "\n" | "\0");
        match self {
            Place::Line => false,
            Place::Body => in_a_body,
            Place::Xml => in_a_body || matches!(mark, "<" | "'"),
            Place::Json => in_a_body || mark == "\\",
        }
    }
}

/// Whether a literal holds something that marks an exploit (`marks`, compared without regard
/// to ASCII case, after percent-decoding).
pub(crate) fn has_mark(literal: &[u8], place: Place, marks: &[String]) -> bool {
    let decoded = url_decode(literal, usize::MAX).to_ascii_lowercase();
    marks.iter().any(|m| {
        !m.is_empty()
            && !place.ignores(m)
            && memmem::find(&decoded, m.to_ascii_lowercase().as_bytes()).is_some()
    })
}

/// In how many templates each thing occurs; templates are counted one after the other.
#[derive(Debug, Default)]
pub(crate) struct Seen(HashMap<Vec<u8>, (usize, u32)>);

impl Seen {
    pub(crate) fn add(&mut self, key: Vec<u8>, template: u32) {
        let e = self.0.entry(key).or_insert((0, u32::MAX));
        if e.1 != template {
            *e = (e.0 + 1, template);
        }
    }

    pub(crate) fn templates(&self, key: &[u8]) -> usize {
        self.0.get(key).map_or(0, |e| e.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(t: &str) -> String {
        String::from_utf8(canonical_bytes(t.as_bytes())).unwrap()
    }

    #[test]
    fn targets_have_one_form() {
        // What nuclei 3.11.1 makes of each target is in
        // `tests/fixtures/captured-nuclei-3.11.1-reader`.
        assert_eq!(canonical("/s?b=2&a=1&b=3"), canonical("/s?b=2&b=3&a=1"));
        assert_eq!(canonical("/s?a=&b=1&c="), "/s?a&b=1&c");
        assert_eq!(canonical("/s?&&x=1&&"), "/s?x=1");
        assert_eq!(canonical("/a+b?q=1+2%203"), "/a+b?q=1 2 3");
        assert_eq!(canonical("/s?q=%2b&r=a=b=&s=="), "/s?q=%2b&r=a=b=&s==");
        assert_eq!(canonical("/a=/b?"), "/a=/b");
        assert_eq!(canonical("/x?&&"), "/x");
        assert_eq!(canonical("/x??"), "/x??");
        // Idempotent.
        for t in ["/x?b&a=1&b=2+3&&", "/x?q=a%2520", "?=&=", "a?b?c=d=&e"] {
            assert_eq!(canonical(&canonical(t)), canonical(t), "{t}");
        }
    }

    #[test]
    fn a_wildcard_is_not_moved() {
        let toks = vec![
            Tok::Lit(b"/s?x=".to_vec()),
            Tok::Wild,
            Tok::Lit(b"&y=1&x=2".to_vec()),
        ];
        assert_eq!(
            canonical_target(toks),
            vec![
                Tok::Lit(b"/s?x=".to_vec()),
                Tok::Wild,
                Tok::Lit(b"&x=2&y=1".to_vec())
            ]
        );
        // A name with a wildcard in it groups with nothing.
        let toks = vec![
            Tok::Lit(b"/s?".to_vec()),
            Tok::Wild,
            Tok::Lit(b"=1&z=3&".to_vec()),
            Tok::Wild,
            Tok::Lit(b"=2".to_vec()),
        ];
        assert_eq!(canonical_target(toks.clone()), toks);
    }

    #[test]
    fn names_do_not_make_a_path_distinctive() {
        let n = |t: &str| distinctive_alnum(&canonical_target(vec![Tok::Lit(t.into())]));
        assert_eq!(n("/?username=&password="), "usernamepassword".len());
        assert_eq!(n("/?username=x&password=y"), 2);
        assert_eq!(n("/signin.php"), 9);
        assert_eq!(n("/i?option=com_x&view"), 1 + 4 + 4);
        // An escape is the one byte it stands for, however often it is escaped.
        for t in [
            "/%2e%2e/%2e%2e/etc/passwd",
            "/..%2f..%2F..%252fetc%2fpasswd",
            "/%252e%252e/etc/passwd",
        ] {
            assert_eq!(n(t), "etcpasswd".len(), "{t}");
        }
        assert_eq!(n("/%41bc?x=%64"), 4);
    }

    #[test]
    fn only_values_count() {
        let words = |t: &str| {
            let mut w: Vec<String> = value_words(t.as_bytes(), Open::default())
                .into_iter()
                .map(|w| String::from_utf8_lossy(&w).into_owned())
                .collect();
            w.sort();
            w
        };
        assert_eq!(words("username="), Vec::<String>::new());
        assert_eq!(words("&password="), Vec::<String>::new());
        assert_eq!(words("csrfmiddlewaretoken=&username=Admin"), ["admin"]);
        assert_eq!(words("{\"username\":\"root\",\"password\": "), ["root"]);
        assert_eq!(
            words("<methodName>wp.getUsersBlogs</methodName>"),
            ["wp.getusersblogs"]
        );
        assert_eq!(words("&wp-submit=Log+In&testcookie=1"), ["1", "in", "log"]);
        assert_eq!(words("Basic YWRtaW4="), ["basic", "ywrtaw4"]);
        assert_eq!(words("YWRtaW46eA=="), ["ywrtaw46ea"]);
        assert_eq!(words("%24%7Bjndi%3Aldap%3A%2F%2Fevil%7D"), ["evil"]);
        assert_eq!(words("user%5Bpassword%5D=x1"), ["x1"]);
    }

    #[test]
    fn a_word_cut_by_a_wildcard_is_not_a_word() {
        let open = |start, end| Open { start, end };
        let words = |t: &str, o: Open| {
            let mut w: Vec<String> = value_words(t.as_bytes(), o)
                .into_iter()
                .map(|w| String::from_utf8_lossy(&w).into_owned())
                .collect();
            w.sort();
            w
        };
        assert_eq!(words(".cgi", open(true, false)), Vec::<String>::new());
        assert_eq!(words("/cgi-bin/pre", open(false, true)), ["cgi-bin"]);
        // The words at the two ends may go on; those between slashes are whole.
        assert_eq!(words("/a/.cgi/b", open(true, true)), [".cgi", "a"]);
    }

    #[test]
    fn credentials() {
        let fields: Vec<String> = ["pass", "pw", "pwd", "passw", "secret", "secretkey"]
            .iter()
            .map(|f| (*f).to_owned())
            .collect();
        let has = |t: &str| sends_credential(t, &fields);
        assert!(has("os_username={{a}}&os_password={{b}}"));
        assert!(has("j_username=a&j_password=b"));
        assert!(has("ajax=1&username=a&secretkey=b"));
        assert!(has("log=a&pwd=b"));
        assert!(has("user%5Blogin%5D=a&user%5Bpassword%5D=b"));
        assert!(has("{\"method\":\"user.login\",\"password\":\"x\"}"));
        assert!(has("<string>{{password}}</string>"));
        assert!(has("Content-Disposition: form-data; name=\"passwd\""));
        assert!(!has("action=bypass&passthrough=1&compass=2"));
        assert!(!has("kind=password&q=pass"));
        assert_eq!(
            credential_values(
                b"a=1&kds_password=keydatas.com&t=1",
                Open::default(),
                &fields
            ),
            [b"keydatas.com".to_vec()]
        );
        assert_eq!(
            credential_values(
                b"{\"pwd\":\"Admin@123\",\"u\":\"root\"}",
                Open::default(),
                &fields
            ),
            [b"admin".to_vec(), b"123".to_vec()]
        );
        assert!(credential_values(b"password=&login=in", Open::default(), &fields).is_empty());
    }

    #[test]
    fn marks_depend_on_the_place() {
        let marks: Vec<String> = ["<", "'", "\\", "${", "sleep("]
            .iter()
            .map(|m| (*m).to_owned())
            .collect();
        assert!(has_mark(b"q=%3Cx", Place::Line, &marks));
        assert!(!has_mark(
            b"<?xml version='1.0'?><a>",
            Place::of_body("<?xml"),
            &marks
        ));
        assert!(has_mark(b"<a>${x}</a>", Place::Xml, &marks));
        assert!(!has_mark(
            b"{\"a\":\"\\/\"}",
            Place::of_body("{\"a\":1}"),
            &marks
        ));
        assert!(has_mark(b"1 AND SLEEP(6)", Place::Json, &marks));
        assert_eq!(Place::of_body("{{payload}}"), Place::Body);
    }

    proptest::proptest! {
        /// The form is a fixed point, so a request and a template meet whatever they held.
        #[test]
        fn any_bytes_reach_a_fixed_form(t in proptest::collection::vec(
            proptest::prop_oneof![
                proptest::sample::select(b"?&=+%20 /a1#;".to_vec()),
                proptest::num::u8::ANY,
            ],
            0..64,
        )) {
            let once = canonical_bytes(&t);
            proptest::prop_assert_eq!(canonical_bytes(&once), once.clone());
            proptest::prop_assert!(once.len() <= t.len());
        }
    }
}
