//! FETCH rendering: ENVELOPE, BODY/BODYSTRUCTURE and body sections, laid out as in RFC 3501
//! §7.4.2, computed from the tolerant MIME parser.

use std::borrow::Cow;

use super::parser::{Section, SectionText};
use super::wire::{self, StringStyle};
use crate::mime::{self, Address, Part};
use crate::persona::{BodyCase, FieldCase, Rfc2231Mode};

/// Layout choices of one persona.
#[derive(Clone, Debug)]
pub(crate) struct FetchStyle {
    pub case: BodyCase,
    pub field_case: FieldCase,
    /// A name the client quoted is quoted back.
    pub keep_quotes: bool,
    pub strings: StringStyle,
    pub rfc2231: Rfc2231Mode,
    /// Host of an ENVELOPE address without a domain.
    pub missing_host: String,
}

fn cased(s: &str, c: BodyCase) -> String {
    match c {
        BodyCase::Preserve => s.to_owned(),
        BodyCase::Upper => s.to_ascii_uppercase(),
        BodyCase::Lower => s.to_ascii_lowercase(),
    }
}

/// A header value, unfolded and trimmed; `None` when absent.
fn header_value(raw: &[u8], part: &Part, name: &str) -> Option<Vec<u8>> {
    part.field(raw, name).map(mime::unfold)
}

fn address_list(out: &mut Vec<u8>, value: Option<&[u8]>, st: StringStyle, missing_host: &[u8]) {
    let list = value.map(mime::parse_addresses).unwrap_or_default();
    if list.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for a in list.iter().take(mime::MAX_ADDRESSES) {
        out.push(b'(');
        match a {
            Address::Mailbox {
                name,
                route,
                local,
                domain,
            } => {
                wire::nstring(out, name.as_deref(), st);
                out.push(b' ');
                wire::nstring(out, route.as_deref(), st);
                out.push(b' ');
                wire::string(out, local, st);
                out.push(b' ');
                // A NIL host would read as group syntax; a string keeps the address.
                wire::string(out, domain.as_deref().unwrap_or(missing_host), st);
            }
            Address::GroupStart(name) => {
                out.extend_from_slice(b"NIL NIL ");
                wire::string(out, name, st);
                out.extend_from_slice(b" NIL");
            }
            Address::GroupEnd => out.extend_from_slice(b"NIL NIL NIL NIL"),
        }
        out.push(b')');
    }
    out.push(b')');
}

/// The ENVELOPE structure of the message entity `part`.
pub(crate) fn envelope(
    out: &mut Vec<u8>,
    raw: &[u8],
    part: &Part,
    st: StringStyle,
    missing_host: &[u8],
) {
    let date = header_value(raw, part, "Date");
    let subject = header_value(raw, part, "Subject");
    let from = header_value(raw, part, "From");
    let sender = header_value(raw, part, "Sender").or_else(|| from.clone());
    let reply_to = header_value(raw, part, "Reply-To").or_else(|| from.clone());
    let to = header_value(raw, part, "To");
    let cc = header_value(raw, part, "Cc");
    let bcc = header_value(raw, part, "Bcc");
    let in_reply_to = header_value(raw, part, "In-Reply-To");
    let message_id = header_value(raw, part, "Message-ID");
    out.push(b'(');
    wire::nstring(out, date.as_deref(), st);
    out.push(b' ');
    wire::nstring(out, subject.as_deref(), st);
    for a in [&from, &sender, &reply_to, &to, &cc, &bcc] {
        out.push(b' ');
        address_list(out, a.as_deref(), st, missing_host);
    }
    out.push(b' ');
    wire::nstring(out, in_reply_to.as_deref(), st);
    out.push(b' ');
    wire::nstring(out, message_id.as_deref(), st);
    out.push(b')');
}

fn params(out: &mut Vec<u8>, p: &[(String, String)], st: &FetchStyle) {
    let joined;
    let p = match st.rfc2231 {
        Rfc2231Mode::Raw => p,
        mode => {
            joined = mime::rfc2231(p, mode == Rfc2231Mode::Decode);
            &joined[..]
        }
    };
    if p.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (k, v)) in p.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        wire::string(out, cased(k, st.case).as_bytes(), st.strings);
        out.push(b' ');
        wire::string(out, v.as_bytes(), st.strings);
    }
    out.push(b')');
}

fn disposition(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    let Some(v) = part.field(raw, "Content-Disposition") else {
        out.extend_from_slice(b"NIL");
        return;
    };
    let (value, p) = mime::parse_params_value(v);
    if value.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    let t = String::from_utf8_lossy(&value);
    wire::string(out, cased(&t, st.case).as_bytes(), st.strings);
    out.push(b' ');
    params(out, &p, st);
    out.push(b')');
}

fn language(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    let Some(v) = header_value(raw, part, "Content-Language") else {
        out.extend_from_slice(b"NIL");
        return;
    };
    let langs: Vec<&[u8]> = v
        .split(|&b| b == b',')
        .map(crate::sasl::trim_ws)
        .filter(|s| !s.is_empty())
        .take(32)
        .collect();
    match langs.as_slice() {
        [] => out.extend_from_slice(b"NIL"),
        [one] => wire::string(out, one, st.strings),
        many => {
            out.push(b'(');
            for (i, l) in many.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                wire::string(out, l, st.strings);
            }
            out.push(b')');
        }
    }
}

fn extension(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    out.push(b' ');
    disposition(out, raw, part, st);
    out.push(b' ');
    language(out, raw, part, st);
    out.push(b' ');
    let loc = header_value(raw, part, "Content-Location");
    wire::nstring(out, loc.as_deref(), st.strings);
}

/// Text lines of a body: LF count, plus one for an unterminated last line.
fn line_count(body: &[u8]) -> usize {
    let lf = body.iter().filter(|&&b| b == b'\n').count();
    if body.last().is_some_and(|&b| b != b'\n') {
        lf.saturating_add(1)
    } else {
        lf
    }
}

/// BODY (`extended == false`) or BODYSTRUCTURE of `part`.
pub(crate) fn body_structure(
    out: &mut Vec<u8>,
    raw: &[u8],
    part: &Part,
    extended: bool,
    st: &FetchStyle,
) {
    out.push(b'(');
    if part.ctype.is_multipart() && !part.children.is_empty() {
        for c in &part.children {
            body_structure(out, raw, c, extended, st);
        }
        out.push(b' ');
        wire::string(
            out,
            cased(&part.ctype.subtype, st.case).as_bytes(),
            st.strings,
        );
        if extended {
            out.push(b' ');
            params(out, &part.ctype.params, st);
            extension(out, raw, part, st);
        }
        out.push(b')');
        return;
    }
    let body = raw.get(part.body.clone()).unwrap_or(&[]);
    wire::string(
        out,
        cased(&part.ctype.mtype, st.case).as_bytes(),
        st.strings,
    );
    out.push(b' ');
    wire::string(
        out,
        cased(&part.ctype.subtype, st.case).as_bytes(),
        st.strings,
    );
    out.push(b' ');
    params(out, &part.ctype.params, st);
    out.push(b' ');
    let id = header_value(raw, part, "Content-ID");
    wire::nstring(out, id.as_deref(), st.strings);
    out.push(b' ');
    let desc = header_value(raw, part, "Content-Description");
    wire::nstring(out, desc.as_deref(), st.strings);
    out.push(b' ');
    let enc = header_value(raw, part, "Content-Transfer-Encoding")
        .map(|e| String::from_utf8_lossy(&e).into_owned())
        .filter(|e| !e.is_empty());
    let enc = match (enc, st.case) {
        (Some(e), c) => cased(&e, c),
        (None, BodyCase::Lower) => "7bit".to_owned(),
        (None, _) => "7BIT".to_owned(),
    };
    wire::string(out, enc.as_bytes(), st.strings);
    out.extend_from_slice(format!(" {}", body.len()).as_bytes());
    if part.ctype.is_message()
        && let Some(m) = &part.message
    {
        out.push(b' ');
        envelope(out, raw, m, st.strings, st.missing_host.as_bytes());
        out.push(b' ');
        body_structure(out, raw, m, extended, st);
        out.extend_from_slice(format!(" {}", line_count(body)).as_bytes());
    } else if part.ctype.mtype.eq_ignore_ascii_case("text") {
        out.extend_from_slice(format!(" {}", line_count(body)).as_bytes());
    }
    if extended {
        out.push(b' ');
        let md5 = header_value(raw, part, "Content-MD5");
        wire::nstring(out, md5.as_deref(), st.strings);
        extension(out, raw, part, st);
    }
    out.push(b')');
}

/// The parts a message entity's part numbers index.
fn numbered(m: &Part) -> Vec<&Part> {
    if m.ctype.is_multipart() && !m.children.is_empty() {
        m.children.iter().collect()
    } else {
        vec![m]
    }
}

/// Resolves a part path (`1.2.3`) from the top-level message. `None`: no such part.
fn resolve<'p>(top: &'p Part, path: &[u32]) -> Option<&'p Part> {
    let mut parts = numbered(top);
    let mut cur: Option<&Part> = None;
    for (i, &n) in path.iter().enumerate() {
        let idx = usize::try_from(n).ok()?.checked_sub(1)?;
        let p = *parts.get(idx)?;
        cur = Some(p);
        if i + 1 < path.len() {
            parts = if p.ctype.is_multipart() && !p.children.is_empty() {
                p.children.iter().collect()
            } else if p.ctype.is_message() {
                numbered(p.message.as_deref()?)
            } else {
                return None;
            };
        }
    }
    cur
}

fn header_fields(raw: &[u8], m: &Part, not: bool, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in &m.fields {
        let name = raw.get(f.name.clone()).unwrap_or(&[]);
        let hit = fields.iter().any(|w| w.eq_ignore_ascii_case(name));
        if hit != not {
            let line = raw.get(f.line.clone()).unwrap_or(&[]);
            out.extend_from_slice(line);
            if !line.ends_with(b"\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// The bytes of a section; `None` when the part does not exist.
pub(crate) fn section_bytes<'r>(raw: &'r [u8], top: &Part, s: &Section) -> Option<Cow<'r, [u8]>> {
    let slice = |r: std::ops::Range<usize>| Cow::Borrowed(raw.get(r).unwrap_or(&[]));
    // The message entity HEADER/TEXT apply to.
    let (entity, part) = if s.part.is_empty() {
        (Some(top), None)
    } else {
        let p = resolve(top, &s.part)?;
        (
            p.message.as_deref().filter(|_| p.ctype.is_message()),
            Some(p),
        )
    };
    Some(match &s.text {
        None => match part {
            None => Cow::Borrowed(raw),
            Some(p) => slice(p.body.clone()),
        },
        Some(SectionText::Mime) => match part {
            Some(p) => slice(p.header.clone()),
            None => Cow::Borrowed(&[][..]),
        },
        Some(SectionText::Header) => match entity {
            Some(m) => slice(m.header.clone()),
            None => Cow::Borrowed(&[][..]),
        },
        Some(SectionText::Text) => match entity {
            Some(m) => slice(m.body.clone()),
            None => Cow::Borrowed(&[][..]),
        },
        Some(SectionText::HeaderFields { not, fields, .. }) => match entity {
            Some(m) => Cow::Owned(header_fields(raw, m, *not, fields)),
            None => Cow::Borrowed(&[][..]),
        },
    })
}

/// The content of a BINARY section (RFC 3516): `None` when the part does not exist,
/// `Some(None)` when its transfer encoding is not one the engine removes. An empty path is
/// the whole message as stored.
pub(crate) fn binary_bytes<'r>(
    raw: &'r [u8],
    top: &Part,
    path: &[u32],
) -> Option<Option<Cow<'r, [u8]>>> {
    if path.is_empty() {
        return Some(Some(Cow::Borrowed(raw)));
    }
    let p = resolve(top, path)?;
    let body = raw.get(p.body.clone()).unwrap_or(&[]);
    let cte = p
        .field(raw, "Content-Transfer-Encoding")
        .map(|v| {
            let v = crate::mime::unfold(v);
            String::from_utf8_lossy(&v).trim().to_ascii_lowercase()
        })
        .unwrap_or_default();
    Some(match cte.as_str() {
        "" | "7bit" | "8bit" | "binary" => Some(Cow::Borrowed(body)),
        "base64" if !p.ctype.is_multipart() && !p.ctype.is_message() => {
            Some(Cow::Owned(crate::mime::decode_base64(body)))
        }
        "quoted-printable" if !p.ctype.is_multipart() && !p.ctype.is_message() => {
            Some(Cow::Owned(crate::mime::decode_qp(body)))
        }
        _ => None,
    })
}

/// The section as echoed in the response (`1.HEADER.FIELDS (FROM)`).
pub(crate) fn section_name(out: &mut Vec<u8>, s: &Section, st: &FetchStyle) {
    let mut first = true;
    for n in &s.part {
        if !first {
            out.push(b'.');
        }
        first = false;
        out.extend_from_slice(n.to_string().as_bytes());
    }
    let Some(t) = &s.text else { return };
    if !first {
        out.push(b'.');
    }
    match t {
        SectionText::Header => out.extend_from_slice(b"HEADER"),
        SectionText::Text => out.extend_from_slice(b"TEXT"),
        SectionText::Mime => out.extend_from_slice(b"MIME"),
        SectionText::HeaderFields {
            not,
            fields,
            quoted,
        } => {
            out.extend_from_slice(if *not {
                b"HEADER.FIELDS.NOT ("
            } else {
                b"HEADER.FIELDS ("
            });
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                let f = match st.field_case {
                    FieldCase::AsRequested => f.clone(),
                    FieldCase::Upper => f.to_ascii_uppercase(),
                };
                if st.keep_quotes && quoted.get(i) == Some(&true) {
                    out.push(b'"');
                    for &b in &f {
                        if matches!(b, b'"' | b'\\') {
                            out.push(b'\\');
                        }
                        out.push(b);
                    }
                    out.push(b'"');
                } else {
                    wire::astring(out, &f, st.strings);
                }
            }
            out.push(b')');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::MimeLimits;

    const LIM: MimeLimits = MimeLimits {
        depth: 16,
        parts: 256,
    };

    fn style(case: BodyCase) -> FetchStyle {
        FetchStyle {
            case,
            field_case: FieldCase::Upper,
            keep_quotes: false,
            strings: StringStyle {
                max_quoted: 1024,
                allow_8bit: false,
            },
            rfc2231: Rfc2231Mode::Raw,
            missing_host: String::new(),
        }
    }

    fn bs(raw: &[u8], ext: bool, case: BodyCase) -> String {
        let top = mime::parse(raw, LIM);
        let mut out = Vec::new();
        body_structure(&mut out, raw, &top, ext, &style(case));
        String::from_utf8_lossy(&out).into_owned()
    }

    fn sec(raw: &[u8], part: &[u32], text: Option<SectionText>) -> Option<String> {
        let top = mime::parse(raw, LIM);
        section_bytes(
            raw,
            &top,
            &Section {
                part: part.to_vec(),
                text,
            },
        )
        .map(|c| String::from_utf8_lossy(&c).into_owned())
    }

    #[test]
    fn simple_text() {
        let raw = b"Subject: hi\r\n\r\nline one\r\nline two\r\n";
        assert_eq!(
            bs(raw, false, BodyCase::Upper),
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 20 2)"
        );
        assert_eq!(
            bs(raw, true, BodyCase::Preserve),
            "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7BIT\" 20 2 NIL NIL NIL NIL)"
        );
        assert_eq!(
            sec(raw, &[1], None).as_deref(),
            Some("line one\r\nline two\r\n")
        );
        assert_eq!(sec(raw, &[2], None), None);
        assert_eq!(
            sec(raw, &[], Some(SectionText::Header)).as_deref(),
            Some("Subject: hi\r\n\r\n")
        );
    }

    #[test]
    fn multipart_with_attachment_and_nested_message() {
        let raw = b"From: a@b.test\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\npre\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nh=C3=A9\r\n--XX\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--XX\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\nFrom: Inner <i@n.test>\r\n\r\nbody\r\n--XX--\r\n";
        let s = bs(raw, true, BodyCase::Upper);
        assert!(s.starts_with("((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"QUOTED-PRINTABLE\" 7 1 NIL NIL NIL NIL)"), "{s}");
        assert!(s.contains("(\"APPLICATION\" \"PDF\" (\"NAME\" \"r.pdf\") NIL NIL \"BASE64\" 8 NIL (\"ATTACHMENT\" (\"FILENAME\" \"r.pdf\")) NIL NIL)"), "{s}");
        assert!(s.contains("(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 46 (NIL \"inner\" ((\"Inner\" NIL \"i\" \"n.test\"))"), "{s}");
        assert!(
            s.ends_with(" \"MIXED\" (\"BOUNDARY\" \"XX\") NIL NIL NIL)"),
            "{s}"
        );
        assert_eq!(sec(raw, &[2], None).as_deref(), Some("JVBERg=="));
        // The CRLF before a boundary belongs to the delimiter (RFC 2046 §5.1.1).
        assert_eq!(sec(raw, &[3, 1], None).as_deref(), Some("body"));
        assert_eq!(
            sec(raw, &[3], Some(SectionText::Header)).as_deref(),
            Some("Subject: inner\r\nFrom: Inner <i@n.test>\r\n\r\n")
        );
        assert_eq!(
            sec(raw, &[1], Some(SectionText::Header)).as_deref(),
            Some("")
        );
        assert_eq!(
            sec(raw, &[2], Some(SectionText::Mime)).as_deref(),
            Some(
                "Content-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            )
        );
        assert_eq!(
            sec(
                raw,
                &[],
                Some(SectionText::HeaderFields {
                    not: false,
                    fields: vec![b"from".to_vec()],
                    quoted: Vec::new(),
                })
            )
            .as_deref(),
            Some("From: a@b.test\r\n\r\n")
        );
        assert_eq!(sec(raw, &[1, 1], None), None);
    }

    #[test]
    fn envelope_defaults_and_groups() {
        let raw = b"Date: Mon, 2 Mar 2026 10:00:00 +0100\r\nSubject: =?utf-8?Q?r=C3=A9sum=C3=A9?=\r\nFrom: \"Doe, Jane\" <jane@corp.test>\r\nTo: undisclosed-recipients:;\r\nMessage-ID: <1@corp.test>\r\n\r\nx";
        let top = mime::parse(raw, LIM);
        let mut out = Vec::new();
        envelope(&mut out, raw, &top, style(BodyCase::Upper).strings, b"");
        assert_eq!(
            String::from_utf8_lossy(&out),
            "(\"Mon, 2 Mar 2026 10:00:00 +0100\" \"=?utf-8?Q?r=C3=A9sum=C3=A9?=\" ((\"Doe, Jane\" NIL \"jane\" \"corp.test\")) ((\"Doe, Jane\" NIL \"jane\" \"corp.test\")) ((\"Doe, Jane\" NIL \"jane\" \"corp.test\")) ((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL)) NIL NIL NIL \"<1@corp.test>\")"
        );
    }

    #[test]
    fn malformed_messages_do_not_break_structure() {
        for raw in [
            &b""[..],
            b"no header at all",
            b"Content-Type: multipart/mixed\r\n\r\nno boundary",
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nunterminated",
            b"Content-Type: message/rfc822\r\n\r\n",
            b"Content-Type: text/\r\n\r\n",
        ] {
            let s = bs(raw, true, BodyCase::Upper);
            assert!(s.starts_with('(') && s.ends_with(')'), "{s}");
            assert_eq!(s.matches('(').count(), s.matches(')').count(), "{s}");
        }
    }

    #[test]
    fn section_names() {
        let s = Section {
            part: vec![1, 2],
            text: Some(SectionText::HeaderFields {
                not: true,
                fields: vec![b"From".to_vec(), b"X Y".to_vec()],
                quoted: Vec::new(),
            }),
        };
        let mut out = Vec::new();
        section_name(&mut out, &s, &style(BodyCase::Upper));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "1.2.HEADER.FIELDS.NOT (FROM \"X Y\")"
        );
    }
}
