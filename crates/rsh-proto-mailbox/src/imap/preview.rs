//! The `PREVIEW` FETCH item (RFC 8970): a short text of a message body, taken from its first
//! text part with white space collapsed and quoted lines left out.

use std::borrow::Cow;

use crate::mime::Part;

/// Most characters of a preview.
const PREVIEW_CHARS: usize = 200;

/// The preview text of the message `raw` parsed as `top`; empty when it has no text.
pub(crate) fn preview(raw: &[u8], top: &Part) -> String {
    let mut s = Snippet::new();
    s.walk(raw, top);
    s.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Start,
    Text,
    Quoted,
}

struct Snippet {
    out: String,
    left: usize,
    quoted: String,
    quoted_left: usize,
    line: Line,
    space: bool,
}

impl Snippet {
    fn new() -> Self {
        Self {
            out: String::new(),
            left: PREVIEW_CHARS,
            quoted: String::new(),
            // One character less, for the `>` put in front.
            quoted_left: PREVIEW_CHARS - 1,
            line: Line::Start,
            space: false,
        }
    }

    /// Whether anything has been taken: no further part is looked at then.
    fn done(&self) -> bool {
        !self.out.is_empty() || !self.quoted.is_empty()
    }

    fn walk(&mut self, raw: &[u8], part: &Part) {
        if self.done() {
            return;
        }
        if let Some(m) = &part.message {
            self.walk(raw, m);
            return;
        }
        if part.ctype.is_multipart() {
            for c in &part.children {
                self.walk(raw, c);
            }
            return;
        }
        if !part.ctype.mtype.eq_ignore_ascii_case("text")
            && !part.ctype.is("application", "xhtml+xml")
        {
            return;
        }
        let text = decoded(raw, part);
        let html = part.ctype.is("text", "html") || part.ctype.is("application", "xhtml+xml");
        if html {
            self.add(&strip_html(&text));
        } else {
            self.add(&text);
        }
    }

    fn add(&mut self, text: &str) {
        for c in text.chars() {
            if self.left == 0 {
                return;
            }
            if self.line == Line::Start {
                if c == '>' {
                    self.line = Line::Quoted;
                    continue;
                }
                self.line = Line::Text;
            }
            self.put(c);
        }
    }

    fn put(&mut self, c: char) {
        if c == '\0' || c == '\u{feff}' {
            return;
        }
        let quoted = self.line == Line::Quoted;
        let empty = if quoted {
            self.quoted.is_empty()
        } else {
            self.out.is_empty()
        };
        if c.is_ascii_whitespace() || c == '\u{b}' {
            if !empty {
                self.space = true;
            }
            if c == '\n' {
                self.line = Line::Start;
            }
            return;
        }
        let (out, left) = if quoted {
            (&mut self.quoted, &mut self.quoted_left)
        } else {
            (&mut self.out, &mut self.left)
        };
        if *left == 0 {
            return;
        }
        *left -= 1;
        if self.space {
            // No trailing white space.
            if *left == 0 {
                return;
            }
            out.push(' ');
            self.space = false;
            *left -= 1;
        }
        out.push(c);
    }

    fn finish(self) -> String {
        if !self.out.is_empty() {
            self.out.trim_start().to_owned()
        } else if !self.quoted.is_empty() {
            format!(">{}", self.quoted.trim_start())
        } else {
            String::new()
        }
    }
}

/// The body of a part as text: transfer encoding removed, charset read as ISO-8859-1 or
/// UTF-8.
fn decoded<'r>(raw: &'r [u8], part: &Part) -> Cow<'r, str> {
    let body = raw.get(part.body.clone()).unwrap_or(&[]);
    let cte = part
        .field(raw, "Content-Transfer-Encoding")
        .map(|v| {
            String::from_utf8_lossy(&crate::mime::unfold(v))
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    let bytes: Cow<'r, [u8]> = match cte.as_str() {
        "base64" => Cow::Owned(crate::mime::decode_base64(body)),
        "quoted-printable" => Cow::Owned(crate::mime::decode_qp(body)),
        _ => Cow::Borrowed(body),
    };
    let charset = part
        .ctype
        .param("charset")
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        charset.as_str(),
        "iso-8859-1" | "latin1" | "windows-1252" | "iso-8859-15"
    ) {
        return Cow::Owned(bytes.iter().map(|&b| char::from(b)).collect());
    }
    match bytes {
        Cow::Borrowed(b) => String::from_utf8_lossy(b),
        Cow::Owned(v) => Cow::Owned(String::from_utf8_lossy(&v).into_owned()),
    }
}

/// The text of an HTML document: tags removed, `script` and `style` left out, line-ending
/// elements made line ends, the common character references decoded.
fn strip_html(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while !rest.is_empty() {
        let Some(at) = rest.find(['<', '&']) else {
            out.push_str(rest);
            break;
        };
        let (text, tail) = rest.split_at(at);
        out.push_str(text);
        if let Some(tag) = tail.strip_prefix('<') {
            let end = tag.find('>').unwrap_or(tag.len());
            let name: String = tag
                .get(..end)
                .unwrap_or("")
                .chars()
                .take_while(|c| *c == '/' || c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            rest = tag.get(end.saturating_add(1)..).unwrap_or("");
            match name.as_str() {
                "script" | "style" => {
                    let close = format!("</{name}");
                    let lower = rest.to_ascii_lowercase();
                    let skip = lower.find(&close).unwrap_or(rest.len());
                    rest = rest.get(skip..).unwrap_or("");
                }
                "br" | "/p" | "/div" | "/tr" | "/li" | "/h1" | "/h2" | "/h3" => out.push('\n'),
                _ => {}
            }
        } else {
            let entity = tail
                .char_indices()
                .take(12)
                .find(|&(_, c)| c == ';')
                .and_then(|(i, _)| Some((tail.get(1..i)?, i)));
            let decoded = entity.and_then(|(name, i)| {
                let c = match name {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    "nbsp" => '\u{a0}',
                    _ => {
                        let n = name.strip_prefix('#')?;
                        let n = match n.strip_prefix(['x', 'X']) {
                            Some(h) => u32::from_str_radix(h, 16).ok()?,
                            None => n.parse().ok()?,
                        };
                        char::from_u32(n)?
                    }
                };
                Some((c, i))
            });
            match decoded {
                Some((c, i)) => {
                    out.push(c);
                    rest = tail.get(i.saturating_add(1)..).unwrap_or("");
                }
                None => {
                    out.push('&');
                    rest = tail.get(1..).unwrap_or("");
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::{MimeLimits, parse};

    fn of(raw: &str) -> String {
        let lim = MimeLimits {
            depth: 8,
            parts: 64,
        };
        preview(raw.as_bytes(), &parse(raw.as_bytes(), lim))
    }

    #[test]
    fn collapses_space_and_leaves_quoted_lines_out() {
        let m = "Subject: a\r\n\r\nHi  John,\r\n\r\n> old\r\nsecond\tline\r\n";
        assert_eq!(of(m), "Hi John, second line");
        assert_eq!(of("\r\n> only quoted\r\n"), ">only quoted");
    }

    #[test]
    fn takes_the_first_text_part_and_at_most_200_characters() {
        let m = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: \
                 application/pdf\r\n\r\nPDF\r\n--b\r\nContent-Type: text/html\r\n\r\n<style>x\
                 </style><p>one &amp; two</p>three\r\n--b--\r\n";
        assert_eq!(of(m), "one & two three");
        let long = format!("\r\n{}", "word ".repeat(100));
        assert!(of(&long).chars().count() <= 200);
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_are_previewed_within_the_bound(
            raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
            html in proptest::prelude::any::<bool>(),
        ) {
            let mut m = if html {
                b"Content-Type: text/html\r\n\r\n".to_vec()
            } else {
                b"\r\n".to_vec()
            };
            m.extend_from_slice(&raw);
            let lim = MimeLimits { depth: 8, parts: 64 };
            let got = preview(&m, &parse(&m, lim));
            proptest::prop_assert!(got.chars().count() <= 201);
        }
    }
}
