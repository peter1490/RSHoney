//! FTP replies as persona data, and their exact wire rendering.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::template::{RenderContext, Template};

/// How the lines between the first and the last line of a multi-line reply are written.
///
/// RFC 959 §4.2 lets a server write the inner lines freely as long as they do not start with
/// the code followed by a space. Products differ, and the difference is visible.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Continuation {
    /// Every line but the last starts with `code-` (`230-Welcome`).
    #[default]
    CodeDash,
    /// Inner lines are written exactly as given (`FEAT`'s ` SIZE` lines, banners with art).
    Bare,
}

/// Line terminator of replies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyLineEnding {
    /// CR LF, as the standard requires.
    #[default]
    Crlf,
    /// LF alone (some embedded servers).
    Lf,
}

impl ReplyLineEnding {
    /// The terminator bytes.
    pub fn bytes(self) -> &'static [u8] {
        match self {
            Self::Crlf => b"\r\n",
            Self::Lf => b"\n",
        }
    }
}

/// One reply, exactly as the product sends it.
///
/// Rendering of line `i` of `n`: for a single line, `code`, a space, the text. For several
/// lines, the first is `code-text`, inner lines follow [`Continuation`], and the last is
/// `code text`. Each line ends with the persona's reply line ending. When `raw` is set it
/// replaces all of that: it is rendered verbatim and must end with LF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    /// Three-digit reply code.
    pub code: u16,
    /// Text lines. A single string is accepted for a one-line reply.
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub text: Vec<Template>,
    /// How inner lines of a multi-line reply are written.
    #[serde(default)]
    pub continuation: Continuation,
    /// Exact bytes (template) replacing the structured rendering. Must end with LF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<Template>,
    /// Delay before the reply is sent, in milliseconds (failed-login slowness, tarpits).
    #[serde(default)]
    pub delay_ms: u64,
    /// Close the control connection after sending this reply.
    #[serde(default)]
    pub close: bool,
}

impl Reply {
    /// A one-line reply, for tests and programmatic personas.
    pub fn simple(code: u16, text: &str) -> Result<Self, crate::TemplateError> {
        Ok(Self {
            code,
            text: vec![Template::parse(text)?],
            continuation: Continuation::CodeDash,
            raw: None,
            delay_ms: 0,
            close: false,
        })
    }

    /// Returns a copy that closes the connection.
    pub fn closing(mut self) -> Self {
        self.close = true;
        self
    }

    /// Checks the reply can be rendered as valid FTP.
    pub(crate) fn check(&self) -> Result<(), String> {
        if !(100..=599).contains(&self.code) {
            return Err(format!("reply code {} is outside 100..=599", self.code));
        }
        for t in &self.text {
            if t.source().contains(['\r', '\n']) {
                return Err(format!(
                    "text line {:?} contains CR or LF; use `raw`",
                    t.source()
                ));
            }
        }
        if let Some(raw) = &self.raw {
            if !raw.source().ends_with('\n') {
                return Err("`raw` must end with LF".into());
            }
        } else if self.text.len() > 1 && self.continuation == Continuation::Bare {
            let code = format!("{:03} ", self.code);
            let inner = self.text.get(1..self.text.len() - 1).unwrap_or(&[]);
            if inner.iter().any(|t| t.source().starts_with(&code)) {
                return Err(format!(
                    "an inner line starts with {code:?}, which ends the reply early"
                ));
            }
        }
        Ok(())
    }

    /// Renders the reply to wire bytes.
    pub(crate) fn render(&self, ctx: &RenderContext<'_>, eol: ReplyLineEnding) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.render(ctx);
        }
        let mut out = Vec::new();
        let count = self.text.len().max(1);
        for i in 0..count {
            let last = i + 1 == count;
            let bare = i > 0 && !last && self.continuation == Continuation::Bare;
            if !bare {
                out.extend_from_slice(format!("{:03}", self.code).as_bytes());
                out.push(if last { b' ' } else { b'-' });
            }
            if let Some(t) = self.text.get(i) {
                t.render_into(ctx, &mut out);
            }
            out.extend_from_slice(eol.bytes());
        }
        out
    }
}

fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Template>, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Vec<Template>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a template string or a list of template strings")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Template::parse(v).map(|t| vec![t]).map_err(E::custom)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(t) = seq.next_element::<Template>()? {
                out.push(t);
            }
            Ok(out)
        }
    }
    d.deserialize_any(V)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::{ConnInfo, TestEnv};

    fn render(r: &Reply, eol: ReplyLineEnding) -> String {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let ctx = RenderContext::new(&env, &conn, "nas.example.test", None);
        String::from_utf8(r.render(&ctx, eol)).unwrap()
    }

    #[test]
    fn single_and_multi_line() {
        let mut r = Reply::simple(230, "Login successful.").unwrap();
        assert_eq!(
            render(&r, ReplyLineEnding::Crlf),
            "230 Login successful.\r\n"
        );
        r.text.push(Template::parse("second").unwrap());
        r.text.push(Template::parse("third").unwrap());
        assert_eq!(
            render(&r, ReplyLineEnding::Crlf),
            "230-Login successful.\r\n230-second\r\n230 third\r\n"
        );
        r.continuation = Continuation::Bare;
        assert_eq!(
            render(&r, ReplyLineEnding::Lf),
            "230-Login successful.\nsecond\n230 third\n"
        );
    }

    #[test]
    fn empty_text_keeps_separator() {
        let r = Reply {
            text: vec![],
            ..Reply::simple(200, "x").unwrap()
        };
        assert_eq!(render(&r, ReplyLineEnding::Crlf), "200 \r\n");
    }

    #[test]
    fn checks() {
        assert!(Reply::simple(99, "x").unwrap().check().is_err());
        assert!(Reply::simple(600, "x").unwrap().check().is_err());
        assert!(Reply::simple(150, "x").unwrap().check().is_ok());
        let mut r = Reply::simple(211, "Features:").unwrap();
        r.continuation = Continuation::Bare;
        r.text.push(Template::parse("211 oops").unwrap());
        r.text.push(Template::parse("End").unwrap());
        assert!(r.check().is_err());
    }

    #[test]
    fn deserialises_one_or_many() {
        let r: Reply = serde_json::from_str(r#"{"code":220,"text":"a"}"#).unwrap();
        assert_eq!(r.text.len(), 1);
        let r: Reply = serde_json::from_str(r#"{"code":220,"text":["a","b"]}"#).unwrap();
        assert_eq!(r.text.len(), 2);
        assert!(serde_json::from_str::<Reply>(r#"{"code":220,"text":"{bogus}"}"#).is_err());
        assert!(serde_json::from_str::<Reply>(r#"{"code":220,"txt":"a"}"#).is_err());
    }
}
