//! SMTP replies as persona data, and their exact wire rendering.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::template::{RenderContext, Template};

/// Where the enhanced status code (RFC 2034) appears in a multi-line reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnhancedPlacement {
    /// On every line, as RFC 2034 asks.
    #[default]
    EveryLine,
    /// On the first line only.
    FirstLine,
    /// On the last line only.
    LastLine,
}

/// One reply, exactly as the product sends it.
///
/// Rendering of line `i` of `n`: `code`, then `-` (not last) or a space (last), then the
/// enhanced code and a space when the line carries one and its text is not empty, then the
/// text, then CRLF. A line with empty text and no enhanced code is `code` plus the separator,
/// so `334 ` keeps its trailing space. When `raw` is set it replaces all of that: it is
/// rendered verbatim and must end with CRLF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    /// Three-digit reply code.
    pub code: u16,
    /// Enhanced status code such as `5.5.1`, if the product uses them for this reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enhanced: Option<String>,
    /// Text lines. A single string is accepted for a one-line reply.
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub text: Vec<Template>,
    /// Where the enhanced code goes in a multi-line reply.
    #[serde(default)]
    pub enhanced_on: EnhancedPlacement,
    /// Exact bytes (template) replacing the structured rendering. Must end with CRLF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<Template>,
    /// Delay before the reply is sent, in milliseconds (tarpits, failed-login slowness).
    #[serde(default)]
    pub delay_ms: u64,
    /// Close the connection after sending this reply.
    #[serde(default)]
    pub close: bool,
    /// Whether this reply counts towards the error limit. When absent, the persona's
    /// [`crate::persona::ErrorCount`] rule decides from the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<bool>,
}

impl Reply {
    /// A one-line reply, mainly for tests and programmatic personas.
    pub fn simple(
        code: u16,
        enhanced: Option<&str>,
        text: &str,
    ) -> Result<Self, crate::TemplateError> {
        Ok(Self {
            code,
            enhanced: enhanced.map(str::to_owned),
            text: vec![Template::parse(text)?],
            enhanced_on: EnhancedPlacement::EveryLine,
            raw: None,
            delay_ms: 0,
            close: false,
            error: None,
        })
    }

    /// Checks the reply can be rendered as valid SMTP.
    pub(crate) fn check(&self) -> Result<(), String> {
        if !(200..=599).contains(&self.code) {
            return Err(format!("reply code {} is outside 200..=599", self.code));
        }
        if let Some(e) = &self.enhanced
            && !is_enhanced_code(e)
        {
            return Err(format!(
                "enhanced status code {e:?} is not of the form x.y.z"
            ));
        }
        for t in &self.text {
            if t.source().contains(['\r', '\n']) {
                return Err(format!(
                    "text line {:?} contains CR or LF; use `raw`",
                    t.source()
                ));
            }
        }
        if let Some(raw) = &self.raw
            && !raw.source().ends_with("\r\n")
        {
            return Err("`raw` must end with CRLF".into());
        }
        Ok(())
    }

    /// Renders the reply to wire bytes.
    pub(crate) fn render(&self, ctx: &RenderContext<'_>) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.render_string(ctx).into_bytes();
        }
        let mut out = String::new();
        let empty = [];
        let lines: &[Template] = if self.text.is_empty() {
            &empty
        } else {
            &self.text
        };
        let count = lines.len().max(1);
        for i in 0..count {
            let last = i + 1 == count;
            let text = lines
                .get(i)
                .map(|t| t.render_string(ctx))
                .unwrap_or_default();
            out.push_str(&format!("{:03}", self.code));
            out.push(if last { ' ' } else { '-' });
            let with_enhanced = match self.enhanced_on {
                EnhancedPlacement::EveryLine => true,
                EnhancedPlacement::FirstLine => i == 0,
                EnhancedPlacement::LastLine => last,
            };
            if let (Some(e), true) = (&self.enhanced, with_enhanced) {
                out.push_str(e);
                if !text.is_empty() {
                    out.push(' ');
                }
            }
            out.push_str(&text);
            out.push_str("\r\n");
        }
        out.into_bytes()
    }
}

fn is_enhanced_code(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && matches!(parts.first(), Some(&"2" | &"4" | &"5"))
        && parts
            .iter()
            .skip(1)
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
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

    fn render(r: &Reply) -> String {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let ctx = RenderContext::new(&env, &conn, "mx.example.test", None);
        String::from_utf8(r.render(&ctx)).unwrap()
    }

    #[test]
    fn single_and_multi_line() {
        let mut r = Reply::simple(250, Some("2.1.0"), "Sender OK").unwrap();
        assert_eq!(render(&r), "250 2.1.0 Sender OK\r\n");
        r.text.push(Template::parse("second").unwrap());
        assert_eq!(render(&r), "250-2.1.0 Sender OK\r\n250 2.1.0 second\r\n");
        r.enhanced_on = EnhancedPlacement::LastLine;
        assert_eq!(render(&r), "250-Sender OK\r\n250 2.1.0 second\r\n");
    }

    #[test]
    fn empty_text_keeps_separator() {
        let r = Reply::simple(334, None, "").unwrap();
        assert_eq!(render(&r), "334 \r\n");
    }

    #[test]
    fn checks_codes() {
        assert!(Reply::simple(199, None, "x").unwrap().check().is_err());
        assert!(
            Reply::simple(250, Some("2.1"), "x")
                .unwrap()
                .check()
                .is_err()
        );
        assert!(
            Reply::simple(250, Some("2.1.0"), "x")
                .unwrap()
                .check()
                .is_ok()
        );
    }

    #[test]
    fn deserialises_one_or_many() {
        let r: Reply = serde_json::from_str(r#"{"code":250,"text":"a"}"#).unwrap();
        assert_eq!(r.text.len(), 1);
        let r: Reply = serde_json::from_str(r#"{"code":250,"text":["a","b"]}"#).unwrap();
        assert_eq!(r.text.len(), 2);
        assert!(serde_json::from_str::<Reply>(r#"{"code":250,"text":"{bogus}"}"#).is_err());
    }
}
