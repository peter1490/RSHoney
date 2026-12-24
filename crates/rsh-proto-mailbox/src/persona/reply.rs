//! IMAP status responses and POP3 status lines as persona data, and their exact wire form.

use serde::{Deserialize, Deserializer, Serialize};

use crate::template::{RenderContext, Template, TemplateError};

/// Status word of an IMAP status response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ImapStatus {
    /// `OK`.
    Ok,
    /// `NO`.
    No,
    /// `BAD`.
    Bad,
    /// `BYE` (untagged only).
    Bye,
    /// `PREAUTH` (greeting only).
    Preauth,
}

impl ImapStatus {
    /// The status word on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::No => "NO",
            Self::Bad => "BAD",
            Self::Bye => "BYE",
            Self::Preauth => "PREAUTH",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "OK" => Some(Self::Ok),
            "NO" => Some(Self::No),
            "BAD" => Some(Self::Bad),
            "BYE" => Some(Self::Bye),
            "PREAUTH" => Some(Self::Preauth),
            _ => None,
        }
    }
}

/// One IMAP status response (`tag OK [CODE] text` or `* BYE text`), exactly as the product
/// sends it.
///
/// Deserialises from a one-line shorthand, `"NO [AUTHENTICATIONFAILED] Authentication
/// failed."`, or from a map with `line` (the same shorthand) or `status`/`code`/`text`, plus
/// `raw`, `delay_ms` and `close`.
///
/// Rendering: the tag (or `*`), a space, the status word, then ` [code]` when there is a code,
/// then a space and the text when the text is not empty, then CRLF. When `raw` is set it
/// replaces all of that and must end with CRLF (`{tag}` is available in it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImapReply {
    /// Status word.
    pub status: ImapStatus,
    /// Response code without brackets, such as `CAPABILITY {capabilities}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Template>,
    /// Human-readable text.
    pub text: Template,
    /// Exact bytes replacing the structured rendering. Must end with CRLF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Template>,
    /// Delay before the response is sent, in milliseconds (failed-login slowness).
    pub delay_ms: u64,
    /// Close the connection after sending this response.
    pub close: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ImapReplyRepr {
    Line(String),
    Full(ImapReplyFull),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImapReplyFull {
    #[serde(default)]
    line: Option<String>,
    #[serde(default)]
    status: Option<ImapStatus>,
    #[serde(default)]
    code: Option<Template>,
    #[serde(default)]
    text: Option<Template>,
    #[serde(default)]
    raw: Option<Template>,
    #[serde(default)]
    delay_ms: u64,
    #[serde(default)]
    close: bool,
}

impl<'de> Deserialize<'de> for ImapReply {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match ImapReplyRepr::deserialize(d)? {
            ImapReplyRepr::Line(l) => ImapReply::parse_line(&l).map_err(D::Error::custom),
            ImapReplyRepr::Full(f) => {
                let mut r = match (f.line, f.status) {
                    (Some(l), None) => ImapReply::parse_line(&l).map_err(D::Error::custom)?,
                    (None, Some(status)) => ImapReply {
                        status,
                        code: f.code.clone(),
                        text: match f.text.clone() {
                            Some(t) => t,
                            None => Template::parse("").map_err(D::Error::custom)?,
                        },
                        raw: None,
                        delay_ms: 0,
                        close: false,
                    },
                    _ => {
                        return Err(D::Error::custom(
                            "an IMAP response needs exactly one of `line` or `status`",
                        ));
                    }
                };
                if r.code.is_none() {
                    r.code = f.code;
                }
                r.raw = f.raw;
                r.delay_ms = f.delay_ms;
                r.close = f.close;
                Ok(r)
            }
        }
    }
}

impl ImapReply {
    /// Parses the shorthand `STATUS [SP "[" code "]"] [SP text]`.
    pub fn parse_line(line: &str) -> Result<Self, TemplateError> {
        let err = |reason: &str| TemplateError {
            text: line.to_owned(),
            reason: reason.to_owned(),
        };
        let (word, rest) = match line.split_once(' ') {
            Some((w, r)) => (w, r),
            None => (line, ""),
        };
        let status = ImapStatus::parse(word)
            .ok_or_else(|| err("must start with OK, NO, BAD, BYE or PREAUTH"))?;
        let (code, text) = if let Some(after) = rest.strip_prefix('[') {
            let end = after
                .find(']')
                .ok_or_else(|| err("response code without ']'"))?;
            let code = after.get(..end).unwrap_or("");
            let tail = after.get(end + 1..).unwrap_or("");
            let tail = tail.strip_prefix(' ').unwrap_or(tail);
            (Some(Template::parse(code)?), tail)
        } else {
            (None, rest)
        };
        Ok(Self {
            status,
            code,
            text: Template::parse(text)?,
            raw: None,
            delay_ms: 0,
            close: false,
        })
    }

    /// Checks the response can be rendered as one valid line. `tagged` responses may only be
    /// OK, NO or BAD.
    pub(crate) fn check(&self, tagged: bool) -> Result<(), String> {
        if tagged
            && !matches!(
                self.status,
                ImapStatus::Ok | ImapStatus::No | ImapStatus::Bad
            )
        {
            return Err(format!(
                "a tagged response cannot be {}",
                self.status.as_str()
            ));
        }
        if let Some(c) = &self.code
            && (c.source().contains(['\r', '\n', ']']) || c.source().is_empty())
        {
            return Err("response code must be non-empty, without CR, LF or ']'".into());
        }
        if self.text.source().contains(['\r', '\n']) {
            return Err("text contains CR or LF; use `raw`".into());
        }
        if let Some(raw) = &self.raw
            && !raw.source().ends_with("\r\n")
        {
            return Err("`raw` must end with CRLF".into());
        }
        if self.delay_ms > 600_000 {
            return Err("delay_ms above 600000".into());
        }
        Ok(())
    }

    /// Renders the response with `prefix` (a tag or `*`).
    pub(crate) fn render(&self, prefix: &str, ctx: &RenderContext<'_>) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.render(ctx).into_bytes();
        }
        let mut out = String::with_capacity(64);
        out.push_str(prefix);
        out.push(' ');
        out.push_str(self.status.as_str());
        if let Some(code) = &self.code {
            out.push_str(" [");
            out.push_str(&code.render(ctx));
            out.push(']');
        }
        let text = self.text.render(ctx);
        if !text.is_empty() {
            out.push(' ');
            out.push_str(&text);
        }
        out.push_str("\r\n");
        out.into_bytes()
    }

    /// The rendered response code, if any.
    pub(crate) fn code_text(&self, ctx: &RenderContext<'_>) -> Option<String> {
        self.code.as_ref().map(|c| c.render(ctx))
    }
}

/// One POP3 status line (`+OK text` or `-ERR text`), exactly as the product sends it.
///
/// Deserialises from the shorthand `"+OK Logged in."` / `"-ERR [AUTH] Authentication
/// failed."`, or from a map with `line` (the same shorthand) or `ok`/`text`, plus `raw`,
/// `delay_ms` and `close`. Rendering: `+OK` or `-ERR`, then a space and the text when it is not
/// empty, then CRLF; `raw` replaces it and must end with CRLF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Pop3Reply {
    /// `+OK` (true) or `-ERR` (false).
    pub ok: bool,
    /// Text after the status indicator.
    pub text: Template,
    /// Exact bytes replacing the structured rendering. Must end with CRLF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Template>,
    /// Delay before the line is sent, in milliseconds.
    pub delay_ms: u64,
    /// Close the connection after sending this line.
    pub close: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Pop3ReplyRepr {
    Line(String),
    Full(Pop3ReplyFull),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pop3ReplyFull {
    #[serde(default)]
    line: Option<String>,
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    text: Option<Template>,
    #[serde(default)]
    raw: Option<Template>,
    #[serde(default)]
    delay_ms: u64,
    #[serde(default)]
    close: bool,
}

impl<'de> Deserialize<'de> for Pop3Reply {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match Pop3ReplyRepr::deserialize(d)? {
            Pop3ReplyRepr::Line(l) => Pop3Reply::parse_line(&l).map_err(D::Error::custom),
            Pop3ReplyRepr::Full(f) => {
                let mut r = match (f.line, f.ok) {
                    (Some(l), None) => Pop3Reply::parse_line(&l).map_err(D::Error::custom)?,
                    (None, Some(ok)) => Pop3Reply {
                        ok,
                        text: match f.text {
                            Some(t) => t,
                            None => Template::parse("").map_err(D::Error::custom)?,
                        },
                        raw: None,
                        delay_ms: 0,
                        close: false,
                    },
                    _ => {
                        return Err(D::Error::custom(
                            "a POP3 response needs exactly one of `line` or `ok`",
                        ));
                    }
                };
                r.raw = f.raw;
                r.delay_ms = f.delay_ms;
                r.close = f.close;
                Ok(r)
            }
        }
    }
}

impl Pop3Reply {
    /// Parses the shorthand `+OK [text]` / `-ERR [text]`.
    pub fn parse_line(line: &str) -> Result<Self, TemplateError> {
        let (ok, rest) = if let Some(r) = line.strip_prefix("+OK") {
            (true, r)
        } else if let Some(r) = line.strip_prefix("-ERR") {
            (false, r)
        } else {
            return Err(TemplateError {
                text: line.to_owned(),
                reason: "must start with +OK or -ERR".into(),
            });
        };
        let text = rest.strip_prefix(' ').unwrap_or(rest);
        Ok(Self {
            ok,
            text: Template::parse(text)?,
            raw: None,
            delay_ms: 0,
            close: false,
        })
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        if self.text.source().contains(['\r', '\n']) {
            return Err("text contains CR or LF; use `raw`".into());
        }
        if let Some(raw) = &self.raw
            && !raw.source().ends_with("\r\n")
        {
            return Err("`raw` must end with CRLF".into());
        }
        if self.delay_ms > 600_000 {
            return Err("delay_ms above 600000".into());
        }
        Ok(())
    }

    pub(crate) fn render(&self, ctx: &RenderContext<'_>) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.render(ctx).into_bytes();
        }
        let mut out = String::from(if self.ok { "+OK" } else { "-ERR" });
        let text = self.text.render(ctx);
        if !text.is_empty() {
            out.push(' ');
            out.push_str(&text);
        }
        out.push_str("\r\n");
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::Values;
    use rsh_base::{ConnInfo, TestEnv};

    fn ctx<'a>(env: &'a TestEnv, conn: &'a ConnInfo) -> RenderContext<'a> {
        RenderContext {
            env,
            conn,
            hostname: "h",
            date_format: None,
            echo_max: crate::template::ECHO_CHARS,
            values: Values {
                capabilities: Some("IMAP4rev1 IDLE"),
                ..Values::default()
            },
        }
    }

    #[test]
    fn imap_shorthand_and_render() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let r = ImapReply::parse_line("OK [CAPABILITY {capabilities}] Logged in").unwrap();
        assert_eq!(
            r.render("a1", &ctx(&env, &conn)),
            b"a1 OK [CAPABILITY IMAP4rev1 IDLE] Logged in\r\n"
        );
        let r = ImapReply::parse_line("OK").unwrap();
        assert_eq!(r.render("*", &ctx(&env, &conn)), b"* OK\r\n");
        let r = ImapReply::parse_line("BAD [PARSE]").unwrap();
        assert_eq!(r.render("x", &ctx(&env, &conn)), b"x BAD [PARSE]\r\n");
        assert!(ImapReply::parse_line("MAYBE x").is_err());
        assert!(ImapReply::parse_line("OK [oops").is_err());
        assert!(ImapReply::parse_line("BYE x").unwrap().check(true).is_err());
    }

    #[test]
    fn imap_deserialise_forms() {
        let r: ImapReply = serde_json::from_str(r#""NO [ALERT] nope""#).unwrap();
        assert_eq!(r.status, ImapStatus::No);
        let r: ImapReply =
            serde_json::from_str(r#"{"line":"NO nope","delay_ms":2000,"close":true}"#).unwrap();
        assert_eq!(r.delay_ms, 2000);
        assert!(r.close);
        let r: ImapReply =
            serde_json::from_str(r#"{"status":"BAD","code":"PARSE","text":"x"}"#).unwrap();
        assert_eq!(r.code.unwrap().source(), "PARSE");
        assert!(serde_json::from_str::<ImapReply>(r#"{"text":"x"}"#).is_err());
        assert!(serde_json::from_str::<ImapReply>(r#"{"line":"OK","bogus":1}"#).is_err());
    }

    #[test]
    fn pop3_shorthand_and_render() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let r = Pop3Reply::parse_line("+OK Logged in.").unwrap();
        assert_eq!(r.render(&ctx(&env, &conn)), b"+OK Logged in.\r\n");
        let r = Pop3Reply::parse_line("-ERR").unwrap();
        assert_eq!(r.render(&ctx(&env, &conn)), b"-ERR\r\n");
        assert!(Pop3Reply::parse_line("OK").is_err());
        let r: Pop3Reply =
            serde_json::from_str(r#"{"line":"-ERR [AUTH] no","delay_ms":5}"#).unwrap();
        assert!(!r.ok);
        assert_eq!(r.delay_ms, 5);
    }
}
