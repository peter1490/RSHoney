//! A small, safe template language for message bodies held in configuration.
//!
//! ```text
//! Alert {{ severity | upper }}: {{ title | truncate(120) }} from {{ event.source.ip | default('unknown') | defang }}
//! ```
//!
//! * `{{ path }}` looks up a field: `a.b.c`, `list[0]`, names may contain `@` and `-`
//!   (`@timestamp`). A path starting with `secret.` reads a secret the sink was configured with;
//!   nothing else can.
//! * `{{ 'text' }}` is a literal (write `{{ '{{' }}` for literal braces).
//! * Filters: `default('x')`, `truncate(n)`, `upper`, `lower`, `defang`, `json`, `join('sep')`,
//!   `first`, `len`.
//!
//! There are no loops, conditionals, function calls or includes, and values are never
//! re-interpreted as templates. Every substitution is escaped for the output context chosen by
//! the sink ([`Escaper`]); the whole output is bounded by [`TemplateLimits::max_output`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::escape;
use crate::secret::SecretString;

/// Limits applied when parsing and rendering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateLimits {
    /// Longest template source, in bytes.
    pub max_source: usize,
    /// Most placeholders in one template.
    pub max_placeholders: usize,
    /// Longest rendered output, in bytes (cut with a visible marker).
    pub max_output: usize,
    /// Longest single substitution before escaping, in bytes.
    pub max_value: usize,
}

impl Default for TemplateLimits {
    fn default() -> Self {
        Self {
            max_source: 16 * 1024,
            max_placeholders: 256,
            max_output: 64 * 1024,
            max_value: 16 * 1024,
        }
    }
}

/// How each substitution is escaped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Escaper {
    /// No escaping: only for values that are serialised by serde afterwards (JSON templates).
    None,
    /// Human-readable text: dangerous characters made visible.
    Text,
    /// Markdown chat.
    Markdown,
    /// Slack-style markup.
    Slack,
    /// HTML.
    Html,
    /// Syslog MSG.
    SyslogMsg,
    /// CEF extension value.
    CefValue,
}

impl Escaper {
    fn apply(self, s: &str, max: usize) -> String {
        match self {
            Escaper::None => escape::truncate(s, max).into_owned(),
            Escaper::Text | Escaper::SyslogMsg => escape::visible(s, max),
            Escaper::Markdown => escape::markdown(s, max),
            Escaper::Slack => escape::slack(s, max),
            Escaper::Html => escape::html(s, max),
            Escaper::CefValue => escape::cef_ext_value(s, max),
        }
    }
}

/// A template that failed to parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("template error at byte {offset}: {message}")]
pub struct TemplateError {
    /// Byte offset in the source.
    pub offset: usize,
    /// What is wrong.
    pub message: String,
}

fn err(offset: usize, message: impl Into<String>) -> TemplateError {
    TemplateError {
        offset,
        message: message.into(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    Field(String),
    Index(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Path(Vec<Seg>),
    Secret(String),
    Literal(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter {
    Default(String),
    Truncate(usize),
    Upper,
    Lower,
    Defang,
    Json,
    Join(String),
    First,
    Len,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Expr {
    source: Source,
    filters: Vec<Filter>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Text(String),
    Expr(Expr),
}

/// A parsed text template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
    limits: TemplateLimits,
}

/// The data a template renders from.
#[derive(Clone, Copy, Debug)]
pub struct RenderContext<'a> {
    /// The document fields are looked up in.
    pub data: &'a Value,
    /// Secrets the sink was configured with, by name.
    pub secrets: Option<&'a BTreeMap<String, SecretString>>,
}

impl<'a> RenderContext<'a> {
    /// A context with no secrets.
    pub fn new(data: &'a Value) -> Self {
        Self {
            data,
            secrets: None,
        }
    }
}

/// An intermediate value during filter evaluation.
enum TValue {
    Json(Value),
    Text(String),
    Missing,
}

impl TValue {
    fn into_text(self, max: usize) -> String {
        match self {
            TValue::Text(s) => s,
            TValue::Missing | TValue::Json(Value::Null) => String::new(),
            TValue::Json(Value::String(s)) => s,
            TValue::Json(v) => {
                let s = serde_json::to_string(&v).unwrap_or_default();
                escape::truncate(&s, max).into_owned()
            }
        }
    }

    fn into_json(self) -> Value {
        match self {
            TValue::Json(v) => v,
            TValue::Text(s) => Value::String(s),
            TValue::Missing => Value::Null,
        }
    }
}

struct Parser<'s> {
    src: &'s str,
    pos: usize,
}

impl<'s> Parser<'s> {
    fn rest(&self) -> &'s str {
        self.src.get(self.pos..).unwrap_or("")
    }
    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos = self.pos.saturating_add(c.len_utf8());
        Some(c)
    }
    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|c| c == ' ' || c == '\t') {
            self.bump();
        }
    }
    fn eat(&mut self, s: &str) -> bool {
        if self.rest().starts_with(s) {
            self.pos = self.pos.saturating_add(s.len());
            true
        } else {
            false
        }
    }
    fn ident(&mut self) -> Result<String, TemplateError> {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '-'))
        {
            self.bump();
        }
        let s = self.src.get(start..self.pos).unwrap_or("");
        if s.is_empty() || s.len() > 128 {
            return Err(err(start, "expected a field name"));
        }
        Ok(s.to_owned())
    }
    fn string_lit(&mut self) -> Result<String, TemplateError> {
        let start = self.pos;
        if !self.eat("'") {
            return Err(err(start, "expected a quoted string"));
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(err(start, "unterminated string")),
                Some('\'') => return Ok(out),
                Some('\\') => match self.bump() {
                    Some(c @ ('\'' | '\\')) => out.push(c),
                    _ => return Err(err(self.pos, "only \\' and \\\\ escapes are allowed")),
                },
                Some(c) => out.push(c),
            }
        }
    }
    fn number(&mut self) -> Result<usize, TemplateError> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
        }
        self.src
            .get(start..self.pos)
            .unwrap_or("")
            .parse::<usize>()
            .map_err(|_| err(start, "expected a number"))
    }
    fn expr(&mut self) -> Result<Expr, TemplateError> {
        self.skip_ws();
        let source = if self.peek() == Some('\'') {
            Source::Literal(self.string_lit()?)
        } else {
            let mut segs = vec![Seg::Field(self.ident()?)];
            loop {
                if self.eat(".") {
                    segs.push(Seg::Field(self.ident()?));
                } else if self.eat("[") {
                    let n = self.number()?;
                    if !self.eat("]") {
                        return Err(err(self.pos, "expected ]"));
                    }
                    segs.push(Seg::Index(n));
                } else {
                    break;
                }
                if segs.len() > 32 {
                    return Err(err(self.pos, "path too deep"));
                }
            }
            match segs.as_slice() {
                [Seg::Field(s), Seg::Field(name)] if s == "secret" => Source::Secret(name.clone()),
                [Seg::Field(s), ..] if s == "secret" => {
                    return Err(err(self.pos, "secret paths are secret.<name>"));
                }
                _ => Source::Path(segs),
            }
        };
        let mut filters = Vec::new();
        loop {
            self.skip_ws();
            if !self.eat("|") {
                break;
            }
            self.skip_ws();
            let at = self.pos;
            let name = self.ident()?;
            let mut args_str = Vec::new();
            let mut args_num = Vec::new();
            if self.eat("(") {
                loop {
                    self.skip_ws();
                    if self.peek() == Some('\'') {
                        args_str.push(self.string_lit()?);
                    } else {
                        args_num.push(self.number()?);
                    }
                    self.skip_ws();
                    if self.eat(")") {
                        break;
                    }
                    if !self.eat(",") {
                        return Err(err(self.pos, "expected , or )"));
                    }
                }
            }
            let f = match (name.as_str(), args_str.as_slice(), args_num.as_slice()) {
                ("default", [s], []) => Filter::Default(s.clone()),
                ("truncate", [], [n]) => Filter::Truncate(*n),
                ("upper", [], []) => Filter::Upper,
                ("lower", [], []) => Filter::Lower,
                ("defang", [], []) => Filter::Defang,
                ("json", [], []) => Filter::Json,
                ("join", [s], []) => Filter::Join(s.clone()),
                ("first", [], []) => Filter::First,
                ("len", [], []) => Filter::Len,
                _ => return Err(err(at, format!("unknown filter or arguments: {name}"))),
            };
            filters.push(f);
            if filters.len() > 16 {
                return Err(err(self.pos, "too many filters"));
            }
        }
        self.skip_ws();
        Ok(Expr { source, filters })
    }
}

impl Template {
    /// Parses with default limits.
    pub fn parse(src: &str) -> Result<Self, TemplateError> {
        Self::parse_with(src, TemplateLimits::default())
    }

    /// Parses with explicit limits.
    pub fn parse_with(src: &str, limits: TemplateLimits) -> Result<Self, TemplateError> {
        if src.len() > limits.max_source {
            return Err(err(0, "template too long"));
        }
        let mut p = Parser { src, pos: 0 };
        let mut parts = Vec::new();
        let mut text = String::new();
        let mut placeholders = 0usize;
        while p.pos < src.len() {
            if p.eat("{{") {
                if !text.is_empty() {
                    parts.push(Part::Text(std::mem::take(&mut text)));
                }
                let e = p.expr()?;
                if !p.eat("}}") {
                    return Err(err(p.pos, "expected }}"));
                }
                placeholders = placeholders.saturating_add(1);
                if placeholders > limits.max_placeholders {
                    return Err(err(p.pos, "too many placeholders"));
                }
                parts.push(Part::Expr(e));
            } else if p.eat("}}") {
                return Err(err(p.pos, "unmatched }}"));
            } else if let Some(c) = p.bump() {
                text.push(c);
            }
        }
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        Ok(Self { parts, limits })
    }

    /// Whether the template is exactly one placeholder (used by JSON templates to keep types).
    fn single_expr(&self) -> Option<&Expr> {
        match self.parts.as_slice() {
            [Part::Expr(e)] => Some(e),
            _ => None,
        }
    }

    /// Renders to text, escaping every substitution with `escaper`.
    pub fn render(&self, ctx: &RenderContext<'_>, escaper: Escaper) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Text(t) => out.push_str(t),
                Part::Expr(e) => {
                    let v = self.eval(e, ctx).into_text(self.limits.max_value);
                    out.push_str(&escaper.apply(&v, self.limits.max_value));
                }
            }
            if out.len() > self.limits.max_output {
                break;
            }
        }
        escape::truncate(&out, self.limits.max_output).into_owned()
    }

    fn eval(&self, e: &Expr, ctx: &RenderContext<'_>) -> TValue {
        let mut v = match &e.source {
            Source::Literal(s) => TValue::Text(s.clone()),
            Source::Secret(name) => match ctx.secrets.and_then(|m| m.get(name)) {
                Some(s) => TValue::Text(s.expose().to_owned()),
                None => TValue::Missing,
            },
            Source::Path(segs) => lookup(ctx.data, segs)
                .map(|v| TValue::Json(v.clone()))
                .unwrap_or(TValue::Missing),
        };
        let max = self.limits.max_value;
        for f in &e.filters {
            v = match f {
                Filter::Default(d) => match v {
                    TValue::Missing | TValue::Json(Value::Null) => TValue::Text(d.clone()),
                    TValue::Text(ref s) if s.is_empty() => TValue::Text(d.clone()),
                    TValue::Json(Value::String(ref s)) if s.is_empty() => TValue::Text(d.clone()),
                    other => other,
                },
                Filter::Truncate(n) => {
                    TValue::Text(escape::truncate(&v.into_text(max), *n).into_owned())
                }
                Filter::Upper => TValue::Text(v.into_text(max).to_uppercase()),
                Filter::Lower => TValue::Text(v.into_text(max).to_lowercase()),
                Filter::Defang => {
                    let s = v.into_text(max);
                    TValue::Text(if s.contains("://") {
                        escape::defang_url(&s)
                    } else if s.contains(':') && !s.contains('.') {
                        escape::defang_ip(&s)
                    } else {
                        escape::defang_domain(&s)
                    })
                }
                Filter::Json => {
                    let j = v.into_json();
                    let s = serde_json::to_string(&j).unwrap_or_default();
                    TValue::Text(escape::truncate(&s, max).into_owned())
                }
                Filter::Join(sep) => match v {
                    TValue::Json(Value::Array(items)) => {
                        let mut s = String::new();
                        for (i, item) in items.into_iter().enumerate() {
                            if i > 0 {
                                s.push_str(sep);
                            }
                            s.push_str(&TValue::Json(item).into_text(max));
                            if s.len() > max {
                                break;
                            }
                        }
                        TValue::Text(escape::truncate(&s, max).into_owned())
                    }
                    other => other,
                },
                Filter::First => match v {
                    TValue::Json(Value::Array(items)) => items
                        .into_iter()
                        .next()
                        .map(TValue::Json)
                        .unwrap_or(TValue::Missing),
                    other => other,
                },
                Filter::Len => match v {
                    TValue::Json(Value::Array(a)) => TValue::Json(Value::from(a.len())),
                    TValue::Json(Value::Object(o)) => TValue::Json(Value::from(o.len())),
                    TValue::Json(Value::String(s)) | TValue::Text(s) => {
                        TValue::Json(Value::from(s.chars().count()))
                    }
                    TValue::Missing | TValue::Json(Value::Null) => TValue::Json(Value::from(0)),
                    other => other,
                },
            };
        }
        v
    }
}

fn lookup<'v>(data: &'v Value, segs: &[Seg]) -> Option<&'v Value> {
    let mut cur = data;
    for s in segs {
        cur = match (s, cur) {
            (Seg::Field(name), Value::Object(m)) => m.get(name)?,
            (Seg::Index(i), Value::Array(a)) => a.get(*i)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// A JSON document whose string leaves are templates. A leaf that is exactly one placeholder
/// keeps the JSON type of what it renders (`"{{ event.source.port }}"` stays a number); any other
/// leaf renders to a string. Object keys are literal. Serde does all JSON escaping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonTemplate {
    root: JNode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JNode {
    Literal(Value),
    Text(Template),
    Array(Vec<JNode>),
    Object(Vec<(String, JNode)>),
}

impl JsonTemplate {
    /// Compiles a JSON document. Fails on any malformed string leaf.
    pub fn compile(doc: &Value) -> Result<Self, TemplateError> {
        Self::compile_with(doc, &TemplateLimits::default())
    }

    /// Compiles with explicit limits.
    pub fn compile_with(doc: &Value, limits: &TemplateLimits) -> Result<Self, TemplateError> {
        fn walk(v: &Value, limits: &TemplateLimits, depth: usize) -> Result<JNode, TemplateError> {
            if depth > 32 {
                return Err(err(0, "JSON template too deep"));
            }
            Ok(match v {
                Value::String(s) if s.contains("{{") => {
                    JNode::Text(Template::parse_with(s, limits.clone())?)
                }
                Value::Array(a) => JNode::Array(
                    a.iter()
                        .map(|x| walk(x, limits, depth.saturating_add(1)))
                        .collect::<Result<_, _>>()?,
                ),
                Value::Object(m) => JNode::Object(
                    m.iter()
                        .map(|(k, x)| Ok((k.clone(), walk(x, limits, depth.saturating_add(1))?)))
                        .collect::<Result<_, TemplateError>>()?,
                ),
                other => JNode::Literal(other.clone()),
            })
        }
        Ok(Self {
            root: walk(doc, limits, 0)?,
        })
    }

    /// Renders to a JSON value.
    pub fn render(&self, ctx: &RenderContext<'_>) -> Value {
        fn walk(n: &JNode, ctx: &RenderContext<'_>) -> Value {
            match n {
                JNode::Literal(v) => v.clone(),
                JNode::Text(t) => match t.single_expr() {
                    Some(e) => match t.eval(e, ctx) {
                        TValue::Json(v) => v,
                        TValue::Text(s) => {
                            Value::String(escape::truncate(&s, t.limits.max_value).into_owned())
                        }
                        TValue::Missing => Value::Null,
                    },
                    None => Value::String(t.render(ctx, Escaper::None)),
                },
                JNode::Array(a) => Value::Array(a.iter().map(|x| walk(x, ctx)).collect()),
                JNode::Object(m) => {
                    Value::Object(m.iter().map(|(k, x)| (k.clone(), walk(x, ctx))).collect())
                }
            }
        }
        walk(&self.root, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn data() -> Value {
        json!({
            "title": "Exploit *attempt* @everyone",
            "severity": "high",
            "event": {"source": {"ip": "198.18.0.5", "port": 51844}, "url": {"path": "/a\nInjected: yes"}},
            "tags": ["a", "b"],
            "@timestamp": "2026-12-14T03:12:44.218Z"
        })
    }

    #[test]
    fn renders_paths_filters_and_escapes() {
        let t = Template::parse(
            "{{ severity | upper }} {{ title }} {{ event.source.ip | defang }} {{ missing | default('n/a') }} {{ tags | join(',') }} {{ tags[1] }} {{ @timestamp }}",
        )
        .unwrap();
        let d = data();
        let out = t.render(&RenderContext::new(&d), Escaper::Markdown);
        assert_eq!(
            out,
            "HIGH Exploit \\*attempt\\* @\u{200B}everyone 198\\[\\.\\]18\\[\\.\\]0\\[\\.\\]5 n/a a,b b 2026\\-12\\-14T03:12:44\\.218Z"
        );
    }

    #[test]
    fn no_injected_lines() {
        let t = Template::parse("path={{ event.url.path }}").unwrap();
        let d = data();
        let out = t.render(&RenderContext::new(&d), Escaper::Text);
        assert!(!out.contains('\n'));
    }

    #[test]
    fn literal_braces_and_errors() {
        let t = Template::parse("{{ '{{' }}x}").unwrap();
        assert_eq!(
            t.render(&RenderContext::new(&Value::Null), Escaper::Text),
            "{{x}"
        );
        assert!(Template::parse("{{ a | nope }}").is_err());
        assert!(Template::parse("{{ a ").is_err());
        assert!(Template::parse("x }}").is_err());
        assert!(Template::parse("{{ secret.a.b }}").is_err());
        assert!(Template::parse("{{ 'bad \\n escape' }}").is_err());
    }

    #[test]
    fn truncate_and_output_bound() {
        let t = Template::parse_with(
            "{{ title | truncate(16) }}",
            TemplateLimits {
                max_output: 1000,
                ..Default::default()
            },
        )
        .unwrap();
        let d = data();
        let out = t.render(&RenderContext::new(&d), Escaper::Text);
        assert_eq!(out, "Ex…[truncated]");
        let big = json!({"x": "y".repeat(100_000)});
        let t = Template::parse("{{ x }}{{ x }}").unwrap();
        let out = t.render(&RenderContext::new(&big), Escaper::Text);
        assert!(out.len() <= TemplateLimits::default().max_output);
    }

    #[test]
    fn json_template_keeps_types() {
        let doc = json!({"port": "{{ event.source.port }}", "msg": "ip {{ event.source.ip }}", "n": "{{ tags | len }}", "k": 3});
        let jt = JsonTemplate::compile(&doc).unwrap();
        let d = data();
        let out = jt.render(&RenderContext::new(&d));
        assert_eq!(
            out,
            json!({"port": 51844, "msg": "ip 198.18.0.5", "n": 2, "k": 3})
        );
    }

    #[test]
    fn secrets_only_through_secret_paths() {
        let mut secrets = BTreeMap::new();
        secrets.insert("key".to_owned(), SecretString::new("s3cr3t".into()));
        let d = json!({"secret": {"key": "from-event"}});
        let ctx = RenderContext {
            data: &d,
            secrets: Some(&secrets),
        };
        let t = Template::parse("{{ secret.key }}").unwrap();
        assert_eq!(t.render(&ctx, Escaper::None), "s3cr3t");
        let no = RenderContext::new(&d);
        assert_eq!(t.render(&no, Escaper::None), "");
    }
}
