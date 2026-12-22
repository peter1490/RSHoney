//! The organisation's case tool over HTTPS, described by a template the operator writes: no
//! product is assumed.
//!
//! ```yaml
//! system: tracker                      # the name shown on linked cases
//! find:                                # by our identifier, before creating
//!   path: "/api/cases?external={{case_id}}"
//!   key: "/0/id"                       # JSON pointer to the key; absent: not found
//! create:
//!   method: POST
//!   path: "/api/cases"
//!   body: { title: "{{title}}", external: "{{case_id}}", state: "{{status}}" }
//!   key: "/id"
//! update:
//!   method: PATCH
//!   path: "/api/cases/{{key}}"
//!   body: { title: "{{title}}", state: "{{status}}", owner: "{{assignee}}" }
//! comment:                             # optional: without it, notes stay here
//!   method: POST
//!   path: "/api/cases/{{key}}/comments"
//!   body: { message: "{{comment}}", ref: "{{comment_id}}" }
//! get:
//!   path: "/api/cases/{{key}}"
//!   status: "/state"
//!   assignee: "/owner"                 # optional
//!   updated_at: "/updated"             # optional: RFC 3339, or epoch (ms or s)
//! link: "https://tracker.example/cases/{{key}}"    # optional
//! status: { open: New, investigating: InProgress, closed: Resolved }
//! also: { Duplicate: closed }          # more of their states
//! assignee_prefix: "user:"             # theirs `ann` is our `user:ann`
//! ```
//!
//! Every write carries an `idempotency-key` header: the case for its creation, the case and
//! the time of its last change for an update, the note's identifier for a comment.
//!
//! In a body, a member that is exactly one placeholder takes the value with its type and is
//! left out when there is none; inside a longer text the value is written as text. Bodies may
//! use `case_id`, `key`, `title`, `description`, `status`, `severity`, `assignee`, `tags`
//! and `resolution`; the comment's also `comment` and `comment_id`; paths only `case_id` and
//! `key`, percent-encoded. A state of theirs that the template does not map is left alone.

use std::collections::BTreeMap;

use reqwest::Method;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::http::{ConnectorError, ConnectorHttp};
use crate::error::clip;
use crate::modules::cases::model::{Case, CaseItem, CaseItemKind, CaseStatus};
use crate::modules::cases::ports::{CaseToolSync, RemoteCase};

/// Longest answer read.
const MAX_ANSWER: usize = 1 << 20;
/// Longest key taken from the tool, characters.
const MAX_KEY: usize = 200;
/// Placeholders of bodies; the last two only for comments.
const BODY: &[&str] = &[
    "case_id",
    "key",
    "title",
    "description",
    "status",
    "severity",
    "assignee",
    "tags",
    "resolution",
    "comment",
    "comment_id",
];
const PATH: &[&str] = &["case_id", "key"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Find {
    path: String,
    key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    method: String,
    path: String,
    body: Value,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Get {
    path: String,
    status: String,
    #[serde(default)]
    assignee: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateFile {
    system: String,
    find: Find,
    create: Call,
    update: Call,
    #[serde(default)]
    comment: Option<Call>,
    get: Get,
    #[serde(default)]
    link: Option<String>,
    status: BTreeMap<String, String>,
    #[serde(default)]
    also: BTreeMap<String, String>,
    #[serde(default)]
    assignee_prefix: Option<String>,
}

/// A template that loaded and was checked.
#[derive(Debug)]
pub struct CaseTemplate(TemplateFile);

/// `(text before, placeholder name)` pairs, then the rest.
type Split<'a> = (Vec<(&'a str, &'a str)>, &'a str);

fn split(s: &str) -> Result<Split<'_>, String> {
    let mut parts = Vec::new();
    let mut rest = s;
    while let Some((before, after)) = rest.split_once("{{") {
        let (name, tail) = after
            .split_once("}}")
            .ok_or_else(|| "a `{{` without its `}}`".to_owned())?;
        parts.push((before, name.trim()));
        rest = tail;
    }
    Ok((parts, rest))
}

fn known(s: &str, allowed: &[&str]) -> Result<(), String> {
    for (_, name) in split(s)?.0 {
        if !allowed.contains(&name) {
            return Err(format!("unknown placeholder `{}`", clip(name, 40)));
        }
    }
    Ok(())
}

fn known_in(v: &Value) -> Result<(), String> {
    match v {
        Value::String(s) => known(s, BODY),
        Value::Array(a) => a.iter().try_for_each(known_in),
        Value::Object(o) => o.values().try_for_each(known_in),
        _ => Ok(()),
    }
}

fn path(p: &str) -> Result<(), String> {
    if !p.starts_with('/') {
        return Err("a path starts with `/`".into());
    }
    known(p, PATH)
}

fn pointer(p: &str) -> Result<(), String> {
    if p.is_empty() || p.starts_with('/') {
        Ok(())
    } else {
        Err(format!("`{}` is not a JSON pointer", clip(p, 80)))
    }
}

fn method(m: &str) -> Result<Method, String> {
    match m {
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        _ => Err("`method` is POST, PUT or PATCH".into()),
    }
}

fn status_of(name: &str) -> Option<CaseStatus> {
    CaseStatus::ALL.iter().copied().find(|s| s.as_str() == name)
}

impl CaseTemplate {
    /// Reads and checks a template file.
    pub fn parse(yaml: &str) -> Result<Self, String> {
        let t: TemplateFile = serde_yaml_ng::from_str(yaml).map_err(|e| e.to_string())?;
        if t.system.trim().is_empty()
            || t.system.len() > 64
            || t.system.chars().any(char::is_control)
        {
            return Err("`system`: 1 to 64 printable characters".into());
        }
        path(&t.find.path)?;
        pointer(&t.find.key)?;
        for s in [Some(&t.create), Some(&t.update), t.comment.as_ref()]
            .into_iter()
            .flatten()
        {
            method(&s.method)?;
            path(&s.path)?;
            known_in(&s.body)?;
        }
        let Some(created) = &t.create.key else {
            return Err("`create.key`: where the answer holds the new key".into());
        };
        pointer(created)?;
        path(&t.get.path)?;
        pointer(&t.get.status)?;
        for p in [&t.get.assignee, &t.get.updated_at].into_iter().flatten() {
            pointer(p)?;
        }
        if let Some(l) = &t.link {
            known(l, PATH)?;
        }
        if t.status.len() != CaseStatus::ALL.len()
            || t.status.keys().any(|k| status_of(k).is_none())
        {
            return Err("`status` maps open, investigating and closed".into());
        }
        if t.also.values().any(|v| status_of(v).is_none()) {
            return Err("`also` maps to open, investigating or closed".into());
        }
        Ok(Self(t))
    }
}

type Vars<'a> = BTreeMap<&'a str, Value>;

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(text).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// The template string with its placeholders filled; values are never read for placeholders.
fn fill_text(s: &str, vars: &Vars<'_>, write: impl Fn(&Value) -> String) -> String {
    let Ok((parts, rest)) = split(s) else {
        return s.to_owned();
    };
    let mut out = String::new();
    for (before, name) in parts {
        out.push_str(before);
        out.push_str(&write(vars.get(name).unwrap_or(&Value::Null)));
    }
    out.push_str(rest);
    out
}

/// The body; `None` for a member whose only placeholder has no value.
fn fill(v: &Value, vars: &Vars<'_>) -> Option<Value> {
    Some(match v {
        Value::String(s) => match split(s) {
            Ok((parts, ""))
                if parts.len() == 1 && parts.first().is_some_and(|p| p.0.is_empty()) =>
            {
                let name = parts.first().map_or("", |p| p.1);
                let value = vars.get(name).cloned().unwrap_or(Value::Null);
                if value.is_null() {
                    return None;
                }
                value
            }
            _ => Value::String(fill_text(s, vars, text)),
        },
        Value::Array(a) => Value::Array(a.iter().filter_map(|x| fill(x, vars)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .filter_map(|(k, x)| fill(x, vars).map(|x| (k.clone(), x)))
                .collect::<Map<_, _>>(),
        ),
        other => other.clone(),
    })
}

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn key_at(v: &Value, pointer: &str) -> Option<String> {
    let key = match v.pointer(pointer)? {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!key.is_empty() && key.chars().count() <= MAX_KEY && !key.chars().any(char::is_control))
        .then_some(key)
}

fn time(v: Option<&Value>) -> Timestamp {
    let parsed = match v {
        Some(Value::String(s)) => Timestamp::parse(s).ok(),
        Some(Value::Number(n)) => n.as_i64().and_then(|n| {
            // Seconds stay below 10^11 until the year 5138.
            if n >= 100_000_000_000 {
                Timestamp::from_unix_millis(n)
            } else {
                Timestamp::from_unix_seconds(n)
            }
        }),
        _ => None,
    };
    parsed.unwrap_or(Timestamp::UNIX_EPOCH)
}

/// The [`CaseToolSync`] of a templated HTTPS case tool.
pub struct HttpCaseTool {
    base: String,
    template: CaseTemplate,
    client: ConnectorHttp,
}

impl HttpCaseTool {
    /// The tool at `base` (scheme, host and any prefix).
    pub fn new(base: &str, template: CaseTemplate, client: ConnectorHttp) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            template,
            client,
        }
    }

    fn url(&self, template: &str, vars: &Vars<'_>) -> String {
        format!(
            "{}{}",
            self.base,
            fill_text(template, vars, |v| encode(&text(v)))
        )
    }

    async fn get_json(&self, url: &str) -> Result<Option<Value>, String> {
        match self.client.get(url, MAX_ANSWER).await {
            Ok(body) => serde_json::from_slice(&body)
                .map(Some)
                .map_err(|_| "the case tool did not answer JSON".to_owned()),
            Err(ConnectorError::Status(404)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn send(
        &self,
        request: &Call,
        vars: &Vars<'_>,
        idempotency: &str,
    ) -> Result<Value, String> {
        let body = fill(&request.body, vars).unwrap_or(Value::Null);
        let answer = self
            .client
            .send(
                method(&request.method)?,
                &self.url(&request.path, vars),
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", idempotency),
                ],
                Some(serde_json::to_vec(&body).map_err(|e| e.to_string())?),
                MAX_ANSWER,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(serde_json::from_slice(&answer.body).unwrap_or(Value::Null))
    }

    fn ours(&self, theirs: &str) -> Option<CaseStatus> {
        let t = &self.template.0;
        t.status
            .iter()
            .find(|(_, v)| v.as_str() == theirs)
            .and_then(|(k, _)| status_of(k))
            .or_else(|| t.also.get(theirs).and_then(|v| status_of(v)))
    }

    /// The remote case as we read it, and whether its state is one the template knows.
    async fn read(&self, key: &str) -> Result<Option<(RemoteCase, bool)>, String> {
        let t = &self.template.0;
        let vars = Vars::from([("key", Value::String(key.to_owned()))]);
        let Some(doc) = self.get_json(&self.url(&t.get.path, &vars)).await? else {
            return Ok(None);
        };
        let state = doc.pointer(&t.get.status).map(text);
        let status = state.as_deref().and_then(|s| self.ours(s));
        let assignee = t
            .get
            .assignee
            .as_ref()
            .and_then(|p| doc.pointer(p))
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
            .map(|a| match &t.assignee_prefix {
                Some(prefix) if !a.contains(':') => clip(&format!("{prefix}{a}"), MAX_KEY),
                _ => clip(a, MAX_KEY),
            });
        let updated_at = time(t.get.updated_at.as_ref().and_then(|p| doc.pointer(p)));
        let url = t
            .link
            .as_ref()
            .map(|l| fill_text(l, &vars, |v| encode(&text(v))));
        let understood = state.as_deref().is_none_or(str::is_empty) || status.is_some();
        Ok(Some((
            RemoteCase {
                key: key.to_owned(),
                url,
                status,
                assignee,
                updated_at,
            },
            understood,
        )))
    }

    fn vars(&self, case: &Case, key: Option<&str>) -> Vars<'static> {
        let t = &self.template.0;
        let option = |v: Option<String>| v.map_or(Value::Null, Value::String);
        let assignee = case.assignee.as_ref().map(|a| {
            t.assignee_prefix
                .as_deref()
                .and_then(|p| a.strip_prefix(p))
                .unwrap_or(a)
                .to_owned()
        });
        Vars::from([
            ("case_id", Value::String(case.id.to_string())),
            ("key", option(key.map(str::to_owned))),
            ("title", Value::String(case.title.clone())),
            ("description", option(case.description.clone())),
            (
                "status",
                option(t.status.get(case.status.as_str()).cloned()),
            ),
            (
                "severity",
                option(case.severity.map(|s| s.as_str().to_owned())),
            ),
            ("assignee", option(assignee)),
            (
                "tags",
                Value::Array(case.tags.iter().cloned().map(Value::String).collect()),
            ),
            ("resolution", option(case.resolution.clone())),
        ])
    }

    async fn upsert(&self, case: &Case, key: Option<&str>) -> Result<RemoteCase, String> {
        let t = &self.template.0;
        let id = case.id.to_string();
        let mut key = key.map(str::to_owned);
        if key.is_none() {
            // A creation whose answer was lost is found again rather than made twice.
            let vars = Vars::from([("case_id", Value::String(id.clone()))]);
            let found = self.get_json(&self.url(&t.find.path, &vars)).await?;
            key = found.as_ref().and_then(|d| key_at(d, &t.find.key));
        }
        let key = match key {
            Some(key) => {
                let mut vars = self.vars(case, Some(&key));
                if let Some((_, false)) = self.read(&key).await? {
                    // A state we do not know is somebody's decision: not overwritten.
                    vars.insert("status", Value::Null);
                }
                // One identifier a change: a tool that drops repeats must take the next one.
                let change = format!("{id}-{}", case.updated_at.unix_millis());
                self.send(&t.update, &vars, &change).await?;
                key
            }
            None => {
                let answer = self.send(&t.create, &self.vars(case, None), &id).await?;
                t.create
                    .key
                    .as_deref()
                    .and_then(|p| key_at(&answer, p))
                    .ok_or_else(|| "the case tool did not answer with a key".to_owned())?
            }
        };
        self.read(&key)
            .await?
            .map(|(remote, _)| remote)
            .ok_or_else(|| "the case is not where the case tool put it".to_owned())
    }
}

impl CaseToolSync for HttpCaseTool {
    fn system(&self) -> String {
        self.template.0.system.clone()
    }

    fn push<'a>(
        &'a self,
        case: &'a Case,
        key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<RemoteCase, String>> {
        Box::pin(self.upsert(case, key))
    }

    fn pull<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<RemoteCase>, String>> {
        Box::pin(async move { Ok(self.read(key).await?.map(|(remote, _)| remote)) })
    }

    fn comments(&self) -> bool {
        self.template.0.comment.is_some()
    }

    fn comment<'a>(
        &'a self,
        key: &'a str,
        item: &'a CaseItem,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let Some(request) = &self.template.0.comment else {
                return Ok(false);
            };
            let note = item.text.clone().unwrap_or_default();
            let note = match (&item.kind, &item.ref_id) {
                (CaseItemKind::Note, _) | (_, None) => note,
                (kind, Some(of)) => format!("[{} {of}] {note}", kind.as_str()),
            };
            let id = item.id.to_string();
            let vars = Vars::from([
                ("key", Value::String(key.to_owned())),
                ("comment", Value::String(note)),
                ("comment_id", Value::String(id.clone())),
            ]);
            self.send(request, &vars, &id).await?;
            Ok(true)
        })
    }
}
