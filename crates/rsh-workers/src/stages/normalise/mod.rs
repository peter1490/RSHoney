//! Normalise: canonical forms of attacker-supplied text, beside the raw values.
//!
//! Nothing in the event is changed. For each field worth it the stage records, in
//! `annotations.normalised`, a canonical value, the decoding layers peeled (percent, `%u`, `+`,
//! HTML references, backslashes), and flags (traversal, double encoding, invalid or overlong
//! UTF-8, Latin-1 repair, null bytes, control characters…), with a reference to the source
//! field so the raw input is always one lookup away. Headers get canonical names and values,
//! user agents and command lines are tokenised. Every transformation is bounded (input bytes,
//! decoding depth, path segments, tokens).
//!
//! Canonical forms are what later stages match on (attribution rules, novelty, alert rules), so
//! that `%2e%2e%2f`, `..%c0%af` and `..\` all read as `../`.

mod decode;
mod tokens;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use decode::{Decoded, Limits, canonical_path, decode_layers, repair};
pub use tokens::{command_line, user_agent};

use crate::annotations::{FieldRef, NormFlag, NormalisedField, NormalisedForms, NormalisedHeader};
use crate::error::WorkerError;
use crate::item::{WorkItem, caps};
use crate::partition::Partition;
use crate::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};

/// Stage name.
pub const NAME: &str = "normalise";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "canonical forms of paths, queries, headers, user agents and command lines",
    needs: &[caps::EVENT],
    produces: &[caps::NORMALISED],
    after: &["ingest"],
    before: &[],
    partition: Partition::Any,
    budget: Duration::from_millis(500),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

/// `stages.normalise` configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NormaliseConfig {
    /// Most decoding layers peeled per value.
    pub max_depth: usize,
    /// Most bytes of a value considered.
    pub max_value_bytes: usize,
    /// Most path segments kept.
    pub max_segments: usize,
    /// Most tokens per user agent or command line.
    pub max_tokens: usize,
    /// Most headers normalised per event.
    pub max_headers: usize,
}

impl Default for NormaliseConfig {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_value_bytes: 16 * 1024,
            max_segments: 256,
            max_tokens: 256,
            max_headers: 128,
        }
    }
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: NormaliseConfig = setup.parse_config()?;
        if cfg.max_depth > 16 || cfg.max_value_bytes > 1024 * 1024 || cfg.max_tokens > 65_536 {
            return Err(WorkerError::setup(NAME, "limits too high"));
        }
        let cfg = Arc::new(cfg);
        Ok(Arc::new(
            move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(Normalise { cfg: cfg.clone() }))
            },
        ) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// The normalise stage.
pub struct Normalise {
    cfg: Arc<NormaliseConfig>,
}

fn sorted(mut f: Vec<NormFlag>) -> Vec<NormFlag> {
    f.sort();
    f.dedup();
    f
}

impl Normalise {
    fn limits(&self) -> Limits {
        Limits {
            max_depth: self.cfg.max_depth,
            max_bytes: self.cfg.max_value_bytes,
            max_segments: self.cfg.max_segments,
        }
    }

    /// A request target or URL: path canonicalised, query decoded with `+` as space.
    fn target(&self, path: &str, raw: &str) -> NormalisedField {
        let lim = self.limits();
        let (p, q) = match raw.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw, None),
        };
        let mut d = decode_layers(p, false, false, lim);
        let mut flags = std::mem::take(&mut d.flags);
        let mut layers = std::mem::take(&mut d.layers);
        let mut value = canonical_path(&d.value, lim, &mut layers, &mut flags);
        if let Some(q) = q {
            let dq = decode_layers(q, true, true, lim);
            value.push('?');
            value.push_str(&dq.value);
            flags.extend(dq.flags);
            for l in dq.layers {
                if !layers.contains(&l) {
                    layers.push(l);
                }
            }
        }
        NormalisedField {
            source: FieldRef {
                path: path.to_owned(),
                index: None,
            },
            value,
            layers,
            flags: sorted(flags),
            raw_len: raw.len(),
        }
    }

    /// A plain text value: decoding layers (optionally HTML) and charset flags.
    fn text(&self, path: &str, raw: &str, plus: bool, html: bool) -> NormalisedField {
        let d = decode_layers(raw, plus, html, self.limits());
        NormalisedField {
            source: FieldRef {
                path: path.to_owned(),
                index: None,
            },
            value: d.value,
            layers: d.layers,
            flags: sorted(d.flags),
            raw_len: raw.len(),
        }
    }

    fn headers(&self, headers: &[rsh_core::event::rshoney::HeaderField]) -> Vec<NormalisedHeader> {
        let mut out: Vec<NormalisedHeader> = Vec::new();
        for (i, h) in headers.iter().take(self.cfg.max_headers).enumerate() {
            let raw_name = h.name.as_deref().unwrap_or("");
            let raw_value = h.value.as_deref().unwrap_or("");
            let name = raw_name.trim().to_ascii_lowercase();
            let mut flags = Vec::new();
            let trimmed: String = raw_value.chars().take(self.cfg.max_value_bytes).collect();
            let folded = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            if folded != raw_value {
                flags.push(NormFlag::WhitespaceFolded);
            }
            if trimmed.len() < raw_value.len() {
                flags.push(NormFlag::Truncated);
            }
            decode::char_flags(&folded, &mut flags);
            decode::char_flags(raw_name, &mut flags);
            if out.iter().any(|o| o.name == name) {
                flags.push(NormFlag::RepeatedHeader);
            }
            out.push(NormalisedHeader {
                index: u32::try_from(i).unwrap_or(u32::MAX),
                name,
                value: folded,
                flags: sorted(flags),
            });
        }
        out
    }
}

#[async_trait]
impl Stage for Normalise {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        let mut forms = NormalisedForms::default();
        if let Some(url) = &ev.url {
            if let Some(o) = &url.original {
                forms.fields.push(self.target("url.original", o));
            }
            if let Some(p) = &url.path {
                forms.fields.push(self.target("url.path", p));
            }
            if let Some(q) = &url.query {
                forms.fields.push(self.text("url.query", q, true, true));
            }
        }
        let r = &ev.rshoney;
        if let Some(http) = &r.http {
            if let Some(t) = &http.raw_target {
                forms.fields.push(self.target("rshoney.http.raw_target", t));
            }
            if let Some(h) = &http.request_headers {
                forms.headers = self.headers(h);
            }
        }
        if let Some(ua) = ev.user_agent.as_ref().and_then(|u| u.original.as_deref()) {
            forms.user_agent = Some(user_agent(ua, self.cfg.max_tokens));
        }
        let mut cmds: Vec<(&str, &str)> = Vec::new();
        if let Some(c) = ev.process.as_ref().and_then(|p| p.command_line.as_deref()) {
            cmds.push(("process.command_line", c));
        }
        if let Some(c) = r
            .ssh
            .as_ref()
            .and_then(|s| s.exec.as_ref())
            .and_then(|e| e.command.as_deref())
        {
            cmds.push(("rshoney.ssh.exec.command", c));
        }
        if let Some(l) = &r.line {
            if l.protocol.as_deref() == Some("telnet")
                && let Some(raw) = l.raw.as_deref()
            {
                cmds.push(("rshoney.line.raw", raw));
            }
            if let Some(a) = l.argument.as_deref() {
                forms
                    .fields
                    .push(self.text("rshoney.line.argument", a, false, false));
            }
        }
        for (path, c) in cmds {
            let d = decode_layers(c, false, false, self.limits());
            let mut t = command_line(
                FieldRef {
                    path: path.to_owned(),
                    index: None,
                },
                &d.value,
                self.cfg.max_tokens,
            );
            t.flags.extend(d.flags);
            t.flags = sorted(std::mem::take(&mut t.flags));
            forms.commands.push(t);
        }
        if let Some(f) = r.ldap.as_ref().and_then(|l| l.filter.as_deref()) {
            forms
                .fields
                .push(self.text("rshoney.ldap.filter", f, false, false));
        }
        if let Some(s) = r.db.as_ref().and_then(|d| d.statement.as_deref()) {
            forms
                .fields
                .push(self.text("rshoney.db.statement", s, false, false));
        }
        if let Some(u) = ev.user.as_ref().and_then(|u| u.name.as_deref()) {
            forms.fields.push(self.text("user.name", u, false, false));
        }
        for f in &forms.fields {
            for flag in &f.flags {
                if matches!(
                    flag,
                    NormFlag::Traversal
                        | NormFlag::DoubleEncoding
                        | NormFlag::OverlongUtf8
                        | NormFlag::NullByte
                        | NormFlag::DepthExceeded
                ) {
                    let code = serde_json::to_value(flag)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    if !item.annotations.has_flag(&code) {
                        item.annotations
                            .flag(NAME, &code, Some(f.source.path.clone()));
                    }
                }
            }
        }
        item.annotations.normalised = Some(forms);
        Ok(())
    }
}
