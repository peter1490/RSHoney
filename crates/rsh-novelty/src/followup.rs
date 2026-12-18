//! Follow-up correlation: behaviour that presumes an earlier request succeeded.
//!
//! Requests are kept, briefly and under caps, in two kinds of windows: per session and per
//! (source, decoy). Three behaviours are detected:
//!
//! * **payload echo** — a later request uses a path, file name or account name that first
//!   appeared *inside* an earlier request's payload (a dropped file, a callback route, a newly
//!   created account);
//! * **second stage** — after a quiet gap, the same source sends a different request following
//!   a high-scoring one, without walking a list; it is a *fixed delay* when the same pair of
//!   templates was seen in another window with the same gap (within tolerance);
//! * **return to the candidate** — the source comes back after an absence and touches nothing
//!   but the template it sent before.
//!
//! Time comes from the observations only, so the tracker is deterministic.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::descriptor::CompiledMarkers;
use crate::features::{Prepared, Role};
use crate::hashing::hash64;
use crate::observation::{Millis, Observation};
use crate::span::Span;

/// Caps and thresholds of the follow-up tracker.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FollowUpConfig {
    /// A window is forgotten after this much inactivity.
    pub window_idle_ms: u64,
    /// Windows kept (least recently active dropped first).
    pub max_windows: usize,
    /// Requests remembered per window (oldest dropped first).
    pub max_entries: usize,
    /// Shortest quiet gap that counts as a second stage.
    pub min_gap_ms: u64,
    /// Longest gap that still counts as a second stage.
    pub max_stage_gap_ms: u64,
    /// A window touching more distinct templates than this is walking a list, not staging.
    pub max_stage_templates: usize,
    /// Absence after which a request counts as a return.
    pub return_gap_ms: u64,
    /// Two delays are "the same" within `max(tolerance_ms, tolerance_ratio × delay)`.
    pub delay_tolerance_ms: u64,
    /// Relative delay tolerance.
    pub delay_tolerance_ratio: f64,
    /// Template pairs whose delays are remembered.
    pub max_pairs: usize,
    /// Delays remembered per template pair.
    pub max_delays_per_pair: usize,
    /// Earlier requests must have scored at least this for a second stage or a return.
    pub min_trigger_score: f64,
    /// Bytes of the later request kept as evidence.
    pub max_raw: usize,
    /// References extracted from one request.
    pub max_references: usize,
}

impl Default for FollowUpConfig {
    fn default() -> Self {
        Self {
            window_idle_ms: 6 * 3600 * 1000,
            max_windows: 10_000,
            max_entries: 16,
            min_gap_ms: 2_000,
            max_stage_gap_ms: 600_000,
            max_stage_templates: 3,
            return_gap_ms: 600_000,
            delay_tolerance_ms: 1_000,
            delay_tolerance_ratio: 0.05,
            max_pairs: 4_096,
            max_delays_per_pair: 8,
            min_trigger_score: 20.0,
            max_raw: 8 * 1024,
            max_references: 64,
        }
    }
}

/// What kind of token a payload introduced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// A file name with a known extension.
    File,
    /// An absolute path.
    Path,
    /// The last segment of a path.
    Segment,
    /// An account name.
    Account,
}

/// A token introduced by a payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Token {
    /// What it is.
    pub kind: TokenKind,
    /// Lower case.
    pub value: String,
}

/// What a later request refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefKind {
    /// A path in a later request.
    Path,
    /// One path segment (file name) in a later request.
    Segment,
    /// A parameter or header value in a later request.
    Value,
    /// A user name in a later request (Basic auth or credential).
    User,
}

/// A reference of a later request: a path, segment, value or user name (lower case).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// What it is.
    pub kind: RefKind,
    /// Normalised value (lower case, decoded).
    pub value: String,
    /// Where it is in the request, when known.
    pub span: Option<Span>,
}

/// A follow-up behaviour.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FollowUpKind {
    /// A later request used a token the earlier payload introduced.
    PayloadEcho {
        /// The token echoed.
        token: Token,
    },
    /// A quiet gap then a new request shape; `fixed_delay` when the delay recurs across sources.
    SecondStage {
        /// Quiet gap before the later request.
        delay_ms: u64,
        /// The same template pair recurred with the same delay from another source.
        fixed_delay: bool,
    },
    /// The source came back after an absence and touched only this request shape.
    ReturnedToCandidate {
        /// Absence before the return.
        absence_ms: u64,
    },
}

impl FollowUpKind {
    /// Snake-case name.
    pub fn name(&self) -> &'static str {
        match self {
            FollowUpKind::PayloadEcho { .. } => "payload_echo",
            FollowUpKind::SecondStage { .. } => "second_stage",
            FollowUpKind::ReturnedToCandidate { .. } => "returned_to_candidate",
        }
    }

    /// One-line description.
    pub fn describe(&self) -> String {
        match self {
            FollowUpKind::PayloadEcho { token } => format!(
                "a later request used the {} {:?} that first appeared inside this payload",
                match token.kind {
                    TokenKind::File => "file name",
                    TokenKind::Path => "path",
                    TokenKind::Segment => "path segment",
                    TokenKind::Account => "account name",
                },
                token.value
            ),
            FollowUpKind::SecondStage {
                delay_ms,
                fixed_delay,
            } => format!(
                "a second stage followed after {:.1} s{}",
                *delay_ms as f64 / 1000.0,
                if *fixed_delay {
                    ", the same delay as seen from another source"
                } else {
                    ""
                }
            ),
            FollowUpKind::ReturnedToCandidate { absence_ms } => format!(
                "the source came back after {:.0} min and touched only this request shape",
                *absence_ms as f64 / 60_000.0
            ),
        }
    }
}

/// Evidence of a follow-up, attached to the earlier request's candidate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FollowUpEvidence {
    /// What was seen.
    pub kind: FollowUpKind,
    /// Earlier observation id.
    pub earlier_obs: String,
    /// Later observation id.
    pub later_obs: String,
    /// Time of the later request.
    pub later_at: Millis,
    /// Delay between the two.
    pub delay_ms: u64,
    /// Template of the later request.
    pub later_template: String,
    /// Protocol of the later request.
    pub later_protocol: String,
    /// The later request (capped), for replay.
    #[serde(with = "crate::b64serde::bytes")]
    pub later_raw: Bytes,
    /// The later request was cut at `max_raw`.
    pub later_raw_truncated: bool,
    /// Where the echoed token appears in the later request.
    pub later_span: Option<Span>,
}

/// A link from a later request back to an earlier one.
#[derive(Clone, Debug, PartialEq)]
pub struct FollowUpLink {
    /// Window key.
    pub window: String,
    /// Earlier observation id.
    pub earlier_obs: String,
    /// Earlier template id.
    pub earlier_template: String,
    /// Earlier request's candidate, if it had one.
    pub earlier_candidate: Option<String>,
    /// The evidence.
    pub evidence: FollowUpEvidence,
}

/// One request remembered in a window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Observation id.
    pub obs: String,
    /// When.
    pub at: Millis,
    /// Template id.
    pub template: String,
    /// Its score.
    pub score: f64,
    /// Its candidate, if any.
    pub candidate: Option<String>,
    /// Tokens its payload introduced.
    pub tokens: Vec<Token>,
    /// Already linked as the trigger of a second stage.
    pub stage_linked: bool,
    /// Already linked by a payload echo.
    pub echo_linked: bool,
}

/// A window of recent requests.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Window {
    /// Last activity.
    pub last_at: Millis,
    /// Recent requests, oldest first.
    pub entries: VecDeque<Entry>,
    /// A return was already reported for this window.
    pub returned_linked: bool,
}

/// Serialisable tracker state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FollowUpSnapshot {
    /// Windows by key.
    pub windows: Vec<(String, Window)>,
    /// Delay pairs, oldest first.
    pub pairs: Vec<PairDelays>,
}

/// Delays remembered between two templates (for fixed-delay second stages).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairDelays {
    /// Earlier template.
    pub earlier: String,
    /// Later template.
    pub later: String,
    /// `(delay ms, source hash)` pairs.
    pub delays: Vec<(u64, u64)>,
}

/// The later request as seen by the tracker.
#[derive(Clone, Debug)]
pub struct LaterRequest<'a> {
    /// The observation.
    pub obs: &'a Observation,
    /// Its template id.
    pub template: &'a str,
    /// Its score.
    pub score: f64,
    /// Its candidate, if any.
    pub candidate: Option<&'a str>,
    /// Tokens its payload introduces.
    pub introduced: Vec<Token>,
    /// Tokens it references.
    pub references: Vec<Reference>,
}

/// Follow-up tracker.
#[derive(Clone, Debug)]
pub struct FollowUpTracker {
    cfg: FollowUpConfig,
    windows: BTreeMap<String, Window>,
    lru: BTreeSet<(Millis, String)>,
    pairs: BTreeMap<(String, String), VecDeque<(u64, u64)>>,
    pair_order: VecDeque<(String, String)>,
}

impl FollowUpTracker {
    /// An empty tracker.
    pub fn new(cfg: FollowUpConfig) -> Self {
        Self {
            cfg,
            windows: BTreeMap::new(),
            lru: BTreeSet::new(),
            pairs: BTreeMap::new(),
            pair_order: VecDeque::new(),
        }
    }

    /// Number of live windows.
    pub fn window_count(&self) -> usize {
        self.windows.len()
    }

    /// Window keys an observation belongs to.
    pub fn window_keys(obs: &Observation) -> Vec<String> {
        let c = &obs.context;
        let mut keys = Vec::with_capacity(2);
        keys.push(format!("d:{}|{}", c.source, c.decoy));
        if !c.session.is_empty() {
            keys.push(format!("s:{}", c.session));
        }
        keys
    }

    /// Correlates a later request with the windows it belongs to, then remembers it.
    pub fn observe(&mut self, later: &LaterRequest<'_>) -> Vec<FollowUpLink> {
        let obs = later.obs;
        let at = obs.at;
        let mut links: Vec<FollowUpLink> = Vec::new();
        let mut seen: BTreeSet<(String, &'static str)> = BTreeSet::new();
        let raw_cap = obs.raw.len().min(self.cfg.max_raw);
        let later_raw = obs.raw.slice(..raw_cap);
        let truncated = raw_cap < obs.raw.len();
        let make = |kind: FollowUpKind, e: &Entry, span: Option<Span>| FollowUpEvidence {
            kind,
            earlier_obs: e.obs.clone(),
            later_obs: obs.id.clone(),
            later_at: at,
            delay_ms: at.since(e.at),
            later_template: later.template.to_owned(),
            later_protocol: obs.protocol.clone(),
            later_raw: later_raw.clone(),
            later_raw_truncated: truncated,
            later_span: span,
        };
        for key in Self::window_keys(obs) {
            let source_window = key.starts_with("d:");
            let wid = hash64(key.as_bytes(), 7);
            let mut stage: Option<(String, String, u64)> = None;
            if let Some(w) = self.windows.get_mut(&key) {
                // Payload echo.
                for e in w.entries.iter_mut() {
                    if e.obs == obs.id || e.at > at || e.echo_linked {
                        continue;
                    }
                    if let Some((tok, span)) = e
                        .tokens
                        .iter()
                        .find_map(|t| matches(t, &later.references).map(|s| (t.clone(), s)))
                        && seen.insert((e.obs.clone(), "echo"))
                    {
                        e.echo_linked = true;
                        links.push(FollowUpLink {
                            window: key.clone(),
                            earlier_obs: e.obs.clone(),
                            earlier_template: e.template.clone(),
                            earlier_candidate: e.candidate.clone(),
                            evidence: make(FollowUpKind::PayloadEcho { token: tok }, e, span),
                        });
                    }
                }
                if source_window {
                    let distinct = w
                        .entries
                        .iter()
                        .map(|e| e.template.as_str())
                        .chain(std::iter::once(later.template))
                        .collect::<BTreeSet<&str>>()
                        .len();
                    // Second stage: the last request was a trigger, a quiet gap, a new shape.
                    if let Some(last) = w.entries.back_mut() {
                        let gap = at.since(last.at);
                        if last.template != later.template
                            && last.score >= self.cfg.min_trigger_score
                            && !last.stage_linked
                            && distinct <= self.cfg.max_stage_templates
                            && gap >= self.cfg.min_gap_ms
                            && gap <= self.cfg.max_stage_gap_ms
                            && last.obs != obs.id
                        {
                            last.stage_linked = true;
                            stage = Some((last.template.clone(), last.obs.clone(), gap));
                        }
                    }
                    // Return only to the candidate shape.
                    let absence = at.since(w.last_at);
                    if absence >= self.cfg.return_gap_ms
                        && !w.returned_linked
                        && distinct == 1
                        && let Some(e) = w.entries.iter().rev().find(|e| {
                            e.template == later.template
                                && (e.candidate.is_some() || e.score >= self.cfg.min_trigger_score)
                        })
                        && seen.insert((e.obs.clone(), "return"))
                    {
                        links.push(FollowUpLink {
                            window: key.clone(),
                            earlier_obs: e.obs.clone(),
                            earlier_template: e.template.clone(),
                            earlier_candidate: e.candidate.clone(),
                            evidence: make(
                                FollowUpKind::ReturnedToCandidate {
                                    absence_ms: absence,
                                },
                                e,
                                None,
                            ),
                        });
                        w.returned_linked = true;
                    }
                }
            }
            if let Some((earlier_template, earlier_obs, gap)) = stage {
                let fixed = self.delay_seen_elsewhere(&earlier_template, later.template, gap, wid);
                self.remember_delay(&earlier_template, later.template, gap, wid);
                if let Some(e) = self
                    .windows
                    .get(&key)
                    .and_then(|w| w.entries.iter().find(|e| e.obs == earlier_obs))
                    && seen.insert((e.obs.clone(), "stage"))
                {
                    links.push(FollowUpLink {
                        window: key.clone(),
                        earlier_obs: e.obs.clone(),
                        earlier_template: e.template.clone(),
                        earlier_candidate: e.candidate.clone(),
                        evidence: make(
                            FollowUpKind::SecondStage {
                                delay_ms: gap,
                                fixed_delay: fixed,
                            },
                            e,
                            None,
                        ),
                    });
                }
            }
            self.remember(&key, later);
        }
        links
    }

    fn remember(&mut self, key: &str, later: &LaterRequest<'_>) {
        let at = later.obs.at;
        let entry = Entry {
            obs: later.obs.id.clone(),
            at,
            template: later.template.to_owned(),
            score: later.score,
            candidate: later.candidate.map(str::to_owned),
            tokens: later.introduced.clone(),
            stage_linked: false,
            echo_linked: false,
        };
        let mut w = match self.windows.remove(key) {
            Some(w) => {
                self.lru.remove(&(w.last_at, key.to_owned()));
                w
            }
            None => {
                while self.windows.len() >= self.cfg.max_windows.max(1) {
                    let Some((_, k)) = self.lru.pop_first() else {
                        break;
                    };
                    self.windows.remove(&k);
                }
                Window {
                    last_at: at,
                    entries: VecDeque::new(),
                    returned_linked: false,
                }
            }
        };
        if w.entries
            .back()
            .is_some_and(|e| e.template != entry.template)
        {
            w.returned_linked = false;
        }
        w.entries.push_back(entry);
        while w.entries.len() > self.cfg.max_entries.max(1) {
            w.entries.pop_front();
        }
        w.last_at = w.last_at.max(at);
        self.lru.insert((w.last_at, key.to_owned()));
        self.windows.insert(key.to_owned(), w);
    }

    fn tolerance(&self, d: u64) -> u64 {
        let r = (d as f64 * self.cfg.delay_tolerance_ratio).round() as u64;
        r.max(self.cfg.delay_tolerance_ms)
    }

    fn delay_seen_elsewhere(&self, a: &str, b: &str, gap: u64, wid: u64) -> bool {
        let tol = self.tolerance(gap);
        self.pairs
            .get(&(a.to_owned(), b.to_owned()))
            .is_some_and(|v| v.iter().any(|&(d, w)| w != wid && d.abs_diff(gap) <= tol))
    }

    fn remember_delay(&mut self, a: &str, b: &str, gap: u64, wid: u64) {
        let key = (a.to_owned(), b.to_owned());
        if !self.pairs.contains_key(&key) {
            while self.pairs.len() >= self.cfg.max_pairs.max(1) {
                let Some(old) = self.pair_order.pop_front() else {
                    break;
                };
                self.pairs.remove(&old);
            }
            self.pair_order.push_back(key.clone());
        }
        let v = self.pairs.entry(key).or_default();
        v.push_back((gap, wid));
        while v.len() > self.cfg.max_delays_per_pair.max(1) {
            v.pop_front();
        }
    }

    /// Records that an earlier request now belongs to a candidate.
    pub fn assign(&mut self, window: &str, obs: &str, candidate: &str) {
        if let Some(w) = self.windows.get_mut(window) {
            for e in w.entries.iter_mut().filter(|e| e.obs == obs) {
                e.candidate = Some(candidate.to_owned());
            }
        }
    }

    /// Re-points every entry naming candidate `from` to `to` (after `from` was merged into
    /// `to`), so later follow-ups attach to the surviving candidate.
    pub fn rename_candidate(&mut self, from: &str, to: &str) {
        for w in self.windows.values_mut() {
            for e in w.entries.iter_mut() {
                if e.candidate.as_deref() == Some(from) {
                    e.candidate = Some(to.to_owned());
                }
            }
        }
    }

    /// Forgets windows idle for longer than `window_idle_ms`.
    pub fn expire(&mut self, now: Millis) -> usize {
        let mut n = 0;
        while let Some((at, _)) = self.lru.first() {
            if now.since(*at) <= self.cfg.window_idle_ms {
                break;
            }
            if let Some((_, k)) = self.lru.pop_first() {
                self.windows.remove(&k);
                n += 1;
            }
        }
        n
    }

    /// Serialisable copy of the tracker.
    pub fn snapshot(&self) -> FollowUpSnapshot {
        FollowUpSnapshot {
            windows: self
                .windows
                .iter()
                .map(|(k, w)| (k.clone(), w.clone()))
                .collect(),
            pairs: self
                .pair_order
                .iter()
                .filter_map(|k| {
                    self.pairs.get(k).map(|v| PairDelays {
                        earlier: k.0.clone(),
                        later: k.1.clone(),
                        delays: v.iter().copied().collect(),
                    })
                })
                .collect(),
        }
    }

    /// Rebuilds a tracker from a snapshot.
    pub fn restore(cfg: FollowUpConfig, s: FollowUpSnapshot) -> Self {
        let mut t = Self::new(cfg);
        for (k, w) in s.windows {
            t.lru.insert((w.last_at, k.clone()));
            t.windows.insert(k, w);
        }
        for p in s.pairs {
            let key = (p.earlier, p.later);
            if t.pairs
                .insert(key.clone(), p.delays.into_iter().collect())
                .is_none()
            {
                t.pair_order.push_back(key);
            }
        }
        t
    }
}

fn matches(tok: &Token, refs: &[Reference]) -> Option<Option<Span>> {
    refs.iter()
        .find(|r| match tok.kind {
            TokenKind::File => {
                matches!(r.kind, RefKind::Segment | RefKind::Value) && r.value == tok.value
            }
            TokenKind::Segment => r.kind == RefKind::Segment && r.value == tok.value,
            TokenKind::Account => {
                matches!(r.kind, RefKind::User | RefKind::Value) && r.value == tok.value
            }
            TokenKind::Path => {
                r.kind == RefKind::Path && (r.value == tok.value || r.value.ends_with(&tok.value))
            }
        })
        .map(|r| r.span)
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._~/-".contains(&b)
}

/// References of a request: its path, path segments, parameter values and user name.
pub fn references(p: &Prepared<'_>, obs: &Observation, max: usize) -> Vec<Reference> {
    let mut out: Vec<Reference> = Vec::new();
    let push = |out: &mut Vec<Reference>, r: Reference| {
        if out.len() < max
            && !r.value.is_empty()
            && !out.iter().any(|x| x.kind == r.kind && x.value == r.value)
        {
            out.push(r);
        }
    };
    for f in &p.fields {
        let v = f.last();
        match f.role {
            Role::Path => {
                let s = String::from_utf8_lossy(v.bytes.get(..v.len().min(512)).unwrap_or(&[]))
                    .to_ascii_lowercase();
                let whole = s.trim_end_matches('/').to_owned();
                push(
                    &mut out,
                    Reference {
                        kind: RefKind::Path,
                        value: whole,
                        span: Some(f.span),
                    },
                );
                let mut start = 0usize;
                for i in 0..=v.len().min(512) {
                    if i == v.len().min(512) || v.bytes.get(i) == Some(&b'/') {
                        if i > start {
                            let seg = String::from_utf8_lossy(v.bytes.get(start..i).unwrap_or(&[]))
                                .to_ascii_lowercase();
                            let span = v.raw_span(start, i, f.layers.field_end);
                            push(
                                &mut out,
                                Reference {
                                    kind: RefKind::Segment,
                                    value: seg,
                                    span: Some(span),
                                },
                            );
                        }
                        start = i + 1;
                    }
                }
            }
            Role::QueryValue | Role::BodyParam => {
                if v.len() <= 128 {
                    let s = String::from_utf8_lossy(&v.bytes).to_ascii_lowercase();
                    push(
                        &mut out,
                        Reference {
                            kind: RefKind::Value,
                            value: s,
                            span: Some(f.span),
                        },
                    );
                }
            }
            Role::Raw => {
                for (s, e) in crate::decode::runs(&v.bytes, 3, 32, token_byte) {
                    let tok =
                        String::from_utf8_lossy(v.bytes.get(s..e.min(s + 128)).unwrap_or(&[]))
                            .to_ascii_lowercase();
                    let span = v.raw_span(s, e, f.layers.field_end);
                    push(
                        &mut out,
                        Reference {
                            kind: RefKind::Value,
                            value: tok,
                            span: Some(span),
                        },
                    );
                }
            }
            _ => {}
        }
    }
    let user = obs
        .context
        .credential_user
        .clone()
        .or_else(|| p.http.and_then(|v| v.basic_auth_user(p.raw)));
    if let Some(u) = user {
        let span = p.http.and_then(|v| {
            v.headers_named(p.raw, "authorization")
                .next()
                .map(|h| h.value)
        });
        push(
            &mut out,
            Reference {
                kind: RefKind::User,
                value: u.to_ascii_lowercase(),
                span,
            },
        );
    }
    out
}

/// Tokens a request's payload introduces (dropped files, callback paths, account names).
pub fn introduced_tokens(p: &Prepared<'_>, m: &CompiledMarkers, own: &[Reference]) -> Vec<Token> {
    let fu = &m.desc.follow_up;
    let min = fu.min_token_len.max(1);
    let max = fu.max_tokens_per_request;
    let mut out: BTreeSet<Token> = BTreeSet::new();
    let own_paths: BTreeSet<&str> = own
        .iter()
        .filter(|r| matches!(r.kind, RefKind::Path | RefKind::Segment))
        .map(|r| r.value.as_str())
        .collect();
    let add = |out: &mut BTreeSet<Token>, kind: TokenKind, value: String| {
        if out.len() < max
            && value.len() >= min
            && value.len() <= 256
            && !m.common_tokens.contains(&value)
            && !own_paths.contains(value.as_str())
        {
            out.insert(Token { kind, value });
        }
    };
    for f in &p.fields {
        if !matches!(
            f.role,
            Role::QueryValue | Role::BodyParam | Role::Body | Role::Raw
        ) {
            continue;
        }
        let v = f.last();
        if matches!(f.role, Role::QueryValue | Role::BodyParam) {
            let key = match &f.field {
                crate::span::Field::QueryValue(k) | crate::span::Field::BodyParam(k) => {
                    k.to_ascii_lowercase()
                }
                _ => String::new(),
            };
            if m.account_params.contains(&key)
                && v.len() <= 64
                && v.bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(b))
            {
                add(
                    &mut out,
                    TokenKind::Account,
                    String::from_utf8_lossy(&v.bytes).to_ascii_lowercase(),
                );
            }
        }
        for re in &m.account_commands {
            for cap in re.captures_iter(&v.bytes).take(4) {
                if let Some(g) = cap.get(1) {
                    add(
                        &mut out,
                        TokenKind::Account,
                        String::from_utf8_lossy(g.as_bytes()).to_ascii_lowercase(),
                    );
                }
            }
        }
        for (s, e) in crate::decode::runs(&v.bytes, min, 256, token_byte) {
            let run = v.bytes.get(s..e.min(s + 256)).unwrap_or(&[]);
            if run.starts_with(b"//") {
                continue; // a host: outbound, not something the decoy will see again
            }
            let lower = String::from_utf8_lossy(run).to_ascii_lowercase();
            let last = lower.rsplit('/').next().unwrap_or("").to_owned();
            let ext = last
                .rsplit_once('.')
                .map(|(stem, ext)| (stem.to_owned(), ext.to_owned()));
            let is_file = ext
                .as_ref()
                .is_some_and(|(stem, ext)| !stem.is_empty() && m.file_extensions.contains(ext));
            if is_file {
                add(&mut out, TokenKind::File, last.clone());
            }
            if lower.starts_with('/') && lower.len() > 1 {
                let path = lower.trim_end_matches('/').to_owned();
                if !path.is_empty() {
                    add(&mut out, TokenKind::Path, path);
                }
                if !is_file && !last.contains('.') {
                    add(&mut out, TokenKind::Segment, last);
                }
            }
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::MarkerDescriptor;
    use crate::features::prepare;
    use crate::http::{HttpLimits, parse_http};
    use crate::observation::ObservationContext;

    fn obs(id: &str, at: u64, src: &str, raw: &[u8]) -> Observation {
        let ctx = ObservationContext {
            decoy: "d1".into(),
            product: "p".into(),
            source: src.parse().unwrap(),
            session: format!("ses-{src}-{at}"),
            ..Default::default()
        };
        Observation::new(id, Millis(at), "http", raw.to_vec(), ctx)
    }

    fn later<'a>(
        o: &'a Observation,
        m: &CompiledMarkers,
        template: &'a str,
        score: f64,
    ) -> LaterRequest<'a> {
        let v = parse_http(&o.raw, &HttpLimits::default());
        let p = prepare(&o.raw, Some(&v), "http", m);
        let refs = references(&p, o, 64);
        let toks = introduced_tokens(&p, m, &refs);
        LaterRequest {
            obs: o,
            template,
            score,
            candidate: None,
            introduced: toks,
            references: refs,
        }
    }

    #[test]
    fn dropped_file_is_echoed() {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let mut t = FollowUpTracker::new(FollowUpConfig::default());
        let a = obs("a", 1_000, "203.0.113.9", b"POST /x HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncmd=echo+x+%3E+%2Fvar%2Fwww%2Fq7zk.jsp");
        let la = later(&a, &m, "tA", 50.0);
        assert!(
            la.introduced
                .iter()
                .any(|t| t.kind == TokenKind::File && t.value == "q7zk.jsp"),
            "{:?}",
            la.introduced
        );
        assert!(t.observe(&la).is_empty());
        let b = obs("b", 5_000, "203.0.113.9", b"GET /q7zk.jsp HTTP/1.1\r\n\r\n");
        let links = t.observe(&later(&b, &m, "tB", 5.0));
        let echo = links
            .iter()
            .find(|l| matches!(l.evidence.kind, FollowUpKind::PayloadEcho { .. }))
            .unwrap();
        assert_eq!(echo.earlier_obs, "a");
        let span = echo.evidence.later_span.unwrap();
        assert_eq!(span.slice(&b.raw), b"q7zk.jsp");
    }

    #[test]
    fn created_account_is_echoed() {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let mut t = FollowUpTracker::new(FollowUpConfig::default());
        let a = obs(
            "a",
            0,
            "203.0.113.9",
            b"GET /cgi?c=x%3Buseradd+svcbk9 HTTP/1.1\r\n\r\n",
        );
        t.observe(&later(&a, &m, "tA", 50.0));
        // "svcbk9:pw" in base64.
        let b = obs(
            "b",
            9_000,
            "203.0.113.9",
            b"GET /admin HTTP/1.1\r\nAuthorization: Basic c3ZjYms5OnB3\r\n\r\n",
        );
        let links = t.observe(&later(&b, &m, "tB", 0.0));
        assert!(links.iter().any(|l| matches!(&l.evidence.kind, FollowUpKind::PayloadEcho { token } if token.kind == TokenKind::Account)), "{links:?}");
    }

    #[test]
    fn second_stage_and_fixed_delay() {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let mut t = FollowUpTracker::new(FollowUpConfig::default());
        for (i, src) in ["203.0.113.1", "203.0.113.2"].iter().enumerate() {
            let base = 100_000 * i as u64;
            let a = obs(
                &format!("a{i}"),
                base,
                src,
                b"POST /trigger HTTP/1.1\r\n\r\n",
            );
            t.observe(&later(&a, &m, "tA", 60.0));
            let b = obs(
                &format!("b{i}"),
                base + 30_000,
                src,
                b"GET /stage2 HTTP/1.1\r\n\r\n",
            );
            let links = t.observe(&later(&b, &m, "tB", 0.0));
            let stage = links
                .iter()
                .find_map(|l| match l.evidence.kind {
                    FollowUpKind::SecondStage {
                        delay_ms,
                        fixed_delay,
                    } => Some((delay_ms, fixed_delay)),
                    _ => None,
                })
                .unwrap();
            assert_eq!(stage.0, 30_000);
            assert_eq!(
                stage.1,
                i == 1,
                "fixed delay only once seen from another source"
            );
        }
    }

    #[test]
    fn list_walkers_do_not_stage_and_returns_are_seen() {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let mut t = FollowUpTracker::new(FollowUpConfig::default());
        let mut links = Vec::new();
        for i in 0..10u64 {
            let o = obs(
                &format!("w{i}"),
                i * 5_000,
                "198.51.100.3",
                format!("GET /p{i} HTTP/1.1\r\n\r\n").as_bytes(),
            );
            let tpl = format!("t{i}");
            links.extend(t.observe(&later(&o, &m, &tpl, 60.0)));
        }
        // The first steps of a walk cannot be told from staging; once the window holds more
        // than `max_stage_templates` shapes, no second stage is reported.
        let stages: Vec<&FollowUpLink> = links
            .iter()
            .filter(|l| matches!(l.evidence.kind, FollowUpKind::SecondStage { .. }))
            .collect();
        assert!(stages.len() <= 2, "{stages:?}");
        assert!(
            stages
                .iter()
                .all(|l| ["w1", "w2"].contains(&l.evidence.later_obs.as_str()))
        );

        let a = obs("r1", 0, "192.0.2.10", b"POST /only HTTP/1.1\r\n\r\n");
        t.observe(&later(&a, &m, "tOnly", 70.0));
        let b = obs(
            "r2",
            3_600_000,
            "192.0.2.10",
            b"POST /only HTTP/1.1\r\n\r\n",
        );
        let links = t.observe(&later(&b, &m, "tOnly", 70.0));
        assert!(
            links
                .iter()
                .any(|l| matches!(l.evidence.kind, FollowUpKind::ReturnedToCandidate { .. })),
            "{links:?}"
        );
    }

    #[test]
    fn windows_are_bounded_and_expire() {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let cfg = FollowUpConfig {
            max_windows: 50,
            ..FollowUpConfig::default()
        };
        let mut t = FollowUpTracker::new(cfg);
        for i in 0..1000u32 {
            let src = format!("10.0.{}.{}", i / 256, i % 256);
            let o = obs(
                &format!("o{i}"),
                u64::from(i),
                &src,
                b"GET / HTTP/1.1\r\n\r\n",
            );
            t.observe(&later(&o, &m, "t", 0.0));
        }
        assert!(t.window_count() <= 50);
        assert!(t.expire(Millis(10 * 3600 * 1000)) > 0);
        assert_eq!(t.window_count(), 0);
        let snap = t.snapshot();
        let back = FollowUpTracker::restore(FollowUpConfig::default(), snap.clone());
        assert_eq!(back.snapshot(), snap);
    }
}
