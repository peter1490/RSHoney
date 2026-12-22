//! Extraction of the classifier's [`SessionFeatures`] from what a session (or one source over
//! a period) did, so the caller no longer computes them.
//!
//! A [`FeatureExtractor`] is built once from a [`FeatureConfig`] (shareable, immutable); each
//! session keeps a [`FeatureTracker`] (serde, bounded) that the extractor updates:
//!
//! * [`FeatureExtractor::observe`] with every [`Observation`] and, when available, its
//!   [`Attribution`]: request count, user agents, targets, behaviours, exploits, timing,
//!   interactive commands, tool, furthest stage, automatic follow-up, organisation-specific
//!   names and reuse of disclosed information;
//! * [`FeatureExtractor::observe_response`] with what the decoy answered (the bytes the
//!   attacker saw), which is where *disclosed* information comes from;
//! * [`FeatureExtractor::observe_decoy`] to declare a decoy branded (or not) when the
//!   configured lists do not say;
//! * [`FeatureExtractor::set_network`] with enrichment (AS, reverse DNS);
//! * [`FeatureExtractor::features`] gives the [`SessionFeatures`] to classify.
//!
//! **Adaptation events**: tokens (runs of letters, digits, `.`, `_`, `-`, at least
//! `min_disclosed_token` long) that a response disclosed and that the client had not sent
//! before are remembered; a later request that uses one of them is an adaptation event
//! (counted once per observation, each token once).
//!
//! **Organisation-specific names**: the configured `org_terms` and `org_domains` (substring,
//! case-insensitive, as written or with percent, `+` and `\uXXXX` escapes decoded) found in
//! what the client sent, and credentials whose user name is in
//! `org_usernames` (domain prefix or suffix ignored). A term the decoy itself disclosed
//! earlier in the session does not count (reusing it is adaptation, not prior knowledge).
//! The count is the number of distinct terms and user names.
//!
//! **Branded share**: distinct targets that are branded (decoy id in `branded_decoys`,
//! persona in `branded_personas`, or declared with `observe_decoy`) over distinct targets.
//!
//! Every set is bounded by the configuration; a full set stops growing (the counters it
//! feeds then under-count, never over-count, except the adaptation filter: a request
//! vocabulary that is full no longer hides tokens the client sent first).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use rsh_base::CapturedSecret;
use serde::{Deserialize, Serialize};

use crate::classify::SessionFeatures;
use crate::combine::Attribution;
use crate::observation::Observation;
use crate::session::timing_stats;
use crate::stage::Stage;
use crate::transform::url_decode_all;

/// Settings of feature extraction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FeatureConfig {
    /// Organisation-specific terms (brand and product code names, internal host names…),
    /// matched case-insensitively as substrings of what the client sent.
    pub org_terms: Vec<String>,
    /// Organisation domains, matched like terms (`user@domain`, URLs, credential domains).
    pub org_domains: Vec<String>,
    /// Names the decoys present themselves by: host names, mail and Windows domains. A
    /// term or domain found in one of them is no evidence of targeting, wherever the client
    /// sends it. Names that arrive as `Host`, `:authority`, TLS SNI or in an absolute
    /// request target are treated the same way without being listed here, since anyone who
    /// reaches the decoy by name has to send them.
    pub own_names: Vec<String>,
    /// User names of the organisation (compared case-insensitively, without a `DOMAIN\`
    /// prefix or an `@domain` suffix).
    pub org_usernames: Vec<String>,
    /// Decoy identifiers that are branded.
    pub branded_decoys: Vec<String>,
    /// Persona identifiers that are branded.
    pub branded_personas: Vec<String>,
    /// Protocols whose commands count as interactive commands (`ssh`, `telnet`…). Commands
    /// of an observation attributed to the interactive stage count too.
    pub interactive_protocols: Vec<String>,
    /// Shortest disclosed token that counts for adaptation.
    pub min_disclosed_token: usize,
    /// Longest token considered.
    pub max_token: usize,
    /// Ignore tokens made only of digits (timestamps, sizes) for adaptation.
    pub ignore_numeric_tokens: bool,
    /// Tokens never counted for adaptation (compared lower-case).
    pub common_tokens: Vec<String>,
    /// Disclosed tokens remembered per session.
    pub max_disclosed_tokens: usize,
    /// Tokens the client sent, remembered per session (to tell reuse from repetition).
    pub max_request_vocabulary: usize,
    /// Bytes of one response examined.
    pub max_response_bytes: usize,
    /// Bytes of one observation's request material examined.
    pub max_request_bytes: usize,
    /// Distinct values kept per set (targets, behaviours, exploits, organisation names).
    pub max_distinct: usize,
    /// Distinct user agents kept.
    pub max_user_agents: usize,
    /// Characters kept per user agent.
    pub max_user_agent_chars: usize,
    /// Observation timestamps kept for the timing statistics.
    pub max_timing_samples: usize,
    /// A payload-delivery or execution stage this soon after a trigger is an automatic
    /// follow-up.
    pub follow_up_window_ms: u64,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            org_terms: Vec::new(),
            org_domains: Vec::new(),
            own_names: Vec::new(),
            org_usernames: Vec::new(),
            branded_decoys: Vec::new(),
            branded_personas: Vec::new(),
            interactive_protocols: vec!["ssh".into(), "telnet".into()],
            min_disclosed_token: crate::defaults::MIN_DISCLOSED_TOKEN,
            max_token: 128,
            ignore_numeric_tokens: true,
            common_tokens: Vec::new(),
            max_disclosed_tokens: 4_096,
            max_request_vocabulary: 16_384,
            max_response_bytes: 65_536,
            max_request_bytes: 65_536,
            max_distinct: 1_024,
            max_user_agents: 32,
            max_user_agent_chars: 256,
            max_timing_samples: 512,
            follow_up_window_ms: crate::defaults::FOLLOW_UP_WINDOW_MS,
        }
    }
}

/// Per-session extraction state (serialisable, bounded by the [`FeatureConfig`]).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeatureTracker {
    /// Source address (first seen).
    pub source_ip: Option<IpAddr>,
    /// Autonomous system (enrichment).
    pub asn: Option<u32>,
    /// Reverse DNS name (enrichment).
    pub reverse_dns: Option<String>,
    /// Whether the reverse name is forward-confirmed.
    pub reverse_dns_confirmed: bool,
    /// Observations seen.
    pub observations: u64,
    /// Distinct user agents.
    pub user_agents: Vec<String>,
    /// Distinct targets (decoy id, or `address:port`).
    pub targets: BTreeSet<String>,
    /// Targets known to be branded.
    pub branded: BTreeSet<String>,
    /// Behaviour hashes.
    pub behaviours: BTreeSet<u64>,
    /// Vulnerabilities attempted.
    pub exploits: BTreeSet<String>,
    /// Observation timestamps (ms), in order.
    pub timestamps: VecDeque<u64>,
    /// Interactive commands seen.
    pub interactive_commands: u64,
    /// Adaptation events.
    pub adaptation_events: u64,
    /// Organisation-specific names and user names used (labels).
    pub org_names: BTreeSet<String>,
    /// Organisation terms the decoy disclosed in this session (pattern indexes).
    pub org_disclosed: BTreeSet<u32>,
    /// Hashes of tokens the decoy disclosed and the client has not used yet.
    pub disclosed: BTreeSet<u64>,
    /// Hashes of tokens the client sent.
    pub vocabulary: BTreeSet<u64>,
    /// Best tool and its confidence.
    pub tool: Option<(String, f64)>,
    /// Furthest stage.
    pub furthest_stage: Option<Stage>,
    /// Time of the latest trigger-stage observation.
    pub last_trigger_ms: Option<u64>,
    /// A follow-up came within the window after a trigger.
    pub automatic_follow_up: bool,
}

/// Compiled feature extraction.
#[derive(Clone, Debug)]
pub struct FeatureExtractor {
    cfg: FeatureConfig,
    org: Option<AhoCorasick>,
    org_labels: Vec<String>,
    /// Terms found in [`FeatureConfig::own_names`].
    own_terms: BTreeSet<u32>,
    usernames: BTreeSet<String>,
    branded_decoys: BTreeSet<String>,
    branded_personas: BTreeSet<String>,
    interactive: BTreeSet<String>,
    common: BTreeSet<u64>,
}

/// FNV-1a, 64 bits: a stable hash for bounded token sets (not a security boundary: an
/// attacker forcing a collision only hides or fakes one reuse of its own tokens).
fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// Appends up to `room` bytes of `src` and a separator.
fn push_bounded(out: &mut Vec<u8>, src: &[u8], limit: usize) {
    let room = limit.saturating_sub(out.len());
    if room == 0 {
        return;
    }
    let take = src.len().min(room);
    out.extend_from_slice(src.get(..take).unwrap_or_default());
    if out.len() < limit {
        out.push(b'\n');
    }
}

/// `bytes` with percent escapes, `+` and JSON `\uXXXX` escapes decoded; `None` when there is
/// nothing of the kind. Never longer than the input.
fn unescaped(bytes: &[u8]) -> Option<Vec<u8>> {
    let percent = memchr::memchr2(b'%', b'+', bytes).is_some();
    let unicode = memchr::memmem::find(bytes, b"\\u").is_some();
    if !percent && !unicode {
        return None;
    }
    let spaced: Vec<u8> = bytes
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    let decoded = url_decode_all(&spaced, spaced.len(), 3);
    Some(if unicode {
        json_unescape(&decoded)
    } else {
        decoded
    })
}

/// Decodes `\uXXXX`, joining surrogate pairs; everything else is copied.
fn json_unescape(bytes: &[u8]) -> Vec<u8> {
    let unit = |s: &[u8]| -> Option<u16> {
        let hex = s.strip_prefix(b"\\u")?.get(..4)?;
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some((&first, tail)) = rest.split_first() {
        if let Some(a) = unit(rest) {
            let pair = rest.get(6..).and_then(unit);
            let units = [Some(a), pair];
            let mut chars = char::decode_utf16(units.into_iter().flatten());
            if let Some(Ok(c)) = chars.next() {
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                let used = if c.len_utf16() == 2 { 12 } else { 6 };
                rest = rest.get(used..).unwrap_or_default();
                continue;
            }
        }
        out.push(first);
        rest = tail;
    }
    out
}

fn normalise_user(u: &str) -> String {
    let u = u.trim();
    let u = u.rsplit_once('\\').map_or(u, |(_, x)| x);
    let u = u.split_once('@').map_or(u, |(x, _)| x);
    u.to_lowercase()
}

/// Most `Host` headers of one request that are looked at.
const MAX_HOSTS: usize = 4;

/// The names under which the client addressed the decoy: `Host`, `:authority`, the TLS server
/// name and the authority of an absolute request target.
fn presented_names(obs: &Observation) -> impl Iterator<Item = &[u8]> {
    let hosts = obs.http.iter().flat_map(|h| {
        h.headers
            .iter()
            .filter(|x| {
                x.name.eq_ignore_ascii_case("host") || x.name.eq_ignore_ascii_case(":authority")
            })
            .take(MAX_HOSTS)
            .map(|x| x.value.as_slice())
    });
    let target = obs.http.as_ref().and_then(|h| authority(&h.target));
    let sni = obs.connection.sni.as_ref().map(String::as_bytes);
    hosts.chain(target).chain(sni)
}

/// The authority of an absolute-form request target.
fn authority(target: &[u8]) -> Option<&[u8]> {
    let at = target.windows(3).take(8).position(|w| w == b"://")?;
    let rest = target.get(at + 3..)?;
    rest.split(|b| matches!(b, b'/' | b'?' | b'#')).next()
}

/// Most term occurrences looked at in one text.
const MAX_ORG_MATCHES: usize = 65_536;

impl FeatureExtractor {
    /// Compiles a configuration; fails when the organisation terms cannot be compiled.
    pub fn new(cfg: FeatureConfig) -> Result<Self, String> {
        let mut labels = Vec::new();
        let mut patterns = Vec::new();
        for t in cfg.org_terms.iter().chain(cfg.org_domains.iter()) {
            let t = t.trim();
            if t.is_empty() || labels.iter().any(|l: &String| l.eq_ignore_ascii_case(t)) {
                continue;
            }
            if t.len() > 256 {
                return Err(format!("organisation term longer than 256 bytes: {t:.40}…"));
            }
            labels.push(t.to_owned());
            patterns.push(t.to_owned());
        }
        if labels.len() > 100_000 {
            return Err("more than 100000 organisation terms".into());
        }
        let org = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&patterns)
                    .map_err(|e| format!("organisation terms: {e}"))?,
            )
        };
        let lower = |v: &[String]| -> BTreeSet<String> {
            v.iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let mut extractor = Self {
            org,
            org_labels: labels,
            own_terms: BTreeSet::new(),
            usernames: cfg
                .org_usernames
                .iter()
                .map(|u| normalise_user(u))
                .filter(|u| !u.is_empty())
                .collect(),
            branded_decoys: cfg.branded_decoys.iter().cloned().collect(),
            branded_personas: cfg.branded_personas.iter().cloned().collect(),
            interactive: lower(&cfg.interactive_protocols),
            common: cfg
                .common_tokens
                .iter()
                .map(|t| fnv(t.trim().to_ascii_lowercase().as_bytes()))
                .collect(),
            cfg,
        };
        extractor.own_terms = extractor
            .cfg
            .own_names
            .iter()
            .flat_map(|name| extractor.org_matches(name.as_bytes()))
            .collect();
        Ok(extractor)
    }

    /// The configuration.
    pub fn config(&self) -> &FeatureConfig {
        &self.cfg
    }

    /// A fresh tracker.
    pub fn new_tracker(&self) -> FeatureTracker {
        FeatureTracker::default()
    }

    /// Records enrichment of the source.
    pub fn set_network(
        &self,
        t: &mut FeatureTracker,
        asn: Option<u32>,
        reverse_dns: Option<&str>,
        confirmed: bool,
    ) {
        if asn.is_some() {
            t.asn = asn;
        }
        if let Some(name) = reverse_dns {
            t.reverse_dns = Some(name.chars().take(253).collect());
            t.reverse_dns_confirmed = confirmed;
        }
    }

    /// Declares whether a decoy (target) is branded, beyond the configured lists.
    pub fn observe_decoy(&self, t: &mut FeatureTracker, decoy: &str, branded: bool) {
        let id: String = decoy.chars().take(128).collect();
        if branded {
            if t.branded.len() < self.cfg.max_distinct || t.branded.contains(&id) {
                t.branded.insert(id);
            }
        } else {
            t.branded.remove(&id);
        }
    }

    /// Records what the decoy answered (bytes the client saw).
    pub fn observe_response(&self, t: &mut FeatureTracker, response: &[u8]) {
        let bytes = response
            .get(..response.len().min(self.cfg.max_response_bytes))
            .unwrap_or_default();
        for id in self.org_matches(bytes) {
            if t.org_disclosed.len() >= self.cfg.max_distinct {
                break;
            }
            t.org_disclosed.insert(id);
        }
        for tok in self.tokens(bytes) {
            if t.disclosed.len() >= self.cfg.max_disclosed_tokens {
                break;
            }
            if !t.vocabulary.contains(&tok) {
                t.disclosed.insert(tok);
            }
        }
    }

    /// Hashes of the qualifying tokens of `bytes`.
    fn tokens(&self, bytes: &[u8]) -> Vec<u64> {
        let min = self.cfg.min_disclosed_token.max(1);
        let max = self.cfg.max_token.max(min);
        let mut out = Vec::new();
        for tok in bytes.split(|b| !is_token_byte(*b)) {
            if tok.len() < min || tok.len() > max {
                continue;
            }
            if self.cfg.ignore_numeric_tokens && tok.iter().all(u8::is_ascii_digit) {
                continue;
            }
            let h = fnv(&tok.to_ascii_lowercase());
            if !self.common.contains(&h) {
                out.push(h);
            }
        }
        out
    }

    /// What the client sent in `obs`, bounded.
    fn request_material(&self, obs: &Observation) -> Vec<u8> {
        let limit = self.cfg.max_request_bytes;
        let mut m: Vec<u8> = Vec::new();
        if let Some(h) = &obs.http {
            push_bounded(&mut m, h.method.as_bytes(), limit);
            push_bounded(&mut m, &h.target, limit);
            for hd in &h.headers {
                push_bounded(&mut m, &hd.value, limit);
            }
        }
        for c in &obs.commands {
            push_bounded(&mut m, c.as_bytes(), limit);
        }
        for b in &obs.banners {
            push_bounded(&mut m, b.as_bytes(), limit);
        }
        for c in &obs.credentials {
            for s in [&c.username, &c.domain, &c.workstation]
                .into_iter()
                .flatten()
            {
                push_bounded(&mut m, s.as_bytes(), limit);
            }
            match &c.secret {
                CapturedSecret::Plaintext { password } => {
                    push_bounded(&mut m, password.as_bytes(), limit);
                }
                CapturedSecret::PlaintextBytes { password } => {
                    push_bounded(&mut m, password, limit);
                }
                _ => {}
            }
        }
        push_bounded(&mut m, &obs.payload, limit);
        // Last, so that a large body cannot push the rest out of the budget.
        if let Some(h) = &obs.http {
            push_bounded(&mut m, &h.body_prefix, limit);
        }
        m
    }

    /// Organisation terms (pattern indexes) in `bytes`, as written and with escapes decoded.
    fn org_matches(&self, bytes: &[u8]) -> BTreeSet<u32> {
        let mut found = BTreeSet::new();
        let Some(ac) = &self.org else {
            return found;
        };
        let decoded = unescaped(bytes);
        for text in std::iter::once(bytes).chain(decoded.as_deref()) {
            let Ok(matches) = ac.try_find_overlapping_iter(text) else {
                continue;
            };
            for m in matches.take(MAX_ORG_MATCHES) {
                if found.len() >= self.cfg.max_distinct {
                    return found;
                }
                found.extend(u32::try_from(m.pattern().as_usize()));
            }
        }
        found
    }

    fn behaviour(obs: &Observation, attribution: Option<&Attribution>) -> u64 {
        if let Some(p) = attribution.and_then(|a| a.primary.as_deref()) {
            return fnv(format!("finding\u{1f}{p}").as_bytes());
        }
        let proto = obs.protocol.to_ascii_lowercase();
        if let Some(h) = &obs.http {
            let path_end = h
                .target
                .iter()
                .position(|b| *b == b'?')
                .unwrap_or(h.target.len());
            let path = h.target.get(..path_end.min(512)).unwrap_or_default();
            // Digit runs collapse, so `/item/17` and `/item/18` are one behaviour.
            let mut shape = Vec::with_capacity(path.len());
            let mut prev_digit = false;
            for b in path {
                let d = b.is_ascii_digit();
                if !(d && prev_digit) {
                    shape.push(if d { b'0' } else { b.to_ascii_lowercase() });
                }
                prev_digit = d;
            }
            let mut key = format!("{proto}\u{1f}{}\u{1f}", h.method.to_ascii_uppercase());
            key.push_str(&String::from_utf8_lossy(&shape));
            return fnv(key.as_bytes());
        }
        if let Some(c) = obs.commands.first() {
            let verb: String = c
                .split_whitespace()
                .next()
                .unwrap_or("")
                .chars()
                .take(64)
                .collect::<String>()
                .to_lowercase();
            return fnv(format!("{proto}\u{1f}cmd\u{1f}{verb}").as_bytes());
        }
        if let Some(c) = obs.credentials.first() {
            return fnv(format!("{proto}\u{1f}auth\u{1f}{}", c.mechanism).as_bytes());
        }
        let head = obs
            .payload
            .get(..obs.payload.len().min(16))
            .unwrap_or_default();
        let mut key = format!("{proto}\u{1f}payload\u{1f}").into_bytes();
        key.extend_from_slice(head);
        fnv(&key)
    }

    /// Records one observation and, when available, its attribution.
    pub fn observe(
        &self,
        t: &mut FeatureTracker,
        obs: &Observation,
        attribution: Option<&Attribution>,
    ) {
        let cap = self.cfg.max_distinct;
        t.observations = t.observations.saturating_add(1);
        if t.source_ip.is_none() {
            t.source_ip = obs.connection.src_ip;
        }

        // Timing (kept in order, bounded).
        if self.cfg.max_timing_samples > 0 {
            let pos = t.timestamps.partition_point(|x| *x <= obs.ts_ms);
            t.timestamps.insert(pos, obs.ts_ms);
            while t.timestamps.len() > self.cfg.max_timing_samples {
                t.timestamps.pop_front();
            }
        }

        // User agents.
        if let Some(h) = &obs.http {
            for hd in &h.headers {
                if !hd.name.eq_ignore_ascii_case("user-agent") {
                    continue;
                }
                let ua: String = String::from_utf8_lossy(&hd.value)
                    .chars()
                    .take(self.cfg.max_user_agent_chars)
                    .collect();
                if !ua.is_empty()
                    && t.user_agents.len() < self.cfg.max_user_agents
                    && !t.user_agents.contains(&ua)
                {
                    t.user_agents.push(ua);
                }
            }
        }

        // Targets and branding.
        let target = match &obs.decoy.id {
            Some(id) => Some(id.chars().take(128).collect::<String>()),
            None => obs
                .connection
                .dst_ip
                .map(|ip| match obs.connection.dst_port {
                    Some(p) => format!("{ip}:{p}"),
                    None => ip.to_string(),
                }),
        };
        if let Some(target) = target {
            let branded = obs
                .decoy
                .id
                .as_ref()
                .is_some_and(|d| self.branded_decoys.contains(d))
                || obs
                    .decoy
                    .persona
                    .as_ref()
                    .is_some_and(|p| self.branded_personas.contains(p));
            if t.targets.len() < cap || t.targets.contains(&target) {
                if branded && (t.branded.len() < cap || t.branded.contains(&target)) {
                    t.branded.insert(target.clone());
                }
                t.targets.insert(target);
            }
        }

        // Behaviours, exploits, tool, stage, follow-up.
        let b = Self::behaviour(obs, attribution);
        if t.behaviours.len() < cap || t.behaviours.contains(&b) {
            t.behaviours.insert(b);
        }
        let mut obs_stage: Option<Stage> = None;
        if let Some(a) = attribution {
            for v in &a.vulns {
                if t.exploits.len() >= cap {
                    break;
                }
                t.exploits.insert(v.chars().take(128).collect());
            }
            if let Some(best) = a.tools.first() {
                let better = t.tool.as_ref().is_none_or(|(_, c)| best.confidence > *c);
                if better {
                    t.tool = Some((best.id.chars().take(128).collect(), best.confidence));
                }
            } else if let Some(name) = &a.tool
                && t.tool.is_none()
            {
                t.tool = Some((name.chars().take(128).collect(), a.confidence));
            }
            obs_stage = a.stage;
            for s in [a.stage, a.session_furthest_stage].into_iter().flatten() {
                t.furthest_stage = Some(t.furthest_stage.map_or(s, |f| f.max(s)));
            }
        }
        match obs_stage {
            Some(Stage::Trigger) => t.last_trigger_ms = Some(obs.ts_ms),
            Some(s)
                if s >= Stage::PayloadDelivery
                    && t.last_trigger_ms.is_some_and(|tr| {
                        obs.ts_ms >= tr && obs.ts_ms - tr <= self.cfg.follow_up_window_ms
                    }) =>
            {
                t.automatic_follow_up = true;
            }
            _ => {}
        }

        // Interactive commands.
        if self
            .interactive
            .contains(&obs.protocol.to_ascii_lowercase())
            || obs_stage == Some(Stage::Interactive)
        {
            t.interactive_commands = t
                .interactive_commands
                .saturating_add(obs.commands.len() as u64);
        }

        // Organisation-specific names. Those the client had to send to reach the decoy are
        // as good as disclosed by it.
        for name in presented_names(obs) {
            for id in self.org_matches(name) {
                if t.org_disclosed.len() < cap {
                    t.org_disclosed.insert(id);
                }
            }
        }
        let material = self.request_material(obs);
        for id in self.org_matches(&material) {
            if t.org_disclosed.contains(&id)
                || self.own_terms.contains(&id)
                || t.org_names.len() >= cap
            {
                continue;
            }
            let label = usize::try_from(id)
                .ok()
                .and_then(|i| self.org_labels.get(i));
            if let Some(label) = label {
                t.org_names.insert(format!("term:{}", label.to_lowercase()));
            }
        }
        for c in &obs.credentials {
            if let Some(u) = &c.username {
                let n = normalise_user(u);
                if self.usernames.contains(&n) && t.org_names.len() < cap {
                    t.org_names.insert(format!("user:{n}"));
                }
            }
        }

        // Adaptation: reuse of disclosed tokens.
        let tokens = self.tokens(&material);
        let mut reused = false;
        for tok in &tokens {
            if t.disclosed.remove(tok) {
                reused = true;
            }
        }
        if reused {
            t.adaptation_events = t.adaptation_events.saturating_add(1);
        }
        for tok in tokens {
            if t.vocabulary.len() >= self.cfg.max_request_vocabulary {
                break;
            }
            t.vocabulary.insert(tok);
        }
    }

    /// The features accumulated in `t`.
    pub fn features(&self, t: &FeatureTracker) -> SessionFeatures {
        let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
        let targets = n(t.targets.len());
        let branded = n(t.branded.intersection(&t.targets).count());
        SessionFeatures {
            source_ip: t.source_ip,
            asn: t.asn,
            reverse_dns: t.reverse_dns.clone(),
            reverse_dns_confirmed: t.reverse_dns_confirmed,
            user_agents: t.user_agents.clone(),
            request_count: t.observations,
            distinct_targets: targets,
            distinct_behaviours: n(t.behaviours.len()),
            distinct_exploits: n(t.exploits.len()),
            timing_cv: timing_stats(&t.timestamps).map(|s| s.cv),
            adaptation_events: t.adaptation_events,
            interactive_commands: t.interactive_commands,
            org_specific_names: n(t.org_names.len()),
            branded_decoy_share: (targets > 0).then(|| branded as f64 / targets as f64),
            known_tool: t.tool.as_ref().map(|(name, _)| name.clone()),
            automatic_follow_up: t.automatic_follow_up,
            furthest_stage: t.furthest_stage,
        }
    }

    /// Re-applies the configured bounds to a restored tracker (a snapshot written under
    /// larger limits).
    pub fn bound(&self, t: &mut FeatureTracker) {
        let cap = self.cfg.max_distinct;
        trim_set(&mut t.targets, cap);
        trim_set(&mut t.branded, cap);
        trim_set(&mut t.behaviours, cap);
        trim_set(&mut t.exploits, cap);
        trim_set(&mut t.org_names, cap);
        trim_set(&mut t.org_disclosed, cap);
        trim_set(&mut t.disclosed, self.cfg.max_disclosed_tokens);
        trim_set(&mut t.vocabulary, self.cfg.max_request_vocabulary);
        t.user_agents.truncate(self.cfg.max_user_agents);
        while t.timestamps.len() > self.cfg.max_timing_samples {
            t.timestamps.pop_front();
        }
    }
}

fn trim_set<T: Ord + Clone>(s: &mut BTreeSet<T>, cap: usize) {
    while s.len() > cap {
        if s.pop_last().is_none() {
            break;
        }
    }
}

/// Feature trackers for many sessions (or sources), bounded: the least recently updated
/// tracker is evicted when full.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FeatureTrackers {
    cap: usize,
    clock: u64,
    trackers: BTreeMap<String, (u64, FeatureTracker)>,
    order: BTreeMap<u64, String>,
    /// Trackers evicted so far.
    pub evicted: u64,
}

/// Longest tracker key kept (longer keys are cut).
const MAX_TRACKER_KEY: usize = 256;

impl FeatureTrackers {
    /// At most `cap` trackers.
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            ..Self::default()
        }
    }

    fn key(key: &str) -> String {
        key.chars().take(MAX_TRACKER_KEY).collect()
    }

    /// The tracker for `key`, created when absent (evicting the least recently used one when
    /// full).
    pub fn entry(&mut self, key: &str) -> &mut FeatureTracker {
        let key = Self::key(key);
        self.clock = self.clock.wrapping_add(1);
        let now = self.clock;
        if let Some((used, _)) = self.trackers.get(&key) {
            self.order.remove(used);
        } else {
            while self.trackers.len() >= self.cap.max(1) {
                let Some((_, victim)) = self.order.pop_first() else {
                    break;
                };
                self.trackers.remove(&victim);
                self.evicted = self.evicted.saturating_add(1);
            }
        }
        self.order.insert(now, key.clone());
        let slot = self
            .trackers
            .entry(key)
            .or_insert_with(|| (now, FeatureTracker::default()));
        slot.0 = now;
        &mut slot.1
    }

    /// The tracker for `key`, if any.
    pub fn get(&self, key: &str) -> Option<&FeatureTracker> {
        self.trackers.get(&Self::key(key)).map(|(_, t)| t)
    }

    /// Removes the tracker for `key` (session closed).
    pub fn remove(&mut self, key: &str) -> Option<FeatureTracker> {
        let (used, t) = self.trackers.remove(&Self::key(key))?;
        self.order.remove(&used);
        Some(t)
    }

    /// Trackers held.
    pub fn len(&self) -> usize {
        self.trackers.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.trackers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_surrogate_pair_is_one_character_and_both_halves_are_consumed() {
        assert_eq!(
            json_unescape(br"a\ud83d\ude00b\u0041"),
            "a\u{1f600}bA".as_bytes()
        );
        // Half a pair stays as written.
        assert_eq!(json_unescape(br"\ud83dx"), br"\ud83dx");
    }
}
