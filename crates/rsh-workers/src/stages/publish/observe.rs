//! What the stage has itself observed: sessions and their attacker addresses, received and
//! fetched samples, malware verdicts, and the own estate learned from events. Publication is
//! justified only by these tables, never by a value a record or a sample merely mentions.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rsh_core::{AttackStage, Dataset, Event, ExposureClass, SourceClass};
use rsh_publish::IndicatorValue;
use rsh_publish::indicator::{CanonOptions, ValueLimits};
use serde::{Deserialize, Serialize};

use super::bounded::Bounded;
use super::config::{PublishStageConfig, StateLimits};
use crate::records::{FindingRecord, SessionSummary};

const MAX_SESSION_LIST: usize = 16;
const MAX_FINGERPRINTS: usize = 8;
const MAX_VULNS: usize = 16;
const MAX_VALUE_LEN: usize = 2048;

/// Malware verdict as recorded by the `malware` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Verdict {
    /// Nothing found.
    NoFinding,
    /// Suspicious.
    Suspicious,
    /// Malicious.
    Malicious,
}

/// One session as seen by this stage.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct SessionObs {
    /// Attacker address: set only from a connection-oriented (non-spoofable) inbound flow.
    pub source: Option<IpAddr>,
    /// Exposure of the decoy.
    pub exposure: Option<ExposureClass>,
    /// First event time, ms.
    pub first_ms: i64,
    /// Last event time, ms.
    pub last_ms: i64,
    /// Furthest attack stage.
    pub stage: Option<AttackStage>,
    /// A honey credential was used.
    pub honey: bool,
    /// Attributed vulnerabilities.
    pub vulns: BTreeSet<String>,
    /// Source class.
    pub source_class: Option<SourceClass>,
    /// `method:value` client fingerprints.
    pub fingerprints: BTreeSet<String>,
}

impl SessionObs {
    fn seen(&mut self, ms: i64) {
        if self.first_ms == 0 || ms < self.first_ms {
            self.first_ms = ms;
        }
        self.last_ms = self.last_ms.max(ms);
    }

    fn stage(&mut self, s: Option<AttackStage>) {
        if let Some(s) = s
            && self.stage.is_none_or(|cur| s > cur)
        {
            self.stage = Some(s);
        }
    }

    fn fingerprint(&mut self, method: &str, value: &str) {
        let v = value.trim();
        if v.is_empty() || v.len() > 256 || self.fingerprints.len() >= MAX_FINGERPRINTS {
            return;
        }
        self.fingerprints.insert(format!("{method}:{v}"));
    }

    fn vulns<'a>(&mut self, vs: impl Iterator<Item = &'a String>) {
        for v in vs {
            if self.vulns.len() >= MAX_VULNS {
                break;
            }
            if rsh_publish::indicator::valid_vuln_id(v) {
                self.vulns.insert(v.clone());
            }
        }
    }
}

/// A URL the decoy fetched through the fetch proxy.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Fetch {
    /// SHA-256 of what it served, when captured.
    pub sha256: Option<String>,
    /// Sessions that made the decoy fetch it.
    pub sessions: BTreeSet<String>,
}

/// The observation tables (all bounded, all in the snapshot).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Observations {
    pub sessions: Bounded<String, SessionObs>,
    pub own_addrs: Bounded<IpAddr, ()>,
    pub own_idents: Bounded<String, ()>,
    pub received: Bounded<String, BTreeSet<String>>,
    pub aliases: Bounded<String, String>,
    pub fetched: Bounded<String, Fetch>,
    pub verdicts: Bounded<String, Verdict>,
}

fn lower_hex(s: &str, len: usize) -> Option<String> {
    let t = s.trim();
    (t.len() == len && t.bytes().all(|b| b.is_ascii_hexdigit())).then(|| t.to_ascii_lowercase())
}

/// Canonical form of a URL as the feed compiler would see it (http and https only).
pub(super) fn canonical_url(raw: &str) -> Option<String> {
    if raw.len() > MAX_VALUE_LEN {
        return None;
    }
    let schemes: BTreeSet<String> = ["http", "https"].iter().map(|s| (*s).to_owned()).collect();
    let limits = ValueLimits::default();
    let opts = CanonOptions {
        url_schemes: &schemes,
        min_domain_labels: 1,
        limits: &limits,
    };
    match (IndicatorValue::Url {
        value: raw.to_owned(),
    })
    .canonicalize(&opts)
    {
        Ok(IndicatorValue::Url { value }) => Some(value),
        _ => None,
    }
}

impl Observations {
    /// Empty tables sized by `limits`.
    pub(super) fn new(limits: &StateLimits) -> Self {
        Self {
            sessions: Bounded::new(limits.max_sessions),
            own_addrs: Bounded::new(limits.max_learned),
            own_idents: Bounded::new(limits.max_learned),
            received: Bounded::new(limits.max_verdicts),
            aliases: Bounded::new(limits.max_verdicts),
            fetched: Bounded::new(limits.max_verdicts),
            verdicts: Bounded::new(limits.max_verdicts),
        }
    }

    /// Re-applies the capacities after a restore.
    pub(super) fn set_limits(&mut self, limits: &StateLimits) {
        self.sessions.set_cap(limits.max_sessions);
        self.own_addrs.set_cap(limits.max_learned);
        self.own_idents.set_cap(limits.max_learned);
        self.received.set_cap(limits.max_verdicts);
        self.aliases.set_cap(limits.max_verdicts);
        self.fetched.set_cap(limits.max_verdicts);
        self.verdicts.set_cap(limits.max_verdicts);
    }

    /// Takes clients back out of the own addresses. Earlier releases learned the source of
    /// outbound events, which is the client that asked for the connection.
    pub(super) fn forget_clients_as_own(&mut self) {
        let clients: BTreeSet<IpAddr> =
            self.sessions.iter().filter_map(|(_, s)| s.source).collect();
        for a in &clients {
            self.own_addrs.remove(a);
        }
    }

    fn learn_ident(&mut self, cfg: &PublishStageConfig, s: Option<&String>) {
        if !cfg.own.learn_identifiers {
            return;
        }
        if let Some(s) = s {
            let t = s.trim().to_ascii_lowercase();
            if t.chars().count() >= 4 && t.len() <= 256 {
                self.own_idents.insert(t, ());
            }
        }
    }

    fn learn_addr(&mut self, cfg: &PublishStageConfig, a: Option<IpAddr>) {
        if cfg.own.learn_decoy_addresses
            && let Some(a) = a
        {
            self.own_addrs.insert(a.to_canonical(), ());
        }
    }

    fn spoofable(cfg: &PublishStageConfig, transport: Option<&str>) -> bool {
        match transport {
            // Unknown transport: not trusted as an observation of the source.
            None => true,
            Some(t) => cfg
                .policy
                .spoofable_transports
                .iter()
                .any(|s| s.eq_ignore_ascii_case(t)),
        }
    }

    /// Learns from one event.
    pub(super) fn event(&mut self, cfg: &PublishStageConfig, ev: &Event) {
        let ms = ev.timestamp.unix_millis();
        let decoy = ev.rshoney.decoy.as_ref();
        self.learn_ident(cfg, decoy.and_then(|d| d.id.as_ref()));
        self.learn_ident(cfg, decoy.and_then(|d| d.persona.as_ref()));
        self.learn_ident(cfg, decoy.and_then(|d| d.profile.as_ref()));
        self.learn_ident(cfg, ev.rshoney.sensor.as_ref().and_then(|s| s.id.as_ref()));
        let net = ev.network.as_ref();
        let outbound = net
            .and_then(|n| n.direction.as_deref())
            .is_some_and(|d| d.eq_ignore_ascii_case("outbound"));
        let transport = net.and_then(|n| n.transport.as_deref());
        let src = ev.source.as_ref().and_then(|s| s.ip);
        let dst = ev.destination.as_ref().and_then(|d| d.ip);
        let attacker = if outbound {
            // What a client had the decoy ask for. The farm names the client as its source,
            // which is not one of ours; the decoy's address comes with the inbound events.
            None
        } else {
            self.learn_addr(cfg, dst);
            src.filter(|_| !Self::spoofable(cfg, transport))
                .map(|a| a.to_canonical())
        };
        let Some(sid) = ev.rshoney.session.as_ref().and_then(|s| s.id.clone()) else {
            return;
        };
        if sid.is_empty() || sid.len() > 128 {
            return;
        }
        let exposure = decoy.and_then(|d| d.exposure);
        let attribution = ev.rshoney.attribution.as_ref();
        let ja3 = ev.tls.as_ref().and_then(|t| t.client.as_ref());
        let hassh = ev.rshoney.ssh.as_ref().and_then(|s| s.hassh.clone());
        if let Some(s) = self.sessions.entry_or(sid.clone(), SessionObs::default) {
            s.seen(ms);
            if attacker.is_some() {
                s.source = attacker;
            }
            if exposure.is_some() {
                s.exposure = exposure;
            }
            if let Some(a) = attribution {
                s.stage(a.stage.flatten());
                if let Some(Some(c)) = a.source_class {
                    s.source_class = Some(c);
                }
                if let Some(v) = &a.vuln {
                    s.vulns(v.iter());
                }
            }
            if let Some(c) = ja3 {
                if let Some(v) = &c.ja3 {
                    s.fingerprint("ja3", v);
                }
                if let Some(v) = &c.ja4 {
                    s.fingerprint("ja4", v);
                }
            }
            if let Some(v) = &hassh {
                s.fingerprint("hassh", v);
            }
        }
        if ev.dataset() == Dataset::File {
            self.file(ev, &sid);
        }
    }

    fn file(&mut self, ev: &Event, sid: &str) {
        let art = ev.rshoney.artifact.as_ref();
        let hashes = ev.file.as_ref().and_then(|f| f.hash.as_ref());
        let sha = art
            .and_then(|a| a.object.as_ref())
            .and_then(|o| o.sha256.as_deref())
            .and_then(|s| lower_hex(s, 64))
            .or_else(|| {
                hashes
                    .and_then(|h| h.sha256.as_deref())
                    .and_then(|s| lower_hex(s, 64))
            });
        let Some(sha) = sha else {
            return;
        };
        if let Some(set) = self.received.entry_or(sha.clone(), BTreeSet::new)
            && set.len() < MAX_SESSION_LIST
        {
            set.insert(sid.to_owned());
        }
        if let Some(h) = hashes {
            for (v, len) in [(&h.md5, 32), (&h.sha1, 40)] {
                if let Some(d) = v.as_deref().and_then(|s| lower_hex(s, len)) {
                    self.aliases.insert(d, sha.clone());
                }
            }
        }
        let fetched = art.is_some_and(|a| a.origin == Some(rsh_core::event::ArtifactOrigin::Fetch));
        if fetched
            && let Some(url) = art
                .and_then(|a| a.source_url.as_deref())
                .and_then(canonical_url)
            && let Some(f) = self.fetched.entry_or(url, Fetch::default)
        {
            f.sha256 = Some(sha);
            if f.sessions.len() < MAX_SESSION_LIST {
                f.sessions.insert(sid.to_owned());
            }
        }
    }

    /// Learns from a session summary.
    pub(super) fn session(&mut self, cfg: &PublishStageConfig, sum: &SessionSummary) {
        self.learn_ident(cfg, sum.decoy.id.as_ref());
        self.learn_ident(cfg, sum.decoy.persona.as_ref());
        self.learn_ident(cfg, sum.decoy.profile.as_ref());
        self.learn_addr(
            cfg,
            sum.destination
                .ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok()),
        );
        if sum.session_id.is_empty() || sum.session_id.len() > 128 {
            return;
        }
        let attacker = sum
            .source
            .ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .filter(|_| !Self::spoofable(cfg, sum.transport.as_deref()))
            .map(|a| a.to_canonical());
        if let Some(s) = self
            .sessions
            .entry_or(sum.session_id.clone(), SessionObs::default)
        {
            s.seen(sum.first_seen.unix_millis());
            s.seen(sum.last_seen.unix_millis());
            if attacker.is_some() {
                s.source = attacker;
            }
            if sum.decoy.exposure.is_some() {
                s.exposure = sum.decoy.exposure;
            }
            s.stage(sum.stage);
            s.honey |= sum.honey_credential_used;
            if sum.source_class.is_some() {
                s.source_class = sum.source_class;
            }
            s.vulns(sum.vulns.iter());
            let f = &sum.fingerprints;
            for (m, v) in [("ja3", &f.ja3), ("ja4", &f.ja4), ("hassh", &f.hassh)] {
                if let Some(v) = v {
                    s.fingerprint(m, v);
                }
            }
        }
    }

    /// Learns a malware verdict from the `malware` stage's analysis finding. Returns the
    /// sample's SHA-256 and whether a verdict was recorded (`false`: the sample could not be
    /// analysed, so no verdict will come).
    pub(super) fn finding(&mut self, f: &FindingRecord) -> Option<(String, bool)> {
        if f.stage != "malware" || f.kind != "malware_analysis" {
            return None;
        }
        let sha = f
            .detail
            .get("sha256")
            .and_then(|v| v.as_str())
            .and_then(|s| lower_hex(s, 64))?;
        if f.detail.get("analysed").and_then(|v| v.as_bool()) != Some(true) {
            return Some((sha, false));
        }
        let v = match f.detail.get("verdict").and_then(|v| v.as_str()) {
            Some("malicious") => Verdict::Malicious,
            Some("suspicious") => Verdict::Suspicious,
            Some("no_finding") => Verdict::NoFinding,
            _ => return Some((sha, false)),
        };
        self.verdicts.insert(sha.clone(), v);
        Some((sha, true))
    }

    /// Sessions whose attacker address is `a`.
    pub(super) fn sessions_from(&self, a: IpAddr) -> Vec<String> {
        let a = a.to_canonical();
        self.sessions
            .iter()
            .filter(|(_, s)| s.source == Some(a))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Sessions in which the fingerprint `method:value` was seen.
    pub(super) fn sessions_with_fingerprint(&self, fp: &str) -> Vec<String> {
        self.sessions
            .iter()
            .filter(|(_, s)| s.fingerprints.contains(fp))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The SHA-256 a digest refers to (itself, or a learned MD5/SHA-1 alias).
    pub(super) fn sample_of(&self, algorithm: &str, digest: &str) -> Option<String> {
        match algorithm {
            "sha256" => lower_hex(digest, 64),
            "md5" => lower_hex(digest, 32).and_then(|d| self.aliases.get(&d).cloned()),
            "sha1" => lower_hex(digest, 40).and_then(|d| self.aliases.get(&d).cloned()),
            _ => None,
        }
    }

    /// Learned own addresses and identifiers, as strings to scrub from alert text.
    pub(super) fn scrub_terms(&self) -> Vec<String> {
        self.own_idents
            .iter()
            .map(|(k, _)| k.clone())
            .chain(self.own_addrs.iter().map(|(a, _)| a.to_string()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_canonicalised_and_bounded() {
        assert_eq!(
            canonical_url("HTTP://Example.COM/a#frag").as_deref(),
            Some("http://example.com/a")
        );
        assert_eq!(canonical_url("ftp://example.com/"), None);
        assert_eq!(canonical_url(&"a".repeat(5000)), None);
    }

    #[test]
    fn a_client_learned_as_our_own_is_let_go_and_a_decoy_is_not() {
        let [client, decoy] = ["198.18.9.1", "198.18.60.1"].map(|a| a.parse::<IpAddr>().unwrap());
        let mut obs = Observations::new(&StateLimits::default());
        obs.own_addrs.insert(client, ());
        obs.own_addrs.insert(decoy, ());
        if let Some(s) = obs.sessions.entry_or("s".into(), SessionObs::default) {
            s.source = Some(client);
        }
        obs.forget_clients_as_own();
        assert!(!obs.own_addrs.contains(&client));
        assert!(obs.own_addrs.contains(&decoy));
    }
}
