//! What one item tells rsh-cluster, and the per-unit windows that collect it until the unit
//! (session or address) is ingested (README, "Mapping").

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsh_cluster::{
    Activity, EventRef, EvidenceClass, EvidenceItem, EvidenceKind, Observation, SourceId,
    Timestamp as ClusterTime,
};
use rsh_core::vocab::{AttackStage, SourceClass};
use rsh_core::{Dataset, Event};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::item::WorkItem;

/// Which pipeline data becomes which rsh-cluster evidence (descriptor section `evidence`).
/// Everything is off unless the descriptor names it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EvidenceMap {
    /// Client fingerprint kind (`ja3`, `ja4`, `hassh`, `http_client_headers`…) → evidence
    /// kind. Unlisted kinds (server-side ones in particular) are not used.
    pub fingerprints: BTreeMap<String, EvidenceKind>,
    /// Honeytokens: a trip gives `honeytoken_used`, an emission (`rshoney.honeytoken` with
    /// `action: emitted`) and the planting session of a trip give `honeytoken_issued`.
    pub honeytokens: bool,
    /// Evidence kind for the keyed hash of a credential secret (absent: not linked on).
    pub credential_secret: Option<EvidenceKind>,
    /// Evidence kind for file SHA-256 values.
    pub file_hash: Option<EvidenceKind>,
    /// Evidence kind for file names.
    pub file_name: Option<EvidenceKind>,
    /// Evidence kind for outbound `address:port` targets.
    pub callback_address: Option<EvidenceKind>,
    /// Evidence kind for outbound domains.
    pub callback_domain: Option<EvidenceKind>,
    /// Evidence kind for the attributed tool.
    pub tool: Option<EvidenceKind>,
    /// Source address and its network (`address`, `network`).
    pub address: bool,
    /// Autonomous system number of the source.
    pub autonomous_system: bool,
    /// Activity: vulnerabilities, techniques, tool, stage, source class, decoy, product and
    /// credential hashes (campaigns and profiles).
    pub activity: bool,
}

impl EvidenceMap {
    /// Checks that every mapped kind is a plain artifact or fingerprint kind.
    pub fn validate(&self) -> Result<(), String> {
        let plain = |k: EvidenceKind| {
            matches!(
                k.class(),
                EvidenceClass::Artifact | EvidenceClass::Fingerprint
            )
        };
        for (name, k) in &self.fingerprints {
            if name.is_empty() || name.len() > 64 {
                return Err(format!(
                    "evidence.fingerprints: bad fingerprint kind {name:?}"
                ));
            }
            if !plain(*k) {
                return Err(format!(
                    "evidence.fingerprints.{name}: {k:?} is not an artifact or fingerprint kind"
                ));
            }
        }
        for (field, k) in [
            ("credential_secret", self.credential_secret),
            ("file_hash", self.file_hash),
            ("file_name", self.file_name),
            ("callback_address", self.callback_address),
            ("callback_domain", self.callback_domain),
            ("tool", self.tool),
        ] {
            if let Some(k) = k
                && !plain(k)
            {
                return Err(format!(
                    "evidence.{field}: {k:?} is not an artifact or fingerprint kind"
                ));
            }
        }
        Ok(())
    }
}

/// One evidence value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// Value as observed.
    pub value: String,
    /// Event time, milliseconds.
    pub at_ms: u64,
    /// Idempotency key of the event that carried it.
    pub event: String,
}

/// Attributed activity, accumulated (bounded sets).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acts {
    vulns: BTreeSet<String>,
    techniques: BTreeSet<String>,
    tools: BTreeSet<String>,
    decoys: BTreeSet<String>,
    products: BTreeSet<String>,
    stage: Option<AttackStage>,
    source_class: Option<SourceClass>,
    credentials: BTreeSet<String>,
}

fn add_bounded(set: &mut BTreeSet<String>, v: &str, max: usize, max_len: usize) {
    if set.len() < max && !v.is_empty() && v.len() <= max_len {
        set.insert(v.to_owned());
    }
}

impl Acts {
    fn merge(&mut self, o: &Acts, max: usize, max_len: usize) {
        for (dst, src) in [
            (&mut self.vulns, &o.vulns),
            (&mut self.techniques, &o.techniques),
            (&mut self.tools, &o.tools),
            (&mut self.decoys, &o.decoys),
            (&mut self.products, &o.products),
            (&mut self.credentials, &o.credentials),
        ] {
            for v in src {
                add_bounded(dst, v, max, max_len);
            }
        }
        if let Some(s) = o.stage
            && self.stage.is_none_or(|cur| stage_rank(s) > stage_rank(cur))
        {
            self.stage = Some(s);
        }
        if o.source_class.is_some() {
            self.source_class = o.source_class;
        }
    }

    fn is_empty(&self) -> bool {
        *self == Acts::default()
    }

    fn to_activity(&self) -> Activity {
        Activity {
            products: self.products.iter().cloned().collect(),
            vulns: self.vulns.iter().cloned().collect(),
            decoy_groups: self.decoys.iter().cloned().collect(),
            techniques: self.techniques.iter().cloned().collect(),
            tools: self.tools.iter().cloned().collect(),
            stage: self.stage.map(stage_of),
            source_class: self.source_class.map(class_of),
            credentials: self
                .credentials
                .iter()
                .map(|c| rsh_cluster::Value::from(c.as_str()))
                .collect(),
            ..Activity::default()
        }
    }
}

fn stage_rank(s: AttackStage) -> u8 {
    match s {
        AttackStage::Check => 0,
        AttackStage::Trigger => 1,
        AttackStage::PayloadDelivery => 2,
        AttackStage::Execution => 3,
        AttackStage::Interactive => 4,
    }
}

fn stage_of(s: AttackStage) -> rsh_cluster::Stage {
    match s {
        AttackStage::Check => rsh_cluster::Stage::Check,
        AttackStage::Trigger => rsh_cluster::Stage::Trigger,
        AttackStage::PayloadDelivery => rsh_cluster::Stage::PayloadDelivery,
        AttackStage::Execution => rsh_cluster::Stage::Execution,
        AttackStage::Interactive => rsh_cluster::Stage::Interactive,
    }
}

fn class_of(c: SourceClass) -> rsh_cluster::SourceClass {
    match c {
        SourceClass::ResearchScanner => rsh_cluster::SourceClass::ResearchScanner,
        SourceClass::OwnTooling => rsh_cluster::SourceClass::OwnTooling,
        SourceClass::CommodityBot => rsh_cluster::SourceClass::CommodityBot,
        SourceClass::ExploitSprayer => rsh_cluster::SourceClass::ExploitSprayer,
        SourceClass::HandsOnOperator => rsh_cluster::SourceClass::HandsOnOperator,
        SourceClass::Targeted => rsh_cluster::SourceClass::Targeted,
        #[allow(unreachable_patterns)]
        _ => rsh_cluster::SourceClass::Unknown,
    }
}

/// Bounds applied while extracting and accumulating.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// Pieces per window (and per item).
    pub max_items: usize,
    /// Longest value, bytes (longer values are skipped and counted).
    pub max_value_bytes: usize,
    /// Strings per activity set.
    pub max_strings: usize,
}

/// What one item contributes.
#[derive(Debug, Default)]
pub struct Extract {
    /// Evidence of the item's own unit.
    pub pieces: Vec<Piece>,
    /// Honeytokens planted in other sessions (planting session, token).
    pub issued_elsewhere: Vec<(String, String)>,
    /// Activity.
    pub acts: Acts,
    /// Source address.
    pub ip: Option<IpAddr>,
    /// Source autonomous system.
    pub asn: Option<u32>,
    /// Values skipped because they were too long.
    pub too_long: u64,
}

impl Extract {
    fn push(&mut self, kind: EvidenceKind, value: &str, at_ms: u64, event: &str, b: Bounds) {
        if value.is_empty() {
            return;
        }
        if value.len() > b.max_value_bytes {
            self.too_long = self.too_long.saturating_add(1);
            return;
        }
        if self.pieces.len() >= b.max_items
            || self
                .pieces
                .iter()
                .any(|p| p.kind == kind && p.value == value)
        {
            return;
        }
        self.pieces.push(Piece {
            kind,
            value: value.to_owned(),
            at_ms,
            event: event.to_owned(),
        });
    }
}

/// Keyed hash of a (user name, keyed secret hash) pair, for word-list overlap.
fn credential_pair(user: &str, secret_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(user.as_bytes());
    h.update([0u8]);
    h.update(secret_hash.as_bytes());
    hex::encode(h.finalize())
}

fn opt(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.is_empty())
}

/// The evidence of an event item. `own_session` is the item's session (for placements).
pub fn extract(
    item: &WorkItem,
    ev: &Event,
    at_ms: u64,
    own_session: Option<&str>,
    map: &EvidenceMap,
    b: Bounds,
) -> Extract {
    let mut x = Extract::default();
    let key = item.key.as_str();
    let a = &item.annotations;
    for f in &a.fingerprints {
        if let Some(k) = map.fingerprints.get(f.kind.as_str()) {
            x.push(*k, &f.value, at_ms, key, b);
        }
    }
    if map.honeytokens {
        for t in &a.token_trips {
            let planted = t.planted.as_ref();
            let value = planted
                .and_then(|p| opt(&p.honeytoken_id))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("placement:{}:{}", t.kind, t.placement));
            x.push(EvidenceKind::HoneytokenUsed, &value, at_ms, key, b);
            if let Some(sid) = planted.and_then(|p| opt(&p.session_id))
                && Some(sid) != own_session
                && value.len() <= b.max_value_bytes
                && x.issued_elsewhere.len() < b.max_items
            {
                x.issued_elsewhere.push((sid.to_owned(), value));
            }
        }
        if ev.dataset() == Dataset::Honeytoken
            && let Some(h) = &ev.rshoney.honeytoken
            && h.action == Some(rsh_core::event::HoneytokenAction::Emitted)
            && let Some(id) = opt(&h.id)
        {
            x.push(EvidenceKind::HoneytokenIssued, id, at_ms, key, b);
        }
    }
    let user = ev.user.as_ref().and_then(|u| opt(&u.name)).unwrap_or("");
    if let Some(c) = &a.credential
        && let Some(h) = opt(&c.secret_hash)
    {
        if let Some(k) = map.credential_secret {
            x.push(k, h, at_ms, key, b);
        }
        if map.activity {
            add_bounded(
                &mut x.acts.credentials,
                &credential_pair(user, h),
                b.max_strings,
                b.max_value_bytes,
            );
        }
    }
    if let Some(f) = &ev.file {
        if let Some(k) = map.file_hash
            && let Some(sha) = f.hash.as_ref().and_then(|h| opt(&h.sha256))
        {
            x.push(k, sha, at_ms, key, b);
        }
        if let Some(k) = map.file_name
            && let Some(n) = opt(&f.name)
        {
            x.push(k, n, at_ms, key, b);
        }
    }
    if ev.dataset() == Dataset::Outbound {
        let dst = ev.destination.as_ref();
        if let Some(k) = map.callback_address
            && let Some(ip) = dst.and_then(|d| d.ip)
        {
            let v = match dst.and_then(|d| d.port) {
                Some(p) => std::net::SocketAddr::new(ip, p).to_string(),
                None => ip.to_string(),
            };
            x.push(k, &v, at_ms, key, b);
        }
        if let Some(k) = map.callback_domain {
            let domain = ev
                .url
                .as_ref()
                .and_then(|u| opt(&u.domain))
                .or_else(|| dst.and_then(|d| opt(&d.domain)));
            if let Some(d) = domain {
                x.push(k, d, at_ms, key, b);
            }
        }
    }
    let attribution = ev.rshoney.attribution.as_ref();
    let tool = attribution
        .and_then(|t| t.tool.as_ref())
        .and_then(|t| t.as_deref())
        .filter(|t| !t.is_empty());
    if let (Some(k), Some(t)) = (map.tool, tool) {
        x.push(k, t, at_ms, key, b);
    }
    let src = ev.source.as_ref();
    x.ip = src.and_then(|s| s.ip);
    x.asn = src
        .and_then(|s| s.autonomous_system.as_ref())
        .and_then(|a| a.number);
    if map.activity {
        let (m, l) = (b.max_strings, b.max_value_bytes);
        if let Some(at) = attribution {
            for v in at.vuln.iter().flatten() {
                add_bounded(&mut x.acts.vulns, v, m, l);
            }
            for v in at.technique.iter().flatten() {
                add_bounded(&mut x.acts.techniques, v, m, l);
            }
            x.acts.stage = at.stage.flatten();
            x.acts.source_class = at.source_class.flatten();
        }
        if let Some(t) = tool {
            add_bounded(&mut x.acts.tools, t, m, l);
        }
        if let Some(d) = ev.rshoney.decoy.as_ref() {
            if let Some(id) = opt(&d.id) {
                add_bounded(&mut x.acts.decoys, id, m, l);
            }
            if let Some(p) = opt(&d.profile) {
                add_bounded(&mut x.acts.products, p, m, l);
            }
        }
    }
    x
}

/// Evidence of one unit (session or address) collected until it is ingested.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Window {
    /// First and last event time, milliseconds.
    pub first_ms: u64,
    /// Last event time.
    pub last_ms: u64,
    /// Latest arrival (bus time): the window waits for its close from then on. Absent in
    /// snapshots written before it was kept.
    #[serde(default)]
    pub arrived_ms: u64,
    /// Evidence values (deduplicated, bounded).
    pub pieces: Vec<Piece>,
    /// Activity.
    pub acts: Acts,
    /// Source address.
    pub ip: Option<IpAddr>,
    /// Autonomous system.
    pub asn: Option<u32>,
    /// Events seen.
    pub events: u64,
    /// Pieces dropped for room.
    pub dropped: u64,
}

impl Window {
    /// Adds an item's evidence.
    pub fn merge(&mut self, x: &Extract, at_ms: u64, b: Bounds) {
        if self.events == 0 {
            self.first_ms = at_ms;
        }
        self.first_ms = self.first_ms.min(at_ms);
        self.last_ms = self.last_ms.max(at_ms);
        self.events = self.events.saturating_add(1);
        for p in &x.pieces {
            if self
                .pieces
                .iter()
                .any(|q| q.kind == p.kind && q.value == p.value)
            {
                continue;
            }
            if self.pieces.len() >= b.max_items {
                self.dropped = self.dropped.saturating_add(1);
                continue;
            }
            self.pieces.push(p.clone());
        }
        self.acts.merge(&x.acts, b.max_strings, b.max_value_bytes);
        if self.ip.is_none() {
            self.ip = x.ip;
        }
        if self.asn.is_none() {
            self.asn = x.asn;
        }
    }

    /// A window holding only `x` (per-event ingestion).
    pub fn of(x: &Extract, at_ms: u64, b: Bounds) -> Self {
        let mut w = Window::default();
        w.merge(x, at_ms, b);
        w
    }

    /// The observation of this window for `source`, stamped `at_ms` and `event`.
    pub fn observation(
        &self,
        source: SourceId,
        at_ms: u64,
        event: &str,
        map: &EvidenceMap,
    ) -> Observation {
        let at = ClusterTime(at_ms);
        let mut obs = Observation::new(source, at);
        obs.event = EventRef::new(event).unwrap_or_default();
        for p in &self.pieces {
            obs.items.push(EvidenceItem::new(
                p.kind,
                p.value.as_str(),
                ClusterTime(p.at_ms),
                EventRef::new(&p.event).unwrap_or_default(),
            ));
        }
        if map.address
            && let Some(ip) = self.ip
        {
            obs = obs.with_ip(ip);
        }
        if map.autonomous_system
            && let Some(asn) = self.asn
        {
            obs = obs.with(EvidenceKind::AutonomousSystem, asn.to_string());
        }
        if map.activity && !self.acts.is_empty() {
            obs = obs.with_activity(self.acts.to_activity());
        }
        obs
    }

    /// Whether there is anything to ingest.
    pub fn is_empty(&self, map: &EvidenceMap) -> bool {
        self.pieces.is_empty()
            && !(map.address && self.ip.is_some())
            && !(map.autonomous_system && self.asn.is_some())
            && !(map.activity && !self.acts.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b() -> Bounds {
        Bounds {
            max_items: 2,
            max_value_bytes: 8,
            max_strings: 2,
        }
    }

    #[test]
    fn windows_deduplicate_and_stay_bounded() {
        let mut x = Extract::default();
        x.push(EvidenceKind::TlsClient, "aaa", 1, "e1", b());
        x.push(EvidenceKind::TlsClient, "aaa", 2, "e2", b());
        x.push(EvidenceKind::TlsClient, "much-too-long", 2, "e2", b());
        assert_eq!(x.pieces.len(), 1);
        assert_eq!(x.too_long, 1);
        let mut w = Window::default();
        w.merge(&x, 5, b());
        let mut y = Extract::default();
        y.push(EvidenceKind::SshClient, "b", 7, "e3", b());
        y.push(EvidenceKind::Http2Client, "c", 7, "e3", b());
        w.merge(&y, 3, b());
        assert_eq!(w.pieces.len(), 2);
        assert_eq!(w.dropped, 1);
        assert_eq!((w.first_ms, w.last_ms, w.events), (3, 5, 2));
    }

    #[test]
    fn only_plain_kinds_can_be_mapped() {
        let mut m = EvidenceMap::default();
        m.fingerprints.insert("ja3".into(), EvidenceKind::TlsClient);
        assert!(m.validate().is_ok());
        m.tool = Some(EvidenceKind::Address);
        assert!(m.validate().is_err());
        m.tool = None;
        m.fingerprints
            .insert("x".into(), EvidenceKind::BehaviourHash);
        assert!(m.validate().is_err());
    }
}
