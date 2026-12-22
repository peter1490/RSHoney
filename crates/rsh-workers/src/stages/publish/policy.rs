//! The publication policy applied before any destination: kind mapping, own estate, deny
//! list, honeytokens, internal identifiers, the observation rule, exposure, confidence and
//! ageing. Destination rules (TLP ceiling, feed guard rails, cursor, rate) are in `mod.rs`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rsh_alert::console::values;
use rsh_core::ExposureClass;
use rsh_publish::indicator::{CanonOptions, UrlHost, ValueLimits, canonical_domain};
use rsh_publish::net::Cidr;
use rsh_publish::{EvidenceRef, ExploitStage, HashAlgorithm, IndicatorValue, Timestamp};

use super::config::{MinVerdict, PublishStageConfig, Tlp};
use super::observe::{Observations, SessionObs, Verdict};

const MAX_EVIDENCE: usize = 16;

/// An indicator proposed for publication, before any check.
#[derive(Clone, Debug)]
pub(super) struct Proposal {
    /// The value (not yet canonical).
    pub value: IndicatorValue,
    /// Confidence in [0, 1].
    pub confidence: f64,
    /// Expiry the producer gave, ms.
    pub expires_ms: Option<i64>,
}

/// An indicator that passed every global check.
#[derive(Clone, Debug)]
pub(super) struct Eligible {
    pub value: IndicatorValue,
    pub confidence: u8,
    pub first_ms: i64,
    pub last_ms: i64,
    pub expires_ms: i64,
    pub tlp: Tlp,
    pub basis: &'static str,
    pub sessions: Vec<String>,
    pub evidence: Vec<EvidenceRef>,
    pub source_class: rsh_publish::SourceClass,
}

/// Result of the global checks.
#[derive(Clone, Debug)]
pub(super) enum Global {
    /// Refused, with the reason code.
    Refused(&'static str),
    /// The sample's verdict is not known yet.
    Awaiting(String),
    /// Goes on to the destinations.
    Eligible(Box<Eligible>),
}

/// Maps an `Indicator` record's type and value to an rsh-publish value.
pub(super) fn to_value(indicator_type: &str, value: &str) -> Result<IndicatorValue, &'static str> {
    let v = value.trim();
    if v.is_empty() || v.len() > 2048 {
        return Err("invalid");
    }
    let t = indicator_type.to_ascii_lowercase();
    Ok(match t.as_str() {
        "ipv4" | "ipv6" | "ip" | "address" => IndicatorValue::Address {
            value: v.parse::<IpAddr>().map_err(|_| "invalid")?,
        },
        "network" | "cidr" => IndicatorValue::Network {
            value: Cidr::parse(v).map_err(|_| "invalid")?,
        },
        "url" => IndicatorValue::Url {
            value: v.to_owned(),
        },
        "domain" => IndicatorValue::Domain {
            value: v.to_owned(),
        },
        "md5" | "sha1" | "sha256" | "sha512" => IndicatorValue::FileHash {
            algorithm: match t.as_str() {
                "md5" => HashAlgorithm::Md5,
                "sha1" => HashAlgorithm::Sha1,
                "sha256" => HashAlgorithm::Sha256,
                _ => HashAlgorithm::Sha512,
            },
            value: v.to_owned(),
        },
        // Client fingerprint methods, by rsh-fingerprint's kind names (JA4+ kinds included;
        // latencies `ja4l`/`ja4ls` measure distance, not a client, and are not published).
        "ja3" | "ja3s" | "ja4" | "ja4h" | "hassh" | "ja4ssh" | "ja4d" | "ja4n" => {
            IndicatorValue::ClientFingerprint {
                method: t.clone(),
                value: values::fingerprint(v),
            }
        }
        _ => return Err("kind_not_publishable"),
    })
}

fn canonical(v: &IndicatorValue) -> Result<IndicatorValue, &'static str> {
    let schemes: BTreeSet<String> = ["http", "https"].iter().map(|s| (*s).to_owned()).collect();
    let limits = ValueLimits::default();
    v.canonicalize(&CanonOptions {
        url_schemes: &schemes,
        min_domain_labels: 1,
        limits: &limits,
    })
    .map_err(|_| "invalid")
}

fn domain_in(d: &str, list: &[String]) -> bool {
    list.iter().any(|o| {
        let o = canonical_domain(o, 1).unwrap_or_else(|_| o.to_ascii_lowercase());
        d == o
            || d.strip_suffix(o.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

fn addr_of(v: &IndicatorValue) -> Option<IpAddr> {
    match v {
        IndicatorValue::Address { value } => Some(value.to_canonical()),
        IndicatorValue::Url { .. } => match v.url_host()? {
            UrlHost::Address(a) => Some(a),
            UrlHost::Domain(_) => None,
        },
        _ => None,
    }
}

fn domain_of(v: &IndicatorValue) -> Option<String> {
    match v {
        IndicatorValue::Domain { value } => Some(value.clone()),
        IndicatorValue::Url { .. } => match v.url_host()? {
            UrlHost::Domain(d) => Some(d),
            UrlHost::Address(_) => None,
        },
        _ => None,
    }
}

/// Whether `a` belongs to the own estate (configured or learned).
pub(super) fn own_address(cfg: &PublishStageConfig, obs: &Observations, a: IpAddr) -> bool {
    let a = a.to_canonical();
    cfg.own.networks.iter().any(|n| Cidr::new(*n).contains(a)) || obs.own_addrs.contains(&a)
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    !needle.is_empty()
        && hay
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
}

/// Own estate, deny list, honeytokens and internal identifiers: the checks every outgoing
/// value goes through. `None` when the value may leave.
pub(super) fn screen(
    cfg: &PublishStageConfig,
    obs: &Observations,
    scanner: Option<&rsh_honeytoken::Scanner>,
    v: &IndicatorValue,
) -> Option<&'static str> {
    if let Some(a) = addr_of(v)
        && own_address(cfg, obs, a)
    {
        return Some("own_estate");
    }
    if let Some(d) = domain_of(v)
        && domain_in(&d, &cfg.own.domains)
    {
        return Some("own_estate");
    }
    let deny = &cfg.policy.deny;
    if let Some(a) = addr_of(v)
        && deny.networks.iter().any(|n| Cidr::new(*n).contains(a))
    {
        return Some("deny_listed");
    }
    if let Some(d) = domain_of(v)
        && domain_in(&d, &deny.domains)
    {
        return Some("deny_listed");
    }
    let text = v.value_string();
    if deny
        .values
        .iter()
        .any(|x| x.trim().eq_ignore_ascii_case(&text))
        || deny.substrings.iter().any(|x| contains_ci(&text, x))
    {
        return Some("deny_listed");
    }
    if scanner.is_some_and(|s| !s.scan(text.as_bytes()).trips.is_empty()) {
        return Some("honeytoken");
    }
    if cfg.own.identifiers.iter().any(|x| contains_ci(&text, x))
        || obs.own_idents.iter().any(|(x, _)| contains_ci(&text, x))
    {
        return Some("internal_identifier");
    }
    None
}

fn verdict_ok(cfg: &PublishStageConfig, v: Verdict) -> bool {
    match cfg.policy.hash_min_verdict {
        MinVerdict::Suspicious => v >= Verdict::Suspicious,
        MinVerdict::Malicious => v == Verdict::Malicious,
    }
}

enum Basis {
    Sessions(&'static str, Vec<String>),
    Awaiting(String),
    Refused(&'static str),
}

/// The observation rule. A value is publishable only when this stage saw it act against a
/// decoy, never because a record or a sample mentions it:
/// * an address: the source of a connection-oriented (not spoofable) session;
/// * a file digest: a sample the decoys received, with a malware verdict at or above
///   `hash_min_verdict`;
/// * a URL: hosted on an observed attacker address, or fetched by a decoy through the fetch
///   proxy and serving a sample with a qualifying verdict;
/// * a domain: the host of such a fetched URL;
/// * a client fingerprint: seen in a session;
/// * a network: never (networks come only from the feed's own aggregation).
fn basis(cfg: &PublishStageConfig, obs: &Observations, v: &IndicatorValue) -> Basis {
    match v {
        IndicatorValue::Address { value } => {
            let s = obs.sessions_from(*value);
            if s.is_empty() {
                Basis::Refused("not_observed")
            } else {
                Basis::Sessions("attacker_source", s)
            }
        }
        IndicatorValue::FileHash { algorithm, value } => {
            let Some(sha) = obs.sample_of(algorithm.as_str(), value) else {
                return Basis::Refused("not_observed");
            };
            let Some(sessions) = obs.received.get(&sha) else {
                return Basis::Refused("not_observed");
            };
            match obs.verdicts.get(&sha) {
                None => Basis::Awaiting(sha),
                Some(v) if !verdict_ok(cfg, *v) => Basis::Refused("verdict_below_threshold"),
                Some(_) => Basis::Sessions("received_sample", sessions.iter().cloned().collect()),
            }
        }
        IndicatorValue::Url { value } => {
            if let Some(UrlHost::Address(a)) = v.url_host() {
                let s = obs.sessions_from(a);
                if !s.is_empty() {
                    return Basis::Sessions("hosted_on_attacker_source", s);
                }
            }
            match obs.fetched.get(value) {
                Some(f) => match f.sha256.as_ref() {
                    None => Basis::Refused("not_observed"),
                    Some(sha) => match obs.verdicts.get(sha) {
                        None => Basis::Awaiting(sha.clone()),
                        Some(v) if !verdict_ok(cfg, *v) => {
                            Basis::Refused("verdict_below_threshold")
                        }
                        Some(_) => {
                            Basis::Sessions("served_sample", f.sessions.iter().cloned().collect())
                        }
                    },
                },
                None => Basis::Refused("not_observed"),
            }
        }
        IndicatorValue::Domain { value } => {
            let mut sessions = BTreeSet::new();
            let mut awaiting = None;
            let mut below = false;
            for (url, f) in obs.fetched.iter() {
                let host = (IndicatorValue::Url { value: url.clone() }).url_host();
                if host != Some(UrlHost::Domain(value.clone())) {
                    continue;
                }
                let Some(sha) = f.sha256.as_ref() else {
                    continue;
                };
                match obs.verdicts.get(sha) {
                    None => awaiting = Some(sha.clone()),
                    Some(v) if !verdict_ok(cfg, *v) => below = true,
                    Some(_) => sessions.extend(f.sessions.iter().cloned()),
                }
            }
            if !sessions.is_empty() {
                Basis::Sessions("served_sample", sessions.into_iter().collect())
            } else if let Some(sha) = awaiting {
                Basis::Awaiting(sha)
            } else if below {
                Basis::Refused("verdict_below_threshold")
            } else {
                Basis::Refused("not_observed")
            }
        }
        IndicatorValue::ClientFingerprint { method, value } => {
            let s = obs.sessions_with_fingerprint(&format!("{method}:{value}"));
            if s.is_empty() {
                Basis::Refused("not_observed")
            } else {
                Basis::Sessions("fingerprint_seen", s)
            }
        }
        IndicatorValue::Network { .. } => Basis::Refused("not_observed"),
    }
}

fn exploit_stage(s: rsh_core::AttackStage) -> ExploitStage {
    match s {
        rsh_core::AttackStage::Check => ExploitStage::Check,
        rsh_core::AttackStage::Trigger => ExploitStage::Trigger,
        rsh_core::AttackStage::PayloadDelivery => ExploitStage::PayloadDelivery,
        rsh_core::AttackStage::Execution => ExploitStage::Execution,
        rsh_core::AttackStage::Interactive => ExploitStage::Interactive,
    }
}

fn source_class(c: rsh_core::SourceClass) -> rsh_publish::SourceClass {
    use rsh_core::SourceClass as C;
    use rsh_publish::SourceClass as P;
    match c {
        C::ResearchScanner => P::ResearchScanner,
        C::OwnTooling => P::OwnTooling,
        C::CommodityBot => P::CommodityBot,
        C::ExploitSprayer => P::ExploitSprayer,
        C::HandsOnOperator => P::HandsOnOperator,
        C::Targeted => P::Targeted,
    }
}

/// TLP of an exposure set: the most restrictive.
pub(super) fn tlp_of<'a>(
    cfg: &PublishStageConfig,
    exposures: impl Iterator<Item = Option<ExposureClass>> + 'a,
) -> Tlp {
    exposures
        .map(|e| cfg.policy.tlp.of(e))
        .max()
        .unwrap_or(cfg.policy.tlp.unknown)
}

/// Runs every global check on `p` at `now_ms`, the time of the item that carries it (not the
/// lane clock: a replay in another arrival order decides the same way).
pub(super) fn evaluate(
    cfg: &PublishStageConfig,
    obs: &Observations,
    scanner: Option<&rsh_honeytoken::Scanner>,
    p: &Proposal,
    now_ms: i64,
) -> Global {
    let value = match canonical(&p.value) {
        Ok(v) => v,
        Err(r) => return Global::Refused(r),
    };
    if let Some(r) = screen(cfg, obs, scanner, &value) {
        return Global::Refused(r);
    }
    let (basis_code, sessions) = match basis(cfg, obs, &value) {
        Basis::Refused(r) => return Global::Refused(r),
        Basis::Awaiting(sha) => return Global::Awaiting(sha),
        Basis::Sessions(b, s) => (b, s),
    };
    let mut sessions = sessions;
    sessions.sort();
    sessions.dedup();
    let allowed: Vec<(&String, &SessionObs)> = sessions
        .iter()
        .filter_map(|id| obs.sessions.get(id).map(|s| (id, s)))
        .filter(|(_, s)| {
            s.exposure
                .is_some_and(|e| cfg.policy.indicator_exposures.contains(&e))
        })
        .collect();
    if allowed.is_empty() {
        return Global::Refused("exposure_not_allowed");
    }
    if allowed
        .iter()
        .any(|(_, s)| s.source_class == Some(rsh_core::SourceClass::OwnTooling))
    {
        return Global::Refused("own_tooling");
    }
    if !(0.0..=1.0).contains(&p.confidence) || p.confidence < cfg.policy.min_confidence {
        return Global::Refused("below_confidence");
    }
    let first_ms = allowed
        .iter()
        .map(|(_, s)| s.first_ms)
        .min()
        .unwrap_or(now_ms);
    let last_ms = allowed
        .iter()
        .map(|(_, s)| s.last_ms)
        .max()
        .unwrap_or(now_ms);
    let max_age = i64::try_from(cfg.policy.max_age_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    if now_ms.saturating_sub(last_ms) > max_age {
        return Global::Refused("aged_out");
    }
    let ttl = i64::try_from(cfg.policy.default_ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    let expires_ms = now_ms
        .max(last_ms)
        .saturating_add(ttl)
        .min(p.expires_ms.unwrap_or(i64::MAX));
    if expires_ms <= now_ms {
        return Global::Refused("expired");
    }
    let tlp = tlp_of(cfg, allowed.iter().map(|(_, s)| s.exposure));
    let class = allowed
        .iter()
        .filter_map(|(_, s)| s.source_class)
        .max()
        .map(source_class)
        .unwrap_or(rsh_publish::SourceClass::Unknown);
    let evidence = allowed
        .iter()
        .filter(|(id, _)| rsh_publish::indicator::valid_ref_id(id, 128))
        .take(MAX_EVIDENCE)
        .map(|(id, s)| EvidenceRef {
            session_id: (*id).clone(),
            observed_at: Timestamp::from_unix_millis(s.last_ms),
            stage: s.stage.map(exploit_stage),
            honey_credential: s.honey,
            vulns: s.vulns.iter().cloned().collect(),
        })
        .collect();
    let confidence = (p.confidence * 100.0).round().clamp(0.0, 100.0) as u8;
    Global::Eligible(Box::new(Eligible {
        value,
        confidence,
        first_ms,
        last_ms,
        expires_ms,
        tlp,
        basis: basis_code,
        sessions: allowed
            .iter()
            .take(MAX_EVIDENCE)
            .map(|(id, _)| (*id).clone())
            .collect(),
        evidence,
        source_class: class,
    }))
}

/// Replaces every learned or configured own identifier and address in `s`, and the whole
/// string when it carries a honeytoken.
pub(super) fn scrub(
    cfg: &PublishStageConfig,
    terms: &[String],
    scanner: Option<&rsh_honeytoken::Scanner>,
    s: &str,
) -> String {
    if scanner.is_some_and(|sc| !sc.scan(s.as_bytes()).trips.is_empty()) {
        return rsh_publish::opsec::REDACTED.to_owned();
    }
    let mut out = s.to_owned();
    for t in terms.iter().chain(cfg.own.identifiers.iter()) {
        out = replace_ci(&out, t, rsh_publish::opsec::REDACTED);
    }
    out
}

fn replace_ci(hay: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() || !needle.is_ascii() {
        return hay.to_owned();
    }
    let lower = hay.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(hay.len());
    let mut i = 0usize;
    while let Some(pos) = lower.get(i..).and_then(|rest| rest.find(&n)) {
        let start = i.saturating_add(pos);
        out.push_str(hay.get(i..start).unwrap_or_default());
        out.push_str(with);
        i = start.saturating_add(n.len());
    }
    out.push_str(hay.get(i..).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        /// Values come from records other stages derived from attacker input: arbitrary text
        /// never panics in mapping, canonicalisation, screening, evaluation or scrubbing.
        #[test]
        fn arbitrary_values_never_panic(
            t in prop::sample::select(vec![
                "ipv4", "ipv6", "url", "domain", "sha256", "md5", "sha1", "ja3", "hassh",
                "network", "email", "", "URL",
            ]),
            v in "\\PC{0,300}",
            raw in proptest::collection::vec(any::<u8>(), 0..300),
            conf in any::<f64>(),
            now in any::<i64>(),
        ) {
            let mut cfg = PublishStageConfig::default();
            cfg.own.identifiers = vec!["Ünïcode-ident".into(), "fw-edge".into()];
            cfg.policy.deny.substrings = vec!["canary-".into()];
            let obs = Observations::new(&cfg.limits);
            let lossy = String::from_utf8_lossy(&raw).into_owned();
            for value in [&v, &lossy] {
                if let Ok(iv) = to_value(t, value) {
                    let _ = screen(&cfg, &obs, None, &iv);
                    let p = Proposal { value: iv, confidence: conf, expires_ms: Some(now) };
                    let _ = evaluate(&cfg, &obs, None, &p, now);
                }
                let _ = scrub(&cfg, &[value.clone(), "198.18.0.1".into()], None, value);
                let _ = replace_ci(value, &v, "[x]");
            }
        }
    }

    #[test]
    fn maps_types() {
        assert!(matches!(
            to_value("ipv4", "198.51.100.7"),
            Ok(IndicatorValue::Address { .. })
        ));
        assert_eq!(
            to_value("email", "a@b.c").err(),
            Some("kind_not_publishable")
        );
        assert_eq!(to_value("ipv4", "nope").err(), Some("invalid"));
    }

    #[test]
    fn replaces_case_insensitively() {
        assert_eq!(replace_ci("A fw-EDGE-02 b", "fw-edge-02", "[x]"), "A [x] b");
        assert_eq!(replace_ci("éé", "zz", "[x]"), "éé");
    }

    #[test]
    fn subdomains_match() {
        let l = vec!["example.org".to_owned()];
        assert!(domain_in("a.example.org", &l));
        assert!(domain_in("example.org", &l));
        assert!(!domain_in("badexample.org", &l));
    }
}
