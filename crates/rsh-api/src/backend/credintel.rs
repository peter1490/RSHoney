//! Credential intelligence on the rows the workers write.
//!
//! The workers' `credentials` stage stores every `rsh_credintel::Finding` it emits in the
//! `findings` table (stage `credentials`, the finding's JSON in `detail`). Three read ports are
//! served from those rows:
//!
//! * [`StorePatternStore`]: the pattern kinds (spraying, brute force, stuffing, default
//!   credentials, reuse, shared word list).
//! * [`FindingsDirectoryIndex`]: the `directory_match` findings classify attempted names. The
//!   workers hold the directory snapshot; the API never loads it, so no directory name is kept
//!   in this process beyond the names attackers already tried.
//! * [`StoreHoneyCredentials`]: credentials planted through the API (credential honeytokens,
//!   kept as documents, never their secret) and their uses (the token's trips), merged with the
//!   honey credentials the workers' registry matched (`honey_credential_used` and
//!   `honey_credential_partial` findings).
//!
//! Lists scan at most [`MAX_SCAN`] findings, newest first, and are evaluated in memory with an
//! exact total.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::vocab::Severity;
use rsh_core::{HoneytokenId, SessionId, Timestamp};
use rsh_credintel::{Finding, FindingDetail};
use rsh_store::state::StateStore;

use super::StateShared;
use super::docs::DocRepository;
use super::trips::StoreTripStore;
use crate::list::{ListQuery, PageOut};
use crate::modules::credentials::directory::{
    self, AccountFlags, AttemptedName, DirectoryIndex, DirectoryMatch, MatchClass, MatchStrength,
};
use crate::modules::credentials::honey::{HoneyCredential, HoneyCredentialStore};
use crate::modules::credentials::patterns::{
    CredentialPattern, PatternEvidence, PatternKind, PatternStore, PatternVariant,
};
use crate::modules::credentials::rows::select_rows;
use crate::modules::honeytokens::model::TripStore;
use crate::store::{Repository, StoreError};

/// Most findings one list reads.
pub const MAX_SCAN: usize = 5_000;
/// Stage name of credential intelligence in the `findings` table.
pub const STAGE: &str = "credentials";
/// Pattern kinds (`rsh_credintel::FindingKind`, snake case).
pub const PATTERN_KINDS: &[&str] = &[
    "password_spraying",
    "brute_force",
    "credential_stuffing",
    "default_credentials",
    "credential_reuse",
    "shared_wordlist",
];
/// Honey-credential kinds.
pub const HONEY_KINDS: &[&str] = &["honey_credential_used", "honey_credential_partial"];
/// Most sources and systems kept per honey credential.
const MAX_USED: usize = 32;
/// Most trips read per planted credential.
const MAX_TRIPS: usize = 32;
/// Collection of the planted credentials registered through the API.
pub const HONEY_COLLECTION: &str = "honey_credentials";

/// The newest `max` findings of the `credentials` stage whose kind is one of `kinds`, decoded
/// (rows that do not decode are skipped with a warning).
pub(crate) async fn credential_findings(
    state: &dyn StateStore,
    kinds: &[&str],
    max: usize,
) -> Result<(Vec<Finding>, bool), StoreError> {
    let mut out = Vec::new();
    let rows = super::findings::stage_rows(state, STAGE, kinds, max).await?;
    // At the bound, more may exist: a total over these is not known.
    let bounded = rows.len() >= max;
    for row in rows {
        match serde_json::from_value::<Finding>(row.detail) {
            Ok(f) => out.push(f),
            Err(e) => tracing::warn!(
                record_key = %row.record_key,
                error = %e,
                "credential finding does not decode; skipped"
            ),
        }
    }
    Ok((out, bounded))
}

fn kind_name<T: serde::Serialize>(v: &T) -> Option<String> {
    match serde_json::to_value(v).ok()? {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    }
}

fn parse_named<T: serde::de::DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

fn severity(s: rsh_credintel::Severity) -> Severity {
    kind_name(&s)
        .and_then(|n| parse_named::<Severity>(&n))
        .unwrap_or(Severity::Medium)
}

fn ts(t: rsh_credintel::Timestamp) -> Option<Timestamp> {
    let ms = i64::try_from(t.unix_millis()).ok()?;
    Timestamp::from_unix_millis(ms)
}

/// The API's view of a pattern finding (`None`: not a pattern kind).
pub fn pattern_of(f: &Finding) -> Option<CredentialPattern> {
    let kind: PatternKind = parse_named(&kind_name(&f.kind)?)?;
    let variant: Option<PatternVariant> = f
        .variant
        .as_ref()
        .and_then(kind_name)
        .and_then(|v| parse_named(&v));
    let (real, privileged) = match &f.detail {
        FindingDetail::Pattern {
            real_accounts_targeted,
            privileged_targeted,
            ..
        } => (*real_accounts_targeted, *privileged_targeted),
        _ => (false, false),
    };
    let count = |k: &str, fallback: usize| {
        f.counts
            .get(k)
            .copied()
            .unwrap_or_else(|| u64::try_from(fallback).unwrap_or(u64::MAX))
    };
    let e = &f.entities;
    Some(CredentialPattern {
        id: f.finding_id.clone(),
        kind,
        variant,
        severity: severity(f.severity),
        detected_at: ts(f.detected_at)?,
        window_start: f.window.as_ref().and_then(|w| ts(w.start)),
        window_end: f.window.as_ref().and_then(|w| ts(w.end)),
        source_ips: e.source_ips.clone(),
        usernames: e.usernames.clone(),
        secret_hashes: e
            .secret_hashes
            .iter()
            .map(|h| format!("{}:{}", h.key_id, hex::encode(h.value)))
            .collect(),
        decoys: e.decoys.clone(),
        products: e.products.clone(),
        services: e.services.clone(),
        attempts: count("attempts", f.evidence.len()),
        distinct_users: count("distinct_users", e.usernames.len()),
        distinct_secrets: count("distinct_secrets", e.secret_hashes.len()),
        counts: f.counts.clone(),
        real_accounts_targeted: real,
        privileged_targeted: privileged,
        evidence: f
            .evidence
            .iter()
            .filter_map(|r| {
                Some(PatternEvidence {
                    attempt_id: None,
                    session_id: r.session_id.parse::<SessionId>().ok(),
                    observed_at: ts(r.observed_at)?,
                })
            })
            .collect(),
    })
}

/// [`PatternStore`] on the credentials stage's pattern findings.
pub struct StorePatternStore {
    state: Arc<dyn StateStore>,
    max_scan: usize,
}

impl StorePatternStore {
    /// Over `state`, reading at most `max_scan` findings per list.
    pub fn new(state: Arc<dyn StateStore>, max_scan: usize) -> Self {
        Self {
            state,
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }
}

impl PatternStore for StorePatternStore {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialPattern>, StoreError>> {
        Box::pin(async move {
            let (findings, bounded) =
                credential_findings(self.state.as_ref(), PATTERN_KINDS, self.max_scan).await?;
            let rows = findings
                .iter()
                .filter_map(pattern_of)
                .map(|p| (p.id.clone(), p))
                .collect();
            let mut page = select_rows(rows, query);
            if bounded {
                page.total = None;
            }
            Ok(page)
        })
    }
}

/// [`DirectoryIndex`] answered by the credentials stage's `directory_match` findings: a name
/// is classified as the latest finding about it classified it; a name no finding mentions is
/// `no_match`. The workers hold the directory snapshot.
pub struct FindingsDirectoryIndex {
    state: Arc<dyn StateStore>,
    max_scan: usize,
}

impl FindingsDirectoryIndex {
    /// Over `state`, reading at most `max_scan` findings per classification.
    pub fn new(state: Arc<dyn StateStore>, max_scan: usize) -> Self {
        Self {
            state,
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }
}

fn flags_of(f: rsh_credintel::AccountFlags) -> AccountFlags {
    AccountFlags {
        privileged: f.privileged,
        executive: f.executive,
        service: f.service,
        disabled: f.disabled,
        former: f.former,
    }
}

/// The directory match a `directory_match` finding records (`None` for another kind).
pub fn directory_match_of(f: &Finding) -> Option<DirectoryMatch> {
    let FindingDetail::Directory {
        class,
        strength,
        flags,
        snapshot_version,
    } = &f.detail
    else {
        return None;
    };
    let class: MatchClass = parse_named(&kind_name(class)?)?;
    let strength: Option<MatchStrength> = strength.map(|s| {
        use rsh_credintel::directory::MatchStrength as C;
        match s {
            C::Exact => MatchStrength::Exact,
            C::LocalPartOnly => MatchStrength::LocalPartOnly,
            C::Confusable => MatchStrength::Confusable,
            C::Pattern => MatchStrength::Pattern,
            C::FormatVariant => MatchStrength::FormatVariant,
        }
    });
    let mut account_ids = f.entities.accounts.clone();
    account_ids.sort();
    account_ids.dedup();
    Some(DirectoryMatch {
        class,
        strength,
        account_ids,
        flags: flags_of(*flags),
        snapshot_version: *snapshot_version,
    })
}

impl DirectoryIndex for FindingsDirectoryIndex {
    fn classify<'a>(
        &'a self,
        names: &'a [AttemptedName],
    ) -> BoxFuture<'a, Result<Vec<DirectoryMatch>, StoreError>> {
        Box::pin(async move {
            // Newest first: the first finding seen for a name wins.
            let mut known: HashMap<(String, Option<String>), DirectoryMatch> = HashMap::new();
            let (findings, _) =
                credential_findings(self.state.as_ref(), &["directory_match"], self.max_scan)
                    .await?;
            for f in findings {
                let Some(m) = directory_match_of(&f) else {
                    continue;
                };
                for u in &f.entities.usernames {
                    known
                        .entry(directory::normalise(u, None))
                        .or_insert_with(|| m.clone());
                }
            }
            let none = DirectoryMatch {
                class: MatchClass::NoMatch,
                strength: None,
                account_ids: Vec::new(),
                flags: AccountFlags::default(),
                snapshot_version: 0,
            };
            Ok(names
                .iter()
                .map(|n| {
                    let key = directory::normalise(&n.username, n.domain.as_deref());
                    known
                        .get(&key)
                        .or_else(|| known.get(&(key.0.clone(), None)))
                        .cloned()
                        .unwrap_or_else(|| none.clone())
                })
                .collect())
        })
    }
}

fn push_bounded<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if v.len() < MAX_USED && !v.contains(&x) {
        v.push(x);
    }
}

/// Adds the uses one honey finding records to `c`.
fn add_finding_use(c: &mut HoneyCredential, f: &Finding, full: bool) {
    if full {
        c.uses = c.uses.saturating_add(1);
    } else {
        c.partial_uses = c.partial_uses.saturating_add(1);
    }
    if let Some(at) = ts(f.detected_at)
        && c.last_used_at.is_none_or(|l| l < at)
    {
        c.last_used_at = Some(at);
    }
    for ip in &f.entities.source_ips {
        push_bounded(&mut c.used_from, *ip);
    }
    for d in &f.entities.decoys {
        push_bounded(&mut c.used_on, d.clone());
    }
}

/// Honey credentials the workers' registry matched, from their findings, keyed by identifier.
pub fn honey_of_findings(findings: &[Finding]) -> BTreeMap<String, HoneyCredential> {
    let mut out: BTreeMap<String, HoneyCredential> = BTreeMap::new();
    for f in findings {
        let FindingDetail::Honey {
            matched,
            planted_at,
            planted_on,
            campaign,
            ..
        } = &f.detail
        else {
            continue;
        };
        let full = matches!(matched, rsh_credintel::HoneyMatchKind::Full);
        let name_matched = !matches!(matched, rsh_credintel::HoneyMatchKind::SecretOnly);
        for id in &f.entities.honey_credentials {
            let Some(planted_on) = ts(*planted_on) else {
                continue;
            };
            let c = out.entry(id.clone()).or_insert_with(|| HoneyCredential {
                id: id.clone(),
                username: String::new(),
                domain: None,
                planted_at: planted_at.clone(),
                planted_on,
                decoy_id: None,
                campaign: campaign.clone(),
                honeytoken_id: None,
                uses: 0,
                partial_uses: 0,
                last_used_at: None,
                used_from: Vec::new(),
                used_on: Vec::new(),
            });
            if c.username.is_empty()
                && name_matched
                && let Some(u) = f.entities.usernames.first()
            {
                let (local, domain) = directory::normalise(u, None);
                c.username = local;
                c.domain = domain;
            }
            add_finding_use(c, f, full);
        }
    }
    out
}

/// [`HoneyCredentialStore`] on the state store: planted credentials registered through the API
/// as documents (no secret), their trips, and the workers' honey findings.
pub struct StoreHoneyCredentials {
    registered: DocRepository<HoneyCredential>,
    state: Arc<dyn StateStore>,
    trips: Arc<StoreTripStore>,
    max_scan: usize,
}

impl StoreHoneyCredentials {
    /// Over the shared state; lists read at most `max_scan` findings.
    pub fn new(shared: Arc<StateShared>, trips: Arc<StoreTripStore>, max_scan: usize) -> Self {
        let capacity = shared.limits.max_collection_scan;
        Self {
            state: shared.state.clone(),
            registered: DocRepository::new(shared, HONEY_COLLECTION, capacity),
            trips,
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }

    async fn with_trips(&self, mut c: HoneyCredential) -> Result<HoneyCredential, StoreError> {
        let Some(token) = c.honeytoken_id else {
            return Ok(c);
        };
        let (trips, total) = self.trips.for_token(token, MAX_TRIPS).await?;
        add_trips(&mut c, token, &trips, total);
        Ok(c)
    }
}

/// Adds a credential token's trips to its planted credential: each trip is a use of the
/// planted secret (the scanner recognised the token's value in a presented credential).
fn add_trips(
    c: &mut HoneyCredential,
    token: HoneytokenId,
    trips: &[crate::modules::honeytokens::model::TokenTrip],
    total: u64,
) {
    c.uses = c.uses.saturating_add(total);
    for t in trips.iter().filter(|t| t.token_id == token) {
        if c.last_used_at.is_none_or(|l| l < t.at) {
            c.last_used_at = Some(t.at);
        }
        if let Some(ip) = t.source_ip {
            push_bounded::<IpAddr>(&mut c.used_from, ip);
        }
        let system = t
            .decoy_id
            .map_or_else(|| t.observed_system.clone(), |d| d.to_string());
        if !system.is_empty() {
            push_bounded(&mut c.used_on, system);
        }
    }
}

impl HoneyCredentialStore for StoreHoneyCredentials {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<HoneyCredential>, StoreError>> {
        Box::pin(async move {
            let (findings, mut bounded) =
                credential_findings(self.state.as_ref(), HONEY_KINDS, self.max_scan).await?;
            let mut from_findings = honey_of_findings(&findings);
            let mut rows = Vec::new();
            let registered = self.registered.scan(self.max_scan).await?;
            bounded |= registered.len() >= self.max_scan;
            for (id, v) in registered {
                let mut c = self.with_trips(v.value).await?;
                if let Some(f) = from_findings.remove(&id) {
                    c.uses = c.uses.saturating_add(f.uses);
                    c.partial_uses = c.partial_uses.saturating_add(f.partial_uses);
                    if let Some(at) = f.last_used_at
                        && c.last_used_at.is_none_or(|l| l < at)
                    {
                        c.last_used_at = Some(at);
                    }
                    for ip in f.used_from {
                        push_bounded(&mut c.used_from, ip);
                    }
                    for s in f.used_on {
                        push_bounded(&mut c.used_on, s);
                    }
                }
                rows.push((id, c));
            }
            rows.extend(from_findings);
            let mut page = select_rows(rows, query);
            if bounded {
                page.total = None;
            }
            Ok(page)
        })
    }

    fn register<'a>(
        &'a self,
        credential: HoneyCredential,
        _secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        // The secret is not kept: a credential honeytoken's use is recognised by the workers'
        // token scanner (its value verifies under the keyring), which records a trip.
        Box::pin(async move {
            let id = credential.id.clone();
            self.registered.insert(&id, credential).await.map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(json: serde_json::Value) -> Finding {
        serde_json::from_value(json).unwrap()
    }

    fn reuse() -> Finding {
        finding(serde_json::json!({
            "kind": "credential_reuse",
            "counts": {"attempts": 2, "distinct_decoys": 2},
            "detail": {"type": "none"},
            "window": {"end": "2026-12-16T11:49:28.485Z", "start": "2026-12-16T11:49:11.99Z"},
            "entities": {
                "decoys": ["dcy_01m9ytw77he23s75kdrpbnnnv8"],
                "products": ["illustrative-gateway@4.2.1"],
                "usernames": ["admin"],
                "source_ips": ["192.0.2.7"],
                "secret_hashes": [{"value": "4266ba26193ae15f58372f504a98425dca59925cf9ded174b29a67143831174b", "key_id": "pep-1"}]
            },
            "evidence": [{"record_id": "cred_8efb5140e7afeeae4188e7c2614f60c1", "session_id": "ses_01m9zaz7rgfk2tfq05hvger9a8", "observed_at": "2026-12-16T11:49:28.485Z"}],
            "severity": "critical",
            "finding_id": "fnd_14eea08f4a828b22346904252e1cb2fb",
            "detected_at": "2026-12-16T11:49:28.485Z"
        }))
    }

    #[test]
    fn a_reuse_finding_becomes_a_pattern() {
        let p = pattern_of(&reuse()).unwrap();
        assert_eq!(p.id, "fnd_14eea08f4a828b22346904252e1cb2fb");
        assert_eq!(p.kind, PatternKind::CredentialReuse);
        assert_eq!(p.severity, Severity::Critical);
        assert_eq!(p.attempts, 2);
        assert_eq!(p.distinct_users, 1);
        assert_eq!(p.distinct_secrets, 1);
        assert!(p.secret_hashes[0].starts_with("pep-1:4266ba26"));
        assert_eq!(p.evidence.len(), 1);
        assert!(p.evidence[0].session_id.is_some());
        assert!(p.window_start.is_some() && p.window_end.is_some());
    }

    #[test]
    fn a_directory_finding_is_not_a_pattern() {
        let f = finding(serde_json::json!({
            "kind": "directory_match", "counts": {"attempts": 1},
            "detail": {"type": "directory", "class": "real_privileged", "strength": "exact",
                       "flags": {"privileged": true}, "snapshot_version": 3},
            "entities": {"usernames": ["Admin"], "accounts": ["acct-2"], "source_ips": ["192.0.2.7"]},
            "evidence": [], "severity": "high", "finding_id": "fnd_1",
            "detected_at": "2026-12-16T11:49:28.485Z"
        }));
        assert!(pattern_of(&f).is_none());
        let m = directory_match_of(&f).unwrap();
        assert_eq!(m.class, MatchClass::RealPrivileged);
        assert_eq!(m.strength, Some(MatchStrength::Exact));
        assert_eq!(m.account_ids, vec!["acct-2".to_owned()]);
        assert!(m.flags.privileged);
        assert_eq!(m.snapshot_version, 3);
    }

    #[test]
    fn honey_findings_aggregate_per_credential() {
        let used = |kind: &str, matched: &str, user: &str, ip: &str| {
            finding(serde_json::json!({
                "kind": kind, "counts": {"attempts": 1},
                "detail": {"type": "honey", "matched": matched, "planted_at": "web-01:/srv/.env",
                           "planted_on": "2026-12-01T00:00:00Z", "campaign": "c1",
                           "secret_presented": true},
                "entities": {"usernames": [user], "honey_credentials": ["hc-1"],
                             "source_ips": [ip], "decoys": ["dcy_01m9ytw77he23s75kdrpbnnnv8"]},
                "evidence": [], "severity": "critical", "finding_id": "fnd_2",
                "detected_at": "2026-12-16T11:49:28.485Z"
            }))
        };
        let out = honey_of_findings(&[
            used(
                "honey_credential_partial",
                "secret_only",
                "someone",
                "192.0.2.8",
            ),
            used("honey_credential_used", "full", "svc-backup", "192.0.2.7"),
        ]);
        let c = &out["hc-1"];
        assert_eq!(
            c.username, "svc-backup",
            "a secret-only match does not name it"
        );
        assert_eq!(c.uses, 1);
        assert_eq!(c.partial_uses, 1);
        assert_eq!(c.used_from.len(), 2);
        assert_eq!(c.planted_at, "web-01:/srv/.env");
        assert_eq!(c.campaign.as_deref(), Some("c1"));
        assert!(c.last_used_at.is_some());
    }
}
