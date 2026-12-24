//! The feed compiler: candidates plus a [`FeedPolicy`] in, a published set and a typed reason for
//! every rejected candidate out.
//!
//! Compilation is a pure function of the candidates, the policy and the compile time taken from
//! [`rsh_base::Env::now`]: the same input yields a byte-identical [`CompiledFeed::to_json`].
//!
//! Order of the checks for one candidate (the first failing check is the reported reason):
//! input limit → value canonicalisation → protected ranges and names → allow-list → kind →
//! justification (session references) → source class → confidence → sighting times → expiry →
//! network breadth → blocking evidence (exploit stage or honey credential). Accepted candidates
//! with the same value are merged; addresses are then aggregated into networks if the policy says
//! so (never across a protected range or an allow-listed network); finally per-kind and per-feed
//! caps keep the highest-priority entries (see [`priority_cmp`]).

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::indicator::{
    CanonOptions, ExploitStage, IndicatorCandidate, IndicatorKind, IndicatorValue, InvalidValue,
    SourceClass, UrlHost, canonical_domain, valid_ref_id, valid_tag, valid_vuln_id,
};
use crate::net::{
    BUILTIN_PROTECTED_DOMAIN_SUFFIXES, Cidr, EMPTY_INPUT_DIGESTS, ProtectedCategory,
    ProtectedRange, builtin_protected_ranges, domain_matches_suffix, enclosing_net,
};
use crate::policy::{AllowCategory, AllowMatcher, FeedPolicy, FeedPurpose, PolicyError};
use crate::psl::{PublicSuffixFile, PublicSuffixList};
use crate::timestamp::Timestamp;

/// Which cap removed an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", content = "kind", rename_all = "snake_case")]
pub enum CapScope {
    /// The per-kind cap for this kind.
    Kind(IndicatorKind),
    /// The feed-wide cap.
    Feed,
}

/// Why a candidate was not published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum RejectionReason {
    /// More candidates than `limits.max_candidates`.
    InputLimit {
        /// The limit.
        max: usize,
    },
    /// The value is malformed or over a size limit.
    InvalidValue {
        /// What is wrong.
        error: InvalidValue,
    },
    /// The value touches a protected range or name.
    Protected {
        /// Category of the protected range.
        category: ProtectedCategory,
        /// The range or name it touched.
        matched: String,
    },
    /// The value matches the allow-list.
    AllowListed {
        /// Category of the allow-list entry.
        category: AllowCategory,
        /// The entry it matched.
        matched: String,
    },
    /// The feed does not carry this kind.
    KindNotAccepted {
        /// The kind.
        kind: IndicatorKind,
    },
    /// No session reference: an indicator without justification cannot be published.
    NoJustification,
    /// A session reference is malformed.
    InvalidEvidence {
        /// What is wrong.
        detail: String,
    },
    /// The source class is excluded from this feed.
    SourceClassExcluded {
        /// The class.
        class: SourceClass,
    },
    /// Confidence below the feed's minimum.
    BelowConfidence {
        /// Candidate confidence.
        confidence: u8,
        /// Feed minimum.
        minimum: u8,
    },
    /// Sighting times are inconsistent or in the future.
    InvalidTimes {
        /// What is wrong.
        detail: String,
    },
    /// No expiry.
    MissingExpiry,
    /// Expiry at or before the compile time.
    Expired {
        /// The expiry.
        expires: Timestamp,
    },
    /// A network broader than the feed accepts.
    NetworkTooBroad {
        /// Its prefix length.
        prefix: u8,
        /// The shortest prefix accepted.
        minimum: u8,
    },
    /// A blocking feed needs an exploit stage reached or a honey credential used.
    InsufficientEvidence {
        /// The furthest stage seen in the evidence.
        max_stage: Option<ExploitStage>,
        /// Whether any session used a honey credential.
        honey_credential: bool,
    },
    /// The domain is itself a public suffix (a registry-level name) in the operator's list.
    PublicSuffix {
        /// The suffix.
        suffix: String,
    },
    /// Removed by a cap; higher-priority entries filled it.
    CapExceeded {
        /// Which cap.
        cap: CapScope,
        /// The cap.
        limit: usize,
    },
}

impl RejectionReason {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            RejectionReason::InputLimit { .. } => "input_limit",
            RejectionReason::InvalidValue { .. } => "invalid_value",
            RejectionReason::Protected { .. } => "protected",
            RejectionReason::AllowListed { .. } => "allow_listed",
            RejectionReason::KindNotAccepted { .. } => "kind_not_accepted",
            RejectionReason::NoJustification => "no_justification",
            RejectionReason::InvalidEvidence { .. } => "invalid_evidence",
            RejectionReason::SourceClassExcluded { .. } => "source_class_excluded",
            RejectionReason::BelowConfidence { .. } => "below_confidence",
            RejectionReason::InvalidTimes { .. } => "invalid_times",
            RejectionReason::MissingExpiry => "missing_expiry",
            RejectionReason::Expired { .. } => "expired",
            RejectionReason::NetworkTooBroad { .. } => "network_too_broad",
            RejectionReason::InsufficientEvidence { .. } => "insufficient_evidence",
            RejectionReason::CapExceeded { .. } => "cap_exceeded",
            RejectionReason::PublicSuffix { .. } => "public_suffix",
        }
    }
}

/// One rejected candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejection {
    /// Index of the candidate in the input slice.
    pub index: usize,
    /// Canonical key of the value when it could be canonicalised (raw attacker strings are not
    /// echoed).
    pub key: Option<String>,
    /// Why.
    pub reason: RejectionReason,
}

/// A non-fatal adjustment made while compiling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    /// Index of the candidate, when the warning is about one.
    pub index: Option<usize>,
    /// Canonical key of the entry concerned.
    pub key: String,
    /// What was adjusted.
    pub detail: String,
}

/// Addresses replaced by one network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggregation {
    /// The network published.
    pub network: Cidr,
    /// The addresses it replaced, sorted.
    pub members: Vec<IpAddr>,
}

/// One published indicator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedEntry {
    /// Canonical value.
    pub indicator: IndicatorValue,
    /// Confidence, 0–100 (highest of the merged candidates; lowest member for an aggregate).
    pub confidence: u8,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Expiry, never later than compile time plus the policy's `max_ttl_secs`.
    pub expires: Timestamp,
    /// Source class (the most serious one among merged candidates).
    pub source_class: SourceClass,
    /// Furthest exploit stage in the evidence.
    pub max_stage: Option<ExploitStage>,
    /// Whether any session used a honey credential.
    pub honey_credential: bool,
    /// Context tags.
    pub tags: BTreeSet<String>,
    /// Vulnerability identifiers from the evidence.
    pub vulns: BTreeSet<String>,
    /// Session references (the most recent ones up to the limit), sorted.
    pub sessions: Vec<String>,
    /// Number of distinct sessions before the limit.
    pub session_count: usize,
    /// For an aggregate, how many addresses it replaced; 0 otherwise.
    pub aggregated_addresses: usize,
}

impl FeedEntry {
    /// Canonical key of the indicator.
    pub fn key(&self) -> String {
        self.indicator.key()
    }
}

/// Deterministic priority order used by caps (and by output descriptors with their own entry
/// limit): higher confidence first, then further exploit stage, then honey-credential use, then
/// more sessions, then more recent last sighting, then canonical value.
pub fn priority_cmp(a: &FeedEntry, b: &FeedEntry) -> Ordering {
    b.confidence
        .cmp(&a.confidence)
        .then_with(|| b.max_stage.cmp(&a.max_stage))
        .then_with(|| b.honey_credential.cmp(&a.honey_credential))
        .then_with(|| b.session_count.cmp(&a.session_count))
        .then_with(|| b.last_seen.cmp(&a.last_seen))
        .then_with(|| a.indicator.canonical_cmp(&b.indicator))
}

/// The published set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledFeed {
    /// Feed identifier from the policy.
    pub feed_id: String,
    /// Feed name from the policy.
    pub name: String,
    /// Purpose from the policy.
    pub purpose: FeedPurpose,
    /// Compile time.
    pub generated_at: Timestamp,
    /// SHA-256 of the policy's JSON form, for the audit trail.
    pub policy_sha256: String,
    /// Entries in canonical order (kind, then value).
    pub entries: Vec<FeedEntry>,
}

impl CompiledFeed {
    /// Canonical JSON bytes. Byte-identical for identical compilations.
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Reads back [`CompiledFeed::to_json`] output (for diffing against the previous version).
    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    /// Entries of the given kinds, in canonical order.
    pub fn entries_of<'a>(
        &'a self,
        kinds: &'a [IndicatorKind],
    ) -> impl Iterator<Item = &'a FeedEntry> + 'a {
        self.entries
            .iter()
            .filter(move |e| kinds.contains(&e.indicator.kind()))
    }
}

/// Result of a compilation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileReport {
    /// The published set.
    pub feed: CompiledFeed,
    /// Every rejected candidate, by input index.
    pub rejected: Vec<Rejection>,
    /// Aggregations performed.
    pub aggregations: Vec<Aggregation>,
    /// Non-fatal adjustments (dropped tags, truncated references, shortened expiries).
    pub warnings: Vec<Warning>,
}

impl CompileReport {
    /// Rejection counts by reason code.
    pub fn rejection_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for r in &self.rejected {
            let c = m.entry(r.reason.code()).or_insert(0usize);
            *c = c.saturating_add(1);
        }
        m
    }

    /// The rejection of candidate `index`, if it was rejected.
    pub fn rejection_of(&self, index: usize) -> Option<&RejectionReason> {
        self.rejected
            .iter()
            .find(|r| r.index == index)
            .map(|r| &r.reason)
    }
}

/// An entry being built.
#[derive(Clone, Debug)]
struct Work {
    value: IndicatorValue,
    sources: Vec<usize>,
    confidence: u8,
    first_seen: Timestamp,
    last_seen: Timestamp,
    expires: Timestamp,
    class: SourceClass,
    max_stage: Option<ExploitStage>,
    honey: bool,
    tags: BTreeSet<String>,
    vulns: BTreeSet<String>,
    sessions: BTreeMap<String, Timestamp>,
    aggregated: usize,
}

impl Work {
    fn absorb(&mut self, other: Work) {
        self.sources.extend(other.sources);
        self.confidence = self.confidence.max(other.confidence);
        self.first_seen = self.first_seen.min(other.first_seen);
        self.last_seen = self.last_seen.max(other.last_seen);
        self.expires = self.expires.max(other.expires);
        self.class = self.class.max(other.class);
        self.max_stage = self.max_stage.max(other.max_stage);
        self.honey |= other.honey;
        self.tags.extend(other.tags);
        self.vulns.extend(other.vulns);
        for (id, at) in other.sessions {
            let slot = self.sessions.entry(id).or_insert(at);
            *slot = (*slot).max(at);
        }
        self.aggregated = self.aggregated.saturating_add(other.aggregated);
    }
}

/// Compiles candidates under one policy.
#[derive(Clone, Debug)]
pub struct FeedCompiler {
    policy: FeedPolicy,
    policy_sha256: String,
    protected: Vec<ProtectedRange>,
    protected_domains: Vec<(String, ProtectedCategory)>,
    allow_domains: Vec<(String, AllowCategory)>,
    public_suffixes: Option<Arc<PublicSuffixList>>,
    /// The policy's file, followed as it changes.
    suffix_file: Option<Arc<PublicSuffixFile>>,
}

impl FeedCompiler {
    /// Validates the policy and prepares the matchers.
    pub fn new(policy: FeedPolicy) -> Result<Self, PolicyError> {
        policy.validate()?;
        let mut protected = builtin_protected_ranges();
        protected.extend(policy.own_ranges.iter().map(|c| ProtectedRange {
            network: *c,
            category: ProtectedCategory::Operator,
        }));
        let mut protected_domains: Vec<(String, ProtectedCategory)> =
            BUILTIN_PROTECTED_DOMAIN_SUFFIXES
                .iter()
                .map(|s| ((*s).to_owned(), ProtectedCategory::Reserved))
                .collect();
        for d in &policy.own_domains {
            let c = canonical_domain(d, 1)
                .map_err(|_| PolicyError::Domain(crate::escape::visible(d, 80)))?;
            protected_domains.push((c, ProtectedCategory::Operator));
        }
        let mut allow_domains = Vec::new();
        for e in &policy.allow_list {
            if let AllowMatcher::Domain { value } = &e.matcher {
                let c = canonical_domain(value, 1)
                    .map_err(|_| PolicyError::Domain(crate::escape::visible(value, 80)))?;
                allow_domains.push((c, e.category));
            }
        }
        let suffix_file = match &policy.public_suffix {
            Some(p) => Some(Arc::new(PublicSuffixFile::open(p.clone())?)),
            None => None,
        };
        let public_suffixes = suffix_file.as_ref().map(|f| f.current());
        let mut c = Self {
            policy,
            policy_sha256: String::new(),
            protected,
            protected_domains,
            allow_domains,
            public_suffixes,
            suffix_file,
        };
        c.policy_sha256 = c.compute_policy_sha256(c.public_suffixes.as_deref());
        Ok(c)
    }

    /// The policy digest: the policy's JSON, plus the public-suffix list's digest when one is
    /// in use (so a feed records which list refused or let through its domains).
    fn compute_policy_sha256(&self, suffixes: Option<&PublicSuffixList>) -> String {
        let mut h = Sha256::new();
        h.update(serde_json::to_vec(&self.policy).unwrap_or_default());
        if let Some(l) = suffixes {
            h.update(b"|public-suffix-list:");
            h.update(l.sha256().as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// Uses `list` as the public-suffix list (instead of, or without, the policy's file): one
    /// list loaded once can be shared by many compilers.
    pub fn with_public_suffix_list(mut self, list: Arc<PublicSuffixList>) -> Self {
        self.suffix_file = None;
        self.policy_sha256 = self.compute_policy_sha256(Some(&list));
        self.public_suffixes = Some(list);
        self
    }

    /// Uses the list of `file` as it is at each compilation: one followed file can be shared
    /// by many compilers.
    pub fn with_public_suffix_file(mut self, file: Arc<PublicSuffixFile>) -> Self {
        let list = file.current();
        self.policy_sha256 = self.compute_policy_sha256(Some(&list));
        self.public_suffixes = Some(list);
        self.suffix_file = Some(file);
        self
    }

    /// The public-suffix list in use, if any, as it was when the compiler was built. With a
    /// followed file, [`FeedCompiler::public_suffix_file`] has the current one.
    pub fn public_suffix_list(&self) -> Option<&Arc<PublicSuffixList>> {
        self.public_suffixes.as_ref()
    }

    /// The followed public-suffix file, if any.
    pub fn public_suffix_file(&self) -> Option<&Arc<PublicSuffixFile>> {
        self.suffix_file.as_ref()
    }

    /// The policy.
    pub fn policy(&self) -> &FeedPolicy {
        &self.policy
    }

    /// Compiles with the compile time taken from `env`.
    pub fn compile(&self, candidates: &[IndicatorCandidate], env: &dyn Env) -> CompileReport {
        self.compile_at(candidates, Timestamp::now(env))
    }

    /// Compiles at an explicit compile time.
    pub fn compile_at(&self, candidates: &[IndicatorCandidate], now: Timestamp) -> CompileReport {
        let mut rejected = Vec::new();
        let mut warnings = Vec::new();
        let mut works: BTreeMap<String, Work> = BTreeMap::new();
        let max_candidates = self.policy.limits.max_candidates;
        // One list for the whole compilation, whatever happens to its file meanwhile.
        let suffixes = match &self.suffix_file {
            Some(file) => Some(file.current()),
            None => self.public_suffixes.clone(),
        };
        let suffixes = suffixes.as_deref();

        for (index, cand) in candidates.iter().enumerate() {
            if index >= max_candidates {
                rejected.push(Rejection {
                    index,
                    key: None,
                    reason: RejectionReason::InputLimit {
                        max: max_candidates,
                    },
                });
                continue;
            }
            match self.check(index, cand, now, suffixes, &mut warnings) {
                Ok(work) => {
                    let key = work.value.key();
                    match works.get_mut(&key) {
                        Some(existing) => existing.absorb(work),
                        None => {
                            works.insert(key, work);
                        }
                    }
                }
                Err((key, reason)) => rejected.push(Rejection { index, key, reason }),
            }
        }

        let aggregations = self.aggregate(&mut works);

        // Clamp expiries to the policy's lifetime.
        let horizon = now.saturating_add(Duration::from_secs(self.policy.max_ttl_secs));
        let mut entries = Vec::with_capacity(works.len());
        for (key, work) in works {
            let mut work = work;
            if work.expires > horizon {
                warnings.push(Warning {
                    index: None,
                    key: key.clone(),
                    detail: format!("expiry shortened to {}", horizon.to_rfc3339()),
                });
                work.expires = horizon;
            }
            if work.expires <= work.first_seen {
                for &index in &work.sources {
                    rejected.push(Rejection {
                        index,
                        key: Some(key.clone()),
                        reason: RejectionReason::InvalidTimes {
                            detail: "expiry not after first sighting".into(),
                        },
                    });
                }
                continue;
            }
            let sources = work.sources.clone();
            entries.push((self.finish(work, &key, &mut warnings), sources));
        }

        // Caps, in priority order.
        entries.sort_by(|a, b| priority_cmp(&a.0, &b.0));
        let mut per_kind: BTreeMap<IndicatorKind, usize> = BTreeMap::new();
        let mut kept = Vec::with_capacity(entries.len());
        for (entry, sources) in entries {
            let kind = entry.indicator.kind();
            let count = per_kind.entry(kind).or_insert(0);
            if let Some(&limit) = self.policy.max_entries_per_kind.get(&kind)
                && *count >= limit
            {
                let key = entry.key();
                for index in sources {
                    rejected.push(Rejection {
                        index,
                        key: Some(key.clone()),
                        reason: RejectionReason::CapExceeded {
                            cap: CapScope::Kind(kind),
                            limit,
                        },
                    });
                }
                continue;
            }
            if let Some(limit) = self.policy.max_entries
                && kept.len() >= limit
            {
                let key = entry.key();
                for index in sources {
                    rejected.push(Rejection {
                        index,
                        key: Some(key.clone()),
                        reason: RejectionReason::CapExceeded {
                            cap: CapScope::Feed,
                            limit,
                        },
                    });
                }
                continue;
            }
            *count = count.saturating_add(1);
            kept.push(entry);
        }
        kept.sort_by(|a, b| a.indicator.canonical_cmp(&b.indicator));
        rejected.sort_by_key(|r| r.index);

        CompileReport {
            feed: CompiledFeed {
                feed_id: self.policy.feed_id.clone(),
                name: self.policy.name.clone(),
                purpose: self.policy.purpose,
                generated_at: now,
                policy_sha256: match &self.suffix_file {
                    Some(_) => self.compute_policy_sha256(suffixes),
                    None => self.policy_sha256.clone(),
                },
                entries: kept,
            },
            rejected,
            aggregations,
            warnings,
        }
    }

    /// Validates one candidate. On rejection returns the canonical key when known.
    fn check(
        &self,
        index: usize,
        cand: &IndicatorCandidate,
        now: Timestamp,
        suffixes: Option<&PublicSuffixList>,
        warnings: &mut Vec<Warning>,
    ) -> Result<Work, (Option<String>, RejectionReason)> {
        let p = &self.policy;
        let opts = CanonOptions {
            url_schemes: &p.url_schemes,
            min_domain_labels: p.min_domain_labels,
            limits: &p.limits,
        };
        let value = cand
            .indicator
            .canonicalize(&opts)
            .map_err(|error| (None, RejectionReason::InvalidValue { error }))?;
        let key = value.key();
        let fail = |reason| (Some(key.clone()), reason);

        if let Some(reason) = self.protection(&value) {
            return Err(fail(reason));
        }
        if let (Some(list), IndicatorValue::Domain { value: d }) = (suffixes, &value)
            && list.is_public_suffix(d)
        {
            return Err(fail(RejectionReason::PublicSuffix { suffix: d.clone() }));
        }
        let kind = value.kind();
        if !p.kinds.contains(&kind) {
            return Err(fail(RejectionReason::KindNotAccepted { kind }));
        }
        if cand.evidence.is_empty() {
            return Err(fail(RejectionReason::NoJustification));
        }
        let skew = Duration::from_secs(p.limits.max_clock_skew_secs);
        let latest_valid = now.saturating_add(skew);
        for ev in &cand.evidence {
            if !valid_ref_id(&ev.session_id, p.limits.max_session_id_len) {
                return Err(fail(RejectionReason::InvalidEvidence {
                    detail: "malformed session identifier".into(),
                }));
            }
            if ev.observed_at > latest_valid {
                return Err(fail(RejectionReason::InvalidEvidence {
                    detail: "session observed in the future".into(),
                }));
            }
        }
        if p.excludes_class(cand.source_class) {
            return Err(fail(RejectionReason::SourceClassExcluded {
                class: cand.source_class,
            }));
        }
        if cand.confidence > 100 {
            return Err(fail(RejectionReason::InvalidValue {
                error: InvalidValue::Confidence(cand.confidence),
            }));
        }
        if cand.confidence < p.min_confidence {
            return Err(fail(RejectionReason::BelowConfidence {
                confidence: cand.confidence,
                minimum: p.min_confidence,
            }));
        }
        if cand.first_seen > cand.last_seen {
            return Err(fail(RejectionReason::InvalidTimes {
                detail: "first sighting after last sighting".into(),
            }));
        }
        if cand.last_seen > latest_valid {
            return Err(fail(RejectionReason::InvalidTimes {
                detail: "last sighting in the future".into(),
            }));
        }
        let Some(expires) = cand.expires else {
            return Err(fail(RejectionReason::MissingExpiry));
        };
        if expires <= now {
            return Err(fail(RejectionReason::Expired { expires }));
        }
        if let IndicatorValue::Network { value: net } = &value {
            let n = net.net();
            let minimum = match n {
                ipnet::IpNet::V4(_) => p.min_prefix_v4,
                ipnet::IpNet::V6(_) => p.min_prefix_v6,
            };
            if n.prefix_len() < minimum {
                return Err(fail(RejectionReason::NetworkTooBroad {
                    prefix: n.prefix_len(),
                    minimum,
                }));
            }
        }
        let max_stage = cand.evidence.iter().filter_map(|e| e.stage).max();
        let honey = cand.evidence.iter().any(|e| e.honey_credential);
        if p.purpose == FeedPurpose::Blocking {
            let stage_ok = max_stage.is_some_and(|s| s >= p.min_blocking_stage);
            let honey_ok = p.honey_credential_qualifies && honey;
            if !stage_ok && !honey_ok {
                return Err(fail(RejectionReason::InsufficientEvidence {
                    max_stage,
                    honey_credential: honey,
                }));
            }
        }

        let mut tags = BTreeSet::new();
        let mut dropped = 0usize;
        for t in &cand.tags {
            if valid_tag(t, p.limits.max_tag_len) {
                tags.insert(t.clone());
            } else {
                dropped = dropped.saturating_add(1);
            }
        }
        if dropped > 0 {
            warnings.push(Warning {
                index: Some(index),
                key: key.clone(),
                detail: format!("{dropped} malformed tag(s) dropped"),
            });
        }
        let mut vulns = BTreeSet::new();
        for v in cand.evidence.iter().flat_map(|e| e.vulns.iter()) {
            if valid_vuln_id(v) {
                vulns.insert(v.to_ascii_uppercase());
            }
        }
        let mut sessions = BTreeMap::new();
        for ev in &cand.evidence {
            let slot = sessions
                .entry(ev.session_id.clone())
                .or_insert(ev.observed_at);
            *slot = (*slot).max(ev.observed_at);
        }
        Ok(Work {
            value,
            sources: vec![index],
            confidence: cand.confidence,
            first_seen: cand.first_seen,
            last_seen: cand.last_seen,
            expires,
            class: cand.source_class,
            max_stage,
            honey,
            tags,
            vulns,
            sessions,
            aggregated: 0,
        })
    }

    /// Protected ranges and names first, then the allow-list.
    fn protection(&self, value: &IndicatorValue) -> Option<RejectionReason> {
        match value {
            IndicatorValue::Address { value } => self.protect_net(&Cidr::host(*value)),
            IndicatorValue::Network { value } => self.protect_net(value),
            IndicatorValue::Url { .. } => match value.url_host()? {
                UrlHost::Address(a) => self.protect_net(&Cidr::host(a)),
                UrlHost::Domain(d) => self.protect_domain(&d),
            },
            IndicatorValue::Domain { value } => self.protect_domain(value),
            IndicatorValue::FileHash { algorithm, value } => {
                if EMPTY_INPUT_DIGESTS.contains(&value.as_str()) {
                    return Some(RejectionReason::Protected {
                        category: ProtectedCategory::Reserved,
                        matched: "digest of empty input".into(),
                    });
                }
                self.policy
                    .allow_list
                    .iter()
                    .find_map(|e| match &e.matcher {
                        AllowMatcher::Hash {
                            algorithm: a,
                            value: v,
                        } if a == algorithm && v.eq_ignore_ascii_case(value) => {
                            Some(RejectionReason::AllowListed {
                                category: e.category,
                                matched: format!("{}:{}", a.as_str(), v.to_ascii_lowercase()),
                            })
                        }
                        _ => None,
                    })
            }
            IndicatorValue::ClientFingerprint { method, value } => self
                .policy
                .allow_list
                .iter()
                .find_map(|e| match &e.matcher {
                    AllowMatcher::Fingerprint {
                        method: m,
                        value: v,
                    } if m.eq_ignore_ascii_case(method) && v == value => {
                        Some(RejectionReason::AllowListed {
                            category: e.category,
                            matched: format!("{}:{v}", m.to_ascii_lowercase()),
                        })
                    }
                    _ => None,
                }),
        }
    }

    fn protect_net(&self, net: &Cidr) -> Option<RejectionReason> {
        if let Some(r) = self.protected.iter().find(|r| r.network.overlaps(net)) {
            return Some(RejectionReason::Protected {
                category: r.category,
                matched: r.network.to_string(),
            });
        }
        self.policy
            .allow_list
            .iter()
            .find_map(|e| match &e.matcher {
                AllowMatcher::Network { value } if value.overlaps(net) => {
                    Some(RejectionReason::AllowListed {
                        category: e.category,
                        matched: value.to_string(),
                    })
                }
                _ => None,
            })
    }

    fn protect_domain(&self, domain: &str) -> Option<RejectionReason> {
        // A protected name, or a parent of one (blocking the parent blocks the name).
        if let Some((s, cat)) = self
            .protected_domains
            .iter()
            .find(|(s, _)| domain_matches_suffix(domain, s) || domain_matches_suffix(s, domain))
        {
            return Some(RejectionReason::Protected {
                category: *cat,
                matched: s.clone(),
            });
        }
        self.allow_domains
            .iter()
            .find(|(s, _)| domain_matches_suffix(domain, s) || domain_matches_suffix(s, domain))
            .map(|(s, cat)| RejectionReason::AllowListed {
                category: *cat,
                matched: s.clone(),
            })
    }

    /// Replaces groups of addresses by their enclosing network when the policy allows it.
    fn aggregate(&self, works: &mut BTreeMap<String, Work>) -> Vec<Aggregation> {
        let Some(agg) = &self.policy.aggregation else {
            return Vec::new();
        };
        let mut groups: BTreeMap<Cidr, Vec<(IpAddr, String)>> = BTreeMap::new();
        for (key, w) in works.iter() {
            if let IndicatorValue::Address { value } = &w.value {
                let prefix = match value {
                    IpAddr::V4(_) => agg.ipv4_prefix,
                    IpAddr::V6(_) => agg.ipv6_prefix,
                };
                if let Some(net) = enclosing_net(*value, prefix) {
                    groups
                        .entry(Cidr::new(net))
                        .or_default()
                        .push((*value, key.clone()));
                }
            }
        }
        let mut out = Vec::new();
        for (net, members) in groups {
            if members.len() < agg.min_addresses {
                continue;
            }
            // Never across a protected range or an allow-listed network.
            if self.protect_net(&net).is_some() {
                continue;
            }
            let mut merged: Option<Work> = None;
            let mut addrs = Vec::with_capacity(members.len());
            for (addr, key) in members {
                if let Some(w) = works.remove(&key) {
                    addrs.push(addr);
                    let mut w = w;
                    w.aggregated = 1;
                    match merged.as_mut() {
                        None => merged = Some(w),
                        Some(m) => {
                            // An aggregate carries the weakest member's confidence.
                            let conf = m.confidence.min(w.confidence);
                            m.absorb(w);
                            m.confidence = conf;
                        }
                    }
                }
            }
            let Some(mut m) = merged else { continue };
            m.value = IndicatorValue::Network { value: net };
            let key = m.value.key();
            match works.get_mut(&key) {
                Some(existing) => existing.absorb(m),
                None => {
                    works.insert(key, m);
                }
            }
            addrs.sort_by_key(|a| crate::net::addr_sort_key(*a));
            out.push(Aggregation {
                network: net,
                members: addrs,
            });
        }
        out
    }

    fn finish(&self, w: Work, key: &str, warnings: &mut Vec<Warning>) -> FeedEntry {
        let limits = &self.policy.limits;
        let session_count = w.sessions.len();
        let mut sessions: Vec<(String, Timestamp)> = w.sessions.into_iter().collect();
        sessions.sort_by_key(|(id, at)| (Reverse(*at), id.clone()));
        if sessions.len() > limits.max_session_refs {
            warnings.push(Warning {
                index: None,
                key: key.to_owned(),
                detail: format!(
                    "{} session references kept of {session_count}",
                    limits.max_session_refs
                ),
            });
            sessions.truncate(limits.max_session_refs);
        }
        let mut sessions: Vec<String> = sessions.into_iter().map(|(id, _)| id).collect();
        sessions.sort();
        let tags: BTreeSet<String> = w.tags.into_iter().take(limits.max_tags).collect();
        let vulns: BTreeSet<String> = w.vulns.into_iter().take(limits.max_vulns).collect();
        FeedEntry {
            indicator: w.value,
            confidence: w.confidence,
            first_seen: w.first_seen,
            last_seen: w.last_seen,
            expires: w.expires,
            source_class: w.class,
            max_stage: w.max_stage,
            honey_credential: w.honey,
            tags,
            vulns,
            sessions,
            session_count,
            aggregated_addresses: w.aggregated,
        }
    }
}
