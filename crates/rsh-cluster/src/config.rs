//! Versioned, serde-deserialisable configuration: one rule per evidence kind, clustering
//! thresholds, campaign windows and explicit limits.
//!
//! The default numbers are **initial calibration assumptions**, not values measured on real
//! attacker populations. The synthetic benchmark (`tests/benchmark.rs`) keeps them honest
//! against regressions; real calibration needs labelled production data.

use serde::{Deserialize, Serialize};

use crate::behaviour::SketchParams;
use crate::evidence::EvidenceKind;

/// Configuration schema understood by this crate.
pub const CONFIG_SCHEMA: u32 = 1;

/// Why a configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// A value is out of range or inconsistent with another.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Population-frequency discount: full weight while at most `full_until` sources carry a
/// value, nothing from `zero_at` sources on, and a logarithmic slope in between:
/// `1 - ln(df / full_until) / ln(zero_at / full_until)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PopulationDiscount {
    /// Largest population that still gets full weight (at least 1).
    pub full_until: u32,
    /// Population from which the value carries no weight.
    pub zero_at: u32,
}

impl PopulationDiscount {
    /// Weight factor for a value carried by `df` sources, 0–1.
    pub fn factor(&self, df: u32) -> f64 {
        let full = self.full_until.max(1);
        if df <= full {
            return 1.0;
        }
        if df >= self.zero_at || self.zero_at <= full {
            return 0.0;
        }
        let num = (f64::from(df) / f64::from(full)).ln();
        let den = (f64::from(self.zero_at) / f64::from(full)).ln();
        if den <= 0.0 {
            return 0.0;
        }
        (1.0 - num / den).clamp(0.0, 1.0)
    }

    /// Whether the factor changes when the population moves from `df - 1` to `df`.
    pub(crate) fn changes_at(&self, df: u32) -> bool {
        df > self.full_until.max(1) && df <= self.zero_at
    }

    fn validate(&self, name: &str) -> Result<(), ConfigError> {
        if self.full_until == 0 || self.zero_at <= self.full_until {
            return Err(ConfigError::Invalid(format!(
                "{name}: need 1 <= full_until < zero_at"
            )));
        }
        Ok(())
    }
}

/// Strength of one evidence kind and its population discount.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindRule {
    /// Link strength from one shared value at full weight, 0–1.
    pub strength: f64,
    /// Discount by the number of sources carrying the value.
    pub discount: PopulationDiscount,
}

impl KindRule {
    const fn new(strength: f64, full_until: u32, zero_at: u32) -> Self {
        Self {
            strength,
            discount: PopulationDiscount {
                full_until,
                zero_at,
            },
        }
    }

    fn validate(&self, name: &str) -> Result<(), ConfigError> {
        unit_open(self.strength, name)?;
        self.discount.validate(name)
    }
}

fn unit_open(x: f64, name: &str) -> Result<(), ConfigError> {
    if x.is_finite() && (0.0..1.0).contains(&x) {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!("{name}: must be in [0, 1)")))
    }
}

fn unit_closed(x: f64, name: &str) -> Result<(), ConfigError> {
    if x.is_finite() && (0.0..=1.0).contains(&x) {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!("{name}: must be in [0, 1]")))
    }
}

/// Honeytoken reuse: a secret handed to one source and used by another.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HoneytokenRule {
    /// Strength when a token issued to one source is used by another.
    pub reuse_strength: f64,
    /// Strength when two sources used the same token and neither was seen receiving it.
    pub co_use_strength: f64,
    /// Discount by the number of sources that used the token (a token leaked publicly).
    pub users: PopulationDiscount,
    /// Discount by the number of sources the token was issued to (a token on a page anyone
    /// can read does not identify who read it).
    pub issuers: PopulationDiscount,
}

impl Default for HoneytokenRule {
    fn default() -> Self {
        Self {
            reuse_strength: 0.99,
            co_use_strength: 0.85,
            users: PopulationDiscount {
                full_until: 8,
                zero_at: 200,
            },
            issuers: PopulationDiscount {
                full_until: 1,
                zero_at: 10,
            },
        }
    }
}

/// Shared artifacts.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ArtifactRule {
    /// Same payload hash.
    pub payload_hash: KindRule,
    /// Same webshell secret (keyed hash).
    pub webshell_secret: KindRule,
    /// Same callback address.
    pub callback_address: KindRule,
    /// Same callback domain.
    pub callback_domain: KindRule,
    /// Same dropped file name (weak: names are easy to share by accident).
    pub dropped_file_name: KindRule,
    /// Cap of the combined artifact class.
    pub class_cap: f64,
}

impl Default for ArtifactRule {
    fn default() -> Self {
        Self {
            payload_hash: KindRule::new(0.9, 20, 500),
            webshell_secret: KindRule::new(0.95, 20, 500),
            callback_address: KindRule::new(0.85, 20, 500),
            callback_domain: KindRule::new(0.85, 20, 500),
            dropped_file_name: KindRule::new(0.45, 5, 100),
            class_cap: 0.97,
        }
    }
}

/// Client fingerprints: weighted by rarity, meaningful only in combination.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FingerprintRule {
    /// TLS client hello.
    pub tls: KindRule,
    /// SSH client.
    pub ssh: KindRule,
    /// HTTP/2 client.
    pub http2: KindRule,
    /// HTTP header order.
    pub header_order: KindRule,
    /// TCP client.
    pub tcp: KindRule,
    /// Tool identity.
    pub tool: KindRule,
    /// Rarity weight (population discount times prior factor) below which a fingerprint is
    /// common and contributes nothing.
    pub min_weight: f64,
    /// Distinct fingerprint kinds needed before fingerprints alone may join two sources.
    pub min_kinds_for_standalone: u32,
    /// Cap of the class when fewer kinds match (kept below the join threshold).
    pub single_kind_cap: f64,
    /// Cap of the class.
    pub class_cap: f64,
    /// External frequency at or above which a fingerprint counts as common. The prior
    /// factor is `1 - prior_frequency / prior_common_frequency`, clamped to 0–1.
    pub prior_common_frequency: f64,
}

impl Default for FingerprintRule {
    fn default() -> Self {
        Self {
            tls: KindRule::new(0.6, 10, 200),
            ssh: KindRule::new(0.6, 10, 200),
            http2: KindRule::new(0.55, 10, 200),
            header_order: KindRule::new(0.5, 10, 200),
            tcp: KindRule::new(0.4, 10, 200),
            tool: KindRule::new(0.5, 5, 100),
            min_weight: 0.2,
            min_kinds_for_standalone: 2,
            single_kind_cap: 0.3,
            class_cap: 0.9,
            prior_common_frequency: 0.01,
        }
    }
}

/// Behaviour: sequence-sketch similarity and timing shape.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BehaviourRule {
    /// Strength at similarity 1 with identical timing.
    pub strength: f64,
    /// Similarity below which behaviour contributes nothing.
    pub similarity_threshold: f64,
    /// Share of the strength that depends on timing. Without timing on both sides, half of
    /// it is withheld.
    pub timing_weight: f64,
    /// Discount by the population of the rarest shared sketch band.
    pub discount: PopulationDiscount,
    /// Cap of the class.
    pub class_cap: f64,
    /// MinHash signature length.
    pub num_hashes: u16,
    /// Number of locality-sensitive bands (divides `num_hashes`).
    pub bands: u16,
    /// Shingle length.
    pub shingle: u8,
    /// Longest sequence considered.
    pub max_sequence_len: u32,
    /// Shortest sequence worth sketching.
    pub min_sequence_len: u32,
    /// Fewest inter-arrival samples for a timing shape.
    pub min_timing_samples: u32,
}

impl Default for BehaviourRule {
    fn default() -> Self {
        Self {
            strength: 0.7,
            similarity_threshold: 0.6,
            timing_weight: 0.3,
            discount: PopulationDiscount {
                full_until: 10,
                zero_at: 150,
            },
            class_cap: 0.75,
            num_hashes: 32,
            bands: 8,
            shingle: 2,
            max_sequence_len: 512,
            min_sequence_len: 3,
            min_timing_samples: 3,
        }
    }
}

impl BehaviourRule {
    /// Sketch parameters derived from this rule.
    pub fn sketch_params(&self) -> SketchParams {
        SketchParams {
            num_hashes: self.num_hashes,
            shingle: self.shingle,
            max_sequence_len: self.max_sequence_len,
            min_sequence_len: self.min_sequence_len,
            min_timing_samples: self.min_timing_samples,
        }
    }
}

/// Infrastructure: the weakest evidence, never sufficient alone.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct InfrastructureRule {
    /// Same address.
    pub address: KindRule,
    /// Same network prefix.
    pub network: KindRule,
    /// Same autonomous system.
    pub autonomous_system: KindRule,
    /// Same hosting class.
    pub hosting_class: KindRule,
    /// Cap of the class; must stay below the join threshold.
    pub class_cap: f64,
}

impl Default for InfrastructureRule {
    fn default() -> Self {
        Self {
            address: KindRule::new(0.3, 2, 16),
            network: KindRule::new(0.2, 4, 64),
            autonomous_system: KindRule::new(0.08, 10, 200),
            hosting_class: KindRule::new(0.03, 2, 20),
            class_cap: 0.3,
        }
    }
}

/// Clustering thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ClusteringRule {
    /// Links below this strength never join sources.
    pub join_threshold: f64,
    /// Links at or above this strength are transitive (near-certain).
    pub transitive_threshold: f64,
    /// Minimum average linkage between two groups before they merge (anti-chaining).
    pub cohesion_threshold: f64,
    /// Links weaker than this are not stored.
    pub store_threshold: f64,
    /// Size from which automatic growth stops and the actor needs an analyst's review.
    pub max_sources_before_review: u32,
}

impl Default for ClusteringRule {
    fn default() -> Self {
        Self {
            join_threshold: 0.5,
            transitive_threshold: 0.9,
            cohesion_threshold: 0.45,
            store_threshold: 0.05,
            max_sources_before_review: 500,
        }
    }
}

/// Campaign grouping.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CampaignRule {
    /// A gap longer than this ends continuity; activity after it is a resumption.
    pub quiet_gap_secs: u64,
    /// Beyond this gap a matching activity starts a new campaign instead of resuming.
    pub resume_horizon_secs: u64,
    /// Tools too common to tie activity together (lower case).
    pub common_tools: Vec<String>,
    /// A tool carried by more sources than this does not tie activity together.
    pub max_tool_sources: u32,
    /// Participants tracked per campaign.
    pub max_participants: u32,
    /// Campaigns kept (the oldest ended ones are forgotten first).
    pub max_campaigns: u32,
    /// Themes, targets, techniques and tools kept per campaign (each).
    pub max_entries: u32,
    /// The same, kept per participant, so that a campaign can be taken apart again.
    pub max_participant_entries: u32,
    /// Most campaigns one activity joins. Beyond its best match, an activity joins another
    /// candidate campaign only with at least `extra_join_min_evidence` kinds of same-hands
    /// evidence. 1 keeps an activity in one campaign.
    pub max_campaigns_per_activity: u32,
    /// Kinds of same-hands evidence (the source already takes part, a shared artifact, an
    /// identifying tool, the source's actor already takes part) needed to join a campaign
    /// besides the best match.
    pub extra_join_min_evidence: u32,
    /// Two campaigns merge when they share a theme, their activity periods are within
    /// `quiet_gap_secs` of each other, and they have at least this many kinds of evidence in
    /// common (a shared artifact, a shared actor, a shared identifying tool). 0 disables
    /// merging.
    pub merge_min_evidence: u32,
    /// Campaign pairs compared per `tick`.
    pub max_merge_checks: u32,
}

impl Default for CampaignRule {
    fn default() -> Self {
        Self {
            quiet_gap_secs: 7 * 86_400,
            resume_horizon_secs: 180 * 86_400,
            common_tools: Vec::new(),
            max_tool_sources: 50,
            max_participants: 1000,
            max_campaigns: 10_000,
            max_entries: 256,
            max_participant_entries: 16,
            max_campaigns_per_activity: 3,
            extra_join_min_evidence: 2,
            merge_min_evidence: 2,
            max_merge_checks: 10_000,
        }
    }
}

/// Explicit resource limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Items read from one observation; the rest are dropped and counted.
    pub max_items_per_observation: u32,
    /// Longest value accepted, in bytes.
    pub max_value_len: u32,
    /// Characters of a value kept for display.
    pub max_display_len: u32,
    /// Distinct values held per source, evidence entries and behaviour sketches together.
    /// When full, the least recently seen weak value (infrastructure, fingerprint or
    /// behaviour) is forgotten first, then the least recently seen value no other source
    /// holds; a source holding only strong, shared values refuses new ones.
    pub max_evidence_per_source: u32,
    /// Behaviour sketches held per source (the oldest is replaced); they also count toward
    /// `max_evidence_per_source`.
    pub max_sketches_per_source: u32,
    /// Links stored per source.
    pub max_links_per_source: u32,
    /// Evidence pairs stored per link.
    pub max_contributions_per_link: u32,
    /// Candidate sources evaluated per observation.
    pub max_candidates_per_observation: u32,
    /// Distinct values in the index.
    pub max_indexed_values: u32,
    /// Hard cap on the posting list of one value.
    pub max_postings_per_value: u32,
    /// Largest region re-clustered while ingesting; larger ones are deferred to `settle`.
    pub max_component_sources: u32,
    /// Sources tracked.
    pub max_sources: u32,
    /// Strings kept per activity field and per source field.
    pub max_activity_strings: u32,
    /// Longest activity string, in bytes.
    pub max_string_len: u32,
    /// Credential digests kept per source.
    pub max_credentials_per_source: u32,
    /// Weak evidence (infrastructure, fingerprints, behaviour) older than this is evicted
    /// by `maintain`.
    pub weak_evidence_ttl_secs: u64,
    /// Analyst operations kept.
    pub max_ops: u32,
    /// Retired actors kept for lineage and revival.
    pub max_retired_actors: u32,
    /// Lineage records kept.
    pub max_lineage_records: u32,
    /// Notes per actor.
    pub max_notes_per_actor: u32,
    /// Sources not seen for this long are forgotten by `expire`, and actors left without
    /// sources are retired. Sources named by an analyst operation in force are kept. 0
    /// disables expiry.
    pub source_ttl_secs: u64,
    /// Sources forgotten per `expire` call (the least recently seen first).
    pub max_expired_per_call: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_items_per_observation: 256,
            max_value_len: 1 << 20,
            max_display_len: 96,
            max_evidence_per_source: 512,
            max_sketches_per_source: 8,
            max_links_per_source: 128,
            max_contributions_per_link: 64,
            max_candidates_per_observation: 4096,
            max_indexed_values: 2_000_000,
            max_postings_per_value: 1000,
            max_component_sources: 5000,
            max_sources: 5_000_000,
            max_activity_strings: 64,
            max_string_len: 256,
            max_credentials_per_source: 4096,
            weak_evidence_ttl_secs: 30 * 86_400,
            max_ops: 100_000,
            max_retired_actors: 100_000,
            max_lineage_records: 100_000,
            max_notes_per_actor: 64,
            source_ttl_secs: 180 * 86_400,
            max_expired_per_call: 10_000,
        }
    }
}

/// Count-Min sketch shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FrequencySketchConfig {
    /// Counters per row. Size it to at least ten times the number of distinct
    /// (source, value) pairs expected in the retention window.
    pub width: u32,
    /// Rows.
    pub depth: u8,
}

impl Default for FrequencySketchConfig {
    fn default() -> Self {
        Self {
            width: 1 << 16,
            depth: 4,
        }
    }
}

/// Identifier prefixes and event options.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OutputConfig {
    /// Emit `actor_created` for single-source actors (noisy with many scanners).
    pub singleton_actor_events: bool,
    /// Actor identifier prefix.
    pub actor_prefix: String,
    /// Campaign identifier prefix.
    pub campaign_prefix: String,
    /// Operation identifier prefix.
    pub op_prefix: String,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            singleton_actor_events: true,
            actor_prefix: "act_".into(),
            campaign_prefix: "cmp_".into(),
            op_prefix: "op_".into(),
        }
    }
}

/// The whole configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ClusterConfig {
    /// Must equal [`CONFIG_SCHEMA`].
    pub schema: u32,
    /// Operator label of this calibration, recorded in explanations.
    pub revision: String,
    /// Honeytoken rule.
    pub honeytoken: HoneytokenRule,
    /// Artifact rules.
    pub artifact: ArtifactRule,
    /// Fingerprint rules.
    pub fingerprint: FingerprintRule,
    /// Behaviour rule.
    pub behaviour: BehaviourRule,
    /// Infrastructure rules.
    pub infrastructure: InfrastructureRule,
    /// Clustering thresholds.
    pub clustering: ClusteringRule,
    /// Campaign grouping.
    pub campaign: CampaignRule,
    /// Limits.
    pub limits: Limits,
    /// Frequency sketch shape.
    pub sketch: FrequencySketchConfig,
    /// Identifiers and events.
    pub output: OutputConfig,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            schema: CONFIG_SCHEMA,
            revision: "default-2026-12".into(),
            honeytoken: HoneytokenRule::default(),
            artifact: ArtifactRule::default(),
            fingerprint: FingerprintRule::default(),
            behaviour: BehaviourRule::default(),
            infrastructure: InfrastructureRule::default(),
            clustering: ClusteringRule::default(),
            campaign: CampaignRule::default(),
            limits: Limits::default(),
            sketch: FrequencySketchConfig::default(),
            output: OutputConfig::default(),
        }
    }
}

impl ClusterConfig {
    /// The rule for a value-matched kind (artifacts, fingerprints, infrastructure).
    pub fn kind_rule(&self, kind: EvidenceKind) -> Option<&KindRule> {
        use EvidenceKind::*;
        Some(match kind {
            PayloadHash => &self.artifact.payload_hash,
            WebshellSecret => &self.artifact.webshell_secret,
            CallbackAddress => &self.artifact.callback_address,
            CallbackDomain => &self.artifact.callback_domain,
            DroppedFileName => &self.artifact.dropped_file_name,
            TlsClient => &self.fingerprint.tls,
            SshClient => &self.fingerprint.ssh,
            Http2Client => &self.fingerprint.http2,
            HttpHeaderOrder => &self.fingerprint.header_order,
            TcpClient => &self.fingerprint.tcp,
            ToolIdentity => &self.fingerprint.tool,
            Address => &self.infrastructure.address,
            Network => &self.infrastructure.network,
            AutonomousSystem => &self.infrastructure.autonomous_system,
            HostingClass => &self.infrastructure.hosting_class,
            HoneytokenIssued | HoneytokenUsed | Behaviour | BehaviourBand | BehaviourHash => {
                return None;
            }
        })
    }

    /// The population discount that applies to values of `kind`.
    pub fn discount_for(&self, kind: EvidenceKind) -> PopulationDiscount {
        match kind {
            EvidenceKind::HoneytokenUsed => self.honeytoken.users,
            EvidenceKind::HoneytokenIssued => self.honeytoken.issuers,
            EvidenceKind::Behaviour | EvidenceKind::BehaviourBand | EvidenceKind::BehaviourHash => {
                self.behaviour.discount
            }
            other => self
                .kind_rule(other)
                .map(|r| r.discount)
                .unwrap_or(PopulationDiscount {
                    full_until: 1,
                    zero_at: 2,
                }),
        }
    }

    /// Length of the posting list kept for values of `kind`: past the point where the
    /// value carries no weight, knowing who carries it is useless.
    pub(crate) fn posting_cap(&self, kind: EvidenceKind) -> u32 {
        self.discount_for(kind)
            .zero_at
            .min(self.limits.max_postings_per_value)
    }

    /// Checks ranges and the invariants the clustering relies on (infrastructure and a
    /// single fingerprint kind can never reach the join threshold).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema != CONFIG_SCHEMA {
            return Err(ConfigError::Invalid(format!(
                "schema {} is not supported (expected {CONFIG_SCHEMA})",
                self.schema
            )));
        }
        if self.revision.len() > 128 {
            return Err(ConfigError::Invalid("revision: at most 128 bytes".into()));
        }
        let h = &self.honeytoken;
        unit_open(h.reuse_strength, "honeytoken.reuse_strength")?;
        unit_open(h.co_use_strength, "honeytoken.co_use_strength")?;
        h.users.validate("honeytoken.users")?;
        h.issuers.validate("honeytoken.issuers")?;
        let a = &self.artifact;
        a.payload_hash.validate("artifact.payload_hash")?;
        a.webshell_secret.validate("artifact.webshell_secret")?;
        a.callback_address.validate("artifact.callback_address")?;
        a.callback_domain.validate("artifact.callback_domain")?;
        a.dropped_file_name.validate("artifact.dropped_file_name")?;
        unit_closed(a.class_cap, "artifact.class_cap")?;
        let f = &self.fingerprint;
        f.tls.validate("fingerprint.tls")?;
        f.ssh.validate("fingerprint.ssh")?;
        f.http2.validate("fingerprint.http2")?;
        f.header_order.validate("fingerprint.header_order")?;
        f.tcp.validate("fingerprint.tcp")?;
        f.tool.validate("fingerprint.tool")?;
        unit_closed(f.min_weight, "fingerprint.min_weight")?;
        unit_closed(f.single_kind_cap, "fingerprint.single_kind_cap")?;
        unit_closed(f.class_cap, "fingerprint.class_cap")?;
        if !(f.prior_common_frequency.is_finite() && f.prior_common_frequency > 0.0) {
            return Err(ConfigError::Invalid(
                "fingerprint.prior_common_frequency: must be > 0".into(),
            ));
        }
        if f.min_kinds_for_standalone < 2 {
            return Err(ConfigError::Invalid(
                "fingerprint.min_kinds_for_standalone: fingerprints are only meaningful in combination (>= 2)".into(),
            ));
        }
        let b = &self.behaviour;
        unit_open(b.strength, "behaviour.strength")?;
        unit_closed(b.similarity_threshold, "behaviour.similarity_threshold")?;
        if b.similarity_threshold <= 0.0 {
            return Err(ConfigError::Invalid(
                "behaviour.similarity_threshold: must be > 0".into(),
            ));
        }
        unit_closed(b.timing_weight, "behaviour.timing_weight")?;
        unit_closed(b.class_cap, "behaviour.class_cap")?;
        b.discount.validate("behaviour.discount")?;
        if b.num_hashes == 0
            || b.num_hashes > 1024
            || b.bands == 0
            || !b.num_hashes.is_multiple_of(b.bands)
        {
            return Err(ConfigError::Invalid(
                "behaviour: need 1 <= num_hashes <= 1024 and bands dividing num_hashes".into(),
            ));
        }
        if b.shingle == 0 || b.max_sequence_len == 0 || b.max_sequence_len > 1 << 16 {
            return Err(ConfigError::Invalid(
                "behaviour: shingle >= 1 and 1 <= max_sequence_len <= 65536".into(),
            ));
        }
        let i = &self.infrastructure;
        i.address.validate("infrastructure.address")?;
        i.network.validate("infrastructure.network")?;
        i.autonomous_system
            .validate("infrastructure.autonomous_system")?;
        i.hosting_class.validate("infrastructure.hosting_class")?;
        unit_closed(i.class_cap, "infrastructure.class_cap")?;
        let c = &self.clustering;
        if !(c.join_threshold.is_finite() && c.join_threshold > 0.0 && c.join_threshold < 1.0) {
            return Err(ConfigError::Invalid(
                "clustering.join_threshold: must be in (0, 1)".into(),
            ));
        }
        if !(c.transitive_threshold.is_finite()
            && c.transitive_threshold >= c.join_threshold
            && c.transitive_threshold <= 1.0)
        {
            return Err(ConfigError::Invalid(
                "clustering.transitive_threshold: must be in [join_threshold, 1]".into(),
            ));
        }
        if !(c.cohesion_threshold.is_finite()
            && c.cohesion_threshold > 0.0
            && c.cohesion_threshold <= 1.0)
        {
            return Err(ConfigError::Invalid(
                "clustering.cohesion_threshold: must be in (0, 1]".into(),
            ));
        }
        if !(c.store_threshold.is_finite()
            && c.store_threshold >= 0.0
            && c.store_threshold <= c.join_threshold)
        {
            return Err(ConfigError::Invalid(
                "clustering.store_threshold: must be in [0, join_threshold]".into(),
            ));
        }
        if c.max_sources_before_review < 2 {
            return Err(ConfigError::Invalid(
                "clustering.max_sources_before_review: must be >= 2".into(),
            ));
        }
        if i.class_cap >= c.join_threshold {
            return Err(ConfigError::Invalid(
                "infrastructure.class_cap must stay below clustering.join_threshold: infrastructure is never sufficient alone".into(),
            ));
        }
        if f.single_kind_cap >= c.join_threshold {
            return Err(ConfigError::Invalid(
                "fingerprint.single_kind_cap must stay below clustering.join_threshold: one fingerprint is never sufficient alone".into(),
            ));
        }
        let cr = &self.campaign;
        if cr.quiet_gap_secs == 0 || cr.resume_horizon_secs < cr.quiet_gap_secs {
            return Err(ConfigError::Invalid(
                "campaign: need 0 < quiet_gap_secs <= resume_horizon_secs".into(),
            ));
        }
        if cr.max_participants == 0 || cr.max_campaigns == 0 || cr.max_entries == 0 {
            return Err(ConfigError::Invalid("campaign: limits must be > 0".into()));
        }
        if cr.max_campaigns_per_activity == 0
            || cr.max_campaigns_per_activity > 16
            || cr.extra_join_min_evidence == 0
            || cr.extra_join_min_evidence > 4
            || cr.merge_min_evidence > 3
        {
            return Err(ConfigError::Invalid(
                "campaign: need 1 <= max_campaigns_per_activity <= 16, 1 <= extra_join_min_evidence <= 4, merge_min_evidence <= 3".into(),
            ));
        }
        let l = &self.limits;
        let positive = [
            (l.max_items_per_observation, "max_items_per_observation"),
            (l.max_value_len, "max_value_len"),
            (l.max_display_len, "max_display_len"),
            (l.max_evidence_per_source, "max_evidence_per_source"),
            (l.max_sketches_per_source, "max_sketches_per_source"),
            (l.max_links_per_source, "max_links_per_source"),
            (l.max_contributions_per_link, "max_contributions_per_link"),
            (
                l.max_candidates_per_observation,
                "max_candidates_per_observation",
            ),
            (l.max_indexed_values, "max_indexed_values"),
            (l.max_postings_per_value, "max_postings_per_value"),
            (l.max_component_sources, "max_component_sources"),
            (l.max_sources, "max_sources"),
            (l.max_activity_strings, "max_activity_strings"),
            (l.max_string_len, "max_string_len"),
            (l.max_ops, "max_ops"),
            (l.max_retired_actors, "max_retired_actors"),
            (l.max_lineage_records, "max_lineage_records"),
            (l.max_expired_per_call, "max_expired_per_call"),
        ];
        for (v, name) in positive {
            if v == 0 {
                return Err(ConfigError::Invalid(format!("limits.{name}: must be > 0")));
            }
        }
        let s = &self.sketch;
        if s.width == 0
            || s.depth == 0
            || s.depth > 16
            || u64::from(s.width).saturating_mul(u64::from(s.depth)) > 1 << 26
        {
            return Err(ConfigError::Invalid(
                "sketch: need width >= 1, 1 <= depth <= 16, width * depth <= 2^26".into(),
            ));
        }
        for (p, name) in [
            (&self.output.actor_prefix, "actor_prefix"),
            (&self.output.campaign_prefix, "campaign_prefix"),
            (&self.output.op_prefix, "op_prefix"),
        ] {
            if p.is_empty() || p.len() > 32 || p.chars().any(char::is_control) {
                return Err(ConfigError::Invalid(format!(
                    "output.{name}: 1 to 32 printable bytes"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid_and_round_trips() {
        let c = ClusterConfig::default();
        c.validate().unwrap();
        let json = serde_json::to_string(&c).unwrap();
        let back: ClusterConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
        // Partial configurations fill in defaults.
        let partial: ClusterConfig =
            serde_json::from_str(r#"{"revision":"x","clustering":{"join_threshold":0.55}}"#)
                .unwrap();
        assert_eq!(partial.clustering.cohesion_threshold, 0.45);
        partial.validate().unwrap();
        assert!(serde_json::from_str::<ClusterConfig>(r#"{"bogus":1}"#).is_err());
    }

    #[test]
    fn invariants_are_enforced() {
        let mut c = ClusterConfig::default();
        c.infrastructure.class_cap = 0.6;
        assert!(c.validate().is_err());
        let mut c = ClusterConfig::default();
        c.fingerprint.single_kind_cap = 0.5;
        assert!(c.validate().is_err());
        let c = ClusterConfig {
            schema: 99,
            ..ClusterConfig::default()
        };
        assert!(c.validate().is_err());
        let mut c = ClusterConfig::default();
        c.behaviour.bands = 5;
        assert!(c.validate().is_err());
        let mut c = ClusterConfig::default();
        c.artifact.payload_hash.strength = f64::NAN;
        assert!(c.validate().is_err());
    }

    #[test]
    fn discount_shape() {
        let d = PopulationDiscount {
            full_until: 10,
            zero_at: 1000,
        };
        assert_eq!(d.factor(0), 1.0);
        assert_eq!(d.factor(10), 1.0);
        assert!((d.factor(100) - 0.5).abs() < 1e-9);
        assert_eq!(d.factor(1000), 0.0);
        assert_eq!(d.factor(u32::MAX), 0.0);
        assert!(d.changes_at(11) && !d.changes_at(10) && !d.changes_at(1001));
    }
}
