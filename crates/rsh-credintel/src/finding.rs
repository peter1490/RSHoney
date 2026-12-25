//! Findings: typed, serialisable results an alert rule engine can match on.
//!
//! Every finding has the same envelope (`kind`, `variant`, `severity`, `entities`,
//! `counts`, `window`, `evidence`) and a kind-specific `detail`. Findings never contain a
//! clear secret: secrets appear only as [`KeyedHash`]es.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::directory::{AccountFlags, MatchClass, MatchStrength};
use crate::honey::HoneyMatchKind;
use crate::keys::KeyedHash;
use crate::observation::{RecordId, SecretKind};
use crate::timestamp::Timestamp;

/// Kind of finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Few secrets tried across many user names.
    PasswordSpraying,
    /// Many secrets tried against one user name.
    BruteForce,
    /// Many distinct pairs, each tried once or twice.
    CredentialStuffing,
    /// A pair from the default-credential descriptor list.
    DefaultCredentials,
    /// The same pair seen on several decoys or products.
    CredentialReuse,
    /// Two sources draw their secrets from the same word list.
    SharedWordlist,
    /// An attempted name is a real (or plausible) directory account.
    DirectoryMatch,
    /// A planted honey credential was used (name and secret).
    HoneyCredentialUsed,
    /// A honey credential's name (or secret) was used without the other part.
    HoneyCredentialPartial,
    /// A validity check found the attempted pair valid.
    ValidCredential,
}

/// Variant of a pattern finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingVariant {
    /// Within the short window, from one source.
    Burst,
    /// Over the long window only, staying under the short-window thresholds.
    LowAndSlow,
    /// Across several sources, each of which stays under the thresholds.
    Distributed,
}

/// Severity hint, on the scale of docs/05 §6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Informational,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// Time span covered by a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    /// First contributing observation.
    pub start: Timestamp,
    /// Last contributing observation.
    pub end: Timestamp,
}

/// Entities a finding is about. Lists are bounded and omitted from JSON when empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entities {
    /// Source addresses.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_ips: Vec<IpAddr>,
    /// Attempted user names (display form, possibly truncated).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub usernames: Vec<String>,
    /// Keyed hashes of attempted secrets.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secret_hashes: Vec<KeyedHash>,
    /// Decoy identifiers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub decoys: Vec<String>,
    /// Product profiles.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<String>,
    /// Services.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Directory account identifiers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
    /// Honey credential identifiers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub honey_credentials: Vec<String>,
    /// Session identifiers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    /// Fingerprints of offered public keys (public keys are not secret).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub public_key_fingerprints: Vec<String>,
}

/// Pointer to a credential record supporting a finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Record identifier.
    pub record_id: RecordId,
    /// Session of the record.
    pub session_id: String,
    /// Capture time.
    pub observed_at: Timestamp,
}

/// Kind-specific detail.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingDetail {
    /// No extra detail.
    None,
    /// Pattern thresholds that were crossed.
    Pattern {
        /// Names and values of the thresholds applied.
        thresholds: BTreeMap<String, f64>,
        /// Whether real directory accounts were among the targets in the window.
        real_accounts_targeted: bool,
        /// Whether privileged or executive accounts were among them.
        privileged_targeted: bool,
        /// `public_key` when the pattern is one of offered keys; `challenge_response` or
        /// `hash` for spraying found by account count, where the secrets were not compared;
        /// absent for passwords and for attempt-count brute force.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_kind: Option<SecretKind>,
    },
    /// Directory match.
    Directory {
        /// Match class.
        class: MatchClass,
        /// Match strength.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strength: Option<MatchStrength>,
        /// Union of account flags.
        flags: AccountFlags,
        /// Snapshot version.
        snapshot_version: u64,
    },
    /// Honey credential match.
    Honey {
        /// What matched.
        matched: HoneyMatchKind,
        /// Planting place.
        planted_at: String,
        /// Planting time.
        planted_on: Timestamp,
        /// Campaign.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        campaign: Option<String>,
        /// Whether a comparable secret was presented.
        secret_presented: bool,
    },
    /// Default-credential match.
    DefaultCredential {
        /// Descriptor identifier.
        descriptor_id: String,
        /// Product label of the descriptor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        descriptor_product: Option<String>,
        /// Whether the decoy's product is the descriptor's product.
        product_matched: bool,
    },
    /// Word-list similarity between two sources.
    Wordlist {
        /// Estimated Jaccard similarity of the two secret sets.
        similarity: f64,
        /// Distinct secrets seen from the first source (saturating).
        a_distinct: u64,
        /// Distinct secrets seen from the second source (saturating).
        b_distinct: u64,
    },
    /// Validity check result.
    Validity {
        /// Whether the pair is valid. Only `true` produces a finding.
        valid: bool,
        /// Audit record of the check.
        audit_id: String,
    },
}

/// A finding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Identifier (`fnd_` + 32 hex digits).
    pub finding_id: String,
    /// Kind.
    pub kind: FindingKind,
    /// Variant of a pattern finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<FindingVariant>,
    /// Severity hint.
    pub severity: Severity,
    /// Detection time (time of the triggering observation).
    pub detected_at: Timestamp,
    /// Window covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<Window>,
    /// Entities.
    pub entities: Entities,
    /// Named counts (`attempts`, `distinct_users`, `distinct_secrets`…).
    pub counts: BTreeMap<String, u64>,
    /// Supporting records (bounded, most recent last).
    pub evidence: Vec<EvidenceRef>,
    /// Kind-specific detail.
    pub detail: FindingDetail,
}

/// Generates a finding identifier from `env`.
pub(crate) fn finding_id(env: &dyn rsh_base::Env) -> String {
    format!("fnd_{}", hex::encode(rsh_base::random_array::<16>(env)))
}

/// Default severity per kind, with escalation rules. Serde-configurable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeverityPolicy {
    /// Base severity per kind. An override gives the kinds it changes; the others keep
    /// their default.
    #[serde(deserialize_with = "over_default_base")]
    pub base: BTreeMap<FindingKind, Severity>,
    /// Pattern findings that targeted real accounts are raised at least to this.
    pub real_accounts_floor: Severity,
    /// Pattern findings that targeted privileged or executive accounts are raised at least
    /// to this.
    pub privileged_floor: Severity,
    /// Directory matches per class. An override gives the classes it changes.
    #[serde(deserialize_with = "over_default_directory")]
    pub directory: BTreeMap<MatchClass, Severity>,
    /// Confusable directory matches are lowered to at most this.
    pub confusable_cap: Severity,
    /// Directory matches on another spelling of a person's name (`jsmith` for
    /// `john.smith`) are lowered to at most this.
    pub format_variant_cap: Severity,
    /// Any finding on an internal decoy is raised at least to this.
    pub internal_decoy_floor: Severity,
}

impl Default for SeverityPolicy {
    fn default() -> Self {
        use FindingKind as K;
        use Severity as S;
        let base = [
            (K::PasswordSpraying, S::Low),
            (K::BruteForce, S::Low),
            (K::CredentialStuffing, S::Low),
            (K::DefaultCredentials, S::Low),
            (K::CredentialReuse, S::Low),
            (K::SharedWordlist, S::Informational),
            (K::DirectoryMatch, S::Medium),
            (K::HoneyCredentialUsed, S::High),
            (K::HoneyCredentialPartial, S::Medium),
            (K::ValidCredential, S::Critical),
        ]
        .into_iter()
        .collect();
        let directory = [
            (MatchClass::NoMatch, S::Informational),
            (MatchClass::Plausible, S::Low),
            (MatchClass::DisabledOrFormer, S::Medium),
            (MatchClass::RealAccount, S::Medium),
            (MatchClass::RealExecutive, S::High),
            (MatchClass::RealPrivileged, S::High),
        ]
        .into_iter()
        .collect();
        Self {
            base,
            real_accounts_floor: S::Medium,
            privileged_floor: S::High,
            directory,
            confusable_cap: S::Low,
            format_variant_cap: S::Medium,
            internal_decoy_floor: S::Critical,
        }
    }
}

/// An override of the base severities, over the default ones.
fn over_default_base<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<FindingKind, Severity>, D::Error> {
    let mut all = SeverityPolicy::default().base;
    all.extend(BTreeMap::<FindingKind, Severity>::deserialize(d)?);
    Ok(all)
}

/// An override of the directory severities, over the default ones.
fn over_default_directory<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<MatchClass, Severity>, D::Error> {
    let mut all = SeverityPolicy::default().directory;
    all.extend(BTreeMap::<MatchClass, Severity>::deserialize(d)?);
    Ok(all)
}

impl SeverityPolicy {
    /// Base severity of `kind`.
    pub fn base(&self, kind: FindingKind) -> Severity {
        self.base.get(&kind).copied().unwrap_or(Severity::Low)
    }
}
