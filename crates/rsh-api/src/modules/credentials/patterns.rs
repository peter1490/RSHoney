//! Spraying, brute-force, stuffing, default-credential, reuse and shared-word-list patterns.
//!
//! The patterns are the pattern findings of credential intelligence (`rsh_credintel::Finding`
//! of the pattern kinds), detected with the thresholds of its configuration. This module only
//! serves them; [`PatternStore`] is the seam. Secrets appear as keyed hashes only.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use rsh_base::BoxFuture;
use rsh_core::vocab::Severity;
use rsh_core::{SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::rows::MemoryRows;
use crate::ids::CredentialAttemptId;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::macros::api_enum;
use crate::store::StoreError;

api_enum! {
    /// Kind of pattern (the pattern kinds of `rsh_credintel::FindingKind`).
    pub enum PatternKind {
        /// Few secrets tried across many user names.
        PasswordSpraying => "password_spraying",
        /// Many secrets tried against one user name.
        BruteForce => "brute_force",
        /// Many distinct pairs, each tried once or twice.
        CredentialStuffing => "credential_stuffing",
        /// A pair from the default-credential descriptor list.
        DefaultCredentials => "default_credentials",
        /// The same pair seen on several decoys or products.
        CredentialReuse => "credential_reuse",
        /// Two sources draw their secrets from the same word list.
        SharedWordlist => "shared_wordlist",
    }
}

api_enum! {
    /// Variant of a pattern (`rsh_credintel::FindingVariant`).
    pub enum PatternVariant {
        /// Within the short window, from one source.
        Burst => "burst",
        /// Over the long window only, under the short-window thresholds.
        LowAndSlow => "low_and_slow",
        /// Across sources, none of which crossed a threshold alone.
        Distributed => "distributed",
    }
}

/// A record supporting a pattern.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PatternEvidence {
    /// Credential attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<CredentialAttemptId>,
    /// Session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// When.
    pub observed_at: Timestamp,
}

/// A detected pattern.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CredentialPattern {
    /// Finding identifier (`fnd_…`).
    pub id: String,
    /// Kind.
    pub kind: PatternKind,
    /// Variant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<PatternVariant>,
    /// Severity hint (docs/05 §6).
    pub severity: Severity,
    /// Detection time.
    pub detected_at: Timestamp,
    /// Start of the window covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_start: Option<Timestamp>,
    /// End of the window covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_end: Option<Timestamp>,
    /// Sources involved (bounded).
    #[serde(default)]
    pub source_ips: Vec<IpAddr>,
    /// User names attempted (bounded).
    #[serde(default)]
    pub usernames: Vec<String>,
    /// Keyed hashes of the secrets (never clear text).
    #[serde(default)]
    pub secret_hashes: Vec<String>,
    /// Decoys.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// Products (`name@version`).
    #[serde(default)]
    pub products: Vec<String>,
    /// Engine protocols.
    #[serde(default)]
    pub services: Vec<String>,
    /// Attempts counted.
    pub attempts: u64,
    /// Distinct user names.
    pub distinct_users: u64,
    /// Distinct secrets.
    pub distinct_secrets: u64,
    /// Every named count of the finding (`users_for_secret`, `distinct_pairs`…).
    #[serde(default)]
    pub counts: BTreeMap<String, u64>,
    /// Real directory accounts were targeted in the window.
    #[serde(default)]
    pub real_accounts_targeted: bool,
    /// Privileged or executive accounts were targeted in the window.
    #[serde(default)]
    pub privileged_targeted: bool,
    /// Supporting records (bounded, most recent last).
    #[serde(default)]
    pub evidence: Vec<PatternEvidence>,
}

/// Filterable fields of patterns.
pub fn pattern_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Finding identifier.")
            .enumeration("kind", "/kind", "Kind.", crate::enum_values!(PatternKind))
            .sortable()
            .enumeration(
                "variant",
                "/variant",
                "Variant.",
                crate::enum_values!(PatternVariant),
            )
            .enumeration(
                "severity",
                "/severity",
                "Severity.",
                Severity::ALL.iter().map(|s| s.as_str()),
            )
            .sortable()
            .date("detected_at", "/detected_at", "Detection time.")
            .sortable()
            .time()
            .ip("source.ip", "/source_ips", "Source involved.")
            .keyword("username", "/usernames", "User name attempted.")
            .keyword("secret_hash", "/secret_hashes", "Keyed hash of a secret.")
            .keyword("decoy", "/decoys", "Decoy.")
            .keyword("product", "/products", "Product.")
            .keyword("service", "/services", "Engine protocol.")
            .number("attempts", "/attempts", "Attempts counted.")
            .sortable()
            .number("distinct_users", "/distinct_users", "Distinct user names.")
            .sortable()
            .number("distinct_secrets", "/distinct_secrets", "Distinct secrets.")
            .sortable()
            .boolean(
                "real_accounts_targeted",
                "/real_accounts_targeted",
                "Real accounts targeted.",
            )
            .boolean(
                "privileged_targeted",
                "/privileged_targeted",
                "Privileged accounts targeted.",
            )
            .free_text("/usernames")
            .free_text("/kind")
            .build()
    });
    &SET
}

/// Read side of patterns (production: the findings credential intelligence emits).
pub trait PatternStore: Send + Sync + 'static {
    /// Patterns matching `query` (fields of [`pattern_fields`]).
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialPattern>, StoreError>>;
}

/// In-memory [`PatternStore`], bounded.
pub struct MemoryPatternStore {
    rows: MemoryRows<CredentialPattern>,
}

impl Default for MemoryPatternStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl MemoryPatternStore {
    /// A store holding at most `capacity` patterns.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: MemoryRows::new(capacity),
        }
    }

    /// Records a pattern (credential intelligence's job in production).
    pub fn insert(&self, p: CredentialPattern) -> Result<(), StoreError> {
        let key = p.id.clone();
        self.rows.upsert(&key, p)
    }
}

impl PatternStore for MemoryPatternStore {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialPattern>, StoreError>> {
        Box::pin(async move { Ok(self.rows.search(query)) })
    }
}
