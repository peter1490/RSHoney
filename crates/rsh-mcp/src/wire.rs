//! Response bodies of the four `assist` operations as the contract declares them
//! (schemas/openapi.json: `Page53`, `AssistSession`, `Activity`, `Count`, `AddressReport`,
//! `ExploitReport`, `ActorReport`, `Problem`). Required fields are required here; unknown
//! fields are ignored and never passed on. Every string is kept as received and classified
//! later: validated identifiers become trusted fields, anything else untrusted text.

use serde::Deserialize;

/// `Page53`: a page of `assistSearchSessions`.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionPage {
    /// Rows.
    pub items: Vec<WireSession>,
    /// Opaque cursor of the next page.
    #[serde(default)]
    pub next_cursor: Option<String>,
    /// Matching rows, when known.
    #[serde(default)]
    pub total: Option<u64>,
}

/// `AssistSession`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireSession {
    /// `SessionId`.
    pub id: String,
    /// `Timestamp`.
    pub started_at: String,
    /// Decoy.
    #[serde(default)]
    pub decoy_id: Option<String>,
    /// Source address.
    #[serde(default)]
    pub source_ip: Option<String>,
    /// Protocol.
    #[serde(default)]
    pub protocol: Option<String>,
    /// Transactions.
    pub transaction_count: u64,
    /// `AttackStage`.
    #[serde(default)]
    pub max_stage: Option<String>,
    /// Vulnerabilities.
    #[serde(default)]
    pub vulns: Vec<String>,
    /// `SourceClass`.
    #[serde(default)]
    pub source_class: Option<String>,
    /// `ActorId`.
    #[serde(default)]
    pub actor_id: Option<String>,
    /// `Severity`.
    #[serde(default)]
    pub severity: Option<String>,
}

/// `Count`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireCount {
    /// Value.
    pub value: String,
    /// Sessions.
    pub sessions: u64,
}

/// `Activity`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireActivity {
    /// Sessions read.
    pub sessions: u64,
    /// More sessions matched than were read.
    pub truncated: bool,
    /// Earliest session start.
    #[serde(default)]
    pub first_seen: Option<String>,
    /// Latest session start.
    #[serde(default)]
    pub last_seen: Option<String>,
    /// Distinct source addresses.
    pub distinct_sources: u64,
    /// Top sources.
    pub sources: Vec<WireCount>,
    /// Top decoys.
    pub decoys: Vec<WireCount>,
    /// Top protocols.
    pub protocols: Vec<WireCount>,
    /// Top vulnerabilities.
    pub vulns: Vec<WireCount>,
    /// Top actors.
    pub actors: Vec<WireCount>,
    /// Source classes seen.
    pub source_classes: Vec<String>,
    /// Furthest stage.
    #[serde(default)]
    pub max_stage: Option<String>,
    /// Highest severity.
    #[serde(default)]
    pub max_severity: Option<String>,
    /// Credential attempts.
    pub credential_attempts: u64,
    /// Most recent sessions.
    pub recent: Vec<WireSession>,
}

/// `AddressReport`.
#[derive(Clone, Debug, Deserialize)]
pub struct AddressReport {
    /// The address.
    pub address: String,
    /// Activity.
    pub activity: WireActivity,
}

/// `ExploitReport`.
#[derive(Clone, Debug, Deserialize)]
pub struct ExploitReport {
    /// Vulnerability identifier.
    pub vuln: String,
    /// Activity.
    pub activity: WireActivity,
}

/// `ActorReport`.
#[derive(Clone, Debug, Deserialize)]
pub struct ActorReport {
    /// Actor.
    pub actor_id: String,
    /// Activity.
    pub activity: WireActivity,
}

/// `Problem` (RFC 9457), read leniently: an error answer must map to a tool error whatever it
/// holds.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Problem {
    /// Stable code.
    #[serde(default)]
    pub code: Option<String>,
    /// Request identifier.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Seconds to wait.
    #[serde(default)]
    pub retry_after_seconds: Option<u64>,
    /// Invalid values.
    #[serde(default)]
    pub errors: Vec<FieldProblem>,
}

/// `FieldProblem`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct FieldProblem {
    /// Parameter name.
    #[serde(default)]
    pub field: String,
    /// What is wrong.
    #[serde(default)]
    pub message: String,
}
