//! Capture records: `manifest.json` and one `runs.jsonl` line per probe run. Bytes live in a
//! content-addressed blob store next to them. Documented in `FORMATS.md`.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::corpus::TransportKind;
use crate::target::TargetDef;

/// Schema identifier of `manifest.json`.
pub const CAPTURE_SCHEMA: &str = "rsh-lab/capture@1";
/// Version number carried by every `runs.jsonl` line.
pub const RUN_RECORD_VERSION: u32 = 1;

/// What changed between this capture and the baseline (docs/03 §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConditionKind {
    /// Nothing: immediate repeats.
    Immediate,
    /// Time: hours later, or after a reboot.
    TimeShift,
    /// A second installation with another persona.
    PersonaVariant,
    /// Another source address or TLS client hello.
    ClientVariant,
    /// Different prior history (same session state machine, other path).
    State,
}

impl fmt::Display for ConditionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConditionKind::Immediate => "immediate",
            ConditionKind::TimeShift => "time-shift",
            ConditionKind::PersonaVariant => "persona-variant",
            ConditionKind::ClientVariant => "client-variant",
            ConditionKind::State => "state",
        })
    }
}

/// Condition label of a capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub kind: ConditionKind,
    /// Free label, e.g. `baseline`, `after-reboot`, `src-10.0.0.7`.
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Identity of the corpus a capture ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusRef {
    pub set: String,
    pub version: u32,
    pub sha256: String,
    /// The set is held out from the compiler (only the gate replays it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_out: bool,
}

/// TLS client hello knobs (used for client variants).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientProfile {
    /// `"1.2"` and/or `"1.3"`; empty means both.
    #[serde(default)]
    pub versions: Vec<String>,
    /// rustls cipher-suite names (e.g. `TLS13_AES_128_GCM_SHA256`); empty means all.
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    /// ALPN protocols offered, in order.
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Overrides the server name sent.
    #[serde(default)]
    pub sni: Option<String>,
    /// Sends no server name at all.
    #[serde(default)]
    pub no_sni: bool,
}

/// Client-side setup of a capture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSetup {
    /// Source address the rig binds to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<IpAddr>,
    #[serde(default)]
    pub tls: TlsClientProfile,
}

/// A probe that was not run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub probe: String,
    pub reason: String,
}

/// A probe as run by a capture (enough for analysis without the corpus files).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeInfo {
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// First `class:<x>` tag, else the probe id.
    pub route_class: String,
    pub transport: TransportKind,
    pub service: String,
    /// Indices of the `recv` steps.
    pub recv_steps: Vec<usize>,
}

/// `manifest.json` of a capture directory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: String,
    pub capture_id: String,
    pub created_at: String,
    pub tool: String,
    pub condition: Condition,
    /// Snapshot of the target definition, including its variant and persona facts.
    pub target: TargetDef,
    /// What Docker said the reference was running, for a capture of a lab stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<crate::reference::RunningImage>,
    pub corpus: CorpusRef,
    pub reps: u32,
    pub interval_ms: u64,
    pub client: ClientSetup,
    pub probes: Vec<ProbeInfo>,
    #[serde(default)]
    pub skipped: Vec<Skipped>,
    /// Number of lines in `runs.jsonl`.
    pub runs: u64,
}

/// Reference to bytes in the blob store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256: String,
    pub len: u64,
}

/// Direction of a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    /// Client to server.
    Tx,
    /// Server to client.
    Rx,
}

/// One read or write, as observed by the rig.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkEvent {
    /// Microseconds since the start of the run (before connect).
    pub t_us: u64,
    pub dir: Dir,
    /// Offset in the direction's stream.
    pub off: u64,
    pub len: u64,
}

/// Why a `recv` step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecvEnd {
    /// The `bytes` or `delimiter` condition was met.
    Complete,
    /// No byte for `idle_ms`.
    Idle,
    /// The server closed (FIN, or TLS close).
    Eof,
    /// The server reset the connection.
    Reset,
    /// `timeout_ms` elapsed.
    Timeout,
    /// `max_bytes` (or the connection cap) was reached.
    MaxBytes,
    /// The port is closed (ICMP unreachable, UDP).
    Refused,
    /// Another I/O error.
    Error,
}

/// One executed step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    pub index: usize,
    pub kind: String,
    pub t_start_us: u64,
    pub t_end_us: u64,
    /// Range of the tx stream written by this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<[u64; 2]>,
    /// Range of the rx stream that belongs to this `recv` step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx: Option<[u64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<RecvEnd>,
    /// For `recv`: microseconds from the last write before the first byte of this step to that
    /// byte (response time). `None` when the step received nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A placeholder expansion, located in the tx stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpansionRecord {
    pub expr: String,
    pub value: String,
    pub step: usize,
    pub off: u64,
    pub len: u64,
}

/// A variable extracted from a response (corpus format 2), located in the rx stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionRecord {
    pub var: String,
    /// `recv` step it was extracted from.
    pub step: usize,
    pub off: u64,
    pub len: u64,
}

/// A completed TLS handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRecord {
    /// `None` for `transport: tls`, the step index for `starttls`.
    pub at_step: Option<usize>,
    pub t_us: u64,
    pub version: String,
    pub cipher_suite: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// DER certificates presented by the server, leaf first.
    pub certs: Vec<BlobRef>,
}

/// Raw bytes on the wire (TLS records included) when the connection used TLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRecord {
    pub tx: BlobRef,
    pub rx: BlobRef,
    pub events: Vec<ChunkEvent>,
}

/// How the connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeKind {
    /// Orderly close (FIN, or TLS close).
    Fin,
    /// Reset.
    Rst,
    /// The server stopped answering and the last step timed out.
    Timeout,
    /// Still open when the client finished.
    Open,
    /// Connection refused (or ICMP port unreachable for UDP).
    Refused,
    /// The TCP connection was not established in time.
    ConnectTimeout,
    /// The TLS handshake failed.
    TlsError,
    /// Another I/O error.
    IoError,
}

impl fmt::Display for OutcomeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        f.write_str(&s)
    }
}

/// Who ended the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Party {
    Server,
    Client,
    None,
}

/// Connection outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub kind: OutcomeKind,
    pub by: Party,
    pub t_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Coarse timings of the run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_us: Option<u64>,
    pub total_us: u64,
}

/// Endpoint actually contacted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub service: String,
    /// Configured host (name or address).
    pub host: String,
    pub port: u16,
    /// Address connected to (`ip:port`), when resolution succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Value used for `{{target.host}}`.
    pub vhost: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

/// One line of `runs.jsonl`: one execution of one probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRun {
    pub v: u32,
    /// `<capture_id>/<seq>`.
    pub run: String,
    /// Order of execution in the capture, from 0.
    pub seq: u64,
    pub set: String,
    pub probe: String,
    pub rep: u32,
    pub transport: TransportKind,
    pub target: Endpoint,
    /// Local address (`ip:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Wall-clock start (RFC 3339, UTC) and the same in Unix milliseconds.
    pub started_at: String,
    pub started_unix_ms: i64,
    pub steps: Vec<StepRecord>,
    /// Every byte written (application layer).
    pub tx: BlobRef,
    /// Every byte read (application layer).
    pub rx: BlobRef,
    /// Reads and writes in time order.
    pub events: Vec<ChunkEvent>,
    pub expansions: Vec<ExpansionRecord>,
    /// Variables extracted from responses (corpus format 2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extractions: Vec<ExtractionRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls: Vec<TlsRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire: Option<WireRecord>,
    pub outcome: Outcome,
    pub timing: Timing,
}

impl ProbeRun {
    /// The record of step `index`.
    pub fn step(&self, index: usize) -> Option<&StepRecord> {
        self.steps.iter().find(|s| s.index == index)
    }
}
