//! Checks of the AUTHENTICATE message beyond the response itself (MS-NLMP §3.2.5.1.2):
//! the NTLMv2 timestamp window, channel bindings (Extended Protection for Authentication)
//! and `MsvAvSingleHost`.
//!
//! Every check is always evaluated and reported; the persona's
//! [`AuthenticateChecks`](crate::persona::AuthenticateChecks) decides which failures reject
//! the authentication.

use std::time::SystemTime;

use rsh_base::ConnInfo;
use serde::{Deserialize, Serialize};

use crate::crypto::{filetime, md5};
use crate::messages::{Anomaly, AnomalyKind, AuthenticateMessage, SingleHostData};
use crate::persona::{AuthenticateChecks, ChannelBindingEnforcement, CheckAction};
use crate::verify::{ResponseScheme, VerifyFailure};
use crate::wire::{HexBytes, ct_eq};

/// FILETIME ticks per second.
const TICKS_PER_SEC: i128 = 10_000_000;

/// A `gss_channel_bindings_struct` (RFC 2744 §3.11): what `MsvAvChannelBindings` hashes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindings {
    pub initiator_addrtype: u32,
    pub initiator_address: HexBytes,
    pub acceptor_addrtype: u32,
    pub acceptor_address: HexBytes,
    pub application_data: HexBytes,
}

impl ChannelBindings {
    /// Prefix of `tls-server-end-point` application data (RFC 5929 §4).
    pub const TLS_SERVER_END_POINT: &'static [u8] = b"tls-server-end-point:";
    /// Prefix of `tls-unique` application data (RFC 5929 §3).
    pub const TLS_UNIQUE: &'static [u8] = b"tls-unique:";

    /// Bindings with only application data, as TLS channel bindings are.
    pub fn from_application_data(data: impl Into<Vec<u8>>) -> Self {
        Self {
            application_data: HexBytes(data.into()),
            ..Self::default()
        }
    }

    /// `tls-server-end-point` bindings from the hash of the server certificate (SHA-256
    /// unless the certificate's signature uses SHA-384 or SHA-512; RFC 5929 §4.1). This is
    /// what Windows HTTP and LDAP clients bind to.
    pub fn tls_server_end_point(certificate_hash: &[u8]) -> Self {
        let mut data = Self::TLS_SERVER_END_POINT.to_vec();
        data.extend_from_slice(certificate_hash);
        Self::from_application_data(data)
    }

    /// `tls-unique` bindings from the first TLS Finished message of the connection.
    pub fn tls_unique(finished: &[u8]) -> Self {
        let mut data = Self::TLS_UNIQUE.to_vec();
        data.extend_from_slice(finished);
        Self::from_application_data(data)
    }

    /// The `MsvAvChannelBindings` value for these bindings: MD5 over the flattened
    /// structure, each address and the application data preceded by its 32-bit
    /// little-endian length (RFC 4121 §4.1.1.2).
    pub fn hash(&self) -> [u8; 16] {
        let len = |v: &HexBytes| u32::try_from(v.0.len()).unwrap_or(u32::MAX).to_le_bytes();
        md5(&[
            &self.initiator_addrtype.to_le_bytes(),
            &len(&self.initiator_address),
            &self.initiator_address.0,
            &self.acceptor_addrtype.to_le_bytes(),
            &len(&self.acceptor_address),
            &self.acceptor_address.0,
            &len(&self.application_data),
            &self.application_data.0,
        ])
    }
}

/// Tells the NTLM exchanges which channel bindings a connection has. The farm implements it
/// for TLS listeners (it knows the certificate each decoy presents).
pub trait ChannelBindingSource: Send + Sync + 'static {
    /// The bindings of the channel `conn` arrived on; `None` when they are unknown (plain
    /// TCP, or a certificate the caller cannot hash). Unknown bindings are never enforced.
    fn channel_bindings(&self, conn: &ConnInfo, service: &str) -> Option<ChannelBindings>;
}

/// How the client's `MsvAvChannelBindings` compares with the channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelBindingStatus {
    /// The expected bindings are unknown: nothing to compare with.
    NotChecked,
    /// The client sent no `MsvAvChannelBindings` (or no NTLMv2 response at all).
    Absent,
    /// The client sent sixteen zero bytes: it supports bindings but has none to offer.
    Unbound,
    /// The client's hash equals the hash of the channel's bindings.
    Match,
    /// The client's hash differs: the authentication was made for another channel
    /// (typically relayed).
    Mismatch,
}

/// Result of the channel-binding check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindingReport {
    pub status: ChannelBindingStatus,
    /// The client's `MsvAvChannelBindings`, as sent.
    pub client_value: Option<HexBytes>,
    /// The hash of the expected bindings, when known.
    pub expected: Option<HexBytes>,
}

/// Result of the timestamp check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampReport {
    /// `NTLMv2_CLIENT_CHALLENGE.TimeStamp`, as sent (FILETIME).
    pub client_filetime: u64,
    /// The decoy's clock when the AUTHENTICATE was processed (FILETIME).
    pub server_filetime: u64,
    /// Client minus server, in whole seconds (negative: the client time is in the past).
    pub skew_secs: i64,
    /// True when the client time equals the `MsvAvTimestamp` of its AV pairs, i.e. the
    /// client reused the time the server sent.
    pub echoes_server_timestamp: bool,
    /// True when the skew lies inside the persona's window.
    pub within_window: bool,
}

/// Result of the `MsvAvSingleHost` check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleHostReport {
    /// The value, as sent.
    pub raw: HexBytes,
    /// The decoded structure, when the value is long enough.
    pub data: Option<SingleHostData>,
    /// True when the `MachineID` equals the persona's own.
    pub local_machine: bool,
}

/// All check results for one AUTHENTICATE message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResults {
    /// `None` for responses without an NTLMv2 structure.
    pub timestamp: Option<TimestampReport>,
    /// `None` for anonymous authentications.
    pub channel_binding: Option<ChannelBindingReport>,
    /// `None` when the client sent no `MsvAvSingleHost`.
    pub single_host: Option<SingleHostReport>,
    /// The first failure the persona turns into a rejection, in the order timestamp,
    /// channel bindings, single host.
    pub failure: Option<VerifyFailure>,
    /// Irregularities found by the checks.
    pub anomalies: Vec<Anomaly>,
}

fn timestamp_report(
    checks: &AuthenticateChecks,
    msg: &AuthenticateMessage,
    now: SystemTime,
) -> Option<TimestampReport> {
    let v2 = msg.ntlmv2.as_ref()?;
    let server = filetime(now);
    let diff = i128::from(v2.timestamp).saturating_sub(i128::from(server));
    let skew_secs =
        i64::try_from(diff / TICKS_PER_SEC).unwrap_or(if diff < 0 { i64::MIN } else { i64::MAX });
    let limit = |secs: Option<u64>| secs.map(|s| i128::from(s).saturating_mul(TICKS_PER_SEC));
    let within_window = if diff < 0 {
        limit(checks.timestamp.max_past_secs).is_none_or(|l| diff.saturating_neg() <= l)
    } else {
        limit(checks.timestamp.max_future_secs).is_none_or(|l| diff <= l)
    };
    Some(TimestampReport {
        client_filetime: v2.timestamp,
        server_filetime: server,
        skew_secs,
        echoes_server_timestamp: v2.av_pairs.timestamp() == Some(v2.timestamp),
        within_window,
    })
}

fn channel_binding_report(
    msg: &AuthenticateMessage,
    expected: Option<&ChannelBindings>,
) -> ChannelBindingReport {
    let client = msg.ntlmv2.as_ref().and_then(|v| v.channel_bindings());
    let expected_hash = expected.map(ChannelBindings::hash);
    let status = match (client, expected_hash) {
        (_, None) => ChannelBindingStatus::NotChecked,
        (None, Some(_)) => ChannelBindingStatus::Absent,
        (Some(c), Some(_)) if c.iter().all(|b| *b == 0) => ChannelBindingStatus::Unbound,
        (Some(c), Some(e)) if ct_eq(c, &e) => ChannelBindingStatus::Match,
        (Some(_), Some(_)) => ChannelBindingStatus::Mismatch,
    };
    ChannelBindingReport {
        status,
        client_value: client.map(|c| HexBytes(c.to_vec())),
        expected: expected_hash.map(|h| HexBytes(h.to_vec())),
    }
}

fn single_host_report(
    checks: &AuthenticateChecks,
    msg: &AuthenticateMessage,
    anomalies: &mut Vec<Anomaly>,
) -> Option<SingleHostReport> {
    let raw = msg.ntlmv2.as_ref()?.single_host_raw()?;
    let data = SingleHostData::parse(raw);
    match &data {
        None => anomalies.push(Anomaly::new(
            AnomalyKind::MalformedSingleHost,
            format!("MsvAvSingleHost of {} bytes", raw.len()),
        )),
        Some(d) if !d.is_regular() => anomalies.push(Anomaly::new(
            AnomalyKind::MalformedSingleHost,
            format!(
                "Single_Host_Data size {} z4 {:#x}, {} extra bytes",
                d.size,
                d.z4,
                d.extra.len()
            ),
        )),
        Some(_) => {}
    }
    let local_machine = match (&data, &checks.single_host.machine_id) {
        (Some(d), Some(own)) => ct_eq(&d.machine_id, &own.0),
        _ => false,
    };
    if local_machine {
        anomalies.push(Anomaly::new(
            AnomalyKind::SingleHostLocalMachine,
            "MsvAvSingleHost carries the decoy's own MachineID",
        ));
    }
    Some(SingleHostReport {
        raw: HexBytes(raw.to_vec()),
        data,
        local_machine,
    })
}

/// Evaluates the persona's checks on an AUTHENTICATE message classified as `scheme`, at
/// time `now`, for a channel whose bindings are `expected` (when known).
///
/// Anonymous authentications are not checked.
pub fn run_checks(
    checks: &AuthenticateChecks,
    msg: &AuthenticateMessage,
    scheme: ResponseScheme,
    now: SystemTime,
    expected: Option<&ChannelBindings>,
) -> CheckResults {
    let mut out = CheckResults::default();
    if scheme == ResponseScheme::Anonymous {
        return out;
    }
    let mut failures = Vec::new();

    out.timestamp = timestamp_report(checks, msg, now);
    if let Some(t) = &out.timestamp
        && !t.within_window
    {
        out.anomalies.push(Anomaly::new(
            AnomalyKind::TimestampSkew,
            format!("NTLMv2 timestamp {} s from the decoy clock", t.skew_secs),
        ));
        if checks.timestamp.on_violation == CheckAction::Reject {
            failures.push(VerifyFailure::TimestampSkew);
        }
    }

    let cb = channel_binding_report(msg, expected);
    let cb_failure = match (checks.channel_bindings.enforcement, cb.status) {
        (_, ChannelBindingStatus::NotChecked | ChannelBindingStatus::Match) => None,
        (_, ChannelBindingStatus::Mismatch) => Some(VerifyFailure::ChannelBindingMismatch),
        (
            ChannelBindingEnforcement::Required,
            ChannelBindingStatus::Absent | ChannelBindingStatus::Unbound,
        ) => Some(VerifyFailure::ChannelBindingMissing),
        _ => None,
    };
    if let Some(f) = cb_failure {
        out.anomalies.push(Anomaly::new(
            AnomalyKind::ChannelBindingMismatch,
            format!("channel bindings {:?}", cb.status),
        ));
        if checks.channel_bindings.enforcement != ChannelBindingEnforcement::None {
            failures.push(f);
        }
    }
    out.channel_binding = Some(cb);

    out.single_host = single_host_report(checks, msg, &mut out.anomalies);
    if out.single_host.as_ref().is_some_and(|s| s.local_machine)
        && checks.single_host.on_local_machine == CheckAction::Reject
    {
        failures.push(VerifyFailure::SingleHostLocalMachine);
    }

    out.failure = failures.first().copied();
    out
}
