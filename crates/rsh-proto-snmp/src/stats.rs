//! Agent statistics: the standard SNMP counters the agent maintains (and can expose in its
//! own tree through the `stat` dynamic rule), plus the emulator's own drop counters.
//!
//! The object identifiers here are protocol constants defined by the SNMP standards
//! (RFC 3418 `snmp` group, RFC 3412 MPD statistics, RFC 3413 target statistics, RFC 3414
//! USM statistics); they are the same on every compliant agent.

use serde::{Deserialize, Serialize};

use crate::oid::{Oid, std_oid};

macro_rules! counters {
    ($( $(#[$m:meta])* $name:ident = [$($arc:expr),*] ),* $(,)?) => {
        /// A standard SNMP statistics counter.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum StatCounter {
            $( $(#[$m])* $name, )*
        }

        impl StatCounter {
            /// Every counter.
            pub const ALL: &'static [StatCounter] = &[$(StatCounter::$name),*];

            /// The counter's instance identifier.
            pub fn oid(self) -> Oid {
                match self {
                    $( StatCounter::$name => std_oid(&[$($arc),*]), )*
                }
            }
        }
    };
}

counters! {
    /// snmpInPkts.
    SnmpInPkts = [1, 3, 6, 1, 2, 1, 11, 1, 0],
    /// snmpOutPkts.
    SnmpOutPkts = [1, 3, 6, 1, 2, 1, 11, 2, 0],
    /// snmpInBadVersions.
    SnmpInBadVersions = [1, 3, 6, 1, 2, 1, 11, 3, 0],
    /// snmpInBadCommunityNames.
    SnmpInBadCommunityNames = [1, 3, 6, 1, 2, 1, 11, 4, 0],
    /// snmpInBadCommunityUses.
    SnmpInBadCommunityUses = [1, 3, 6, 1, 2, 1, 11, 5, 0],
    /// snmpInASNParseErrs.
    SnmpInAsnParseErrs = [1, 3, 6, 1, 2, 1, 11, 6, 0],
    /// snmpInTotalReqVars.
    SnmpInTotalReqVars = [1, 3, 6, 1, 2, 1, 11, 13, 0],
    /// snmpInTotalSetVars.
    SnmpInTotalSetVars = [1, 3, 6, 1, 2, 1, 11, 14, 0],
    /// snmpInGetRequests.
    SnmpInGetRequests = [1, 3, 6, 1, 2, 1, 11, 15, 0],
    /// snmpInGetNexts.
    SnmpInGetNexts = [1, 3, 6, 1, 2, 1, 11, 16, 0],
    /// snmpInSetRequests.
    SnmpInSetRequests = [1, 3, 6, 1, 2, 1, 11, 17, 0],
    /// snmpInGetResponses.
    SnmpInGetResponses = [1, 3, 6, 1, 2, 1, 11, 18, 0],
    /// snmpInTraps.
    SnmpInTraps = [1, 3, 6, 1, 2, 1, 11, 19, 0],
    /// snmpOutTooBigs.
    SnmpOutTooBigs = [1, 3, 6, 1, 2, 1, 11, 20, 0],
    /// snmpOutNoSuchNames.
    SnmpOutNoSuchNames = [1, 3, 6, 1, 2, 1, 11, 21, 0],
    /// snmpOutBadValues.
    SnmpOutBadValues = [1, 3, 6, 1, 2, 1, 11, 22, 0],
    /// snmpOutGenErrs.
    SnmpOutGenErrs = [1, 3, 6, 1, 2, 1, 11, 24, 0],
    /// snmpOutGetResponses.
    SnmpOutGetResponses = [1, 3, 6, 1, 2, 1, 11, 28, 0],
    /// snmpOutTraps.
    SnmpOutTraps = [1, 3, 6, 1, 2, 1, 11, 29, 0],
    /// snmpSilentDrops.
    SnmpSilentDrops = [1, 3, 6, 1, 2, 1, 11, 31, 0],
    /// snmpProxyDrops.
    SnmpProxyDrops = [1, 3, 6, 1, 2, 1, 11, 32, 0],
    /// snmpUnknownSecurityModels.
    SnmpUnknownSecurityModels = [1, 3, 6, 1, 6, 3, 11, 2, 1, 1, 0],
    /// snmpInvalidMsgs.
    SnmpInvalidMsgs = [1, 3, 6, 1, 6, 3, 11, 2, 1, 2, 0],
    /// snmpUnknownPDUHandlers.
    SnmpUnknownPduHandlers = [1, 3, 6, 1, 6, 3, 11, 2, 1, 3, 0],
    /// snmpUnavailableContexts.
    SnmpUnavailableContexts = [1, 3, 6, 1, 6, 3, 12, 1, 4, 0],
    /// snmpUnknownContexts.
    SnmpUnknownContexts = [1, 3, 6, 1, 6, 3, 12, 1, 5, 0],
    /// usmStatsUnsupportedSecLevels.
    UsmStatsUnsupportedSecLevels = [1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0],
    /// usmStatsNotInTimeWindows.
    UsmStatsNotInTimeWindows = [1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0],
    /// usmStatsUnknownUserNames.
    UsmStatsUnknownUserNames = [1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0],
    /// usmStatsUnknownEngineIDs.
    UsmStatsUnknownEngineIds = [1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0],
    /// usmStatsWrongDigests.
    UsmStatsWrongDigests = [1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0],
    /// usmStatsDecryptionErrors.
    UsmStatsDecryptionErrors = [1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0],
}

/// Values of the standard counters (Counter32 semantics: they wrap at 2^32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stats {
    values: Vec<u32>,
}

impl Stats {
    /// Counters with the persona's initial values.
    pub fn new(initial: &std::collections::BTreeMap<StatCounter, u32>) -> Self {
        let mut values = vec![0u32; StatCounter::ALL.len()];
        for (c, v) in initial {
            if let Some(slot) = values.get_mut(*c as usize) {
                *slot = *v;
            }
        }
        Self { values }
    }

    /// Increments a counter (wrapping) and returns the new value.
    pub fn inc(&mut self, c: StatCounter) -> u32 {
        self.add(c, 1)
    }

    /// Adds to a counter (wrapping) and returns the new value.
    pub fn add(&mut self, c: StatCounter, n: u32) -> u32 {
        match self.values.get_mut(c as usize) {
            Some(v) => {
                *v = v.wrapping_add(n);
                *v
            }
            None => 0,
        }
    }

    /// Current value.
    pub fn get(&self, c: StatCounter) -> u32 {
        self.values.get(c as usize).copied().unwrap_or(0)
    }
}

/// Why the emulator dropped a datagram or suppressed a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Per-source rate budget exhausted.
    RateSource,
    /// Global rate budget exhausted.
    RateGlobal,
    /// Response would exceed the amplification cap.
    Amplification,
    /// Datagram larger than `limits.max_request_size`.
    OversizeRequest,
    /// Undecodable.
    Malformed,
    /// Version unsupported or disabled.
    UnsupportedVersion,
    /// Community not accepted (and the persona answers with silence).
    UnknownCommunity,
    /// msgSecurityModel other than USM.
    UnknownSecurityModel,
    /// Invalid msgFlags.
    InvalidMsgFlags,
    /// A report the persona answers with silence, or a non-reportable message.
    ReportSuppressed,
    /// Delayed-response queue full.
    PendingFull,
    /// Rate delay would exceed the persona's maximum.
    DelayTooLong,
    /// Trap or inform recorded without a response.
    Notification,
    /// Response or report received as a request, or unsupported PDU.
    UnexpectedPdu,
    /// request-id zero and the persona ignores those.
    ZeroRequestId,
    /// Even the tooBig response does not fit.
    TooBigUnsendable,
    /// VACM refusal answered with silence.
    AccessDenied,
    /// Negative get-bulk parameters answered with silence.
    BulkParameters,
    /// msgMaxSize or msgID outside the ranges a persona enforces.
    InvalidHeader,
}

impl DropReason {
    /// Every reason.
    pub const ALL: &'static [DropReason] = &[
        DropReason::RateSource,
        DropReason::RateGlobal,
        DropReason::Amplification,
        DropReason::OversizeRequest,
        DropReason::Malformed,
        DropReason::UnsupportedVersion,
        DropReason::UnknownCommunity,
        DropReason::UnknownSecurityModel,
        DropReason::InvalidMsgFlags,
        DropReason::ReportSuppressed,
        DropReason::PendingFull,
        DropReason::DelayTooLong,
        DropReason::Notification,
        DropReason::UnexpectedPdu,
        DropReason::ZeroRequestId,
        DropReason::TooBigUnsendable,
        DropReason::AccessDenied,
        DropReason::BulkParameters,
        DropReason::InvalidHeader,
    ];
}

/// Counters by drop reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropCounters {
    values: [u64; 19],
}

impl DropCounters {
    /// Counts one drop.
    pub fn inc(&mut self, r: DropReason) {
        if let Some(v) = self.values.get_mut(r as usize) {
            *v = v.saturating_add(1);
        }
    }

    /// Drops for a reason.
    pub fn get(&self, r: DropReason) -> u64 {
        self.values.get(r as usize).copied().unwrap_or(0)
    }

    /// All non-zero counters.
    pub fn snapshot(&self) -> Vec<(DropReason, u64)> {
        DropReason::ALL
            .iter()
            .map(|r| (*r, self.get(*r)))
            .filter(|(_, n)| *n > 0)
            .collect()
    }
}
