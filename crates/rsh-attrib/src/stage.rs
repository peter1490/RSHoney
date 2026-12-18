//! Exploit stages.

use serde::{Deserialize, Serialize};

/// How far an exploitation attempt went. Ordered: `Check < Trigger < PayloadDelivery <
/// Execution < Interactive`, so "the furthest stage" is the maximum.
///
/// "Scanned for" and "exploited" are different events (docs/06 §4.3); this enum is how the
/// difference is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// A request that tests whether the target is affected (scanner check, version probe).
    Check,
    /// The request that exercises the flaw itself.
    Trigger,
    /// Delivery of a payload through the flaw (dropper fetch, web shell upload).
    PayloadDelivery,
    /// Evidence that code ran (command output requested, callback, process activity).
    Execution,
    /// Hands-on activity after exploitation (interactive shell, typed commands).
    Interactive,
}

impl Stage {
    /// All stages in ascending order.
    pub const ALL: [Stage; 5] = [
        Stage::Check,
        Stage::Trigger,
        Stage::PayloadDelivery,
        Stage::Execution,
        Stage::Interactive,
    ];

    /// The serialised name (`check`, `trigger`, `payload_delivery`, `execution`, `interactive`).
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Check => "check",
            Stage::Trigger => "trigger",
            Stage::PayloadDelivery => "payload_delivery",
            Stage::Execution => "execution",
            Stage::Interactive => "interactive",
        }
    }

    /// Parses a serialised name. Case-sensitive, like the YAML loader.
    pub fn parse(name: &str) -> Option<Stage> {
        Stage::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_and_names_round_trip() {
        assert!(Stage::Check < Stage::Trigger);
        assert!(Stage::Execution < Stage::Interactive);
        for s in Stage::ALL {
            assert_eq!(Stage::parse(s.as_str()), Some(s));
        }
        assert_eq!(Stage::parse("Trigger"), None);
    }
}
