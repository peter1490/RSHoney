//! Per-address port surface: which ports are open, closed or filtered (layer L1).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::persona::NetPersona;

/// State of a port as the surface declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// A service listens (TCP) or receives (UDP).
    Open,
    /// The host answers as for a port with no service.
    Closed,
    /// A filter drops (or rejects) traffic before the host sees it.
    Filtered,
}

/// What the default for unlisted ports is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultPortState {
    /// Closed.
    #[default]
    Closed,
    /// Filtered.
    Filtered,
}

/// What a filtered port sends back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilteredReply {
    /// Nothing.
    #[default]
    Silent,
    /// ICMP destination unreachable with this code (13: administratively prohibited).
    Unreachable(u8),
}

/// An inclusive port range, written `443` or `"1024-2048"`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    /// First port.
    pub start: u16,
    /// Last port (inclusive).
    pub end: u16,
}

impl fmt::Debug for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.start == self.end {
            s.serialize_u16(self.start)
        } else {
            s.serialize_str(&format!("{}-{}", self.start, self.end))
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            One(u16),
            Text(String),
        }
        match Raw::deserialize(d)? {
            Raw::One(p) => Ok(PortRange { start: p, end: p }),
            Raw::Text(t) => {
                let parse = |s: &str| {
                    s.trim()
                        .parse::<u16>()
                        .map_err(|e| serde::de::Error::custom(format!("bad port {s:?}: {e}")))
                };
                match t.split_once('-') {
                    Some((a, b)) => {
                        let (start, end) = (parse(a)?, parse(b)?);
                        if start > end {
                            return Err(serde::de::Error::custom("port range start above end"));
                        }
                        Ok(PortRange { start, end })
                    }
                    None => {
                        let p = parse(&t)?;
                        Ok(PortRange { start: p, end: p })
                    }
                }
            }
        }
    }
}

/// A set of ports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PortSet(pub Vec<PortRange>);

impl PortSet {
    /// True when `port` is in the set.
    pub fn contains(&self, port: u16) -> bool {
        self.0.iter().any(|r| r.start <= port && port <= r.end)
    }

    /// Set of single ports.
    pub fn of(ports: &[u16]) -> Self {
        PortSet(
            ports
                .iter()
                .map(|p| PortRange { start: *p, end: *p })
                .collect(),
        )
    }
}

/// Port states of one transport.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortTable {
    /// Open ports.
    #[serde(default)]
    pub open: PortSet,
    /// Filtered ports (open wins over filtered).
    #[serde(default)]
    pub filtered: PortSet,
    /// State of every other port.
    #[serde(default)]
    pub default: DefaultPortState,
}

impl PortTable {
    /// State of `port`.
    pub fn state(&self, port: u16) -> PortState {
        if self.open.contains(port) {
            PortState::Open
        } else if self.filtered.contains(port) {
            PortState::Filtered
        } else {
            match self.default {
                DefaultPortState::Closed => PortState::Closed,
                DefaultPortState::Filtered => PortState::Filtered,
            }
        }
    }
}

/// The surface one address exposes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Surface {
    /// TCP ports.
    #[serde(default)]
    pub tcp: PortTable,
    /// UDP ports.
    #[serde(default)]
    pub udp: PortTable,
    /// Reply of filtered ports.
    #[serde(default)]
    pub filtered_reply: FilteredReply,
    /// ICMP echo requests reach the host (otherwise a filter drops them).
    #[serde(default = "yes")]
    pub icmp_echo: bool,
}

fn yes() -> bool {
    true
}

impl Default for Surface {
    fn default() -> Self {
        Surface {
            tcp: PortTable::default(),
            udp: PortTable::default(),
            filtered_reply: FilteredReply::Silent,
            icmp_echo: true,
        }
    }
}

/// One decoy address served by a stack.
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// The address.
    pub address: IpAddr,
    /// Its operating-system persona.
    pub persona: Arc<NetPersona>,
    /// Its port surface.
    pub surface: Surface,
    /// Uptime of the decoy when the stack's monotonic clock reads zero. Drives timestamp
    /// clocks so that uptime inferred from TSval matches the persona's boot time.
    pub uptime_at_origin: Duration,
}

impl HostConfig {
    /// Uptime at origin for a host that booted at `boot` (wall clock), given the
    /// environment's current wall-clock and monotonic readings.
    pub fn uptime_from_boot(env: &dyn rsh_base::Env, boot: std::time::SystemTime) -> Duration {
        let up_now = env.now().duration_since(boot).unwrap_or_default();
        up_now.saturating_sub(env.monotonic())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_sets_parse_and_match() {
        let t: PortTable = serde_json::from_str(
            r#"{"open":[22,"80-81"],"filtered":["135-139"],"default":"closed"}"#,
        )
        .expect("valid");
        assert_eq!(t.state(22), PortState::Open);
        assert_eq!(t.state(81), PortState::Open);
        assert_eq!(t.state(137), PortState::Filtered);
        assert_eq!(t.state(9), PortState::Closed);
        assert!(serde_json::from_str::<PortSet>(r#"["9-1"]"#).is_err());
        assert!(serde_json::from_str::<PortSet>(r#"["x"]"#).is_err());
    }
}
