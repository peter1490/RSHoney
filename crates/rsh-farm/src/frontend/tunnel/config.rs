//! `frontend.tunnel`: the hub end of the sensor tunnel and the userspace stack behind it.
//!
//! Nothing here is visible to an attacker except through the stack personas it names (rule
//! R1 at the network layer: TTL, window, options, IP ID, timestamps… come from the persona,
//! never from this file) and the port-state template (`surface`), which describes the decoy's
//! network position (closed or filtered ports). Everything else bounds what the node spends.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use rsh_edge::hub::HubLimits;
use rsh_edge::keys::PublicKey;
use rsh_netstack::{StackLimits, Surface};
use serde::{Deserialize, Serialize};

/// Where authorised sensors come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorSource {
    /// `sensors` of the signed desired state (states `active`, `provisioning`, `draining`).
    #[default]
    DesiredState,
    /// `frontend.tunnel.sensors` only.
    Config,
    /// Both (an id present in both: the desired state wins).
    Both,
}

/// A sensor listed in the node configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSensor {
    /// Identifier (events, metrics, the hub).
    pub id: String,
    /// WireGuard public key (base64).
    pub public_key: PublicKey,
    /// Decoy addresses this sensor carries.
    pub addresses: Vec<IpAddr>,
    /// Pre-shared key file (base64; mode 0600 or stricter).
    #[serde(default)]
    pub preshared_key_file: Option<PathBuf>,
}

/// Which stack persona answers for a decoy address.
///
/// Personas are catalogue descriptors of kind `netstack` (`catalog.descriptors.netstack.<name>`
/// or `<catalog.descriptors_dir>/netstack/<name>.yaml`): rsh-netstack `NetPersona` YAML.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackPersonas {
    /// Persona of addresses nothing else names.
    #[serde(default)]
    pub default: Option<String>,
    /// Per decoy persona id (`prs_…`).
    #[serde(default)]
    pub by_persona: BTreeMap<String, String>,
    /// Per decoy address (wins over the others except the decoy label).
    #[serde(default)]
    pub by_address: BTreeMap<IpAddr, String>,
}

/// Decoy label naming the stack persona of its addresses (wins over the configuration).
pub const NET_PERSONA_LABEL: &str = "rsh.net-persona";

/// The tunnel's own bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TunnelLimits {
    /// Decoy addresses served through the tunnel (one userspace stack each).
    pub max_addresses: usize,
    /// Largest inner packet accepted from a sensor.
    pub max_inner_packet: usize,
    /// Packets per second accepted from one sensor (all its decoy addresses).
    pub per_sensor_pps: u64,
    /// Burst of the per-sensor rate.
    pub per_sensor_burst: u64,
    /// Remote addresses tracked by the reflection guard.
    pub max_flows: usize,
    /// Decoy addresses tracked per remote address.
    pub max_pairs_per_flow: usize,
    /// A remote address silent for this long is forgotten (the node stops answering it).
    pub flow_idle_ms: u64,
    /// Bytes a spoofed source could trigger (SYN-ACK, RST, ICMP, UDP) per byte received.
    pub amplification_ratio: u64,
    /// Such bytes allowed before the ratio applies.
    pub amplification_allowance_bytes: u64,
    /// A stack persona whose next initial sequence number takes fewer than 2^this equally
    /// likely values, for someone who sampled the previous one from a connection of their
    /// own, is *predictable*: a blind spoofer can complete a handshake on its addresses, so
    /// every packet they send (established segments included) stays inside the
    /// amplification budget for the whole connection. 0 to 32.
    pub unpredictable_isn_bits: u32,
    /// Packets queued towards one address's stack; beyond, dropped and counted.
    pub stack_queue: usize,
    /// Typed tunnel events kept in memory for `status`.
    pub events_kept: usize,
    /// `address_not_owned` events: at most one per sensor per this interval (all drops are
    /// counted).
    pub not_owned_event_interval_ms: u64,
    /// Client SYNs kept until their connection is handed to the node (the raw material of a
    /// TCP fingerprint, attached to the session's connection-open event); the oldest is
    /// forgotten first (a SYN flood never completes).
    pub client_syns_kept: usize,
    /// Tunnel events queued for the bus (beyond: not published, counted in
    /// `rsh_farm_tunnel_events_unpublished`).
    pub bus_queue: usize,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            max_addresses: 256,
            max_inner_packet: 65_535,
            per_sensor_pps: 20_000,
            per_sensor_burst: 40_000,
            max_flows: 65_536,
            max_pairs_per_flow: 8,
            flow_idle_ms: 600_000,
            amplification_ratio: 12,
            amplification_allowance_bytes: 4096,
            unpredictable_isn_bits: 24,
            stack_queue: 1024,
            events_kept: 1024,
            not_owned_event_interval_ms: 10_000,
            client_syns_kept: 4096,
            bus_queue: 1024,
        }
    }
}

/// Sizes of the userspace stack's application side, per address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BridgeSizes {
    /// Receive buffer per connection.
    pub stream_rx_buffer: usize,
    /// Send buffer per connection.
    pub stream_tx_buffer: usize,
    /// Established connections waiting for the node, per port.
    pub accept_queue: usize,
    /// Datagrams queued per UDP port.
    pub udp_queue: usize,
    /// Replies queued per UDP port.
    pub udp_reply_queue: usize,
}

impl Default for BridgeSizes {
    fn default() -> Self {
        Self {
            stream_rx_buffer: 64 * 1024,
            stream_tx_buffer: 64 * 1024,
            accept_queue: 16,
            udp_queue: 256,
            udp_reply_queue: 256,
        }
    }
}

/// Uptime the stack reports (TCP timestamps) when a decoy address starts: drawn once per
/// address between `min_secs` and `max_secs` from the node's randomness, then kept across
/// restarts (the address's boot time is stored under the node's state directory, so the
/// uptime keeps growing with wall time).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UptimeRange {
    /// Least uptime.
    pub min_secs: u64,
    /// Greatest uptime.
    pub max_secs: u64,
}

impl Default for UptimeRange {
    fn default() -> Self {
        Self {
            min_secs: 3 * 86_400,
            max_secs: 40 * 86_400,
        }
    }
}

/// Per-address stack limits for the tunnel (smaller than rsh-netstack's single-host defaults:
/// one stack runs per decoy address).
pub fn default_stack_limits() -> StackLimits {
    StackLimits {
        max_connections: 1024,
        max_half_open: 256,
        max_half_open_per_source: 32,
        max_connections_per_source: 64,
        max_time_wait: 512,
        max_reassembly_segments: 32,
        max_buffered_bytes: 16 * 1024 * 1024,
        max_events_per_call: 256,
        rate_limit_buckets: 1024,
        max_transmit_per_call: 1024,
    }
}

/// `frontend.tunnel`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// UDP address the hub listens on (sensors connect to it).
    pub listen: SocketAddr,
    /// The hub's WireGuard private key (base64; mode 0600 or stricter). Never logged.
    pub private_key_file: PathBuf,
    /// Where authorised sensors come from.
    #[serde(default)]
    pub sensors_from: SensorSource,
    /// Sensors listed here (used with `sensors_from: config` or `both`).
    #[serde(default)]
    pub sensors: Vec<ConfigSensor>,
    /// Only desired-state sensors of these groups (empty: every group).
    #[serde(default)]
    pub sensor_groups: Vec<String>,
    /// Pre-shared key files of desired-state sensors, by sensor id.
    #[serde(default)]
    pub preshared_key_files: BTreeMap<String, PathBuf>,
    /// Stack persona per decoy address.
    #[serde(default)]
    pub stack_personas: StackPersonas,
    /// Port-state template of every decoy address: what unlisted TCP and UDP ports are
    /// (closed or filtered), filtered ports, the filtered reply and ICMP echo. Its `open`
    /// lists are ignored: the open ports are the decoy's surfaces.
    #[serde(default)]
    pub surface: Surface,
    /// Uptime range of new decoy addresses.
    #[serde(default)]
    pub uptime: UptimeRange,
    /// Endpoints whose address no tunnel sensor carries are bound on kernel sockets, as with
    /// `frontend.kind: socket` (otherwise they are reported unbound).
    #[serde(default)]
    pub socket_for_unowned: bool,
    /// Hub limits (sensors, handshake rate, liveness, queues).
    #[serde(default)]
    pub hub: HubLimits,
    /// Userspace stack limits, per decoy address.
    #[serde(default = "default_stack_limits")]
    pub stack: StackLimits,
    /// Application-side buffers of the stack.
    #[serde(default)]
    pub bridge: BridgeSizes,
    /// The tunnel's own bounds.
    #[serde(default)]
    pub limits: TunnelLimits,
}

impl TunnelConfig {
    /// A configuration with defaults around `listen` and `private_key_file`.
    pub fn new(listen: SocketAddr, private_key_file: PathBuf) -> Self {
        Self {
            listen,
            private_key_file,
            sensors_from: SensorSource::default(),
            sensors: Vec::new(),
            sensor_groups: Vec::new(),
            preshared_key_files: BTreeMap::new(),
            stack_personas: StackPersonas::default(),
            surface: Surface::default(),
            uptime: UptimeRange::default(),
            socket_for_unowned: false,
            hub: HubLimits::default(),
            stack: default_stack_limits(),
            bridge: BridgeSizes::default(),
            limits: TunnelLimits::default(),
        }
    }

    /// Refuses settings that cannot work (never reads a key file).
    pub fn validate(&self) -> Result<(), String> {
        let l = &self.limits;
        if l.max_addresses == 0
            || l.max_inner_packet < 20
            || l.per_sensor_pps == 0
            || l.per_sensor_burst == 0
            || l.max_flows == 0
            || l.max_pairs_per_flow == 0
            || l.flow_idle_ms == 0
            || l.stack_queue == 0
            || l.events_kept == 0
        {
            return Err(
                "frontend.tunnel.limits: bounds must be positive (max_inner_packet ≥ 20)".into(),
            );
        }
        if l.unpredictable_isn_bits > 32 {
            return Err("frontend.tunnel.limits.unpredictable_isn_bits: at most 32".into());
        }
        let b = &self.bridge;
        if b.stream_rx_buffer == 0
            || b.stream_tx_buffer == 0
            || b.accept_queue == 0
            || b.udp_queue == 0
            || b.udp_reply_queue == 0
        {
            return Err("frontend.tunnel.bridge: sizes must be positive".into());
        }
        if self.uptime.min_secs > self.uptime.max_secs {
            return Err("frontend.tunnel.uptime: min_secs above max_secs".into());
        }
        if self.hub.max_sensors == 0 || self.hub.inbound_queue == 0 || self.hub.outbound_queue == 0
        {
            return Err("frontend.tunnel.hub: max_sensors and queues must be positive".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        for s in &self.sensors {
            if s.id.is_empty() || s.id.len() > 128 {
                return Err("frontend.tunnel.sensors: ids must be 1..=128 characters".into());
            }
            if !ids.insert(s.id.as_str()) {
                return Err(format!("frontend.tunnel.sensors: {} listed twice", s.id));
            }
        }
        if self.sensors_from == SensorSource::Config && self.sensors.is_empty() {
            return Err("frontend.tunnel: sensors_from is config but no sensor is listed".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_with_defaults_and_refuses_unknown_fields() {
        let yaml = r#"
listen: "127.0.0.1:0"
private_key_file: /etc/rsh-farm/tunnel.key
surface:
  tcp: { default: filtered }
  icmp_echo: false
"#;
        let c: TunnelConfig = serde_yaml_ng::from_str(yaml).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.sensors_from, SensorSource::DesiredState);
        assert_eq!(c.limits, TunnelLimits::default());
        assert_eq!(c.stack, default_stack_limits());
        assert!(!c.surface.icmp_echo);
        assert!(c.validate().is_ok());
        assert!(
            serde_yaml_ng::from_str::<TunnelConfig>(
                "listen: \"127.0.0.1:0\"\nprivate_key_file: k\nkey: x\n"
            )
            .is_err()
        );
        let mut bad = c.clone();
        bad.limits.max_flows = 0;
        assert!(bad.validate().is_err());
        let mut bad = c;
        bad.sensors_from = SensorSource::Config;
        assert!(bad.validate().is_err());
    }
}
