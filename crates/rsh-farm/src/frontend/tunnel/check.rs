//! `--check` for `frontend.tunnel`: key files readable (errors name the path, never a key),
//! sensors authorisable, addresses owned once, stack personas loadable and accepted by
//! rsh-netstack, and a warning for every address whose persona draws predictable initial
//! sequence numbers. Shows the hub's public key only.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_core::fleet::DesiredState;
use rsh_netstack::{HostConfig, Stack, StackConfig};
use serde::Serialize;

use super::config::TunnelConfig;
use super::host::parse_persona;
use super::sensors::{self, Owner};
use crate::catalog::Catalog;

/// The tunnel part of the `--check` report.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct TunnelCheck {
    /// UDP address the hub would listen on.
    pub listen: String,
    /// The hub's public key (what sensors pin), when its private key file is usable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Sensors that would be authorised.
    pub sensors: Vec<String>,
    /// Decoy addresses and the stack persona that would answer for them.
    pub addresses: Vec<String>,
    /// Fatal findings.
    pub errors: Vec<String>,
    /// Other findings.
    pub warnings: Vec<String>,
}

/// Checks `cfg` against the catalogue and `state` (the decoy addresses this node serves are
/// `served`).
pub fn check(
    cfg: &TunnelConfig,
    catalog: &Catalog,
    state: Option<&DesiredState>,
    served: &[IpAddr],
    env: Arc<dyn Env>,
) -> TunnelCheck {
    let mut out = TunnelCheck {
        listen: cfg.listen.to_string(),
        ..TunnelCheck::default()
    };
    if let Err(e) = cfg.validate() {
        out.errors.push(e);
    }
    match rsh_edge::keys::load_private_key(&cfg.private_key_file) {
        Ok(k) => out.public_key = Some(k.public_key().to_base64()),
        Err(e) => out
            .errors
            .push(format!("frontend.tunnel.private_key_file: {e}")),
    }
    let plan = sensors::plan(cfg, state);
    for (id, reason) in &plan.refused {
        out.errors.push(format!("sensor {id}: {reason}"));
    }
    for (id, s) in &plan.sensors {
        if let Some(p) = &s.preshared_key_file
            && let Err(e) = rsh_edge::keys::load_preshared_key(p)
        {
            out.errors.push(format!("sensor {id}: pre-shared key: {e}"));
        }
        out.sensors.push(id.clone());
    }
    if plan.sensors.len() > cfg.hub.max_sensors {
        out.errors.push(format!(
            "{} sensors exceed frontend.tunnel.hub.max_sensors ({})",
            plan.sensors.len(),
            cfg.hub.max_sensors
        ));
    }
    let routes = sensors::routes(
        plan.sensors
            .iter()
            .map(|(id, s)| (id.as_str(), s.addresses.as_slice())),
    );
    let chosen = sensors::stack_personas(cfg, state);
    let mut personas: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut tunnel_addresses = 0usize;
    for a in served.iter().collect::<BTreeSet<_>>() {
        match routes.get(a) {
            None if cfg.socket_for_unowned => {}
            None => out.warnings.push(format!(
                "decoy address {a}: no tunnel sensor carries it; its endpoints stay unbound"
            )),
            Some(Owner::Conflict(ids)) => out.errors.push(format!(
                "decoy address {a}: claimed by several sensors ({})",
                ids.join(", ")
            )),
            Some(Owner::Sensor(_)) => {
                tunnel_addresses = tunnel_addresses.saturating_add(1);
                match sensors::persona_for(cfg, &chosen, *a) {
                    Some(p) => {
                        out.addresses.push(format!("{a} {p}"));
                        personas.entry(p).or_default().push(*a);
                    }
                    None => out.errors.push(format!(
                        "decoy address {a}: no stack persona (frontend.tunnel.stack_personas)"
                    )),
                }
            }
        }
    }
    if tunnel_addresses > cfg.limits.max_addresses {
        out.errors.push(format!(
            "{tunnel_addresses} tunnel addresses exceed frontend.tunnel.limits.max_addresses ({})",
            cfg.limits.max_addresses
        ));
    }
    for (name, addresses) in personas {
        let persona = catalog
            .descriptor("netstack", &name)
            .map_err(|e| e.to_string())
            .and_then(|t| parse_persona(&t));
        let persona = match persona {
            Ok(p) => Arc::new(p),
            Err(e) => {
                out.errors.push(format!("stack persona {name}: {e}"));
                continue;
            }
        };
        if let Some(reason) =
            super::flows::predictable_isn(&persona.tcp.isn, cfg.limits.unpredictable_isn_bits)
        {
            let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
            out.warnings.push(format!(
                "stack persona {name} (decoy addresses {}): predictable initial sequence numbers ({reason}); a blind spoofer can complete handshakes, so every reply on these addresses, established connections included, stays inside the amplification budget (frontend.tunnel.limits.amplification_allowance_bytes + amplification_ratio × bytes received)",
                list.join(", ")
            ));
        }
        // One probe per address family the persona serves (documentation addresses).
        let mut probes: Vec<IpAddr> = Vec::new();
        if addresses.iter().any(IpAddr::is_ipv4) {
            probes.push(IpAddr::from([192, 0, 2, 1]));
        }
        if addresses.iter().any(IpAddr::is_ipv6) {
            probes.push(IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]));
        }
        for address in probes {
            let probe = StackConfig {
                hosts: vec![HostConfig {
                    address,
                    persona: persona.clone(),
                    surface: cfg.surface.clone(),
                    uptime_at_origin: Duration::from_secs(cfg.uptime.min_secs),
                }],
                limits: cfg.stack.clone(),
            };
            if let Err(e) = Stack::new(probe, env.clone()) {
                out.errors
                    .push(format!("stack persona {name} ({address}): {e}"));
            }
        }
    }
    out
}
