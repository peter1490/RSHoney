//! Which sensors the hub authorises, which decoy address each carries, and which stack persona
//! answers for each address. Pure functions of the configuration and the desired state.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use rsh_core::fleet::{DesiredState, NodeState, Sensor};
use rsh_edge::keys::PublicKey;

use super::config::{NET_PERSONA_LABEL, SensorSource, TunnelConfig};
use super::events::SensorOrigin;

/// One sensor to authorise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedSensor {
    /// Identifier (the hub delivers it with every packet).
    pub id: String,
    /// WireGuard public key.
    pub public_key: PublicKey,
    /// Decoy addresses it carries.
    pub addresses: Vec<IpAddr>,
    /// Pre-shared key file.
    pub preshared_key_file: Option<PathBuf>,
    /// Origin.
    pub origin: SensorOrigin,
}

/// The sensors to authorise and the ones that could not be.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SensorPlan {
    /// By id.
    pub sensors: BTreeMap<String, PlannedSensor>,
    /// `(id, reason)` of sensors listed but refused (bad key).
    pub refused: Vec<(String, String)>,
}

/// Whether a desired-state sensor keeps its key authorised. `down` means unreachable, not
/// revoked: the key stays. A kill switch is `killed`, whatever the state.
fn authorised(sensor: &Sensor) -> bool {
    !sensor.killed && !matches!(sensor.state, NodeState::Retired)
}

/// The sensors `cfg` and `state` authorise.
pub fn plan(cfg: &TunnelConfig, state: Option<&DesiredState>) -> SensorPlan {
    let mut out = SensorPlan::default();
    if matches!(cfg.sensors_from, SensorSource::Config | SensorSource::Both) {
        for s in &cfg.sensors {
            out.sensors.insert(
                s.id.clone(),
                PlannedSensor {
                    id: s.id.clone(),
                    public_key: s.public_key,
                    addresses: s.addresses.clone(),
                    preshared_key_file: s.preshared_key_file.clone(),
                    origin: SensorOrigin::Config,
                },
            );
        }
    }
    if matches!(
        cfg.sensors_from,
        SensorSource::DesiredState | SensorSource::Both
    ) && let Some(state) = state
    {
        for s in &state.sensors {
            if !cfg.sensor_groups.is_empty() && !cfg.sensor_groups.contains(&s.group) {
                continue;
            }
            let id = s.id.to_string();
            if !authorised(s) {
                // Also when the configuration lists it.
                if s.killed {
                    out.sensors.remove(&id);
                }
                continue;
            }
            match PublicKey::from_base64(s.tunnel_public_key.trim()) {
                Ok(public_key) => {
                    out.sensors.insert(
                        id.clone(),
                        PlannedSensor {
                            preshared_key_file: cfg.preshared_key_files.get(&id).cloned(),
                            id,
                            public_key,
                            addresses: s.addresses.clone(),
                            origin: SensorOrigin::DesiredState,
                        },
                    );
                }
                Err(_) => out
                    .refused
                    .push((id, "tunnel_public_key is not a 32-byte base64 key".into())),
            }
        }
    }
    out
}

/// Who carries a decoy address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// One sensor.
    Sensor(Arc<str>),
    /// Several sensors claim it: packets for it are dropped from all of them.
    Conflict(Vec<String>),
}

/// Address → owner, from the authorised sensors.
pub fn routes<'a>(
    sensors: impl Iterator<Item = (&'a str, &'a [IpAddr])>,
) -> HashMap<IpAddr, Owner> {
    let mut claims: BTreeMap<IpAddr, BTreeSet<&str>> = BTreeMap::new();
    for (id, addrs) in sensors {
        for a in addrs {
            claims.entry(*a).or_default().insert(id);
        }
    }
    claims
        .into_iter()
        .map(|(a, ids)| {
            let owner = if ids.len() == 1 {
                match ids.iter().next() {
                    Some(id) => Owner::Sensor(Arc::from(*id)),
                    None => Owner::Conflict(Vec::new()),
                }
            } else {
                Owner::Conflict(ids.into_iter().map(str::to_owned).collect())
            };
            (a, owner)
        })
        .collect()
}

/// Stack persona name of every decoy address of `state` (and of the addresses named in
/// `stack_personas.by_address`): the decoy label `rsh.net-persona`, then `by_address`, then
/// `by_persona[decoy persona id]`, then `default`.
pub fn stack_personas(cfg: &TunnelConfig, state: Option<&DesiredState>) -> HashMap<IpAddr, String> {
    let sp = &cfg.stack_personas;
    let mut out: HashMap<IpAddr, String> =
        sp.by_address.iter().map(|(a, n)| (*a, n.clone())).collect();
    if let Some(state) = state {
        for d in &state.decoys {
            let label = d.labels.get(NET_PERSONA_LABEL).filter(|v| !v.is_empty());
            for a in &d.addresses {
                let name = label
                    .or_else(|| sp.by_address.get(a))
                    .or_else(|| sp.by_persona.get(&d.persona.to_string()))
                    .or(sp.default.as_ref());
                if let Some(n) = name {
                    out.insert(*a, n.clone());
                }
            }
        }
    }
    out
}

/// Stack persona of `address`: the computed one, else the configured default.
pub fn persona_for(
    cfg: &TunnelConfig,
    chosen: &HashMap<IpAddr, String>,
    address: IpAddr,
) -> Option<String> {
    chosen
        .get(&address)
        .cloned()
        .or_else(|| cfg.stack_personas.default.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> PublicKey {
        PublicKey([b; 32])
    }

    #[test]
    fn conflicting_claims_belong_to_nobody() {
        let a: IpAddr = "192.0.2.10".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let b: IpAddr = "192.0.2.11".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let one = [a, b];
        let two = [b];
        let r = routes([("s1", &one[..]), ("s2", &two[..])].into_iter());
        assert_eq!(r.get(&a), Some(&Owner::Sensor(Arc::from("s1"))));
        assert_eq!(
            r.get(&b),
            Some(&Owner::Conflict(vec!["s1".into(), "s2".into()]))
        );
    }

    #[test]
    fn config_sensors_are_planned_and_desired_state_needs_a_state() {
        let mut cfg = TunnelConfig::new(
            "127.0.0.1:0"
                .parse()
                .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            "k".into(),
        );
        cfg.sensors_from = SensorSource::Config;
        cfg.sensors.push(super::super::config::ConfigSensor {
            id: "edge-1".into(),
            public_key: key(7),
            addresses: vec![IpAddr::from([192, 0, 2, 20])],
            preshared_key_file: None,
        });
        let p = plan(&cfg, None);
        assert_eq!(p.sensors.len(), 1);
        assert_eq!(
            p.sensors.get("edge-1").map(|s| s.origin),
            Some(SensorOrigin::Config)
        );
        cfg.sensors_from = SensorSource::DesiredState;
        assert!(plan(&cfg, None).sensors.is_empty());
    }
}
