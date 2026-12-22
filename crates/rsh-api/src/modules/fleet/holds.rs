//! What the engaged kill switches hold, and refusing changes that would slip out from under
//! them.
//!
//! A switch stops objects by what they are: a sensor by its identifier or group, a decoy by
//! its identifier, group or the sensor it is on. One person could undo that with an ordinary
//! edit: a second record with the stopped sensor's tunnel key, or the stopped decoy moved to
//! another group. So a switch also *holds* the keys and addresses of what it stops. A held
//! object keeps its key, addresses and group and cannot be deleted, and nothing the switch does
//! not cover may take a held key or address. Releasing takes two persons; so does getting
//! round it.

use std::net::IpAddr;

use rsh_core::fleet::{Decoy, NodeState, Sensor};

use super::model::{KillSwitch, KillSwitchScope};
use super::state::{covers_decoy, covers_sensor, engaged_switches, records};
use crate::app::Ctx;
use crate::error::{ApiError, ErrorCode};

/// The engaged switches and the records they are judged against, oldest record first.
pub(super) struct Holds {
    pub engaged: Vec<KillSwitch>,
    pub sensors: Vec<Sensor>,
    pub decoys: Vec<Decoy>,
}

fn held(k: &KillSwitch, what: &str) -> ApiError {
    ApiError::new(ErrorCode::Conflict).detail(format!(
        "kill switch {} holds {what}; releasing it takes a two-person `killswitch.release` \
         request",
        k.id
    ))
}

impl Holds {
    pub async fn load(ctx: &Ctx) -> Result<Self, ApiError> {
        Ok(Self {
            engaged: engaged_switches(ctx).await?,
            sensors: records::<Sensor>(ctx).await?,
            decoys: records::<Decoy>(ctx).await?,
        })
    }

    fn covers_sensor(&self, k: &KillSwitch, s: &Sensor) -> bool {
        covers_sensor(k, s)
    }

    fn covers_decoy(&self, k: &KillSwitch, d: &Decoy) -> bool {
        covers_decoy(k, d, self.sensors.iter())
    }

    /// Whether another sensor `k` stops has tunnel key `key`.
    fn holds_key(&self, k: &KillSwitch, key: &str, except: &Sensor) -> bool {
        self.sensors
            .iter()
            .any(|o| o.id != except.id && o.tunnel_public_key == key && covers_sensor(k, o))
    }

    /// Whether a sensor other than `except` that `k` stops owns `address`.
    fn sensor_holds(&self, k: &KillSwitch, address: IpAddr, except: Option<&Sensor>) -> bool {
        self.sensors.iter().any(|o| {
            except.is_none_or(|e| e.id != o.id)
                && o.addresses.contains(&address)
                && covers_sensor(k, o)
        })
    }

    /// Whether a decoy other than `except` that `k` stops uses `address`.
    fn decoy_holds(&self, k: &KillSwitch, address: IpAddr, except: Option<&Decoy>) -> bool {
        self.decoys.iter().any(|o| {
            except.is_none_or(|e| e.id != o.id)
                && o.addresses.contains(&address)
                && self.covers_decoy(k, o)
        })
    }

    /// The switch that keeps sensor `s` stopped: one that covers it, or one that covers a
    /// sensor whose tunnel key or address it carries.
    pub fn stops_sensor(&self, s: &Sensor) -> Option<&KillSwitch> {
        self.engaged.iter().find(|k| {
            self.covers_sensor(k, s)
                || self.holds_key(k, &s.tunnel_public_key, s)
                || s.addresses
                    .iter()
                    .any(|a| self.sensor_holds(k, *a, Some(s)))
        })
    }

    /// The switch that keeps decoy `d` stopped: one that covers it, or one that covers a
    /// decoy whose address it uses.
    pub fn stops_decoy(&self, d: &Decoy) -> Option<&KillSwitch> {
        self.engaged.iter().find(|k| {
            self.covers_decoy(k, d)
                || d.addresses
                    .iter()
                    .any(|a| self.decoy_holds(k, *a, Some(d)))
        })
    }

    /// Refuses the sensor `new` (`old`: what it replaces) when the change would get round a
    /// switch.
    pub fn check_sensor(&self, old: Option<&Sensor>, new: &Sensor) -> Result<(), ApiError> {
        if let Some(old) = old {
            let same = old.tunnel_public_key == new.tunnel_public_key
                && old.addresses == new.addresses
                && old.group == new.group;
            let stopped = matches!(new.state, NodeState::Down | NodeState::Retired)
                || new.state == old.state;
            let covering = self.engaged.iter().find(|k| {
                // A global switch covers whatever takes this record's place as well, so
                // nothing escapes it by a change of identity.
                self.covers_sensor(k, old)
                    && (!stopped || (!same && k.scope != KillSwitchScope::Global))
            });
            if let Some(k) = covering {
                return Err(held(
                    k,
                    "this sensor: its tunnel key, addresses and group stay, and it stays down",
                ));
            }
        }
        let new_key = old.is_none_or(|o| o.tunnel_public_key != new.tunnel_public_key);
        for k in &self.engaged {
            // A switch that covers the result takes it along; nothing escapes.
            if self.covers_sensor(k, new) {
                continue;
            }
            if new_key && self.holds_key(k, &new.tunnel_public_key, new) {
                return Err(held(k, "this tunnel key"));
            }
            for a in &new.addresses {
                if old.is_none_or(|o| !o.addresses.contains(a))
                    && (self.sensor_holds(k, *a, Some(new)) || self.decoy_holds(k, *a, None))
                {
                    return Err(held(k, &format!("the address {a}")));
                }
            }
        }
        Ok(())
    }

    /// Refuses the decoy `new` (`old`: what it replaces) when the change would get round a
    /// switch.
    pub fn check_decoy(&self, old: Option<&Decoy>, new: &Decoy) -> Result<(), ApiError> {
        if let Some(old) = old
            && (old.addresses != new.addresses || old.sensor_group != new.sensor_group)
            && let Some(k) = self
                .engaged
                .iter()
                .find(|k| k.scope != KillSwitchScope::Global && self.covers_decoy(k, old))
        {
            return Err(held(k, "this decoy: its addresses and sensor group stay"));
        }
        for k in &self.engaged {
            if self.covers_decoy(k, new) {
                continue;
            }
            for a in &new.addresses {
                if old.is_none_or(|o| !o.addresses.contains(a))
                    && self.decoy_holds(k, *a, Some(new))
                {
                    return Err(held(k, &format!("the address {a}")));
                }
            }
        }
        Ok(())
    }

    /// Refuses deleting a sensor a switch covers: without its record the switch no longer
    /// knows its key and addresses.
    pub fn check_delete_sensor(&self, s: &Sensor) -> Result<(), ApiError> {
        match self
            .engaged
            .iter()
            .find(|k| k.scope != KillSwitchScope::Global && self.covers_sensor(k, s))
        {
            Some(k) => Err(held(k, "this sensor")),
            None => Ok(()),
        }
    }

    /// Refuses deleting a decoy a switch covers, for the same reason.
    pub fn check_delete_decoy(&self, d: &Decoy) -> Result<(), ApiError> {
        match self
            .engaged
            .iter()
            .find(|k| k.scope != KillSwitchScope::Global && self.covers_decoy(k, d))
        {
            Some(k) => Err(held(k, "this decoy")),
            None => Ok(()),
        }
    }
}
