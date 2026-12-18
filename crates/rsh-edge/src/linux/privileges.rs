//! Capabilities and identity.
//!
//! The sensor needs exactly two capabilities:
//!
//! * `CAP_NET_RAW`, to create the two `AF_PACKET` sockets (capture and injection). It is
//!   checked at socket creation only and is dropped for good right after.
//! * `CAP_NET_ADMIN`, for nftables messages (checked at every send). It stays in the permitted
//!   set but not in the effective set, and is raised only around an nftables change (apply,
//!   rollback, stop).
//!
//! Started as root, the sensor additionally uses `CAP_SETUID`/`CAP_SETGID` (to switch to the
//! configured identity) and `CAP_SETPCAP` (to shrink the bounding set) during start-up only.
//! Afterwards: no supplementary groups, real/effective/saved ids set to the configured
//! uid/gid, bounding set reduced to `CAP_NET_ADMIN`, ambient and inheritable sets empty,
//! `no_new_privs` set. Every thread is created after this point, so they all inherit it.

use caps::{CapSet, Capability, CapsHashSet};
use nix::unistd::{Gid, Uid};

/// A privilege operation failed.
#[derive(Debug, thiserror::Error)]
pub enum PrivError {
    #[error("missing capability {0:?} (run as root or grant CAP_NET_RAW and CAP_NET_ADMIN)")]
    Missing(Capability),
    #[error("capabilities: {0}")]
    Caps(String),
    #[error("identity switch: {0}")]
    Identity(nix::Error),
}

fn caps_err(e: caps::errors::CapsError) -> PrivError {
    PrivError::Caps(e.to_string())
}

/// Checks that the capabilities needed for start-up are effective.
pub fn check_startup() -> Result<(), PrivError> {
    for cap in [Capability::CAP_NET_RAW, Capability::CAP_NET_ADMIN] {
        if !caps::has_cap(None, CapSet::Effective, cap).map_err(caps_err)? {
            return Err(PrivError::Missing(cap));
        }
    }
    Ok(())
}

/// What [`drop_privileges`] did, for the start-up log.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DropReport {
    pub uid: u32,
    pub gid: u32,
    pub bounding_reduced: bool,
    pub permitted: Vec<String>,
}

/// Drops everything but a permitted, non-effective `CAP_NET_ADMIN` and switches identity.
pub fn drop_privileges(uid: Option<u32>, gid: Option<u32>) -> Result<DropReport, PrivError> {
    let keep: CapsHashSet = [Capability::CAP_NET_ADMIN].into_iter().collect();
    // Bounding set first (needs CAP_SETPCAP, which an unprivileged start may not have; then
    // no_new_privs below still prevents regaining anything through exec).
    let mut bounding_reduced = true;
    for cap in caps::all() {
        if !keep.contains(&cap) && caps::drop(None, CapSet::Bounding, cap).is_err() {
            bounding_reduced = false;
        }
    }
    let switching = uid.is_some_and(|u| Uid::current().as_raw() != u)
        || gid.is_some_and(|g| Gid::current().as_raw() != g);
    if switching {
        nix::sys::prctl::set_keepcaps(true).map_err(PrivError::Identity)?;
        if let Some(g) = gid {
            nix::unistd::setgroups(&[]).map_err(PrivError::Identity)?;
            let g = Gid::from_raw(g);
            nix::unistd::setresgid(g, g, g).map_err(PrivError::Identity)?;
        }
        if let Some(u) = uid {
            let u = Uid::from_raw(u);
            nix::unistd::setresuid(u, u, u).map_err(PrivError::Identity)?;
        }
        nix::sys::prctl::set_keepcaps(false).map_err(PrivError::Identity)?;
    }
    caps::clear(None, CapSet::Ambient).map_err(caps_err)?;
    caps::clear(None, CapSet::Inheritable).map_err(caps_err)?;
    caps::clear(None, CapSet::Effective).map_err(caps_err)?;
    caps::set(None, CapSet::Permitted, &keep).map_err(caps_err)?;
    nix::sys::prctl::set_no_new_privs().map_err(PrivError::Identity)?;
    let permitted = caps::read(None, CapSet::Permitted)
        .map_err(caps_err)?
        .into_iter()
        .map(|c| c.to_string())
        .collect();
    Ok(DropReport {
        uid: Uid::current().as_raw(),
        gid: Gid::current().as_raw(),
        bounding_reduced,
        permitted,
    })
}

/// Raises `CAP_NET_ADMIN` for the duration of `f` (nftables changes).
pub fn with_net_admin<T>(f: impl FnOnce() -> T) -> Result<T, PrivError> {
    caps::raise(None, CapSet::Effective, Capability::CAP_NET_ADMIN).map_err(caps_err)?;
    let r = f();
    caps::drop(None, CapSet::Effective, Capability::CAP_NET_ADMIN).map_err(caps_err)?;
    Ok(r)
}
