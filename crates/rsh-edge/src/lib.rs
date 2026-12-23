//! `rsh-edge` — the RSHoney edge sensor and the farm-side tunnel hub.
//!
//! A sensor owns the public or internal addresses of decoys. Every IP packet addressed to
//! them is delivered **unmodified** through a WireGuard tunnel to a farm node, where a
//! user-space network stack answers as the emulated product; replies come back through the
//! tunnel and leave from the decoy address exactly as the farm built them (docs/02 §2.1).
//! The sensor adds, changes and answers nothing by itself: anything it did would be a
//! fingerprint. It holds a tunnel key and nothing else; losing it loses only reachability.
//!
//! # Layout
//!
//! Portable, sans-IO, fully tested on any OS:
//!
//! * [`packet`] — bounds-checked classification of raw IP packets;
//! * [`decoy`] — the decoy address set;
//! * [`select`] — rendezvous hashing of sources onto farm nodes;
//! * [`frame`] — what travels inside the tunnel (data bare; a small control envelope);
//! * [`tunnel`] — one WireGuard tunnel (boringtun, driven sans-IO) with direction and
//!   liveness rules;
//! * [`path`] — the full-size requirement and the path probe;
//! * [`bpf`] — the classic BPF capture filter built from the decoy set;
//! * [`limit`] — capture and reply caps;
//! * [`sensor`] — the sensor core; [`hub`] — the farm-side hub (+ a tokio runner);
//! * [`revocation`] — the hub's revocation list on disk;
//! * [`config`], [`control`] (signed desired state), [`kill`] (signed kill list), [`keys`],
//!   [`event`], [`heartbeat`];
//! * [`host`] — the addresses of the sensor's own network, which no document may capture.
//!
//! Linux only ([`linux`], compiled out elsewhere): AF_PACKET capture and injection, the
//! nftables netdev-ingress drop table, ARP / neighbour-discovery claims, privilege dropping
//! and the runtime loop.
#![deny(unsafe_code)]

mod atomic;
pub mod bpf;
pub mod claim;
pub mod config;
pub mod control;
pub mod decoy;
pub mod event;
pub mod frame;
pub mod heartbeat;
pub mod host;
pub mod hub;
pub mod keys;
pub mod kill;
pub mod limit;
pub mod nftables;
pub mod packet;
pub mod path;
pub mod revocation;
pub mod select;
pub mod sensor;
pub mod tunnel;

#[cfg(target_os = "linux")]
pub mod linux;

pub use config::SensorConfig;
pub use event::{EdgeEvent, EdgeObserver};
pub use hub::{Hub, HubConfig, HubHandle, HubPacket, HubReceiver};
pub use sensor::{SensorCore, SensorIo};
