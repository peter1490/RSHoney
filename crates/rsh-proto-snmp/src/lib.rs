//! `rsh-proto-snmp` — a persona-driven SNMP agent emulator for decoy network devices.
//!
//! The crate is a sans-IO state machine (design rule 5): the caller owns the UDP socket,
//! feeds datagrams to [`SnmpAgent::handle_datagram`] and sends the [`Transmit`]s it
//! returns, and calls [`SnmpAgent::handle_timeout`] when [`SnmpAgent::poll_timeout`] says
//! so. Time and randomness come only from [`rsh_base::Env`].
//!
//! Everything observable is data:
//!
//! * [`SnmpPersona`] — versions, communities, views, v3 engine and users, byte-level
//!   encoding and decoding tolerances, error behaviour at every edge, timing, and the abuse
//!   controls (amplification cap, rate budgets, state bounds);
//! * [`ObjectStore`] — the object instances of the reference device with their exact value
//!   encodings, loaded from a [`TreeDescriptor`], usually produced by [`import::import_walk`]
//!   from the numeric output of a walk tool.
//!
//! Telemetry (credentials, requests and their walk pattern, sets, notifications, anomalies)
//! goes to an [`SnmpObserver`].
//!
//! SNMP over TCP (RFC 3430) goes through [`serve_connection`], which feeds the same agent.
//!
//! Module map: [`ber`] (codec), [`value`], [`oid`], [`message`] (v1/v2c/v3 messages and
//! PDUs), [`usm`] (key localisation, HMAC, DES/3DES/AES privacy), [`store`], [`view`],
//! [`persona`], [`agent`], [`event`], [`stats`], [`import`], [`limits`].
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod agent;
pub mod ber;
mod dynamic;
pub mod event;
pub mod import;
pub mod limits;
pub mod message;
pub mod mib;
pub mod oid;
pub mod persona;
pub mod stats;
pub mod store;
pub mod stream;
pub mod usm;
pub mod value;
pub mod view;

pub use agent::{
    AgentConfig, AgentError, AmplificationWarning, NotificationCounters, SERVICE, SnmpAgent,
    Transmit,
};
pub use event::{CollectingObserver, NullObserver, SnmpEvent, SnmpObserver};
pub use oid::Oid;
pub use persona::{PersonaError, SnmpPersona};
pub use store::{ObjectStore, StoreError, TreeDescriptor};
pub use stream::{StreamEnd, StreamError, StreamSummary, serve_connection};
pub use value::{Value, ValueType};
