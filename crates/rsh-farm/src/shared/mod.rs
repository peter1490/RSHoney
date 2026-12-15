//! Building blocks shared by services: the honey-credential [`auth::HoneyAuth`] policy,
//! actor state stores ([`state`]), the WASM handler host ([`handlers`]) and the TLS
//! handshake capture ([`tls`]).

pub mod auth;
pub mod handlers;
pub mod honeytokens;
pub mod state;
pub mod tls;
