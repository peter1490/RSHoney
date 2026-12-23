//! Building blocks shared by services: the honey-credential [`auth::HoneyAuth`] policy,
//! actor state stores ([`state`]), the WASM handler host ([`handlers`]) and the TLS
//! handshake capture ([`tls`]).

pub mod access;
pub mod auth;
pub mod boxed;
pub mod credentials;
pub mod datagram;
pub mod dbcommon;
pub mod descriptor;
pub mod env;
pub mod facts;
pub mod handlers;
pub mod honeytokens;
pub mod mail;
pub mod overlay;
pub mod pump;
pub mod redact;
pub mod scope;
pub mod sqlcommon;
pub mod state;
pub mod text;
pub mod tls;
pub mod window;
pub mod windows;
