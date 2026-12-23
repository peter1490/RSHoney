//! The HTTP/2 observation tool: a frame-level client ([`client`]) that runs [`probes`]
//! against a TLS server ([`observe`]), and what compiles an observation into a persona
//! ([`compile`]), serves a persona for comparison ([`replay`]) and compares ([`diff`]).

pub mod client;
pub mod compile;
pub mod diff;
pub mod model;
pub mod observe;
pub mod probes;
pub mod replay;
