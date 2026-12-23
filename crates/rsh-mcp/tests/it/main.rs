//! Integration tests (one binary: disk is tight).
//!
//! The API is an in-process HTTP server on 127.0.0.1:0 that validates every request against
//! schemas/openapi.json and fails anything that is not a GET of an operation this server may
//! request. The MCP client speaks newline-delimited JSON-RPC over an in-memory duplex stream, or
//! over the streamable-HTTP transport on a loopback port. No internet, no Docker.

mod contract;
mod hostile;
mod optin;
mod protocol;
mod safety;
mod schema;
mod support;
mod transport;
