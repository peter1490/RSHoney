//! Integration tests (one binary: disk is tight).
//!
//! The API is an in-process HTTP server on 127.0.0.1:0 that validates every request against
//! schemas/openapi.json and fails anything that is not a GET of an `assist` operation; the MCP
//! client speaks newline-delimited JSON-RPC over an in-memory duplex stream. No internet, no
//! Docker.

mod contract;
mod hostile;
mod protocol;
mod safety;
mod support;
