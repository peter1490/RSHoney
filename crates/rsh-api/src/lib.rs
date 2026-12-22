//! RSHoney control-plane API: the API behind the console, the command line, automation and
//! the nodes' desired-state pull. See the crate README and `MODULES.md`.
//!
//! * [`app::ApiBuilder`] assembles the application from injected ports (in-memory defaults).
//! * [`server::serve`] serves it on a bound listener.
//! * [`contract`] holds the operation registry the router and the OpenAPI document share.
#![forbid(unsafe_code)]

pub(crate) mod macros;

pub mod app;
pub mod audit;
pub mod auth;
pub mod authz;
pub mod backend;
pub mod config;
pub mod connectors;
pub mod contract;
pub mod deploy;
pub mod dev;
pub mod error;
pub mod etag;
pub mod http;
pub mod ids;
pub mod inventory;
pub mod list;
pub mod metrics;
pub mod modules;
pub mod outbound;
pub mod secrets;
pub mod server;
pub mod store;

pub use app::{ApiBuilder, App, AppState, Ctx};
pub use config::ApiConfig;
