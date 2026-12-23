//! # rsh-mcp
//!
//! A Model Context Protocol server exposing **read-only** RSHoney decoy intelligence to a SOC's
//! AI assistants (docs/05 §5). It is a client of the REST API and nothing else: each tool maps
//! to one `GET` operation. The four `assist` tools are offered by default; the other six are
//! offered only when the operator enables them (`tools.enabled`).
//!
//! | Tool | API operation |
//! |---|---|
//! | `search_sessions` | `GET /api/v1/assist/sessions` (`assistSearchSessions`) |
//! | `lookup_address` | `GET /api/v1/assist/addresses/{ip}` (`assistLookupAddress`) |
//! | `exploit_activity` | `GET /api/v1/assist/exploits/{vuln}` (`assistExploitActivity`) |
//! | `get_actor` | `GET /api/v1/assist/actors/{id}` (`assistGetActor`) |
//! | `session_custody` (opt-in) | `GET /api/v1/sessions/{id}/custody` (`getSessionCustody`) |
//! | `session_lab_evidence` (opt-in) | `GET /api/v1/sessions/{id}/lab` (`getSessionLabEvidence`) |
//! | `hunt_query` (opt-in) | `GET /api/v1/hunt-queries` (`buildHuntQuery`) |
//! | `share_destinations` (opt-in) | `GET /api/v1/share-destinations` (`listShareDestinations`) |
//! | `cluster_operation` (opt-in) | `GET /api/v1/cluster-operations/{id}` (`getClusterOperation`) |
//! | `misses` (opt-in) | `GET /api/v1/misses` (`listMisses`) |
//!
//! Most strings the API returns were chosen by attackers. Results are therefore structured:
//! attacker-controlled values are [`sanitize::Untrusted`] objects (escaped, defanged, truncated
//! with their true length), the summary is built from validated values only, and the
//! envelope's keys never come from the API. See `README.md` for the design and its limits.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use rsh_mcp::{ApiClient, ApiKey, Config, McpServer, ProcessEnv, Tools, serve_stdio};
//! let settings = Config::load(None, &ProcessEnv)?;
//! let key = ApiKey::load(&settings.config.api.key, &ProcessEnv)?;
//! let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
//! let client = ApiClient::new(&settings, key, env.clone())?;
//! let max = settings.config.limits.max_message_bytes;
//! let server = McpServer::new(Tools::new(client, settings, env));
//! serve_stdio(server, max).await?;
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod error;
pub mod evidence;
pub mod http;
pub mod ids;
pub mod limiter;
pub mod links;
pub mod output;
pub mod sanitize;
pub mod schema;
pub mod secret;
pub mod server;
pub mod time_range;
pub mod tools;
pub mod wire;

pub use client::{ApiClient, AssistRequest, HuntParams, HuntSubject, MissParams, SearchParams};
pub use config::{
    Config, ConfigError, DecoyIds, EnvSource, HttpSettings, KeySource, ProcessEnv, Settings,
    ToolName,
};
pub use error::{ErrorSource, LocalCode, ToolError, ToolErrorBody};
pub use http::{HttpOptions, serve_http, serve_http_on};
pub use secret::{ApiKey, HttpToken, KeyError, ProxyCredentials};
pub use server::{INSTRUCTIONS, McpServer, ServeError, serve_io, serve_stdio};
pub use tools::Tools;
