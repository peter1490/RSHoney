//! Operator configuration: a TOML file, overridden by environment variables.
//!
//! ```toml
//! [api]
//! base_url = "https://rshoney.example/"     # https, or http to a loopback address only
//! key = { env = "RSH_MCP_API_KEY" }         # or key = { file = "/run/secrets/rsh-mcp-key" }
//! timeout_secs = 20
//! connect_timeout_secs = 5
//! max_response_bytes = 1048576
//! max_concurrent_requests = 4
//! requests_per_minute = 60
//! burst = 10
//!
//! [console]                                  # optional: links to the console in results
//! base_url = "https://console.rshoney.example/"
//!
//! [limits]
//! default_results = 10
//! max_results = 50
//!
//! [tools]
//! enabled = ["search_sessions", "lookup_address", "exploit_activity", "get_actor"]
//! # opt-in: "session_custody", "session_lab_evidence", "hunt_query", "share_destinations",
//! # "cluster_operation", "misses"
//!
//! [privacy]
//! decoy_ids = "show"                         # or "omit"
//!
//! [http]                                     # only for `--transport http`
//! listen = "127.0.0.1:8765"                  # loopback unless allow_remote = true
//! token = { env = "RSH_MCP_HTTP_TOKEN" }     # or { file = "…" }; clients send it as a bearer
//! ```
//!
//! Environment overrides: `RSH_MCP_API_URL`, `RSH_MCP_API_KEY_FILE` (switches the key source to
//! that file), `RSH_MCP_CONSOLE_URL`, `RSH_MCP_TOOLS` (comma-separated tool names),
//! `RSH_MCP_PROXY` (proxy URL), `RSH_MCP_PROXY_CREDENTIALS_FILE`, `RSH_MCP_HTTP_LISTEN` and
//! `RSH_MCP_HTTP_TOKEN_FILE`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::Url;
use serde::Deserialize;

use crate::sanitize::TextPolicy;

/// Default environment variable holding the API key.
pub const DEFAULT_KEY_ENV: &str = "RSH_MCP_API_KEY";
/// Default environment variable holding the HTTP transport's bearer token.
pub const DEFAULT_HTTP_TOKEN_ENV: &str = "RSH_MCP_HTTP_TOKEN";
/// Largest configuration file read.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Source of environment variables (the process, or a map in tests).
pub trait EnvSource: Send + Sync {
    /// The value of `name`, if set and valid Unicode.
    fn var(&self, name: &str) -> Option<String>;
}

/// The process environment.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

impl EnvSource for HashMap<String, String> {
    fn var(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

/// A configuration problem. Messages name the setting, never a secret.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file cannot be read.
    #[error("cannot read the configuration file: {0}")]
    Read(String),
    /// The file does not parse.
    #[error("invalid configuration file: {0}")]
    Parse(String),
    /// A value is out of range or malformed.
    #[error("invalid setting `{0}`: {1}")]
    Invalid(&'static str, String),
}

/// The tools. The four `assist` tools are offered by default; the others read beyond the
/// `assist` module (two of them are audited sensitive reads) and are offered only when
/// `tools.enabled` (or `RSH_MCP_TOOLS`) names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolName {
    /// `assistSearchSessions`.
    SearchSessions,
    /// `assistLookupAddress`.
    LookupAddress,
    /// `assistExploitActivity`.
    ExploitActivity,
    /// `assistGetActor`.
    GetActor,
    /// `getSessionCustody` (opt-in).
    SessionCustody,
    /// `getSessionLabEvidence` (opt-in).
    SessionLabEvidence,
    /// `buildHuntQuery` (opt-in).
    HuntQuery,
    /// `listShareDestinations` (opt-in).
    ShareDestinations,
    /// `getClusterOperation` (opt-in).
    ClusterOperation,
    /// `listMisses` (opt-in).
    Misses,
}

impl ToolName {
    /// The default tools (the `assist` operations), in listing order.
    pub const ALL: [ToolName; 4] = [
        ToolName::SearchSessions,
        ToolName::LookupAddress,
        ToolName::ExploitActivity,
        ToolName::GetActor,
    ];

    /// The opt-in tools, in listing order.
    pub const OPT_IN: [ToolName; 6] = [
        ToolName::SessionCustody,
        ToolName::SessionLabEvidence,
        ToolName::HuntQuery,
        ToolName::ShareDestinations,
        ToolName::ClusterOperation,
        ToolName::Misses,
    ];

    /// Every tool, default ones first.
    pub fn every() -> impl Iterator<Item = ToolName> {
        Self::ALL.into_iter().chain(Self::OPT_IN)
    }

    /// The MCP tool name.
    pub fn as_str(self) -> &'static str {
        match self {
            ToolName::SearchSessions => "search_sessions",
            ToolName::LookupAddress => "lookup_address",
            ToolName::ExploitActivity => "exploit_activity",
            ToolName::GetActor => "get_actor",
            ToolName::SessionCustody => "session_custody",
            ToolName::SessionLabEvidence => "session_lab_evidence",
            ToolName::HuntQuery => "hunt_query",
            ToolName::ShareDestinations => "share_destinations",
            ToolName::ClusterOperation => "cluster_operation",
            ToolName::Misses => "misses",
        }
    }

    /// The API operation the tool maps to.
    pub fn operation_id(self) -> &'static str {
        match self {
            ToolName::SearchSessions => "assistSearchSessions",
            ToolName::LookupAddress => "assistLookupAddress",
            ToolName::ExploitActivity => "assistExploitActivity",
            ToolName::GetActor => "assistGetActor",
            ToolName::SessionCustody => "getSessionCustody",
            ToolName::SessionLabEvidence => "getSessionLabEvidence",
            ToolName::HuntQuery => "buildHuntQuery",
            ToolName::ShareDestinations => "listShareDestinations",
            ToolName::ClusterOperation => "getClusterOperation",
            ToolName::Misses => "listMisses",
        }
    }

    /// Looks a tool up by its MCP name.
    pub fn parse(s: &str) -> Option<Self> {
        Self::every().find(|t| t.as_str() == s)
    }
}

/// Where the API key comes from.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum KeySource {
    /// An environment variable.
    Env(String),
    /// A file readable by its owner only.
    File(PathBuf),
}

impl Default for KeySource {
    fn default() -> Self {
        KeySource::Env(DEFAULT_KEY_ENV.to_owned())
    }
}

/// The API connection.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSettings {
    /// Base URL of the control plane (the API lives under `api/v1/`).
    pub base_url: String,
    /// Key source.
    #[serde(default)]
    pub key: KeySource,
    /// Total time per request, 1–120 s.
    #[serde(default = "d_timeout")]
    pub timeout_secs: u64,
    /// Connection time, 1–60 s.
    #[serde(default = "d_connect")]
    pub connect_timeout_secs: u64,
    /// Largest response body read, 4 KiB – 16 MiB.
    #[serde(default = "d_body")]
    pub max_response_bytes: usize,
    /// Requests in flight at once, 1–64. Further calls fail fast.
    #[serde(default = "d_conc")]
    pub max_concurrent_requests: usize,
    /// Sustained request rate, 1–6000 per minute.
    #[serde(default = "d_rate")]
    pub requests_per_minute: u32,
    /// Requests allowed in a burst, 1–1000.
    #[serde(default = "d_burst")]
    pub burst: u32,
    /// HTTP(S) proxy for the API requests (`http://host:port` or `https://host:port`, no
    /// credentials in the URL). Without it no proxy is used, whatever the environment says.
    /// Never used for a loopback API.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Hosts reached without the proxy (`NO_PROXY` syntax: names, `.domain`, addresses, CIDR).
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Proxy credentials (`user:password`), from a variable or an owner-only file.
    #[serde(default)]
    pub proxy_credentials: Option<KeySource>,
}

fn d_timeout() -> u64 {
    20
}
fn d_connect() -> u64 {
    5
}
fn d_body() -> usize {
    1024 * 1024
}
fn d_conc() -> usize {
    4
}
fn d_rate() -> u32 {
    60
}
fn d_burst() -> u32 {
    10
}

/// Console links in results.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleSettings {
    /// Base URL of the console.
    pub base_url: String,
    /// Session page, relative to the base; `{id}` is the session identifier.
    #[serde(default = "d_session_path")]
    pub session_path: String,
    /// Actor page; `{id}` is the actor identifier.
    #[serde(default = "d_actor_path")]
    pub actor_path: String,
    /// Vulnerability page; `{id}` is the vulnerability identifier.
    #[serde(default = "d_vuln_path")]
    pub vulnerability_path: String,
    /// Sessions of an address; `{id}` is the address.
    #[serde(default = "d_address_path")]
    pub address_path: String,
}

// Defaults follow the console's routes (console/src/app/routes.tsx and
// console/src/modules/sessions/routes.tsx, read 2026-12-15).
fn d_session_path() -> String {
    "sessions/{id}".into()
}
fn d_actor_path() -> String {
    "actors/{id}".into()
}
fn d_vuln_path() -> String {
    "exploits/{id}".into()
}
fn d_address_path() -> String {
    "sessions?q=source.ip:{id}".into()
}

impl ConsoleSettings {
    fn with_base(base_url: String) -> Self {
        Self {
            base_url,
            session_path: d_session_path(),
            actor_path: d_actor_path(),
            vulnerability_path: d_vuln_path(),
            address_path: d_address_path(),
        }
    }
}

/// Bounds on what tools accept and return.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Rows returned by `search_sessions` when the caller does not say.
    #[serde(default = "d_default_results")]
    pub default_results: u32,
    /// Most rows `search_sessions` returns, 1–500.
    #[serde(default = "d_max_results")]
    pub max_results: u32,
    /// Most recent sessions kept in an activity report, 0–100.
    #[serde(default = "d_max_recent")]
    pub max_recent: usize,
    /// Most entries kept per top list, 0–100.
    #[serde(default = "d_max_top")]
    pub max_top: usize,
    /// Most vulnerabilities kept per session, 0–64.
    #[serde(default = "d_max_vulns")]
    pub max_vulns_per_session: usize,
    /// Longest rendering of one untrusted value, 16–4096 characters.
    #[serde(default = "d_max_text")]
    pub max_text_chars: usize,
    /// Most bytes of one untrusted value shown as hex, 8–1024.
    #[serde(default = "d_max_hex")]
    pub max_hex_bytes: usize,
    /// Largest tool result (serialised JSON), 8 KiB – 4 MiB.
    #[serde(default = "d_max_result")]
    pub max_result_bytes: usize,
    /// Longest filter expression, 1–4096 bytes (the API's own limit is 4096).
    #[serde(default = "d_max_query")]
    pub max_query_bytes: usize,
    /// Time range used when the caller gives no start, in hours.
    #[serde(default = "d_default_window")]
    pub default_window_hours: u32,
    /// Longest time range accepted, in hours.
    #[serde(default = "d_max_window")]
    pub max_window_hours: u32,
    /// Longest MCP message accepted from the client, 4 KiB – 16 MiB.
    #[serde(default = "d_max_message")]
    pub max_message_bytes: usize,
    /// Most leading bytes of each captured reference response a `session_lab_evidence` call
    /// may ask for (`include_bytes`, shown as hex), 0–4096. 0 never returns bytes.
    #[serde(default = "d_max_captured")]
    pub max_captured_bytes: usize,
    /// Longest rendering of a hunt query text (KQL, Lucene, values), 256–65536 characters.
    #[serde(default = "d_max_query_text")]
    pub max_query_text_chars: usize,
}

fn d_default_results() -> u32 {
    10
}
fn d_max_results() -> u32 {
    50
}
fn d_max_recent() -> usize {
    20
}
fn d_max_top() -> usize {
    20
}
fn d_max_vulns() -> usize {
    16
}
fn d_max_text() -> usize {
    200
}
fn d_max_hex() -> usize {
    64
}
fn d_max_result() -> usize {
    64 * 1024
}
fn d_max_query() -> usize {
    1024
}
fn d_default_window() -> u32 {
    24 * 7
}
fn d_max_window() -> u32 {
    24 * 90
}
fn d_max_message() -> usize {
    256 * 1024
}
fn d_max_captured() -> usize {
    256
}
fn d_max_query_text() -> usize {
    8192
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            default_results: d_default_results(),
            max_results: d_max_results(),
            max_recent: d_max_recent(),
            max_top: d_max_top(),
            max_vulns_per_session: d_max_vulns(),
            max_text_chars: d_max_text(),
            max_hex_bytes: d_max_hex(),
            max_result_bytes: d_max_result(),
            max_query_bytes: d_max_query(),
            default_window_hours: d_default_window(),
            max_window_hours: d_max_window(),
            max_message_bytes: d_max_message(),
            max_captured_bytes: d_max_captured(),
            max_query_text_chars: d_max_query_text(),
        }
    }
}

impl Limits {
    /// Rendering policy for untrusted text.
    pub fn text_policy(&self) -> TextPolicy {
        TextPolicy {
            max_chars: self.max_text_chars,
            max_hex_bytes: self.max_hex_bytes,
        }
    }

    /// Rendering policy for hunt query texts (longer, still bounded).
    pub fn query_text_policy(&self) -> TextPolicy {
        TextPolicy {
            max_chars: self.max_query_text_chars,
            max_hex_bytes: self.max_hex_bytes,
        }
    }

    /// Default time range.
    pub fn default_window(&self) -> Duration {
        Duration::from_secs(u64::from(self.default_window_hours).saturating_mul(3600))
    }

    /// Longest time range.
    pub fn max_window(&self) -> Duration {
        Duration::from_secs(u64::from(self.max_window_hours).saturating_mul(3600))
    }
}

/// Which tools are offered.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSettings {
    /// Enabled tools (the four `assist` tools by default; the opt-in tools must be named).
    #[serde(default = "d_tools")]
    pub enabled: Vec<ToolName>,
}

fn d_tools() -> Vec<ToolName> {
    ToolName::ALL.to_vec()
}

impl Default for ToolSettings {
    fn default() -> Self {
        Self { enabled: d_tools() }
    }
}

/// Whether decoy identifiers leave the platform in results (docs/07 §5.4: the decoy catalog
/// is restricted).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoyIds {
    /// Include them (as untrusted text).
    #[default]
    Show,
    /// Leave them out of every result.
    Omit,
}

/// Data minimisation.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacySettings {
    /// Decoy identifiers.
    #[serde(default)]
    pub decoy_ids: DecoyIds,
}

/// The streamable-HTTP transport (`--transport http`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSettings {
    /// Address and port to listen on. A loopback address unless `allow_remote` is true.
    #[serde(default = "d_listen")]
    pub listen: String,
    /// Path of the MCP endpoint.
    #[serde(default = "d_http_path")]
    pub path: String,
    /// Bearer token every HTTP request must carry (from a variable or an owner-only file,
    /// 32–4096 visible ASCII characters).
    #[serde(default = "d_http_token")]
    pub token: KeySource,
    /// Allow a non-loopback listen address (put TLS in front: this server speaks plain HTTP).
    #[serde(default)]
    pub allow_remote: bool,
    /// Accepted `Host` header values (DNS-rebinding protection). Default: `localhost`,
    /// `127.0.0.1`, `::1` and the listen address.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Accepted browser `Origin`s (`scheme://host:port`). Default: none, so a request that
    /// carries an `Origin` header (a browser page) is refused.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// HTTP requests handled at once, 1–1024; further requests get 503.
    #[serde(default = "d_http_in_flight")]
    pub max_in_flight: usize,
}

fn d_listen() -> String {
    "127.0.0.1:8765".into()
}
fn d_http_path() -> String {
    "/mcp".into()
}
fn d_http_token() -> KeySource {
    KeySource::Env(DEFAULT_HTTP_TOKEN_ENV.to_owned())
}
fn d_http_in_flight() -> usize {
    32
}

impl Default for HttpSettings {
    fn default() -> Self {
        Self {
            listen: d_listen(),
            path: d_http_path(),
            token: d_http_token(),
            allow_remote: false,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            max_in_flight: d_http_in_flight(),
        }
    }
}

/// The whole configuration, as written by the operator.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// API connection.
    pub api: ApiSettings,
    /// Console links.
    #[serde(default)]
    pub console: Option<ConsoleSettings>,
    /// Limits.
    #[serde(default)]
    pub limits: Limits,
    /// Tools.
    #[serde(default)]
    pub tools: ToolSettings,
    /// Privacy.
    #[serde(default)]
    pub privacy: PrivacySettings,
    /// Streamable-HTTP transport.
    #[serde(default)]
    pub http: HttpSettings,
}

/// A checked configuration with parsed URLs.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The configuration as given.
    pub config: Config,
    /// API base URL (path ends with `/`).
    pub api_base: Url,
    /// Console base URL (path ends with `/`).
    pub console_base: Option<Url>,
    /// Proxy for the API requests (`None` for a loopback API or when none is configured).
    pub proxy: Option<Url>,
    /// Listen address of the HTTP transport.
    pub http_listen: SocketAddr,
}

impl Config {
    /// A configuration with defaults and the given API base URL.
    pub fn with_api_url(base_url: impl Into<String>) -> Self {
        Self {
            api: ApiSettings {
                base_url: base_url.into(),
                key: KeySource::default(),
                timeout_secs: d_timeout(),
                connect_timeout_secs: d_connect(),
                max_response_bytes: d_body(),
                max_concurrent_requests: d_conc(),
                requests_per_minute: d_rate(),
                burst: d_burst(),
                proxy: None,
                no_proxy: Vec::new(),
                proxy_credentials: None,
            },
            console: None,
            limits: Limits::default(),
            tools: ToolSettings::default(),
            privacy: PrivacySettings::default(),
            http: HttpSettings::default(),
        }
    }

    /// Parses TOML text.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::Parse(e.message().to_owned()))
    }

    /// Loads the file at `path` (if any), applies environment overrides and validates.
    pub fn load(path: Option<&Path>, env: &dyn EnvSource) -> Result<Settings, ConfigError> {
        let mut cfg = match path {
            Some(p) => {
                let meta =
                    std::fs::metadata(p).map_err(|e| ConfigError::Read(e.kind().to_string()))?;
                if meta.len() > MAX_CONFIG_BYTES {
                    return Err(ConfigError::Read("file larger than 64 KiB".into()));
                }
                let text = std::fs::read_to_string(p)
                    .map_err(|e| ConfigError::Read(e.kind().to_string()))?;
                Some(Self::from_toml(&text)?)
            }
            None => None,
        };
        if let Some(url) = env.var("RSH_MCP_API_URL") {
            match cfg.as_mut() {
                Some(c) => c.api.base_url = url,
                None => cfg = Some(Self::with_api_url(url)),
            }
        }
        let mut cfg = cfg.ok_or(ConfigError::Invalid(
            "api.base_url",
            "no configuration file and RSH_MCP_API_URL is not set".into(),
        ))?;
        if let Some(file) = env.var("RSH_MCP_API_KEY_FILE") {
            cfg.api.key = KeySource::File(PathBuf::from(file));
        }
        if let Some(url) = env.var("RSH_MCP_CONSOLE_URL") {
            match cfg.console.as_mut() {
                Some(c) => c.base_url = url,
                None => cfg.console = Some(ConsoleSettings::with_base(url)),
            }
        }
        if let Some(proxy) = env.var("RSH_MCP_PROXY") {
            cfg.api.proxy = Some(proxy).filter(|p| !p.trim().is_empty());
        }
        if let Some(file) = env.var("RSH_MCP_PROXY_CREDENTIALS_FILE") {
            cfg.api.proxy_credentials = Some(KeySource::File(PathBuf::from(file)));
        }
        if let Some(listen) = env.var("RSH_MCP_HTTP_LISTEN") {
            cfg.http.listen = listen;
        }
        if let Some(file) = env.var("RSH_MCP_HTTP_TOKEN_FILE") {
            cfg.http.token = KeySource::File(PathBuf::from(file));
        }
        if let Some(list) = env.var("RSH_MCP_TOOLS") {
            let mut enabled = Vec::new();
            for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let t = ToolName::parse(name).ok_or_else(|| {
                    ConfigError::Invalid("RSH_MCP_TOOLS", "unknown tool name".into())
                })?;
                enabled.push(t);
            }
            cfg.tools.enabled = enabled;
        }
        cfg.validate()
    }

    /// Checks every value and parses the URLs.
    pub fn validate(self) -> Result<Settings, ConfigError> {
        let a = &self.api;
        range("api.timeout_secs", a.timeout_secs, 1, 120)?;
        range("api.connect_timeout_secs", a.connect_timeout_secs, 1, 60)?;
        range(
            "api.max_response_bytes",
            a.max_response_bytes,
            4096,
            16 << 20,
        )?;
        range(
            "api.max_concurrent_requests",
            a.max_concurrent_requests,
            1,
            64,
        )?;
        range("api.requests_per_minute", a.requests_per_minute, 1, 6000)?;
        range("api.burst", a.burst, 1, 1000)?;
        env_name("api.key.env", &a.key)?;
        env_name("http.token.env", &self.http.token)?;
        if let Some(c) = &a.proxy_credentials {
            env_name("api.proxy_credentials.env", c)?;
        }
        let l = &self.limits;
        range("limits.max_results", l.max_results, 1, 500)?;
        range(
            "limits.default_results",
            l.default_results,
            1,
            l.max_results,
        )?;
        range("limits.max_recent", l.max_recent, 0, 100)?;
        range("limits.max_top", l.max_top, 0, 100)?;
        range(
            "limits.max_vulns_per_session",
            l.max_vulns_per_session,
            0,
            64,
        )?;
        range("limits.max_text_chars", l.max_text_chars, 16, 4096)?;
        range("limits.max_hex_bytes", l.max_hex_bytes, 8, 1024)?;
        range(
            "limits.max_result_bytes",
            l.max_result_bytes,
            8 * 1024,
            4 << 20,
        )?;
        range("limits.max_query_bytes", l.max_query_bytes, 1, 4096)?;
        range("limits.max_window_hours", l.max_window_hours, 1, 24 * 3660)?;
        range(
            "limits.default_window_hours",
            l.default_window_hours,
            1,
            l.max_window_hours,
        )?;
        range(
            "limits.max_message_bytes",
            l.max_message_bytes,
            4096,
            16 << 20,
        )?;
        range("limits.max_captured_bytes", l.max_captured_bytes, 0, 4096)?;
        range(
            "limits.max_query_text_chars",
            l.max_query_text_chars,
            256,
            65536,
        )?;
        if self.tools.enabled.is_empty() {
            return Err(ConfigError::Invalid(
                "tools.enabled",
                "at least one tool".into(),
            ));
        }
        let api_base = base_url("api.base_url", &self.api.base_url)?;
        let console_base = match &self.console {
            Some(c) => {
                let u = base_url("console.base_url", &c.base_url)?;
                for (name, t) in [
                    ("console.session_path", &c.session_path),
                    ("console.actor_path", &c.actor_path),
                    ("console.vulnerability_path", &c.vulnerability_path),
                    ("console.address_path", &c.address_path),
                ] {
                    template(name, t)?;
                }
                Some(u)
            }
            None => None,
        };
        let proxy = match &self.api.proxy {
            Some(p) if !is_loopback(&api_base) => Some(proxy_url(p)?),
            _ => None,
        };
        if self.api.no_proxy.len() > 256
            || self
                .api
                .no_proxy
                .iter()
                .any(|h| h.is_empty() || h.len() > 255 || !h.bytes().all(no_proxy_byte))
        {
            return Err(ConfigError::Invalid(
                "api.no_proxy",
                "at most 256 host names, domains, addresses or CIDR blocks".into(),
            ));
        }
        let http_listen = http_settings(&self.http)?;
        let mut config = self;
        config.tools.enabled.sort();
        config.tools.enabled.dedup();
        Ok(Settings {
            config,
            api_base,
            console_base,
            proxy,
            http_listen,
        })
    }
}

/// A key source naming a variable must name a plausible one.
fn env_name(setting: &'static str, source: &KeySource) -> Result<(), ConfigError> {
    if let KeySource::Env(name) = source
        && (name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        return Err(ConfigError::Invalid(
            setting,
            "a variable name of letters, digits and `_`".into(),
        ));
    }
    Ok(())
}

fn no_proxy_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/' | b'*' | b'[' | b']')
}

/// Parses a proxy URL: `http` or `https`, a host, no credentials, no path beyond `/`, no query
/// or fragment.
pub fn proxy_url(s: &str) -> Result<Url, ConfigError> {
    const NAME: &str = "api.proxy";
    let u = Url::parse(s.trim()).map_err(|e| ConfigError::Invalid(NAME, e.to_string()))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(ConfigError::Invalid(
            NAME,
            "scheme must be http or https".into(),
        ));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(ConfigError::Invalid(
            NAME,
            "credentials in the proxy URL; use api.proxy_credentials".into(),
        ));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::Invalid(NAME, "no host".into()));
    }
    if u.query().is_some() || u.fragment().is_some() || !matches!(u.path(), "" | "/") {
        return Err(ConfigError::Invalid(
            NAME,
            "a proxy URL is scheme, host and port only".into(),
        ));
    }
    Ok(u)
}

/// Checks the HTTP transport settings; returns the listen address.
fn http_settings(h: &HttpSettings) -> Result<SocketAddr, ConfigError> {
    let listen: SocketAddr = h.listen.trim().parse().map_err(|_| {
        ConfigError::Invalid(
            "http.listen",
            "an address and port such as 127.0.0.1:8765".into(),
        )
    })?;
    if !listen.ip().is_loopback() && !h.allow_remote {
        return Err(ConfigError::Invalid(
            "http.listen",
            "not a loopback address; set http.allow_remote = true to listen beyond this host"
                .into(),
        ));
    }
    let path_ok = h.path.starts_with('/')
        && h.path.len() <= 128
        && !h.path.contains("..")
        && !h.path.contains("//")
        && h.path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
    if !path_ok {
        return Err(ConfigError::Invalid(
            "http.path",
            "an absolute path of letters, digits, `/`, `-`, `_` and `.`".into(),
        ));
    }
    range("http.max_in_flight", h.max_in_flight, 1, 1024)?;
    for (name, list) in [
        ("http.allowed_hosts", &h.allowed_hosts),
        ("http.allowed_origins", &h.allowed_origins),
    ] {
        if list.len() > 64
            || list.iter().any(|v| {
                v.is_empty() || v.len() > 255 || !v.bytes().all(|b| (0x21..=0x7e).contains(&b))
            })
        {
            return Err(ConfigError::Invalid(
                name,
                "at most 64 values of visible ASCII".into(),
            ));
        }
    }
    Ok(listen)
}

fn range<T: PartialOrd + std::fmt::Display>(
    name: &'static str,
    v: T,
    lo: T,
    hi: T,
) -> Result<(), ConfigError> {
    if v < lo || v > hi {
        return Err(ConfigError::Invalid(
            name,
            format!("must be within {lo}..={hi}"),
        ));
    }
    Ok(())
}

/// A link template: relative, one `{id}`, no scheme, no `..`, printable ASCII.
fn template(name: &'static str, t: &str) -> Result<(), ConfigError> {
    let ok = t.matches("{id}").count() == 1
        && !t.starts_with('/')
        && !t.contains("://")
        && !t.contains("..")
        && !t.contains('\\')
        && !t.contains('#')
        && t.len() <= 256
        && t.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if ok {
        Ok(())
    } else {
        Err(ConfigError::Invalid(
            name,
            "a relative path with exactly one `{id}`".into(),
        ))
    }
}

/// Parses a base URL: `https`, or `http` to a loopback host; no credentials, query or fragment.
pub fn base_url(name: &'static str, s: &str) -> Result<Url, ConfigError> {
    let mut u = Url::parse(s).map_err(|e| ConfigError::Invalid(name, e.to_string()))?;
    if u.cannot_be_a_base() {
        return Err(ConfigError::Invalid(name, "not a base URL".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(ConfigError::Invalid(name, "credentials in the URL".into()));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(ConfigError::Invalid(
            name,
            "query or fragment in the URL".into(),
        ));
    }
    match u.scheme() {
        "https" => {}
        "http" if is_loopback(&u) => {}
        "http" => {
            return Err(ConfigError::Invalid(
                name,
                "plain http is only allowed to a loopback address".into(),
            ));
        }
        _ => return Err(ConfigError::Invalid(name, "scheme must be https".into())),
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::Invalid(name, "no host".into()));
    }
    if !u.path().ends_with('/') {
        let p = format!("{}/", u.path());
        u.set_path(&p);
    }
    Ok(u)
}

/// True when the URL's host is a loopback address literal or `localhost`.
pub fn is_loopback(u: &Url) -> bool {
    let Some(h) = u.host_str() else {
        return false;
    };
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let h = h
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(h);
    h.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls() {
        assert!(base_url("x", "https://api.example/").is_ok());
        assert_eq!(
            base_url("x", "https://api.example/prefix")
                .map(|u| u.path().to_owned())
                .ok()
                .as_deref(),
            Some("/prefix/")
        );
        assert!(base_url("x", "http://127.0.0.1:8081/").is_ok());
        assert!(base_url("x", "http://[::1]:8081/").is_ok());
        assert!(base_url("x", "http://localhost:8081/").is_ok());
        assert!(base_url("x", "http://api.example/").is_err());
        assert!(base_url("x", "http://10.0.0.1/").is_err());
        assert!(base_url("x", "ftp://api.example/").is_err());
        assert!(base_url("x", "https://user:pw@api.example/").is_err());
        assert!(base_url("x", "https://api.example/?a=b").is_err());
        assert!(base_url("x", "https://api.example/#f").is_err());
    }

    #[test]
    fn file_and_env() {
        let cfg = Config::from_toml(
            r#"
            [api]
            base_url = "https://api.example/"
            key = { file = "/run/secrets/k" }
            [console]
            base_url = "https://console.example/"
            [tools]
            enabled = ["get_actor", "lookup_address"]
            [privacy]
            decoy_ids = "omit"
            "#,
        );
        let cfg = cfg.ok();
        assert!(cfg.is_some());
        let s = cfg.map(Config::validate);
        assert!(matches!(s, Some(Ok(_))));
        assert!(Config::from_toml("[api]\nbase_url='https://a.example/'\nbogus=1").is_err());

        let mut env = HashMap::new();
        env.insert(
            "RSH_MCP_API_URL".to_owned(),
            "https://api.example".to_owned(),
        );
        env.insert(
            "RSH_MCP_TOOLS".to_owned(),
            "get_actor,search_sessions".to_owned(),
        );
        let s = Config::load(None, &env).ok();
        assert_eq!(
            s.as_ref().map(|s| s.config.tools.enabled.clone()),
            Some(vec![ToolName::SearchSessions, ToolName::GetActor])
        );
        env.insert("RSH_MCP_TOOLS".to_owned(), "delete_everything".to_owned());
        assert!(Config::load(None, &env).is_err());
        assert!(Config::load(None, &HashMap::new()).is_err());
    }

    #[test]
    fn limits_are_checked() {
        let mut c = Config::with_api_url("https://api.example/");
        c.limits.max_results = 501;
        assert!(c.validate().is_err());
        let mut c = Config::with_api_url("https://api.example/");
        c.limits.default_window_hours = c.limits.max_window_hours + 1;
        assert!(c.validate().is_err());
        let mut c = Config::with_api_url("https://api.example/");
        c.console = Some(ConsoleSettings {
            session_path: "https://evil.example/{id}".into(),
            ..ConsoleSettings::with_base("https://console.example/".into())
        });
        assert!(c.validate().is_err());
    }
}
