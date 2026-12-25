//! Deployment configuration of the `rsh-api` binary: a TOML file, overridden by `RSH_*`
//! environment variables, overridden by command-line flags. Secrets may come from files
//! (`*_file` settings or `RSH_*_FILE` variables); every secret prints as `[redacted]`.
//!
//! ```toml
//! [api]
//! listen = "0.0.0.0:8081"
//! cors_origins = ["https://console.example"]
//! hsts = true
//!
//! [oidc]
//! issuer = "https://sso.example/dex"
//! audience = "rsh-api"
//! groups_claim = "groups"
//! role_map = "secops=analyst,secops-admins=admin"
//!
//! [stores]                      # rsh-store's StoreConfig, as is
//! clickhouse.url = "http://clickhouse:8123"
//! s3.endpoint = "http://rustfs:9000"
//!
//! [secrets]                     # secret values read from files
//! database_url_file = "/run/secrets/rsh-database-url"
//! clickhouse_password_file = "/run/secrets/rsh-clickhouse-password"
//! s3_secret_access_key_file = "/run/secrets/rsh-s3-secret"
//!
//! [honeytokens]                # mint with rsh-honeytoken (the workers read the same files)
//! keyring_file = "/run/secrets/rsh-honeytoken-keyring"
//! kinds_file = "/etc/rsh/honeytoken-kinds.yaml"
//!
//! [credentials]                # opens the pipeline's seals (the workers' key file)
//! keys_file = "/run/secrets/rsh-credential-keys"
//!
//! [world]                      # rsh-world content generation and the builder's checker
//! catalog_file = "/etc/rsh/world-catalog.yaml"
//!
//! [signing]                   # the key nodes pin to verify the desired state
//! key_file = "/run/secrets/rsh-fleet-signing-key"   # Ed25519 seed, 64 hex characters
//!
//! [dev]
//! memory_stores = false         # true: rsh-store's in-memory doubles (development only)
//! development = false           # true: a development deployment on real stores
//! api_key_file = "/home/me/.config/rshoney/dev-api-key"  # development only (see `crate::dev`)
//! api_key_roles = ["admin"]
//! api_key_lifetime_days = 7
//! ```
//!
//! Without a `[stores]` section or any store variable the binary refuses to start, unless the
//! development switch asks for the in-memory doubles.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_store::Secret;
use rsh_store::config::StoreConfig;
use rsh_store::events::{ClickHouseEventStore, EventStore};
use rsh_store::health::HealthReport;
use rsh_store::objects::{ObjectKind, ObjectStoreExt, S3ObjectStore};
use rsh_store::state::{PgStateStore, StateStore};
use serde::{Deserialize, Serialize};

use crate::backend::objects::{Bucket, Buckets};
use crate::backend::{BackendLimits, StoreBackend};
use crate::modules::artifacts::model::ShareSettings;

/// Largest configuration or secret file read, bytes.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// Why the configuration cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    /// The file could not be read or parsed.
    #[error("configuration file {path}: {message}")]
    File {
        /// Path.
        path: String,
        /// Why.
        message: String,
    },
    /// A setting is missing or unusable.
    #[error("setting {name}: {message}")]
    Invalid {
        /// Setting (file key or variable).
        name: String,
        /// Why.
        message: String,
    },
    /// A store could not be opened.
    #[error("store: {0}")]
    Store(String),
}

fn invalid(name: &str, message: impl Into<String>) -> DeployError {
    DeployError::Invalid {
        name: name.to_owned(),
        message: message.into(),
    }
}

/// `[api]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiSection {
    /// Address to listen on.
    pub listen: SocketAddr,
    /// Allowed CORS origins (none: CORS closed).
    pub cors_origins: Vec<String>,
    /// Send `Strict-Transport-Security` (behind a TLS-terminating proxy).
    pub hsts: bool,
    /// The public routes do not say what answers (`RSH_API_NEUTRAL_PUBLIC`): problem types are
    /// `about:blank`, `/healthz` and `/readyz` have no body and `/api/v1/openapi.json` answers
    /// `404`. Set it where the listener can be reached by others than the platform's users.
    pub neutral_public: bool,
    /// Largest request body, bytes.
    pub max_body_bytes: usize,
    /// Request time limit, seconds.
    pub request_timeout_secs: u64,
    /// Days for which what a report author held last stands for a scheduled report that keeps
    /// internals (1 to 400).
    pub report_standing_days: u32,
    /// Honeytoken reports per second one caller of the intake may send, sustained.
    pub intake_reports_per_second: u32,
    /// And at once (at least 100, the largest batch).
    pub intake_burst: u32,
    /// Log format: `json` or `text`.
    pub log_format: String,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8081)),
            cors_origins: Vec::new(),
            hsts: false,
            neutral_public: false,
            max_body_bytes: 1024 * 1024,
            request_timeout_secs: 30,
            report_standing_days: 30,
            intake_reports_per_second: 20,
            intake_burst: 500,
            log_format: "json".into(),
        }
    }
}

/// `[oidc]`: the identity provider people sign in with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcSection {
    /// Issuer URL (https, or http to a loopback host).
    pub issuer: String,
    /// Audience the API accepts in access tokens.
    pub audience: String,
    /// Claim holding the groups.
    pub groups_claim: String,
    /// Group→role mapping, `group=role,group=role` (default: `rsh-<role>` for every role).
    pub role_map: Option<String>,
    /// Console client id (authorization code with PKCE), published by `getAuthConfig`.
    pub console_client_id: Option<String>,
    /// Command-line client id, published by `getAuthConfig`.
    pub cli_client_id: Option<String>,
}

impl Default for OidcSection {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            audience: "rsh-api".into(),
            groups_claim: "groups".into(),
            role_map: None,
            console_client_id: None,
            cli_client_id: None,
        }
    }
}

/// `[secrets]`: secret values read from files (one value per file, trailing newline ignored).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretFiles {
    /// PostgreSQL URL (it holds the password).
    pub database_url_file: Option<PathBuf>,
    /// ClickHouse password.
    pub clickhouse_password_file: Option<PathBuf>,
    /// S3 secret access key.
    pub s3_secret_access_key_file: Option<PathBuf>,
}

/// `[dev]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DevSection {
    /// Run on `rsh-store`'s in-memory doubles: nothing persists. Refused unless set.
    pub memory_stores: bool,
    /// A development deployment on real stores (`RSH_API_DEV`): allows the development
    /// conveniences of [`crate::dev`]. Never set in production.
    pub development: bool,
    /// Mint a development API key at start-up and write its token here, owner-only
    /// (`RSH_API_DEV_API_KEY_FILE`, `--dev-api-key-file`). Refused unless `memory_stores` or
    /// `development` is set.
    pub api_key_file: Option<PathBuf>,
    /// Roles of the development key.
    pub api_key_roles: Vec<String>,
    /// Lifetime of the development key, days (capped by the API key maximum lifetime).
    pub api_key_lifetime_days: u32,
}

impl Default for DevSection {
    fn default() -> Self {
        Self {
            memory_stores: false,
            development: false,
            api_key_file: None,
            api_key_roles: vec!["admin".into()],
            api_key_lifetime_days: 7,
        }
    }
}

impl DevSection {
    /// What the server does about ports that only have an in-memory stand-in
    /// ([`crate::inventory`]).
    pub fn stand_ins(&self) -> crate::inventory::StandInPolicy {
        use crate::inventory::StandInPolicy as P;
        if self.memory_stores {
            P::Keep
        } else if self.development {
            P::Development
        } else {
            P::Production
        }
    }

    /// Whether this is a development deployment (in-memory stores or the development flag).
    pub fn is_development(&self) -> bool {
        self.memory_stores || self.development
    }

    /// The development key to mint at start-up, if one is asked for.
    pub fn dev_key(&self) -> Option<crate::dev::DevKey> {
        self.api_key_file.as_ref().map(|p| crate::dev::DevKey {
            path: p.clone(),
            roles: self.api_key_roles.clone(),
            lifetime: std::time::Duration::from_secs(
                u64::from(self.api_key_lifetime_days).saturating_mul(86_400),
            ),
        })
    }
}

/// `[limits]`: bounds of the store adapters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    /// Most records read for one list request of a collection kept in the generic form.
    pub max_collection_scan: usize,
    /// Most audit records read for one filtered audit-log request.
    pub max_audit_scan: usize,
    /// Most distinct sessions considered for one session search page.
    pub max_session_candidates: u32,
    /// Most events read to assemble the sessions of one search page.
    pub max_session_events: usize,
    /// Window searched when a session search has no lower time bound, days.
    pub default_session_window_days: u32,
    /// Longest session, hours.
    pub max_session_hours: u32,
}

impl Default for LimitsSection {
    fn default() -> Self {
        let d = BackendLimits::default();
        Self {
            max_collection_scan: d.max_collection_scan,
            max_audit_scan: d.max_audit_scan,
            max_session_candidates: d.max_session_candidates,
            max_session_events: d.max_session_events,
            default_session_window_days: u32::try_from(d.default_session_window.as_secs() / 86_400)
                .unwrap_or(30),
            max_session_hours: u32::try_from(d.max_session_duration.as_secs() / 3600)
                .unwrap_or(168),
        }
    }
}

impl LimitsSection {
    /// The adapter bounds.
    pub fn backend_limits(&self) -> BackendLimits {
        BackendLimits {
            max_collection_scan: self.max_collection_scan.max(1),
            max_audit_scan: self.max_audit_scan.max(1),
            max_session_candidates: self.max_session_candidates.max(1),
            max_session_events: self.max_session_events.max(1),
            default_session_window: Duration::from_secs(
                u64::from(self.default_session_window_days.max(1)).saturating_mul(86_400),
            ),
            max_session_duration: Duration::from_secs(
                u64::from(self.max_session_hours.max(1)).saturating_mul(3600),
            ),
            ..BackendLimits::default()
        }
    }
}

/// Validity checking of captured credentials (decision D7): off unless switched on with the
/// recorded approval.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ValiditySection {
    /// Master switch (default off).
    pub enabled: bool,
    /// The recorded approval (`approver`, `approved_at` as an RFC 3339 string, `reference`);
    /// required when enabled.
    pub approval: Option<crate::modules::credentials::validity::ValidityApproval>,
    /// Default lifetime of a request, seconds.
    pub request_ttl_secs: u64,
    /// Longest lifetime of a request, seconds.
    pub max_ttl_secs: u64,
}

impl Default for ValiditySection {
    fn default() -> Self {
        let d = crate::modules::credentials::validity::ValiditySettings::default();
        Self {
            enabled: d.enabled,
            approval: d.approval,
            request_ttl_secs: d.request_ttl.as_secs(),
            max_ttl_secs: d.max_ttl.as_secs(),
        }
    }
}

impl ValiditySection {
    /// The settings the credentials module reads.
    pub fn settings(&self) -> crate::modules::credentials::validity::ValiditySettings {
        crate::modules::credentials::validity::ValiditySettings {
            enabled: self.enabled,
            approval: self.approval.clone(),
            request_ttl: Duration::from_secs(self.request_ttl_secs),
            max_ttl: Duration::from_secs(self.max_ttl_secs),
        }
    }
}

/// The whole deployment configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeployConfig {
    /// HTTP server.
    pub api: ApiSection,
    /// Identity provider (absent: only API keys and node tokens authenticate).
    pub oidc: Option<OidcSection>,
    /// The stores (`rsh-store`'s configuration).
    pub stores: Option<StoreConfig>,
    /// Secret values from files.
    pub secrets: SecretFiles,
    /// Adapter bounds.
    pub limits: LimitsSection,
    /// Development switches.
    pub dev: DevSection,
    /// Established sharing partners (`[[sharing.destinations]]`; none by default).
    pub sharing: ShareSettings,
    /// Validity checking of captured credentials (off by default).
    pub validity: ValiditySection,
    /// The key that signs the documents nodes pull (desired state, kill switches).
    pub signing: SigningSection,
    /// The keys that seal stored secrets.
    pub sealing: SealingSection,
    /// Outbound webhooks and notifications.
    pub delivery: DeliverySection,
    /// Detection content.
    pub detection: DetectionSection,
    /// How honeytoken values are minted.
    pub honeytokens: HoneytokensSection,
    /// The world builder (`rsh-world`): product catalogue and the operator's policy.
    pub world: WorldSection,
    /// Captured credentials: the key file that opens the pipeline's seals.
    pub credentials: CredentialsSection,
    /// Session evidence: the recorder keys custody records trust.
    pub evidence: EvidenceSection,
    /// The TAXII 2.1 server behind the API's authentication (off without `[taxii.server]`).
    pub taxii: TaxiiSection,
    /// Whether this server applies the retention settings to the stores.
    pub retention: RetentionSection,
    /// The asset inventory behind exposure correlation (absent: not configured).
    pub inventory: InventorySection,
    /// Where shared artifacts are sent (absent: not configured).
    pub cti: CtiSection,
    /// The organisation's case tool (absent: not configured).
    pub case_tool: CaseToolSection,
}

/// `[case_tool]`: the case tool `syncCase` and the poller use (see
/// `rsh_api::connectors::case_tool` for the template).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaseToolSection {
    /// The tool's base address. Absent: no case tool.
    pub url: Option<String>,
    /// The template (YAML).
    pub template_file: Option<PathBuf>,
    /// File holding the credential.
    pub token_file: Option<PathBuf>,
    /// Scheme written before the credential in `Authorization` (empty: the credential alone).
    pub auth_scheme: String,
    /// PEM file of additional trust anchors.
    pub ca_file: Option<PathBuf>,
    /// Seconds between polls of the linked cases (60 to 86 400; 0: only `syncCase`).
    pub poll_secs: u64,
}

impl Default for CaseToolSection {
    fn default() -> Self {
        Self {
            url: None,
            template_file: None,
            token_file: None,
            auth_scheme: "Bearer".to_owned(),
            ca_file: None,
            poll_secs: 300,
        }
    }
}

impl CaseToolSection {
    fn check(&self) -> Result<(), DeployError> {
        let Some(url) = &self.url else {
            return if self.template_file.is_some() || self.token_file.is_some() {
                Err(invalid("case_tool.url", "missing"))
            } else {
                Ok(())
            };
        };
        crate::auth::fetch::check_url(url)
            .map_err(|_| invalid("case_tool.url", "an https URL (http to loopback only)"))?;
        if url.contains('?') || url.contains('#') {
            return Err(invalid("case_tool.url", "a base address, without a query"));
        }
        if self.template_file.is_none() {
            return Err(invalid("case_tool.template_file", "missing"));
        }
        if self.token_file.is_none() {
            return Err(invalid("case_tool.token_file", "missing"));
        }
        if self.poll_secs != 0 && !(60..=86_400).contains(&self.poll_secs) {
            return Err(invalid("case_tool.poll_secs", "0, or 60 to 86400"));
        }
        Ok(())
    }

    /// Time between polls, or `None` when the poller is off.
    pub fn poll(&self) -> Option<Duration> {
        (self.url.is_some() && self.poll_secs > 0).then(|| Duration::from_secs(self.poll_secs))
    }

    /// The adapter, or `None` when no case tool is configured.
    pub fn build(&self) -> Result<Option<crate::connectors::case_tool::HttpCaseTool>, DeployError> {
        use crate::connectors::case_tool::{CaseTemplate, HttpCaseTool};
        use crate::connectors::http::ConnectorHttp;
        self.check()?;
        let (Some(url), Some(template), Some(token)) =
            (&self.url, &self.template_file, &self.token_file)
        else {
            return Ok(None);
        };
        let read = |name: &str, path: &Path| {
            read_bounded(path).map_err(|m| invalid(name, format!("{}: {m}", path.display())))
        };
        let template = CaseTemplate::parse(&read("case_tool.template_file", template)?)
            .map_err(|m| invalid("case_tool.template_file", m))?;
        let token = secret_file("case_tool.token_file", token)?;
        let authorization = match self.auth_scheme.trim() {
            "" => token.expose().to_owned(),
            scheme => format!("{scheme} {}", token.expose()),
        };
        let ca = self
            .ca_file
            .as_deref()
            .map(|p| read("case_tool.ca_file", p))
            .transpose()?;
        let client = ConnectorHttp::new(
            ca,
            Some(zeroize::Zeroizing::new(authorization)),
            Duration::from_secs(30),
        )
        .map_err(|m| invalid("case_tool", m))?;
        Ok(Some(HttpCaseTool::new(url, template, client)))
    }
}

/// `[cti]`: the partners `shareArtifact` sends to. Each `[[cti.connectors]]` names a partner
/// of `[[sharing.destinations]]` whose kind is `taxii` or `misp`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CtiSection {
    /// The name of this side in what is sent (partners see it). Required with connectors.
    pub producer_name: Option<String>,
    /// One per partner.
    pub connectors: Vec<CtiConnector>,
}

/// One `[[cti.connectors]]` entry.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CtiConnector {
    /// Identifier of the partner in `[[sharing.destinations]]`.
    pub destination: String,
    /// TAXII: the collection's `…/collections/{id}/objects/`. MISP: the instance's base.
    pub url: String,
    /// File holding the TAXII bearer token or the MISP API key.
    pub token_file: Option<PathBuf>,
    /// File holding `user:password` (TAXII only).
    pub basic_file: Option<PathBuf>,
    /// PEM file of additional trust anchors.
    pub ca_file: Option<PathBuf>,
    /// Send samples to this partner, when it accepts them. The archive carries the custody
    /// record: who asked, the reason and the case.
    pub send_samples: bool,
    /// TAXII: marking definition for TLP:AMBER+STRICT (without it such shares are refused).
    pub amber_strict_marking: Option<String>,
    /// MISP: event distribution, 0 to 3 (default 0, the receiving organisation only).
    pub distribution: Option<u8>,
}

impl CtiSection {
    fn check(&self, sharing: &ShareSettings) -> Result<(), DeployError> {
        if self.connectors.is_empty() {
            return Ok(());
        }
        let named = self.producer_name.as_deref().is_some_and(|n| {
            !n.trim().is_empty() && n.len() <= 128 && !n.chars().any(char::is_control)
        });
        if !named {
            return Err(invalid("cti.producer_name", "required: partners see it"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, c) in self.connectors.iter().enumerate() {
            let field = |f: &str| format!("cti.connectors[{i}].{f}");
            let Some(partner) = sharing.destinations.iter().find(|d| d.id == c.destination) else {
                return Err(invalid(
                    &field("destination"),
                    "not a partner of [[sharing.destinations]]",
                ));
            };
            if !seen.insert(c.destination.as_str()) {
                return Err(invalid(&field("destination"), "listed twice"));
            }
            let taxii = match partner.kind.as_str() {
                "taxii" => true,
                "misp" => false,
                other => {
                    return Err(invalid(
                        &field("destination"),
                        format!("partner kind `{other}`: expects taxii or misp"),
                    ));
                }
            };
            crate::auth::fetch::check_url(&c.url)
                .map_err(|_| invalid(&field("url"), "an https URL (http to loopback only)"))?;
            if taxii && !(c.url.contains("/collections/") && c.url.ends_with("/objects/")) {
                return Err(invalid(
                    &field("url"),
                    "the objects endpoint of a collection: …/collections/{id}/objects/",
                ));
            }
            if c.token_file.is_some() == c.basic_file.is_some() {
                return Err(invalid(
                    &field("token_file"),
                    "`token_file` or `basic_file`",
                ));
            }
            if !taxii && (c.basic_file.is_some() || c.amber_strict_marking.is_some()) {
                return Err(invalid(&field("basic_file"), "TAXII only"));
            }
            if taxii && c.distribution.is_some() {
                return Err(invalid(&field("distribution"), "MISP only"));
            }
            if c.distribution.is_some_and(|d| d > 3) {
                return Err(invalid(&field("distribution"), "0 to 3"));
            }
            if c.amber_strict_marking.as_deref().is_some_and(|m| {
                !rsh_publish::format::stix::valid_stix_id(m, Some("marking-definition"))
            }) {
                return Err(invalid(
                    &field("amber_strict_marking"),
                    "a marking-definition identifier",
                ));
            }
        }
        Ok(())
    }

    /// The connector over these partners, or `None` when none is listed. It sends nothing
    /// until it is given the outbound guard ([`crate::connectors::cti::CtiPush::protect`]).
    pub fn build(
        &self,
        sharing: &ShareSettings,
    ) -> Result<Option<crate::connectors::cti::CtiPush>, DeployError> {
        use crate::connectors::cti::{CtiPush, CtiTarget, Protocol};
        use crate::connectors::http::ConnectorHttp;
        use base64::Engine as _;
        self.check(sharing)?;
        let Some(producer) = self
            .producer_name
            .clone()
            .filter(|_| !self.connectors.is_empty())
        else {
            return Ok(None);
        };
        let mut targets = std::collections::BTreeMap::new();
        for c in &self.connectors {
            let taxii = sharing
                .destinations
                .iter()
                .any(|d| d.id == c.destination && d.kind == "taxii");
            let ca = c
                .ca_file
                .as_deref()
                .map(|p| {
                    read_bounded(p).map_err(|m| {
                        invalid("cti.connectors.ca_file", format!("{}: {m}", p.display()))
                    })
                })
                .transpose()?;
            let authorization = match (&c.token_file, &c.basic_file) {
                (Some(p), _) => {
                    let token = secret_file("cti.connectors.token_file", p)?;
                    if taxii {
                        format!("Bearer {}", token.expose())
                    } else {
                        token.expose().to_owned()
                    }
                }
                (None, Some(p)) => {
                    let pair = secret_file("cti.connectors.basic_file", p)?;
                    format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD.encode(pair.expose())
                    )
                }
                (None, None) => return Err(invalid("cti.connectors.token_file", "missing")),
            };
            let client = ConnectorHttp::new(
                ca,
                Some(zeroize::Zeroizing::new(authorization)),
                Duration::from_secs(60),
            )
            .map_err(|m| invalid("cti", m))?;
            let protocol = if taxii {
                Protocol::Taxii {
                    objects_url: c.url.clone(),
                    amber_strict_marking: c.amber_strict_marking.clone(),
                }
            } else {
                Protocol::Misp {
                    events_url: format!("{}/events/add", c.url.trim_end_matches('/')),
                    distribution: c.distribution.unwrap_or(0),
                }
            };
            targets.insert(
                c.destination.clone(),
                CtiTarget {
                    protocol,
                    client,
                    send_samples: c.send_samples,
                },
            );
        }
        Ok(Some(CtiPush::new(targets, producer)))
    }
}

/// `[inventory]`: the export of the organisation's assets exposure correlation reads (see
/// `rsh_api::connectors::inventory` for the schema). `path` or `url`, and `mapping_file`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InventorySection {
    /// The export file.
    pub path: Option<PathBuf>,
    /// The HTTPS address answering the export.
    pub url: Option<String>,
    /// File holding the bearer token sent to `url`.
    pub token_file: Option<PathBuf>,
    /// PEM file of additional trust anchors for `url`.
    pub ca_file: Option<PathBuf>,
    /// The product mapping (YAML). Required: no product name is guessed.
    pub mapping_file: Option<PathBuf>,
    /// Time between imports, seconds (60 to 86 400).
    pub interval_secs: u64,
    /// Days after which an export, or an asset its source last saw, no longer counts
    /// (1 to 90).
    pub max_age_days: u32,
    /// Largest export read, bytes.
    pub max_bytes: usize,
}

impl Default for InventorySection {
    fn default() -> Self {
        Self {
            path: None,
            url: None,
            token_file: None,
            ca_file: None,
            mapping_file: None,
            interval_secs: 3600,
            max_age_days: 14,
            max_bytes: 64 * 1024 * 1024,
        }
    }
}

impl InventorySection {
    /// Whether anything is configured.
    fn configured(&self) -> bool {
        self.path.is_some() || self.url.is_some()
    }

    fn check(&self) -> Result<(), DeployError> {
        if !self.configured() {
            let stray = self.mapping_file.is_some() || self.token_file.is_some();
            return if stray {
                Err(invalid("inventory", "set `path` or `url`"))
            } else {
                Ok(())
            };
        }
        if self.path.is_some() && self.url.is_some() {
            return Err(invalid("inventory", "`path` or `url`, not both"));
        }
        if self.mapping_file.is_none() {
            return Err(invalid(
                "inventory.mapping_file",
                "required: no product name is guessed",
            ));
        }
        if self.path.is_some() && (self.token_file.is_some() || self.ca_file.is_some()) {
            return Err(invalid(
                "inventory",
                "`token_file` and `ca_file` go with `url`",
            ));
        }
        if let Some(url) = &self.url {
            crate::auth::fetch::check_url(url)
                .map_err(|_| invalid("inventory.url", "an https URL (http to loopback only)"))?;
        }
        if !(60..=86_400).contains(&self.interval_secs) {
            return Err(invalid("inventory.interval_secs", "between 60 and 86400"));
        }
        if !(1..=90).contains(&self.max_age_days) {
            return Err(invalid("inventory.max_age_days", "1 to 90"));
        }
        if !(1024..=256 * 1024 * 1024).contains(&self.max_bytes) {
            return Err(invalid("inventory.max_bytes", "1 KiB to 256 MiB"));
        }
        Ok(())
    }

    /// Time between imports.
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs.clamp(60, 86_400))
    }

    /// The inventory this section describes, or `None` when it configures nothing.
    pub fn build(
        &self,
        env: Arc<dyn Env>,
    ) -> Result<Option<crate::connectors::inventory::AssetInventory>, DeployError> {
        use crate::connectors::http::ConnectorHttp;
        use crate::connectors::inventory::{AssetInventory, InventorySource, ProductMapping};
        self.check()?;
        let Some(mapping_file) = self.mapping_file.as_ref().filter(|_| self.configured()) else {
            return Ok(None);
        };
        let read = |name: &str, path: &Path| {
            read_bounded(path).map_err(|m| invalid(name, format!("{}: {m}", path.display())))
        };
        let mapping = ProductMapping::parse(&read("inventory.mapping_file", mapping_file)?)
            .map_err(|m| invalid("inventory.mapping_file", m))?;
        let source = match (&self.path, &self.url) {
            (Some(path), _) => InventorySource::File(path.clone()),
            (None, Some(url)) => {
                let ca = self
                    .ca_file
                    .as_deref()
                    .map(|p| read("inventory.ca_file", p))
                    .transpose()?;
                let authorization = self
                    .token_file
                    .as_deref()
                    .map(|p| secret_file("inventory.token_file", p))
                    .transpose()?
                    .map(|t| zeroize::Zeroizing::new(format!("Bearer {}", t.expose())));
                InventorySource::Https {
                    url: url.clone(),
                    client: ConnectorHttp::new(ca, authorization, Duration::from_secs(60))
                        .map_err(|m| invalid("inventory", m))?,
                }
            }
            (None, None) => return Ok(None),
        };
        Ok(Some(AssetInventory::new(
            source,
            mapping,
            Duration::from_secs(u64::from(self.max_age_days).saturating_mul(86_400)),
            self.max_bytes,
            env,
        )))
    }
}

/// `[retention]`: this server puts the retention settings on the stores (ClickHouse TTL, S3
/// lifecycle) and runs the expiry jobs. Off by default: it deletes data, so the operator says
/// so, and only one deployment should run it over the stores. The periods in force until they
/// are changed in the console are those of `[stores.retention]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionSection {
    /// Apply and enforce retention.
    pub apply: bool,
    /// Time between expiry passes, seconds (60 to 86 400).
    pub interval_secs: u64,
    /// Settled days whose roll-ups each pass rebuilds before deleting (0 to 31).
    pub rebuild_days: u32,
}

impl Default for RetentionSection {
    fn default() -> Self {
        Self {
            apply: false,
            interval_secs: 3600,
            rebuild_days: 1,
        }
    }
}

impl RetentionSection {
    fn check(&self) -> Result<(), DeployError> {
        if !(60..=86_400).contains(&self.interval_secs) {
            return Err(invalid("retention.interval_secs", "between 60 and 86400"));
        }
        if self.rebuild_days > 31 {
            return Err(invalid("retention.rebuild_days", "at most 31"));
        }
        Ok(())
    }
}

/// `[taxii]`: `[taxii.server]` is `rsh-publish`'s TAXII configuration (`title`, `api_roots`
/// with their `collections`, `public_base_url`, page sizes); the server is mounted under
/// `/taxii2/` behind the API's authentication. `[taxii.write]` bounds writes (`rsh-publish`'s
/// `TaxiiWriteConfig`; the API's defaults are smaller: 10 000 objects per collection, 64 KiB
/// per object). `[[taxii.collections]]` names the permission that reads (`read`, default
/// `data.read`) and the one that writes (`write`, default none) each collection.
/// `fingerprint_object_type` names the custom STIX object type of client fingerprints (default:
/// `x-client-fingerprint` on a new installation; an installation that had feeds keeps
/// `x-rshoney-client-fingerprint`). `amber_strict_marking` is the identifier of the marking
/// definition of TLP:AMBER+STRICT; without it such indicators are marked TLP:RED. Every
/// indicator leaves marked: `default_tlp` marks what neither its entry nor its feed does.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TaxiiSection {
    /// Server configuration (absent: TAXII is off).
    pub server: Option<rsh_publish::taxii::TaxiiConfig>,
    /// Write limits.
    pub write: rsh_publish::taxii::TaxiiWriteConfig,
    /// Per-collection permissions.
    pub collections: Vec<crate::modules::sharing::taxii::CollectionPermission>,
    /// Object type of client fingerprints.
    pub fingerprint_object_type: Option<String>,
    /// Marking definition of TLP:AMBER+STRICT.
    pub amber_strict_marking: Option<String>,
    /// TLP of an indicator that neither its entry nor its feed marks (default `amber`).
    pub default_tlp: Option<crate::modules::artifacts::model::Tlp>,
}

impl Default for TaxiiSection {
    fn default() -> Self {
        Self {
            server: None,
            write: rsh_publish::taxii::TaxiiWriteConfig {
                max_objects_per_request: 1_000,
                max_object_bytes: 64 * 1024,
                max_objects_per_collection: 10_000,
                max_statuses: 1_000,
                max_status_details: 1_000,
            },
            collections: Vec::new(),
            fingerprint_object_type: None,
            amber_strict_marking: None,
            default_tlp: None,
        }
    }
}

impl TaxiiSection {
    /// The mounted server (`None` without `[taxii.server]`).
    pub fn mount(
        &self,
        max_body_bytes: usize,
    ) -> Result<Option<crate::modules::sharing::taxii::TaxiiMount>, DeployError> {
        let Some(server) = &self.server else {
            return Ok(None);
        };
        crate::modules::sharing::taxii::TaxiiMount::new(
            server.clone(),
            self.write.clone(),
            self.collections.clone(),
            max_body_bytes,
        )
        .and_then(|m| {
            m.with_partner_names(
                self.fingerprint_object_type.clone(),
                self.amber_strict_marking.clone(),
            )
        })
        .map(|m| m.with_default_tlp(self.default_tlp))
        .map(Some)
        .map_err(|e| invalid("taxii", e.0))
    }
}

/// Most recorder keys in `[evidence] recorder_keys_file`.
pub const MAX_RECORDER_KEYS: usize = 1000;

/// `[evidence]`: `recorder_keys_file` (`RSH_API_RECORDER_KEYS_FILE`) lists the farm nodes'
/// recorder public keys, a YAML (or JSON) list of `key_id` and `public_key` (Ed25519, 64 hex
/// characters), the keys of each node's `recorder.signing_key_file`. With it, the custody
/// record of a session (`getSessionCustody`) says whether the manifest was sealed by one of
/// them (`trusted`, else `untrusted_key`); without it, seals are checked against the key each
/// manifest names only (`valid_unpinned`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EvidenceSection {
    /// Recorder keys file.
    pub recorder_keys_file: Option<PathBuf>,
}

impl EvidenceSection {
    /// The trust anchors of custody records (none without `recorder_keys_file`).
    pub fn trust(&self) -> Result<crate::modules::sessions::evidence::RecorderTrust, DeployError> {
        let Some(path) = &self.recorder_keys_file else {
            return Ok(Default::default());
        };
        let name = "evidence.recorder_keys_file";
        let fail = |m: String| invalid(name, format!("{}: {m}", path.display()));
        let text = read_bounded(path).map_err(&fail)?;
        let keys: Vec<rsh_recorder::TrustedKey> =
            serde_yaml_ng::from_str(&text).map_err(|e| fail(e.to_string()))?;
        if keys.len() > MAX_RECORDER_KEYS {
            return Err(fail(format!("more than {MAX_RECORDER_KEYS} keys")));
        }
        for k in &keys {
            if k.key_id.trim().is_empty() || k.key_id.len() > 256 {
                return Err(fail("a key_id is empty or longer than 256 bytes".into()));
            }
            let hex_ok =
                k.public_key.len() == 64 && k.public_key.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex_ok {
                return Err(fail(format!(
                    "the public_key of {} is not 64 hexadecimal characters",
                    crate::error::clip(&k.key_id, 64)
                )));
            }
        }
        Ok(crate::modules::sessions::evidence::RecorderTrust { keys })
    }
}

/// `[credentials]`: `keys_file` (`RSH_API_CREDENTIAL_KEYS_FILE`) is the workers' credentials
/// key file (`stages.credentials.keys_file`); with it, `revealCredentialSecret` opens the
/// record-bound seals the pipeline wrote, after the grant check and the audit record. Without
/// it, reveals open with the API's own secret box only.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CredentialsSection {
    /// Key file (YAML: `encryption` and `peppers` lists).
    pub keys_file: Option<PathBuf>,
}

/// `[world]`: with `catalog_file` (`RSH_API_WORLD_CATALOG_FILE`, the operator's product
/// catalogue in `rsh-world`'s YAML form), content jobs are generated, frozen and checked by
/// `rsh-world` in this process and the builder's checker regenerates the world to check it;
/// without it, jobs stay queued for an outside builder. `[world.policy]` is the world policy
/// (reserved suffixes, registered fictional domains, deny lists); RFC 2606 names and empty deny
/// lists by default.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorldSection {
    /// Product catalogue (YAML).
    pub catalog_file: Option<PathBuf>,
    /// World policy.
    pub policy: Option<crate::modules::world::ports::WorldPolicy>,
}

/// `[honeytokens]`: mint with `rsh-honeytoken` over a keyring and kind descriptors, the files
/// rsh-workers' enrich stage reads (`stages.enrich.honeytokens`), so the pipeline recognises
/// every token the API creates. Without both files the API mints synthetic development values
/// that nothing recognises (no trip is ever recorded for them).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HoneytokensSection {
    /// Keyring: YAML list of `rsh-honeytoken` key entries (`RSH_API_HONEYTOKEN_KEYRING_FILE`).
    pub keyring_file: Option<PathBuf>,
    /// Kind descriptors: YAML list (`RSH_API_HONEYTOKEN_KINDS_FILE`).
    pub kinds_file: Option<PathBuf>,
}

impl HoneytokensSection {
    /// The keyring minter, `None` without configuration (the development minter stays).
    pub fn minter(
        &self,
        env: Arc<dyn Env>,
    ) -> Result<Option<crate::modules::honeytokens::keyring::KeyringMinter>, DeployError> {
        match (&self.keyring_file, &self.kinds_file) {
            (None, None) => Ok(None),
            (Some(k), Some(d)) => {
                crate::modules::honeytokens::keyring::KeyringMinter::from_files(k, d, env)
                    .map(Some)
                    .map_err(|m| invalid("honeytokens", m))
            }
            _ => Err(invalid(
                "honeytokens",
                "set both keyring_file and kinds_file, or neither",
            )),
        }
    }
}

/// `[signing]`: the key that signs what nodes pull.
///
/// Without `key_file` the server signs with a key drawn at start-up: documents it publishes
/// stop verifying on the nodes as soon as it restarts, because the published copies are kept
/// in the state store while the key is not. Set it on every deployment whose nodes pull.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SigningSection {
    /// File holding the Ed25519 seed as 64 hexadecimal characters
    /// (`RSH_API_SIGNING_KEY_FILE`). Read at start; never printed.
    pub key_file: Option<PathBuf>,
}

impl SigningSection {
    /// The signer of `key_file`, or `None` without one (the fleet module then draws a key).
    pub fn signer(&self) -> Result<Option<crate::modules::fleet::model::LocalSigner>, DeployError> {
        let Some(path) = &self.key_file else {
            return Ok(None);
        };
        let text = read_bounded(path)
            .map_err(|m| invalid("signing.key_file", format!("{}: {m}", path.display())))?;
        crate::modules::fleet::model::LocalSigner::from_seed_hex(&text)
            .map(Some)
            .map_err(|m| invalid("signing.key_file", format!("{}: {m}", path.display())))
    }
}

/// `[sealing]`: the keys that seal what the API stores and must read back (honeytoken values,
/// webhook and integration secrets). Required outside development; without it, a development
/// server draws a key at start-up and what it sealed cannot be read after a restart.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SealingSection {
    /// The key file (`RSH_API_SEALING_KEY_FILE`); see [`crate::secrets`] for its format. Read
    /// at start; never printed.
    pub key_file: Option<PathBuf>,
}

impl SealingSection {
    /// The secret box of `key_file`, or `None` without one.
    pub fn secret_box(
        &self,
        env: Arc<dyn Env>,
    ) -> Result<Option<crate::secrets::KeyFileSecretBox>, DeployError> {
        let Some(path) = &self.key_file else {
            return Ok(None);
        };
        crate::secrets::KeyFileSecretBox::load(path, env)
            .map(Some)
            .map_err(|e| invalid("sealing.key_file", e.to_string()))
    }
}

/// `[detection]`: where exported rules go.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionSection {
    /// An existing, writable directory that exported rules are written to
    /// (`RSH_API_RULE_EXPORT_DIR`). Without one, exporting a rule answers `not_configured`.
    pub rule_export_dir: Option<PathBuf>,
}

impl DetectionSection {
    /// The rule repository in `rule_export_dir`, or `None` without one.
    pub fn repository(
        &self,
    ) -> Result<Option<crate::modules::detection::export::DirectoryRuleRepository>, DeployError>
    {
        let Some(path) = &self.rule_export_dir else {
            return Ok(None);
        };
        crate::modules::detection::export::DirectoryRuleRepository::open(path)
            .map(Some)
            .map_err(|e| invalid("detection.rule_export_dir", e))
    }
}

/// `[delivery]`: webhooks and notifications ([`crate::outbound`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeliverySection {
    /// Send webhooks (on by default). Off, subscriptions answer `not_configured`.
    pub enabled: bool,
    /// Internal networks receivers may be in. Every private, loopback, link-local and other
    /// special-purpose address is refused unless listed here.
    pub allow_networks: Vec<String>,
    /// Networks refused as well (the organisation's own, decoy addresses), also inside
    /// `allow_networks`.
    pub deny_networks: Vec<String>,
    /// `User-Agent` of deliveries. Receivers may belong to others: it does not name the
    /// platform unless told to.
    pub user_agent: String,
    /// Certificate authorities trusted besides the public ones (PEM), for internal receivers.
    pub ca_file: Option<PathBuf>,
    /// How often the queue and the stores are looked at, seconds.
    pub poll_seconds: u64,
    /// New unanswered request shapes within an hour that make a `miss_surge` event.
    pub miss_surge: u64,
    /// HTTPS receiver of live-pin and kill-switch notifications; without it they notify
    /// nobody, and pins that ask to notify are refused.
    pub notification_url: Option<String>,
    /// File holding the secret notifications are signed with (at least 16 bytes).
    pub notification_secret_file: Option<PathBuf>,
}

impl Default for DeliverySection {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_networks: Vec::new(),
            deny_networks: Vec::new(),
            user_agent: "webhook-delivery".to_owned(),
            ca_file: None,
            poll_seconds: 2,
            miss_surge: 20,
            notification_url: None,
            notification_secret_file: None,
        }
    }
}

impl DeliverySection {
    /// How often to look.
    pub fn poll(&self) -> Duration {
        Duration::from_secs(self.poll_seconds.clamp(1, 3600))
    }

    /// The addresses outbound requests may reach and the client settings (`ca_file`), from
    /// this section.
    fn reach(
        &self,
    ) -> Result<
        (
            rsh_publish::egress::EgressPolicy,
            rsh_publish::sink::http::HttpConfig,
        ),
        DeployError,
    > {
        use rsh_publish::egress::EgressPolicy;
        use rsh_publish::net::Cidr;
        use rsh_publish::sink::http::HttpConfig;
        let network =
            |name: &str, s: &str| Cidr::parse(s).map_err(|e| invalid(name, format!("`{s}`: {e}")));
        let mut policy = EgressPolicy::default();
        for n in &self.allow_networks {
            let net = network("delivery.allow_networks", n)?;
            // Wider than any internal network: it would open loopback and link-local too.
            let shortest = if net.net().addr().is_ipv4() { 8 } else { 7 };
            if net.net().prefix_len() < shortest {
                return Err(invalid(
                    "delivery.allow_networks",
                    format!("`{n}` is too wide: list the receivers' networks"),
                ));
            }
            policy = policy.allow(net);
        }
        for n in &self.deny_networks {
            policy = policy.deny(network("delivery.deny_networks", n)?);
        }
        let mut http = HttpConfig {
            user_agent: self.user_agent.clone(),
            ..HttpConfig::default()
        };
        if let Some(path) = &self.ca_file {
            let pem = read_bounded(path)
                .map_err(|m| invalid("delivery.ca_file", format!("{}: {m}", path.display())))?;
            http.tls.extra_root_pems.push(pem);
        }
        Ok((policy, http))
    }

    /// Where the audit log may be forwarded to, under this section's rules, or `None` when
    /// outbound delivery is switched off.
    pub fn audit_destinations(
        &self,
        env: Arc<dyn Env>,
    ) -> Result<Option<crate::backend::audit_forward::AuditDestinations>, DeployError> {
        use rsh_publish::egress::{GuardedHttps, SystemResolver};
        if !self.enabled {
            return Ok(None);
        }
        let (policy, mut http) = self.reach()?;
        // An audit batch is at most 1 MiB; the receiver may take a while to index it.
        http.request_timeout_ms = 30_000;
        let trust = http.tls.clone();
        let https = GuardedHttps::new(policy.clone(), Arc::new(SystemResolver), http, env)
            .map_err(|e| invalid("delivery", e.to_string()))?;
        Ok(Some(crate::backend::audit_forward::AuditDestinations {
            https: Arc::new(https),
            policy,
            trust,
        }))
    }

    /// The delivery wiring, or `None` when switched off. Fails on a network, file or URL
    /// that cannot be used.
    pub fn delivery(
        &self,
        env: Arc<dyn Env>,
    ) -> Result<Option<crate::outbound::DeliveryConfig>, DeployError> {
        use rsh_publish::destination::{DestinationUrl, UrlPolicy};
        use rsh_publish::egress::{GuardedHttps, SystemResolver};
        if !self.enabled {
            return Ok(None);
        }
        let (policy, http) = self.reach()?;
        let client = GuardedHttps::new(policy, Arc::new(SystemResolver), http, env)
            .map_err(|e| invalid("delivery", e.to_string()))?;
        let notifications = match (&self.notification_url, &self.notification_secret_file) {
            (None, None) => None,
            (Some(url), Some(path)) => {
                let parsed = DestinationUrl::parse(url, &UrlPolicy::default())
                    .map_err(|e| invalid("delivery.notification_url", e.to_string()))?;
                if client.refuses_literal(parsed.as_url()) {
                    return Err(invalid(
                        "delivery.notification_url",
                        "nothing is sent to that address unless delivery.allow_networks opens it",
                    ));
                }
                let secret = secret_file("delivery.notification_secret_file", path)?;
                let bytes = secret.expose().as_bytes().to_vec();
                if bytes.len() < 16 {
                    return Err(invalid(
                        "delivery.notification_secret_file",
                        "the secret is shorter than 16 bytes",
                    ));
                }
                Some(crate::outbound::NotificationTarget {
                    url: url.clone(),
                    secret: zeroize::Zeroizing::new(bytes),
                })
            }
            _ => {
                return Err(invalid(
                    "delivery.notification_url",
                    "notification_url and notification_secret_file go together",
                ));
            }
        };
        Ok(Some(crate::outbound::DeliveryConfig {
            client: Arc::new(client),
            notifications,
            policy: rsh_publish::delivery::outbox::OutboxPolicy::default(),
            miss_surge: self.miss_surge,
        }))
    }
}

/// Environment variables read (besides `RSH_*_FILE` for the three secrets).
pub const ENV_VARS: &[&str] = &[
    "RSH_API_LISTEN",
    "RSH_API_CORS_ORIGINS",
    "RSH_API_HSTS",
    "RSH_API_NEUTRAL_PUBLIC",
    "RSH_API_MAX_BODY_BYTES",
    "RSH_API_REQUEST_TIMEOUT_SECS",
    "RSH_LOG_FORMAT",
    "RSH_OIDC_ISSUER",
    "RSH_OIDC_AUDIENCE",
    "RSH_OIDC_GROUPS_CLAIM",
    "RSH_OIDC_ROLE_MAP",
    "RSH_API_DEV_MEMORY_STORES",
    "RSH_API_DEV",
    "RSH_API_DEV_API_KEY_FILE",
    "RSH_API_SIGNING_KEY_FILE",
    "RSH_API_SEALING_KEY_FILE",
    "RSH_API_RULE_EXPORT_DIR",
    "RSH_API_HONEYTOKEN_KEYRING_FILE",
    "RSH_API_HONEYTOKEN_KINDS_FILE",
    "RSH_API_CREDENTIAL_KEYS_FILE",
    "RSH_API_WORLD_CATALOG_FILE",
    "RSH_API_RECORDER_KEYS_FILE",
    "RSH_CLICKHOUSE_URL",
    "RSH_CLICKHOUSE_DATABASE",
    "RSH_CLICKHOUSE_USER",
    "RSH_CLICKHOUSE_PASSWORD",
    "RSH_DATABASE_URL",
    "RSH_S3_ENDPOINT",
    "RSH_S3_REGION",
    "RSH_S3_ACCESS_KEY_ID",
    "RSH_S3_SECRET_ACCESS_KEY",
];

fn read_bounded(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut text = String::new();
    f.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    Ok(text)
}

fn secret_file(name: &str, path: &Path) -> Result<Secret, DeployError> {
    let text = read_bounded(path).map_err(|m| invalid(name, format!("{}: {m}", path.display())))?;
    let value = text.trim_end_matches(['\n', '\r']).to_owned();
    if value.is_empty() {
        return Err(invalid(name, format!("{} is empty", path.display())));
    }
    Ok(Secret::new(value))
}

fn flag(name: &str, v: &str) -> Result<bool, DeployError> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        _ => Err(invalid(name, "expects true or false")),
    }
}

fn number<T: std::str::FromStr>(name: &str, v: &str) -> Result<T, DeployError> {
    v.trim()
        .parse()
        .map_err(|_| invalid(name, "expects a whole number"))
}

impl DeployConfig {
    /// Parses a configuration file.
    pub fn from_file(path: &Path) -> Result<Self, DeployError> {
        let file_err = |message: String| DeployError::File {
            path: path.display().to_string(),
            message,
        };
        let text = read_bounded(path).map_err(file_err)?;
        toml::from_str(&text).map_err(|e| file_err(e.to_string()))
    }

    /// Applies the variables of `vars` (as [`ENV_VARS`] and `RSH_*_FILE` name them).
    pub fn apply_env(&mut self, vars: &BTreeMap<String, String>) -> Result<(), DeployError> {
        let get = |k: &str| vars.get(k).map(String::as_str);
        if let Some(v) = get("RSH_API_LISTEN") {
            self.api.listen = v
                .trim()
                .parse()
                .map_err(|_| invalid("RSH_API_LISTEN", "expects host:port"))?;
        }
        if let Some(v) = get("RSH_API_CORS_ORIGINS") {
            self.api.cors_origins = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Some(v) = get("RSH_API_HSTS") {
            self.api.hsts = flag("RSH_API_HSTS", v)?;
        }
        if let Some(v) = get("RSH_API_NEUTRAL_PUBLIC") {
            self.api.neutral_public = flag("RSH_API_NEUTRAL_PUBLIC", v)?;
        }
        if let Some(v) = get("RSH_API_MAX_BODY_BYTES") {
            self.api.max_body_bytes = number("RSH_API_MAX_BODY_BYTES", v)?;
        }
        if let Some(v) = get("RSH_API_REQUEST_TIMEOUT_SECS") {
            self.api.request_timeout_secs = number("RSH_API_REQUEST_TIMEOUT_SECS", v)?;
        }
        if let Some(v) = get("RSH_LOG_FORMAT") {
            self.api.log_format = v.trim().to_owned();
        }
        let oidc_vars = [
            "RSH_OIDC_ISSUER",
            "RSH_OIDC_AUDIENCE",
            "RSH_OIDC_GROUPS_CLAIM",
            "RSH_OIDC_ROLE_MAP",
        ];
        if oidc_vars.iter().any(|k| vars.contains_key(*k)) {
            let o = self.oidc.get_or_insert_with(OidcSection::default);
            if let Some(v) = get("RSH_OIDC_ISSUER") {
                o.issuer = v.trim().to_owned();
            }
            if let Some(v) = get("RSH_OIDC_AUDIENCE") {
                o.audience = v.trim().to_owned();
            }
            if let Some(v) = get("RSH_OIDC_GROUPS_CLAIM") {
                o.groups_claim = v.trim().to_owned();
            }
            if let Some(v) = get("RSH_OIDC_ROLE_MAP") {
                o.role_map = Some(v.to_owned());
            }
        }
        if let Some(v) = get("RSH_API_DEV_MEMORY_STORES") {
            self.dev.memory_stores = flag("RSH_API_DEV_MEMORY_STORES", v)?;
        }
        if let Some(v) = get("RSH_API_DEV") {
            self.dev.development = flag("RSH_API_DEV", v)?;
        }
        if let Some(v) = get("RSH_API_DEV_API_KEY_FILE") {
            let v = v.trim();
            self.dev.api_key_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_SIGNING_KEY_FILE") {
            let v = v.trim();
            self.signing.key_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_SEALING_KEY_FILE") {
            let v = v.trim();
            self.sealing.key_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_RULE_EXPORT_DIR") {
            let v = v.trim();
            self.detection.rule_export_dir = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_HONEYTOKEN_KEYRING_FILE") {
            let v = v.trim();
            self.honeytokens.keyring_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_HONEYTOKEN_KINDS_FILE") {
            let v = v.trim();
            self.honeytokens.kinds_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_CREDENTIAL_KEYS_FILE") {
            let v = v.trim();
            self.credentials.keys_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_WORLD_CATALOG_FILE") {
            let v = v.trim();
            self.world.catalog_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("RSH_API_RECORDER_KEYS_FILE") {
            let v = v.trim();
            self.evidence.recorder_keys_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        for (k, field) in [
            ("RSH_DATABASE_URL_FILE", 0),
            ("RSH_CLICKHOUSE_PASSWORD_FILE", 1),
            ("RSH_S3_SECRET_ACCESS_KEY_FILE", 2),
        ] {
            if let Some(v) = get(k) {
                let p = Some(PathBuf::from(v));
                match field {
                    0 => self.secrets.database_url_file = p,
                    1 => self.secrets.clickhouse_password_file = p,
                    _ => self.secrets.s3_secret_access_key_file = p,
                }
            }
        }
        let store_vars = rsh_store::config::ENV_VARS;
        if store_vars.iter().any(|k| vars.contains_key(*k)) {
            let s = self.stores.get_or_insert_with(StoreConfig::default);
            if let Some(v) = get("RSH_CLICKHOUSE_URL") {
                s.clickhouse.url = v.to_owned();
            }
            if let Some(v) = get("RSH_CLICKHOUSE_DATABASE") {
                s.clickhouse.database = v.to_owned();
            }
            if let Some(v) = get("RSH_CLICKHOUSE_USER") {
                s.clickhouse.user = v.to_owned();
            }
            if let Some(v) = get("RSH_CLICKHOUSE_PASSWORD") {
                s.clickhouse.password = Secret::new(v);
            }
            if let Some(v) = get("RSH_DATABASE_URL") {
                s.postgres.url = Secret::new(v);
            }
            if let Some(v) = get("RSH_S3_ENDPOINT") {
                s.s3.endpoint = v.to_owned();
            }
            if let Some(v) = get("RSH_S3_REGION") {
                s.s3.region = v.to_owned();
            }
            if let Some(v) = get("RSH_S3_ACCESS_KEY_ID") {
                s.s3.access_key_id = v.to_owned();
            }
            if let Some(v) = get("RSH_S3_SECRET_ACCESS_KEY") {
                s.s3.secret_access_key = Secret::new(v);
            }
        }
        Ok(())
    }

    /// The variables of the process environment this configuration reads.
    pub fn process_env() -> BTreeMap<String, String> {
        ENV_VARS
            .iter()
            .copied()
            .chain([
                "RSH_DATABASE_URL_FILE",
                "RSH_CLICKHOUSE_PASSWORD_FILE",
                "RSH_S3_SECRET_ACCESS_KEY_FILE",
            ])
            .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_owned(), v)))
            .collect()
    }

    /// Reads the secret files into the store configuration.
    pub fn resolve_secrets(&mut self) -> Result<(), DeployError> {
        let files = self.secrets.clone();
        let any = files.database_url_file.is_some()
            || files.clickhouse_password_file.is_some()
            || files.s3_secret_access_key_file.is_some();
        if !any {
            return Ok(());
        }
        let s = self.stores.get_or_insert_with(StoreConfig::default);
        if let Some(p) = &files.database_url_file {
            s.postgres.url = secret_file("secrets.database_url_file", p)?;
        }
        if let Some(p) = &files.clickhouse_password_file {
            s.clickhouse.password = secret_file("secrets.clickhouse_password_file", p)?;
        }
        if let Some(p) = &files.s3_secret_access_key_file {
            s.s3.secret_access_key = secret_file("secrets.s3_secret_access_key_file", p)?;
        }
        Ok(())
    }

    /// Checks what can be checked without a network.
    pub fn validate(&self) -> Result<(), DeployError> {
        if !matches!(self.api.log_format.as_str(), "json" | "text") {
            return Err(invalid("api.log_format", "expects json or text"));
        }
        if self.api.max_body_bytes == 0 {
            return Err(invalid("api.max_body_bytes", "must be positive"));
        }
        if !(1..=10_000).contains(&self.api.intake_reports_per_second) {
            return Err(invalid("api.intake_reports_per_second", "1 to 10000"));
        }
        if !(100..=100_000).contains(&self.api.intake_burst) {
            return Err(invalid("api.intake_burst", "100 to 100000"));
        }
        if !(1..=400).contains(&self.api.report_standing_days) {
            return Err(invalid("api.report_standing_days", "1 to 400"));
        }
        self.retention.check()?;
        self.inventory.check()?;
        self.cti.check(&self.sharing)?;
        self.case_tool.check()?;
        if let Some(o) = &self.oidc {
            if o.issuer.trim().is_empty() {
                return Err(invalid("oidc.issuer", "missing"));
            }
            let url = reqwest::Url::parse(&o.issuer)
                .map_err(|e| invalid("oidc.issuer", e.to_string()))?;
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
                return Err(invalid(
                    "oidc.issuer",
                    "must be https (http only to a loopback host)",
                ));
            }
            if o.audience.trim().is_empty() {
                return Err(invalid("oidc.audience", "missing"));
            }
            if let Some(m) = &o.role_map {
                crate::auth::oidc::parse_role_map(m).map_err(|e| invalid("oidc.role_map", e))?;
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        for (i, d) in self.sharing.destinations.iter().enumerate() {
            let field = |f: &str| format!("sharing.destinations[{i}].{f}");
            for (f, v) in [
                ("id", &d.id),
                ("name", &d.name),
                ("kind", &d.kind),
                ("approved_by", &d.approved_by),
                ("reference", &d.reference),
            ] {
                if v.trim().is_empty() || v.chars().count() > 200 {
                    return Err(invalid(&field(f), "1 to 200 characters"));
                }
            }
            if d.id.chars().count() > 64 {
                return Err(invalid(&field("id"), "at most 64 characters"));
            }
            if !ids.insert(d.id.trim()) {
                return Err(invalid(&field("id"), "used twice"));
            }
        }
        let v = &self.validity;
        if v.request_ttl_secs == 0 || v.request_ttl_secs > v.max_ttl_secs {
            return Err(invalid(
                "validity.request_ttl_secs",
                "positive, at most validity.max_ttl_secs",
            ));
        }
        if v.enabled {
            v.settings().require_enabled().map_err(|_| {
                invalid(
                    "validity.approval",
                    "required (approver and reference) when enabled",
                )
            })?;
        }
        if self.dev.api_key_file.is_some() {
            if !self.dev.is_development() {
                return Err(invalid(
                    "dev.api_key_file",
                    "a development API key only in development: set dev.memory_stores or \
                     dev.development (RSH_API_DEV=1)",
                ));
            }
            if self.dev.api_key_roles.is_empty() {
                return Err(invalid("dev.api_key_roles", "at least one role"));
            }
            if self.dev.api_key_lifetime_days == 0 {
                return Err(invalid("dev.api_key_lifetime_days", "at least 1"));
            }
        }
        match (&self.stores, self.dev.memory_stores) {
            (Some(_), true) => Err(invalid(
                "dev.memory_stores",
                "set together with a store configuration: choose one",
            )),
            (None, false) => Err(invalid(
                "stores",
                "no store configured: set RSH_DATABASE_URL, RSH_CLICKHOUSE_URL and RSH_S3_* \
                 (or a [stores] section), or ask for the in-memory doubles with \
                 --dev-memory-stores",
            )),
            (Some(s), false) => {
                s.validate().map_err(|e| invalid("stores", e.to_string()))?;
                if s.postgres.url.is_empty() {
                    return Err(invalid("stores.postgres.url", "missing (RSH_DATABASE_URL)"));
                }
                Ok(())
            }
            (None, true) => Ok(()),
        }
    }

    /// The effective configuration as TOML, every secret `[redacted]`.
    pub fn redacted(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_else(|e| format!("# unprintable: {e}"))
    }

    /// The server settings of [`crate::ApiConfig`].
    pub fn api_config(&self) -> crate::ApiConfig {
        crate::ApiConfig {
            cors_origins: self.api.cors_origins.clone(),
            hsts: self.api.hsts,
            neutral_public: self.api.neutral_public,
            max_body_bytes: self.api.max_body_bytes,
            request_timeout: Duration::from_secs(self.api.request_timeout_secs.max(1)),
            intake_rate: f64::from(self.api.intake_reports_per_second),
            intake_burst: self.api.intake_burst,
            report_standing_max_age: Duration::from_secs(
                u64::from(self.api.report_standing_days) * 86_400,
            ),
            ..crate::ApiConfig::default()
        }
    }
}

/// The real stores of a configuration, opened (connection pools are lazy: nothing is written).
pub struct OpenStores {
    /// PostgreSQL.
    pub state: Arc<PgStateStore>,
    /// ClickHouse.
    pub events: Arc<ClickHouseEventStore>,
    /// The four buckets.
    pub buckets: Vec<(ObjectKind, Arc<S3ObjectStore>)>,
    /// The configuration they were opened with.
    pub config: StoreConfig,
}

/// The bucket kinds, in [`Buckets`] order.
pub const BUCKET_KINDS: [ObjectKind; 4] = [
    ObjectKind::Capture,
    ObjectKind::Artifact,
    ObjectKind::Sample,
    ObjectKind::Profile,
];

impl OpenStores {
    /// Opens the stores of `cfg` (S3 request signing uses `wall`, the real clock).
    pub fn open(
        cfg: &StoreConfig,
        env: Arc<dyn Env>,
        wall: Arc<dyn Env>,
    ) -> Result<Self, DeployError> {
        let store = |e: rsh_store::StoreError| DeployError::Store(e.to_string());
        let state = Arc::new(PgStateStore::connect(&cfg.postgres, env.clone()).map_err(store)?);
        let events = Arc::new(
            ClickHouseEventStore::new(cfg.clickhouse.clone(), cfg.retention.clone(), env)
                .map_err(store)?,
        );
        let mut buckets = Vec::new();
        for kind in BUCKET_KINDS {
            buckets.push((
                kind,
                Arc::new(S3ObjectStore::new(&cfg.s3, kind, wall.clone()).map_err(store)?),
            ));
        }
        Ok(Self {
            state,
            events,
            buckets,
            config: cfg.clone(),
        })
    }

    /// Health of every store (read-only probes).
    pub async fn health(&self) -> Vec<(String, HealthReport)> {
        let mut out = vec![
            ("postgres".to_owned(), self.state.health().await),
            ("clickhouse".to_owned(), self.events.health().await),
        ];
        for (kind, b) in &self.buckets {
            out.push((format!("s3:{kind}"), b.health().await));
        }
        out
    }

    /// Applies the PostgreSQL migrations, the ClickHouse schema and creates missing buckets.
    pub async fn migrate(&self) -> Result<Vec<String>, DeployError> {
        let store = |e: rsh_store::StoreError| DeployError::Store(e.to_string());
        let mut done = Vec::new();
        let report = rsh_store::state::migrate(&self.config.postgres)
            .await
            .map_err(store)?;
        // Forward-only: every migration this build knows is applied in order, the intake
        // tables of 0004 (credential records, enrichment updates, quarantines) included.
        for m in rsh_store::state::migrations::MIGRATIONS {
            let state = if report.applied.contains(&m.version) {
                "applied"
            } else {
                "present"
            };
            done.push(format!(
                "postgres: migration {:04} ({}) {state}",
                m.version, m.name
            ));
        }
        let expected = rsh_store::state::migrations::expected_version();
        if report.version.version != expected.version {
            return Err(DeployError::Store(format!(
                "postgres: schema at version {} after migrating, this build needs {}",
                report.version.version, expected.version
            )));
        }
        done.push(format!(
            "postgres: schema version {} ({})",
            report.version.version, report.version.checksum
        ));
        let v = self.events.ensure_schema().await.map_err(store)?;
        done.push(format!("clickhouse: schema {v:?}"));
        for (kind, b) in &self.buckets {
            let created = b.ensure_bucket().await.map_err(store)?;
            done.push(format!(
                "s3:{kind}: {}",
                if created { "created" } else { "present" }
            ));
            // The rule an older version set to expire captures goes: the passes do that.
            if *kind == ObjectKind::Capture {
                b.remove_delete_rules(&self.config.retention)
                    .await
                    .map_err(store)?;
            }
        }
        Ok(done)
    }

    /// The API backend on these stores.
    pub fn backend(&self, env: Arc<dyn Env>, limits: BackendLimits) -> StoreBackend {
        let bucket = |i: usize| -> Arc<dyn Bucket> {
            match self.buckets.get(i) {
                Some((_, b)) => b.clone(),
                None => self.buckets[0].1.clone(),
            }
        };
        let state: Arc<dyn StateStore> = self.state.clone();
        let events: Arc<dyn EventStore> = self.events.clone();
        StoreBackend::new(
            state,
            events,
            self.config.clickhouse.limits,
            Buckets {
                captures: bucket(0),
                artifacts: bucket(1),
                samples: bucket(2),
                profiles: bucket(3),
            },
            env,
            limits,
        )
        // The workers' keyed documents (same tables): the cluster stage's request queue.
        .with_actor_state(Arc::new(
            rsh_store::actor_state::PgActorStateStore::from_state_store(&self.state),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// An opened network wide enough to hold loopback and link-local is a mistake, not a list
    /// of receivers; and deliveries do not say what sends them.
    #[test]
    fn delivery_opens_only_networks_of_receivers_and_stays_unnamed() {
        let env: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::new(0, 1));
        let opening = |net: &str| DeliverySection {
            allow_networks: vec![net.to_owned()],
            ..DeliverySection::default()
        };
        for wide in ["0.0.0.0/0", "0.0.0.0/7", "::/0", "fc00::/6"] {
            let e = opening(wide)
                .delivery(env.clone())
                .err()
                .map(|e| e.to_string());
            assert!(
                e.as_ref().is_some_and(|e| e.contains("too wide")),
                "{wide}: {e:?}"
            );
        }
        for internal in ["10.0.0.0/8", "fc00::/7"] {
            assert!(
                opening(internal).delivery(env.clone()).is_ok(),
                "{internal}"
            );
        }
        let sent_as = DeliverySection::default().user_agent.to_ascii_lowercase();
        assert!(
            !sent_as.contains("rsh") && !sent_as.contains("honey"),
            "{sent_as}"
        );
    }

    #[test]
    fn file_then_environment() {
        let mut c: DeployConfig = toml::from_str(
            r#"
            [api]
            listen = "0.0.0.0:9000"
            hsts = true
            [oidc]
            issuer = "https://sso.example/dex"
            [stores.clickhouse]
            url = "http://clickhouse:8123"
            "#,
        )
        .unwrap();
        c.apply_env(&vars(&[
            ("RSH_API_LISTEN", "127.0.0.1:7000"),
            ("RSH_DATABASE_URL", "postgres://rsh:hunter2@db/rsh"),
            ("RSH_OIDC_AUDIENCE", "console"),
        ]))
        .unwrap();
        assert_eq!(c.api.listen.port(), 7000);
        assert!(c.api.hsts);
        let o = c.oidc.as_ref().unwrap();
        assert_eq!(o.issuer, "https://sso.example/dex");
        assert_eq!(o.audience, "console");
        let s = c.stores.as_ref().unwrap();
        assert_eq!(s.clickhouse.url, "http://clickhouse:8123");
        assert_eq!(s.postgres.url.expose(), "postgres://rsh:hunter2@db/rsh");
        c.validate().unwrap();
        // Secrets never print.
        let shown = c.redacted();
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("[redacted]"), "{shown}");
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn secrets_from_files() {
        let dir = std::env::temp_dir().join(format!("rsh-api-deploy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("db");
        std::fs::write(&p, "postgres://rsh:s3cr3t@db/rsh\n").unwrap();
        let mut c = DeployConfig::default();
        c.apply_env(&vars(&[("RSH_DATABASE_URL_FILE", p.to_str().unwrap())]))
            .unwrap();
        c.resolve_secrets().unwrap();
        let s = c.stores.as_ref().unwrap();
        assert_eq!(s.postgres.url.expose(), "postgres://rsh:s3cr3t@db/rsh");
        assert!(!c.redacted().contains("s3cr3t"));
        std::fs::write(&p, "").unwrap();
        assert!(
            c.resolve_secrets().is_err(),
            "an empty secret file is refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sharing_partners_and_validity_checking() {
        let mut c: DeployConfig = toml::from_str(
            r#"
            [dev]
            memory_stores = true
            [[sharing.destinations]]
            id = "cert-eu"
            name = "CERT-EU"
            kind = "misp"
            approved_by = "ciso"
            approved_at = "2026-01-01T00:00:00Z"
            reference = "AGR-12"
            max_tlp = "amber"
            [validity]
            enabled = true
            request_ttl_secs = 3600
            [validity.approval]
            approver = "dpo"
            approved_at = "2026-01-02T00:00:00Z"
            reference = "D7-2026"
            "#,
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.sharing.destinations[0].id, "cert-eu");
        let s = c.validity.settings();
        assert!(s.require_enabled().is_ok());
        assert_eq!(s.request_ttl, Duration::from_secs(3600));
        // On without an approval, or a partner named twice, is refused.
        c.validity.approval = None;
        assert!(c.validate().is_err());
        c.validity.enabled = false;
        c.validate().unwrap();
        let again = c.sharing.destinations[0].clone();
        c.sharing.destinations.push(again);
        assert!(c.validate().is_err());
        // Off and empty by default.
        let d = DeployConfig::default();
        assert!(d.sharing.destinations.is_empty());
        assert!(!d.validity.enabled);
    }

    #[test]
    fn in_memory_stores_only_when_asked() {
        let c = DeployConfig::default();
        let e = c.validate().unwrap_err().to_string();
        assert!(e.contains("--dev-memory-stores"), "{e}");
        let mut c = DeployConfig::default();
        c.apply_env(&vars(&[("RSH_API_DEV_MEMORY_STORES", "1")]))
            .unwrap();
        c.validate().unwrap();
        c.apply_env(&vars(&[("RSH_DATABASE_URL", "postgres://x@db/rsh")]))
            .unwrap();
        assert!(c.validate().is_err(), "both at once is refused");
    }

    #[test]
    fn development_key_only_in_development() {
        let mut c = DeployConfig::default();
        c.apply_env(&vars(&[
            ("RSH_DATABASE_URL", "postgres://x@db/rsh"),
            ("RSH_API_DEV_API_KEY_FILE", "/tmp/rsh-dev-key"),
        ]))
        .unwrap();
        let e = c.validate().unwrap_err().to_string();
        assert!(e.contains("dev.api_key_file"), "{e}");
        // The development flag on real stores, or the in-memory doubles, allow it.
        c.apply_env(&vars(&[("RSH_API_DEV", "1")])).unwrap();
        let _ = c
            .validate()
            .map_err(|e| assert!(!e.to_string().contains("dev."), "{e}"));
        let mut m = DeployConfig::default();
        m.dev.memory_stores = true;
        m.dev.api_key_file = Some("/tmp/rsh-dev-key".into());
        m.validate().unwrap();
        assert!(m.dev.dev_key().is_some());
        m.dev.api_key_roles.clear();
        assert!(m.validate().is_err());
        // Nothing asked, nothing minted.
        assert!(DeployConfig::default().dev.dev_key().is_none());
    }

    #[test]
    fn retention_is_applied_only_when_asked_and_within_bounds() {
        assert!(!DeployConfig::default().retention.apply);
        let c: DeployConfig = toml::from_str("[retention]\napply = true\n").unwrap();
        assert!(c.retention.apply);
        assert_eq!(c.retention.interval_secs, 3600);
        assert!(c.retention.check().is_ok());
        for bad in [
            "interval_secs = 59",
            "interval_secs = 86401",
            "rebuild_days = 32",
        ] {
            let c: DeployConfig = toml::from_str(&format!("[retention]\n{bad}\n")).unwrap();
            assert!(c.retention.check().is_err(), "{bad}");
        }
    }

    #[test]
    fn bad_values_are_refused() {
        for (k, v) in [
            ("RSH_API_LISTEN", "nowhere"),
            ("RSH_API_HSTS", "maybe"),
            ("RSH_API_MAX_BODY_BYTES", "-1"),
        ] {
            let mut c = DeployConfig::default();
            assert!(c.apply_env(&vars(&[(k, v)])).is_err(), "{k}={v}");
        }
        let mut c = DeployConfig::default();
        c.dev.memory_stores = true;
        c.apply_env(&vars(&[("RSH_OIDC_ISSUER", "http://sso.example")]))
            .unwrap();
        assert!(c.validate().is_err(), "plain http to a remote issuer");
        assert!(
            toml::from_str::<DeployConfig>("[api]\nlisten_on = 1\n").is_err(),
            "unknown keys are refused"
        );
    }

    /// A unique scratch file under the system temporary directory (no tempfile dependency).
    fn scratch(name: &str, content: &str) -> PathBuf {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("rsh-api-{name}-{}-{n}-{seq}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn honeytokens_take_both_files_from_the_environment_or_neither() {
        let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
        let mut c = DeployConfig::default();
        assert!(c.honeytokens.minter(env.clone()).unwrap().is_none());
        let keyring = scratch(
            "honey-keyring",
            &format!(
                "- {{ id: 1, secret: \"{}\", state: active }}\n",
                "7b".repeat(32)
            ),
        );
        let kinds = scratch(
            "honey-kinds",
            "- type: template\n  id: illustrative-env-key\n  class: api_key\n  carriers:\n    \
             - role: secret\n      format:\n        templates:\n          \
             - - literal: \"ek_\"\n            - { chars: base62, len: 24 }\n",
        );
        c.apply_env(&vars(&[(
            "RSH_API_HONEYTOKEN_KEYRING_FILE",
            keyring.to_str().unwrap(),
        )]))
        .unwrap();
        let err = c.honeytokens.minter(env.clone()).unwrap_err().to_string();
        assert!(err.contains("both"), "{err}");
        c.apply_env(&vars(&[(
            "RSH_API_HONEYTOKEN_KINDS_FILE",
            kinds.to_str().unwrap(),
        )]))
        .unwrap();
        let minter = c.honeytokens.minter(env).unwrap().unwrap();
        use crate::modules::honeytokens::model::TokenMinter;
        assert_eq!(minter.descriptors()[0].id, "illustrative-env-key");
        // The redacted configuration names the files, never what they hold.
        let shown = c.redacted();
        assert!(!shown.contains(&"7b".repeat(32)), "{shown}");
        std::fs::remove_file(keyring).ok();
        std::fs::remove_file(kinds).ok();
    }

    #[test]
    fn a_kept_signing_key_signs_under_the_same_id_across_restarts() {
        // The seam the dev demo hit: published documents live in the state store, so a key
        // drawn at each start makes every node refuse them after a restart.
        let seed = "8f".repeat(32);
        let path = scratch("signing", &format!("{seed}\n"));
        let mut c = DeployConfig::default();
        c.apply_env(&vars(&[(
            "RSH_API_SIGNING_KEY_FILE",
            path.to_str().unwrap(),
        )]))
        .unwrap();
        let first = c.signing.signer().unwrap().unwrap();
        let second = c.signing.signer().unwrap().unwrap();
        use crate::modules::fleet::model::Signer as _;
        assert_eq!(first.key_id(), second.key_id());
        assert_eq!(first.public_key_hex(), second.public_key_hex());
        assert_eq!(first.public_key_hex().len(), 64);
        // What a node pins verifies what the second process signs.
        let doc = futures::executor::block_on(second.sign(
            "rshoney.desired-state.v1",
            &serde_json::json!({"generation": 1}),
        ))
        .unwrap();
        let mut trusted = rsh_core::fleet::signing::TrustedKeys::new();
        trusted
            .insert_hex(first.key_id(), &first.public_key_hex())
            .unwrap();
        let payload: serde_json::Value = doc
            .verify("rshoney.desired-state.v1", &trusted, 1 << 20)
            .unwrap();
        assert_eq!(payload["generation"], 1);
        assert!(!c.redacted().contains(&seed), "the seed is never printed");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn a_malformed_signing_key_is_refused_without_quoting_it() {
        for bad in ["not-hex-at-all", &"zz".repeat(32), &"ab".repeat(31)] {
            let path = scratch("bad-signing", bad);
            let c = DeployConfig {
                signing: SigningSection {
                    key_file: Some(path.clone()),
                },
                ..DeployConfig::default()
            };
            let err = c.signing.signer().err().unwrap().to_string();
            assert!(err.contains("signing.key_file"), "{err}");
            assert!(!err.contains(bad), "{err}");
            std::fs::remove_file(path).ok();
        }
        let missing = DeployConfig {
            signing: SigningSection {
                key_file: Some(PathBuf::from("/nonexistent/rsh-api-signing-key")),
            },
            ..DeployConfig::default()
        };
        assert!(missing.signing.signer().is_err());
        assert!(DeployConfig::default().signing.signer().unwrap().is_none());
    }
}
