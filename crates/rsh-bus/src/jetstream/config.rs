//! Connection configuration: servers, credentials and TLS.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::BusError;

/// A secret value and where to read it from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", content = "value", rename_all = "snake_case")]
pub enum Secret {
    /// The secret itself (tests and development only).
    Inline(String),
    /// A file holding the secret; surrounding whitespace is trimmed.
    File(PathBuf),
    /// An environment variable holding the secret.
    Env(String),
}

impl Secret {
    /// Reads the secret.
    pub fn resolve(&self) -> Result<String, BusError> {
        match self {
            Secret::Inline(s) => Ok(s.clone()),
            Secret::File(p) => std::fs::read_to_string(p)
                .map(|s| s.trim().to_owned())
                .map_err(|e| BusError::InvalidConfig(format!("secret file {}: {e}", p.display()))),
            Secret::Env(v) => std::env::var(v)
                .map_err(|e| BusError::InvalidConfig(format!("secret variable {v}: {e}"))),
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Inline(_) => f.write_str("Secret::Inline(<redacted>)"),
            Secret::File(p) => write!(f, "Secret::File({})", p.display()),
            Secret::Env(v) => write!(f, "Secret::Env({v})"),
        }
    }
}

/// How the client authenticates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NatsAuth {
    /// No authentication.
    #[default]
    None,
    /// A bearer token.
    Token {
        /// The token.
        token: Secret,
    },
    /// A user name and password.
    UserPassword {
        /// User name.
        user: String,
        /// Password.
        password: Secret,
    },
    /// An NKey seed.
    Nkey {
        /// The seed.
        seed: Secret,
    },
    /// A `.creds` file (JWT and NKey seed), as issued by an operator.
    CredentialsFile {
        /// Path of the file.
        path: PathBuf,
    },
}

/// TLS settings. Certificates are PEM files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatsTls {
    /// Refuse to connect without TLS.
    #[serde(default)]
    pub require: bool,
    /// Start TLS before the NATS handshake (server must be configured for it).
    #[serde(default)]
    pub tls_first: bool,
    /// Additional root certificates.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Client certificate for mutual TLS.
    #[serde(default)]
    pub client_cert_file: Option<PathBuf>,
    /// Client private key for mutual TLS.
    #[serde(default)]
    pub client_key_file: Option<PathBuf>,
}

/// Everything needed to connect to a NATS server or cluster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatsConfig {
    /// Server URLs, e.g. `nats://bus-1:4222` or `tls://bus-1:4222`.
    pub servers: Vec<String>,
    /// Connection name shown in server monitoring.
    #[serde(default)]
    pub name: Option<String>,
    /// Authentication.
    #[serde(default)]
    pub auth: NatsAuth,
    /// TLS.
    #[serde(default)]
    pub tls: Option<NatsTls>,
    /// Prefix of reply inboxes. Give each credential its own prefix so that a write-only
    /// publisher can be allowed to subscribe to its own acknowledgements and nothing else.
    #[serde(default)]
    pub inbox_prefix: Option<String>,
    /// Timeout of the initial connection, in milliseconds.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_ms: u64,
    /// Timeout of JetStream API requests and publish acknowledgements, in milliseconds.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_ms: u64,
    /// Keep retrying when the server is unreachable at start-up instead of failing.
    #[serde(default)]
    pub retry_on_initial_connect: bool,
    /// JetStream domain (leaf-node deployments): the JetStream API is reached at
    /// `$JS.<domain>.API`. Exclusive with `jetstream_api_prefix`.
    #[serde(default)]
    pub jetstream_domain: Option<String>,
    /// JetStream API prefix, for a JetStream imported from another account (instead of
    /// `$JS.API`). Key-value writes then go through the prefix too. Exclusive with
    /// `jetstream_domain`.
    #[serde(default)]
    pub jetstream_api_prefix: Option<String>,
}

fn default_connect_timeout() -> u64 {
    5_000
}

fn default_request_timeout() -> u64 {
    5_000
}

impl NatsConfig {
    /// A configuration with defaults and no authentication for `server`.
    pub fn new(server: impl Into<String>) -> Self {
        Self {
            servers: vec![server.into()],
            name: None,
            auth: NatsAuth::None,
            tls: None,
            inbox_prefix: None,
            connect_timeout_ms: default_connect_timeout(),
            request_timeout_ms: default_request_timeout(),
            retry_on_initial_connect: false,
            jetstream_domain: None,
            jetstream_api_prefix: None,
        }
    }

    /// The JetStream API prefix this configuration selects: `None` for the default
    /// `$JS.API`, else `$JS.<domain>.API` or the configured prefix.
    pub fn jetstream_prefix(&self) -> Result<Option<String>, BusError> {
        match (&self.jetstream_domain, &self.jetstream_api_prefix) {
            (Some(_), Some(_)) => Err(BusError::InvalidConfig(
                "jetstream_domain and jetstream_api_prefix are exclusive".into(),
            )),
            (Some(d), None) => {
                let d = d.trim();
                let valid = !d.is_empty()
                    && d.len() <= 64
                    && d.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !valid {
                    return Err(BusError::InvalidConfig(format!(
                        "jetstream_domain {d:?}: expected [A-Za-z0-9_-]{{1,64}}"
                    )));
                }
                Ok(Some(format!("$JS.{d}.API")))
            }
            (None, Some(p)) => {
                let p = p.trim().trim_end_matches('.');
                crate::subject::validate_subject(p).map_err(|_| {
                    BusError::InvalidConfig(format!("jetstream_api_prefix {p:?} is not a subject"))
                })?;
                Ok(Some(p.to_owned()))
            }
            (None, None) => Ok(None),
        }
    }

    /// The JetStream context of `client` for this configuration (API prefix or domain,
    /// request timeout).
    pub fn jetstream_context(
        &self,
        client: async_nats::Client,
    ) -> Result<async_nats::jetstream::Context, BusError> {
        Ok(super::build_context(
            client,
            self.request_timeout(),
            self.jetstream_prefix()?.as_deref(),
        ))
    }

    /// The request timeout as a duration.
    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms.max(1))
    }

    /// Connects.
    pub async fn connect(&self) -> Result<async_nats::Client, BusError> {
        if self.servers.is_empty() {
            return Err(BusError::InvalidConfig("no NATS server".into()));
        }
        self.jetstream_prefix()?;
        let mut opts = async_nats::ConnectOptions::new()
            .connection_timeout(Duration::from_millis(self.connect_timeout_ms.max(1)))
            .request_timeout(Some(self.request_timeout()));
        opts = match &self.auth {
            NatsAuth::None => opts,
            NatsAuth::Token { token } => opts.token(token.resolve()?),
            NatsAuth::UserPassword { user, password } => {
                opts.user_and_password(user.clone(), password.resolve()?)
            }
            NatsAuth::Nkey { seed } => opts.nkey(seed.resolve()?),
            NatsAuth::CredentialsFile { path } => opts
                .credentials_file(path)
                .await
                .map_err(|e| BusError::InvalidConfig(format!("credentials file: {e}")))?,
        };
        if let Some(tls) = &self.tls {
            opts = opts.require_tls(tls.require);
            if tls.tls_first {
                opts = opts.tls_first();
            }
            if let Some(ca) = &tls.ca_file {
                opts = opts.add_root_certificates(ca.clone());
            }
            match (&tls.client_cert_file, &tls.client_key_file) {
                (Some(c), Some(k)) => opts = opts.add_client_certificate(c.clone(), k.clone()),
                (None, None) => {}
                _ => {
                    return Err(BusError::InvalidConfig(
                        "client certificate and key must be given together".into(),
                    ));
                }
            }
        }
        if let Some(name) = &self.name {
            opts = opts.name(name);
        }
        if let Some(prefix) = &self.inbox_prefix {
            crate::subject::validate_subject(prefix)?;
            opts = opts.custom_inbox_prefix(prefix);
        }
        if self.retry_on_initial_connect {
            opts = opts.retry_on_initial_connect();
        }
        opts.connect(self.servers.clone())
            .await
            .map_err(|e| BusError::Backend(format!("connect: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let s = Secret::Inline("hunter2".into());
        assert!(!format!("{s:?}").contains("hunter2"));
    }

    #[test]
    fn deserialises() {
        let c: NatsConfig = serde_json::from_str(
            r#"{"servers":["tls://bus:4222"],
                "auth":{"kind":"user_password","user":"farm","password":{"from":"file","value":"/run/secrets/bus"}},
                "tls":{"require":true,"ca_file":"/etc/rsh/ca.pem"},
                "inbox_prefix":"_INBOX_farm"}"#,
        )
        .expect("parse");
        assert_eq!(c.request_timeout_ms, 5_000);
        assert!(matches!(c.auth, NatsAuth::UserPassword { .. }));
    }
}
