//! OpenID Connect resource-server mode: validates bearer access tokens issued by the configured
//! identity provider.
//!
//! * Keys come from the issuer's published key set (`jwks_uri` from the discovery document, or
//!   configured), cached for `jwks_ttl`, refreshed on an unknown `kid` at most every
//!   `jwks_min_refresh` (key rotation), and kept for at most `jwks_max_stale` when the provider
//!   is unreachable.
//! * Claims checked: `iss` (exact), `aud` (one of the configured audiences), `exp` (required),
//!   `nbf`, `iat` (not in the future), with `clock_skew` tolerance; `sub` is required.
//! * Roles come from the groups claim through the configured group-to-role map; unknown groups
//!   grant nothing.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use rsh_base::Env;
use serde_json::{Map, Value};

use crate::auth::fetch::{FetchError, HttpFetcher, check_url};
use crate::auth::jwt::{self, Jwk, JwsAlg, JwtError};
use crate::authz::Role;
use rsh_core::Timestamp;

/// Configuration of the identity provider.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// Issuer URL, exactly as in tokens.
    pub issuer: String,
    /// Accepted audiences (`aud` must contain one).
    pub audiences: Vec<String>,
    /// Accepted algorithms.
    pub algorithms: Vec<JwsAlg>,
    /// Claim holding the groups.
    pub groups_claim: String,
    /// Group name → role.
    pub role_map: Vec<(String, Role)>,
    /// Clock-skew tolerance.
    pub clock_skew: Duration,
    /// Key-set URL; discovered from the issuer when absent.
    pub jwks_uri: Option<String>,
    /// Key-set cache lifetime.
    pub jwks_ttl: Duration,
    /// Shortest interval between two fetches.
    pub jwks_min_refresh: Duration,
    /// Longest use of a key set the provider can no longer confirm.
    pub jwks_max_stale: Duration,
    /// Largest discovery or key-set document.
    pub max_document_bytes: usize,
    /// Client id of the console (published by the discovery endpoint).
    pub console_client_id: Option<String>,
    /// Client id of the command line.
    pub cli_client_id: Option<String>,
    /// Scopes clients should request.
    pub scopes: Vec<String>,
}

impl OidcConfig {
    /// Defaults for `issuer` and `audience`.
    pub fn new(issuer: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            audiences: vec![audience.to_owned()],
            algorithms: vec![JwsAlg::Rs256, JwsAlg::Ps256, JwsAlg::Es256, JwsAlg::EdDsa],
            groups_claim: "groups".into(),
            role_map: default_role_map(),
            clock_skew: Duration::from_secs(60),
            jwks_uri: None,
            jwks_ttl: Duration::from_secs(600),
            jwks_min_refresh: Duration::from_secs(30),
            jwks_max_stale: Duration::from_secs(24 * 3600),
            max_document_bytes: 256 * 1024,
            console_client_id: Some("rsh-console".into()),
            cli_client_id: Some("rsh-cli".into()),
            scopes: vec![
                "openid".into(),
                "profile".into(),
                "email".into(),
                "groups".into(),
                format!("audience:server:client_id:{audience}"),
            ],
        }
    }
}

/// `rsh-<role>` → role, the convention of deploy/dev/dex.
pub fn default_role_map() -> Vec<(String, Role)> {
    Role::ALL
        .iter()
        .map(|r| (format!("rsh-{}", r.as_str()), *r))
        .collect()
}

/// Parses `group=role,group=role`.
pub fn parse_role_map(text: &str) -> Result<Vec<(String, Role)>, String> {
    let mut out = Vec::new();
    for pair in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (g, r) = pair
            .split_once('=')
            .ok_or_else(|| format!("`{pair}` is not group=role"))?;
        let role: Role = r
            .trim()
            .parse()
            .map_err(|_| format!("`{}` is not a role", r.trim()))?;
        out.push((g.trim().to_owned(), role));
    }
    Ok(out)
}

/// Why a token was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// Invalid (any reason; the reason is logged, not returned).
    Invalid,
    /// Expired.
    Expired,
    /// The key set cannot be obtained.
    Unavailable,
}

/// Validated identity claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    /// `sub`.
    pub subject: String,
    /// `email`.
    pub email: Option<String>,
    /// `name` or `preferred_username`.
    pub name: Option<String>,
    /// Roles mapped from groups.
    pub roles: BTreeSet<Role>,
    /// `exp`.
    pub expires_at: Option<Timestamp>,
}

#[derive(Default)]
struct KeyState {
    keys: Vec<Jwk>,
    loaded_at: Option<Duration>,
    attempted_at: Option<Duration>,
    jwks_uri: Option<String>,
}

/// Validates access tokens of one issuer.
pub struct OidcVerifier {
    cfg: OidcConfig,
    fetcher: Arc<dyn HttpFetcher>,
    env: Arc<dyn Env>,
    state: RwLock<KeyState>,
    refresh_lock: tokio::sync::Mutex<()>,
}

fn short_str(v: Option<&Value>, max: usize) -> Option<String> {
    v.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| crate::error::clip(s, max))
}

fn num(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f.floor() as i64)
        }),
        _ => None,
    }
}

impl OidcVerifier {
    /// A verifier; keys are fetched lazily (or by [`OidcVerifier::refresh`]).
    pub fn new(cfg: OidcConfig, fetcher: Arc<dyn HttpFetcher>, env: Arc<dyn Env>) -> Self {
        Self {
            cfg,
            fetcher,
            env,
            state: RwLock::new(KeyState::default()),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Configuration.
    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// True when a key set no older than `jwks_max_stale` is loaded.
    pub fn ready(&self) -> bool {
        let now = self.env.monotonic();
        self.state
            .read()
            .loaded_at
            .is_some_and(|t| now.saturating_sub(t) <= self.cfg.jwks_max_stale)
    }

    async fn jwks_uri(&self) -> Result<String, FetchError> {
        if let Some(u) = &self.cfg.jwks_uri {
            return Ok(u.clone());
        }
        if let Some(u) = self.state.read().jwks_uri.clone() {
            return Ok(u);
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        let body = self.fetcher.get(&url, self.cfg.max_document_bytes).await?;
        let doc: Value = serde_json::from_slice(&body)
            .map_err(|_| FetchError::Transport("discovery document is not JSON".into()))?;
        if doc.get("issuer").and_then(Value::as_str) != Some(self.cfg.issuer.as_str()) {
            return Err(FetchError::Url(
                "discovery issuer differs from configuration".into(),
            ));
        }
        let uri = doc
            .get("jwks_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| FetchError::Url("discovery document has no jwks_uri".into()))?
            .to_owned();
        check_url(&uri)?;
        self.state.write().jwks_uri = Some(uri.clone());
        Ok(uri)
    }

    /// Fetches the key set now (single flight; skipped if another fetch just happened).
    pub async fn refresh(&self) -> Result<(), FetchError> {
        let started = self.env.monotonic();
        let _guard = self.refresh_lock.lock().await;
        if self.state.read().attempted_at.is_some_and(|t| t >= started) {
            return Ok(());
        }
        self.state.write().attempted_at = Some(self.env.monotonic());
        let uri = self.jwks_uri().await?;
        let body = self.fetcher.get(&uri, self.cfg.max_document_bytes).await?;
        let keys = jwt::parse_jwks(&body)
            .map_err(|_| FetchError::Transport("key set is malformed".into()))?;
        let mut st = self.state.write();
        st.keys = keys;
        st.loaded_at = Some(self.env.monotonic());
        tracing::info!(keys = st.keys.len(), "identity provider key set loaded");
        Ok(())
    }

    /// Refreshes the key set unless an attempt happened within `jwks_min_refresh` (callers
    /// reachable without credentials, such as readiness, cannot drive fetches). Returns whether
    /// a key set is loaded afterwards.
    pub async fn refresh_if_due(&self) -> bool {
        if self.due(self.cfg.jwks_min_refresh)
            && let Err(e) = self.refresh().await
        {
            tracing::warn!(error = %e, "identity provider key set refresh failed");
        }
        self.ready()
    }

    fn find(&self, kid: &str) -> Option<Jwk> {
        self.state
            .read()
            .keys
            .iter()
            .find(|k| k.kid == kid)
            .cloned()
    }

    fn due(&self, threshold: Duration) -> bool {
        let now = self.env.monotonic();
        self.state
            .read()
            .attempted_at
            .is_none_or(|t| now.saturating_sub(t) >= threshold)
    }

    async fn key_for(&self, kid: &str) -> Result<Jwk, TokenFailure> {
        let now = self.env.monotonic();
        let (loaded_at, empty) = {
            let st = self.state.read();
            (st.loaded_at, st.keys.is_empty())
        };
        let stale = loaded_at.is_none_or(|t| now.saturating_sub(t) > self.cfg.jwks_ttl);
        if (stale || empty)
            && self.due(self.cfg.jwks_min_refresh.min(Duration::from_secs(5)))
            && let Err(e) = self.refresh().await
        {
            tracing::warn!(error = %e, "identity provider key set refresh failed");
        }
        let loaded_at = self.state.read().loaded_at;
        match loaded_at {
            None => return Err(TokenFailure::Unavailable),
            Some(t) if self.env.monotonic().saturating_sub(t) > self.cfg.jwks_max_stale => {
                return Err(TokenFailure::Unavailable);
            }
            _ => {}
        }
        if let Some(k) = self.find(kid) {
            return Ok(k);
        }
        if self.due(self.cfg.jwks_min_refresh) {
            if let Err(e) = self.refresh().await {
                tracing::warn!(error = %e, "identity provider key set refresh failed");
            }
            if let Some(k) = self.find(kid) {
                return Ok(k);
            }
        }
        tracing::info!("token signed with an unknown key id");
        Err(TokenFailure::Invalid)
    }

    /// Validates `token` and returns its identity claims.
    pub async fn verify(&self, token: &str) -> Result<Claims, TokenFailure> {
        let unverified = jwt::decode(token, &self.cfg.algorithms).map_err(|e| {
            tracing::info!(reason = %e, "token refused");
            TokenFailure::Invalid
        })?;
        let key = self.key_for(&unverified.kid).await?;
        jwt::verify(&unverified, &key).map_err(|e: JwtError| {
            tracing::info!(reason = %e, "token refused");
            TokenFailure::Invalid
        })?;
        self.check_claims(&unverified.claims)
    }

    fn check_claims(&self, c: &Map<String, Value>) -> Result<Claims, TokenFailure> {
        let invalid = |why: &str| {
            tracing::info!(reason = why, "token refused");
            TokenFailure::Invalid
        };
        if c.get("iss").and_then(Value::as_str) != Some(self.cfg.issuer.as_str()) {
            return Err(invalid("issuer"));
        }
        let aud_ok = match c.get("aud") {
            Some(Value::String(a)) => self.cfg.audiences.iter().any(|x| x == a),
            Some(Value::Array(list)) => list
                .iter()
                .take(64)
                .filter_map(Value::as_str)
                .any(|a| self.cfg.audiences.iter().any(|x| x == a)),
            _ => false,
        };
        if !aud_ok {
            return Err(invalid("audience"));
        }
        let now = i64::try_from(rsh_base::unix_seconds(self.env.as_ref())).unwrap_or(i64::MAX);
        let skew = i64::try_from(self.cfg.clock_skew.as_secs()).unwrap_or(0);
        let exp = num(c.get("exp")).ok_or_else(|| invalid("exp missing"))?;
        if now >= exp.saturating_add(skew) {
            return Err(TokenFailure::Expired);
        }
        if let Some(nbf) = num(c.get("nbf"))
            && now.saturating_add(skew) < nbf
        {
            return Err(invalid("not yet valid"));
        }
        if let Some(iat) = num(c.get("iat"))
            && iat > now.saturating_add(skew)
        {
            return Err(invalid("issued in the future"));
        }
        let sub = c
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
            .ok_or_else(|| invalid("sub"))?;
        let groups: Vec<&str> = match c.get(&self.cfg.groups_claim) {
            Some(Value::Array(list)) => list
                .iter()
                .take(256)
                .filter_map(Value::as_str)
                .filter(|g| g.len() <= 256)
                .collect(),
            Some(Value::String(g)) if g.len() <= 256 => vec![g.as_str()],
            _ => Vec::new(),
        };
        let roles = self
            .cfg
            .role_map
            .iter()
            .filter(|(g, _)| groups.contains(&g.as_str()))
            .map(|(_, r)| *r)
            .collect();
        Ok(Claims {
            subject: sub.to_owned(),
            email: short_str(c.get("email"), 256),
            name: short_str(c.get("name"), 256)
                .or_else(|| short_str(c.get("preferred_username"), 256)),
            roles,
            expires_at: Timestamp::from_unix_seconds(exp),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_map_parsing() {
        let m = parse_role_map("soc-analysts=analyst, admins=admin").unwrap();
        assert_eq!(
            m,
            vec![
                ("soc-analysts".into(), Role::Analyst),
                ("admins".into(), Role::Admin)
            ]
        );
        assert!(parse_role_map("x=root").is_err());
        assert!(parse_role_map("nope").is_err());
        assert_eq!(default_role_map().len(), 7);
    }
}
