//! Authentication: who is calling.
//!
//! Three kinds of bearer credentials are accepted in `Authorization: Bearer …`:
//!
//! * an access token of the configured OpenID Connect issuer (people, through the console or
//!   the CLI) — see [`oidc`];
//! * an API key `rshk_…` (automation) — see [`apikey`];
//! * a node credential `rshn_…` (sensors and farm nodes pulling desired state) — see [`node`].
//!
//! There is no password login. Unauthenticated requests reach only public routes.

pub mod apikey;
pub mod fetch;
pub mod jwt;
pub mod node;
pub mod oidc;
pub mod secret;

use std::collections::BTreeSet;
use std::sync::Arc;

use http::HeaderMap;
use http::HeaderValue;
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use rsh_core::Timestamp;

use crate::authz::Role;
use crate::error::{ApiError, ErrorCode};
use crate::ids::ApiKeyId;
use crate::macros::api_enum;
use apikey::{ApiKeys, KeyFailure};
use node::{NodeCredentials, NodeFailure, NodeRef};
use oidc::{OidcVerifier, TokenFailure};
use secret::{API_KEY_PREFIX, NODE_TOKEN_PREFIX};

api_enum! {
    /// Kind of caller.
    pub enum PrincipalKind {
        /// No credentials.
        Anonymous => "anonymous",
        /// A person authenticated by the identity provider.
        User => "user",
        /// An API key.
        ApiKey => "api_key",
        /// A sensor or farm node.
        Node => "node",
        /// A platform component (retention job, pipeline stage). Never authenticated through
        /// the API; appears in audit records those components wrote to the shared chain.
        System => "system",
    }
}

/// The authenticated caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// Stable identifier: `user:<sub>`, `apikey:<key id>`, `node:<credential id>`, `anonymous`.
    pub id: String,
    /// Kind.
    pub kind: PrincipalKind,
    /// Display name.
    pub display_name: Option<String>,
    /// E-mail address.
    pub email: Option<String>,
    /// Roles.
    pub roles: BTreeSet<Role>,
    /// When the credential expires.
    pub expires_at: Option<Timestamp>,
    /// For a node: which node.
    pub node: Option<NodeRef>,
    /// For an API key: its identifier.
    pub api_key: Option<ApiKeyId>,
    /// For an API key: the principal that owns it.
    pub owner: Option<String>,
}

impl Principal {
    /// The anonymous caller.
    pub fn anonymous() -> Self {
        Self {
            id: "anonymous".into(),
            kind: PrincipalKind::Anonymous,
            display_name: None,
            email: None,
            roles: BTreeSet::new(),
            expires_at: None,
            node: None,
            api_key: None,
            owner: None,
        }
    }

    /// A person with `roles` (used by tests and by the OIDC path).
    pub fn user(subject: &str, roles: impl IntoIterator<Item = Role>) -> Self {
        Self {
            id: format!("user:{subject}"),
            kind: PrincipalKind::User,
            roles: roles.into_iter().collect(),
            ..Self::anonymous()
        }
    }

    /// True for a person (not a key, not a node).
    pub fn is_human(&self) -> bool {
        self.kind == PrincipalKind::User
    }

    /// True when authenticated.
    pub fn is_authenticated(&self) -> bool {
        self.kind != PrincipalKind::Anonymous
    }
}

/// Resolves bearer credentials into a [`Principal`].
#[derive(Clone)]
pub struct Authenticator {
    oidc: Option<Arc<OidcVerifier>>,
    api_keys: ApiKeys,
    nodes: NodeCredentials,
}

/// Largest accepted bearer token.
pub const MAX_BEARER_BYTES: usize = 16 * 1024;

fn challenge(error: Option<&str>) -> HeaderValue {
    let v = match error {
        // The realm is also what a feed consumer reads on a TAXII route: it names nothing.
        Some(e) => format!("Bearer realm=\"api\", error=\"{e}\""),
        None => "Bearer realm=\"api\"".to_owned(),
    };
    HeaderValue::from_str(&v).unwrap_or_else(|_| HeaderValue::from_static("Bearer"))
}

/// 401 with a `WWW-Authenticate` challenge.
pub fn unauthenticated() -> ApiError {
    ApiError::new(ErrorCode::Unauthenticated)
        .detail("send a bearer token: an access token of the identity provider, an API key or a node credential")
        .header(WWW_AUTHENTICATE, challenge(None))
}

fn invalid_token(code: ErrorCode) -> ApiError {
    ApiError::new(code).header(WWW_AUTHENTICATE, challenge(Some("invalid_token")))
}

/// Extracts the bearer token, if any. Malformed authorisation headers are errors.
pub fn bearer(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(
            invalid_token(ErrorCode::InvalidToken).detail("more than one Authorization header")
        );
    }
    if value.len() > MAX_BEARER_BYTES + 7 {
        return Err(invalid_token(ErrorCode::InvalidToken).detail("token too large"));
    }
    let text = value
        .to_str()
        .map_err(|_| invalid_token(ErrorCode::InvalidToken).detail("malformed Authorization"))?;
    let (scheme, token) = text.split_once(' ').ok_or_else(|| {
        invalid_token(ErrorCode::InvalidToken).detail("expected `Bearer <token>`")
    })?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(
            invalid_token(ErrorCode::InvalidToken).detail("only the Bearer scheme is accepted")
        );
    }
    let token = token.trim_matches(' ');
    let b64token = !token.is_empty()
        && token.trim_end_matches('=').bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        });
    if !b64token {
        return Err(invalid_token(ErrorCode::InvalidToken).detail("malformed bearer token"));
    }
    Ok(Some(token))
}

impl Authenticator {
    /// An authenticator. Without `oidc`, only API keys and node credentials are accepted.
    pub fn new(oidc: Option<Arc<OidcVerifier>>, api_keys: ApiKeys, nodes: NodeCredentials) -> Self {
        Self {
            oidc,
            api_keys,
            nodes,
        }
    }

    /// The OIDC verifier.
    pub fn oidc(&self) -> Option<&Arc<OidcVerifier>> {
        self.oidc.as_ref()
    }

    /// API keys.
    pub fn api_keys(&self) -> &ApiKeys {
        &self.api_keys
    }

    /// Node credentials.
    pub fn nodes(&self) -> &NodeCredentials {
        &self.nodes
    }

    /// The caller of a request: anonymous without credentials, an error for bad ones.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        now: Timestamp,
        from: Option<&str>,
    ) -> Result<Principal, ApiError> {
        let Some(token) = bearer(headers)? else {
            return Ok(Principal::anonymous());
        };
        if token.starts_with(API_KEY_PREFIX) && token.as_bytes().get(4) == Some(&b'_') {
            let rec = self
                .api_keys
                .authenticate(token, now, from)
                .await
                .map_err(|e| match e {
                    KeyFailure::Invalid => invalid_token(ErrorCode::InvalidToken),
                    KeyFailure::Expired => invalid_token(ErrorCode::TokenExpired),
                    KeyFailure::Unavailable => ApiError::unavailable(),
                })?;
            return Ok(Principal {
                id: format!("apikey:{}", rec.id),
                kind: PrincipalKind::ApiKey,
                display_name: Some(rec.name.clone()),
                email: None,
                roles: rec.roles.clone(),
                expires_at: Some(rec.expires_at),
                node: None,
                api_key: Some(rec.id),
                owner: Some(rec.owner.clone()),
            });
        }
        if token.starts_with(NODE_TOKEN_PREFIX) && token.as_bytes().get(4) == Some(&b'_') {
            let rec = self
                .nodes
                .authenticate(token, now)
                .await
                .map_err(|e| match e {
                    NodeFailure::Invalid => invalid_token(ErrorCode::InvalidToken),
                    NodeFailure::Unavailable => ApiError::unavailable(),
                })?;
            return Ok(Principal {
                id: format!("node:{}", rec.id),
                kind: PrincipalKind::Node,
                display_name: Some(rec.node.label()),
                email: None,
                roles: BTreeSet::new(),
                expires_at: Some(rec.expires_at),
                node: Some(rec.node.clone()),
                api_key: None,
                owner: None,
            });
        }
        let Some(oidc) = &self.oidc else {
            return Err(
                invalid_token(ErrorCode::InvalidToken).detail("no identity provider is configured")
            );
        };
        let claims = oidc.verify(token).await.map_err(|e| match e {
            TokenFailure::Invalid => invalid_token(ErrorCode::InvalidToken),
            TokenFailure::Expired => invalid_token(ErrorCode::TokenExpired),
            TokenFailure::Unavailable => {
                ApiError::unavailable().detail("the identity provider's keys are unavailable")
            }
        })?;
        Ok(Principal {
            id: format!("user:{}", claims.subject),
            kind: PrincipalKind::User,
            display_name: claims.name,
            email: claims.email,
            roles: claims.roles,
            expires_at: claims.expires_at,
            node: None,
            api_key: None,
            owner: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(v: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(v) {
            m.insert(AUTHORIZATION, v);
        }
        m
    }

    #[test]
    fn bearer_parsing() {
        assert_eq!(bearer(&HeaderMap::new()).ok().flatten(), None);
        assert_eq!(
            bearer(&h("Bearer abc.def-ghi")).ok().flatten(),
            Some("abc.def-ghi")
        );
        assert_eq!(bearer(&h("bearer abc==")).ok().flatten(), Some("abc=="));
        assert!(bearer(&h("Basic dXNlcjpwYXNz")).is_err());
        assert!(bearer(&h("Bearer")).is_err());
        assert!(bearer(&h("Bearer a b")).is_err());
        assert!(bearer(&h("Bearer a=b")).is_err());
        let mut two = h("Bearer a");
        two.append(AUTHORIZATION, HeaderValue::from_static("Bearer b"));
        assert!(bearer(&two).is_err());
    }
}
