//! Honeytoken records, placements, trips, the field catalogs, and the ports (minter, trip
//! store) with their in-memory implementations.
//!
//! The shapes mirror what the producing components expose, without depending on them:
//! `rsh-honeytoken` mints values (`Minter::mint`, `RegistryRecord`) and finds them again
//! (`TokenTrip`), and the event schema carries `rshoney.honeytoken` (`HoneytokenDetail`).

use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::RwLock;
use rsh_base::{BoxFuture, Env};
use rsh_core::event::{HoneytokenKind, SealedSecret};
use rsh_core::{AlertId, DecoyId, HoneytokenId, SessionId, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::{PlacementId, TokenTripId};
use crate::list::eval::select;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::macros::api_enum;
use crate::store::StoreError;

/// Keyed-hash context of token values (the same for every token, so equal values compare).
pub const TOKEN_VALUE_CONTEXT: &str = "rshoney.honeytoken.value";

/// The context the value of `id` is sealed under: it opens for that token only.
pub fn token_value_context(id: HoneytokenId) -> String {
    format!("{TOKEN_VALUE_CONTEXT}/{id}")
}

api_enum! {
    /// Family of a minted token (mirrors `rsh_honeytoken::KindClass`).
    pub enum TokenClass {
        /// A password following a persona policy.
        Password => "password",
        /// A user name.
        Username => "username",
        /// An e-mail address in a decoy domain.
        Email => "email",
        /// A session identifier or cookie value.
        SessionId => "session_id",
        /// A generic API key.
        ApiKey => "api_key",
        /// A cloud-style access-key pair.
        CloudAccessKey => "cloud_access_key",
        /// A JSON web token.
        Jwt => "jwt",
        /// A private-key blob.
        PrivateKey => "private_key",
        /// A database connection string.
        ConnectionString => "connection_string",
        /// A URL under a canary domain.
        CanaryUrl => "canary_url",
        /// A DNS name under a canary domain.
        CanaryDns => "canary_dns",
        /// A password hash computed over a honey password.
        PasswordHash => "password_hash",
        /// A pre-shared key.
        PreSharedKey => "pre_shared_key",
        /// An SNMP-style community string.
        CommunityString => "community_string",
        /// Anything else.
        Custom => "custom",
    }
}

api_enum! {
    /// Life-cycle state of a token.
    pub enum TokenState {
        /// Planted and watched.
        Active => "active",
        /// No longer planted; trips are still recorded and flagged as late.
        Retired => "retired",
    }
}

api_enum! {
    /// How a placement came to be.
    pub enum PlacementMethod {
        /// Planted when a decoy was built (a file, a configuration key, a page).
        Planted => "planted",
        /// Handed to an attacker's session by a decoy.
        Emitted => "emitted",
    }
}

api_enum! {
    /// Where a token was used.
    pub enum ObservedOn {
        /// On a decoy.
        Decoy => "decoy",
        /// On a production system (found in production logs by a SIEM rule).
        Production => "production",
    }
}

api_enum! {
    /// Who reported a trip.
    pub enum TripSource {
        /// A decoy saw the token (scanner over a captured session).
        Decoy => "decoy",
        /// The SIEM matched the exported detection bundle in production logs.
        Siem => "siem",
        /// A hit on a canary URL or DNS name.
        Canary => "canary",
        /// A credential attempt carried the token.
        Credential => "credential",
    }
}

api_enum! {
    /// How the token was recognised (mirrors `rsh_honeytoken::DetectionMethod`, plus SIEM).
    pub enum TripMethod {
        /// The value verified cryptographically (MAC).
        Mac => "mac",
        /// The value matched the active set of registered values.
        ActiveSet => "active_set",
        /// The SIEM matched an exported (salted) value.
        SiemMatch => "siem_match",
    }
}

api_enum! {
    /// Standing of the key that verified the token (mirrors `rsh_honeytoken::KeyStanding`).
    pub enum KeyStanding {
        /// Active or verify-only, inside its window.
        Current => "current",
        /// Past its minting window: the token is old but genuine.
        Expired => "expired",
        /// Revoked: whoever holds the key could have forged the token.
        Revoked => "revoked",
    }
}

/// A honeytoken, as stored and served. Its value is never part of it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Honeytoken {
    /// Identifier.
    pub id: HoneytokenId,
    /// Name given by its creator.
    pub name: String,
    /// Kind (docs/05 §2.8).
    pub kind: HoneytokenKind,
    /// Minter descriptor the value was minted from (a kind id of `rsh-honeytoken`).
    pub descriptor: String,
    /// Family of the minted value.
    pub class: TokenClass,
    /// What it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Planting campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// State.
    pub state: TokenState,
    /// User name of a credential token (planted in clear on purpose; the secret is not here).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Keyed hash of the value: equal values give equal hashes, without the value.
    pub value_hash: String,
    /// Length of the value, in characters.
    pub value_length: u32,
    /// Registry identifier of the minted value (`rsh_honeytoken::RegistryRecord::token_id`).
    pub registry_id: String,
    /// Placement number inside the minter (`rsh_honeytoken::PlacementId`).
    pub minter_placement: u32,
    /// Minting key (`rsh_honeytoken::KeyId`).
    pub key_id: u16,
    /// Decoys it is planted on (denormalised from the placements).
    #[serde(default)]
    pub decoys: Vec<DecoyId>,
    /// Expiry of the token (no trips are expected after it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Last change.
    pub updated_at: Timestamp,
    /// Last changer.
    pub updated_by: String,
}

/// A token as stored: the description plus its sealed value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredHoneytoken {
    /// Description (served).
    #[serde(flatten)]
    pub token: Honeytoken,
    /// The value, sealed with `SecretBox` under [`token_value_context`]. Never served.
    pub sealed_value: SealedSecret,
}

/// Where a token is planted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Placement {
    /// Identifier.
    pub id: PlacementId,
    /// Token.
    pub token_id: HoneytokenId,
    /// How it came to be.
    pub method: PlacementMethod,
    /// Decoy it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<DecoyId>,
    /// Location inside the decoy (`/etc/app.conf`, a share path, a response route…).
    pub location: String,
    /// Session it was handed to (emitted placements).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Source address of that session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// When.
    pub planted_at: Timestamp,
}

/// One trip: the token surfaced somewhere (mirrors `rsh_honeytoken::TokenTrip` and the
/// `rshoney.honeytoken` event section).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TokenTrip {
    /// Identifier.
    pub id: TokenTripId,
    /// Token.
    pub token_id: HoneytokenId,
    /// Kind of the token (denormalised).
    pub kind: HoneytokenKind,
    /// When it was seen.
    pub at: Timestamp,
    /// Where it was used.
    pub observed_on: ObservedOn,
    /// System where it was used (decoy identifier or production system name).
    pub observed_system: String,
    /// Who reported it.
    pub trip_source: TripSource,
    /// How it was recognised.
    pub method: TripMethod,
    /// Standing of the verifying key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_standing: Option<KeyStanding>,
    /// Placement the value was minted for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_id: Option<PlacementId>,
    /// Session in which it was used (trips on decoys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Decoy on which it was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<DecoyId>,
    /// Source address of the use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Encodings peeled to find it, outermost first (`base64`, `url_encoded`…).
    #[serde(default)]
    pub transformations: Vec<String>,
    /// Surrounding bytes with the token itself redacted (as produced by the scanner).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Field the value came from (structured input).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Alert raised for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<AlertId>,
}

/// Filterable fields of honeytokens.
pub fn token_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .text("name", "/name", "Name.")
            .sortable()
            .enumeration(
                "kind",
                "/kind",
                "Kind.",
                HoneytokenKind::ALL.iter().map(|k| k.as_str()),
            )
            .sortable()
            .keyword("descriptor", "/descriptor", "Minter descriptor.")
            .enumeration(
                "class",
                "/class",
                "Family of the value.",
                crate::enum_values!(TokenClass),
            )
            .enumeration("state", "/state", "State.", crate::enum_values!(TokenState))
            .keyword("campaign", "/campaign", "Planting campaign.")
            .keyword("tag", "/tags", "Tag.")
            .keyword("username", "/username", "User name of a credential token.")
            .keyword("value_hash", "/value_hash", "Keyed hash of the value.")
            .keyword("decoy", "/decoys", "Decoy it is planted on.")
            .keyword("created_by", "/created_by", "Creator.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("updated_at", "/updated_at", "Last change.")
            .sortable()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .free_text("/name")
            .free_text("/description")
            .free_text("/campaign")
            .build()
    });
    &SET
}

/// Filterable fields of placements (internal lookups by token).
pub fn placement_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("token", "/token_id", "Token.")
            .keyword("decoy", "/decoy_id", "Decoy.")
            .date("planted_at", "/planted_at", "When.")
            .sortable()
            .time()
            .build()
    });
    &SET
}

/// Filterable fields of trips.
pub fn trip_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("token", "/token_id", "Token.")
            .enumeration(
                "kind",
                "/kind",
                "Kind of the token.",
                HoneytokenKind::ALL.iter().map(|k| k.as_str()),
            )
            .sortable()
            .date("at", "/at", "When it was seen.")
            .sortable()
            .time()
            .enumeration(
                "observed_on",
                "/observed_on",
                "Where it was used.",
                crate::enum_values!(ObservedOn),
            )
            .sortable()
            .keyword(
                "observed_system",
                "/observed_system",
                "System where it was used.",
            )
            .sortable()
            .enumeration(
                "trip_source",
                "/trip_source",
                "Who reported it.",
                crate::enum_values!(TripSource),
            )
            .enumeration(
                "method",
                "/method",
                "How it was recognised.",
                crate::enum_values!(TripMethod),
            )
            .enumeration(
                "key_standing",
                "/key_standing",
                "Standing of the verifying key.",
                crate::enum_values!(KeyStanding),
            )
            .keyword("placement", "/placement_id", "Placement.")
            .keyword("session", "/session_id", "Session.")
            .keyword("decoy", "/decoy_id", "Decoy.")
            .ip("source.ip", "/source_ip", "Source address.")
            .sortable()
            .keyword(
                "transformation",
                "/transformations",
                "Encoding peeled to find it.",
            )
            .keyword("alert", "/alert_id", "Alert raised.")
            .free_text("/observed_system")
            .free_text("/context")
            .build()
    });
    &SET
}

// --- Minter port ---------------------------------------------------------------------------

/// A descriptor the minter can mint from.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TokenDescriptor {
    /// Descriptor (kind id of `rsh-honeytoken`).
    pub id: String,
    /// Kind it mints.
    pub kind: HoneytokenKind,
    /// Family of the values.
    pub class: TokenClass,
    /// Default descriptor for its kind.
    pub default: bool,
}

/// What to mint.
#[derive(Clone, Debug, PartialEq)]
pub struct MintRequest {
    /// Kind.
    pub kind: HoneytokenKind,
    /// Descriptor (the kind's default when absent).
    pub descriptor: Option<String>,
    /// Token being created (labels the placement in the minter).
    pub token_id: HoneytokenId,
}

/// A minted value. `value` is the secret: it is sealed at once and shown once.
#[derive(Clone, PartialEq)]
pub struct Minted {
    /// Descriptor used.
    pub descriptor: String,
    /// Family of the value.
    pub class: TokenClass,
    /// The value (the password of a credential token).
    pub value: String,
    /// User name of a credential token.
    pub username: Option<String>,
    /// Registry identifier of the value.
    pub registry_id: String,
    /// Placement number inside the minter.
    pub minter_placement: u32,
    /// Minting key.
    pub key_id: u16,
}

impl std::fmt::Debug for Minted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minted")
            .field("descriptor", &self.descriptor)
            .field("class", &self.class)
            .field("value", &"«redacted»")
            .field("registry_id", &self.registry_id)
            .finish_non_exhaustive()
    }
}

/// Why minting failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// No such descriptor.
    #[error("unknown descriptor")]
    UnknownDescriptor,
    /// The descriptor mints another kind.
    #[error("the descriptor mints another kind of token")]
    WrongKind,
    /// No placement number left for the descriptor's tier.
    #[error("the descriptor has no placement left")]
    Exhausted,
    /// The minter (or its keys) is unavailable.
    #[error("minter unavailable: {0}")]
    Unavailable(String),
}

/// A value of this minter found in a piece of text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recognised {
    /// Descriptor it was minted from.
    pub descriptor: String,
    /// Placement number inside the minter.
    pub minter_placement: u32,
    /// Standing of the key that verified it.
    pub key_standing: Option<KeyStanding>,
    /// Encodings peeled to find it, outermost first.
    pub transformations: Vec<String>,
    /// Surrounding bytes with the value redacted.
    pub context: Option<String>,
}

/// Mints token values (production: `rsh_honeytoken::Minter` over the deployment's descriptors
/// and keyring).
pub trait TokenMinter: Send + Sync + 'static {
    /// Descriptors available.
    fn descriptors(&self) -> Vec<TokenDescriptor>;
    /// Mints one value.
    fn mint<'a>(&'a self, request: &'a MintRequest) -> BoxFuture<'a, Result<Minted, MintError>>;

    /// The values of this minter `text` holds, when it can tell them from other text (values
    /// that carry their own MAC); `None`: it cannot.
    fn recognise(&self, _text: &[u8]) -> Option<Vec<Recognised>> {
        None
    }
}

/// Development minter: one synthetic descriptor per kind (`dev-<kind>`), values under the
/// reserved `example.test` domain, from the environment's randomness. Not a product format
/// (rule R1): production mints from captured descriptors.
pub struct DevMinter {
    env: std::sync::Arc<dyn Env>,
    next: AtomicU32,
}

impl DevMinter {
    /// A minter drawing randomness from `env`.
    pub fn new(env: std::sync::Arc<dyn Env>) -> Self {
        Self {
            env,
            next: AtomicU32::new(1),
        }
    }

    fn class_of(kind: HoneytokenKind) -> TokenClass {
        match kind {
            HoneytokenKind::Credential => TokenClass::Password,
            HoneytokenKind::ApiKey => TokenClass::ApiKey,
            HoneytokenKind::Url => TokenClass::CanaryUrl,
            HoneytokenKind::DnsName => TokenClass::CanaryDns,
            HoneytokenKind::Document => TokenClass::Custom,
            HoneytokenKind::ConfigSecret => TokenClass::ConnectionString,
            HoneytokenKind::SessionCookie => TokenClass::SessionId,
        }
    }

    fn descriptor_of(kind: HoneytokenKind) -> String {
        format!("dev-{}", kind.as_str().replace('_', "-"))
    }

    fn random(&self, n: usize) -> String {
        const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
        let mut buf = vec![0u8; n];
        self.env.fill_random(&mut buf);
        buf.iter()
            .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
            .collect()
    }
}

impl TokenMinter for DevMinter {
    fn descriptors(&self) -> Vec<TokenDescriptor> {
        HoneytokenKind::ALL
            .iter()
            .map(|k| TokenDescriptor {
                id: Self::descriptor_of(*k),
                kind: *k,
                class: Self::class_of(*k),
                default: true,
            })
            .collect()
    }

    fn mint<'a>(&'a self, request: &'a MintRequest) -> BoxFuture<'a, Result<Minted, MintError>> {
        Box::pin(async move {
            let want = Self::descriptor_of(request.kind);
            match &request.descriptor {
                None => {}
                Some(d) if *d == want => {}
                Some(d) if self.descriptors().iter().any(|x| x.id == *d) => {
                    return Err(MintError::WrongKind);
                }
                Some(_) => return Err(MintError::UnknownDescriptor),
            }
            let placement = self.next.fetch_add(1, Ordering::SeqCst);
            if placement == u32::MAX {
                return Err(MintError::Exhausted);
            }
            let r = self.random(26);
            let (value, username) = match request.kind {
                HoneytokenKind::Credential => (
                    format!("Dev-{}", self.random(16)),
                    Some(format!("dev.honey.{}", self.random(6))),
                ),
                HoneytokenKind::ApiKey => (format!("devkey_{r}"), None),
                HoneytokenKind::Url => (format!("https://canary.example.test/t/{r}"), None),
                HoneytokenKind::DnsName => (format!("{r}.canary.example.test"), None),
                HoneytokenKind::Document => (format!("dev-doc-{r}"), None),
                HoneytokenKind::ConfigSecret => (format!("dev-secret-{r}"), None),
                HoneytokenKind::SessionCookie => (format!("devsess{r}"), None),
            };
            let digest = Sha256Digest::of(format!("{want}\0{value}").as_bytes()).to_hex();
            Ok(Minted {
                descriptor: want,
                class: Self::class_of(request.kind),
                registry_id: format!("tkn-{}", &digest[..24]),
                value,
                username,
                minter_placement: placement,
                key_id: 1,
            })
        })
    }
}

// --- Trip store port -----------------------------------------------------------------------

/// Token trips (production: the `honeytoken_trips` table, which the workers write from what
/// their scanner finds, and the SIEM intake from what production logs show).
pub trait TripStore: Send + Sync + 'static {
    /// Records a trip the intake reports. `false`: one with its identifier is recorded already
    /// and nothing changed.
    fn record<'a>(&'a self, trip: &'a TokenTrip) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// The trip with `id`, when one is recorded.
    fn find(&self, id: TokenTripId) -> BoxFuture<'_, Result<Option<TokenTrip>, StoreError>>;

    /// Trips matching `query` (fields of [`trip_fields`]).
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<TokenTrip>, StoreError>>;
    /// The most recent trips of one token, at most `limit`, newest first, and the total.
    fn for_token(
        &self,
        token: HoneytokenId,
        limit: usize,
    ) -> BoxFuture<'_, Result<(Vec<TokenTrip>, u64), StoreError>>;
}

/// In-memory [`TripStore`], bounded (oldest trips dropped at capacity).
pub struct MemoryTripStore {
    rows: RwLock<Vec<(String, TokenTrip, Value)>>,
    capacity: usize,
}

impl Default for MemoryTripStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl MemoryTripStore {
    /// A store holding at most `capacity` trips.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: RwLock::new(Vec::new()),
            capacity,
        }
    }

    /// Records a trip (the pipeline's job in production).
    pub fn insert(&self, trip: TokenTrip) -> Result<(), StoreError> {
        let json =
            serde_json::to_value(&trip).map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let key = trip.id.to_string();
        let mut rows = self.rows.write();
        rows.retain(|r| r.0 != key);
        if rows.len() >= self.capacity && !rows.is_empty() {
            rows.remove(0);
        }
        rows.push((key, trip, json));
        Ok(())
    }
}

impl TripStore for MemoryTripStore {
    fn record<'a>(&'a self, trip: &'a TokenTrip) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let key = trip.id.to_string();
            if self.rows.read().iter().any(|r| r.0 == key) {
                return Ok(false);
            }
            self.insert(trip.clone())?;
            Ok(true)
        })
    }

    fn find(&self, id: TokenTripId) -> BoxFuture<'_, Result<Option<TokenTrip>, StoreError>> {
        Box::pin(async move {
            let key = id.to_string();
            let rows = self.rows.read();
            Ok(rows.iter().find(|r| r.0 == key).map(|r| r.1.clone()))
        })
    }

    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<TokenTrip>, StoreError>> {
        Box::pin(async move {
            let rows = self.rows.read();
            let sel = select(rows.iter().map(|(id, _, j)| (id.as_str(), j)), query);
            let index: std::collections::HashMap<&str, &TokenTrip> =
                rows.iter().map(|(id, t, _)| (id.as_str(), t)).collect();
            Ok(PageOut {
                items: sel
                    .ids
                    .iter()
                    .filter_map(|i| index.get(i.as_str()).map(|t| (*t).clone()))
                    .collect(),
                next: sel.next,
                total: Some(sel.total),
            })
        })
    }

    fn for_token(
        &self,
        token: HoneytokenId,
        limit: usize,
    ) -> BoxFuture<'_, Result<(Vec<TokenTrip>, u64), StoreError>> {
        Box::pin(async move {
            let rows = self.rows.read();
            let mut all: Vec<&TokenTrip> = rows
                .iter()
                .map(|r| &r.1)
                .filter(|t| t.token_id == token)
                .collect();
            let total = u64::try_from(all.len()).unwrap_or(u64::MAX);
            all.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| b.id.cmp(&a.id)));
            Ok((all.into_iter().take(limit).cloned().collect(), total))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn env() -> Arc<dyn Env> {
        Arc::new(rsh_base::TestEnv::default())
    }

    #[tokio::test]
    async fn dev_minter_covers_every_kind_and_checks_descriptors() {
        let env = env();
        let m = DevMinter::new(env.clone());
        assert_eq!(m.descriptors().len(), HoneytokenKind::ALL.len());
        let id = HoneytokenId::generate(env.as_ref());
        for kind in HoneytokenKind::ALL {
            let req = MintRequest {
                kind: *kind,
                descriptor: None,
                token_id: id,
            };
            let a = m.mint(&req).await.unwrap();
            let b = m.mint(&req).await.unwrap();
            assert_ne!(a.value, b.value, "values are unique");
            assert!(
                !format!("{a:?}").contains(&a.value),
                "Debug shows the value"
            );
            assert_eq!(a.username.is_some(), *kind == HoneytokenKind::Credential);
        }
        let wrong = MintRequest {
            kind: HoneytokenKind::Url,
            descriptor: Some("dev-api-key".into()),
            token_id: id,
        };
        assert_eq!(m.mint(&wrong).await.err(), Some(MintError::WrongKind));
        let unknown = MintRequest {
            descriptor: Some("nope".into()),
            ..wrong
        };
        assert_eq!(
            m.mint(&unknown).await.err(),
            Some(MintError::UnknownDescriptor)
        );
    }

    #[tokio::test]
    async fn trip_store_counts_per_token_and_stays_bounded() {
        let env = env();
        let store = MemoryTripStore::new(5);
        let (a, b) = (
            HoneytokenId::generate(env.as_ref()),
            HoneytokenId::generate(env.as_ref()),
        );
        for i in 0..7i64 {
            let token = if i % 2 == 0 { a } else { b };
            store
                .insert(TokenTrip {
                    id: TokenTripId::generate(env.as_ref()),
                    token_id: token,
                    kind: HoneytokenKind::ApiKey,
                    at: Timestamp::from_unix_seconds(1_767_225_600 + i).unwrap(),
                    observed_on: ObservedOn::Decoy,
                    observed_system: "decoy".into(),
                    trip_source: TripSource::Decoy,
                    method: TripMethod::Mac,
                    key_standing: Some(KeyStanding::Current),
                    placement_id: None,
                    session_id: None,
                    decoy_id: None,
                    source_ip: None,
                    transformations: vec![],
                    context: None,
                    field: None,
                    alert_id: None,
                })
                .unwrap();
        }
        // Seven inserted, five kept (the oldest two dropped: one of each token).
        let (trips, total) = store.for_token(a, 2).await.unwrap();
        assert_eq!((trips.len(), total), (2, 3));
        assert!(trips[0].at > trips[1].at, "newest first");
        let (_, total_b) = store.for_token(b, 10).await.unwrap();
        assert_eq!(total_b, 2);
    }
}
