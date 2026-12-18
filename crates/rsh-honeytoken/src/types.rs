//! Public data types shared by minting, scanning and export. All serde-serialisable.

use serde::{Deserialize, Serialize};

use crate::envelope::Tier;
use crate::keys::KeyId;

/// Identifier of a placement (one secret in one location of one decoy), allocated by the
/// control plane. Encoded in every token, so it must fit the placement field of the tier of
/// the kinds it is used with: allocate small numbers first (see [`Tier::max_placement`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlacementId(pub u32);

/// Where a secret is planted, fixed when the placement is created so that re-minting is
/// deterministic: the same placement and discriminator always give the same token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    /// Encoded identifier.
    pub id: PlacementId,
    /// Key the placement is pinned to (re-minting keeps using it while it may mint).
    pub key_id: KeyId,
    /// Issue week (weeks since 2024-01-01), encoded modulo the tier's week field.
    pub issued_week: u32,
    /// When detection content for this placement should expire (not encoded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Free-form description for operators (not encoded), e.g. `fw-07:/etc/backup.conf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Optional per-actor or per-session variation of a placement's token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discriminator {
    /// Everyone who reaches the placement sees the same token.
    #[default]
    None,
    /// The token varies with this label (session id, actor id…). The label is hashed under
    /// the key into the tier's discriminator field; it is not recoverable from the token,
    /// only matchable (see `Scanner::discriminator_matches`).
    Label(String),
}

impl From<&str> for Discriminator {
    fn from(s: &str) -> Self {
        Discriminator::Label(s.to_owned())
    }
}

/// The discriminator field of a verified token: `value` on `bits` bits (never 0; 0 means
/// "no discriminator" and is reported as `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiscriminatorCode {
    /// Encoded value, `1..2^bits`.
    pub value: u32,
    /// Field width.
    pub bits: u8,
}

/// Family of a token kind, for display, routing and export defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KindClass {
    /// A password following a persona policy.
    Password,
    /// A user name.
    Username,
    /// An e-mail address in a decoy domain.
    Email,
    /// A session identifier or cookie value.
    SessionId,
    /// A generic API key.
    ApiKey,
    /// A cloud-style access-key pair.
    CloudAccessKey,
    /// A JSON web token.
    Jwt,
    /// A private-key blob.
    PrivateKey,
    /// A database connection string.
    ConnectionString,
    /// A URL under a canary domain.
    CanaryUrl,
    /// A DNS name under a canary domain.
    CanaryDns,
    /// A password hash computed over a honey password.
    PasswordHash,
    /// A pre-shared key.
    PreSharedKey,
    /// An SNMP-style community string.
    CommunityString,
    /// Anything else.
    Custom,
}

/// A literal string worth matching exactly (registry, active set, SIEM export).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExactValue {
    /// Carrier role, or `None` for the assembled value or a derived value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The string.
    pub value: String,
    /// Whether matching ignores ASCII case.
    #[serde(default)]
    pub case_insensitive: bool,
}

/// One carrier of a minted token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenPart {
    /// Role within the kind (`secret`, `access_key_id`, `salt`…).
    pub role: String,
    /// Rendered text, for text carriers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Envelope tier.
    pub tier: Tier,
    /// Authentication bits of this carrier.
    pub tag_bits: u32,
    /// Discriminator encoded in this carrier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<DiscriminatorCode>,
}

/// A minted token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    /// Kind id.
    pub kind: String,
    /// Kind family.
    pub class: KindClass,
    /// The string to plant (a password, a PEM block, a URL…).
    pub value: String,
    /// The carriers (each one independently recognisable).
    pub parts: Vec<TokenPart>,
    /// Placement.
    pub placement: PlacementId,
    /// Key it was sealed under.
    pub key_id: KeyId,
    /// Issue week of the placement.
    pub issued_week: u32,
    /// When it was minted (Unix seconds, from the caller's `Env`; not encoded).
    pub minted_at: u64,
    /// Expiry copied from the placement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Strings worth matching exactly (value, text parts, derived values such as an unsalted hash).
    pub exact_values: Vec<ExactValue>,
}

impl Token {
    /// The text of the part with `role`.
    pub fn part(&self, role: &str) -> Option<&str> {
        self.parts
            .iter()
            .find(|p| p.role == role)
            .and_then(|p| p.text.as_deref())
    }
}

/// An encoding a token was found under. Listed outermost first in a trip.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transformation {
    /// The text differed from the canonical rendering only in letter case.
    CaseChanged,
    /// Percent-encoding.
    UrlEncoded,
    /// Standard base64.
    Base64,
    /// URL-safe base64.
    Base64Url,
    /// Hexadecimal.
    Hex,
    /// JSON string escaping.
    JsonEscaped,
    /// An HTTP `Basic` credential (`base64(user:password)`).
    BasicAuth,
    /// A PEM armour block.
    PemArmor,
    /// A DER structure (binary key material).
    Der,
    /// An SSH wire structure (OpenSSH private key, SSH public-key blob).
    SshWire,
    /// Proven by a challenge–response computed from the token (the token itself was not
    /// seen): NTLMv2, CRAM-MD5, APOP, MySQL native…
    ChallengeResponse,
}

/// Where a trip was found, in the coordinates of the scanned stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Byte offset from the start of the stream (or of the scanned buffer).
    pub offset: u64,
    /// Length in bytes.
    pub length: u64,
    /// `true` when the span is exactly the token; `false` when it is the encoded region
    /// (base64 run, PEM block…) the token was decoded from.
    pub exact: bool,
}

/// How a trip was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionMethod {
    /// The envelope verified under a platform key.
    Mac,
    /// Exact match against a registry record of the active set.
    ActiveSet,
}

/// Standing of the key that verified a trip.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStanding {
    /// Active or verify-only, inside its window.
    Current,
    /// Past its minting window: the token is old but genuine.
    Expired,
    /// Revoked: whoever holds the key could have forged the token. Treat with caution.
    Revoked,
}

/// A honeytoken seen somewhere: who planted it, and where it surfaced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenTrip {
    /// Kind id.
    pub kind: String,
    /// Kind family.
    pub class: KindClass,
    /// Carrier role that matched.
    pub role: String,
    /// Placement the token was minted for.
    pub placement: PlacementId,
    /// Discriminator, when the carrier has one and it was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<DiscriminatorCode>,
    /// Key that verified (MAC detection) or that the record names (active set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<KeyId>,
    /// Standing of that key at scan time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_standing: Option<KeyStanding>,
    /// Envelope tier of the carrier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// Issue week, reconstructed from the truncated bucket relative to scan time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_week: Option<u32>,
    /// Where.
    pub location: Location,
    /// Encodings peeled to find it, outermost first.
    pub transformations: Vec<Transformation>,
    /// Surrounding bytes with the token itself redacted, non-printable bytes escaped.
    pub context: String,
    /// How it was established.
    pub method: DetectionMethod,
    /// Registry token id (active-set detection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    /// Field the value came from, when scanning structured input (credential fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}
