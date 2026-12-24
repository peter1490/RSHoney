//! The TLS persona: every server-side choice an observer could fingerprint, as data.
//!
//! A persona is compiled from captures of a reference system (see `docs/03-fidelity-engine.md`).
//! The engine reads it and never substitutes a built-in behaviour for a missing field: serde
//! defaults exist only so that hand-written test personas stay short, and they are neutral
//! (no extensions, no tickets, RFC alert codes), not modelled on any product.

use serde::{Deserialize, Serialize};

use crate::codes::{
    AlertDescription, CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use crate::codes::{ext, level};
use crate::{kx, suites};

/// The complete wire behaviour of a TLS server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsPersona {
    /// Identifier, for logs and telemetry.
    pub name: String,
    /// Free text: where this persona was captured from.
    #[serde(default)]
    pub description: String,
    /// Protocol versions accepted, in the server's preference order (normally highest first).
    pub versions: Vec<ProtocolVersion>,
    /// Cipher suites, in the server's preference order. Suites this engine does not implement
    /// are skipped at selection time (see [`TlsPersona::validate`]).
    pub cipher_suites: Vec<CipherSuite>,
    /// Whose order decides the cipher suite.
    #[serde(default)]
    pub cipher_preference: Preference,
    /// A client offers TLS 1.3 in `supported_versions` but no TLS 1.3 suite the persona
    /// enables: fail with `reactions.no_common_cipher`, or negotiate the next common version.
    #[serde(default)]
    pub tls13_without_common_suite: Tls13WithoutSuite,
    /// Key-exchange groups, in the server's preference order.
    pub groups: Vec<NamedGroup>,
    /// Whose order decides the key-exchange group.
    #[serde(default)]
    pub group_preference: Preference,
    /// TLS 1.3 groups of equal standing, best tuple first (OpenSSL 3.5's group tuples). A
    /// usable `key_share` is taken from the first tuple that holds a group the client lists;
    /// when the client sent no share for any of them, a HelloRetryRequest asks for one of that
    /// tuple. Groups in no tuple stand alone, after the tuples, in `groups` order. Empty: every
    /// group stands alone and `hello_retry.prefer_server_group` decides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_tuples: Vec<Vec<NamedGroup>>,
    /// Whose order decides among groups of equal standing: within a tuple (where `client` takes
    /// the first of the client's shares, and asks for the first of its list) and for the TLS ≤
    /// 1.2 ECDHE curve. Unset: `group_preference`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equal_group_preference: Option<Preference>,
    /// TLS ≤ 1.2: a certificate whose key none of the client's `signature_algorithms` fits
    /// serves no suite, static-RSA ones included, as OpenSSL 3.5 behaves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls12_certificate_needs_signature: bool,
    /// Leave `supported_groups` out of EncryptedExtensions when the negotiated group is the
    /// most preferred one (the first of the list that would be sent), as OpenSSL does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_supported_groups_if_preferred: bool,
    /// Signature schemes for `ServerKeyExchange` and `CertificateVerify`, in preference order.
    pub signature_schemes: Vec<SignatureScheme>,
    /// Whose order decides the signature scheme.
    #[serde(default)]
    pub signature_preference: Preference,
    /// TLS 1.2 client without `signature_algorithms`.
    #[serde(default)]
    pub tls12_missing_signature_algorithms: MissingSignatureAlgorithms,
    /// TLS ≤ 1.2 client without `supported_groups`.
    #[serde(default, skip_serializing_if = "MissingSupportedGroups::is_default")]
    pub tls12_missing_supported_groups: MissingSupportedGroups,
    /// TLS ≤ 1.2: an ECDSA certificate on a curve the client's `supported_groups` lacks.
    #[serde(default, skip_serializing_if = "UnofferedCurve::is_default")]
    pub tls12_unoffered_ecdsa_curve: UnofferedCurve,
    /// Finite-field DHE for TLS ≤ 1.2 suites (`TLS_DHE_RSA_*`). Absent: DHE suites are
    /// skipped (the parameters a server sends are part of its fingerprint, so they must come
    /// from the persona). TLS 1.3 `ffdhe*` groups only need to be listed in `groups`.
    #[serde(default)]
    pub dhe: Option<DheRules>,
    /// Extension types the server reads in a ClientHello. A second copy of one is refused
    /// also where `reactions.duplicate_unknown_extension` lets a second copy of a type the
    /// server does not know pass.
    #[serde(
        default = "default_recognised_extensions",
        skip_serializing_if = "are_default_recognised_extensions"
    )]
    pub recognised_extensions: Vec<ExtensionType>,
    /// Extension types whose presence alone in a ClientHello draws
    /// `reactions.refused_extension` (a type of another protocol, such as `use_srtp`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_extensions: Vec<ExtensionType>,
    /// ServerHello layout.
    pub server_hello: ServerHelloRules,
    /// TLS 1.3 `EncryptedExtensions`, in wire order.
    #[serde(default)]
    pub encrypted_extensions: Vec<ExtensionRule>,
    /// `EncryptedExtensions` of a resumed (PSK) handshake, when it differs.
    #[serde(default)]
    pub encrypted_extensions_resumption: Option<Vec<ExtensionRule>>,
    /// TLS 1.3 `HelloRetryRequest` behaviour.
    #[serde(default)]
    pub hello_retry: HelloRetryRules,
    /// Application-layer protocol negotiation.
    #[serde(default)]
    pub alpn: AlpnRules,
    /// Server name indication.
    #[serde(default)]
    pub sni: SniRules,
    /// Session IDs and tickets.
    #[serde(default)]
    pub sessions: SessionRules,
    /// Record framing.
    #[serde(default)]
    pub records: RecordRules,
    /// Downgrade protection.
    #[serde(default)]
    pub downgrade: DowngradeRules,
    /// Behaviour after the handshake.
    #[serde(default)]
    pub post_handshake: PostHandshakeRules,
    /// What the server does on each abnormal condition.
    #[serde(default)]
    pub reactions: Reactions,
    /// Resource limits (also observable: a real stack's limits are part of its fingerprint).
    #[serde(default)]
    pub limits: Limits,
}

/// What to do when TLS 1.3 is the best common version but no TLS 1.3 suite is common.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tls13WithoutSuite {
    /// Keep TLS 1.3 and fail cipher selection.
    #[default]
    Fail,
    /// Negotiate the best common version below TLS 1.3 instead.
    NextVersion,
}

/// Whose preference order wins a negotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    /// The server's list order wins.
    #[default]
    Server,
    /// The client's list order wins.
    Client,
}

/// TLS 1.2 behaviour when the client sends no `signature_algorithms` extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingSignatureAlgorithms {
    /// RFC 5246 §7.4.1.4.1: assume SHA-1 with the certificate's algorithm.
    #[default]
    AssumeSha1,
    /// Use the first persona scheme the key supports.
    FirstSupported,
    /// Treat as no common signature algorithm: suites that sign are skipped, static-RSA suites
    /// may still be chosen.
    Refuse,
    /// No suite at all, static-RSA ones included, serves such a hello, as OpenSSL 3.0.13 does
    /// at its default security level (`reactions.no_common_signature`).
    RefuseHandshake,
}

/// TLS ≤ 1.2 behaviour when the client sends no `supported_groups` extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingSupportedGroups {
    /// RFC 4492 §4: any curve will do, so take the persona's first.
    #[default]
    AnyGroup,
    /// Select no ECDHE suite, as OpenSSL 3.0.13 and 3.5.9 do.
    NoEcdhe,
}

impl MissingSupportedGroups {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// TLS ≤ 1.2 behaviour when the ECDSA certificate's curve is not among the client's
/// `supported_groups` (a client that sends none rules nothing out here).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnofferedCurve {
    /// Use the certificate all the same.
    #[default]
    Use,
    /// Select no `ECDHE_ECDSA` suite with it (RFC 8422 §5.1), as OpenSSL 3.0.13 does.
    Skip,
}

impl UnofferedCurve {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Finite-field Diffie–Hellman behaviour (TLS ≤ 1.2 DHE suites, and the private exponent of
/// TLS 1.3 `ffdhe*` groups).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DheRules {
    /// Parameters of a TLS ≤ 1.2 `ServerKeyExchange` when no RFC 7919 group is negotiated.
    pub params: DhParamsRule,
    /// RFC 7919 §4 in TLS ≤ 1.2: when the client lists finite-field groups in
    /// `supported_groups`, use the first common one (by `group_preference`, among `groups`).
    #[serde(default)]
    pub negotiate_ffdhe: bool,
    /// With `negotiate_ffdhe`: the client lists finite-field groups but none is common.
    #[serde(default)]
    pub on_no_common_ffdhe: NoCommonFfdhe,
    /// Left-pad `dh_Ys` to the length of `p` (false: minimal big-endian encoding).
    #[serde(default = "yes")]
    pub pad_public_value: bool,
    /// Private exponent length in bits (0: twice the RFC 7919 §5.2 strength estimate of the
    /// group size). Affects only timing.
    #[serde(default)]
    pub exponent_bits: u16,
    /// Parameters of anonymous (`DH_anon`) suites, where they differ from `params`: a suite
    /// takes the first entry whose `max_key_bits` is not below the strength of its cipher,
    /// or which has none. No such entry: `params`. An RFC 7919 group negotiated with the
    /// client comes first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anonymous: Vec<AnonymousDhParams>,
}

/// One entry of [`DheRules::anonymous`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnonymousDhParams {
    /// Strongest cipher the entry is for, in bits: 112 for 3DES, else the key length. Unset:
    /// every strength left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_key_bits: Option<u16>,
    /// The group of those suites.
    pub params: DhParamsRule,
}

/// Finite-field parameters. YAML: `{ mode: named, group: ffdhe2048 }` or
/// `{ mode: explicit, p: "ffff…", g: "02" }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum DhParamsRule {
    /// An RFC 7919 group.
    Named {
        /// `ffdhe2048` … `ffdhe8192`.
        group: NamedGroup,
    },
    /// Explicit prime and generator, as captured from a reference server.
    Explicit {
        /// Prime, big-endian hexadecimal (512–8192 bits).
        #[serde(with = "crate::hexser::bytes")]
        p: Vec<u8>,
        /// Generator, big-endian hexadecimal.
        #[serde(with = "crate::hexser::bytes")]
        g: Vec<u8>,
    },
}

impl DhParamsRule {
    pub(crate) fn resolve(&self) -> Result<kx::DhParams, String> {
        match self {
            DhParamsRule::Named { group } => kx::DhParams::named(group.0)
                .ok_or_else(|| format!("{group} is not an implemented RFC 7919 group")),
            DhParamsRule::Explicit { p, g } => kx::DhParams::explicit(p, g).map_err(str::to_owned),
        }
    }
}

/// RFC 7919 negotiation found no common finite-field group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoCommonFfdhe {
    /// Do not select a DHE suite (RFC 7919 §4).
    #[default]
    SkipDhe,
    /// Use `params` anyway.
    UseParams,
}

/// When an extension listed in a rule appears.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    /// Only if the client sent the same extension (and the engine condition of the type
    /// holds, see [`ExtensionRule`]).
    #[default]
    IfOffered,
    /// Whenever the engine condition of the type holds, even if the client did not offer it.
    Always,
}

/// One extension in a server message, at the position of the rule in its list.
///
/// Engine conditions by type, on top of [`When`]:
/// * `server_name`: see [`SniRules::ack`]; empty body.
/// * `ec_point_formats`: only when the negotiated suite uses ECDHE or ECDSA; body is `data`
///   (default `0100`, uncompressed only).
/// * `renegotiation_info`: offered means the extension or the SCSV; body `00` in an initial
///   handshake, the RFC 5746 binding (`client_verify_data ‖ server_verify_data`) in a
///   renegotiation.
/// * `extended_master_secret`: always requires the client's offer; enables RFC 7627.
/// * `session_ticket`: requires [`SessionRules::tls12_tickets`]; enables `NewSessionTicket`.
/// * `status_request`: requires an OCSP response in the identity; enables `CertificateStatus`.
/// * `application_layer_protocol_negotiation`: only when a protocol was selected.
/// * `max_fragment_length`: echoes a valid client value and applies it to every record from
///   the ServerHello on, handshake records included (see also
///   `reactions.invalid_max_fragment_length`). Listed in `encrypted_extensions` it does the
///   same in TLS 1.3.
/// * `record_size_limit`: body is `data` (two bytes) or the persona fragment size.
/// * `heartbeat`: body is `data` (default `01`).
/// * `supported_versions`, `key_share`, `cookie`: TLS 1.3 ServerHello and HelloRetryRequest.
/// * `supported_groups`: body is the persona group list.
/// * `encrypt_then_mac`: acknowledged when the client offers it and the suite is a CBC suite,
///   whose records are then protected as RFC 7366 says, in a full and in a resumed
///   handshake. TLS ≤ 1.2 ServerHello lists only.
/// * `signed_certificate_timestamp`: body is `data`, otherwise the certificate's SCT list
///   ([`crate::CertifiedKey::sct_list`]); omitted when there is neither. In
///   `encrypted_extensions` it means "in the leaf `CertificateEntry`" (RFC 8446 §4.4.2), like
///   `status_request`.
/// * any other type: body is `data` (default empty).
///
/// Types whose behaviour the engine does not implement (`early_data`,
/// `next_protocol_negotiation`) are rejected by [`TlsPersona::validate`]. `pre_shared_key`
/// is accepted only in `server_hello.tls13_extensions`, where
/// `sessions.tls13_psk_resumption` requires it: it places the selected identity of a
/// resumed handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionRule {
    /// Extension type (name, `0x…` or number).
    #[serde(rename = "type")]
    pub ext_type: ExtensionType,
    /// When the extension is sent.
    #[serde(default)]
    pub when: When,
    /// Body override, hexadecimal.
    #[serde(
        default,
        with = "crate::hexser::opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub data: Option<Vec<u8>>,
}

impl ExtensionRule {
    /// A rule with default condition and body.
    pub fn new(ext_type: u16) -> Self {
        Self {
            ext_type: ExtensionType(ext_type),
            when: When::IfOffered,
            data: None,
        }
    }
}

/// ServerHello layout and identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHelloRules {
    /// Extensions of a TLS 1.0–1.2 ServerHello, in wire order.
    #[serde(default)]
    pub tls12_extensions: Vec<ExtensionRule>,
    /// Extensions of a TLS 1.3 ServerHello, in wire order. Must contain `supported_versions`
    /// and `key_share` when TLS 1.3 is enabled.
    #[serde(default = "default_tls13_sh_extensions")]
    pub tls13_extensions: Vec<ExtensionRule>,
    /// Shape of `ServerHello.random` (TLS ≤ 1.2).
    #[serde(default)]
    pub random: RandomRule,
    /// `ServerHello.session_id` for TLS ≤ 1.2 full handshakes.
    #[serde(default)]
    pub session_id: SessionIdRule,
    /// `ServerHello.session_id` for TLS ≤ 1.2 when a session ticket will be issued; `None`
    /// means the same as [`Self::session_id`].
    #[serde(default)]
    pub session_id_with_ticket: Option<SessionIdRule>,
    /// TLS ≤ 1.2 ServerHello with no extension to send: omit the block or send `00 00`.
    #[serde(default)]
    pub empty_extensions_block: EmptyExtensions,
    /// Extensions of a TLS ≤ 1.2 ServerHello that resumes a session, in wire order. `None`:
    /// the same list as `tls12_extensions`.
    #[serde(default)]
    pub tls12_resumption_extensions: Option<Vec<ExtensionRule>>,
}

/// Encoding of an empty TLS ≤ 1.2 ServerHello extension block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyExtensions {
    /// No extensions field at all.
    #[default]
    Omit,
    /// A zero-length extensions field.
    Empty,
}

impl Default for ServerHelloRules {
    fn default() -> Self {
        Self {
            tls12_extensions: Vec::new(),
            tls13_extensions: default_tls13_sh_extensions(),
            random: RandomRule::default(),
            session_id: SessionIdRule::default(),
            session_id_with_ticket: None,
            empty_extensions_block: EmptyExtensions::default(),
            tls12_resumption_extensions: None,
        }
    }
}

fn default_tls13_sh_extensions() -> Vec<ExtensionRule> {
    vec![
        ExtensionRule::new(ext::SUPPORTED_VERSIONS),
        ExtensionRule::new(ext::KEY_SHARE),
    ]
}

/// `ServerHello.random` shape.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RandomRule {
    /// 32 random bytes.
    #[default]
    Random,
    /// Four bytes of Unix time then 28 random bytes (RFC 5246 `gmt_unix_time`).
    UnixTimePrefix,
}

/// `ServerHello.session_id` for TLS ≤ 1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum SessionIdRule {
    /// Random bytes of the given length (1–32).
    Random {
        /// Number of bytes.
        length: u8,
    },
    /// Zero-length session ID.
    Empty,
    /// Echo the client's session ID (empty if none).
    Echo,
}

impl Default for SessionIdRule {
    fn default() -> Self {
        SessionIdRule::Random { length: 32 }
    }
}

/// TLS 1.3 HelloRetryRequest behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloRetryRules {
    /// Send a HelloRetryRequest when the client offered no usable key share but supports a
    /// common group. When false the handshake fails with `reactions.no_common_group`.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// With server group preference: ask for the preferred group even when the client already
    /// offered a share for another acceptable group.
    #[serde(default)]
    pub prefer_server_group: bool,
    /// Length of an opaque `cookie` to include (0 = no cookie).
    #[serde(default)]
    pub cookie_len: u16,
    /// HelloRetryRequest extensions, in wire order.
    #[serde(default = "default_hrr_extensions")]
    pub extensions: Vec<ExtensionRule>,
}

impl Default for HelloRetryRules {
    fn default() -> Self {
        Self {
            enabled: true,
            prefer_server_group: false,
            cookie_len: 0,
            extensions: default_hrr_extensions(),
        }
    }
}

fn default_hrr_extensions() -> Vec<ExtensionRule> {
    vec![
        ExtensionRule::new(ext::KEY_SHARE),
        ExtensionRule::new(ext::SUPPORTED_VERSIONS),
        ExtensionRule {
            ext_type: ExtensionType(ext::COOKIE),
            when: When::Always,
            data: None,
        },
    ]
}

/// The extension types [`TlsPersona::recognised_extensions`] holds unless a persona says
/// otherwise.
fn default_recognised_extensions() -> Vec<ExtensionType> {
    [
        ext::SERVER_NAME,
        ext::MAX_FRAGMENT_LENGTH,
        ext::STATUS_REQUEST,
        ext::SUPPORTED_GROUPS,
        ext::EC_POINT_FORMATS,
        ext::SIGNATURE_ALGORITHMS,
        ext::HEARTBEAT,
        ext::ALPN,
        ext::SCT,
        21, // padding
        ext::ENCRYPT_THEN_MAC,
        ext::EXTENDED_MASTER_SECRET,
        ext::RECORD_SIZE_LIMIT,
        ext::SESSION_TICKET,
        ext::PRE_SHARED_KEY,
        ext::EARLY_DATA,
        ext::SUPPORTED_VERSIONS,
        ext::COOKIE,
        ext::PSK_KEY_EXCHANGE_MODES,
        ext::SIGNATURE_ALGORITHMS_CERT,
        ext::KEY_SHARE,
        ext::RENEGOTIATION_INFO,
    ]
    .map(ExtensionType)
    .to_vec()
}

fn are_default_recognised_extensions(list: &[ExtensionType]) -> bool {
    list == default_recognised_extensions()
}

fn yes() -> bool {
    true
}

/// Application-layer protocol negotiation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlpnRules {
    /// Protocols the server accepts, in preference order. Empty: ALPN is ignored.
    #[serde(default)]
    pub protocols: Vec<String>,
    /// Whose order decides the protocol.
    #[serde(default)]
    pub preference: Preference,
    /// The client offered ALPN but no protocol overlaps. `continue` omits the extension.
    #[serde(default = "continue_")]
    pub on_no_overlap: Reaction,
    /// In TLS 1.3, `on_no_overlap` applies to the first ClientHello even when a
    /// HelloRetryRequest is due, so no retry is sent to a client that will be refused
    /// (OpenSSL runs its ALPN callback before it writes anything). Unset: the protocol is
    /// chosen after the retry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub before_hello_retry: bool,
    /// Answered when the client offers ALPN and none of its protocols is accepted, although
    /// the client did not offer it (Apache's mod_ssl answers `http/1.1`). `on_no_overlap`
    /// must then be `continue`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

impl Default for AlpnRules {
    fn default() -> Self {
        Self {
            protocols: Vec::new(),
            preference: Preference::Server,
            on_no_overlap: Reaction::Continue,
            before_hello_retry: false,
            fallback: None,
        }
    }
}

fn continue_() -> Reaction {
    Reaction::Continue
}

/// Server name indication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SniRules {
    /// The client asked for a name no identity entry carries. `continue` serves the default
    /// identity.
    #[serde(default = "continue_")]
    pub on_unknown: Reaction,
    /// When the empty `server_name` acknowledgement is sent (if listed in the extension order).
    #[serde(default)]
    pub ack: SniAck,
    /// Also acknowledge a `server_name` whose host name is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ack_empty_name: bool,
}

impl Default for SniRules {
    fn default() -> Self {
        Self {
            on_unknown: Reaction::Continue,
            ack: SniAck::default(),
            ack_empty_name: false,
        }
    }
}

/// When the answer to `KeyUpdate(update_requested)` goes out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUpdateReply {
    /// As soon as the request is read.
    #[default]
    AtOnce,
    /// Before the next data the server writes (OpenSSL).
    WithNextWrite,
}

impl KeyUpdateReply {
    fn is_at_once(&self) -> bool {
        *self == Self::AtOnce
    }
}

/// When the `server_name` extension is acknowledged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SniAck {
    /// Only when the name matched an identity entry.
    #[default]
    Matched,
    /// Whenever the client sent a name, one with a space or bytes beyond printable ASCII
    /// included (not one with a NUL).
    Any,
}

/// How often a TLS 1.3 ticket is honoured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketUse {
    /// Until it expires or leaves the cache.
    #[default]
    Reusable,
    /// Once: a second offer of the same ticket gets a full handshake.
    SingleUse,
}

/// Session identifiers and tickets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRules {
    /// Issue RFC 5077 tickets in TLS ≤ 1.2 (needs `session_ticket` in the ServerHello list).
    #[serde(default)]
    pub tls12_tickets: bool,
    /// `ticket_lifetime_hint` of TLS ≤ 1.2 tickets, seconds.
    #[serde(default)]
    pub tls12_ticket_lifetime_hint: u32,
    /// Number of TLS 1.3 `NewSessionTicket` messages sent after the handshake.
    #[serde(default)]
    pub tls13_ticket_count: u8,
    /// `ticket_lifetime` of TLS 1.3 tickets, seconds.
    #[serde(default)]
    pub tls13_ticket_lifetime: u32,
    /// Length of the TLS 1.3 `ticket_nonce`.
    #[serde(default)]
    pub tls13_ticket_nonce_len: u8,
    /// Length of the opaque ticket (both versions, unless `tls12_ticket_len` is set).
    #[serde(default = "default_ticket_len")]
    pub ticket_len: u16,
    /// Length of a TLS ≤ 1.2 ticket (unset: `ticket_len`). Real stacks pack different state
    /// into the two versions' tickets, so their lengths differ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12_ticket_len: Option<u16>,
    /// The first bytes of every ticket that are one value for all of this server's tickets, as
    /// the key name of an OpenSSL ticket is (16). The value is derived from the default
    /// certificate, so it differs between deployments and survives a restart. 0: the whole
    /// ticket is random. At least 16 random bytes must remain.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ticket_key_name_len: u8,
    /// TLS ≤ 1.2: resume a session whose `ServerHello.session_id` the client offers again.
    /// Needs a session cache ([`crate::AcceptOptions::with_session_cache`]) and a `random`
    /// session-ID rule (an echoed or empty ID is never cached).
    #[serde(default)]
    pub tls12_session_id_resumption: bool,
    /// TLS ≤ 1.2: resume a session from an RFC 5077 ticket this server issued (needs a
    /// session cache and `tls12_tickets`).
    #[serde(default)]
    pub tls12_ticket_resumption: bool,
    /// Issue a fresh ticket on an abbreviated handshake (RFC 5077 §3.3).
    #[serde(default)]
    pub tls12_renew_ticket_on_resumption: bool,
    /// How long a TLS ≤ 1.2 session stays resumable, seconds (0: until evicted from the cache).
    #[serde(default)]
    pub tls12_session_lifetime: u32,
    /// A client tries to resume, without `extended_master_secret`, a session that used it
    /// (RFC 7627 §5.3). `continue`: perform a full handshake instead.
    #[serde(default = "continue_")]
    pub ems_mismatch: Reaction,
    /// Resume TLS 1.3 sessions (`psk_dhe_ke`) from the tickets this server issued. Needs a
    /// session cache and `pre_shared_key` in `server_hello.tls13_extensions`. Off: offered
    /// PSKs are ignored.
    #[serde(default)]
    pub tls13_psk_resumption: bool,
    /// Whether a TLS 1.3 ticket may be used more than once.
    #[serde(default)]
    pub tls13_ticket_use: TicketUse,
    /// Do not resume when the ticket age the client reports is further than this from the
    /// server's. Unset: the reported age is not compared (the lifetime still applies).
    #[serde(default)]
    pub tls13_ticket_age_tolerance_ms: Option<u32>,
    /// `NewSessionTicket` messages after a resumed handshake (unset: `tls13_ticket_count`).
    #[serde(default)]
    pub tls13_ticket_count_on_resumption: Option<u8>,
    /// Seconds after the full handshake until which its tickets, and those issued on resuming
    /// with them, are honoured. Unset: `tls13_ticket_lifetime`, as the TLS 1.2 path counts
    /// from the full handshake. 0: no such limit, each ticket lives its own lifetime from its
    /// issue, as OpenSSL 3.0.13's server does.
    #[serde(default)]
    pub tls13_session_lifetime: Option<u32>,
    /// The `ticket_lifetime` of a ticket issued on a TLS 1.3 resumption is what is left of
    /// `tls13_session_lifetime` (never more than `tls13_ticket_lifetime`), as OpenSSL 3.5
    /// does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls13_resumption_lifetime_remaining: bool,
    /// TLS ≤ 1.2: resume a session the client offers under another server name than it was
    /// made for, or without one. RFC 6066 §3 forbids it; OpenSSL 3.0.13's `s_server` does it.
    #[serde(default)]
    pub tls12_resume_under_other_name: bool,
    /// TLS 1.3: resume a ticket offered under another server name than it was issued for, or
    /// without one. OpenSSL 3.0.13's `s_server` does it. `server_name` is then acknowledged
    /// as `sni.ack` says for the name of the new connection.
    #[serde(default)]
    pub tls13_resume_under_other_name: bool,
}

impl Default for SessionRules {
    fn default() -> Self {
        Self {
            tls12_tickets: false,
            tls12_ticket_lifetime_hint: 0,
            tls13_ticket_count: 0,
            tls13_ticket_lifetime: 0,
            tls13_ticket_nonce_len: 0,
            ticket_len: default_ticket_len(),
            tls12_ticket_len: None,
            ticket_key_name_len: 0,
            tls12_session_id_resumption: false,
            tls12_ticket_resumption: false,
            tls12_renew_ticket_on_resumption: false,
            tls12_session_lifetime: 0,
            ems_mismatch: Reaction::Continue,
            tls13_psk_resumption: false,
            tls13_ticket_use: TicketUse::Reusable,
            tls13_ticket_age_tolerance_ms: None,
            tls13_ticket_count_on_resumption: None,
            tls13_session_lifetime: None,
            tls13_resumption_lifetime_remaining: false,
            tls12_resume_under_other_name: false,
            tls13_resume_under_other_name: false,
        }
    }
}

fn default_ticket_len() -> u16 {
    128
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

/// Record-layer framing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRules {
    /// Largest application-data plaintext per record (64–16384).
    #[serde(default = "max_fragment")]
    pub max_fragment: u16,
    /// Largest handshake plaintext per record (64–16384).
    #[serde(default = "max_fragment")]
    pub handshake_fragment: u16,
    /// Pack consecutive handshake messages of a flight into shared records (true) or start a
    /// new record for each message (false).
    #[serde(default = "yes")]
    pub coalesce_handshake: bool,
    /// Send a flight with one write (true) or one write per record (false). Changes TCP
    /// segmentation, which passive fingerprinting sees.
    #[serde(default = "yes")]
    pub single_write_flight: bool,
    /// Record-header version of the alert that answers a `ChangeCipherSpec` sent first. Unset:
    /// the version of that record, as OpenSSL 3.0.13 answers it (OpenSSL 3.5 states TLS 1.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_ccs_alert_version: Option<ProtocolVersion>,
    /// Version of an alert about a first handshake message whose hello was never read (under
    /// `initial_record_version` `client_hello`). Unset: the record's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread_hello_alert_version: Option<ProtocolVersion>,
    /// Record-header version of messages sent before the version is negotiated (alerts on a
    /// malformed hello) and of the first flight.
    #[serde(default)]
    pub initial_record_version: RecordVersionRule,
    /// TLS 1.2 AES-GCM explicit nonce.
    #[serde(default)]
    pub gcm_explicit_nonce: ExplicitNonce,
    /// TLS 1.3 middlebox-compatibility `ChangeCipherSpec` after ServerHello/HelloRetryRequest.
    #[serde(default)]
    pub tls13_compat_ccs: CompatCcs,
}

impl Default for RecordRules {
    fn default() -> Self {
        Self {
            max_fragment: max_fragment(),
            handshake_fragment: max_fragment(),
            coalesce_handshake: true,
            single_write_flight: true,
            first_ccs_alert_version: None,
            unread_hello_alert_version: None,
            initial_record_version: RecordVersionRule::default(),
            gcm_explicit_nonce: ExplicitNonce::default(),
            tls13_compat_ccs: CompatCcs::default(),
        }
    }
}

fn max_fragment() -> u16 {
    16384
}

/// Record-header version before and during the first flight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", content = "version")]
pub enum RecordVersionRule {
    /// The negotiated version (`0x0303` for TLS 1.3); before negotiation, the client's
    /// record version.
    #[default]
    Negotiated,
    /// The version of the client's first record.
    ClientRecord,
    /// A fixed value, for the first flight and what precedes it.
    Fixed(ProtocolVersion),
    /// The negotiated version; before negotiation `ClientHello.legacy_version` once a hello
    /// was read (up to `0x0303`, bogus values included), and the client's record version before
    /// that. OpenSSL
    /// 3.0.13 does this: it answers a record it refuses with that record's version, and a
    /// hello it refuses with the hello's.
    ClientHello,
}

/// TLS 1.2 AES-GCM `nonce_explicit` source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplicitNonce {
    /// The record sequence number.
    #[default]
    Sequence,
    /// Random bytes.
    Random,
}

/// TLS 1.3 compatibility `ChangeCipherSpec`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatCcs {
    /// Never send one.
    Never,
    /// Always send one.
    Always,
    /// When the client sent a non-empty legacy session ID (RFC 8446 Appendix D.4).
    #[default]
    IfClientSessionId,
}

/// Version-downgrade protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DowngradeRules {
    /// Put the RFC 8446 `DOWNGRD` sentinel in the random when negotiating below the highest
    /// supported version.
    #[serde(default = "yes")]
    pub sentinel: bool,
    /// Honour `TLS_FALLBACK_SCSV` (RFC 7507): react with `reactions.inappropriate_fallback`.
    #[serde(default = "yes")]
    pub honor_fallback_scsv: bool,
}

impl Default for DowngradeRules {
    fn default() -> Self {
        Self {
            sentinel: true,
            honor_fallback_scsv: true,
        }
    }
}

/// Server-initiated renegotiation (RFC 5246 §7.4.1.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloRequestRule {
    /// The `HelloRequest` goes out the first time the server waits for more input after
    /// this many bytes of application data have arrived from the client (0: as soon as it
    /// first waits, which RFC 5246 advises against). What the application wrote in answer
    /// to those bytes is therefore ahead of it.
    #[serde(default)]
    pub after_client_bytes: u64,
}

/// Behaviour after the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostHandshakeRules {
    /// Reaction to a client-initiated renegotiation (a ClientHello after the handshake, TLS ≤
    /// 1.2) that `client_renegotiation` refuses. `continue` ignores the message.
    #[serde(default = "no_renegotiation")]
    pub renegotiation: Reaction,
    /// Which client-initiated renegotiations are performed.
    #[serde(default)]
    pub client_renegotiation: RenegotiationPolicy,
    /// Heartbeat requests (content type 24).
    #[serde(default)]
    pub heartbeat: HeartbeatRule,
    /// Answer the client's `close_notify` with our own. False: a client that has ended its
    /// side, by `close_notify` or without, is sent none, on shutdown either.
    #[serde(default = "yes")]
    pub reply_close_notify: bool,
    /// When a `KeyUpdate` that asks for one of ours is answered (TLS 1.3).
    #[serde(default, skip_serializing_if = "KeyUpdateReply::is_at_once")]
    pub key_update_reply: KeyUpdateReply,
    /// Ask the client, once per connection, to renegotiate (TLS ≤ 1.2). Sent only if the
    /// handshake bound the connection (RFC 5746) or `client_renegotiation` is `any`, and
    /// within `limits.max_renegotiations`; the renegotiation it causes is performed whatever
    /// `client_renegotiation` says about unprompted ones.
    #[serde(default)]
    pub hello_request: Option<HelloRequestRule>,
}

impl Default for PostHandshakeRules {
    fn default() -> Self {
        Self {
            renegotiation: no_renegotiation(),
            client_renegotiation: RenegotiationPolicy::default(),
            heartbeat: HeartbeatRule::default(),
            reply_close_notify: true,
            key_update_reply: KeyUpdateReply::default(),
            hello_request: None,
        }
    }
}

fn no_renegotiation() -> Reaction {
    Reaction::Alert {
        level: level::WARNING,
        description: AlertDescription(100),
        linger_ms: 0,
        then_text: None,
    }
}

/// Which client-initiated renegotiations (TLS ≤ 1.2) the server performs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenegotiationPolicy {
    /// Never: apply `post_handshake.renegotiation`.
    #[default]
    Refuse,
    /// Only RFC 5746 secure renegotiation (the first handshake negotiated
    /// `renegotiation_info` and the new ClientHello carries the right binding).
    Secure,
    /// Secure renegotiation, and legacy renegotiation with clients that never sent
    /// `renegotiation_info` (old stacks).
    Any,
}

/// Handling of heartbeat requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatRule {
    /// Discard them.
    #[default]
    Ignore,
    /// Answer well-formed requests per RFC 6520 (never more bytes than were received).
    Respond,
}

/// A server's reaction to an abnormal condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum Reaction {
    /// Send an alert, then optionally keep reading (and discarding) for `linger_ms` before
    /// closing. A warning-level alert on a condition that allows it lets the handshake go on.
    Alert {
        /// 1 = warning, 2 = fatal (default).
        #[serde(default = "fatal")]
        level: u8,
        /// Alert description.
        description: AlertDescription,
        /// Keep the connection open this long after the alert before closing.
        #[serde(default)]
        linger_ms: u64,
        /// Bytes written in the clear, outside any TLS record, after a fatal alert that ends the
        /// handshake, at most [`MAX_RESPONSE_LEN`]: what a server does that reports its TLS
        /// library's error on the plain connection (vsftpd's `500 OOPS:` line). `{http_date}`
        /// is replaced as in `respond`. Ignored where the alert is a warning the handshake
        /// survives, and after the handshake.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        then_text: Option<String>,
    },
    /// Close the connection without sending anything.
    Close,
    /// Send nothing and keep the connection open, discarding input, until the peer closes or
    /// `max_ms` elapses.
    Hang {
        /// How long to hold the connection (capped by `limits.max_hang_ms`).
        max_ms: u64,
    },
    /// Carry on as if nothing happened. Only meaningful for conditions documented as allowing it
    /// (unknown SNI, ALPN mismatch, renegotiation, the fields of [`Reactions`] that say so);
    /// elsewhere it behaves like `close`.
    Continue,
    /// Write these bytes as they are, outside any TLS record, and close: what a server does
    /// that answers a plain HTTP request on its TLS port. Only for conditions met before the
    /// ClientHello (`not_tls`, `not_tls_prefixed`, `first_record_unknown_type`,
    /// `sslv2_hello`, `alert_before_hello`), for `timeout` and for `peer_alert`, where no
    /// alert of the server's own is due. Exactly one of `data` and `text`, at most
    /// [`MAX_RESPONSE_LEN`] bytes. Every `{http_date}` in them is replaced by the current
    /// time as an HTTP `Date` value (RFC 9110 §5.6.7, always 29 bytes).
    Respond {
        /// The bytes, hexadecimal.
        #[serde(
            default,
            with = "crate::hexser::opt_bytes",
            skip_serializing_if = "Option::is_none"
        )]
        data: Option<Vec<u8>>,
        /// The bytes as text, instead of `data`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        /// Keep the connection open this long after the bytes before closing.
        #[serde(default)]
        linger_ms: u64,
    },
}

/// Largest [`Reaction::Respond`] a persona may state.
pub const MAX_RESPONSE_LEN: usize = 16_384;

/// The longest prefix a [`PrefixedReaction`] can select by: the bytes a server has read when
/// it decides that a connection does not speak TLS.
pub const MAX_PREFIX_LEN: usize = 5;

/// A reaction chosen by how the first bytes of a connection that does not speak TLS begin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixedReaction {
    /// Beginnings that select this rule, 1 to [`MAX_PREFIX_LEN`] bytes each (`"GET "`).
    pub prefixes: Vec<String>,
    /// What the server then does.
    pub reaction: Reaction,
}

fn fatal() -> u8 {
    level::FATAL
}

impl Reaction {
    /// A fatal alert.
    pub fn alert(description: u8) -> Self {
        Reaction::Alert {
            level: level::FATAL,
            description: AlertDescription(description),
            linger_ms: 0,
            then_text: None,
        }
    }
}

/// Which first bytes a server reads as TLS; a connection that begins with any other byte is a
/// plain one, record header or not (nginx looks at this byte before it hands a connection to
/// its TLS library).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstByteRule {
    /// First bytes read as TLS (22, the handshake content type).
    pub tls: Vec<u8>,
    /// Bytes with the top bit set are read as TLS too (the SSL 2.0 framing).
    #[serde(default)]
    pub tls_high_bit: bool,
    /// Bytes that begin like TLS and are no record: what the server then does.
    pub not_a_record: Reaction,
    /// The same for a first byte with the top bit set, where it differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_bit: Option<Reaction>,
}

impl FirstByteRule {
    pub(crate) fn reads_as_tls(&self, first: u8) -> bool {
        self.tls.contains(&first) || (self.tls_high_bit && first & 0x80 != 0)
    }
}

/// HTTP methods on a connection that does not speak TLS, tried after `not_tls_prefixed`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpMethodRules {
    /// Rules by the whole method name and the space after it (`"TRACE"`), tried first: a
    /// longer word that begins the same way is not that method. First match wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named: Vec<NamedMethodReaction>,
    /// Rules by the beginning of the request (`"PUT "`, `"TRACE"`), first match wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixed: Vec<PrefixedReaction>,
    /// Any other method: upper-case letters, `_` and `-`, a space, then a path beginning with
    /// `/`; `CONNECT` with any target (the server reads up to [`MAX_METHOD_LEN`] bytes of the
    /// method). Unset: `not_tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any: Option<Reaction>,
}

/// A reaction to requests of some methods.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedMethodReaction {
    /// Method names, 1 to [`MAX_METHOD_LEN`] upper-case letters, `_` and `-` each.
    pub methods: Vec<String>,
    /// What the server then does.
    pub reaction: Reaction,
}

/// Longest HTTP method [`HttpMethodRules`] recognises.
pub const MAX_METHOD_LEN: usize = 32;

/// What the server does after an alert of the client that ends the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAlertReaction {
    /// Alert descriptions that select this rule (`close_notify` is one).
    pub descriptions: Vec<AlertDescription>,
    /// What the server then does. `continue` closes without an answer, as no rule does.
    pub reaction: Reaction,
}

fn check_then_text(name: &str, reaction: &Reaction, problems: &mut Vec<String>) {
    if let Reaction::Alert {
        then_text: Some(t), ..
    } = reaction
        && !(1..=MAX_RESPONSE_LEN).contains(&t.len())
    {
        problems.push(format!(
            "{name}: then_text must be 1..={MAX_RESPONSE_LEN} bytes"
        ));
    }
}

/// Reactions to abnormal conditions during the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reactions {
    /// The first bytes are not a TLS record (for example an HTTP request on the TLS port).
    #[serde(default = "r_close")]
    pub not_tls: Reaction,
    /// An SSL 2.0-compatible ClientHello. `continue` reads it as a ClientHello (RFC 5246
    /// Appendix E.2) and negotiates TLS 1.2 or below from it.
    #[serde(default = "r_close")]
    pub sslv2_hello: Reaction,
    /// A ClientHello that does not parse, or has duplicate extensions.
    #[serde(default = "r_decode_error")]
    pub malformed_hello: Reaction,
    /// No common protocol version.
    #[serde(default = "r_protocol_version")]
    pub unsupported_version: Reaction,
    /// No common cipher suite.
    #[serde(default = "r_handshake_failure")]
    pub no_common_cipher: Reaction,
    /// No common key-exchange group.
    #[serde(default = "r_handshake_failure")]
    pub no_common_group: Reaction,
    /// No usable signature scheme.
    #[serde(default = "r_handshake_failure")]
    pub no_common_signature: Reaction,
    /// The client did not offer the null compression method.
    #[serde(default = "r_illegal_parameter")]
    pub no_null_compression: Reaction,
    /// `TLS_FALLBACK_SCSV` on a downgraded connection.
    #[serde(default = "r_inappropriate_fallback")]
    pub inappropriate_fallback: Reaction,
    /// A TLS 1.3 ClientHello without a mandatory extension.
    #[serde(default = "r_missing_extension")]
    pub missing_extension: Reaction,
    /// A message of the wrong type for the handshake state.
    #[serde(default = "r_unexpected_message")]
    pub unexpected_message: Reaction,
    /// A record with a bad header, an undecodable body, or a handshake message or record
    /// count over the limit.
    #[serde(default = "r_decode_error")]
    pub bad_record: Reaction,
    /// A record longer than `limits.max_record_len`, or plaintext longer than 2^14.
    #[serde(default = "r_record_overflow")]
    pub record_overflow: Reaction,
    /// A protected record that does not decrypt.
    #[serde(default = "r_bad_record_mac")]
    pub bad_record_mac: Reaction,
    /// An invalid key-exchange share or `ClientKeyExchange`.
    #[serde(default = "r_illegal_parameter")]
    pub bad_key_exchange: Reaction,
    /// A client `Finished` that does not verify.
    #[serde(default = "r_decrypt_error")]
    pub bad_finished: Reaction,
    /// With TLS 1.3 resumption: a `pre_shared_key` extension that is malformed or not the
    /// last one.
    #[serde(default = "r_illegal_parameter")]
    pub bad_psk: Reaction,
    /// The binder of one of our tickets does not verify.
    #[serde(default = "r_decrypt_error")]
    pub bad_psk_binder: Reaction,
    /// The negotiation selected something the engine does not implement (should not happen
    /// with a validated persona).
    #[serde(default = "r_internal_error")]
    pub unimplemented: Reaction,
    /// The handshake did not complete within `limits.handshake_timeout_ms`.
    #[serde(default = "r_close")]
    pub timeout: Reaction,
    /// A renegotiation ClientHello whose RFC 5746 `renegotiation_info` is missing, wrong, or
    /// present when the first handshake did not negotiate it, or that carries the SCSV.
    #[serde(default = "r_handshake_failure")]
    pub renegotiation_info_mismatch: Reaction,
    /// A ClientHello, in either framing, whose cipher suite list is empty. Unset:
    /// `malformed_hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_cipher_list: Option<Reaction>,
    /// A ClientHello of fewer than the two bytes of its version. Unset: `malformed_hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_hello: Option<Reaction>,
    /// First bytes that are no TLS record and begin with one of the rule's prefixes get that
    /// rule's reaction instead of `not_tls`; the first matching rule wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_tls_prefixed: Vec<PrefixedReaction>,
    /// The connection begins with a record header of protocol major version 3 whose content
    /// type TLS does not define. Unset: `not_tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_record_unknown_type: Option<Reaction>,
    /// A record of an undefined content type later, during the handshake or after it. Unset:
    /// `bad_record`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_record_type: Option<Reaction>,
    /// An alert record where the ClientHello is due, between its fragments included. Unset:
    /// read like any other alert (a warning is ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_before_hello: Option<Reaction>,
    /// A heartbeat record this server does not answer: during the handshake, and after it
    /// unless `post_handshake.heartbeat` is `respond`. `continue` ignores it. Unset: ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unanswered_heartbeat: Option<Reaction>,
    /// A first ClientHello without an extensions block, on the way to TLS 1.2 or below.
    /// Unset or `continue`: served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_without_extensions: Option<Reaction>,
    /// A first ClientHello with an empty extensions block, on the way to TLS 1.2 or below.
    /// Unset or `continue`: served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_empty_extensions_block: Option<Reaction>,
    /// TLS 1.3: a further compatibility `ChangeCipherSpec` before the client's Finished.
    /// `continue` accepts them, up to `limits.max_empty_records` in all (then
    /// `unexpected_message`). Unset: `unexpected_message`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_repeated_ccs: Option<Reaction>,
    /// TLS 1.3: a `ChangeCipherSpec` whose body is not `01`. Unset: `unexpected_message`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_bad_ccs: Option<Reaction>,
    /// TLS 1.3: a record without protection where protected ones are due. Unset: `bad_record`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_plaintext_record: Option<Reaction>,
    /// TLS 1.3: an unprotected alert where protected records are due during the handshake.
    /// `continue` reads it as an alert. Unset: `tls13_plaintext_record`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_plaintext_alert: Option<Reaction>,
    /// TLS 1.3: a handshake record without content. `continue` ignores it. Unset: ignored, up
    /// to `limits.max_empty_records` in a row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_empty_handshake_record: Option<Reaction>,
    /// TLS 1.3: a `user_canceled` alert. `continue` ignores it, counted as a warning
    /// (`limits.max_warning_alerts`). Unset: it ends the connection without an answer, as any
    /// alert of the peer does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_user_canceled: Option<Reaction>,
    /// A `Finished` whose `verify_data` has the wrong length. Unset: `bad_finished`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_length: Option<Reaction>,
    /// A hello offering SSL 3.0 and nothing newer (OpenSSL answers it with `handshake_failure`, other
    /// refused versions with `protocol_version`). Unset: `unsupported_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl3_hello: Option<Reaction>,
    /// A hello of a version below SSL 3.0 (`legacy_version` under `0x0300`, no
    /// `supported_versions`). Unset: `unsupported_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_ssl3_hello: Option<Reaction>,
    /// TLS 1.3: a `key_share` entry for a group the ClientHello does not list in
    /// `supported_groups`, whether or not another entry can be used (as OpenSSL 3.5 does, so
    /// that the GREASE probes of JARM fail). Unset or `continue`: such an entry is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted_key_share: Option<Reaction>,
    /// An alert of the client that ends the handshake, by its description; the first matching
    /// rule wins. No matching rule: the connection is closed without an answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_alert: Vec<PeerAlertReaction>,
    /// A `max_fragment_length` code outside RFC 6066's 1 to 4. Unset or `continue`: ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_max_fragment_length: Option<Reaction>,
    /// Decides by the first byte who reads a connection. Unset: the bytes are TLS when they
    /// begin with a record header or an SSL 2.0 hello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte: Option<FirstByteRule>,
    /// Plain requests by their method, after `not_tls_prefixed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_methods: Option<HttpMethodRules>,
    /// The same known extension twice. Unset: `malformed_hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_extension: Option<Reaction>,
    /// An extension type the engine does not read, sent twice. `continue` accepts it (OpenSSL
    /// only checks the types it knows). Unset: as `duplicate_extension`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_unknown_extension: Option<Reaction>,
    /// A ClientHello carrying one of `refused_extensions`. Unset or `continue`: ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_extension: Option<Reaction>,
    /// A `server_name` extension with no body in a ClientHello. Unset or `continue`: read as
    /// no name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_server_name: Option<Reaction>,
    /// A `status_request` that does not parse. Unset or `continue`: ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed_status_request: Option<Reaction>,
    /// `pre_shared_key` in a hello negotiating TLS 1.2 or below. Unset or `continue`:
    /// ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12_pre_shared_key: Option<Reaction>,
    /// A static-RSA `ClientKeyExchange` whose encrypted premaster secret is empty or longer
    /// than the modulus: its length alone shows it wrong, so refusing it tells nothing about
    /// decryption. Unset or `continue`: treated as one that does not decrypt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_premaster_length: Option<Reaction>,
    /// TLS 1.3: the ClientHello after a HelloRetryRequest carries `early_data`, or other than
    /// one key share (RFC 8446 §4.1.2). Unset or `continue`: accepted if the requested share
    /// is among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_hello_violation: Option<Reaction>,
    /// TLS 1.3: the ClientHello after a HelloRetryRequest no longer offers TLS 1.3 in
    /// `supported_versions`. Unset: `bad_key_exchange`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_hello_without_versions: Option<Reaction>,
    /// Bytes after the extensions block inside the ClientHello. Unset or `continue`: ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing_hello_bytes: Option<Reaction>,
    /// An empty `supported_groups` or `signature_algorithms` list. Unset or `continue`: read as
    /// no list at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_extension_list: Option<Reaction>,
    /// A `server_name` list whose entry is no host name, or has two entries. Unset or
    /// `continue`: the first host name counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name_list: Option<Reaction>,
    /// A host name with a NUL byte, or longer than 255 bytes. Unset or `continue`: served as
    /// an unknown name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name_value: Option<Reaction>,
    /// A handshake message header declaring more than `limits.max_handshake_message`. Unset:
    /// `bad_record`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversized_message: Option<Reaction>,
    /// An alert record that is not two bytes long, the empty one included. Unset:
    /// `bad_record` (an empty one is skipped like any empty record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed_alert: Option<Reaction>,
    /// An alert whose level is neither 1 nor 2. Unset: read as a fatal alert of the peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_alert_level: Option<Reaction>,
    /// TLS ≤ 1.2: a record whose version differs from the negotiated one, once the server has
    /// chosen it. Unset or `continue`: accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_version_change: Option<Reaction>,
    /// The same for a protected record after a TLS ≤ 1.2 handshake. Unset or `continue`: the
    /// version is not compared, and the record is opened with the one its header names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub established_record_version: Option<Reaction>,
    /// TLS ≤ 1.2: a warning-level `no_renegotiation` alert after the handshake when no
    /// renegotiation was asked for. Unset or `continue`: ignored, as other warnings are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_no_renegotiation: Option<Reaction>,
}

impl Reactions {
    /// The reaction to a `Finished` that does not verify, whose `verify_data` is `sent` bytes
    /// long where `due` were due.
    pub(crate) fn for_finished(&self, sent: usize, due: usize) -> &Reaction {
        self.finished_length
            .as_ref()
            .filter(|_| sent != due)
            .unwrap_or(&self.bad_finished)
    }
}

impl Default for Reactions {
    fn default() -> Self {
        Self {
            not_tls: r_close(),
            sslv2_hello: r_close(),
            malformed_hello: r_decode_error(),
            unsupported_version: r_protocol_version(),
            no_common_cipher: r_handshake_failure(),
            no_common_group: r_handshake_failure(),
            no_common_signature: r_handshake_failure(),
            no_null_compression: r_illegal_parameter(),
            inappropriate_fallback: r_inappropriate_fallback(),
            missing_extension: r_missing_extension(),
            unexpected_message: r_unexpected_message(),
            bad_record: r_decode_error(),
            record_overflow: r_record_overflow(),
            bad_record_mac: r_bad_record_mac(),
            bad_key_exchange: r_illegal_parameter(),
            bad_finished: r_decrypt_error(),
            bad_psk: r_illegal_parameter(),
            bad_psk_binder: r_decrypt_error(),
            unimplemented: r_internal_error(),
            timeout: r_close(),
            renegotiation_info_mismatch: r_handshake_failure(),
            empty_cipher_list: None,
            short_hello: None,
            not_tls_prefixed: Vec::new(),
            first_record_unknown_type: None,
            unknown_record_type: None,
            alert_before_hello: None,
            unanswered_heartbeat: None,
            hello_without_extensions: None,
            hello_empty_extensions_block: None,
            tls13_repeated_ccs: None,
            tls13_bad_ccs: None,
            tls13_plaintext_record: None,
            tls13_plaintext_alert: None,
            tls13_empty_handshake_record: None,
            tls13_user_canceled: None,
            finished_length: None,
            unlisted_key_share: None,
            peer_alert: Vec::new(),
            ssl3_hello: None,
            pre_ssl3_hello: None,
            invalid_max_fragment_length: None,
            first_byte: None,
            http_methods: None,
            duplicate_extension: None,
            duplicate_unknown_extension: None,
            refused_extension: None,
            empty_server_name: None,
            malformed_status_request: None,
            tls12_pre_shared_key: None,
            rsa_premaster_length: None,
            second_hello_violation: None,
            second_hello_without_versions: None,
            trailing_hello_bytes: None,
            empty_extension_list: None,
            server_name_list: None,
            server_name_value: None,
            oversized_message: None,
            malformed_alert: None,
            unknown_alert_level: None,
            record_version_change: None,
            established_record_version: None,
            warning_no_renegotiation: None,
        }
    }
}

fn r_close() -> Reaction {
    Reaction::Close
}
fn r_decode_error() -> Reaction {
    Reaction::alert(50)
}
fn r_record_overflow() -> Reaction {
    Reaction::alert(22)
}
fn r_protocol_version() -> Reaction {
    Reaction::alert(70)
}
fn r_handshake_failure() -> Reaction {
    Reaction::alert(40)
}
fn r_illegal_parameter() -> Reaction {
    Reaction::alert(47)
}
fn r_inappropriate_fallback() -> Reaction {
    Reaction::alert(86)
}
fn r_missing_extension() -> Reaction {
    Reaction::alert(109)
}
fn r_unexpected_message() -> Reaction {
    Reaction::alert(10)
}
fn r_bad_record_mac() -> Reaction {
    Reaction::alert(20)
}
fn r_decrypt_error() -> Reaction {
    Reaction::alert(51)
}
fn r_internal_error() -> Reaction {
    Reaction::alert(80)
}

/// Resource limits. Hostile input never makes the engine exceed these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// The whole handshake must complete within this time.
    #[serde(default = "d_handshake_timeout")]
    pub handshake_timeout_ms: u64,
    /// Longest silence before the client's first byte, within `handshake_timeout_ms`. Unset:
    /// `handshake_idle_timeout_ms`, if that is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_timeout_ms: Option<u64>,
    /// Longest silence between two arrivals of the client's handshake bytes, within
    /// `handshake_timeout_ms`: what a server has whose timeout restarts with every read.
    /// Unset: no bound of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_idle_timeout_ms: Option<u64>,
    /// Largest record body accepted (ciphertext), at most 18432.
    #[serde(default = "d_max_record")]
    pub max_record_len: u16,
    /// Largest handshake message accepted.
    #[serde(default = "d_max_hs")]
    pub max_handshake_message: u32,
    /// Records accepted before the handshake completes.
    #[serde(default = "d_max_records")]
    pub max_handshake_records: u32,
    /// Consecutive empty records accepted.
    #[serde(default = "d_small")]
    pub max_empty_records: u32,
    /// Warning alerts accepted over a connection.
    #[serde(default = "d_small")]
    pub max_warning_alerts: u32,
    /// Client bytes kept for [`crate::TlsError`] and telemetry.
    #[serde(default = "d_captured")]
    pub max_captured_bytes: u32,
    /// Undecryptable bytes skipped when the client sends rejected 0-RTT data.
    #[serde(default = "d_early")]
    pub max_early_data: u32,
    /// Upper bound applied to every `hang` and `linger_ms`.
    #[serde(default = "d_max_hang")]
    pub max_hang_ms: u64,
    /// Client-initiated renegotiations performed on one connection; later ones are refused
    /// (`post_handshake.renegotiation`).
    #[serde(default = "d_max_renegotiations")]
    pub max_renegotiations: u32,
    /// Bytes of post-handshake replies (renegotiation flights, `KeyUpdate`, heartbeat,
    /// alerts) that may wait for the transport. Above it the connection is not read until the
    /// peer has taken them.
    #[serde(default = "d_queued")]
    pub max_queued_output: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout_ms: d_handshake_timeout(),
            first_byte_timeout_ms: None,
            handshake_idle_timeout_ms: None,
            max_record_len: d_max_record(),
            max_handshake_message: d_max_hs(),
            max_handshake_records: d_max_records(),
            max_empty_records: d_small(),
            max_warning_alerts: d_small(),
            max_captured_bytes: d_captured(),
            max_early_data: d_early(),
            max_hang_ms: d_max_hang(),
            max_renegotiations: d_max_renegotiations(),
            max_queued_output: d_queued(),
        }
    }
}

fn d_handshake_timeout() -> u64 {
    15_000
}
fn d_max_record() -> u16 {
    18_432
}
fn d_max_hs() -> u32 {
    65_536
}
fn d_max_records() -> u32 {
    512
}
fn d_small() -> u32 {
    32
}
fn d_captured() -> u32 {
    65_536
}
fn d_early() -> u32 {
    65_536
}
fn d_max_hang() -> u64 {
    120_000
}
fn d_max_renegotiations() -> u32 {
    16
}
fn d_queued() -> u32 {
    65_536
}

/// A persona that cannot be served as written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid TLS persona {persona:?}: {problems:?}")]
pub struct PersonaError {
    /// Name of the persona.
    pub persona: String,
    /// Every problem found.
    pub problems: Vec<String>,
}

/// Something the persona asks for that the engine will skip (reported, not fatal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersonaWarning {
    /// A version the engine cannot negotiate (skipped).
    UnimplementedVersion {
        /// The version.
        version: ProtocolVersion,
    },
    /// A cipher suite the engine does not implement (skipped at selection).
    UnimplementedCipherSuite {
        /// The suite.
        suite: CipherSuite,
    },
    /// A key-exchange group the engine does not implement (skipped).
    UnimplementedGroup {
        /// The group.
        group: NamedGroup,
    },
    /// A signature scheme the engine does not implement (skipped).
    UnimplementedSignatureScheme {
        /// The scheme.
        scheme: SignatureScheme,
    },
}

/// Most types `recognised_extensions` or `refused_extensions` can list.
const MAX_EXTENSION_TYPES: usize = 256;

/// Most entries of `dhe.anonymous`: one per cipher strength is at most this many.
const MAX_ANONYMOUS_DH: usize = 8;

const UNIMPLEMENTED_EXTENSIONS: &[u16] = &[
    ext::EARLY_DATA,
    ext::PRE_SHARED_KEY,
    13172, // next_protocol_negotiation
];

const IMPLEMENTED_SCHEMES: &[u16] = &[
    0x0201, 0x0203, 0x0301, 0x0303, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, 0x0804, 0x0805,
    0x0806,
];

impl TlsPersona {
    /// Checks that the engine can serve this persona exactly. Errors are configurations that
    /// would put bytes on the wire the persona did not ask for; warnings list entries the
    /// engine will skip during negotiation (they are refused as if absent).
    pub fn validate(&self) -> Result<Vec<PersonaWarning>, PersonaError> {
        let mut problems = Vec::new();
        let mut warnings = Vec::new();
        let implemented_versions = suites::implemented_versions();
        if self.versions.is_empty() {
            problems.push("no protocol version".to_owned());
        }
        for v in &self.versions {
            if !implemented_versions.contains(v) {
                warnings.push(PersonaWarning::UnimplementedVersion { version: *v });
            }
        }
        let tls13 = self.versions.contains(&ProtocolVersion::TLS13);
        let below13 = self
            .versions
            .iter()
            .any(|v| implemented_versions.contains(v) && *v != ProtocolVersion::TLS13);
        let mut has13 = false;
        let mut has12 = false;
        for s in &self.cipher_suites {
            match suites::lookup(s.0) {
                Some(info) if info.min_version == 0x0304 => has13 = true,
                // A DHE suite without parameters is skipped at selection, like an
                // unimplemented one.
                Some(info) if info.kx == suites::Kx::Dhe && self.dhe.is_none() => {
                    warnings.push(PersonaWarning::UnimplementedCipherSuite { suite: *s });
                }
                Some(_) => has12 = true,
                None => warnings.push(PersonaWarning::UnimplementedCipherSuite { suite: *s }),
            }
        }
        if let Some(dhe) = &self.dhe {
            if let Err(e) = dhe.params.resolve() {
                problems.push(format!("dhe.params: {e}"));
            }
            if dhe.anonymous.len() > MAX_ANONYMOUS_DH {
                problems.push(format!(
                    "dhe.anonymous: more than {MAX_ANONYMOUS_DH} entries"
                ));
            }
            for (i, a) in dhe.anonymous.iter().enumerate() {
                if let Err(e) = a.params.resolve() {
                    problems.push(format!("dhe.anonymous[{i}].params: {e}"));
                }
            }
            if dhe.exponent_bits != 0 && !(160..=8192).contains(&dhe.exponent_bits) {
                problems.push("dhe.exponent_bits must be 0 or within 160..=8192".to_owned());
            }
        }
        if self.recognised_extensions.len() > MAX_EXTENSION_TYPES
            || self.refused_extensions.len() > MAX_EXTENSION_TYPES
        {
            problems.push(format!(
                "recognised_extensions, refused_extensions: at most {MAX_EXTENSION_TYPES} types"
            ));
        }
        if !self.refused_extensions.is_empty() && self.reactions.refused_extension.is_none() {
            problems.push("refused_extensions needs reactions.refused_extension".to_owned());
        }
        if tls13 && !has13 {
            problems.push("TLS 1.3 enabled without an implemented TLS 1.3 cipher suite".to_owned());
        }
        if below13 && !has12 {
            problems.push("TLS ≤ 1.2 enabled without an implemented TLS ≤ 1.2 suite".to_owned());
        }
        for g in &self.groups {
            if !kx::is_implemented(g.0) {
                warnings.push(PersonaWarning::UnimplementedGroup { group: *g });
            }
        }
        for s in &self.signature_schemes {
            if !IMPLEMENTED_SCHEMES.contains(&s.0) {
                warnings.push(PersonaWarning::UnimplementedSignatureScheme { scheme: *s });
            }
        }
        let resumption_list: &[ExtensionRule] = self
            .server_hello
            .tls12_resumption_extensions
            .as_deref()
            .unwrap_or(&[]);
        let lists: [(&str, &[ExtensionRule]); 6] = [
            (
                "server_hello.tls12_extensions",
                &self.server_hello.tls12_extensions,
            ),
            ("server_hello.tls12_resumption_extensions", resumption_list),
            (
                "server_hello.tls13_extensions",
                &self.server_hello.tls13_extensions,
            ),
            ("hello_retry.extensions", &self.hello_retry.extensions),
            ("encrypted_extensions", &self.encrypted_extensions),
            (
                "encrypted_extensions_resumption",
                self.encrypted_extensions_resumption
                    .as_deref()
                    .unwrap_or(&[]),
            ),
        ];
        for (name, list) in lists {
            let mut seen = Vec::new();
            for rule in list {
                if seen.contains(&rule.ext_type.0) {
                    problems.push(format!("{name}: duplicate extension {}", rule.ext_type));
                }
                seen.push(rule.ext_type.0);
                // Written by the engine when it accepts a PSK; the list gives its place.
                let selected_psk = rule.ext_type.0 == ext::PRE_SHARED_KEY
                    && name == "server_hello.tls13_extensions"
                    && self.sessions.tls13_psk_resumption;
                if UNIMPLEMENTED_EXTENSIONS.contains(&rule.ext_type.0) && !selected_psk {
                    problems.push(format!(
                        "{name}: extension {} is not implemented by this engine",
                        rule.ext_type
                    ));
                }
                if rule.ext_type.0 == ext::ENCRYPT_THEN_MAC {
                    // A TLS 1.0–1.2 ServerHello extension, and always empty (RFC 7366 §2).
                    if !name.starts_with("server_hello.tls12_") {
                        problems.push(format!(
                            "{name}: encrypt_then_mac belongs in the TLS ≤ 1.2 ServerHello"
                        ));
                    }
                    if rule.data.as_ref().is_some_and(|d| !d.is_empty()) {
                        problems.push(format!("{name}: encrypt_then_mac has no data"));
                    }
                }
                if rule.ext_type.0 == ext::RECORD_SIZE_LIMIT
                    && rule.data.as_ref().is_some_and(|d| d.len() != 2)
                {
                    problems.push(format!("{name}: record_size_limit data must be two bytes"));
                }
            }
        }
        if tls13 {
            let sh: Vec<u16> = self
                .server_hello
                .tls13_extensions
                .iter()
                .map(|r| r.ext_type.0)
                .collect();
            for needed in [ext::SUPPORTED_VERSIONS, ext::KEY_SHARE] {
                if !sh.contains(&needed) {
                    problems.push(format!(
                        "server_hello.tls13_extensions lacks mandatory {}",
                        ExtensionType(needed)
                    ));
                }
            }
            let hrr: Vec<u16> = self
                .hello_retry
                .extensions
                .iter()
                .map(|r| r.ext_type.0)
                .collect();
            if self.hello_retry.enabled {
                for needed in [ext::SUPPORTED_VERSIONS, ext::KEY_SHARE] {
                    if !hrr.contains(&needed) {
                        problems.push(format!(
                            "hello_retry.extensions lacks mandatory {}",
                            ExtensionType(needed)
                        ));
                    }
                }
                let cookie_always = self
                    .hello_retry
                    .extensions
                    .iter()
                    .any(|r| r.ext_type.0 == ext::COOKIE && r.when == When::Always);
                if self.hello_retry.cookie_len > 0 && !cookie_always {
                    problems.push(
                        "hello_retry.cookie_len set but cookie not listed with when: always"
                            .to_owned(),
                    );
                }
            }
        }
        for (name, v) in [
            ("records.max_fragment", self.records.max_fragment),
            (
                "records.handshake_fragment",
                self.records.handshake_fragment,
            ),
        ] {
            if !(64..=16384).contains(&v) {
                problems.push(format!("{name} must be within 64..=16384"));
            }
        }
        for (name, v) in [
            (
                "limits.first_byte_timeout_ms",
                self.limits.first_byte_timeout_ms,
            ),
            (
                "limits.handshake_idle_timeout_ms",
                self.limits.handshake_idle_timeout_ms,
            ),
        ] {
            if v == Some(0) {
                problems.push(format!("{name} must be positive when set"));
            }
        }
        if self.limits.max_record_len < 64 || self.limits.max_record_len > 18_432 {
            problems.push("limits.max_record_len must be within 64..=18432".to_owned());
        }
        if self.limits.max_handshake_message < 1024 || self.limits.max_handshake_message > 1 << 24 {
            problems.push("limits.max_handshake_message must be within 1024..=16 MiB".to_owned());
        }
        if let SessionIdRule::Random { length } = self.server_hello.session_id
            && !(1..=32).contains(&length)
        {
            problems.push("server_hello.session_id length must be within 1..=32".to_owned());
        }
        if let Some(SessionIdRule::Random { length }) = self.server_hello.session_id_with_ticket
            && !(1..=32).contains(&length)
        {
            problems.push("server_hello.session_id_with_ticket length must be 1..=32".to_owned());
        }
        if tls13 && self.sessions.tls13_psk_resumption {
            let listed = self
                .server_hello
                .tls13_extensions
                .iter()
                .any(|r| r.ext_type.0 == ext::PRE_SHARED_KEY);
            if !listed {
                problems.push(
                    "sessions.tls13_psk_resumption needs pre_shared_key in \
                     server_hello.tls13_extensions"
                        .to_owned(),
                );
            }
            // The nonce is all that sets the PSKs of one connection's tickets apart.
            let most = self
                .sessions
                .tls13_ticket_count_on_resumption
                .unwrap_or(0)
                .max(self.sessions.tls13_ticket_count);
            if self.sessions.tls13_ticket_nonce_len == 0 && most > 1 {
                problems.push(
                    "sessions.tls13_ticket_nonce_len must be positive when a handshake issues \
                     more than one resumable ticket"
                        .to_owned(),
                );
            }
            // The ticket is the name of a stored session: it must not be guessable.
            if self.sessions.ticket_len < 16 {
                problems.push(
                    "sessions.ticket_len must be at least 16 for TLS 1.3 resumption".to_owned(),
                );
            }
        }
        if self.sessions.ticket_len == 0
            && (self.sessions.tls12_tickets || self.sessions.tls13_ticket_count > 0)
        {
            problems
                .push("sessions.ticket_len must be positive when tickets are issued".to_owned());
        }
        self.check_tickets(&mut problems);
        self.check_reactions(&mut problems);
        self.check_group_tuples(&mut problems);
        if let Some(fallback) = &self.alpn.fallback {
            if fallback.is_empty() || fallback.len() > 255 {
                problems.push("alpn.fallback must be 1..=255 bytes".into());
            }
            if self.alpn.protocols.is_empty() {
                problems.push("alpn.fallback needs alpn.protocols".into());
            }
            if self.alpn.on_no_overlap != Reaction::Continue {
                problems.push("alpn.fallback needs alpn.on_no_overlap to be continue".into());
            }
        }
        for p in &self.alpn.protocols {
            if p.is_empty() || p.len() > 255 {
                problems.push(format!("alpn protocol {p:?} must be 1..=255 bytes"));
            }
        }
        if problems.is_empty() {
            Ok(warnings)
        } else {
            Err(PersonaError {
                persona: self.name.clone(),
                problems,
            })
        }
    }

    fn check_tickets(&self, problems: &mut Vec<String>) {
        let rules = &self.sessions;
        let tls12_len = rules.tls12_ticket_len.unwrap_or(rules.ticket_len);
        if let Some(len) = rules.tls12_ticket_len {
            if len == 0 && rules.tls12_tickets {
                problems.push(
                    "sessions.tls12_ticket_len must be positive when tickets are issued".to_owned(),
                );
            }
            // The ticket is the name of a stored session: it must not be guessable.
            if len < 16 && rules.tls12_ticket_resumption {
                problems.push(
                    "sessions.tls12_ticket_len must be at least 16 for ticket resumption"
                        .to_owned(),
                );
            }
        }
        if rules.ticket_key_name_len > 0 {
            let needed = u16::from(rules.ticket_key_name_len).saturating_add(16);
            if rules.ticket_key_name_len > 32 {
                problems.push("sessions.ticket_key_name_len must be at most 32".to_owned());
            }
            if (rules.tls12_tickets && tls12_len < needed)
                || (rules.tls13_ticket_count > 0 && rules.ticket_len < needed)
            {
                problems.push(
                    "sessions.ticket_key_name_len must leave 16 random bytes in every ticket"
                        .to_owned(),
                );
            }
        }
    }

    fn check_group_tuples(&self, problems: &mut Vec<String>) {
        let mut seen = Vec::new();
        for tuple in &self.group_tuples {
            if tuple.is_empty() {
                problems.push("group_tuples: an empty tuple".to_owned());
            }
            for g in tuple {
                if !self.groups.contains(g) {
                    problems.push(format!("group_tuples: {g} is not in groups"));
                }
                if seen.contains(g) {
                    problems.push(format!("group_tuples: {g} appears twice"));
                }
                seen.push(*g);
            }
        }
    }

    fn check_reactions(&self, problems: &mut Vec<String>) {
        let r = &self.reactions;
        // Where `respond` may stand: no alert of the server's own is due there.
        let mut before_hello: Vec<(&str, &Reaction)> = vec![
            ("reactions.not_tls", &r.not_tls),
            ("reactions.sslv2_hello", &r.sslv2_hello),
            ("reactions.timeout", &r.timeout),
        ];
        for rule in &r.peer_alert {
            before_hello.push(("reactions.peer_alert", &rule.reaction));
            if rule.descriptions.is_empty() {
                problems.push("reactions.peer_alert: a rule names no alert".to_owned());
            }
        }
        before_hello.extend(
            [
                (
                    "reactions.first_record_unknown_type",
                    &r.first_record_unknown_type,
                ),
                ("reactions.alert_before_hello", &r.alert_before_hello),
            ]
            .into_iter()
            .filter_map(|(n, r)| Some((n, r.as_ref()?))),
        );
        for rule in &r.not_tls_prefixed {
            before_hello.push(("reactions.not_tls_prefixed", &rule.reaction));
            if rule.prefixes.is_empty()
                || rule
                    .prefixes
                    .iter()
                    .any(|p| p.is_empty() || p.len() > MAX_PREFIX_LEN)
            {
                problems.push(format!(
                    "reactions.not_tls_prefixed: prefixes must be 1..={MAX_PREFIX_LEN} bytes"
                ));
            }
        }
        if let Some(rule) = &r.first_byte {
            before_hello.push(("reactions.first_byte.not_a_record", &rule.not_a_record));
            before_hello.extend(
                rule.high_bit
                    .as_ref()
                    .map(|r| ("reactions.first_byte.high_bit", r)),
            );
            if rule.tls.is_empty() {
                problems.push("reactions.first_byte: no byte is read as TLS".to_owned());
            }
        }
        if let Some(methods) = &r.http_methods {
            before_hello.extend(
                methods
                    .any
                    .as_ref()
                    .map(|r| ("reactions.http_methods.any", r)),
            );
            for rule in &methods.named {
                before_hello.push(("reactions.http_methods.named", &rule.reaction));
                let method = |m: &String| {
                    (1..=MAX_METHOD_LEN).contains(&m.len())
                        && m.bytes()
                            .all(|b| b.is_ascii_uppercase() || b == b'_' || b == b'-')
                };
                if rule.methods.is_empty() || !rule.methods.iter().all(method) {
                    problems.push(
                        "reactions.http_methods.named: methods must be upper-case names".to_owned(),
                    );
                }
            }
            for rule in &methods.prefixed {
                before_hello.push(("reactions.http_methods.prefixed", &rule.reaction));
                if rule.prefixes.is_empty()
                    || rule
                        .prefixes
                        .iter()
                        .any(|p| p.is_empty() || p.len() > MAX_PREFIX_LEN)
                {
                    problems.push(format!(
                        "reactions.http_methods.prefixed: prefixes must be 1..={MAX_PREFIX_LEN} bytes"
                    ));
                }
            }
        }
        for (name, reaction) in &before_hello {
            check_then_text(name, reaction, problems);
            if let Reaction::Respond { data, text, .. } = reaction {
                let len = match (data, text) {
                    (Some(d), None) => d.len(),
                    (None, Some(t)) => t.len(),
                    _ => {
                        problems.push(format!("{name}: respond needs one of data and text"));
                        continue;
                    }
                };
                if !(1..=MAX_RESPONSE_LEN).contains(&len) {
                    problems.push(format!(
                        "{name}: a response must be 1..={MAX_RESPONSE_LEN} bytes"
                    ));
                }
            }
        }
        let mut later: Vec<(&str, &Reaction)> = vec![
            ("reactions.malformed_hello", &r.malformed_hello),
            ("reactions.unsupported_version", &r.unsupported_version),
            ("reactions.no_common_cipher", &r.no_common_cipher),
            ("reactions.no_common_group", &r.no_common_group),
            ("reactions.no_common_signature", &r.no_common_signature),
            ("reactions.no_null_compression", &r.no_null_compression),
            (
                "reactions.inappropriate_fallback",
                &r.inappropriate_fallback,
            ),
            ("reactions.missing_extension", &r.missing_extension),
            ("reactions.unexpected_message", &r.unexpected_message),
            ("reactions.bad_record", &r.bad_record),
            ("reactions.record_overflow", &r.record_overflow),
            ("reactions.bad_record_mac", &r.bad_record_mac),
            ("reactions.bad_key_exchange", &r.bad_key_exchange),
            ("reactions.bad_finished", &r.bad_finished),
            ("reactions.bad_psk", &r.bad_psk),
            ("reactions.bad_psk_binder", &r.bad_psk_binder),
            ("reactions.unimplemented", &r.unimplemented),
            (
                "reactions.renegotiation_info_mismatch",
                &r.renegotiation_info_mismatch,
            ),
            ("alpn.on_no_overlap", &self.alpn.on_no_overlap),
            ("sni.on_unknown", &self.sni.on_unknown),
            ("sessions.ems_mismatch", &self.sessions.ems_mismatch),
            (
                "post_handshake.renegotiation",
                &self.post_handshake.renegotiation,
            ),
        ];
        later.extend(
            [
                ("reactions.unknown_record_type", &r.unknown_record_type),
                ("reactions.unanswered_heartbeat", &r.unanswered_heartbeat),
                ("reactions.refused_extension", &r.refused_extension),
                (
                    "reactions.malformed_status_request",
                    &r.malformed_status_request,
                ),
                ("reactions.tls12_pre_shared_key", &r.tls12_pre_shared_key),
                ("reactions.empty_server_name", &r.empty_server_name),
                ("reactions.rsa_premaster_length", &r.rsa_premaster_length),
                (
                    "reactions.second_hello_violation",
                    &r.second_hello_violation,
                ),
                (
                    "reactions.second_hello_without_versions",
                    &r.second_hello_without_versions,
                ),
                (
                    "reactions.hello_without_extensions",
                    &r.hello_without_extensions,
                ),
                (
                    "reactions.hello_empty_extensions_block",
                    &r.hello_empty_extensions_block,
                ),
                ("reactions.tls13_repeated_ccs", &r.tls13_repeated_ccs),
                ("reactions.tls13_bad_ccs", &r.tls13_bad_ccs),
                (
                    "reactions.tls13_plaintext_record",
                    &r.tls13_plaintext_record,
                ),
                ("reactions.tls13_plaintext_alert", &r.tls13_plaintext_alert),
                (
                    "reactions.tls13_empty_handshake_record",
                    &r.tls13_empty_handshake_record,
                ),
                ("reactions.tls13_user_canceled", &r.tls13_user_canceled),
                ("reactions.finished_length", &r.finished_length),
                ("reactions.short_hello", &r.short_hello),
                ("reactions.empty_cipher_list", &r.empty_cipher_list),
                ("reactions.unlisted_key_share", &r.unlisted_key_share),
                ("reactions.ssl3_hello", &r.ssl3_hello),
                ("reactions.pre_ssl3_hello", &r.pre_ssl3_hello),
                (
                    "reactions.invalid_max_fragment_length",
                    &r.invalid_max_fragment_length,
                ),
                ("reactions.duplicate_extension", &r.duplicate_extension),
                (
                    "reactions.duplicate_unknown_extension",
                    &r.duplicate_unknown_extension,
                ),
                ("reactions.trailing_hello_bytes", &r.trailing_hello_bytes),
                ("reactions.empty_extension_list", &r.empty_extension_list),
                ("reactions.server_name_list", &r.server_name_list),
                ("reactions.server_name_value", &r.server_name_value),
                ("reactions.oversized_message", &r.oversized_message),
                ("reactions.malformed_alert", &r.malformed_alert),
                ("reactions.unknown_alert_level", &r.unknown_alert_level),
                ("reactions.record_version_change", &r.record_version_change),
                (
                    "reactions.established_record_version",
                    &r.established_record_version,
                ),
                (
                    "reactions.warning_no_renegotiation",
                    &r.warning_no_renegotiation,
                ),
            ]
            .into_iter()
            .filter_map(|(n, r)| Some((n, r.as_ref()?))),
        );
        for (name, reaction) in later {
            check_then_text(name, reaction, problems);
            if matches!(reaction, Reaction::Respond { .. }) {
                problems.push(format!(
                    "{name}: respond writes outside TLS records and is only for conditions met \
                     before the ClientHello"
                ));
            }
        }
    }

    /// A persona with every list empty except what the caller fills in. Test helper and a
    /// starting point for the profile compiler; not a model of any product.
    pub fn minimal(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: String::new(),
            versions: Vec::new(),
            cipher_suites: Vec::new(),
            cipher_preference: Preference::Server,
            tls13_without_common_suite: Tls13WithoutSuite::default(),
            groups: Vec::new(),
            group_preference: Preference::Server,
            group_tuples: Vec::new(),
            equal_group_preference: None,
            tls12_certificate_needs_signature: false,
            omit_supported_groups_if_preferred: false,
            signature_schemes: Vec::new(),
            signature_preference: Preference::Server,
            tls12_missing_signature_algorithms: MissingSignatureAlgorithms::default(),
            tls12_missing_supported_groups: MissingSupportedGroups::default(),
            tls12_unoffered_ecdsa_curve: UnofferedCurve::default(),
            dhe: None,
            recognised_extensions: default_recognised_extensions(),
            refused_extensions: Vec::new(),
            server_hello: ServerHelloRules::default(),
            encrypted_extensions: Vec::new(),
            encrypted_extensions_resumption: None,
            hello_retry: HelloRetryRules::default(),
            alpn: AlpnRules::default(),
            sni: SniRules::default(),
            sessions: SessionRules::default(),
            records: RecordRules::default(),
            downgrade: DowngradeRules::default(),
            post_handshake: PostHandshakeRules::default(),
            reactions: Reactions::default(),
            limits: Limits::default(),
        }
    }

    /// Highest implemented version the persona accepts.
    pub(crate) fn max_version(&self) -> Option<u16> {
        self.versions
            .iter()
            .map(|v| v.0)
            .filter(|v| (0x0301..=0x0304).contains(v))
            .max()
    }

    pub(crate) fn accepts_version(&self, v: u16) -> bool {
        (0x0301..=0x0304).contains(&v) && self.versions.iter().any(|p| p.0 == v)
    }
}
