//! [`LdapPersona`]: everything an LDAP client could fingerprint, as data (rule R1).
//!
//! The root entry exactly as captured (attribute order, values, dynamic slots); advertised
//! controls, extended operations and SASL mechanisms and how each behaves; result codes and
//! diagnostic texts for every outcome, including the bind-failure table that maps the
//! [`rsh_base::AuthPolicy`] verdict and the directory account state to distinct messages;
//! anonymous and per-identity access; limits; paging and cookie format; reactions to
//! malformed input; transport security requirements; StartTLS; timeouts; referrals; pacing;
//! write handling; matching; the connectionless root query.
//!
//! [`LdapPersona::validate`] rejects anything incomplete or out of bounds, so the engine never
//! falls back to an invented default.

use std::collections::BTreeMap;

use indexmap::IndexMap;
use rsh_base::Mechanism;
use serde::{Deserialize, Serialize};

use crate::ber::{DecodeLimits, Tolerance};
use crate::eval::MatchingPolicy;
use crate::filter::Filter;
use crate::msg::EncodingStyle;
use crate::values::ValueSpec;

/// Every outcome the engine can produce. Each must have a [`ResultSpec`] in
/// [`LdapPersona::results`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A search (or root-entry read) that completed.
    Success,
    CompareTrue,
    CompareFalse,
    BindSuccess,
    /// The bind name matched no account.
    BindNoSuchUser,
    /// The account exists and the password is wrong.
    BindWrongPassword,
    BindAccountDisabled,
    BindAccountExpired,
    BindPasswordExpired,
    BindLockedOut,
    BindMustChangePassword,
    /// Logon hours, workstation or similar restrictions.
    BindRestricted,
    /// Anonymous bind (empty name and password) when refused.
    BindAnonymousRefused,
    /// Name with empty password, when refused.
    BindUnauthenticatedRefused,
    BindVersionUnsupported,
    /// Unknown SASL mechanism or authentication choice.
    BindMethodUnsupported,
    /// Intermediate SASL leg.
    BindSaslInProgress,
    /// A token exchange that failed (malformed token, too many legs).
    BindSaslFailed,
    /// The bind name looks like a DN but does not parse.
    BindInvalidDn,
    /// An operation the current identity may not perform (typically before bind).
    AnonymousDenied,
    InsufficientAccess,
    NoSuchObject,
    InvalidDnSyntax,
    /// A search whose base is outside every naming context, when no referral is sent.
    OutsideNamingContexts,
    /// A search whose base is outside every naming context, answered with a referral.
    Referral,
    /// Empty base with a scope other than base.
    RootDseNonBase,
    SizeLimitExceeded,
    TimeLimitExceeded,
    AdminLimitExceeded,
    UnavailableCriticalExtension,
    ProtocolError,
    /// Compare on an attribute the entry does not have.
    NoSuchAttribute,
    /// Compare on an attribute the schema does not know.
    UndefinedAttribute,
    PagingInvalidCookie,
    UnwillingToPerform,
    WriteRefused,
    WriteAccepted,
    EntryAlreadyExists,
    NotAllowedOnNonLeaf,
    /// The per-principal overlay is full.
    OverlayFull,
    ExtendedUnsupported,
    /// Generic success of an extended operation (who am I).
    ExtendedSuccess,
    StartTlsSuccess,
    StartTlsUnavailable,
    StartTlsAlreadyActive,
    PasswordModifyAccepted,
    PasswordModifyRefused,
    /// Unsolicited notice of disconnection.
    NoticeOfDisconnection,
    /// Too many operations or connection-level limit.
    Busy,
    /// Idle timeout notice.
    IdleTimeout,
    /// Traffic protected by a SASL security layer the decoy cannot provide.
    SaslLayerRefused,
    StrongerAuthRequired,
    ConfidentialityRequired,
    // ---------------------------------------------------------------------------------------
    // Optional outcomes: a persona may give them a result; when it does not, the outcome
    // answers like its [`Outcome::fallback`] (so personas written before they existed keep
    // their behaviour).
    // ---------------------------------------------------------------------------------------
    /// A bind with one of `bind.historical_versions` (falls back to `bind_version_unsupported`).
    BindVersionHistorical,
    /// A context-tagged authentication choice the persona does not declare (falls back to
    /// `bind_method_unsupported`).
    BindAuthChoiceUnsupported,
    /// A SASL bind with an empty mechanism name (falls back to `bind_method_unsupported`).
    BindSaslMechanismMissing,
    /// An add outside every naming context when `writes.checks_before_refusal` (falls back
    /// to `no_such_object`).
    WriteOutsideNamingContexts,
    /// Refused add / delete / modify / modify-DN (fall back to `write_refused`).
    AddRefused,
    DeleteRefused,
    ModifyRefused,
    ModifyDnRefused,
    /// A paged-results control value that does not decode (falls back to `protocol_error`).
    PagingBadValue,
    /// Invalid deref, negative size or time limit (fall back to `search.bad_scope`).
    SearchBadDeref,
    SearchBadSizeLimit,
    SearchBadTimeLimit,
    /// A request value sent to an extended operation that takes none, or missing where one
    /// is required (fall back to `protocol_error`).
    ExtendedValueUnexpected,
    ExtendedValueMissing,
    /// An operation to cancel that is not outstanding (falls back to `protocol_error`).
    CancelNoSuchOperation,
    /// Usable in `malformed` reactions: an operation the server does not know (falls back to
    /// `protocol_error`).
    UnknownRequest,
    /// Alias problems (fall back to `no_such_object`).
    AliasProblem,
    AliasDereferencingProblem,
    /// Schema violations of overlay writes (fall back to `unwilling_to_perform`, except
    /// `undefined_attribute_type` which falls back to `undefined_attribute`).
    ObjectClassViolation,
    UndefinedAttributeType,
    ConstraintViolation,
    NotAllowedOnRdn,
    AttributeOrValueExists,
    InvalidAttributeSyntax,
    /// A virtual list view without server-side sort, or one that cannot be served (fall back
    /// to `unavailable_critical_extension`).
    VlvSortMissing,
    VlvError,
    /// A content-synchronisation cookie that cannot be honoured (falls back to
    /// `unwilling_to_perform`).
    SyncRefreshRequired,
    /// A control the persona restricts to privileged identities (falls back to
    /// `insufficient_access`).
    ControlDenied,
    /// A persistent or synchronising search ended by the server (connection limit, falls
    /// back to `busy`).
    SearchEnded,
    /// The final result of a search cancelled by the cancel operation (falls back to
    /// `search_ended`), and the cancel operation's own success (falls back to
    /// `extended_success`).
    Canceled,
    CancelSuccess,
    /// A paging cookie older than the connection's current one (falls back to
    /// `paging_invalid_cookie`).
    PagingOldCookie,
    /// A page size of 0 with a live cookie, with `paging.zero_size_abandon` (falls back to
    /// `success`).
    PagingAbandoned,
    /// Notices for controls and search attribute selections that do not decode (fall back
    /// to `notice_of_disconnection`).
    NoticeBadControls,
    NoticeBadAttributes,
    /// Notice for bytes after an operation that are no element (falls back to
    /// `notice_of_disconnection`).
    NoticeTrailing,
    /// Notice for an assertion value that is not a filter, with `malformed.assertion_value`
    /// (falls back to `notice_of_disconnection`).
    NoticeBadFilter,
    /// The assertion control's filter does not hold (falls back to `unwilling_to_perform`).
    AssertionFailed,
    /// Compare of an attribute without an equality rule (falls back to
    /// `undefined_attribute`).
    InappropriateMatching,
    /// Invalid search scope; usable as `search.bad_scope` (falls back to `protocol_error`).
    SearchBadScope,
    /// Cancel without a request value (falls back to `extended_value_missing`).
    CancelMissingId,
    /// Password modify carrying an old password, when the persona refuses to verify it
    /// (falls back to `password_modify_refused`).
    PasswordModifyOldRefused,
    /// A modify that changes the structural object class of an entry, with
    /// `writes.schema_checks` (falls back to `object_class_violation`).
    ObjectClassModsProhibited,
    /// A paged-results cookie sent with another search than the one it was given for, with
    /// `paging.strict_cookie` (falls back to `paging_invalid_cookie`).
    PagingCookieMismatch,
    /// A SASL bind that negotiated no protection on a cleartext connection, with
    /// `sasl.require_protection_on_cleartext` (falls back to `stronger_auth_required`).
    SaslUnprotectedRefused,
    /// A SASL bind that negotiated protection inside TLS, with
    /// `sasl.refuse_protection_over_tls` (falls back to `sasl_layer_refused`).
    SaslProtectionOverTls,
    /// An NTLM bind inside TLS without the right channel binding, with
    /// `sasl.require_channel_binding_over_tls` (falls back to `bind_sasl_failed`).
    BindChannelBinding,
    /// A search whose filter asks for an approximate match where `search.refuse_approx`
    /// (falls back to `inappropriate_matching`).
    ApproxRefused,
    /// A CLDAP search of anything but the root entry, with `cldap.answer_bad_base` (falls
    /// back to `protocol_error`).
    CldapBadBase,
    /// A CLDAP root-entry search of another scope than base, with `cldap.answer_bad_scope`
    /// (falls back to `protocol_error`).
    CldapBadScope,
    /// A CLDAP request that is no search, with `cldap.answer_other_requests` (falls back to
    /// `protocol_error`).
    CldapBadRequest,
    /// The account may not sign in from this workstation; usable in `bind.state_rules`
    /// (falls back to `bind_restricted`).
    BindWorkstationRestricted,
}

impl Outcome {
    /// Optional outcomes (see [`Outcome::fallback`]).
    pub const OPTIONAL: [Outcome; 52] = [
        Outcome::BindVersionHistorical,
        Outcome::BindAuthChoiceUnsupported,
        Outcome::BindSaslMechanismMissing,
        Outcome::WriteOutsideNamingContexts,
        Outcome::AddRefused,
        Outcome::DeleteRefused,
        Outcome::ModifyRefused,
        Outcome::ModifyDnRefused,
        Outcome::PagingBadValue,
        Outcome::SearchBadDeref,
        Outcome::SearchBadSizeLimit,
        Outcome::SearchBadTimeLimit,
        Outcome::ExtendedValueUnexpected,
        Outcome::ExtendedValueMissing,
        Outcome::CancelNoSuchOperation,
        Outcome::UnknownRequest,
        Outcome::AliasProblem,
        Outcome::AliasDereferencingProblem,
        Outcome::ObjectClassViolation,
        Outcome::UndefinedAttributeType,
        Outcome::ConstraintViolation,
        Outcome::NotAllowedOnRdn,
        Outcome::AttributeOrValueExists,
        Outcome::InvalidAttributeSyntax,
        Outcome::VlvSortMissing,
        Outcome::VlvError,
        Outcome::SyncRefreshRequired,
        Outcome::ControlDenied,
        Outcome::SearchEnded,
        Outcome::Canceled,
        Outcome::CancelSuccess,
        Outcome::PagingOldCookie,
        Outcome::PagingAbandoned,
        Outcome::NoticeBadControls,
        Outcome::NoticeBadAttributes,
        Outcome::NoticeBadFilter,
        Outcome::NoticeTrailing,
        Outcome::AssertionFailed,
        Outcome::InappropriateMatching,
        Outcome::SearchBadScope,
        Outcome::CancelMissingId,
        Outcome::PasswordModifyOldRefused,
        Outcome::ObjectClassModsProhibited,
        Outcome::PagingCookieMismatch,
        Outcome::SaslUnprotectedRefused,
        Outcome::SaslProtectionOverTls,
        Outcome::BindChannelBinding,
        Outcome::ApproxRefused,
        Outcome::CldapBadBase,
        Outcome::CldapBadScope,
        Outcome::CldapBadRequest,
        Outcome::BindWorkstationRestricted,
    ];

    /// The outcome an optional outcome answers like when the persona gives it no result
    /// (`None` for the required ones and for those whose fallback depends on the persona).
    pub fn fallback(self) -> Option<Outcome> {
        Some(match self {
            Outcome::BindVersionHistorical => Outcome::BindVersionUnsupported,
            Outcome::BindAuthChoiceUnsupported | Outcome::BindSaslMechanismMissing => {
                Outcome::BindMethodUnsupported
            }
            Outcome::WriteOutsideNamingContexts
            | Outcome::AliasProblem
            | Outcome::AliasDereferencingProblem => Outcome::NoSuchObject,
            Outcome::AddRefused
            | Outcome::DeleteRefused
            | Outcome::ModifyRefused
            | Outcome::ModifyDnRefused => Outcome::WriteRefused,
            Outcome::PagingBadValue
            | Outcome::ExtendedValueUnexpected
            | Outcome::ExtendedValueMissing
            | Outcome::CancelNoSuchOperation
            | Outcome::UnknownRequest => Outcome::ProtocolError,
            Outcome::ObjectClassViolation
            | Outcome::ConstraintViolation
            | Outcome::NotAllowedOnRdn
            | Outcome::AttributeOrValueExists
            | Outcome::InvalidAttributeSyntax
            | Outcome::SyncRefreshRequired => Outcome::UnwillingToPerform,
            Outcome::UndefinedAttributeType => Outcome::UndefinedAttribute,
            Outcome::VlvSortMissing | Outcome::VlvError => Outcome::UnavailableCriticalExtension,
            Outcome::ControlDenied => Outcome::InsufficientAccess,
            Outcome::SearchEnded => Outcome::Busy,
            Outcome::Canceled => Outcome::SearchEnded,
            Outcome::CancelSuccess => Outcome::ExtendedSuccess,
            Outcome::PagingOldCookie => Outcome::PagingInvalidCookie,
            Outcome::PagingAbandoned => Outcome::Success,
            Outcome::NoticeBadControls
            | Outcome::NoticeBadAttributes
            | Outcome::NoticeBadFilter
            | Outcome::NoticeTrailing => Outcome::NoticeOfDisconnection,
            Outcome::AssertionFailed => Outcome::UnwillingToPerform,
            Outcome::InappropriateMatching => Outcome::UndefinedAttribute,
            Outcome::SearchBadScope => Outcome::ProtocolError,
            Outcome::CancelMissingId => Outcome::ExtendedValueMissing,
            Outcome::PasswordModifyOldRefused => Outcome::PasswordModifyRefused,
            Outcome::ObjectClassModsProhibited => Outcome::ObjectClassViolation,
            Outcome::PagingCookieMismatch => Outcome::PagingInvalidCookie,
            Outcome::SaslUnprotectedRefused => Outcome::StrongerAuthRequired,
            Outcome::SaslProtectionOverTls => Outcome::SaslLayerRefused,
            Outcome::BindChannelBinding => Outcome::BindSaslFailed,
            Outcome::ApproxRefused => Outcome::InappropriateMatching,
            Outcome::CldapBadBase | Outcome::CldapBadScope | Outcome::CldapBadRequest => {
                Outcome::ProtocolError
            }
            Outcome::BindWorkstationRestricted => Outcome::BindRestricted,
            _ => return None,
        })
    }

    /// All outcomes, for completeness checks.
    pub const ALL: [Outcome; 53] = [
        Outcome::Success,
        Outcome::CompareTrue,
        Outcome::CompareFalse,
        Outcome::BindSuccess,
        Outcome::BindNoSuchUser,
        Outcome::BindWrongPassword,
        Outcome::BindAccountDisabled,
        Outcome::BindAccountExpired,
        Outcome::BindPasswordExpired,
        Outcome::BindLockedOut,
        Outcome::BindMustChangePassword,
        Outcome::BindRestricted,
        Outcome::BindAnonymousRefused,
        Outcome::BindUnauthenticatedRefused,
        Outcome::BindVersionUnsupported,
        Outcome::BindMethodUnsupported,
        Outcome::BindSaslInProgress,
        Outcome::BindSaslFailed,
        Outcome::BindInvalidDn,
        Outcome::AnonymousDenied,
        Outcome::InsufficientAccess,
        Outcome::NoSuchObject,
        Outcome::InvalidDnSyntax,
        Outcome::OutsideNamingContexts,
        Outcome::Referral,
        Outcome::RootDseNonBase,
        Outcome::SizeLimitExceeded,
        Outcome::TimeLimitExceeded,
        Outcome::AdminLimitExceeded,
        Outcome::UnavailableCriticalExtension,
        Outcome::ProtocolError,
        Outcome::NoSuchAttribute,
        Outcome::UndefinedAttribute,
        Outcome::PagingInvalidCookie,
        Outcome::UnwillingToPerform,
        Outcome::WriteRefused,
        Outcome::WriteAccepted,
        Outcome::EntryAlreadyExists,
        Outcome::NotAllowedOnNonLeaf,
        Outcome::OverlayFull,
        Outcome::ExtendedUnsupported,
        Outcome::ExtendedSuccess,
        Outcome::StartTlsSuccess,
        Outcome::StartTlsUnavailable,
        Outcome::StartTlsAlreadyActive,
        Outcome::PasswordModifyAccepted,
        Outcome::PasswordModifyRefused,
        Outcome::NoticeOfDisconnection,
        Outcome::Busy,
        Outcome::IdleTimeout,
        Outcome::SaslLayerRefused,
        Outcome::StrongerAuthRequired,
        Outcome::ConfidentialityRequired,
    ];

    /// Whether the outcome is a bind failure that can appear in the account-state table.
    pub fn is_bind_failure(&self) -> bool {
        matches!(
            self,
            Outcome::BindNoSuchUser
                | Outcome::BindWrongPassword
                | Outcome::BindAccountDisabled
                | Outcome::BindAccountExpired
                | Outcome::BindPasswordExpired
                | Outcome::BindLockedOut
                | Outcome::BindMustChangePassword
                | Outcome::BindRestricted
                | Outcome::BindWorkstationRestricted
        )
    }
}

/// Where the matchedDN of a result comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedDn {
    /// Always empty.
    #[default]
    Empty,
    /// The closest existing ancestor of the requested DN (RFC 4511 §4.1.9).
    Closest,
    /// The DN of the request, as sent.
    Request,
}

/// The result an outcome produces: code, matchedDN rule, diagnostic message template and
/// optional referral URIs.
///
/// Templates may use `{dn}` (DN of the request), `{user}` (bind name), `{oid}`,
/// `{attribute}`, `{mechanism}`, `{op}`, `{code}`; `{{` and `}}` escape braces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultSpec {
    pub code: i64,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub matched_dn: MatchedDn,
    #[serde(default)]
    pub referral: Option<Vec<String>>,
}

/// One attribute of the root entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootAttribute {
    pub name: String,
    pub values: Vec<ValueSpec>,
    /// Returned only when requested by name or by the all-operational selector.
    #[serde(default)]
    pub on_request_only: bool,
}

/// The root entry (root DSE).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootDse {
    /// Attributes in the order the reference returns them.
    pub attributes: Vec<RootAttribute>,
    /// Who may read it.
    pub anonymous_readable: bool,
    /// Compare operations on the empty DN are evaluated against these attributes (otherwise
    /// the root entry is not an entry for compare).
    #[serde(default)]
    pub comparable: bool,
    /// A compare against the root entry is true whatever it asks.
    #[serde(default)]
    pub compare_always_true: bool,
    /// The filter and the typesOnly flag of a base search of the root entry are ignored:
    /// the entry is returned with its values whatever they say.
    #[serde(default)]
    pub ignore_filter: bool,
    /// A one-level or subtree search of the empty DN by an identity that may not search
    /// gets the access refusal, not [`Outcome::RootDseNonBase`].
    #[serde(default)]
    pub access_checked_first: bool,
}

/// Bind name forms and the attribute used to find the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityForm {
    /// The name is a DN.
    Dn,
    /// `user@realm`: equality on `attribute` with the whole name.
    Upn { attribute: String },
    /// `DOMAIN\user`: equality on `attribute` with `user`; the domain must be one of
    /// `domains` (case-insensitive) unless the list is empty.
    DownLevel {
        attribute: String,
        #[serde(default)]
        domains: Vec<String>,
    },
    /// A bare name: equality on `attribute`.
    Plain { attribute: String },
    /// `user@domain` for one of `domains`, matched against an attribute (Active Directory
    /// takes `sAMAccountName@` the DNS or NetBIOS domain name).
    AtDomain {
        attribute: String,
        domains: Vec<String>,
    },
}

/// One row of the account-state table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateRule {
    /// Filter (RFC 4515) evaluated on the account's entry. `{now_filetime}` stands for the
    /// time the connection started, in 100-nanosecond units since 1601 (Windows FILETIME).
    pub filter: String,
    /// Bind failure outcome when it matches.
    pub outcome: Outcome,
    /// Only applies when the policy accepted the password (the reference reveals the
    /// state only to someone who knows the password).
    #[serde(default)]
    pub requires_valid_password: bool,
}

/// Allow or refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permit {
    Allow,
    Refuse,
}

/// Bind behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindPolicy {
    /// Protocol versions accepted.
    pub versions: Vec<i64>,
    /// Empty name and empty password.
    pub anonymous: Permit,
    /// Name with an empty password (RFC 4513 §5.1.2): `allow` binds anonymously.
    pub unauthenticated: Permit,
    /// Name forms tried in order to find the account's entry.
    pub identity: Vec<IdentityForm>,
    /// Account-state table, first match wins.
    #[serde(default)]
    pub state_rules: Vec<StateRule>,
    /// Versions answered with [`Outcome::BindVersionHistorical`] rather than
    /// [`Outcome::BindVersionUnsupported`].
    #[serde(default)]
    pub historical_versions: Vec<i64>,
    /// Spaces around a simple bind's name are no part of it and it ends at its first NUL;
    /// any other control character is part of it and names no account.
    #[serde(default)]
    pub trims_name: bool,
    /// A bind name that is not a valid DN and that no identity form resolves is an invalid
    /// DN ([`Outcome::BindInvalidDn`]) even when it contains no `=` (otherwise it is an
    /// unknown account).
    #[serde(default)]
    pub reject_non_dn_names: bool,
    /// The bind name is checked (as for `reject_non_dn_names`) before the protocol version
    /// and the authentication choice, whatever that choice is.
    #[serde(default)]
    pub name_checked_first: bool,
    /// Every protocol version is accepted; `versions` is not looked at.
    #[serde(default)]
    pub accept_any_version: bool,
    /// A password the policy accepts binds only if one of `identity` finds the account's
    /// entry (otherwise it fails as an unknown user). A server that keeps its accounts in the
    /// directory cannot bind one that is not there.
    #[serde(default)]
    pub accept_requires_entry: bool,
    /// A failed bind leaves the identity bound before it, instead of making the session
    /// anonymous.
    #[serde(default)]
    pub failed_bind_keeps_identity: bool,
    /// After a password written through the overlay replaces another, the one before it
    /// still signs in for this many seconds (Samba's `old password allowed period`).
    /// Absent: it is refused at once.
    #[serde(default)]
    pub previous_password_secs: Option<u64>,
}

/// What a SASL mechanism does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "behaviour", rename_all = "snake_case", deny_unknown_fields)]
pub enum SaslBehaviour {
    /// Multi-leg token exchange through the [`rsh_base::TokenExchangeFactory`].
    Exchange {
        mechanism: Mechanism,
        /// The mechanism can negotiate a security layer (signing/sealing) after the bind.
        #[serde(default)]
        may_negotiate_layer: bool,
    },
    /// RFC 4616 PLAIN credentials, decided like a simple bind.
    Plain,
    /// Credentials captured raw, then refused with `outcome`.
    Refuse { outcome: Outcome },
}

/// One SASL mechanism.
// `deny_unknown_fields` does not combine with `flatten`; the flattened kind rejects
// unknown keys instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaslMechanism {
    /// Mechanism name (case-insensitive match).
    pub name: String,
    #[serde(flatten)]
    pub behaviour: SaslBehaviour,
}

/// Where the server's token goes in a vendor bind response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenField {
    MatchedDn,
    DiagnosticMessage,
    ServerSaslCreds,
}

/// Role of a non-standard authentication choice (vendor bind protocols).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub enum OtherAuthRole {
    /// Package discovery: answered with `outcome`, `packages` placed in `field`.
    Discovery {
        packages: String,
        outcome: Outcome,
        field: TokenField,
    },
    /// First token: starts `mechanism`; the challenge goes in `field` with
    /// `continue_outcome`.
    Negotiate {
        mechanism: Mechanism,
        continue_outcome: Outcome,
        field: TokenField,
        /// The exchange can negotiate a security layer (signing/sealing) after the bind.
        #[serde(default)]
        may_negotiate_layer: bool,
    },
    /// Final token of an exchange begun by `negotiate`.
    Response,
    /// The choice is not answered: the connection is closed.
    Close,
}

/// A context-tagged authentication choice other than simple `[0]` and SASL `[3]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtherAuth {
    pub tag: u32,
    pub role: OtherAuthRole,
}

/// Termination reaction (used where no response can be sent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reaction {
    /// Close silently.
    Close,
    /// Send a notice of disconnection with `outcome`, then close.
    Notice { outcome: Outcome },
    /// The same notice sent twice (a server reporting one fault in two places), then close.
    NoticeTwice { outcome: Outcome },
    /// Send a notice of disconnection with `outcome`, drop the message and continue.
    NoticeKept { outcome: Outcome },
    /// Answer the message with `outcome` in the response type matching its operation
    /// (an extended response when there is none), then continue or close.
    Respond { outcome: Outcome, then_close: bool },
    /// Drop the message and continue.
    Ignore,
    /// Say nothing and close when the next message arrives.
    Stall,
}

/// SASL behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaslPolicy {
    #[serde(default)]
    pub mechanisms: Vec<SaslMechanism>,
    #[serde(default)]
    pub other_auth: Vec<OtherAuth>,
    /// What happens when, after a bind by a mechanism that may negotiate a layer, the client
    /// sends layer-wrapped traffic the decoy cannot unwrap.
    #[serde(default = "default_layer_reaction")]
    pub on_wrapped_traffic: Reaction,
    /// Most legs of one exchange.
    #[serde(default = "default_sasl_legs")]
    pub max_legs: u32,
    /// Under a security layer, the messages of a response are gathered and leave in buffers
    /// of this many octets (before sealing), the last one shorter (0: a buffer for each
    /// message). impacket, for one, waits for ever unless a whole answer arrives in one
    /// buffer.
    #[serde(default)]
    pub response_buffer_bytes: usize,
    /// After a bind that negotiated a security layer, a client that goes on in plain LDAP is
    /// answered in plain until its first buffer. Otherwise the layer holds from the bind on.
    #[serde(default = "yes")]
    pub plain_until_first_buffer: bool,
    /// Results of SASL binds that differ from [`LdapPersona::results`] (Active Directory
    /// words a wrong password differently for SASL than for a simple bind).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub results: BTreeMap<Outcome, ResultSpec>,
    /// Every SASL bind response carries serverSaslCreds, empty where there is no token.
    #[serde(default)]
    pub always_send_creds: bool,
    /// A SASL bind that negotiated no signing or sealing on a connection without TLS is
    /// refused ([`Outcome::SaslUnprotectedRefused`]).
    #[serde(default)]
    pub require_protection_on_cleartext: bool,
    /// A SASL bind that negotiated signing or sealing inside TLS is refused
    /// ([`Outcome::SaslProtectionOverTls`]).
    #[serde(default)]
    pub refuse_protection_over_tls: bool,
    /// An NTLM AUTHENTICATE inside TLS without a channel binding, or with one that is not
    /// that of the decoy's certificate (where the handler knows it), is refused before the
    /// password is looked at ([`Outcome::BindChannelBinding`]).
    #[serde(default)]
    pub require_channel_binding_over_tls: bool,
    /// A bind refused after its mechanism had finished (the password was right, the account
    /// or the protection was not) carries no token of the mechanism.
    #[serde(default)]
    pub token_only_on_success: bool,
    /// An exchange that authenticates nobody (no user and no response) binds anonymously
    /// when the authentication policy accepts it. On a cleartext connection where it asked
    /// for signing or sealing, the next message ends the connection: the layer's keys are
    /// not modelled.
    #[serde(default)]
    pub anonymous_exchange: bool,
    /// Mechanism names match only as written (otherwise without regard to case).
    #[serde(default)]
    pub exact_mechanism_names: bool,
    /// The attribute an exchange's user name is looked up by when the name with its domain
    /// finds no account: the domain an NTLM client gives is not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_attribute: Option<String>,
}

impl Default for SaslPolicy {
    fn default() -> Self {
        Self {
            mechanisms: Vec::new(),
            other_auth: Vec::new(),
            on_wrapped_traffic: default_layer_reaction(),
            max_legs: default_sasl_legs(),
            response_buffer_bytes: 0,
            plain_until_first_buffer: true,
            token_only_on_success: false,
            anonymous_exchange: false,
            results: BTreeMap::new(),
            always_send_creds: false,
            require_protection_on_cleartext: false,
            refuse_protection_over_tls: false,
            require_channel_binding_over_tls: false,
            exact_mechanism_names: false,
            account_attribute: None,
        }
    }
}

fn default_layer_reaction() -> Reaction {
    Reaction::Close
}

fn default_sasl_legs() -> u32 {
    4
}

/// Built-in behaviour of a control OID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlKind {
    /// Simple paged results (value `SEQUENCE { size, cookie }`).
    PagedResults,
    /// Server-side sort; the response control uses `response_oid`.
    ServerSort {
        response_oid: String,
        /// Most matching entries sorted; beyond, `too_many_result` is reported.
        max_entries: u32,
        /// sortResult code when there are too many entries to sort.
        too_many_result: i64,
        /// sortResult code when a sort key is not usable.
        bad_key_result: i64,
        /// Sort without sending the response control.
        #[serde(default)]
        omit_response: bool,
    },
    /// Return referral objects as entries.
    ManageDsaIt,
    /// Active Directory's SD flags: `attribute` (a self-relative security descriptor) is
    /// returned only to a search carrying the control, cut to the parts its flags name.
    SdFlags { attribute: String },
    /// The no-operation control: a write is checked and answered with the `no_operation`
    /// diagnostic, and nothing changes. Searches ignore it.
    NoOperation,
    /// Recognised and ignored.
    Ignore,
    /// Active Directory's verify name (value `SEQUENCE { flags, server name }`): read, and
    /// nothing changes. A value that is not of that form cannot be read.
    VerifyName,
    /// Matched values (RFC 3876): a search returns only the values matching one of the
    /// filter items in the control value, and no attribute without one. An empty sequence
    /// filters nothing.
    MatchedValues {
        /// Attributes the server computes: returned without values when none matches.
        #[serde(default)]
        computed: Vec<String>,
        /// The value is one element, but not a SEQUENCE.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_sequence: Option<Diagnostic>,
        /// A value that cannot be read is reported by a notice of disconnection, and the
        /// search goes on unfiltered with the same message on its result, instead of being
        /// refused.
        #[serde(default)]
        notice_and_continue: bool,
        /// Each item is read on its own: what is no simple filter item, or cannot be read,
        /// matches nothing instead of spoiling the control, and an element that is cut off
        /// ends the list.
        #[serde(default)]
        lenient_items: bool,
        /// With `lenient_items`, an attribute value assertion that cannot be read is
        /// reported like an unreadable value (`notice_and_continue`) with this text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_undecodable: Option<Diagnostic>,
        /// With `lenient_items`, what the result of a search says whose filter names a
        /// matching rule the server does not know.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unknown_rule: Option<Diagnostic>,
    },
    /// Proxied authorization (RFC 4370): the operation is made as the identity named.
    /// Only privileged identities may name another than their own or the anonymous one.
    ProxiedAuthorization {
        /// An anonymous request carried the control.
        anonymous: Diagnostic,
        /// The value is not an authorization identity.
        unmapped: Diagnostic,
        /// The identity may not be assumed.
        denied: Diagnostic,
    },
    /// Search options (MS-ADTS): `SEQUENCE { flags INTEGER }`, accepted and ignored.
    SearchOptions {
        /// The flag bits accepted.
        known_flags: i64,
        /// Another bit is set in a critical control (a non-critical one is ignored).
        unknown_flags: Diagnostic,
        /// The flag that leaves continuation references out (0: none).
        #[serde(default)]
        domain_scope_flag: i64,
        /// The flag that searches every partition below the base and sends no references
        /// (Active Directory's phantom root; 0: none).
        #[serde(default)]
        phantom_root_flag: i64,
        /// The naming contexts in the order a phantom root search answers them. The last
        /// one also stands for an empty base.
        #[serde(default)]
        phantom_order: Vec<String>,
    },
    /// Session tracking: `SEQUENCE { ip, name, formatOID, identifier }`, accepted and
    /// ignored.
    SessionTracking {
        /// Text put on the result of a search, compare or extended operation when the
        /// format OID is not one.
        bad_format: String,
    },
    /// Permissive modify: adding a value that is present and deleting an attribute that is
    /// absent succeed. Deleting a missing value fails as `permissive_value_missing`, unless
    /// `missing_values_succeed`, which then also leaves adding a present value refused.
    PermissiveModify {
        #[serde(default)]
        missing_values_succeed: bool,
    },
    /// A control the server advertises or not, and has not registered: a critical one is
    /// refused with this answer (`{oid}` names it).
    Unregistered { refusal: Diagnostic },
    /// Active Directory's tree delete: a delete takes the entries below with it.
    TreeDelete,
    /// Active Directory's attribute scoped query: the search runs over the entries that the
    /// DN values of one attribute of the base name. The response control carries 0, or one
    /// of these results, and then nothing is returned.
    AttributeScopedQuery {
        /// The attribute named is not of DN syntax.
        not_dn_result: i64,
        /// The search is not of the base alone.
        scope_result: i64,
    },
    /// Active Directory's DirSync (`SEQUENCE { flags, maxBytes, cookie }`): refused unless
    /// its base is a naming context and, without the object security flag, unless the
    /// identity is privileged. What is served is the plain search with `response` added.
    DirSync {
        object_security_flag: i64,
        response: DeclaredResponse,
        denied: Diagnostic,
        not_naming_context: Diagnostic,
    },
    /// Relax rules: a privileged identity may send attributes users cannot modify.
    RelaxRules,
    /// Assertion (RFC 4528): the filter in the value must hold for the target entry (the
    /// search base, the compared or written entry), otherwise [`Outcome::AssertionFailed`].
    Assertion,
    /// Subentries (RFC 3672): the BOOLEAN value TRUE returns only entries of `object_class`,
    /// FALSE only the others.
    Subentries { object_class: String },
    /// Entries whose `attribute` is TRUE are returned only with this control.
    ShowDeleted { attribute: String },
    /// Active Directory's change notification: the search returns nothing and stays open
    /// until something under its base changes.
    Notification { max_per_connection: u32 },
    /// Active Directory's extended DN: with it DNs are written
    /// `<GUID=...>;<SID=...>;dn` (the identifiers of `search.object_identifiers`). The
    /// optional value `SEQUENCE { INTEGER }` selects hex (0, or no value) or string (1)
    /// identifiers; another integer meets `other_format`.
    ExtendedDn { other_format: Reaction },
    /// Pre-read (RFC 4527): the response of a delete, modify or modify-DN carries the entry
    /// as it was, with the attributes the request control names.
    PreRead,
    /// Post-read (RFC 4527): the response of an add, modify or modify-DN carries the entry
    /// as written.
    PostRead,
    /// Persistent search (draft-ietf-ldapext-psearch): after the initial results the search
    /// stays open and changes the principal makes in its write overlay are sent as entries.
    PersistentSearch {
        /// OID of the entry-change-notification response control (`None`: never sent).
        #[serde(default)]
        ecn_oid: Option<String>,
        /// Open persistent or synchronising searches per connection; beyond, the request
        /// is answered with [`Outcome::SearchEnded`].
        max_per_connection: u32,
    },
    /// Content synchronisation (RFC 4533), refreshOnly and refreshAndPersist, served from
    /// the principal's overlay changes.
    ContentSync {
        /// OID of the Sync State control on entries.
        state_oid: String,
        /// OID of the Sync Done control on the final result.
        done_oid: String,
        /// responseName of the syncInfo intermediate responses (`None`: omitted).
        #[serde(default)]
        info_name: Option<String>,
        /// Attribute holding the entry UUID as RFC 4122 text; entries without one get a
        /// UUID derived from their normalised DN.
        #[serde(default)]
        uuid_attribute: Option<String>,
        /// Text of the sync cookie, with `{seq}` standing for the change sequence number
        /// (exactly once).
        cookie_template: String,
        /// Open persistent or synchronising searches per connection.
        max_per_connection: u32,
        /// The full content is reported as a delete phase (refreshDelete, refreshDeletes
        /// TRUE), as OpenLDAP 2.6 does, instead of a present phase.
        #[serde(default)]
        refresh_deletes: bool,
    },
    /// Virtual list view (draft-ietf-ldapext-ldapv3-vlv), served over a server-side sort.
    Vlv {
        /// OID of the VLV response control.
        response_oid: String,
        /// Largest `beforeCount + afterCount` served.
        max_window: u32,
        /// virtualListViewResult when the window is larger than `max_window`.
        too_large_result: i64,
        /// virtualListViewResult when the offset is out of range.
        offset_range_result: i64,
        /// virtualListViewResult when the request has no sort control.
        sort_missing_result: i64,
        /// A request without a sort control is answered without the response control.
        #[serde(default)]
        sort_missing_bare: bool,
        /// Nothing about the window is out of range or too large. A position of zero or
        /// past the end of the list, or a negative content count, is the last entry; a
        /// content count of one is the first; a negative position stays before the list; a
        /// negative count of entries moves the window's edge inwards, and a window that
        /// would end before the list runs to its end. `max_window` is not used.
        #[serde(default)]
        unchecked_window: bool,
        /// The response names a context of its own, counted on the connection from 1, as
        /// four bytes, lowest first.
        #[serde(default)]
        assigns_context: bool,
        /// What a request that also carries the paged results control is answered.
        #[serde(default)]
        paged_refusal: Option<Diagnostic>,
    },
    /// A control declared by the persona (vendor change-tracking controls such as dirsync,
    /// show-deleted, server notification, ...): recognised on searches, optionally
    /// restricted to privileged identities, and answered with a response control built from
    /// a BER template.
    Declared {
        /// Refused ([`Outcome::ControlDenied`]) for identities that are not privileged.
        #[serde(default)]
        privileged_only: bool,
        /// Response control added to the search result.
        #[serde(default)]
        response: Option<DeclaredResponse>,
    },
}

/// A response control declared by the persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredResponse {
    pub oid: String,
    /// Explicit criticality (`None`: omitted).
    #[serde(default)]
    pub criticality: Option<bool>,
    /// Control value (`None`: no value).
    #[serde(default)]
    pub value: Option<BerTemplate>,
}

/// A BER value built from data, encoded with minimal lengths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BerTemplate {
    /// Raw bytes (hex), inserted as they are.
    Hex(String),
    /// An INTEGER.
    Integer(i64),
    /// An ENUMERATED.
    Enumerated(i64),
    /// A BOOLEAN.
    Boolean(bool),
    /// An OCTET STRING with this text.
    Text(String),
    /// An OCTET STRING of `length` random bytes from the environment.
    RandomOctets { length: u16 },
    /// An OCTET STRING holding a big-endian counter of `length` bytes that grows by one
    /// with every response on the connection.
    CounterOctets { length: u8 },
    /// An OCTET STRING holding the request control's value.
    RequestValue,
    /// A SEQUENCE of the items.
    Sequence(Vec<BerTemplate>),
    /// An element with a context-specific tag: primitive around the bytes of a
    /// primitive item, constructed around those of a sequence.
    Context { tag: u32, item: Box<BerTemplate> },
}

/// What a [`BerTemplate`] draws on when it is rendered.
pub struct TemplateInput<'a> {
    /// Fills a buffer with random bytes (the environment's randomness).
    pub random: &'a mut dyn FnMut(&mut [u8]),
    /// The connection's response counter (incremented by every counter item).
    pub counter: &'a mut u64,
    /// The request control's value.
    pub request_value: &'a [u8],
}

impl BerTemplate {
    /// Checks hex, depth and sizes.
    pub fn validate(&self) -> Result<(), String> {
        self.check(0)
    }

    fn check(&self, depth: u32) -> Result<(), String> {
        if depth > 16 {
            return Err("template nested too deeply".into());
        }
        match self {
            BerTemplate::Hex(h) => {
                let b = hex::decode(h).map_err(|e| e.to_string())?;
                if b.len() > 4096 {
                    return Err("hex item above 4096 bytes".into());
                }
            }
            BerTemplate::Text(t) if t.len() > 4096 => return Err("text above 4096 bytes".into()),
            BerTemplate::RandomOctets { length } if *length > 1024 => {
                return Err("random octets above 1024 bytes".into());
            }
            BerTemplate::CounterOctets { length } if *length == 0 || *length > 16 => {
                return Err("counter length must be 1..16".into());
            }
            BerTemplate::Sequence(items) => {
                if items.len() > 64 {
                    return Err("sequence above 64 items".into());
                }
                for i in items {
                    i.check(depth + 1)?;
                }
            }
            BerTemplate::Context { tag, item } => {
                if *tag > 30 {
                    return Err("context tag above 30".into());
                }
                item.check(depth + 1)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Encodes the template (minimal lengths).
    pub fn encode(&self, input: &mut TemplateInput<'_>) -> Vec<u8> {
        use crate::ber::{LengthForm, Tag, int_content, tlv};
        let m = LengthForm::Minimal;
        match self {
            BerTemplate::Hex(h) => hex::decode(h).unwrap_or_default(),
            BerTemplate::Integer(i) => tlv(Tag::INTEGER, &int_content(*i), m),
            BerTemplate::Enumerated(i) => tlv(Tag::ENUMERATED, &int_content(*i), m),
            BerTemplate::Boolean(b) => tlv(Tag::BOOLEAN, &[if *b { 0xff } else { 0 }], m),
            BerTemplate::Text(t) => tlv(Tag::OCTET_STRING, t.as_bytes(), m),
            BerTemplate::RandomOctets { length } => {
                let mut v = vec![0u8; usize::from(*length)];
                (input.random)(&mut v);
                tlv(Tag::OCTET_STRING, &v, m)
            }
            BerTemplate::CounterOctets { length } => {
                *input.counter = input.counter.wrapping_add(1);
                let n = u128::from(*input.counter).to_be_bytes();
                let len = usize::from(*length).min(16);
                tlv(Tag::OCTET_STRING, n.get(16 - len..).unwrap_or_default(), m)
            }
            BerTemplate::RequestValue => tlv(Tag::OCTET_STRING, input.request_value, m),
            BerTemplate::Sequence(items) => {
                let mut c = Vec::new();
                for i in items {
                    c.extend(i.encode(input));
                }
                tlv(Tag::SEQUENCE, &c, m)
            }
            BerTemplate::Context { tag, item } => {
                let inner = item.encode(input);
                match &**item {
                    BerTemplate::Sequence(_) => {
                        // Constructed: the sequence's contents under the context tag.
                        let content = crate::ber::content_of(&inner).unwrap_or_default();
                        tlv(Tag::ctx(*tag, true), content, m)
                    }
                    BerTemplate::Hex(_) => tlv(Tag::ctx(*tag, false), &inner, m),
                    _ => {
                        let content = crate::ber::content_of(&inner).unwrap_or_default();
                        tlv(Tag::ctx(*tag, false), content, m)
                    }
                }
            }
        }
    }
}

/// One intermediate response sent before an extended operation's final response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntermediateSpec {
    /// responseName (`None`: omitted).
    #[serde(default)]
    pub name: Option<String>,
    /// responseValue (`None`: omitted).
    #[serde(default)]
    pub value: Option<BerTemplate>,
}

/// How the password-modify operation generates a password when the request has none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedPassword {
    /// Characters of the generated password.
    pub length: u8,
    /// Characters drawn from (uniformly, randomness from the environment).
    pub alphabet: String,
}

/// Alias dereferencing (RFC 4512 §2.6, RFC 4511 §4.5.1.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasPolicy {
    /// objectClass value of alias entries.
    pub object_class: String,
    /// Attribute naming the aliased entry.
    pub target_attribute: String,
    /// Most aliases followed in a chain; beyond (or on a loop) the search ends with
    /// [`Outcome::AliasDereferencingProblem`].
    pub max_hops: u32,
    /// Most aliases dereferenced while searching one subtree (bounds the extra work).
    pub max_dereferenced: u32,
    /// The matched DN of a dangling or looping alias (see [`Situation::AliasDangling`] and
    /// [`Situation::AliasLoop`] for its code and text).
    #[serde(default)]
    pub problem_matched: AliasMatched,
}

/// What a dangling or looping alias names as matched DN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasMatched {
    /// The closest existing entry above the missing target (nothing for a loop).
    #[default]
    Closest,
    /// The alias at which the problem was found.
    Alias,
}

/// CLDAP answers beyond the root entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CldapDirectory {
    /// Most entries in one reply (also bounded by the amplification limit).
    pub max_entries: u32,
    /// Scopes answered (0 base, 1 one level, 2 subtree).
    pub max_scope: i64,
}

/// A control the persona recognises.
// `deny_unknown_fields` does not combine with `flatten`; the flattened kind rejects
// unknown keys instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlSpec {
    pub oid: String,
    #[serde(flatten)]
    pub kind: ControlKind,
    /// The operations the control applies to; on any other it is not applicable (refused
    /// when critical, ignored otherwise). `None`: what the kind implies, and `ignore`
    /// applies to all of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Vec<ControlOp>>,
    /// Other controls that count as a repetition of this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_with: Vec<String>,
    /// What is wrong with the control itself, and the answer to it.
    #[serde(default, skip_serializing_if = "ControlFaults::is_empty")]
    pub faults: ControlFaults,
}

impl ControlSpec {
    /// A control with what its kind implies and no faults of its own.
    pub fn new(oid: impl Into<String>, kind: ControlKind) -> Self {
        Self {
            oid: oid.into(),
            kind,
            operations: None,
            conflicts_with: Vec::new(),
            faults: ControlFaults::default(),
        }
    }

    /// Every answer the control carries.
    fn texts(&self) -> impl Iterator<Item = &Diagnostic> {
        let f = &self.faults;
        let own = match &self.kind {
            ControlKind::MatchedValues {
                not_sequence,
                item_undecodable,
                unknown_rule,
                ..
            } => [
                not_sequence.as_ref(),
                item_undecodable.as_ref(),
                unknown_rule.as_ref(),
            ],
            ControlKind::ProxiedAuthorization {
                anonymous,
                unmapped,
                denied,
            } => [Some(anonymous), Some(unmapped), Some(denied)],
            ControlKind::SearchOptions { unknown_flags, .. } => [Some(unknown_flags), None, None],
            ControlKind::Unregistered { refusal } => [Some(refusal), None, None],
            ControlKind::DirSync {
                denied,
                not_naming_context,
                ..
            } => [Some(denied), Some(not_naming_context), None],
            ControlKind::Vlv { paged_refusal, .. } => [paged_refusal.as_ref(), None, None],
            _ => [None, None, None],
        };
        [
            &f.critical,
            &f.not_critical,
            &f.repeated,
            &f.value_absent,
            &f.value_empty,
            &f.value_present,
            &f.value_nonempty,
            &f.undecodable,
            &f.not_applicable,
        ]
        .into_iter()
        .map(Option::as_ref)
        .chain(own)
        .flatten()
    }
}

/// An operation a request control may apply to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlOp {
    Bind,
    Search,
    Compare,
    Add,
    Modify,
    Delete,
    Rename,
    Extended,
}

/// Faults of a control, checked in this order when it applies to the operation. A fault left
/// unset is not checked. The code of each defaults to protocolError.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ControlFaults {
    /// The control is critical and may not be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical: Option<Diagnostic>,
    /// The control is not critical and has to be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_critical: Option<Diagnostic>,
    /// The request already carried it, or one of `conflicts_with`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repeated: Option<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_absent: Option<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_empty: Option<Diagnostic>,
    /// A value was sent, empty or not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_present: Option<Diagnostic>,
    /// A value with content was sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_nonempty: Option<Diagnostic>,
    /// The value cannot be read (`search_options`, `session_tracking`, `matched_values`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undecodable: Option<Diagnostic>,
    /// What is said, in place of the diagnostic of a control that does not apply, when it
    /// is critical on an operation not among [`ControlSpec::operations`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_applicable: Option<Diagnostic>,
}

impl ControlFaults {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Built-in behaviour of an extended operation OID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExtendedKind {
    StartTls,
    /// Who am I: `template` with `{dn}` or `{principal}`; anonymous gets `anonymous_value`.
    WhoAmI {
        template: String,
        anonymous_value: String,
        /// An anonymous client gets a response without a value.
        #[serde(default)]
        anonymous_no_value: bool,
        /// An attribute of the bound entry that `{value}` stands for in `template`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_of: Option<String>,
    },
    /// Password modify (value parsed and captured); `accept` decides the answer for
    /// authenticated principals. With `generate`, an accepted request without a new
    /// password gets a generated one (RFC 3062 genPasswd), which is also captured.
    PasswordModify {
        accept: bool,
        #[serde(default)]
        generate: Option<GeneratedPassword>,
        /// Outcome for a request naming another user than the bound one (`None`: decided
        /// by `accept`).
        #[serde(default)]
        other_users: Option<Outcome>,
        /// Outcome for a request carrying an old password (`None`: decided by `accept`).
        #[serde(default)]
        with_old_password: Option<Outcome>,
        /// An old password the authentication policy accepts for the target (as a simple
        /// bind would) is not refused; `with_old_password` answers the others.
        #[serde(default)]
        verify_old_password: bool,
        /// Where an accepted password is written, as a salted SHA-1 (`{SSHA}`) value: the
        /// attribute then changes as it does for a modify of it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stored: Option<StoredPassword>,
    },
    Refuse {
        outcome: Outcome,
    },
    /// Cancel (RFC 3909): cancels an open persistent or synchronising search; anything else
    /// is [`Outcome::CancelNoSuchOperation`].
    Cancel,
    /// A fixed answer: `intermediates` first (intermediate responses, RFC 4511 §4.13), then
    /// the final response with `outcome` and `value`.
    Static {
        outcome: Outcome,
        #[serde(default)]
        value: Option<BerTemplate>,
        #[serde(default)]
        intermediates: Vec<IntermediateSpec>,
    },
}

/// An extended operation the persona recognises.
// `deny_unknown_fields` does not combine with `flatten`; the flattened kind rejects
// unknown keys instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedSpec {
    pub oid: String,
    #[serde(flatten)]
    pub kind: ExtendedKind,
    /// Allowed before bind.
    pub anonymous: bool,
    /// Echo the OID as responseName in the answer.
    pub response_name: bool,
    /// A request value is refused with [`Outcome::ExtendedValueUnexpected`] (operations that
    /// take none, such as StartTLS and who am I).
    #[serde(default)]
    pub reject_value: bool,
    /// A request without a value is refused with [`Outcome::ExtendedValueMissing`].
    #[serde(default)]
    pub require_value: bool,
}

/// Access policy of one identity class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassPolicy {
    /// May search the directory (the root entry is governed by `root_dse`).
    pub search: bool,
    pub compare: bool,
    /// Outcome of a refused operation.
    pub denied: Outcome,
    /// Attributes never shown to this class.
    #[serde(default)]
    pub hidden_attributes: Vec<String>,
    /// Entries invisible to this class (filter).
    #[serde(default)]
    pub hidden_entries: Option<String>,
    /// Server size limit (0: none).
    pub size_limit: u32,
    /// Server time limit in seconds (0: none).
    pub time_limit_secs: u32,
    /// Attributes shown to this class only on the bound identity's own entry.
    #[serde(default)]
    pub self_only_attributes: Vec<String>,
}

/// Who may read what.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessPolicy {
    /// Attributes returned to nobody (even when stored).
    #[serde(default)]
    pub never_returned: Vec<String>,
    /// An entry holding this attribute is returned by name only: none of its attributes
    /// (an entry whose access list lets it be listed and nothing be read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bare_entry_attribute: Option<String>,
    /// Attributes of such an entry that a presence filter finds all the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bare_entry_filterable: Vec<String>,
    /// A compare of one of `never_returned` answers that the value is not there, instead of
    /// refusing access.
    #[serde(default)]
    pub never_returned_compare_false: bool,
    /// Principals treated as privileged.
    #[serde(default)]
    pub privileged_principals: Vec<String>,
    /// Bound entries matching this filter are privileged.
    #[serde(default)]
    pub privileged_filter: Option<String>,
    pub anonymous: ClassPolicy,
    pub authenticated: ClassPolicy,
    pub privileged: ClassPolicy,
}

/// Cookie format of paged results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub enum CookieFormat {
    /// `length` random bytes from the environment.
    Random { length: u8 },
    /// A big-endian counter of `length` bytes starting at `start`.
    Counter { length: u8, start: u64 },
    /// The position (1-based load order) of the last entry sent, in `length` bytes; the next
    /// page resumes after that entry, whatever the request. A cookie below the connection's
    /// current one is [`Outcome::PagingOldCookie`], any other mismatch
    /// [`Outcome::PagingInvalidCookie`].
    EntryId { length: u8, little_endian: bool },
    /// A handle per paged search of the connection, numbered from `start`: its decimal text
    /// followed by a zero byte, the same on every page of that search.
    Handle { start: u64 },
}

/// Paged-results behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagingPolicy {
    /// Page sizes above this are reduced to it.
    pub max_page_size: u32,
    /// Paged searches kept per connection; the oldest is dropped beyond.
    pub max_concurrent: u32,
    pub cookie: CookieFormat,
    /// The `size` field of the response control: `true` reports the total count of matches
    /// (costs a full evaluation), `false` sends 0.
    pub report_total: bool,
    /// Paging lifts the per-class server size limit.
    pub bypasses_size_limit: bool,
    /// A cookie must come with the same base, scope, filter and attributes.
    pub strict_cookie: bool,
    /// Cookie (hex) answered to a page size of 0 without a cookie, and again to any request
    /// that sends it back (`None`: such requests get an empty cookie).
    #[serde(default)]
    pub zero_size_cookie: Option<String>,
    /// A page size of 0 with a live cookie ends the paged search with
    /// [`Outcome::PagingAbandoned`] and no response control.
    #[serde(default)]
    pub zero_size_abandon: bool,
    /// The response control is sent when the search ends on the size limit.
    #[serde(default = "yes")]
    pub control_on_size_limit: bool,
    /// Entry-id cookies only: a cookie of zero starts the search, and one with its top bit
    /// set is invalid.
    #[serde(default)]
    pub signed_entry_cookie: bool,
    /// What a page size of 0 without a cookie is refused with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_size_refusal: Option<Diagnostic>,
    /// A negative page size asks for the largest page (else it is a bad value).
    #[serde(default)]
    pub negative_size_is_largest: bool,
    /// With `report_total`: the response control of the last page says 0.
    #[serde(default)]
    pub total_zero_on_last_page: bool,
}

fn yes() -> bool {
    true
}

/// Reactions to malformed input. Each must be one of [`Reaction`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MalformedPolicy {
    /// Declared message size above the limit.
    pub oversized: Reaction,
    /// A declared length over the limit and up to this one is read to its end, and dropped,
    /// before `oversized` applies (a server that judges a request once it is whole).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversized_read_up_to: Option<usize>,
    /// The envelope or message ID does not decode (the stream is closed afterwards in any
    /// case when framing is lost).
    pub undecodable: Reaction,
    /// The operation does not decode.
    pub bad_operation: Reaction,
    /// A count or complexity limit was exceeded while decoding.
    pub limit_exceeded: Reaction,
    /// An operation tag this server does not implement.
    pub unknown_operation: Reaction,
    /// The client sent a response-type operation.
    pub response_from_client: Reaction,
    /// responseName of notices of disconnection (`None`: omitted).
    pub notice_name: Option<String>,
    /// Reactions to operations that fail to decode in a given part, before `bad_operation`.
    #[serde(default)]
    pub bad_parts: Vec<PartReaction>,
    /// An assertion control value that is not a filter (absent: `protocolError`).
    #[serde(default)]
    pub assertion_value: Option<Reaction>,
    /// A control holding, after its value, something that is not a control: a server that
    /// reads the control list as one stream takes it for the next control. Earlier faults
    /// of the message's controls are answered first.
    #[serde(default)]
    pub control_surplus: Option<Reaction>,
    /// An envelope without a readable message ID (`None`: `undecodable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_envelope: Option<Reaction>,
}

pub use crate::msg::DecodePart;
pub use crate::positional::ParseFault;

/// Where a password modify writes (see [`ExtendedKind::PasswordModify`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPassword {
    pub attribute: String,
    /// Bytes of random salt under the hash and after it.
    pub salt_bytes: u8,
}

/// A reaction for one [`DecodePart`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartReaction {
    pub part: DecodePart,
    /// Only for the operation with this application tag number (`None`: any). The first
    /// entry that applies is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<u32>,
    pub reaction: Reaction,
}

/// Transport for a security rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMatch {
    Clear,
    Tls,
    Any,
}

/// Bind method for a security rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodMatch {
    Simple,
    Sasl,
    Any,
}

/// A bind refused for transport-security reasons (signing or channel-binding requirements,
/// clear-text simple binds). Credentials are still captured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRule {
    pub transport: TransportMatch,
    pub method: MethodMatch,
    pub outcome: Outcome,
    /// A simple bind that names a user and gives no password is covered too (otherwise the
    /// unauthenticated-bind setting answers it).
    #[serde(default)]
    pub without_password: bool,
}

/// Bytes the client sent after its StartTLS request, before the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelinedAction {
    /// Discard them (they were sent in clear and cannot be trusted).
    Discard,
    /// Close the connection.
    Close,
    /// Feed them to the TLS handshake as if they had arrived after the response.
    Feed,
}

/// StartTLS behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartTlsPolicy {
    pub pipelined: PipelinedAction,
    /// StartTLS is allowed after a successful bind.
    pub allowed_after_bind: bool,
    /// The connection is anonymous again once TLS is up.
    #[serde(default)]
    pub resets_identity: bool,
}

impl Default for StartTlsPolicy {
    fn default() -> Self {
        Self {
            pipelined: PipelinedAction::Discard,
            allowed_after_bind: true,
            resets_identity: false,
        }
    }
}

/// Connection limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionPolicy {
    pub idle_timeout_secs: u64,
    pub idle_reaction: Reaction,
    pub max_connection_secs: u64,
    pub max_operations: u64,
    pub over_operations: Reaction,
    /// Messages read ahead while a search streams (for abandon handling).
    pub max_read_ahead: u32,
    /// A search that waited behind another request is dropped, unanswered, when the client
    /// has already sent an unbind or a bind (within `max_read_ahead`). The first of a
    /// pipelined run is served.
    #[serde(default)]
    pub cancels_waiting: bool,
    /// Once a write to the client fails, what it had already sent is still read and
    /// recorded, unanswered, for this long at most.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// And up to this many bytes are read after the failed write. The same amount at most
    /// is read, without waiting, to record what was received when a connection ends.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: usize,
    /// The longest the authentication policy is waited for. An attempt it has not
    /// answered by then is refused, and recorded as any other.
    #[serde(default = "default_auth_wait_ms")]
    pub auth_wait_ms: u64,
}

fn default_auth_wait_ms() -> u64 {
    30_000
}

fn default_close_grace_ms() -> u64 {
    2_000
}

fn default_close_grace_bytes() -> usize {
    262_144
}

/// Searches whose base is outside every naming context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutsideMode {
    /// Answer [`Outcome::OutsideNamingContexts`].
    NoSuchObject,
    /// Answer [`Outcome::Referral`] with these URIs (`{dn}` is the requested base).
    Referral { urls: Vec<String> },
}

/// A subordinate reference returned as a continuation in one-level and subtree searches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    /// The DN of the reference point (its parent must be in the served tree).
    pub at: String,
    pub urls: Vec<String>,
}

/// Referral behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferralPolicy {
    pub outside: OutsideMode,
    /// References sent after the entries of a one-level or subtree search whose scope
    /// covers `at`. In the URLs, `{scheme}` is `ldaps` on a TLS connection and `ldap`
    /// otherwise.
    #[serde(default)]
    pub continuations: Vec<Continuation>,
    /// Appended to the URLs of a one-level search (Active Directory adds `??base`).
    #[serde(default)]
    pub one_level_suffix: String,
    /// In a paged search the references follow the first page (otherwise the last).
    #[serde(default)]
    pub with_first_page: bool,
}

/// A uniform delay range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delay {
    pub min_ms: u64,
    pub max_ms: u64,
}

/// Response pacing: the engine pads its own processing time up to a value drawn from the
/// range of the operation class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Pacing {
    pub bind_success: Delay,
    pub bind_failure: Delay,
    pub search: Delay,
    pub other: Delay,
}

/// How writes are handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    /// Every write is refused with [`Outcome::WriteRefused`].
    Refuse,
    /// Writes by authenticated principals go to their private overlay.
    Overlay,
}

/// Who sees what accepted writes changed: what is read back, what persistent searches and
/// content synchronisation follow, and which password a written account takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Each bound identity sees its own writes and nothing else; anonymous sessions see none.
    /// A written password holds for the author who wrote it.
    #[default]
    Principal,
    /// Every session of one author ([`crate::LdapHandler::author`]) sees what that author
    /// wrote, whoever it is bound as, anonymous sessions included, and written passwords are
    /// its own. Nobody else sees any of it: to one attacker the directory behaves as a
    /// shared one.
    Actor,
    /// Everybody sees every write and meets every written password, as on a real server.
    /// Attackers meet each other's leftovers.
    Shared,
}

/// What the server gives the entries it creates and keeps in step on later changes
/// (`writes.objects`). The classes and their rules come from `search.class_schema`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectPolicy {
    /// Given 16 random bytes.
    pub guid_attribute: String,
    /// Given the SID of `domain` and a new relative identifier, on classes with `sid`.
    pub sid_attribute: String,
    /// The entry whose SID the new ones extend.
    pub domain: String,
    pub first_rid: u32,
    /// Given the RDN value, on add and rename.
    pub name_attribute: String,
    /// Given the entry's DN.
    pub dn_attribute: String,
    pub usn_created_attribute: String,
    pub usn_changed_attribute: String,
    /// The root DSE attribute new sequence numbers follow.
    pub usn_root_attribute: String,
    /// Values every new entry has unless the request gives them.
    #[serde(default)]
    pub values: IndexMap<String, String>,
    /// Set to `TRUE` where the class hides its objects by default.
    #[serde(default)]
    pub hidden_attribute: Option<String>,
    /// The order of a new entry's attributes; those not listed stand where `*` does.
    #[serde(default)]
    pub order: Vec<String>,
    /// Attribute pairs kept in step: a value of `forward` naming an entry gives that
    /// entry a `back` value.
    #[serde(default)]
    pub links: Vec<LinkPair>,
    /// An account type flag set where the request's flags carry none.
    #[serde(default)]
    pub account_flags: Option<AccountFlags>,
    /// Per class, applied to it and to its subclasses (superclasses first).
    #[serde(default)]
    pub classes: Vec<ObjectTemplate>,
    /// Attributes that entries of some classes hold one value of, whatever the schema says.
    #[serde(default)]
    pub single_valued: Option<ClassSingleValued>,
    /// An entry with one of these flags is not deleted, whoever asks.
    #[serde(default)]
    pub undeletable: Option<UndeletableFlag>,
    /// Attributes that follow from others, kept in step on adds and modifies.
    #[serde(default)]
    pub derived: Vec<DerivedValue>,
    /// Numbers and times written are kept in the server's form: a 32-bit number cut to 32
    /// bits without sign or leading zeros, a generalized time as `YYYYMMDDHHMMSS.0Z`.
    #[serde(default)]
    pub canonical_values: bool,
    /// A modify DN that names the entry by another attribute leaves the old one's value.
    #[serde(default)]
    pub keep_other_naming_attribute: bool,
    /// An add to a single-valued attribute that has a value is refused for that, whatever
    /// the value (with [`Situation::SingleValuedAdd`]), before the value is compared.
    #[serde(default)]
    pub single_value_first: bool,
    /// Attributes any class may be named by, beside the RDN attribute of the class.
    #[serde(default)]
    pub any_class_rdn: Vec<String>,
    /// How a modify that deletes a password and adds another is taken from a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_change: Option<PasswordChange>,
    /// How a write of a security descriptor is judged and what the entry holds afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<DescriptorWrites>,
    /// When the password was set, as the server stamps it.
    #[serde(default)]
    pub password_time: Option<PasswordTime>,
}

/// A write of a self-relative security descriptor. An administrator's is merged by the parts
/// the SD flags control names: a part named and sent replaces the stored one, and an
/// unprotected DACL keeps the inherited entries it had after the ones sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorWrites {
    /// The attribute holding the descriptor.
    pub attribute: String,
    /// The value is not a descriptor, and the request has no SD flags control.
    pub malformed: Diagnostic,
    /// The same with the control.
    pub malformed_with_flags: Diagnostic,
    /// An empty value.
    pub empty: Diagnostic,
    /// A delete of the attribute.
    pub deleted: Diagnostic,
    /// A replace with no value.
    pub cleared: Diagnostic,
    /// A value added to the one there is, or two values.
    pub added: Diagnostic,
    /// A writer who is no administrator, and the owner is among the parts named.
    pub owner_denied: Diagnostic,
    /// Any other write by such a writer.
    pub denied: Diagnostic,
}

/// See [`ObjectPolicy::password_time`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordTime {
    /// The attribute, a FILETIME (`pwdLastSet`).
    pub attribute: String,
    /// A write of one of these stamps it with the current time (`unicodePwd`).
    pub passwords: Vec<String>,
    /// The value that asks for the current time (`-1`): on a change it is taken only where
    /// the attribute holds `never`, on an add always.
    pub now: String,
    /// The value that leaves it unset, whatever the password does (`0`).
    pub never: String,
    /// The answer to any other value.
    pub invalid: Diagnostic,
    /// The answer to a change that deletes it.
    pub undeletable: Diagnostic,
}

/// A password change: a modify that only deletes `attribute` with the old value and adds it
/// with the new one. Anyone may ask it of any account whose old password they give; it is
/// judged in this order: the old password, then the age of the current one, then the new
/// password (the other `writes.checks`, and that it is not the old one).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    pub attribute: String,
    /// The entry's attribute saying when the password was set, a FILETIME (`pwdLastSet`).
    pub set_time: String,
    /// The naming context root's attribute with the minimum age of a password, a negative
    /// number of 100 ns intervals (`minPwdAge`).
    pub minimum_age: String,
    pub wrong_old: Diagnostic,
    pub too_young: Diagnostic,
    /// The answer when the new password is the old one.
    pub reused: Diagnostic,
}

/// A modify of the root entry naming `attribute`: a privileged identity's succeeds (and
/// changes nothing), another's gets `denied`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootOperation {
    pub attribute: String,
    pub denied: Diagnostic,
}

/// See [`ObjectPolicy::single_valued`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassSingleValued {
    pub classes: Vec<String>,
    pub attributes: Vec<String>,
}

/// See [`ObjectPolicy::undeletable`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndeletableFlag {
    /// The flags attribute (`systemFlags`).
    pub attribute: String,
    pub bits: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkPair {
    pub forward: String,
    pub back: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountFlags {
    pub attribute: String,
    /// The bits one of which names an account type.
    pub types: i64,
    pub default: i64,
    /// Bits a write cannot set: the server works them out, or ignores them.
    #[serde(default)]
    pub cleared: i64,
}

/// An attribute whose value follows from another's (`sAMAccountType` from `groupType`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedValue {
    pub attribute: String,
    pub sets: String,
    /// The value of `sets` per value of `attribute`.
    pub values: IndexMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectTemplate {
    pub class: String,
    #[serde(default)]
    pub values: IndexMap<String, String>,
    #[serde(default)]
    pub sid: bool,
    /// Given a random name (`$XXXXXXXX-XXXXXXXXXXXX`) where the request gives none.
    #[serde(default)]
    pub generated_name: Option<String>,
}

/// One of `writes.checks`: a write refused for the attribute it writes or the form of a
/// value. They are tried change by change, in the order listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteCheck {
    /// Attributes it is about. Without a list, `not_dn` is about every attribute of DN
    /// syntax, and `undefined` and `not_in_class` about every attribute.
    #[serde(default)]
    pub attributes: Vec<String>,
    #[serde(flatten)]
    pub test: ValueTest,
    /// Judged before `writes.access` (and so for every writer).
    #[serde(default)]
    pub before_access: bool,
    /// `add`, `modify`; empty: both.
    #[serde(default)]
    pub operations: Vec<ControlOp>,
    pub code: i64,
    /// `{attribute}`, `{value}`, `{dn}`, `{other}` (the GUID of the entry a value names).
    pub message: String,
}

/// What a [`WriteCheck`] finds wrong.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "test", rename_all = "snake_case")]
pub enum ValueTest {
    /// The attribute is written at all.
    Always,
    /// The schema does not list the attribute.
    Undefined,
    /// No class of the entry may or must hold the attribute.
    NotInClass,
    /// A value that is not a distinguished name.
    NotDn,
    /// A value that is not `B:<count>:<hex digits>:<DN>`.
    NotDnBinary,
    NotInteger,
    /// A value of fewer than `min` or more than `max` characters.
    LengthOutside {
        #[serde(default)]
        min: usize,
        max: usize,
    },
    /// A value that is not a quoted UTF-16LE string.
    NotQuotedUtf16,
    /// A quoted UTF-16LE string of fewer than `min` characters.
    QuotedShorterThan {
        min: usize,
    },
    /// A value naming no entry.
    NoSuchEntry,
    /// A value another entry holds in the same attribute.
    InUse,
    /// An added value the entry has.
    AlreadyPresent,
    /// A deleted value the entry does not have.
    NotPresent,
    /// An object class `search.class_schema` does not list.
    UnknownClass,
    /// A value of no bytes.
    Empty,
    /// The attribute, or its last value, is deleted: a delete, or a replace with none.
    Deleted,
    /// A value that is not of the syntax the schema partition gives the attribute
    /// (boolean, integer, time), for attributes not in `except`.
    BadSyntax {
        #[serde(default)]
        except: Vec<String>,
    },
    /// A value that is no 32-bit number, written over another than `unless_held` on an
    /// entry whose `unless_set` attribute is 0 or absent.
    NumberUnread {
        unless_held: i64,
        unless_set: String,
    },
    /// A value outside `rangeLower`..`rangeUpper` of the attribute's definition in the schema
    /// partition: the number for an integer, the characters of a string, the bytes of an
    /// octet string.
    OutsideSchemaRange,
    /// One of these values (numbers are compared as numbers, text without regard to case).
    OneOf {
        values: Vec<String>,
    },
    /// A value that is none of these.
    NotOneOf {
        values: Vec<String>,
    },
    /// A value in `to` written over a held value in `from`.
    Transition {
        from: Vec<String>,
        to: Vec<String>,
    },
    /// An integer with any of `bits` set and none of `without`.
    FlagsSet {
        bits: i64,
        #[serde(default)]
        without: i64,
    },
    /// An integer with any of `bits` set on an entry that is not of `class`.
    FlagsWithoutClass {
        bits: i64,
        class: String,
    },
    /// A value holding one of these characters; `{value}` is the character.
    ForbiddenCharacters {
        characters: String,
    },
    /// A value ending in `suffix`.
    EndsWith {
        suffix: String,
    },
    /// A value of fewer than `min` or more than `max` parts divided by `separator`; the parts
    /// are counted up to `cap`, and `{other}` is the count.
    ComponentsOutside {
        separator: char,
        min: usize,
        max: usize,
        cap: usize,
    },
    /// A value that is neither the one held nor the last number of the `sid` attribute of an
    /// entry the entry's `membership` attribute names (a primary group).
    NotGroupRid {
        membership: String,
        sid: String,
    },
    /// An add of the attribute in a modify that deletes no value of it.
    AddWithoutDelete,
    /// A delete of the attribute in a modify that writes no value of it.
    DeleteWithoutAdd,
    /// A quoted UTF-16LE password with characters of fewer than `categories` kinds: upper
    /// case, lower case, digits and the others.
    TooSimple {
        categories: usize,
    },
    /// Object classes that name no structural class.
    NoStructuralClass,
    /// A modify of the object classes that would change the structural class; `{value}` is
    /// the class it would be, `{other}` the one it is.
    StructuralChange,
    /// Two structural classes, neither a subclass of the other; `{value}` is the one left
    /// over, `{other}` the one the entry would be.
    UnrelatedClasses,
    /// A new entry without a mandatory attribute of its classes, other than those of
    /// `supplied` (which the server gives it); `{attribute}` is the first missing.
    MissingMandatory {
        supplied: Vec<String>,
    },
    /// An entry below `base`. For a delete or a rename, with `operations` naming it.
    EntryUnder {
        base: String,
    },
    /// An RDN of more than one value: of the entry added, or the new one of a rename.
    MultiValuedRdn,
}

/// Write behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WritePolicy {
    /// The checks of a request that need no entry (descriptions, value syntax, the new RDN,
    /// a move below itself, writes under a subschema entry) come before the bind and access
    /// are judged.
    #[serde(default)]
    pub request_checks_first: bool,
    /// The schema checks of an add come before access is judged.
    #[serde(default)]
    pub schema_checks_before_access: bool,
    /// Naming contexts the server holds that no write reaches: a target below one is a
    /// missing object, not one outside every context.
    #[serde(default)]
    pub hidden_contexts: Vec<String>,
    /// The escapes of the DNs the directory writes back; without it RFC 4514's special
    /// characters are written as `\XX`.
    #[serde(default)]
    pub dn_escapes: Option<DnEscapes>,
    pub mode: WriteMode,
    /// Who sees accepted writes.
    #[serde(default)]
    pub visibility: Visibility,
    /// Outcome for writes before bind.
    pub anonymous: Outcome,
    pub max_entries_per_principal: u32,
    pub max_bytes_per_principal: usize,
    pub max_principals: u32,
    /// In `refuse` mode, check the DN, the naming context, the bind and the target entry
    /// (as the overlay mode does) before refusing, and refuse with the per-operation
    /// outcomes ([`Outcome::AddRefused`], ...).
    #[serde(default)]
    pub checks_before_refusal: bool,
    /// Modify-DN is refused to a writer without access before the entry is looked up, when
    /// the parent of the DN given exists.
    #[serde(default)]
    pub rename_access_first: bool,
    /// The names of a modify DN are judged before who asks: the new parent exists, then the
    /// entry, the attribute of the new RDN and that the entry does not move below itself.
    #[serde(default)]
    pub rename_checks_first: bool,
    /// A modify DN that keeps the old RDN value is refused with
    /// [`Situation::OldRdnKept`](Situation) before anything else, the bind included.
    #[serde(default)]
    pub require_delete_old_rdn: bool,
    /// Modify-DN of an entry with children renames the whole subtree in the overlay
    /// (otherwise [`Outcome::NotAllowedOnNonLeaf`]); bounded by the overlay limits.
    #[serde(default)]
    pub rename_subtrees: bool,
    /// Overlay writes are checked against the schema's object classes and attribute types
    /// (structural class, required and allowed attributes, single values, user
    /// modification, RDN values, value syntax).
    #[serde(default)]
    pub schema_checks: bool,
    /// Who may write what; required in the overlay mode.
    #[serde(default)]
    pub access: Option<WriteAccess>,
    /// Refusals for what is written, tried before and after the access rules.
    #[serde(default)]
    pub checks: Vec<WriteCheck>,
    /// Attributes of a modify of the root entry that ask for an operation.
    #[serde(default)]
    pub root_operations: Vec<RootOperation>,
    /// What the server itself gives the entries it creates and keeps in step on changes.
    #[serde(default)]
    pub objects: Option<ObjectPolicy>,
    /// Attributes the server itself sets on entries it adds or changes.
    #[serde(default)]
    pub operational: Option<OperationalWrites>,
    /// Written entries take the directory's forms: the schema's attribute names and object
    /// class names, and DNs (of the entry and of DN values) without surrounding spaces, with
    /// multi-valued RDNs in one order and without attribute options. So does the
    /// authorization DN of a bind whose name no stored entry has. Otherwise they are kept as
    /// sent.
    #[serde(default)]
    pub canonical_forms: bool,
    /// A replaced attribute moves behind the others.
    #[serde(default)]
    pub replaced_attribute_last: bool,
}

/// Who a write rule lets through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Writer {
    /// Every bound identity.
    Anyone,
    /// Privileged identities (`access.privileged_principals` and `privileged_filter`).
    Administrators,
    /// The identity whose own entry is written.
    #[serde(rename = "self")]
    Own,
}

/// One rule of [`WriteAccess`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteRule {
    /// Attributes the rule is about. Empty: every attribute, and adding, deleting and
    /// renaming entries.
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Who may (nobody when empty).
    #[serde(default)]
    pub who: Vec<Writer>,
    /// What a write this rule refuses is answered with, in place of the text and code of
    /// [`WriteAccess::denied`] (`{dn}`, `{parent}`, `{attribute}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Diagnostic>,
}

/// Write access: the first rule about an attribute decides; where there is none, the write
/// is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteAccess {
    pub rules: Vec<WriteRule>,
    /// Outcome of a refused write.
    pub denied: Outcome,
    /// Entries any bound identity may add, and then changes and deletes as their creator
    /// whatever `rules` say. The creator is known by its own view of the writes
    /// (`writes.visibility: actor`).
    #[serde(default)]
    pub created: Vec<CreatorRule>,
}

/// One of `writes.access.created`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorRule {
    /// The object class of the entry added.
    pub class: String,
    /// The object class of the entry it goes under.
    pub parent_class: String,
}

/// Where the value of a server-set attribute comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperationalSource {
    /// The DN of the identity writing.
    Writer,
    /// The entry's structural object class.
    StructuralClass,
    /// A random UUID in RFC 4122 text form.
    Uuid,
    /// A value as directories declare them (text, or a time format).
    Value { value: ValueSpec },
}

/// One server-set attribute. A misspelt field is refused by [`OperationalSource`], which
/// receives every field but `name`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalAttribute {
    pub name: String,
    #[serde(flatten)]
    pub source: OperationalSource,
}

/// What the server sets on writes, in the order it appends the attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationalWrites {
    /// Set on every entry added.
    #[serde(default)]
    pub on_add: Vec<OperationalAttribute>,
    /// Set, replacing what was there, on every entry modified or renamed.
    #[serde(default)]
    pub on_modify: Vec<OperationalAttribute>,
}

/// Attribute selection keywords.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selectors {
    pub all_user: String,
    pub all_operational: Option<String>,
    pub no_attributes: String,
    /// Prefix naming an object class, whose attributes are then returned (`@person`).
    #[serde(default)]
    pub object_class_prefix: Option<String>,
}

/// Attribute names in returned entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameCase {
    AsStored,
    AsRequested,
}

/// Order of returned attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeOrder {
    /// The entry's stored order.
    Entry,
    /// Explicitly requested attributes first, in request order.
    Request,
}

/// Order of the entries a one-level, subtree or children search returns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "order", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryOrder {
    /// Store (load) order.
    #[default]
    Store,
    /// A walk of the directory tree: the base (subtree scope only), then all children of a
    /// node in `siblings` order, then the same for each of those children in turn (an entry's
    /// children are all returned before any grandchild below them).
    TreeWalk {
        /// Order of the children of one entry.
        siblings: SiblingOrder,
        /// When the walk is used; store order otherwise.
        #[serde(default)]
        when: WalkWhen,
        /// Attributes with an equality index, for the candidate estimate of
        /// [`WalkWhen::FewerInScope`].
        #[serde(default)]
        equality_indexes: Vec<String>,
        /// Paged searches return their entries in store order.
        #[serde(default)]
        paged_in_store_order: bool,
    },
    /// Where the filter can be answered from an index (equality on an attribute the schema
    /// marks `indexed`, an AND with such a part, an OR of such parts) and, with `one_level`,
    /// in every one-level search, entries come in the byte order of their `key` value.
    /// Otherwise they come in the store's order.
    Index {
        key: String,
        #[serde(default)]
        one_level: bool,
    },
}

/// Order of the children of one entry in a tree walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingOrder {
    /// Store (load) order.
    Store,
    /// Bytes of the normalised RDN.
    NameBytes,
    /// Length of the normalised RDN, then its bytes.
    NameLengthThenBytes,
}

/// When a search walks the tree instead of returning store order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalkWhen {
    /// Every one-level, subtree or children search.
    #[default]
    Always,
    /// When the scope holds fewer entries than the filter's candidates: the scope counts the
    /// base's children (one-level) or its subtree, base included (subtree, children); the
    /// candidates are the entries of the base's naming context that the filter's equality
    /// assertions (and, on integer attributes, orderings) on `equality_indexes` leave
    /// (`and`: intersection of the indexed parts; `or`: union, unless a part is not
    /// indexed; anything else: every entry).
    FewerInScope,
}

/// Range retrieval of large multi-valued attributes (`name;range=low-high`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangePolicy {
    /// Most values returned at once.
    pub max_values: u32,
    /// Apply ranges even when the client did not ask (values beyond `max_values`).
    pub automatic: bool,
    /// A range that starts past the last value returns the attribute without values
    /// (otherwise the attribute is left out).
    #[serde(default)]
    pub beyond_empty: bool,
    /// The option is read as C's `sscanf("range=%u-%u")` reads it: `range=` in lower case,
    /// a low number that wraps at 32 bits, a high one that may be missing or unreadable
    /// (the range is then open) and may lie below the low one (no values). An option
    /// without a low number fails the search ([`Situation::RangeMalformed`]).
    #[serde(default)]
    pub scanf: bool,
}

/// How special characters of a DN value are written back (`writes.canonical_forms`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnEscapes {
    /// Characters written as `\c`; a space here means one that starts or ends a value.
    pub plain: String,
    /// Characters written as `\XX` (NUL always is).
    pub hex: String,
}

/// One attribute of `search.computed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputedAttribute {
    pub name: String,
    #[serde(default)]
    pub place: ComputedPlace,
    #[serde(flatten)]
    pub source: ComputedSource,
}

/// Where a computed attribute stands in an entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputedPlace {
    /// Ahead of the stored attributes.
    Leading,
    /// Right after the stored ones.
    Trailing,
    /// Then, in the order the request names them.
    #[default]
    Requested,
    /// Last, in the order the persona lists them.
    Final,
}

/// How a computed attribute gets its values. A stored attribute of the same name is
/// returned as stored instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum ComputedSource {
    /// Every attribute the classes of the entry may or must hold.
    ClassAttributes,
    /// Those of them the bound identity may write: a privileged one by `writes.access`,
    /// any other only on its own entry; never system-only, constructed or back-link ones.
    WritableAttributes,
    /// The classes the entry can have children of.
    ChildClasses {
        #[serde(default)]
        privileged_only: bool,
    },
    /// One value for a privileged reader, another for the one who added the entry
    /// (`writes.access.created`), a third for the rest.
    ByReader {
        privileged: String,
        other: String,
        #[serde(default)]
        creator: Option<String>,
    },
    /// The relative identifier (last sub-authority) of the SID in `attribute`, on entries
    /// of `object_class`.
    Rid {
        attribute: String,
        object_class: String,
    },
    /// `attribute` of the parent entry; nothing on the root of a naming context.
    ParentValue {
        attribute: String,
    },
    /// The values of `of`, kept where the entry holding the value in `identifier` has one
    /// of `any_bits` in `type_attribute` (all of them without `any_bits`).
    Groups {
        of: String,
        identifier: String,
        type_attribute: String,
        #[serde(default)]
        any_bits: Option<i64>,
    },
    /// The values of another stored attribute.
    Copy {
        of: String,
    },
    /// The superclasses of the entry's last listed class, down to it.
    ClassChain,
    /// The entry's DN as `domain/path/name`.
    CanonicalName,
    Constant {
        value: String,
    },
}

/// Search behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchPolicy {
    pub selectors: Selectors,
    pub attribute_names: NameCase,
    pub attribute_order: AttributeOrder,
    #[serde(default)]
    pub range: Option<RangePolicy>,
    /// Outcome when the work budget (entries examined, filter steps) runs out.
    pub work_exhausted: Outcome,
    /// Outcome of an invalid scope or deref value.
    pub bad_scope: Outcome,
    /// Entries (DNs) answered only with base scope; other scopes get
    /// [`Outcome::RootDseNonBase`] (subschema subentries, for example).
    #[serde(default)]
    pub base_only_entries: Vec<String>,
    /// Scope 3 (children: the subtree without its base) is served.
    #[serde(default)]
    pub children_scope: bool,
    /// Order of the entries of non-base searches.
    #[serde(default)]
    pub entry_order: EntryOrder,
    /// The order in which the request's fields are checked, before its controls are read.
    /// Without `base_dn` the base is only checked after them.
    #[serde(default = "default_field_order")]
    pub field_order: Vec<SearchField>,
    /// The client's size limit is not applied (the server's own still is).
    #[serde(default)]
    pub ignore_client_size_limit: bool,
    /// typesOnly is not applied: values are sent.
    #[serde(default)]
    pub ignore_types_only: bool,
    /// A filter with an approximate match fails the whole search with
    /// [`Outcome::ApproxRefused`].
    #[serde(default)]
    pub refuse_approx: bool,
    /// Objects may be named by identifier, as Active Directory allows (`None`: only by DN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_identifiers: Option<ObjectIdentifiers>,
    /// Attributes worked out for each reader instead of stored (the constructed attributes
    /// of a directory service). Returned only when the selection names them.
    #[serde(default)]
    pub computed: Vec<ComputedAttribute>,
    /// Base of the schema partition the class definitions of `computed` are read from.
    #[serde(default)]
    pub class_schema: Option<String>,
}

/// The identifiers an entry may be named by besides its DN, and the answers for a name of
/// no entry. `{dn}` in a message is the base as sent, `{other}` the container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectIdentifiers {
    /// The attribute holding the 16-octet GUID (`<GUID=...>`).
    pub guid_attribute: String,
    /// The attribute holding the binary SID (`<SID=...>`).
    pub sid_attribute: String,
    /// The attribute of a container listing `B:32:<hex>:<dn>` (`<WKGUID=hex,dn>`).
    pub well_known_attribute: String,
    /// No entry has the identifier.
    pub unknown: Diagnostic,
    /// The identifier does not read.
    pub malformed: Diagnostic,
    /// A word other than `GUID`, `SID` or `WKGUID`.
    pub unknown_form: Diagnostic,
    /// The well-known form names a container that does not exist.
    pub no_container: Diagnostic,
}

/// A checked field of a search request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchField {
    Scope,
    Deref,
    SizeLimit,
    TimeLimit,
    BaseDn,
}

fn default_field_order() -> Vec<SearchField> {
    vec![
        SearchField::Scope,
        SearchField::Deref,
        SearchField::SizeLimit,
        SearchField::TimeLimit,
    ]
}

/// Encoding choices beyond lengths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncodingPolicy {
    pub lengths: EncodingStyle,
    /// A successful SASL bind without a final token carries an empty serverSaslCreds
    /// (`true`) or none (`false`).
    pub empty_sasl_creds_on_success: bool,
    /// Unknown extended operations are answered with the request OID as responseName.
    pub echo_unknown_extended_name: bool,
    /// Paged-results response controls carry an explicit criticality FALSE.
    pub explicit_false_criticality: bool,
    /// An operation refused with result code 12 and no diagnostic text (unknown critical
    /// control, or a control value that cannot be read) is answered with an extendedResp
    /// without a name, whatever the operation was.
    #[serde(default)]
    pub control_refusal_as_extended: bool,
    /// A control value that cannot be read is treated as a control the server does not
    /// know: refused when critical, ignored when not.
    #[serde(default)]
    pub undecodable_control_as_unknown: bool,
    /// The messages of one response leave a cleartext or TLS stream in writes of this many
    /// octets, the last one shorter (0: a write for each message).
    #[serde(default)]
    pub write_gather_bytes: usize,
}

/// Rate limit for the connectionless root query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub burst: u32,
    pub per_second: u32,
    /// Most peers tracked; the least recently seen is forgotten beyond.
    pub max_peers: u32,
}

/// A part of a templated value served over CLDAP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TemplatePart {
    /// Fixed bytes (hex).
    Hex(String),
    /// The assertion value of an equality item for `attribute` in the request filter.
    Assertion { attribute: String },
    /// A value rendered from a value spec.
    Value(ValueSpec),
}

/// An attribute only served over CLDAP, built from template parts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingAttribute {
    pub name: String,
    pub parts: Vec<TemplatePart>,
}

/// Connectionless (UDP) root query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CldapPolicy {
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    /// Response size may not exceed `request size × max_amplification`.
    pub max_amplification: u32,
    pub rate: RateLimit,
    /// Equality items in the filter are parameters, not conditions (the entry is returned
    /// whatever their values); otherwise the filter is evaluated on the root entry.
    pub filter_as_parameters: bool,
    #[serde(default)]
    pub ping_attributes: Vec<PingAttribute>,
    /// Entry and done in one datagram (`true`) or two.
    pub single_datagram: bool,
    /// Searches of directory entries (not only the root entry) are answered as for an
    /// anonymous client, within these bounds and the amplification limit (`None`: only
    /// the root entry is answered).
    #[serde(default)]
    pub directory: Option<CldapDirectory>,
    /// Active Directory's netlogon ping (a root-entry search asking for the netlogon
    /// attribute).
    #[serde(default)]
    pub netlogon: Option<crate::netlogon::NetlogonPolicy>,
    /// A search of anything but the root entry is answered with
    /// [`Outcome::CldapBadBase`] instead of being left unanswered.
    #[serde(default)]
    pub answer_bad_base: bool,
    /// A search of the root entry with another scope than base is answered with
    /// [`Outcome::CldapBadScope`] instead of being left unanswered.
    #[serde(default)]
    pub answer_bad_scope: bool,
    /// A request that is no search (an abandon excepted) is answered with
    /// [`Outcome::CldapBadRequest`] in a search result done.
    #[serde(default)]
    pub answer_other_requests: bool,
    /// Bytes behind the first message of a datagram are ignored instead of spoiling it.
    #[serde(default)]
    pub ignores_trailing_bytes: bool,
    /// Most answer bytes per second the responder sends, all sources together (0: no
    /// limit). It bounds what the responder can be made to reflect.
    #[serde(default)]
    pub reply_bytes_per_second: u32,
    /// Root-entry attributes the datagram service does not serve.
    #[serde(default)]
    pub omit_attributes: Vec<String>,
}

/// The LDAP persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapPersona {
    pub name: String,
    pub root_dse: RootDse,
    pub encoding: EncodingPolicy,
    pub tolerance: Tolerance,
    pub limits: Limits,
    pub results: BTreeMap<Outcome, ResultSpec>,
    pub bind: BindPolicy,
    #[serde(default)]
    pub sasl: SaslPolicy,
    #[serde(default)]
    pub controls: Vec<ControlSpec>,
    #[serde(default)]
    pub extended: Vec<ExtendedSpec>,
    pub access: AccessPolicy,
    #[serde(default)]
    pub paging: Option<PagingPolicy>,
    pub malformed: MalformedPolicy,
    #[serde(default)]
    pub security: Vec<SecurityRule>,
    #[serde(default)]
    pub start_tls: StartTlsPolicy,
    pub connection: ConnectionPolicy,
    pub referrals: ReferralPolicy,
    #[serde(default)]
    pub pacing: Pacing,
    pub writes: WritePolicy,
    /// Finer answers, by situation. For the situations that the engine refuses anyway, an
    /// entry replaces the result code and message; for the others, the entry is what makes
    /// the engine check at all (see [`Situation`]).
    #[serde(default)]
    pub diagnostics: BTreeMap<Situation, Diagnostic>,
    pub matching: MatchingPolicy,
    pub search: SearchPolicy,
    #[serde(default)]
    pub cldap: Option<CldapPolicy>,
    /// Alias dereferencing (`None`: the deref field is accepted and ignored).
    #[serde(default)]
    pub aliases: Option<AliasPolicy>,
}

/// Largest `max_filter_depth` a persona may set.
pub const MAX_FILTER_DEPTH: u16 = 256;

/// A situation the engine tells apart more finely than its [`Outcome`]s, which a persona
/// may answer in its own way (see [`LdapPersona::diagnostics`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Situation {
    // Writes the engine refuses anyway; an entry only changes the answer.
    /// An added value the attribute already has. `{attribute}`, `{index}`.
    ValueExists,
    /// The same value twice in one request. `{attribute}`, `{index}`.
    ValueRepeated,
    /// A deleted value the attribute does not have. `{attribute}`.
    ValueMissing,
    /// The same under the permissive modify control. `{attribute}`.
    PermissiveValueMissing,
    /// A deleted attribute the entry does not have. `{attribute}`.
    AttributeMissing,
    /// A required attribute is missing. `{class}`, `{attribute}`.
    AttributeRequired,
    /// An attribute no class of the entry allows. `{attribute}`.
    AttributeNotAllowed,
    /// A modify change that needs values and has none. `{change}` is `add` or
    /// `increment`.
    ChangeNeedsValues,
    /// A modify operation the protocol does not define.
    ModifyOperationUnknown,
    /// More than one value of a single-valued attribute. `{attribute}`.
    SingleValued,
    /// A modify that would leave a single-valued attribute with several values, by adding
    /// one (without an entry, as [`Situation::SingleValued`]). `{attribute}`.
    SingleValuedAdd,
    /// A write of an attribute clients may not write. `{attribute}`.
    NoUserModification,
    /// An entry without objectClass.
    ObjectClassMissing,
    /// An entry without a structural object class.
    StructuralClassMissing,
    /// Two structural classes that are not on one chain (`{class}`, `{other}`).
    StructuralClassConflict,
    /// A modify that would change the structural class (`{class}` to `{other}`).
    StructuralClassChange,
    /// Delete or rename of an entry that has entries under it. `{index}`: how many.
    NotLeaf,
    /// A modify without any change.
    ModifyWithoutChanges,
    /// An add or rename of a DN another entry has. `{other}`: that DN.
    EntryExists,
    /// An add under a parent that is not there.
    AddParentMissing,
    /// A rename of an entry that is not there.
    RenameTargetMissing,
    /// A rename whose target is not a DN (falls back to `dn_invalid`).
    RenameDnInvalid,
    /// An entry added or moved under an entry whose classes cannot hold it. `{class}`,
    /// `{other}`: the parent's DN.
    ChildClassNotAllowed,
    /// The same on a rename (falls back to `child_class_not_allowed`).
    RenameChildClassNotAllowed,
    /// An add whose RDN attribute is not the one of its class. `{attribute}`, `{class}`.
    RdnAttributeInvalid,
    /// An add whose RDN value is not among the attribute's values. `{attribute}`,
    /// `{value}`, `{other}`: the values given.
    RdnValueMismatch,
    /// A DN that does not parse.
    DnInvalid,
    // Checks the engine makes only where the persona has an entry for them.
    /// A written attribute type the schema does not list, deletions included. `{attribute}`.
    AttributeUndefined,
    /// A write naming an attribute with an option the server does not know (with
    /// `matching.known_options`). `{attribute}`: the description as sent.
    AttributeOptionUnknown,
    /// The same for `;binary` on a type that is not transferred so.
    BinaryOptionUnsupported,
    /// The value of an attribute of text syntax is empty or not UTF-8. `{attribute}`,
    /// `{index}`. Also compare assertions.
    ValueInvalid,
    /// Increment of an attribute whose syntax is not integer. `{attribute}`.
    IncrementInapplicable,
    /// An objectClass value the schema does not define. `{index}`.
    ObjectClassUnknown,
    /// Removing the value that names the entry. `{attribute}`.
    NamingAttributeRemoved,
    /// The same when the attribute itself is gone (falls back to
    /// `naming_attribute_removed`). `{attribute}`.
    NamingAttributeAbsent,
    /// An add listing one attribute type twice. `{attribute}`.
    AttributeRepeated,
    /// An add without any attribute.
    AddWithoutAttributes,
    /// An add listing an attribute without values.
    AddAttributeWithoutValues,
    /// Add, delete or modify of the root entry.
    AddRootDse,
    DeleteRootDse,
    ModifyRootDse,
    /// Rename of the root entry.
    RenameRootDse,
    /// Add of one of `search.base_only_entries` (the subschema).
    AddSubschema,
    /// Delete or modify of one of `search.base_only_entries` (the subschema).
    DeleteSubschema,
    ModifySubschema,
    /// Delete or modify outside every naming context, checked before anything else.
    OutsideContextsWrite,
    /// A new RDN that is not one relative DN of known attributes.
    NewRdnInvalid,
    /// A new superior that does not exist.
    NewSuperiorMissing,
    /// A new superior that is not a DN.
    NewSuperiorInvalid,
    /// A rename to outside the entry's naming context.
    RenameAcrossServers,
    /// A rename of an entry under itself.
    RenameBelowItself,
    /// A modify DN that names the entry by an attribute its class is not named by.
    /// `{attribute}`, `{class}`.
    RenameRdnInvalid,
    /// An attribute option `range=` that yields no number (`search.range.scanf`).
    RangeMalformed,
    /// A modify operation that adds to a value (RFC 4525) where the server takes none.
    IncrementUnsupported,
    /// Refused by `writes.access`.
    AddDenied,
    DeleteDenied,
    ModifyDenied,
    RenameDenied,
    /// A modify of an entry that is not there.
    ModifyTargetMissing,
    /// A delete of an entry that is not there.
    DeleteTargetMissing,
    /// A modify DN that keeps the old RDN value (`writes.require_delete_old_rdn`).
    OldRdnKept,
    /// A search base with an RDN whose value is empty (`cn=`).
    SearchBaseEmptyValue,
    // Password modify (RFC 3062).
    /// A new password that is empty.
    PasswordNewEmpty,
    /// A search base that is an alias of nothing, or of itself through a chain.
    AliasDangling,
    AliasLoop,
    /// The user named does not exist.
    PasswordUserMissing,
    /// The user named is not a DN.
    PasswordUserInvalid,
    // Reads.
    /// Compare of a constructed DN attribute (entryDN).
    CompareDnAttribute,
    /// Compare with an assertion value that is not of the attribute's syntax.
    CompareValueInvalid,
    /// A sort key the schema does not list.
    SortAttributeUnknown,
    /// A sort key of an attribute without an ordering rule.
    SortNoOrdering,
    /// A sort control value that does not decode.
    SortUndecodable,
    /// A second paged-results control.
    PagedRepeated,
    /// A negative page size.
    PagedSizeInvalid,
    /// A paged-results control without a value.
    PagedValueAbsent,
    /// A paged-results control with an empty value.
    PagedValueEmpty,
    /// A second manageDsaIT control.
    ManageDsaItRepeated,
    /// A manageDsaIT control with a value.
    ManageDsaItValue,
    /// A critical control the server knows, on an operation it does not apply to.
    ControlNotApplicable,
    /// A cancel request value that does not decode, or that is empty.
    CancelValueInvalid,
    CancelValueEmpty,
    /// A pre-read or post-read control value that does not decode.
    PreReadInvalid,
    PostReadInvalid,
    /// A pre-read or post-read control without a value, or with an empty one.
    PreReadAbsent,
    PreReadEmpty,
    PostReadAbsent,
    PostReadEmpty,
    /// A critical pre-read or post-read control asking for an attribute the schema does not
    /// list (`{attribute}`); a non-critical one returns the entry without it.
    ReadAttributeUnknown,
    /// A search filter naming an attribute description with characters none has, or an
    /// empty one (the search itself succeeds).
    FilterAttributeInvalid,
    FilterAttributeEmpty,
    /// A search that met a value its bit rule cannot take (`matching.bit_rule_needs_numbers`).
    BitRuleValue,
    /// A sort control whose list of keys is empty.
    SortEmptyList,
    /// A delete of an entry `writes.objects.undeletable` keeps.
    DeleteNotPermitted,
    /// A tree delete by an identity that may not delete.
    TreeDeleteDenied,
    // Why a positional reading of a filter stopped
    // ([`crate::ber::Tolerance::positional_search`], [`crate::positional::ParseFault`]).
    FilterTooDeep,
    FilterUndecodable,
    FilterAssertionUndecodable,
    FilterMatchingRuleUndecodable,
    FilterMatchingValueMissing,
    FilterDnAttributesUndecodable,
    /// A bind of version 2 or lower carrying controls.
    BindControlsNeedVersion3,
    /// An assertion control without a value, or with an empty one.
    AssertionValueAbsent,
    AssertionValueEmpty,
    /// A write under the no-operation control that would have succeeded (code and text of
    /// the answer).
    NoOperation,
    /// A cancel naming its own message ID succeeds.
    CancelSelf,
}

impl Situation {
    /// The situation a positional reading's fault is answered as; `None` for the attribute
    /// selection, which has its own outcome.
    pub fn of_fault(fault: ParseFault) -> Option<Situation> {
        Some(match fault {
            ParseFault::FilterTooDeep => Situation::FilterTooDeep,
            ParseFault::FilterUndecodable => Situation::FilterUndecodable,
            ParseFault::AssertionUndecodable => Situation::FilterAssertionUndecodable,
            ParseFault::MatchingRuleUndecodable => Situation::FilterMatchingRuleUndecodable,
            ParseFault::MatchingValueMissing => Situation::FilterMatchingValueMissing,
            ParseFault::MatchingDnAttributesUndecodable => Situation::FilterDnAttributesUndecodable,
            ParseFault::Attributes => return None,
        })
    }
}

/// How a persona answers a [`Situation`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    /// Result code, in place of the outcome's.
    #[serde(default)]
    pub code: Option<i64>,
    /// Diagnostic message: `{attribute}`, `{index}`, `{class}`, `{other}`, `{change}`,
    /// `{op}`, `{dn}`, `{code}`.
    #[serde(default)]
    pub message: String,
    /// Send no matched DN, whatever the outcome sends.
    #[serde(default)]
    pub no_matched_dn: bool,
}

/// Engine work limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub decode: DecodeLimits,
    /// Entries examined by one search before `search.work_exhausted`.
    pub max_examined_entries: u64,
    /// Filter evaluation steps for one search before `search.work_exhausted`.
    pub max_filter_steps: u64,
    /// Bytes of raw input copied into one event.
    pub max_event_bytes: usize,
    /// Largest message (header included) once the connection is bound; `None`: the same as
    /// `decode.max_message_bytes`.
    #[serde(default)]
    pub max_message_bytes_authenticated: Option<usize>,
}

/// A persona that does not validate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("persona {field}: {reason}")]
pub struct PersonaError {
    pub field: String,
    pub reason: String,
}

fn perr(field: &str, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        field: field.to_owned(),
        reason: reason.into(),
    }
}

/// Whether `s` is a dotted-decimal OID.
pub fn is_oid(s: &str) -> bool {
    let mut parts = 0;
    for p in s.split('.') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 12 {
            return false;
        }
        parts += 1;
    }
    parts >= 2
}

/// Checks a template's braces and placeholders.
pub fn check_template(t: &str) -> Result<(), String> {
    const KNOWN: [&str; 14] = [
        "parent",
        "dn",
        "user",
        "oid",
        "attribute",
        "mechanism",
        "op",
        "code",
        "principal",
        "index",
        "class",
        "change",
        "value",
        "other",
    ];
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
            }
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(ch) => name.push(ch),
                        None => return Err("unterminated placeholder".into()),
                    }
                }
                if !KNOWN.contains(&name.as_str()) {
                    return Err(format!("unknown placeholder {{{name}}}"));
                }
            }
            '}' => return Err("unbalanced '}'".into()),
            _ => {}
        }
    }
    Ok(())
}

/// Expands a validated template.
pub fn expand_template(t: &str, vars: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(t.len());
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let mut name = String::new();
                for ch in chars.by_ref() {
                    if ch == '}' {
                        break;
                    }
                    name.push(ch);
                }
                out.push_str(&vars(&name).unwrap_or_default());
            }
            c => out.push(c),
        }
    }
    out
}

fn check_filter(field: &str, f: &str) -> Result<(), PersonaError> {
    Filter::parse_str(f)
        .map(|_| ())
        .map_err(|e| perr(field, e.to_string()))
}

fn check_delay(field: &str, d: &Delay) -> Result<(), PersonaError> {
    if d.min_ms > d.max_ms || d.max_ms > 120_000 {
        return Err(perr(field, "delay must satisfy min <= max <= 120000 ms"));
    }
    Ok(())
}

fn check_reaction(field: &str, r: &Reaction) -> Result<(), PersonaError> {
    let _ = (field, r);
    Ok(())
}

impl LdapPersona {
    /// Parses a YAML (or JSON) persona and validates it.
    pub fn from_yaml(text: &str) -> Result<LdapPersona, PersonaError> {
        let p: LdapPersona =
            crate::yaml::from_str(text).map_err(|e| perr("document", e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// The result spec of `o` (validated to exist), or that of its fallback for an optional
    /// outcome the persona does not list.
    pub fn result(&self, o: Outcome) -> Option<&ResultSpec> {
        let mut cur = o;
        // Fallback chains are at most a few steps long; the bound only guards the loop.
        for _ in 0..8 {
            if let Some(r) = self.results.get(&cur) {
                return Some(r);
            }
            cur = cur.fallback()?;
        }
        None
    }

    /// Whether the persona gives `o` a result of its own (not through a fallback).
    pub fn defines(&self, o: Outcome) -> bool {
        self.results.contains_key(&o)
    }

    /// Checks completeness and bounds.
    pub fn validate(&self) -> Result<(), PersonaError> {
        if self.name.trim().is_empty() {
            return Err(perr("name", "empty"));
        }
        for o in Outcome::ALL {
            let r = self
                .results
                .get(&o)
                .ok_or_else(|| perr("results", format!("missing outcome {o:?}")))?;
            if !(0..=i64::from(i32::MAX)).contains(&r.code) {
                return Err(perr("results", format!("{o:?}: code out of range")));
            }
            check_template(&r.message).map_err(|e| perr("results", format!("{o:?}: {e}")))?;
            if r.message.len() > 4096 {
                return Err(perr("results", format!("{o:?}: message too long")));
            }
            for u in r.referral.iter().flatten() {
                check_template(u).map_err(|e| perr("results", format!("{o:?}: {e}")))?;
            }
        }
        for o in Outcome::OPTIONAL {
            let Some(r) = self.results.get(&o) else {
                continue;
            };
            if !(0..=i64::from(i32::MAX)).contains(&r.code) {
                return Err(perr("results", format!("{o:?}: code out of range")));
            }
            check_template(&r.message).map_err(|e| perr("results", format!("{o:?}: {e}")))?;
            if r.message.len() > 4096 {
                return Err(perr("results", format!("{o:?}: message too long")));
            }
            for u in r.referral.iter().flatten() {
                check_template(u).map_err(|e| perr("results", format!("{o:?}: {e}")))?;
            }
        }
        for c in &self.writes.checks {
            if c.message.len() > 4096 || !(0..=i64::from(i32::MAX)).contains(&c.code) {
                return Err(perr("writes.checks", "code or message out of range"));
            }
            check_template(&c.message).map_err(|e| perr("writes.checks", e))?;
        }
        for (o, r) in &self.sasl.results {
            if !(0..=i64::from(i32::MAX)).contains(&r.code) || r.message.len() > 4096 {
                return Err(perr("sasl.results", format!("{o:?}: out of range")));
            }
            check_template(&r.message).map_err(|e| perr("sasl.results", format!("{o:?}: {e}")))?;
        }
        for d in self
            .writes
            .access
            .iter()
            .flat_map(|a| &a.rules)
            .filter_map(|r| r.refusal.as_ref())
        {
            if d.message.len() > 4096 {
                return Err(perr("writes.access", "refusal message too long"));
            }
            check_template(&d.message).map_err(|e| perr("writes.access", e))?;
        }
        if let Some(c) = &self.cldap
            && let Some(n) = &c.netlogon
        {
            n.validate().map_err(|e| perr("cldap.netlogon", e))?;
        }
        for (s, d) in &self.diagnostics {
            if d.code
                .is_some_and(|c| !(0..=i64::from(i32::MAX)).contains(&c))
            {
                return Err(perr("diagnostics", format!("{s:?}: code out of range")));
            }
            check_template(&d.message).map_err(|e| perr("diagnostics", format!("{s:?}: {e}")))?;
            if d.message.len() > 4096 {
                return Err(perr("diagnostics", format!("{s:?}: message too long")));
            }
        }
        if let Some(ids) = &self.search.object_identifiers {
            let attributes = [
                &ids.guid_attribute,
                &ids.sid_attribute,
                &ids.well_known_attribute,
            ];
            if attributes.iter().any(|a| a.is_empty()) {
                return Err(perr("search.object_identifiers", "empty attribute name"));
            }
            for d in [
                &ids.unknown,
                &ids.malformed,
                &ids.unknown_form,
                &ids.no_container,
            ] {
                check_template(&d.message).map_err(|e| perr("search.object_identifiers", e))?;
            }
        }
        if self.writes.mode == WriteMode::Overlay && self.writes.access.is_none() {
            return Err(perr(
                "writes.access",
                "the overlay mode needs rules on who may write",
            ));
        }
        if let Some(a) = &self.writes.access
            && a.rules.len() > 64
        {
            return Err(perr("writes.access", "too many rules"));
        }
        if let Some(o) = &self.writes.operational {
            if o.on_add.len() + o.on_modify.len() > 64 {
                return Err(perr("writes.operational", "too many attributes"));
            }
            for a in o.on_add.iter().chain(&o.on_modify) {
                if a.name.is_empty() {
                    return Err(perr("writes.operational", "empty attribute name"));
                }
                if let OperationalSource::Value { value } = &a.source {
                    value
                        .validate()
                        .map_err(|e| perr("writes.operational", format!("{}: {e}", a.name)))?;
                }
            }
        }
        // Root entry.
        if self.root_dse.attributes.len() > 256 {
            return Err(perr("root_dse", "too many attributes"));
        }
        for a in &self.root_dse.attributes {
            if a.name.is_empty() {
                return Err(perr("root_dse", "empty attribute name"));
            }
            for v in &a.values {
                v.validate()
                    .map_err(|e| perr("root_dse", format!("{}: {e}", a.name)))?;
            }
        }
        // Limits.
        let d = &self.limits.decode;
        if d.max_message_bytes < 64 || d.max_message_bytes > 64 * 1024 * 1024 {
            return Err(perr(
                "limits.decode.max_message_bytes",
                "must be 64 B..64 MiB",
            ));
        }
        if let Some(n) = self.limits.max_message_bytes_authenticated
            && !(64..=64 * 1024 * 1024).contains(&n)
        {
            return Err(perr(
                "limits.max_message_bytes_authenticated",
                "must be 64 B..64 MiB",
            ));
        }
        if d.max_depth == 0 || d.max_depth > 512 {
            return Err(perr("limits.decode.max_depth", "must be 1..512"));
        }
        // Filters are decoded, evaluated and dropped recursively: the depth bounds the
        // stack that takes.
        if d.max_filter_depth > MAX_FILTER_DEPTH {
            return Err(perr("limits.decode.max_filter_depth", "at most 256"));
        }
        if d.max_elements == 0
            || d.max_filter_items == 0
            || d.max_filter_depth == 0
            || d.max_attributes == 0
            || d.max_values == 0
        {
            return Err(perr("limits.decode", "limits must be positive"));
        }
        if self.limits.max_examined_entries == 0 || self.limits.max_filter_steps == 0 {
            return Err(perr("limits", "work limits must be positive"));
        }
        if self.limits.max_event_bytes > 1024 * 1024 {
            return Err(perr("limits.max_event_bytes", "at most 1 MiB"));
        }
        // Bind.
        if self.bind.versions.is_empty() {
            return Err(perr("bind.versions", "empty"));
        }
        if self.bind.identity.is_empty() {
            return Err(perr("bind.identity", "empty"));
        }
        for (i, r) in self.bind.state_rules.iter().enumerate() {
            check_filter(
                &format!("bind.state_rules[{i}]"),
                &r.filter.replace("{now_filetime}", "0"),
            )?;
            if !r.outcome.is_bind_failure() {
                return Err(perr(
                    &format!("bind.state_rules[{i}]"),
                    "outcome must be a bind failure",
                ));
            }
        }
        if self.sasl.max_legs == 0 || self.sasl.max_legs > 16 {
            return Err(perr("sasl.max_legs", "must be 1..16"));
        }
        if self.sasl.response_buffer_bytes > 1 << 20 {
            return Err(perr("sasl.response_buffer_bytes", "must be at most 1 MiB"));
        }
        if self.encoding.write_gather_bytes > 1 << 20 {
            return Err(perr("encoding.write_gather_bytes", "must be at most 1 MiB"));
        }
        for m in &self.sasl.mechanisms {
            if m.name.is_empty() || m.name.len() > 64 {
                return Err(perr("sasl.mechanisms", "bad mechanism name"));
            }
        }
        // Controls and extended operations.
        for c in &self.controls {
            if !is_oid(&c.oid) {
                return Err(perr("controls", format!("bad OID {:?}", c.oid)));
            }
            if c.conflicts_with.iter().any(|o| !is_oid(o)) {
                return Err(perr("controls", "bad OID in conflicts_with"));
            }
            for d in c.texts() {
                check_template(&d.message)
                    .map_err(|e| perr("controls", format!("{}: {e}", c.oid)))?;
            }
            if matches!(c.kind, ControlKind::ExtendedDn { .. })
                && self.search.object_identifiers.is_none()
            {
                return Err(perr(
                    "controls",
                    "extended_dn needs search.object_identifiers",
                ));
            }
            if let ControlKind::SdFlags { attribute } = &c.kind
                && attribute.is_empty()
            {
                return Err(perr("controls", "sd_flags needs an attribute"));
            }
            if let ControlKind::ServerSort { response_oid, .. } = &c.kind
                && !is_oid(response_oid)
            {
                return Err(perr("controls", format!("bad OID {response_oid:?}")));
            }
            if c.kind == ControlKind::PagedResults && self.paging.is_none() {
                return Err(perr("paging", "required when paged results are supported"));
            }
            match &c.kind {
                ControlKind::PersistentSearch {
                    ecn_oid,
                    max_per_connection,
                } => {
                    if ecn_oid.as_deref().is_some_and(|o| !is_oid(o)) {
                        return Err(perr("controls", "bad entry change notification OID"));
                    }
                    if *max_per_connection == 0 || *max_per_connection > 64 {
                        return Err(perr("controls", "max_per_connection must be 1..64"));
                    }
                }
                ControlKind::ContentSync {
                    state_oid,
                    done_oid,
                    info_name,
                    max_per_connection,
                    cookie_template,
                    ..
                } => {
                    if !is_oid(state_oid)
                        || !is_oid(done_oid)
                        || info_name.as_deref().is_some_and(|o| !is_oid(o))
                    {
                        return Err(perr("controls", "bad content sync OID"));
                    }
                    if cookie_template.matches("{seq}").count() != 1 || cookie_template.len() > 256
                    {
                        return Err(perr(
                            "controls",
                            "cookie_template must hold {seq} exactly once (≤256 bytes)",
                        ));
                    }
                    if *max_per_connection == 0 || *max_per_connection > 64 {
                        return Err(perr("controls", "max_per_connection must be 1..64"));
                    }
                }
                ControlKind::Vlv {
                    response_oid,
                    max_window,
                    ..
                } => {
                    if !is_oid(response_oid) {
                        return Err(perr("controls", format!("bad OID {response_oid:?}")));
                    }
                    if *max_window == 0 || *max_window > 100_000 {
                        return Err(perr("controls", "vlv max_window must be 1..100000"));
                    }
                }
                ControlKind::Declared {
                    response: Some(r), ..
                }
                | ControlKind::DirSync { response: r, .. } => {
                    if !is_oid(&r.oid) {
                        return Err(perr("controls", format!("bad OID {:?}", r.oid)));
                    }
                    if let Some(v) = &r.value {
                        v.validate().map_err(|e| perr("controls", e))?;
                    }
                }
                _ => {}
            }
        }
        for e in &self.extended {
            if !is_oid(&e.oid) {
                return Err(perr("extended", format!("bad OID {:?}", e.oid)));
            }
            match &e.kind {
                ExtendedKind::WhoAmI {
                    template, value_of, ..
                } => {
                    // `{value}` is the attribute `value_of` names.
                    let checked = match value_of {
                        Some(_) => template.replace("{value}", ""),
                        None => template.clone(),
                    };
                    check_template(&checked).map_err(|x| perr("extended", x))?;
                }
                ExtendedKind::PasswordModify {
                    generate: Some(g), ..
                } => {
                    if g.length == 0 || g.alphabet.is_empty() || g.alphabet.chars().count() > 256 {
                        return Err(perr(
                            "extended.generate",
                            "length must be positive and the alphabet 1..256 characters",
                        ));
                    }
                }
                ExtendedKind::Static {
                    value,
                    intermediates,
                    ..
                } => {
                    if intermediates.len() > 64 {
                        return Err(perr("extended", "at most 64 intermediate responses"));
                    }
                    if let Some(v) = value {
                        v.validate().map_err(|x| perr("extended", x))?;
                    }
                    for i in intermediates {
                        if i.name.as_deref().is_some_and(|o| !is_oid(o)) {
                            return Err(perr("extended", "bad intermediate responseName"));
                        }
                        if let Some(v) = &i.value {
                            v.validate().map_err(|x| perr("extended", x))?;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(a) = &self.aliases
            && (a.object_class.is_empty()
                || a.target_attribute.is_empty()
                || a.max_hops == 0
                || a.max_hops > 64
                || a.max_dereferenced == 0)
        {
            return Err(perr(
                "aliases",
                "names must be set, max_hops 1..64 and max_dereferenced positive",
            ));
        }
        if let Some(n) = &self.malformed.notice_name
            && !is_oid(n)
        {
            return Err(perr("malformed.notice_name", "bad OID"));
        }
        // Access.
        if let Some(f) = &self.access.privileged_filter {
            check_filter("access.privileged_filter", f)?;
        }
        for (n, c) in [
            ("anonymous", &self.access.anonymous),
            ("authenticated", &self.access.authenticated),
            ("privileged", &self.access.privileged),
        ] {
            if let Some(f) = &c.hidden_entries {
                check_filter(&format!("access.{n}.hidden_entries"), f)?;
            }
        }
        // Paging.
        if let Some(p) = &self.paging {
            if p.max_page_size == 0 || p.max_concurrent == 0 || p.max_concurrent > 64 {
                return Err(perr(
                    "paging",
                    "page size and concurrency must be positive (≤64)",
                ));
            }
            let len = match p.cookie {
                CookieFormat::Random { length } | CookieFormat::Counter { length, .. } => length,
                CookieFormat::EntryId { length, .. } => {
                    if length > 8 {
                        return Err(perr("paging.cookie", "entry_id length must be 1..8"));
                    }
                    length
                }
                // Its own length follows from the number.
                CookieFormat::Handle { .. } => 1,
            };
            if len == 0 || len > 64 {
                return Err(perr("paging.cookie", "length must be 1..64"));
            }
            if let Some(z) = &p.zero_size_cookie
                && hex::decode(z).map_or(true, |b| b.is_empty() || b.len() > 64)
            {
                return Err(perr("paging.zero_size_cookie", "1..64 bytes of hex"));
            }
        }
        // Connection.
        let c = &self.connection;
        if c.idle_timeout_secs == 0 || c.max_connection_secs == 0 || c.max_operations == 0 {
            return Err(perr(
                "connection",
                "timeouts and operation limit must be positive",
            ));
        }
        if c.max_read_ahead == 0 || c.max_read_ahead > 1024 {
            return Err(perr("connection.max_read_ahead", "must be 1..1024"));
        }
        if c.close_grace_ms > 60_000 || c.close_grace_bytes > 16 * 1024 * 1024 {
            return Err(perr(
                "connection",
                "close grace must be at most 60 s and 16 MiB",
            ));
        }
        if c.auth_wait_ms == 0 || c.auth_wait_ms > 600_000 {
            return Err(perr("connection.auth_wait_ms", "must be 1..600000"));
        }
        check_reaction("connection.idle_reaction", &c.idle_reaction)?;
        // Referrals.
        if let OutsideMode::Referral { urls } = &self.referrals.outside {
            if urls.is_empty() {
                return Err(perr("referrals.outside", "referral needs URLs"));
            }
            for u in urls {
                check_template(u).map_err(|e| perr("referrals.outside", e))?;
            }
        }
        for c in &self.referrals.continuations {
            if crate::dn::Dn::parse(c.at.as_bytes()).is_err() || c.urls.is_empty() {
                return Err(perr("referrals.continuations", "bad DN or no URL"));
            }
        }
        // Pacing.
        check_delay("pacing.bind_success", &self.pacing.bind_success)?;
        check_delay("pacing.bind_failure", &self.pacing.bind_failure)?;
        check_delay("pacing.search", &self.pacing.search)?;
        check_delay("pacing.other", &self.pacing.other)?;
        // Writes.
        if self.writes.mode == WriteMode::Overlay
            && (self.writes.max_entries_per_principal == 0
                || self.writes.max_principals == 0
                || self.writes.max_bytes_per_principal == 0)
        {
            return Err(perr("writes", "overlay limits must be positive"));
        }
        // Matching.
        if self.matching.max_chain_depth == 0
            || self.matching.max_chain_depth > 64
            || self.matching.max_chain_nodes == 0
        {
            return Err(perr("matching", "chain limits must be 1..64 hops, ≥1 node"));
        }
        // Search.
        if let Some(r) = &self.search.range
            && r.max_values == 0
        {
            return Err(perr("search.range.max_values", "must be positive"));
        }
        if self.search.selectors.all_user.is_empty()
            || self.search.selectors.no_attributes.is_empty()
        {
            return Err(perr("search.selectors", "empty selector"));
        }
        // CLDAP.
        if let Some(c) = &self.cldap {
            if c.max_amplification == 0 || c.max_amplification > 64 {
                return Err(perr("cldap.max_amplification", "must be 1..64"));
            }
            if c.max_response_bytes == 0 || c.max_response_bytes > 65_507 {
                return Err(perr("cldap.max_response_bytes", "must be 1..65507"));
            }
            if c.max_request_bytes == 0 || c.max_request_bytes > 65_507 {
                return Err(perr("cldap.max_request_bytes", "must be 1..65507"));
            }
            if c.rate.burst == 0 || c.rate.max_peers == 0 {
                return Err(perr("cldap.rate", "burst and max_peers must be positive"));
            }
            if let Some(d) = &c.directory
                && (d.max_entries == 0 || d.max_entries > 1000 || !(0..=2).contains(&d.max_scope))
            {
                return Err(perr(
                    "cldap.directory",
                    "max_entries must be 1..1000 and max_scope 0..2",
                ));
            }
            for a in &c.ping_attributes {
                for p in &a.parts {
                    match p {
                        TemplatePart::Hex(h) => {
                            hex::decode(h)
                                .map_err(|e| perr("cldap.ping_attributes", e.to_string()))?;
                        }
                        TemplatePart::Value(v) => {
                            v.validate()
                                .map_err(|e| perr("cldap.ping_attributes", e.to_string()))?;
                        }
                        TemplatePart::Assertion { .. } => {}
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids() {
        assert!(is_oid("1.2.3"));
        assert!(!is_oid("1"));
        assert!(!is_oid("1..2"));
        assert!(!is_oid("a.b"));
    }

    #[test]
    fn templates() {
        assert!(check_template("bad {user} at {dn} {{x}}").is_ok());
        assert!(check_template("{nope}").is_err());
        assert!(check_template("{dn").is_err());
        assert!(check_template("}").is_err());
        let out = expand_template("u={user} {{lit}}", &|n| (n == "user").then(|| "bob".into()));
        assert_eq!(out, "u=bob {lit}");
    }
}
