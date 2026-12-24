//! The NTLM persona: everything a server's NTLM and SPNEGO tokens disclose, and how they are
//! laid out. Nothing in this crate hard-codes a product's choices; they all come from here.
//!
//! The persona has two kinds of content:
//!
//! * **identity** ([`NtlmIdentity`]) — host and domain names and the operating-system build.
//!   The caller fills these from the persona fact sheet so that NTLM agrees with every other
//!   protocol the decoy speaks;
//! * **behaviour** — flag selection relative to the client's flags, target name and type, the
//!   AV pairs and their order, the CHALLENGE layout, SPNEGO details. These come from a captured
//!   product profile.

use serde::{Deserialize, Serialize};

use crate::error::PersonaError;
use crate::flags::NegotiateFlags;
use crate::messages::NtlmVersion;
use crate::spnego::{NegState, Oid};
use crate::wire::{HexBytes, OemCodePage};

/// Complete NTLM / SPNEGO persona of one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtlmPersona {
    /// Host identity, from the persona fact sheet.
    pub identity: NtlmIdentity,
    /// How the CHALLENGE flags are chosen from the client's NEGOTIATE flags.
    pub flags: FlagPolicy,
    /// The CHALLENGE `TargetName`.
    pub target_name: TargetNamePolicy,
    /// The CHALLENGE `TargetInfo` AV pairs, in wire order. Sent when the selected flags
    /// contain `NEGOTIATE_TARGET_INFO`.
    pub target_info: Vec<AvTemplate>,
    /// Byte layout of the CHALLENGE.
    pub layout: ChallengeLayout,
    /// SPNEGO behaviour.
    pub spnego: SpnegoPersona,
    /// Safety limits on client input.
    #[serde(default)]
    pub limits: Limits,
    /// The OEM character set of strings exchanged without `NEGOTIATE_UNICODE`. Default:
    /// decode as Latin-1, encode ASCII with `?`.
    #[serde(default)]
    pub oem_code_page: OemCodePage,
    /// Checks applied to the AUTHENTICATE message (timestamp, channel bindings, single
    /// host). Default: everything reported, nothing enforced.
    #[serde(default)]
    pub checks: AuthenticateChecks,
    /// Messages the acceptor turns away although it can read them. Default: none; the
    /// irregularity is reported and the message processed.
    #[serde(default)]
    pub strictness: Strictness,
    /// Connectionless (datagram) mode: the server speaks first with a CHALLENGE. `None`:
    /// the product does not offer it and a connectionless exchange fails.
    #[serde(default)]
    pub connectionless: Option<ConnectionlessPolicy>,
}

/// What to do when a check of the AUTHENTICATE message fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckAction {
    /// Record the result, decide as if the check had passed.
    #[default]
    Report,
    /// Reject the authentication (`Verification::Failed`) without consulting the policy.
    Reject,
}

/// Which readable messages a server refuses. Each entry is a behaviour that differs between
/// implementations; `reject` takes the side of the stricter one.
///
/// The first five refusals end the exchange as failed (SMB answers them as a malformed
/// token); `ntlmv1_known_account` is a failed verification (SMB answers it as a failed
/// logon). No [`rsh_base::CapturedCredential`] reaches the transport for the former: the
/// message is in [`crate::NtlmEvent::Authenticate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Strictness {
    /// A second NEGOTIATE in one exchange.
    pub second_negotiate: CheckAction,
    /// An AUTHENTICATE with a non-empty payload field outside the message.
    pub field_outside_message: CheckAction,
    /// Key exchange negotiated and an encrypted session key that is not 16 bytes, anonymous
    /// and unknown accounts included.
    pub session_key_length: CheckAction,
    /// An NTLMv2 response (more than 24 bytes) whose AV pair list does not decode: shorter
    /// than the fixed structure, no `MsvAvEOL`, a truncated pair, a string of odd length, or
    /// a value shorter than its type.
    pub undecodable_av_pairs: CheckAction,
    /// An NTLMv2 response that does not hand back every AV pair of the CHALLENGE unchanged.
    pub av_pairs_not_echoed: CheckAction,
    /// NTLMv1 and LM responses for an account whose password the decoy knows, right or
    /// wrong.
    pub ntlmv1_known_account: CheckAction,
}

/// Checks of the AUTHENTICATE message beyond the response itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthenticateChecks {
    /// The NTLMv2 client timestamp against the decoy's clock.
    pub timestamp: TimestampCheck,
    /// `MsvAvChannelBindings` (Extended Protection for Authentication).
    pub channel_bindings: ChannelBindingPolicy,
    /// `MsvAvSingleHost`.
    pub single_host: SingleHostPolicy,
}

/// Accepted window of the `NTLMv2_CLIENT_CHALLENGE` timestamp, relative to `Env::now`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TimestampCheck {
    /// Largest accepted age of the client timestamp, in seconds. `None`: no limit.
    pub max_past_secs: Option<u64>,
    /// Largest accepted lead of the client timestamp over the decoy's clock, in seconds.
    /// `None`: no limit.
    pub max_future_secs: Option<u64>,
    /// What a timestamp outside the window leads to.
    pub on_violation: CheckAction,
}

/// How `MsvAvChannelBindings` is enforced when the caller knows the expected bindings of
/// the channel (see [`crate::ChannelBindingSource`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelBindingEnforcement {
    /// Report only.
    #[default]
    None,
    /// A client that sends bindings must send the right ones; a client that sends none (or
    /// sixteen zero bytes) is accepted.
    WhenSupported,
    /// Matching bindings are mandatory; NTLMv1 responses, which cannot carry them, fail.
    Required,
}

/// Channel-binding policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChannelBindingPolicy {
    pub enforcement: ChannelBindingEnforcement,
}

/// `MsvAvSingleHost` policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SingleHostPolicy {
    /// The decoy's own 32-byte `MachineID`. A client presenting it is replaying or
    /// reflecting an authentication of the decoy itself. `None`: no comparison.
    pub machine_id: Option<HexBytes>,
    /// What a client presenting the decoy's machine identifier leads to.
    pub on_local_machine: CheckAction,
}

/// Connectionless (datagram) NTLM: the server sends the CHALLENGE first (MS-NLMP 3.2.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionlessPolicy {
    /// The `NegotiateFlags` of the server-initiated CHALLENGE, as captured. Must contain
    /// `NEGOTIATE_DATAGRAM`. A `target_name.when: if_requested` name is sent when these
    /// flags contain `REQUEST_TARGET`.
    pub flags: NegotiateFlags,
}

/// Host identity disclosed by NTLM. Filled by the caller from the persona fact sheet; a
/// `None` field is simply not disclosed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtlmIdentity {
    /// NetBIOS computer name (`MsvAvNbComputerName`).
    #[serde(default)]
    pub nb_computer_name: Option<String>,
    /// NetBIOS domain name (`MsvAvNbDomainName`).
    #[serde(default)]
    pub nb_domain_name: Option<String>,
    /// Fully qualified computer name (`MsvAvDnsComputerName`).
    #[serde(default)]
    pub dns_computer_name: Option<String>,
    /// DNS domain name (`MsvAvDnsDomainName`).
    #[serde(default)]
    pub dns_domain_name: Option<String>,
    /// DNS forest name (`MsvAvDnsTreeName`).
    #[serde(default)]
    pub dns_tree_name: Option<String>,
    /// Operating-system version and build for the VERSION structure.
    #[serde(default)]
    pub os_version: Option<NtlmVersion>,
}

/// Selection of the CHALLENGE `NegotiateFlags` from the client's NEGOTIATE flags:
///
/// 1. `selected = (client & echo) | always`;
/// 2. each rule, in order, whose condition holds on the *client* flags sets then clears bits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagPolicy {
    /// Bits granted when the client asks for them.
    #[serde(default)]
    pub echo: NegotiateFlags,
    /// Bits always set.
    #[serde(default)]
    pub always: NegotiateFlags,
    /// Conditional adjustments, applied in order.
    #[serde(default)]
    pub rules: Vec<FlagRule>,
}

/// A conditional flag adjustment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagRule {
    /// The rule applies when the client set all of these bits...
    #[serde(default)]
    pub client_has: NegotiateFlags,
    /// ...and none of these.
    #[serde(default)]
    pub client_lacks: NegotiateFlags,
    /// Bits to set.
    #[serde(default)]
    pub set: NegotiateFlags,
    /// Bits to clear (after `set`).
    #[serde(default)]
    pub clear: NegotiateFlags,
}

impl FlagPolicy {
    /// The CHALLENGE flags for a client that sent `client`.
    pub fn select(&self, client: NegotiateFlags) -> NegotiateFlags {
        let mut out = (client & self.echo) | self.always;
        for r in &self.rules {
            if client.contains(r.client_has) && !client.intersects(r.client_lacks) {
                out = out.with(r.set).without(r.clear);
            }
        }
        out
    }
}

/// Which identity value names the target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetNameSource {
    NbDomainName,
    NbComputerName,
    DnsDomainName,
    DnsComputerName,
    DnsTreeName,
    /// A fixed value.
    Literal {
        value: String,
    },
    /// No target name.
    None,
}

/// When the target name is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmitWhen {
    /// In every CHALLENGE.
    Always,
    /// Only when the client set `REQUEST_TARGET`.
    IfRequested,
}

/// Kind of target, expressed by a `TARGET_TYPE_*` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetType {
    Domain,
    Server,
    /// The historical "share" bit (r6).
    Share,
}

impl TargetType {
    /// The corresponding flag bit.
    pub fn flag(self) -> NegotiateFlags {
        match self {
            Self::Domain => NegotiateFlags::TARGET_TYPE_DOMAIN,
            Self::Server => NegotiateFlags::TARGET_TYPE_SERVER,
            Self::Share => NegotiateFlags::R6,
        }
    }
}

/// The CHALLENGE `TargetName` field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetNamePolicy {
    pub source: TargetNameSource,
    pub when: EmitWhen,
    /// Flag bit added whenever a target name is sent. `None` leaves target type entirely to
    /// [`FlagPolicy`].
    #[serde(default)]
    pub target_type: Option<TargetType>,
}

/// One AV pair of the CHALLENGE target information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AvTemplate {
    /// `MsvAvNbComputerName` from the identity (skipped when the identity has none).
    NbComputerName,
    /// `MsvAvNbDomainName` from the identity.
    NbDomainName,
    /// `MsvAvDnsComputerName` from the identity.
    DnsComputerName,
    /// `MsvAvDnsDomainName` from the identity.
    DnsDomainName,
    /// `MsvAvDnsTreeName` from the identity.
    DnsTreeName,
    /// `MsvAvTimestamp`: the decoy's current time from `Env`.
    Timestamp,
    /// `MsvAvFlags` with a fixed value.
    Flags { value: u32 },
    /// `MsvAvTargetName` with a fixed value.
    TargetName { value: String },
    /// Any pair, verbatim.
    Raw { id: u16, value: HexBytes },
    /// `MsvAvEOL` at this position. When absent, it is appended after the last pair.
    Eol,
}

/// Whether the 8-byte VERSION field is part of the CHALLENGE header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionField {
    /// Present and populated from the identity in every CHALLENGE.
    Always,
    /// Present; populated when the selected flags contain `NEGOTIATE_VERSION`, zero otherwise.
    WhenNegotiated,
    /// Absent: 48-byte header.
    Omit,
}

/// A variable-length CHALLENGE payload item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadItem {
    TargetName,
    TargetInfo,
}

/// Offset written for an empty payload field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyOffset {
    /// Offset 0.
    Zero,
    /// The offset where the item would have been placed.
    Position,
}

/// Byte layout of the CHALLENGE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeLayout {
    pub version_field: VersionField,
    /// Order of the payload items; must name each item exactly once.
    pub payload_order: Vec<PayloadItem>,
    /// Each non-empty payload item starts at a multiple of this (1, 2, 4 or 8) from the start
    /// of the message; the gap is zero-filled.
    #[serde(default = "one")]
    pub alignment: u32,
    pub empty_field_offset: EmptyOffset,
    /// The 8-byte `Reserved` (context) field; empty means zeros.
    #[serde(default)]
    pub reserved: HexBytes,
    /// Zero bytes appended after the last payload item.
    #[serde(default)]
    pub trailing_padding: u16,
    /// Which fixed header the CHALLENGE uses. Default: the full header (48 bytes, 56 with
    /// the VERSION field).
    #[serde(default)]
    pub header: ChallengeHeader,
    /// The `MaxLen` written in the payload field descriptors. Default: equal to `Len`.
    #[serde(default)]
    pub max_len: MaxLenPolicy,
}

fn one() -> u32 {
    1
}

/// The fixed header of the CHALLENGE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeHeader {
    /// Target name, flags, challenge, reserved and target info fields: 48 bytes, 56 with
    /// the VERSION field.
    #[default]
    Standard,
    /// The 40-byte legacy header: no target info field. `NEGOTIATE_TARGET_INFO` is cleared
    /// from the selected flags, since the message cannot carry target information.
    Context,
    /// The 32-byte legacy header: no reserved (context) and no target info field.
    /// `NEGOTIATE_TARGET_INFO` is cleared as for `context`.
    Minimal,
}

impl ChallengeHeader {
    /// True when the header has a target info field.
    pub fn has_target_info(self) -> bool {
        matches!(self, Self::Standard)
    }
}

/// `MaxLen` of the CHALLENGE payload fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MaxLenPolicy {
    pub target_name: FieldMaxLen,
    pub target_info: FieldMaxLen,
}

/// `MaxLen` of one payload field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FieldMaxLen {
    /// `MaxLen` of a non-empty field.
    pub filled: MaxLenRule,
    /// `MaxLen` of an empty field.
    pub empty: u16,
}

/// How `MaxLen` follows `Len` for a non-empty field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum MaxLenRule {
    /// `MaxLen = Len`.
    #[default]
    EqualLen,
    /// `MaxLen = Len + extra` (saturating).
    Add { extra: u16 },
    /// A fixed value whatever the length.
    Fixed { value: u16 },
}

impl FieldMaxLen {
    /// The `MaxLen` of a field of `len` bytes.
    pub fn for_len(&self, len: u16) -> u16 {
        if len == 0 {
            return self.empty;
        }
        match self.filled {
            MaxLenRule::EqualLen => len,
            MaxLenRule::Add { extra } => len.saturating_add(extra),
            MaxLenRule::Fixed { value } => value,
        }
    }
}

/// Server mechListMIC policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MechListMicPolicy {
    /// Send a mechListMIC when the client sent one or announced an NTLM MIC.
    IfClientSent,
    /// Send a mechListMIC whenever a session key is available.
    Always,
    /// Never send one.
    Never,
}

/// SPNEGO behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpnegoPersona {
    /// Mechanism OIDs (dotted) advertised in the server-initiated NegTokenInit2, in order.
    /// Only NTLMSSP is implemented; others (Kerberos, NegoEx) are advertised only.
    pub hint_mechs: Vec<String>,
    /// `negHints.hintName`, when the product sends one.
    #[serde(default)]
    pub hint_name: Option<String>,
    /// `negHints.hintAddress`, when the product sends one.
    #[serde(default)]
    pub hint_address: Option<HexBytes>,
    /// Include `supportedMech` in the first NegTokenResp.
    pub supported_mech_in_first_response: bool,
    /// `negState` when NTLMSSP was not the client's preferred mechanism (or no NTLM token
    /// came with the NegTokenInit).
    pub non_preferred_state: NegState,
    /// `negState` when NTLMSSP was the client's preferred mechanism but no token came with
    /// the NegTokenInit. Absent: `non_preferred_state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_without_token_state: Option<NegState>,
    /// Name `supportedMech` again in the reply that carries the CHALLENGE when the first
    /// reply carried no token.
    #[serde(default)]
    pub repeat_supported_mech: bool,
    pub mech_list_mic: MechListMicPolicy,
    /// Return a `negState: reject` token when authentication fails.
    pub reject_token: bool,
    /// Accept raw NTLMSSP on a Negotiate exchange and answer in raw NTLMSSP.
    pub raw_ntlm_passthrough: bool,
}

/// Safety limits on client input. They bound memory and work, not product behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Largest client token accepted, in bytes.
    pub max_token_len: usize,
    /// Largest number of AV pairs decoded from one list.
    pub max_av_pairs: usize,
    /// Largest number of client tokens in one exchange.
    pub max_legs: usize,
    /// Largest number of mechanisms decoded from a NegTokenInit.
    pub max_mech_types: usize,
    /// Largest number of name components decoded from a Kerberos principal name.
    pub max_name_components: usize,
    /// Largest number of messages decoded from a NegoEx token, and of entries from each of
    /// their lists.
    pub max_negoex_items: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_token_len: 64 * 1024,
            max_av_pairs: 64,
            max_legs: 8,
            max_mech_types: 32,
            max_name_components: 16,
            max_negoex_items: 16,
        }
    }
}

impl NtlmPersona {
    /// Checks the persona for values that cannot be encoded.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let err = |m: String| Err(PersonaError(m));
        if !(self.layout.reserved.0.is_empty() || self.layout.reserved.0.len() == 8) {
            return err("layout.reserved must be empty or 8 bytes".into());
        }
        if ![1, 2, 4, 8].contains(&self.layout.alignment) {
            return err("layout.alignment must be 1, 2, 4 or 8".into());
        }
        let count = |item| {
            self.layout
                .payload_order
                .iter()
                .filter(|i| **i == item)
                .count()
        };
        if count(PayloadItem::TargetName) != 1
            || count(PayloadItem::TargetInfo) != 1
            || self.layout.payload_order.len() != 2
        {
            return err("layout.payload_order must name target_name and target_info once".into());
        }
        let id = &self.identity;
        for (name, v) in [
            ("nb_computer_name", &id.nb_computer_name),
            ("nb_domain_name", &id.nb_domain_name),
            ("dns_computer_name", &id.dns_computer_name),
            ("dns_domain_name", &id.dns_domain_name),
            ("dns_tree_name", &id.dns_tree_name),
        ] {
            if v.as_ref().is_some_and(|s| s.encode_utf16().count() > 4096) {
                return err(format!("identity.{name} is too long"));
            }
        }
        for t in &self.target_info {
            match t {
                AvTemplate::Raw { value, .. } if value.0.len() > 4096 => {
                    return err("target_info raw value too long".into());
                }
                AvTemplate::TargetName { value } if value.encode_utf16().count() > 4096 => {
                    return err("target_info target_name too long".into());
                }
                _ => {}
            }
        }
        for m in &self.spnego.hint_mechs {
            Oid::from_dotted(m).map_err(|e| PersonaError(format!("spnego.hint_mechs: {e}")))?;
        }
        if self
            .spnego
            .hint_name
            .as_ref()
            .is_some_and(|n| n.len() > 1024)
        {
            return err("spnego.hint_name too long".into());
        }
        if self.limits.max_token_len < 64 || self.limits.max_legs < 2 {
            return err("limits too small to complete an exchange".into());
        }
        self.oem_code_page.validate().map_err(PersonaError)?;
        if !self.layout.header.has_target_info() && self.layout.version_field != VersionField::Omit
        {
            return err("layout.header context/minimal requires version_field: omit".into());
        }
        if self
            .checks
            .single_host
            .machine_id
            .as_ref()
            .is_some_and(|m| m.0.len() != 32)
        {
            return err("checks.single_host.machine_id must be 32 bytes".into());
        }
        if let Some(c) = &self.connectionless
            && !c.flags.contains(NegotiateFlags::NEGOTIATE_DATAGRAM)
        {
            return err("connectionless.flags must contain NEGOTIATE_DATAGRAM".into());
        }
        Ok(())
    }

    /// The identity value a template or source refers to.
    pub(crate) fn identity_value(&self, which: IdentityField) -> Option<&str> {
        let id = &self.identity;
        match which {
            IdentityField::NbComputer => id.nb_computer_name.as_deref(),
            IdentityField::NbDomain => id.nb_domain_name.as_deref(),
            IdentityField::DnsComputer => id.dns_computer_name.as_deref(),
            IdentityField::DnsDomain => id.dns_domain_name.as_deref(),
            IdentityField::DnsTree => id.dns_tree_name.as_deref(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum IdentityField {
    NbComputer,
    NbDomain,
    DnsComputer,
    DnsDomain,
    DnsTree,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_policy_rules_apply_in_order() {
        let p = FlagPolicy {
            echo: NegotiateFlags(0x0000_00ff),
            always: NegotiateFlags::NEGOTIATE_NTLM,
            rules: vec![
                FlagRule {
                    client_has: NegotiateFlags::NEGOTIATE_UNICODE,
                    clear: NegotiateFlags::NEGOTIATE_OEM,
                    ..FlagRule::default()
                },
                FlagRule {
                    client_lacks: NegotiateFlags::NEGOTIATE_SIGN,
                    set: NegotiateFlags::NEGOTIATE_ALWAYS_SIGN,
                    ..FlagRule::default()
                },
            ],
        };
        assert_eq!(p.select(NegotiateFlags(0x13)).bits(), 0x211);
        assert_eq!(p.select(NegotiateFlags(0x02)).bits(), 0x8202);
    }
}
