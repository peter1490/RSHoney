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
use crate::wire::HexBytes;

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
}

fn one() -> u32 {
    1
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
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_token_len: 64 * 1024,
            max_av_pairs: 64,
            max_legs: 8,
            max_mech_types: 32,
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
