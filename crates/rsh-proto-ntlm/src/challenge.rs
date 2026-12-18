//! Persona-driven CHALLENGE (type 2) construction.

use std::time::SystemTime;

use crate::crypto::filetime;
use crate::error::NtlmError;
use crate::flags::NegotiateFlags;
use crate::messages::{AvPair, CHALLENGE_TYPE, NTLMSSP_SIGNATURE, av_id};
use crate::persona::{
    AvTemplate, ChallengeHeader, EmitWhen, EmptyOffset, IdentityField, NtlmPersona, PayloadItem,
    TargetNameSource, VersionField,
};
use crate::wire::{FieldRef, to_utf16le};

/// A CHALLENGE message ready to send, with what the rest of the exchange needs from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltChallenge {
    /// The message bytes.
    pub bytes: Vec<u8>,
    /// The selected `NegotiateFlags`.
    pub flags: NegotiateFlags,
    /// The 8-byte server challenge.
    pub server_challenge: [u8; 8],
    /// The encoded target information (empty when not sent).
    pub target_info: Vec<u8>,
}

fn target_name_value(persona: &NtlmPersona) -> Option<&str> {
    match &persona.target_name.source {
        TargetNameSource::NbDomainName => persona.identity_value(IdentityField::NbDomain),
        TargetNameSource::NbComputerName => persona.identity_value(IdentityField::NbComputer),
        TargetNameSource::DnsDomainName => persona.identity_value(IdentityField::DnsDomain),
        TargetNameSource::DnsComputerName => persona.identity_value(IdentityField::DnsComputer),
        TargetNameSource::DnsTreeName => persona.identity_value(IdentityField::DnsTree),
        TargetNameSource::Literal { value } => Some(value.as_str()),
        TargetNameSource::None => None,
    }
}

fn push_pair(out: &mut Vec<u8>, id: u16, value: &[u8]) -> Result<(), NtlmError> {
    let len = u16::try_from(value.len())
        .map_err(|_| NtlmError::Encode(format!("AV pair 0x{id:04x} too long")))?;
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// Encodes the persona's target information at time `now`.
pub fn encode_target_info(persona: &NtlmPersona, now: SystemTime) -> Result<Vec<u8>, NtlmError> {
    let mut out = Vec::new();
    let mut eol_written = false;
    let identity = |f| persona.identity_value(f).map(to_utf16le);
    for t in &persona.target_info {
        let pair: Option<AvPair> = match t {
            AvTemplate::NbComputerName => identity(IdentityField::NbComputer).map(|value| AvPair {
                id: av_id::NB_COMPUTER_NAME,
                value,
            }),
            AvTemplate::NbDomainName => identity(IdentityField::NbDomain).map(|value| AvPair {
                id: av_id::NB_DOMAIN_NAME,
                value,
            }),
            AvTemplate::DnsComputerName => {
                identity(IdentityField::DnsComputer).map(|value| AvPair {
                    id: av_id::DNS_COMPUTER_NAME,
                    value,
                })
            }
            AvTemplate::DnsDomainName => identity(IdentityField::DnsDomain).map(|value| AvPair {
                id: av_id::DNS_DOMAIN_NAME,
                value,
            }),
            AvTemplate::DnsTreeName => identity(IdentityField::DnsTree).map(|value| AvPair {
                id: av_id::DNS_TREE_NAME,
                value,
            }),
            AvTemplate::Timestamp => Some(AvPair {
                id: av_id::TIMESTAMP,
                value: filetime(now).to_le_bytes().to_vec(),
            }),
            AvTemplate::Flags { value } => Some(AvPair {
                id: av_id::FLAGS,
                value: value.to_le_bytes().to_vec(),
            }),
            AvTemplate::TargetName { value } => Some(AvPair {
                id: av_id::TARGET_NAME,
                value: to_utf16le(value),
            }),
            AvTemplate::Raw { id, value } => Some(AvPair {
                id: *id,
                value: value.0.clone(),
            }),
            AvTemplate::Eol => {
                out.extend_from_slice(&[0, 0, 0, 0]);
                eol_written = true;
                None
            }
        };
        if let Some(p) = pair {
            push_pair(&mut out, p.id, &p.value)?;
        }
    }
    if !eol_written {
        out.extend_from_slice(&[0, 0, 0, 0]);
    }
    Ok(out)
}

/// Builds the CHALLENGE answering a client that sent `client_flags`.
///
/// `server_challenge` comes from `Env::fill_random` and `now` from `Env::now`; everything else
/// comes from the persona.
pub fn build_challenge(
    persona: &NtlmPersona,
    client_flags: NegotiateFlags,
    server_challenge: [u8; 8],
    now: SystemTime,
) -> Result<BuiltChallenge, NtlmError> {
    let flags = persona.flags.select(client_flags);
    let requested = client_flags.contains(NegotiateFlags::REQUEST_TARGET);
    build_with_flags(persona, flags, requested, server_challenge, now)
}

/// Builds the server-initiated CHALLENGE of connectionless (datagram) NTLM: the flags are
/// the persona's `connectionless.flags`, and an `if_requested` target name is sent when
/// they contain `REQUEST_TARGET`.
pub fn build_connectionless_challenge(
    persona: &NtlmPersona,
    server_challenge: [u8; 8],
    now: SystemTime,
) -> Result<BuiltChallenge, NtlmError> {
    let Some(c) = persona.connectionless else {
        return Err(NtlmError::UnsupportedMechanism(
            "connectionless NTLM is not enabled in the persona".into(),
        ));
    };
    let requested = c.flags.contains(NegotiateFlags::REQUEST_TARGET);
    build_with_flags(persona, c.flags, requested, server_challenge, now)
}

fn build_with_flags(
    persona: &NtlmPersona,
    selected: NegotiateFlags,
    target_requested: bool,
    server_challenge: [u8; 8],
    now: SystemTime,
) -> Result<BuiltChallenge, NtlmError> {
    let layout = &persona.layout;
    let mut flags = selected;
    if !layout.header.has_target_info() {
        flags = flags.without(NegotiateFlags::NEGOTIATE_TARGET_INFO);
    }
    let send_name = match persona.target_name.when {
        EmitWhen::Always => true,
        EmitWhen::IfRequested => target_requested,
    };
    let name = if send_name {
        target_name_value(persona)
    } else {
        None
    };
    if name.is_some()
        && let Some(tt) = persona.target_name.target_type
    {
        flags |= tt.flag();
    }
    let unicode = flags.contains(NegotiateFlags::NEGOTIATE_UNICODE);
    let name_bytes = match name {
        Some(n) if unicode => to_utf16le(n),
        Some(n) => persona.oem_code_page.encode(n),
        None => Vec::new(),
    };
    let target_info = if flags.contains(NegotiateFlags::NEGOTIATE_TARGET_INFO) {
        encode_target_info(persona, now)?
    } else {
        Vec::new()
    };

    let version_field = if layout.header.has_target_info() {
        layout.version_field
    } else {
        // The legacy headers end before the VERSION field.
        VersionField::Omit
    };
    let version_bytes = match version_field {
        VersionField::Omit => None,
        VersionField::Always => Some(
            persona
                .identity
                .os_version
                .map(|v| v.to_bytes())
                .unwrap_or_default(),
        ),
        VersionField::WhenNegotiated => Some(
            persona
                .identity
                .os_version
                .filter(|_| flags.contains(NegotiateFlags::NEGOTIATE_VERSION))
                .map(|v| v.to_bytes())
                .unwrap_or_default(),
        ),
    };
    let header_len: usize = match (layout.header, version_bytes.is_some()) {
        (ChallengeHeader::Minimal, _) => 32,
        (ChallengeHeader::Context, _) => 40,
        (ChallengeHeader::Standard, true) => 56,
        (ChallengeHeader::Standard, false) => 48,
    };
    let align = usize::try_from(layout.alignment.max(1)).unwrap_or(1);

    let mut payload: Vec<u8> = Vec::new();
    let mut name_ref = FieldRef::default();
    let mut info_ref = FieldRef::default();
    for item in &layout.payload_order {
        let (data, max_len): (&[u8], _) = match item {
            PayloadItem::TargetName => (&name_bytes, &layout.max_len.target_name),
            PayloadItem::TargetInfo => {
                if !layout.header.has_target_info() {
                    continue;
                }
                (&target_info, &layout.max_len.target_info)
            }
        };
        let field = if data.is_empty() {
            let offset = match layout.empty_field_offset {
                EmptyOffset::Zero => 0,
                EmptyOffset::Position => header_len.saturating_add(payload.len()),
            };
            FieldRef {
                len: 0,
                max_len: max_len.for_len(0),
                offset: u32::try_from(offset).map_err(|_| NtlmError::Encode("offset".into()))?,
            }
        } else {
            while !header_len
                .saturating_add(payload.len())
                .is_multiple_of(align)
            {
                payload.push(0);
            }
            let offset = header_len.saturating_add(payload.len());
            payload.extend_from_slice(data);
            let len = u16::try_from(data.len())
                .map_err(|_| NtlmError::Encode("CHALLENGE payload item too long".into()))?;
            FieldRef {
                len,
                max_len: max_len.for_len(len),
                offset: u32::try_from(offset).map_err(|_| NtlmError::Encode("offset".into()))?,
            }
        };
        match item {
            PayloadItem::TargetName => name_ref = field,
            PayloadItem::TargetInfo => info_ref = field,
        }
    }
    payload.resize(
        payload
            .len()
            .saturating_add(usize::from(layout.trailing_padding)),
        0,
    );

    let mut reserved = [0u8; 8];
    if let Ok(r) = <[u8; 8]>::try_from(layout.reserved.0.as_slice()) {
        reserved = r;
    }

    let mut out = Vec::with_capacity(header_len.saturating_add(payload.len()));
    out.extend_from_slice(&NTLMSSP_SIGNATURE);
    out.extend_from_slice(&CHALLENGE_TYPE.to_le_bytes());
    name_ref.write(&mut out);
    out.extend_from_slice(&flags.bits().to_le_bytes());
    out.extend_from_slice(&server_challenge);
    if layout.header != ChallengeHeader::Minimal {
        out.extend_from_slice(&reserved);
    }
    if layout.header.has_target_info() {
        info_ref.write(&mut out);
    }
    if let Some(v) = version_bytes {
        out.extend_from_slice(&v);
    }
    out.extend_from_slice(&payload);
    Ok(BuiltChallenge {
        bytes: out,
        flags,
        server_challenge,
        target_info,
    })
}
