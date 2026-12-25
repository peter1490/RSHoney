//! NTLMSSP message codec (MS-NLMP §2.2): tolerant, lossless parsing of NEGOTIATE,
//! CHALLENGE and AUTHENTICATE messages, AV pairs, the VERSION structure and the NTLMv2
//! client blob.
//!
//! Parsers never panic and never allocate more than the input length: every field is a copy
//! of a bounded slice of the input. Irregularities that a real stack would tolerate are kept
//! as [`Anomaly`] records instead of errors, because they are fingerprint material.

use serde::{Deserialize, Serialize};

use crate::error::NtlmError;
use crate::flags::NegotiateFlags;
use crate::persona::Limits;
use crate::wire::{FieldRef, NtlmString, OemCodePage, array_at, hex_serde, u16_at, u32_at, u64_at};

/// `NTLMSSP\0`.
pub const NTLMSSP_SIGNATURE: [u8; 8] = *b"NTLMSSP\0";

/// Message type of a NEGOTIATE message.
pub const NEGOTIATE_TYPE: u32 = 1;
/// Message type of a CHALLENGE message.
pub const CHALLENGE_TYPE: u32 = 2;
/// Message type of an AUTHENTICATE message.
pub const AUTHENTICATE_TYPE: u32 = 3;

/// AV pair identifiers (MS-NLMP 2.2.2.1).
pub mod av_id {
    pub const EOL: u16 = 0x0000;
    pub const NB_COMPUTER_NAME: u16 = 0x0001;
    pub const NB_DOMAIN_NAME: u16 = 0x0002;
    pub const DNS_COMPUTER_NAME: u16 = 0x0003;
    pub const DNS_DOMAIN_NAME: u16 = 0x0004;
    pub const DNS_TREE_NAME: u16 = 0x0005;
    pub const FLAGS: u16 = 0x0006;
    pub const TIMESTAMP: u16 = 0x0007;
    pub const SINGLE_HOST: u16 = 0x0008;
    pub const TARGET_NAME: u16 = 0x0009;
    pub const CHANNEL_BINDINGS: u16 = 0x000a;
}

/// `MsvAvFlags` bit: the AUTHENTICATE message carries a MIC.
pub const AV_FLAG_MIC_PRESENT: u32 = 0x0000_0002;

/// What kind of irregularity was observed in a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// A payload field points outside the message.
    FieldOutOfBounds,
    /// A payload field overlaps the fixed header.
    FieldOverlapsHeader,
    /// A Unicode string has an odd byte length.
    OddUnicodeLength,
    /// AV pair list without `MsvAvEOL`, or a truncated pair.
    UnterminatedAvPairs,
    /// More AV pairs than the configured limit; the rest was ignored.
    TooManyAvPairs,
    /// An NTLMv2 response shorter than its fixed structure.
    ShortNtlmV2Response,
    /// `MsvAvFlags` announces a MIC but the message has no MIC field.
    MicFieldMissing,
    /// Extended session security flag and LM response disagree.
    InconsistentEss,
    /// Key exchange negotiated without a 16-byte encrypted session key.
    BadEncryptedSessionKey,
    /// A message arrived out of sequence.
    OutOfSequence,
    /// The client started over with a new NEGOTIATE.
    Renegotiate,
    /// A token type that was not expected at this point.
    UnexpectedMessage,
    /// SPNEGO structure that could not be decoded.
    MalformedSpnego,
    /// An SPNEGO field this implementation does not know.
    UnknownSpnegoField,
    /// The client offered no mechanism this server accepts.
    NoAcceptableMechanism,
    /// The client sent an optimistic token for a mechanism that was not selected.
    OptimisticTokenIgnored,
    /// The SPNEGO mechListMIC did not verify.
    MechListMicInvalid,
    /// The client token was larger than the configured limit.
    TokenTooLarge,
    /// The exchange exceeded the configured number of legs.
    TooManyLegs,
    /// The NTLMv2 client timestamp lies outside the persona's accepted window.
    TimestampSkew,
    /// `MsvAvChannelBindings` does not match the channel, or is missing where required.
    ChannelBindingMismatch,
    /// `MsvAvSingleHost` that is not a well-formed `Single_Host_Data` structure.
    MalformedSingleHost,
    /// `MsvAvSingleHost` carries the decoy's own machine identifier (a reflected or
    /// loopback authentication).
    SingleHostLocalMachine,
    /// A Kerberos token was offered where only NTLM can be accepted.
    KerberosOffered,
    /// The client offered NegoEx, which is never accepted.
    NegoExOffered,
}

/// One irregularity observed while decoding or processing a token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    pub detail: String,
}

impl Anomaly {
    pub(crate) fn new(kind: AnomalyKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

/// The VERSION structure (MS-NLMP 2.2.2.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtlmVersion {
    /// `ProductMajorVersion`.
    pub major: u8,
    /// `ProductMinorVersion`.
    pub minor: u8,
    /// `ProductBuild`.
    pub build: u16,
    /// The three reserved bytes, as sent.
    #[serde(default)]
    pub reserved: [u8; 3],
    /// `NTLMRevisionCurrent`.
    pub revision: u8,
}

impl NtlmVersion {
    /// The 8 wire bytes.
    pub fn to_bytes(&self) -> [u8; 8] {
        let b = self.build.to_le_bytes();
        [
            self.major,
            self.minor,
            b[0],
            b[1],
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
            self.revision,
        ]
    }

    /// Decodes 8 wire bytes.
    pub fn from_bytes(b: &[u8; 8]) -> Self {
        Self {
            major: b[0],
            minor: b[1],
            build: u16::from_le_bytes([b[2], b[3]]),
            reserved: [b[4], b[5], b[6]],
            revision: b[7],
        }
    }
}

/// One attribute–value pair of target information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvPair {
    pub id: u16,
    #[serde(with = "hex_serde")]
    pub value: Vec<u8>,
}

/// A decoded AV pair list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvPairs {
    /// Pairs in wire order, excluding `MsvAvEOL`.
    pub pairs: Vec<AvPair>,
    /// True when `MsvAvEOL` was found.
    pub terminated: bool,
    /// Bytes after `MsvAvEOL` (padding), as sent.
    #[serde(with = "hex_serde")]
    pub trailing: Vec<u8>,
}

impl AvPairs {
    /// Decodes an AV pair list, keeping at most `max_pairs` pairs.
    pub fn parse(bytes: &[u8], max_pairs: usize, anomalies: &mut Vec<Anomaly>) -> Self {
        let mut out = Self::default();
        let mut pos = 0usize;
        loop {
            let (Some(id), Some(len)) = (u16_at(bytes, pos), u16_at(bytes, pos.saturating_add(2)))
            else {
                if pos < bytes.len() {
                    out.trailing = bytes.get(pos..).unwrap_or_default().to_vec();
                }
                anomalies.push(Anomaly::new(
                    AnomalyKind::UnterminatedAvPairs,
                    format!("AV pair list ends without MsvAvEOL at byte {pos}"),
                ));
                return out;
            };
            let start = pos.saturating_add(4);
            let end = start.saturating_add(usize::from(len));
            if id == av_id::EOL {
                out.terminated = true;
                out.trailing = bytes.get(start..).unwrap_or_default().to_vec();
                if len != 0 {
                    anomalies.push(Anomaly::new(
                        AnomalyKind::UnterminatedAvPairs,
                        format!("MsvAvEOL with non-zero length {len}"),
                    ));
                }
                return out;
            }
            let Some(value) = bytes.get(start..end) else {
                out.trailing = bytes.get(pos..).unwrap_or_default().to_vec();
                anomalies.push(Anomaly::new(
                    AnomalyKind::UnterminatedAvPairs,
                    format!("AV pair 0x{id:04x} truncated (length {len})"),
                ));
                return out;
            };
            if out.pairs.len() >= max_pairs {
                out.trailing = bytes.get(pos..).unwrap_or_default().to_vec();
                anomalies.push(Anomaly::new(
                    AnomalyKind::TooManyAvPairs,
                    format!("more than {max_pairs} AV pairs"),
                ));
                return out;
            }
            out.pairs.push(AvPair {
                id,
                value: value.to_vec(),
            });
            pos = end;
        }
    }

    /// The value of the first pair with `id`.
    pub fn get(&self, id: u16) -> Option<&[u8]> {
        self.pairs
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.value.as_slice())
    }

    /// A UTF-16LE string pair, decoded.
    pub fn get_string(&self, id: u16) -> Option<String> {
        self.get(id).map(crate::wire::utf16le_lossy)
    }

    /// The `MsvAvFlags` value.
    pub fn flags(&self) -> Option<u32> {
        self.get(av_id::FLAGS).and_then(|v| u32_at(v, 0))
    }

    /// The `MsvAvTimestamp` value (FILETIME).
    pub fn timestamp(&self) -> Option<u64> {
        self.get(av_id::TIMESTAMP).and_then(|v| u64_at(v, 0))
    }
}

/// Encodes AV pairs followed by `MsvAvEOL`.
pub fn encode_av_pairs(pairs: &[AvPair]) -> Result<Vec<u8>, NtlmError> {
    let mut out = Vec::new();
    for p in pairs {
        let len = u16::try_from(p.value.len())
            .map_err(|_| NtlmError::Encode(format!("AV pair 0x{:04x} too long", p.id)))?;
        out.extend_from_slice(&p.id.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&p.value);
    }
    out.extend_from_slice(&[0, 0, 0, 0]);
    Ok(out)
}

/// The message type of an NTLMSSP token, or `None` when it does not start with the
/// signature.
pub fn message_type(token: &[u8]) -> Option<u32> {
    if token.get(..8)? != NTLMSSP_SIGNATURE {
        return None;
    }
    u32_at(token, 8)
}

/// True when `token` starts with `NTLMSSP\0`.
pub fn is_ntlmssp(token: &[u8]) -> bool {
    token.starts_with(&NTLMSSP_SIGNATURE)
}

fn check_header(token: &[u8], expected: u32, min_len: usize) -> Result<(), NtlmError> {
    if !is_ntlmssp(token) {
        return Err(NtlmError::BadSignature);
    }
    let got = u32_at(token, 8).ok_or(NtlmError::Truncated("message type"))?;
    if got != expected {
        return Err(NtlmError::WrongMessageType { expected, got });
    }
    if token.len() < min_len {
        return Err(NtlmError::Truncated("fixed header"));
    }
    Ok(())
}

/// The name of the encrypted session key field in anomalies.
pub(crate) const SESSION_KEY_FIELD: &str = "encrypted session key";

/// Start of the payload: the smallest offset of a non-empty field that does not overlap the
/// smallest possible header, or the message length when there is none.
fn payload_start(token: &[u8], fields: &[FieldRef], min_header: usize) -> usize {
    fields
        .iter()
        .filter(|f| f.len != 0)
        .filter_map(|f| usize::try_from(f.offset).ok())
        .filter(|&o| o >= min_header)
        .min()
        .unwrap_or(token.len())
        .min(token.len())
}

fn take_field(
    token: &[u8],
    f: &FieldRef,
    name: &str,
    header_end: usize,
    anomalies: &mut Vec<Anomaly>,
) -> Vec<u8> {
    match f.slice(token) {
        Some(s) => {
            if f.len != 0 && usize::try_from(f.offset).map_or(true, |o| o < header_end) {
                anomalies.push(Anomaly::new(
                    AnomalyKind::FieldOverlapsHeader,
                    format!("{name} at offset {} overlaps the header", f.offset),
                ));
            }
            s.to_vec()
        }
        None => {
            anomalies.push(Anomaly::new(
                AnomalyKind::FieldOutOfBounds,
                format!(
                    "{name}: offset {} length {} beyond message length {}",
                    f.offset,
                    f.len,
                    token.len()
                ),
            ));
            Vec::new()
        }
    }
}

struct StringCtx<'a> {
    unicode: bool,
    header_end: usize,
    cp: &'a OemCodePage,
}

fn take_string(
    token: &[u8],
    f: &FieldRef,
    name: &str,
    ctx: &StringCtx<'_>,
    anomalies: &mut Vec<Anomaly>,
) -> NtlmString {
    let raw = take_field(token, f, name, ctx.header_end, anomalies);
    if ctx.unicode && raw.len() % 2 == 1 {
        anomalies.push(Anomaly::new(
            AnomalyKind::OddUnicodeLength,
            format!("{name}: odd Unicode length {}", raw.len()),
        ));
    }
    NtlmString::decode_with(&raw, ctx.unicode, ctx.cp)
}

/// A decoded NEGOTIATE message (type 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiateMessage {
    pub flags: NegotiateFlags,
    /// Client-supplied domain (OEM), when the field exists and is non-empty.
    pub domain: Option<NtlmString>,
    /// Client-supplied workstation (OEM), when the field exists and is non-empty.
    pub workstation: Option<NtlmString>,
    /// Client version, when the field exists and is populated.
    pub version: Option<NtlmVersion>,
    /// Length of the fixed header as sent (16, 32 or 40 bytes).
    pub header_len: usize,
    pub anomalies: Vec<Anomaly>,
}

/// Decodes a NEGOTIATE message. Old 16-byte and 32-byte forms are accepted.
pub fn parse_negotiate(token: &[u8]) -> Result<NegotiateMessage, NtlmError> {
    parse_negotiate_with(token, &OemCodePage::default())
}

/// [`parse_negotiate`] with the OEM code page `cp` for the domain and workstation.
pub fn parse_negotiate_with(token: &[u8], cp: &OemCodePage) -> Result<NegotiateMessage, NtlmError> {
    check_header(token, NEGOTIATE_TYPE, 16)?;
    let flags = NegotiateFlags(u32_at(token, 12).ok_or(NtlmError::Truncated("flags"))?);
    let mut anomalies = Vec::new();
    let dom_f = FieldRef::read(token, 16);
    let ws_f = FieldRef::read(token, 24);
    let fields: Vec<FieldRef> = [dom_f, ws_f].into_iter().flatten().collect();
    let start = payload_start(token, &fields, 32);
    let header_len = if dom_f.is_none() {
        16
    } else if ws_f.is_none() {
        24
    } else if start >= 40 {
        40
    } else {
        32
    };
    let ctx = StringCtx {
        unicode: false,
        header_end: header_len,
        cp,
    };
    let mut string = |f: Option<FieldRef>, name: &str| {
        f.filter(|f| f.len != 0)
            .map(|f| take_string(token, &f, name, &ctx, &mut anomalies))
    };
    let domain = string(dom_f, "domain");
    let workstation = string(ws_f, "workstation");
    let version = if header_len >= 40 {
        array_at::<8>(token, 32)
            .filter(|v| flags.contains(NegotiateFlags::NEGOTIATE_VERSION) || v != &[0u8; 8])
            .map(|v| NtlmVersion::from_bytes(&v))
    } else {
        None
    };
    Ok(NegotiateMessage {
        flags,
        domain,
        workstation,
        version,
        header_len,
        anomalies,
    })
}

/// A decoded CHALLENGE message (type 2). Used by tests and client-side tooling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeMessage {
    pub target_name: NtlmString,
    pub target_name_field: FieldRef,
    pub flags: NegotiateFlags,
    pub server_challenge: [u8; 8],
    pub reserved: [u8; 8],
    /// Target information as sent, when the field exists.
    #[serde(with = "hex_serde")]
    pub target_info_raw: Vec<u8>,
    pub target_info_field: Option<FieldRef>,
    pub target_info: AvPairs,
    pub version: Option<NtlmVersion>,
    pub header_len: usize,
    pub anomalies: Vec<Anomaly>,
}

/// Decodes a CHALLENGE message.
pub fn parse_challenge(token: &[u8], limits: &Limits) -> Result<ChallengeMessage, NtlmError> {
    parse_challenge_with(token, limits, &OemCodePage::default())
}

/// [`parse_challenge`] with the OEM code page `cp` for a non-Unicode target name.
pub fn parse_challenge_with(
    token: &[u8],
    limits: &Limits,
    cp: &OemCodePage,
) -> Result<ChallengeMessage, NtlmError> {
    check_header(token, CHALLENGE_TYPE, 32)?;
    let mut anomalies = Vec::new();
    let tn_f = FieldRef::read(token, 12).ok_or(NtlmError::Truncated("target name"))?;
    let flags = NegotiateFlags(u32_at(token, 20).ok_or(NtlmError::Truncated("flags"))?);
    let server_challenge = array_at::<8>(token, 24).ok_or(NtlmError::Truncated("challenge"))?;
    let ti_f = FieldRef::read(token, 40);
    let fields: Vec<FieldRef> = [Some(tn_f), ti_f].into_iter().flatten().collect();
    let start = payload_start(token, &fields, 32);
    let ti_f = ti_f.filter(|_| start >= 48);
    let header_len = if start >= 56 && token.len() >= 56 {
        56
    } else if ti_f.is_some() {
        48
    } else {
        start.min(40)
    };
    // The 32-byte header ends before the reserved field: what follows is payload.
    let reserved = if header_len >= 40 {
        array_at::<8>(token, 32).unwrap_or_default()
    } else {
        [0; 8]
    };
    let unicode = flags.contains(NegotiateFlags::NEGOTIATE_UNICODE);
    let ctx = StringCtx {
        unicode,
        header_end: header_len,
        cp,
    };
    let target_name = take_string(token, &tn_f, "target name", &ctx, &mut anomalies);
    let target_info_raw = match &ti_f {
        Some(f) => take_field(token, f, "target info", header_len, &mut anomalies),
        None => Vec::new(),
    };
    let target_info = if ti_f.is_some_and(|f| f.len != 0) {
        AvPairs::parse(&target_info_raw, limits.max_av_pairs, &mut anomalies)
    } else {
        AvPairs::default()
    };
    let version = if header_len >= 56 {
        array_at::<8>(token, 48).map(|v| NtlmVersion::from_bytes(&v))
    } else {
        None
    };
    Ok(ChallengeMessage {
        target_name,
        target_name_field: tn_f,
        flags,
        server_challenge,
        reserved,
        target_info_raw,
        target_info_field: ti_f,
        target_info,
        version,
        header_len,
        anomalies,
    })
}

/// `Single_Host_Data` (MS-NLMP 2.2.2.2), the value of `MsvAvSingleHost`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleHostData {
    /// `Size`, as sent (48 for the structure of the specification).
    pub size: u32,
    /// `Z4`, as sent (zero in the specification).
    pub z4: u32,
    /// `CustomData` (8 bytes): platform-specific, as sent.
    #[serde(with = "hex_serde")]
    pub custom_data: Vec<u8>,
    /// `MachineID` (32 bytes): a random value the client machine creates at startup. Stable
    /// for one boot of the client, so it links sessions of the same machine.
    #[serde(with = "hex_serde")]
    pub machine_id: Vec<u8>,
    /// Bytes after the 48-byte structure, as sent.
    #[serde(with = "hex_serde")]
    pub extra: Vec<u8>,
}

impl SingleHostData {
    /// Length of the structure in the specification.
    pub const LEN: usize = 48;

    /// Decodes the value of an `MsvAvSingleHost` pair; `None` when it is shorter than the
    /// structure.
    pub fn parse(value: &[u8]) -> Option<Self> {
        if value.len() < Self::LEN {
            return None;
        }
        Some(Self {
            size: u32_at(value, 0)?,
            z4: u32_at(value, 4)?,
            custom_data: value.get(8..16)?.to_vec(),
            machine_id: value.get(16..48)?.to_vec(),
            extra: value.get(48..).unwrap_or_default().to_vec(),
        })
    }

    /// True when `Size` and `Z4` hold the values of the specification and nothing follows.
    pub fn is_regular(&self) -> bool {
        usize::try_from(self.size).is_ok_and(|s| s == Self::LEN) && self.z4 == 0
    }
}

/// The structure of an NTLMv2 response (MS-NLMP 2.2.2.8 and 2.2.2.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtlmV2Response {
    /// `NTProofStr`: the first 16 bytes.
    pub nt_proof_str: [u8; 16],
    pub resp_type: u8,
    pub hi_resp_type: u8,
    /// Reserved1 (2 bytes) and Reserved2 (4 bytes), as sent.
    pub reserved1: [u8; 6],
    /// Client time (FILETIME).
    pub timestamp: u64,
    pub client_challenge: [u8; 8],
    pub reserved3: [u8; 4],
    /// The client's copy of the target information, possibly extended with its own pairs
    /// (`MsvAvFlags`, `MsvAvTimestamp`, `MsvAvTargetName`, `MsvAvChannelBindings`...).
    pub av_pairs: AvPairs,
}

impl NtlmV2Response {
    /// Decodes the response; `None` when it is shorter than the fixed structure.
    pub fn parse(nt: &[u8], limits: &Limits, anomalies: &mut Vec<Anomaly>) -> Option<Self> {
        const FIXED: usize = 16 + 28;
        if nt.len() < FIXED {
            anomalies.push(Anomaly::new(
                AnomalyKind::ShortNtlmV2Response,
                format!("NTLMv2 response of {} bytes", nt.len()),
            ));
            return None;
        }
        let nt_proof_str = array_at::<16>(nt, 0)?;
        let av_bytes = nt.get(FIXED..).unwrap_or_default();
        Some(Self {
            nt_proof_str,
            resp_type: *nt.get(16)?,
            hi_resp_type: *nt.get(17)?,
            reserved1: array_at::<6>(nt, 18)?,
            timestamp: u64_at(nt, 24)?,
            client_challenge: array_at::<8>(nt, 32)?,
            reserved3: array_at::<4>(nt, 40)?,
            av_pairs: AvPairs::parse(av_bytes, limits.max_av_pairs, anomalies),
        })
    }

    /// True when `MsvAvFlags` announces a MIC.
    pub fn mic_announced(&self) -> bool {
        self.av_pairs
            .flags()
            .is_some_and(|f| f & AV_FLAG_MIC_PRESENT != 0)
    }

    /// The raw `MsvAvSingleHost` value, when the client sent one.
    pub fn single_host_raw(&self) -> Option<&[u8]> {
        self.av_pairs.get(av_id::SINGLE_HOST)
    }

    /// The decoded `MsvAvSingleHost` value, when the client sent a well-formed one.
    pub fn single_host(&self) -> Option<SingleHostData> {
        self.single_host_raw().and_then(SingleHostData::parse)
    }

    /// The `MsvAvChannelBindings` value (an MD5 hash), when the client sent one.
    pub fn channel_bindings(&self) -> Option<&[u8]> {
        self.av_pairs.get(av_id::CHANNEL_BINDINGS)
    }

    /// The `MsvAvTargetName` value (the SPN the client meant), decoded.
    pub fn target_name(&self) -> Option<String> {
        self.av_pairs.get_string(av_id::TARGET_NAME)
    }
}

/// A decoded AUTHENTICATE message (type 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticateMessage {
    /// `NegotiateFlags` as sent; `None` for headers too short to hold the field.
    pub flags: Option<NegotiateFlags>,
    /// Flags used to decode the message (the sent ones, else the negotiated ones).
    pub effective_flags: NegotiateFlags,
    #[serde(with = "hex_serde")]
    pub lm_response: Vec<u8>,
    #[serde(with = "hex_serde")]
    pub nt_response: Vec<u8>,
    pub domain: NtlmString,
    pub user: NtlmString,
    pub workstation: NtlmString,
    #[serde(with = "hex_serde")]
    pub encrypted_random_session_key: Vec<u8>,
    pub version: Option<NtlmVersion>,
    /// The 16 bytes at offset 72, when the header is long enough to hold a MIC.
    pub mic: Option<[u8; 16]>,
    /// Length of the fixed header as sent (52, 60, 64, 72 or 88 bytes).
    pub header_len: usize,
    /// The NTLMv2 structure, when the NT response is longer than 24 bytes.
    pub ntlmv2: Option<NtlmV2Response>,
    pub anomalies: Vec<Anomaly>,
}

/// Byte offset of the MIC in an AUTHENTICATE message.
pub const MIC_OFFSET: usize = 72;

impl AuthenticateMessage {
    /// True when the client announced a MIC in `MsvAvFlags`.
    pub fn mic_announced(&self) -> bool {
        self.ntlmv2
            .as_ref()
            .is_some_and(NtlmV2Response::mic_announced)
    }

    /// True for an anonymous authentication (MS-NLMP 3.2.5.1.2).
    pub fn is_anonymous(&self) -> bool {
        self.user.is_empty()
            && self.nt_response.is_empty()
            && (self.lm_response.is_empty() || self.lm_response == [0u8])
    }
}

/// Decodes an AUTHENTICATE message. `negotiated` supplies the flags when the message is too
/// old to carry its own.
pub fn parse_authenticate(
    token: &[u8],
    negotiated: NegotiateFlags,
    limits: &Limits,
) -> Result<AuthenticateMessage, NtlmError> {
    parse_authenticate_with(token, negotiated, limits, &OemCodePage::default())
}

/// [`parse_authenticate`] with the OEM code page `cp` for non-Unicode names.
pub fn parse_authenticate_with(
    token: &[u8],
    negotiated: NegotiateFlags,
    limits: &Limits,
    cp: &OemCodePage,
) -> Result<AuthenticateMessage, NtlmError> {
    check_header(token, AUTHENTICATE_TYPE, 52)?;
    let mut anomalies = Vec::new();
    let read = |off: usize, what: &'static str| {
        FieldRef::read(token, off).ok_or(NtlmError::Truncated(what))
    };
    let lm_f = read(12, "LM response field")?;
    let nt_f = read(20, "NT response field")?;
    let dom_f = read(28, "domain field")?;
    let user_f = read(36, "user field")?;
    let ws_f = read(44, "workstation field")?;
    let key_f_raw = FieldRef::read(token, 52);
    let mut fields = vec![lm_f, nt_f, dom_f, user_f, ws_f];
    fields.extend(key_f_raw);
    let start = payload_start(token, &fields, 52);
    let key_f = key_f_raw.filter(|_| start >= 60);
    let flags = if start >= 64 {
        u32_at(token, 60).map(NegotiateFlags)
    } else {
        None
    };
    let effective_flags = flags.unwrap_or(negotiated);
    let header_len = if start >= 88 {
        88
    } else if start >= 72 {
        72
    } else if start >= 64 {
        64
    } else if start >= 60 {
        60
    } else {
        52
    };
    let unicode = effective_flags.contains(NegotiateFlags::NEGOTIATE_UNICODE);
    let lm_response = take_field(token, &lm_f, "LM response", header_len, &mut anomalies);
    let nt_response = take_field(token, &nt_f, "NT response", header_len, &mut anomalies);
    let ctx = StringCtx {
        unicode,
        header_end: header_len,
        cp,
    };
    let domain = take_string(token, &dom_f, "domain", &ctx, &mut anomalies);
    let user = take_string(token, &user_f, "user", &ctx, &mut anomalies);
    let workstation = take_string(token, &ws_f, "workstation", &ctx, &mut anomalies);
    let encrypted_random_session_key = match &key_f {
        Some(f) => take_field(token, f, SESSION_KEY_FIELD, header_len, &mut anomalies),
        None => Vec::new(),
    };
    let version = if header_len >= 72 {
        array_at::<8>(token, 64)
            .filter(|v| {
                effective_flags.contains(NegotiateFlags::NEGOTIATE_VERSION) || v != &[0u8; 8]
            })
            .map(|v| NtlmVersion::from_bytes(&v))
    } else {
        None
    };
    let mic = if header_len >= 88 {
        array_at::<16>(token, MIC_OFFSET)
    } else {
        None
    };
    let ntlmv2 = if nt_response.len() > 24 {
        NtlmV2Response::parse(&nt_response, limits, &mut anomalies)
    } else {
        None
    };
    let msg = AuthenticateMessage {
        flags,
        effective_flags,
        lm_response,
        nt_response,
        domain,
        user,
        workstation,
        encrypted_random_session_key,
        version,
        mic,
        header_len,
        ntlmv2,
        anomalies,
    };
    let mut msg = msg;
    if msg.mic_announced() && msg.mic.is_none() {
        msg.anomalies.push(Anomaly::new(
            AnomalyKind::MicFieldMissing,
            "MsvAvFlags announces a MIC but the header has no MIC field",
        ));
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn av_pairs_tolerate_garbage() {
        let mut an = Vec::new();
        let p = AvPairs::parse(&[1, 0, 4, 0, b'a', 0], 8, &mut an);
        assert!(p.pairs.is_empty());
        assert!(!p.terminated);
        assert_eq!(an.len(), 1);
        let mut an = Vec::new();
        let p = AvPairs::parse(&[2, 0, 2, 0, b'a', 0, 0, 0, 0, 0, 9, 9], 8, &mut an);
        assert_eq!(p.pairs.len(), 1);
        assert!(p.terminated);
        assert_eq!(p.trailing, vec![9, 9]);
        assert!(an.is_empty());
    }

    #[test]
    fn short_negotiate_forms() {
        let mut m = NTLMSSP_SIGNATURE.to_vec();
        m.extend_from_slice(&1u32.to_le_bytes());
        m.extend_from_slice(&0x0000_8207u32.to_le_bytes());
        let n = parse_negotiate(&m).unwrap();
        assert_eq!(n.header_len, 16);
        assert_eq!(n.flags.bits(), 0x8207);
        assert!(n.domain.is_none());
        assert!(parse_negotiate(&m[..15]).is_err());
        assert!(matches!(
            parse_challenge(&m, &Limits::default()),
            Err(NtlmError::WrongMessageType { .. })
        ));
    }
}
