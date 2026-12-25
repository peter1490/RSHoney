//! Capability exchange and connection finalisation PDUs ([MS-RDPBCGR] 2.2.1.13–2.2.1.22):
//! the server's Demand Active PDU, the client's Confirm Active PDU, and the Share Data PDUs
//! of the finalisation (Synchronize, Control, Persistent Key List, Font List / Font Map).

use serde::{Deserialize, Serialize};

use super::reader::{DecodeError, EncodeError, PutExt, Reader};

/// `PDUTYPE_DEMANDACTIVEPDU`.
pub const PDUTYPE_DEMANDACTIVE: u16 = 0x1;
/// `PDUTYPE_CONFIRMACTIVEPDU`.
pub const PDUTYPE_CONFIRMACTIVE: u16 = 0x3;
/// `PDUTYPE_DEACTIVATEALLPDU`.
pub const PDUTYPE_DEACTIVATEALL: u16 = 0x6;
/// `PDUTYPE_DATAPDU`.
pub const PDUTYPE_DATA: u16 = 0x7;
/// `TS_PROTOCOL_VERSION`, ORed into `pduType`.
pub const TS_PROTOCOL_VERSION: u16 = 0x10;
/// `totalLength` of a flow-control PDU.
pub const FLOW_PDU_MARKER: u16 = 0x8000;

/// `PDUTYPE2_CONTROL`.
pub const PDUTYPE2_CONTROL: u8 = 0x14;
/// `PDUTYPE2_INPUT`.
pub const PDUTYPE2_INPUT: u8 = 0x1C;
/// `PDUTYPE2_SYNCHRONIZE`.
pub const PDUTYPE2_SYNCHRONIZE: u8 = 0x1F;
/// `PDUTYPE2_REFRESH_RECT`.
pub const PDUTYPE2_REFRESH_RECT: u8 = 0x21;
/// `PDUTYPE2_SUPPRESS_OUTPUT`.
pub const PDUTYPE2_SUPPRESS_OUTPUT: u8 = 0x23;
/// `PDUTYPE2_SAVE_SESSION_INFO`.
pub const PDUTYPE2_SAVE_SESSION_INFO: u8 = 0x26;
/// `PDUTYPE2_SHUTDOWN_REQUEST`.
pub const PDUTYPE2_SHUTDOWN_REQUEST: u8 = 0x24;
/// `PDUTYPE2_FONTLIST`.
pub const PDUTYPE2_FONTLIST: u8 = 0x27;
/// `PDUTYPE2_FONTMAP`.
pub const PDUTYPE2_FONTMAP: u8 = 0x28;
/// `PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST`.
pub const PDUTYPE2_PERSISTENT_KEY_LIST: u8 = 0x2B;
/// `PDUTYPE2_UPDATE`.
pub const PDUTYPE2_UPDATE: u8 = 0x02;
/// `PDUTYPE2_SHUTDOWN_DENIED`.
pub const PDUTYPE2_SHUTDOWN_DENIED: u8 = 0x25;
/// `UPDATETYPE_SYNCHRONIZE`.
pub const UPDATETYPE_SYNCHRONIZE: u16 = 0x0003;
/// `FASTPATH_UPDATETYPE_SYNCHRONIZE`.
pub const FASTPATH_UPDATETYPE_SYNCHRONIZE: u8 = 0x03;

/// `CTRLACTION_REQUEST_CONTROL`.
pub const CTRLACTION_REQUEST_CONTROL: u16 = 0x0001;
/// `CTRLACTION_COOPERATE`.
pub const CTRLACTION_COOPERATE: u16 = 0x0004;

/// `CAPSTYPE_GENERAL`.
pub const CAPSTYPE_GENERAL: u16 = 0x0001;

/// Most capability sets decoded from a Confirm Active PDU.
const MAX_CAPABILITY_SETS: usize = 64;

/// One capability set, as sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub capability_type: u16,
    /// Declared `lengthCapability` (header included).
    pub length: u16,
    /// The data after the four-byte header, hexadecimal.
    pub data: String,
}

/// The general capability set's operating-system fields (fingerprint material).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralCapability {
    pub os_major_type: u16,
    pub os_minor_type: u16,
    pub protocol_version: u16,
    pub extra_flags: Option<u16>,
}

/// A decoded Confirm Active PDU.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmActive {
    pub pdu_source: u16,
    pub share_id: u32,
    pub originator_id: u16,
    /// `sourceDescriptor`, decoded lossily.
    pub source_descriptor: String,
    /// Declared `numberCapabilities`.
    pub number_capabilities: u16,
    /// Capability sets in the order sent (bounded).
    pub capability_sets: Vec<CapabilitySet>,
    /// The general capability set, decoded.
    pub general: Option<GeneralCapability>,
    /// Non-fatal oddities.
    pub oddities: Vec<String>,
}

/// The Share Control Header of a slow-path PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareControlHeader {
    pub total_length: u16,
    pub pdu_type: u16,
    pub pdu_source: Option<u16>,
}

impl ShareControlHeader {
    /// The PDU type without the protocol version bits.
    pub fn kind(&self) -> u16 {
        self.pdu_type & 0x000F
    }
}

/// A client Share Data PDU.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientDataPdu {
    pub share_id: u32,
    pub stream_id: u8,
    pub pdu_type2: u8,
    pub compressed_type: u8,
    /// Decoded payload of the finalisation PDUs.
    pub detail: ClientDataDetail,
}

/// The decoded payload of a client Share Data PDU.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientDataDetail {
    Synchronize {
        message_type: u16,
        target_user: u16,
    },
    Control {
        action: u16,
        grant_id: u16,
        control_id: u32,
    },
    FontList {
        number_fonts: u16,
        total_num_fonts: u16,
        list_flags: u16,
        entry_size: u16,
    },
    /// Keyboard and mouse input (slow-path Input PDU or fast-path input PDU).
    Input {
        /// The events came in a fast-path PDU (which has no Share Data Header: `share_id`
        /// and `stream_id` are then zero).
        fast_path: bool,
        events: Vec<InputEvent>,
    },
    /// Anything else: the payload length only.
    Other {
        payload_len: usize,
    },
}

/// One input event ([MS-RDPBCGR] 2.2.8.1.1.3.1.1 and 2.2.8.1.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum InputEvent {
    /// A key by scancode.
    Scancode {
        flags: u16,
        code: u16,
    },
    /// A key by Unicode code unit.
    Unicode {
        flags: u16,
        code: u16,
    },
    Mouse {
        flags: u16,
        x: u16,
        y: u16,
    },
    ExtendedMouse {
        flags: u16,
        x: u16,
        y: u16,
    },
    /// Lock key state.
    Sync {
        toggle_flags: u32,
    },
    /// A message type the decoder does not know.
    Other {
        message_type: u16,
    },
}

/// `KBDFLAGS_RELEASE` of a slow-path keyboard event.
pub const KBDFLAGS_RELEASE: u16 = 0x8000;

/// Decodes the events of a slow-path Input PDU (`PDUTYPE2_INPUT` payload).
pub fn parse_slow_input(payload: &[u8]) -> Result<Vec<InputEvent>, DecodeError> {
    let mut r = Reader::new(payload);
    let count = r.u16_le("input numEvents")?;
    let _pad = r.u16_le("input pad2Octets")?;
    let mut events = Vec::new();
    for _ in 0..count {
        let _time = r.u32_le("input eventTime")?;
        let message_type = r.u16_le("input messageType")?;
        let a = r.u16_le("input data")?;
        let b = r.u16_le("input data")?;
        let c = r.u16_le("input data")?;
        events.push(match message_type {
            0x0000 => InputEvent::Sync {
                toggle_flags: u32::from(b) | (u32::from(c) << 16),
            },
            0x0004 => InputEvent::Scancode { flags: a, code: b },
            0x0005 => InputEvent::Unicode { flags: a, code: b },
            0x8001 => InputEvent::Mouse {
                flags: a,
                x: b,
                y: c,
            },
            0x8002 => InputEvent::ExtendedMouse {
                flags: a,
                x: b,
                y: c,
            },
            other => InputEvent::Other {
                message_type: other,
            },
        });
    }
    Ok(events)
}

/// Decodes `count` events of a fast-path input PDU (after any signature).
pub fn parse_fast_path_input(data: &[u8], count: u8) -> Result<Vec<InputEvent>, DecodeError> {
    let mut r = Reader::new(data);
    let mut events = Vec::new();
    for _ in 0..count {
        let header = r.u8("fast-path eventHeader")?;
        let flags = header & 0x1F;
        // FASTPATH_INPUT_KBDFLAGS_RELEASE is 0x01, EXTENDED 0x02, EXTENDED1 0x04: reported
        // as the slow-path flags 0x8000, 0x0100 and 0x0200.
        let key_flags = (if flags & 0x01 != 0 {
            KBDFLAGS_RELEASE
        } else {
            0
        }) | (if flags & 0x02 != 0 { 0x0100 } else { 0 })
            | (if flags & 0x04 != 0 { 0x0200 } else { 0 });
        events.push(match header >> 5 {
            0 => InputEvent::Scancode {
                flags: key_flags,
                code: u16::from(r.u8("fast-path keyCode")?),
            },
            1 => InputEvent::Mouse {
                flags: r.u16_le("fast-path pointerFlags")?,
                x: r.u16_le("fast-path xPos")?,
                y: r.u16_le("fast-path yPos")?,
            },
            2 => InputEvent::ExtendedMouse {
                flags: r.u16_le("fast-path pointerFlags")?,
                x: r.u16_le("fast-path xPos")?,
                y: r.u16_le("fast-path yPos")?,
            },
            3 => InputEvent::Sync {
                toggle_flags: u32::from(flags),
            },
            4 => InputEvent::Unicode {
                flags: key_flags,
                code: r.u16_le("fast-path unicodeCode")?,
            },
            6 => {
                let _timestamp = r.u32_le("fast-path timestamp")?;
                InputEvent::Other { message_type: 6 }
            }
            other => {
                return Err(r.invalid("fast-path eventCode", format!("{other}")));
            }
        });
    }
    Ok(events)
}

/// A client slow-path PDU of the activation phase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientSharePdu {
    ConfirmActive(Box<ConfirmActive>),
    Data(ClientDataPdu),
    /// A flow-control PDU (ignored).
    Flow,
    /// Another Share Control PDU type.
    Other {
        header: ShareControlHeader,
    },
}

fn read_header(r: &mut Reader<'_>) -> Result<ShareControlHeader, DecodeError> {
    let total_length = r.u16_le("share control totalLength")?;
    if total_length == FLOW_PDU_MARKER {
        return Ok(ShareControlHeader {
            total_length,
            pdu_type: 0,
            pdu_source: None,
        });
    }
    let pdu_type = r.u16_le("share control pduType")?;
    let pdu_source = if r.remaining() >= 2 {
        Some(r.u16_le("share control pduSource")?)
    } else {
        None
    };
    Ok(ShareControlHeader {
        total_length,
        pdu_type,
        pdu_source,
    })
}

fn parse_confirm_active(
    r: &mut Reader<'_>,
    header: ShareControlHeader,
    ignore_combined_length: bool,
) -> Result<ConfirmActive, DecodeError> {
    let share_id = r.u32_le("confirm active shareId")?;
    let originator_id = r.u16_le("confirm active originatorId")?;
    let len_src = r.u16_le("confirm active lengthSourceDescriptor")?;
    let len_caps = r.u16_le("confirm active lengthCombinedCapabilities")?;
    let src = r.take(usize::from(len_src), "confirm active sourceDescriptor")?;
    let mut oddities = Vec::new();
    let caps = if ignore_combined_length {
        if usize::from(len_caps) != r.remaining() {
            oddities.push(format!(
                "lengthCombinedCapabilities {len_caps}, {} bytes present",
                r.remaining()
            ));
        }
        r.take_rest()
    } else {
        r.take(usize::from(len_caps), "confirm active capabilitySets")?
    };
    if !r.is_empty() {
        oddities.push(format!("{} bytes after the capability sets", r.remaining()));
    }
    let mut c = Reader::new(caps);
    let number_capabilities = c.u16_le("confirm active numberCapabilities")?;
    let _pad = c.u16_le("confirm active pad2Octets")?;
    let mut sets = Vec::new();
    let mut general = None;
    while !c.is_empty() {
        if sets.len() >= MAX_CAPABILITY_SETS {
            oddities.push("too many capability sets; the rest was ignored".to_owned());
            break;
        }
        let capability_type = c.u16_le("capabilitySetType")?;
        let length = c.u16_le("lengthCapability")?;
        let body_len = usize::from(length)
            .checked_sub(4)
            .ok_or_else(|| c.invalid("lengthCapability", format!("{length} < 4")))?;
        let body = c.take(body_len, "capabilityData")?;
        if capability_type == CAPSTYPE_GENERAL {
            let mut g = Reader::new(body);
            if let (Ok(os_major_type), Ok(os_minor_type), Ok(protocol_version)) = (
                g.u16_le("general osMajorType"),
                g.u16_le("general osMinorType"),
                g.u16_le("general protocolVersion"),
            ) {
                // pad2octetsA, compressionTypes, extraFlags.
                let extra_flags = g
                    .skip(4, "general pad and compressionTypes")
                    .ok()
                    .and_then(|()| g.u16_le("general extraFlags").ok());
                general = Some(GeneralCapability {
                    os_major_type,
                    os_minor_type,
                    protocol_version,
                    extra_flags,
                });
            }
        }
        sets.push(CapabilitySet {
            capability_type,
            length,
            data: hex::encode(body),
        });
    }
    if usize::from(number_capabilities) != sets.len() {
        oddities.push(format!(
            "numberCapabilities {number_capabilities}, {} sets present",
            sets.len()
        ));
    }
    Ok(ConfirmActive {
        pdu_source: header.pdu_source.unwrap_or(0),
        share_id,
        originator_id,
        source_descriptor: String::from_utf8_lossy(src).into_owned(),
        number_capabilities,
        capability_sets: sets,
        general,
        oddities,
    })
}

fn parse_data_pdu(r: &mut Reader<'_>) -> Result<ClientDataPdu, DecodeError> {
    let share_id = r.u32_le("share data shareId")?;
    let _pad1 = r.u8("share data pad1")?;
    let stream_id = r.u8("share data streamId")?;
    let _uncompressed = r.u16_le("share data uncompressedLength")?;
    let pdu_type2 = r.u8("share data pduType2")?;
    let compressed_type = r.u8("share data compressedType")?;
    let _compressed_len = r.u16_le("share data compressedLength")?;
    let payload = r.take_rest();
    let mut p = Reader::new(payload);
    let detail = match pdu_type2 {
        PDUTYPE2_SYNCHRONIZE => ClientDataDetail::Synchronize {
            message_type: p.u16_le("synchronize messageType")?,
            target_user: p.u16_le("synchronize targetUser")?,
        },
        PDUTYPE2_CONTROL => ClientDataDetail::Control {
            action: p.u16_le("control action")?,
            grant_id: p.u16_le("control grantId")?,
            control_id: p.u32_le("control controlId")?,
        },
        PDUTYPE2_INPUT => match parse_slow_input(payload) {
            Ok(events) => ClientDataDetail::Input {
                fast_path: false,
                events,
            },
            Err(_) => ClientDataDetail::Other {
                payload_len: payload.len(),
            },
        },
        PDUTYPE2_FONTLIST => ClientDataDetail::FontList {
            number_fonts: p.u16_le("font list numberFonts")?,
            total_num_fonts: p.u16_le("font list totalNumFonts")?,
            list_flags: p.u16_le("font list listFlags")?,
            entry_size: p.u16_le("font list entrySize")?,
        },
        _ => ClientDataDetail::Other {
            payload_len: payload.len(),
        },
    };
    Ok(ClientDataPdu {
        share_id,
        stream_id,
        pdu_type2,
        compressed_type,
        detail,
    })
}

/// Parses a client slow-path PDU (after any security header).
pub fn parse_client_share_pdu(data: &[u8]) -> Result<ClientSharePdu, DecodeError> {
    parse_client_share_pdu_with(data, false)
}

/// [`parse_client_share_pdu`] for a server that does not look at
/// `lengthCombinedCapabilities` when `ignore_combined_length`: the capability sets are all that
/// follows the source descriptor.
pub fn parse_client_share_pdu_with(
    data: &[u8],
    ignore_combined_length: bool,
) -> Result<ClientSharePdu, DecodeError> {
    let mut r = Reader::new(data);
    let header = read_header(&mut r)?;
    if header.total_length == FLOW_PDU_MARKER {
        return Ok(ClientSharePdu::Flow);
    }
    match header.kind() {
        PDUTYPE_CONFIRMACTIVE => Ok(ClientSharePdu::ConfirmActive(Box::new(
            parse_confirm_active(&mut r, header, ignore_combined_length)?,
        ))),
        PDUTYPE_DATA => Ok(ClientSharePdu::Data(parse_data_pdu(&mut r)?)),
        _ => Ok(ClientSharePdu::Other { header }),
    }
}

/// The fields of a Demand Active PDU.
#[derive(Clone, Debug)]
pub struct DemandActive<'a> {
    pub pdu_source: u16,
    pub share_id: u32,
    pub source_descriptor: &'a [u8],
    pub pad2_octets: u16,
    /// `(capabilitySetType, data)` pairs in order.
    pub capability_sets: Vec<(u16, &'a [u8])>,
    pub session_id: u32,
}

/// Encodes a Demand Active PDU (Share Control Header included).
pub fn encode_demand_active(p: &DemandActive<'_>) -> Result<Vec<u8>, EncodeError> {
    let err = EncodeError("demand active pdu");
    let mut caps = Vec::new();
    let count = u16::try_from(p.capability_sets.len()).map_err(|_| err.clone())?;
    caps.put_u16_le(count);
    caps.put_u16_le(p.pad2_octets);
    for (t, data) in &p.capability_sets {
        let len = data
            .len()
            .checked_add(4)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| err.clone())?;
        caps.put_u16_le(*t);
        caps.put_u16_le(len);
        caps.extend_from_slice(data);
    }
    let len_src = u16::try_from(p.source_descriptor.len()).map_err(|_| err.clone())?;
    let len_caps = u16::try_from(caps.len()).map_err(|_| err.clone())?;
    let total = 6usize
        .saturating_add(4 + 2 + 2)
        .saturating_add(p.source_descriptor.len())
        .saturating_add(caps.len())
        .saturating_add(4);
    let total16 = u16::try_from(total).map_err(|_| err)?;
    let mut out = Vec::with_capacity(total);
    out.put_u16_le(total16);
    out.put_u16_le(PDUTYPE_DEMANDACTIVE | TS_PROTOCOL_VERSION);
    out.put_u16_le(p.pdu_source);
    out.put_u32_le(p.share_id);
    out.put_u16_le(len_src);
    out.put_u16_le(len_caps);
    out.extend_from_slice(p.source_descriptor);
    out.extend_from_slice(&caps);
    out.put_u32_le(p.session_id);
    Ok(out)
}

/// Payload of a Synchronize PDU.
pub fn synchronize_payload(message_type: u16, target_user: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    out.put_u16_le(message_type);
    out.put_u16_le(target_user);
    out
}

/// Payload of a Control PDU.
pub fn control_payload(action: u16, grant_id: u16, control_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.put_u16_le(action);
    out.put_u16_le(grant_id);
    out.put_u32_le(control_id);
    out
}

/// Payload of a Font Map PDU.
pub fn font_map_payload(
    number_entries: u16,
    total_num_entries: u16,
    map_flags: u16,
    entry_size: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.put_u16_le(number_entries);
    out.put_u16_le(total_num_entries);
    out.put_u16_le(map_flags);
    out.put_u16_le(entry_size);
    out
}
