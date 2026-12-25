//! T.124 GCC Conference Create Request / Response and the RDP client and server data blocks
//! they carry ([MS-RDPBCGR] 2.2.1.3 and 2.2.1.4).

use serde::{Deserialize, Serialize};

use super::per;
use super::reader::{DecodeError, EncodeError, PutExt, Reader, ascii_lossy, utf16le_lossy};

/// T.124 OID `{0 0 20 124 0 1}` content octets.
pub const T124_OID: [u8; 5] = [0x00, 0x14, 0x7C, 0x00, 0x01];
/// Client-to-server H.221 key.
pub const H221_CLIENT_KEY: [u8; 4] = *b"Duca";

/// `CS_CORE`.
pub const CS_CORE: u16 = 0xC001;
/// `CS_SECURITY`.
pub const CS_SECURITY: u16 = 0xC002;
/// `CS_NET`.
pub const CS_NET: u16 = 0xC003;
/// `CS_CLUSTER`.
pub const CS_CLUSTER: u16 = 0xC004;
/// `CS_MONITOR`.
pub const CS_MONITOR: u16 = 0xC005;
/// `CS_MCS_MSGCHANNEL`.
pub const CS_MCS_MSGCHANNEL: u16 = 0xC006;
/// `CS_MONITOR_EX`.
pub const CS_MONITOR_EX: u16 = 0xC008;
/// `CS_MULTITRANSPORT`.
pub const CS_MULTITRANSPORT: u16 = 0xC00A;

/// `SC_CORE`.
pub const SC_CORE: u16 = 0x0C01;
/// `SC_SECURITY`.
pub const SC_SECURITY: u16 = 0x0C02;
/// `SC_NET`.
pub const SC_NET: u16 = 0x0C03;
/// `SC_MCS_MSGCHANNEL`.
pub const SC_MCS_MSGCHANNEL: u16 = 0x0C04;
/// `SC_MULTITRANSPORT`.
pub const SC_MULTITRANSPORT: u16 = 0x0C08;

/// Most data blocks accepted from one client.
const MAX_BLOCKS: usize = 32;
/// Most static channels recorded from one client (the field allows 31).
const MAX_CHANNELS: usize = 64;

/// The parts of a GCC Conference Create Request the server uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConferenceCreateRequest<'a> {
    /// Declared `connectPDU` length.
    pub connect_pdu_length: usize,
    /// Packed conference name digits.
    pub conference_name: &'a [u8],
    /// H.221 non-standard key (`Duca` from real clients).
    pub h221_key: [u8; 4],
    /// The client data blocks.
    pub user_data: &'a [u8],
}

/// Parses the PER-encoded `ConnectData` carried in the MCS Connect Initial user data.
pub fn parse_conference_create_request(
    data: &[u8],
) -> Result<ConferenceCreateRequest<'_>, DecodeError> {
    let mut r = Reader::new(data);
    let key_choice = r.u8("gcc key choice")?;
    if key_choice != 0 {
        return Err(r.invalid("gcc key choice", format!("0x{key_choice:02x}")));
    }
    let oid = per::read_object_identifier(&mut r)?;
    if oid != T124_OID {
        return Err(r.invalid("gcc t124 identifier", format!("{oid:02x?}")));
    }
    let connect_pdu_length = per::read_length(&mut r)?;
    let pdu_choice = r.u8("gcc connect pdu choice")?;
    if pdu_choice != 0 {
        return Err(r.invalid(
            "gcc connect pdu choice",
            format!("0x{pdu_choice:02x} is not conferenceCreateRequest"),
        ));
    }
    let selection = r.u8("gcc selection")?;
    if selection != 0x08 {
        return Err(r.invalid(
            "gcc selection",
            format!("0x{selection:02x}: unsupported optional fields"),
        ));
    }
    let conference_name = per::read_numeric_string(&mut r, 1)?;
    let _padding = r.u8("gcc padding")?;
    let sets = r.u8("gcc user data sets")?;
    if sets == 0 {
        return Err(r.invalid("gcc user data sets", "no user data"));
    }
    let value_choice = r.u8("gcc user data choice")?;
    if value_choice != 0xC0 {
        return Err(r.invalid("gcc user data choice", format!("0x{value_choice:02x}")));
    }
    let key = per::read_octet_string(&mut r, 4)?;
    let h221_key: [u8; 4] = key
        .try_into()
        .map_err(|_| r.invalid("gcc h221 key", format!("length {}", key.len())))?;
    let len = per::read_length(&mut r)?;
    let user_data = r.take(len, "gcc user data")?;
    Ok(ConferenceCreateRequest {
        connect_pdu_length,
        conference_name,
        h221_key,
        user_data,
    })
}

/// `TS_UD_CS_CORE`. Optional trailing fields are `None` when the client omitted them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCoreData {
    pub version: u32,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub color_depth: u16,
    pub sas_sequence: u16,
    pub keyboard_layout: u32,
    pub client_build: u32,
    pub client_name: String,
    pub keyboard_type: u32,
    pub keyboard_sub_type: u32,
    pub keyboard_function_key: u32,
    pub ime_file_name: String,
    pub post_beta2_color_depth: Option<u16>,
    pub client_product_id: Option<u16>,
    pub serial_number: Option<u32>,
    pub high_color_depth: Option<u16>,
    pub supported_color_depths: Option<u16>,
    pub early_capability_flags: Option<u16>,
    pub client_dig_product_id: Option<String>,
    pub connection_type: Option<u8>,
    pub pad1octet: Option<u8>,
    pub server_selected_protocol: Option<u32>,
    pub desktop_physical_width: Option<u32>,
    pub desktop_physical_height: Option<u32>,
    pub desktop_orientation: Option<u16>,
    pub desktop_scale_factor: Option<u32>,
    pub device_scale_factor: Option<u32>,
    /// Bytes left over after the last known field.
    pub extra_bytes: usize,
}

/// `TS_UD_CS_SEC`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSecurityData {
    pub encryption_methods: u32,
    pub ext_encryption_methods: u32,
}

/// One `CHANNEL_DEF`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDef {
    /// Name up to the first NUL.
    pub name: String,
    /// The eight raw name bytes.
    pub name_raw: [u8; 8],
    pub options: u32,
}

/// `TS_UD_CS_NET`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientNetworkData {
    /// Declared channel count.
    pub channel_count: u32,
    /// Channels actually present (bounded).
    pub channels: Vec<ChannelDef>,
}

/// `TS_UD_CS_CLUSTER`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientClusterData {
    pub flags: u32,
    pub redirected_session_id: u32,
}

/// A data block kept as raw bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawBlock {
    pub block_type: u16,
    pub data: Vec<u8>,
}

/// All client data blocks of a Conference Create Request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientData {
    pub core: Option<ClientCoreData>,
    pub security: Option<ClientSecurityData>,
    pub network: Option<ClientNetworkData>,
    pub cluster: Option<ClientClusterData>,
    /// `CS_MCS_MSGCHANNEL` flags.
    pub message_channel_flags: Option<u32>,
    /// `CS_MULTITRANSPORT` flags.
    pub multitransport_flags: Option<u32>,
    /// `CS_MONITOR`, raw.
    pub monitor: Option<Vec<u8>>,
    /// `CS_MONITOR_EX`, raw.
    pub monitor_ex: Option<Vec<u8>>,
    /// Block types in the order the client sent them (fingerprint material).
    pub block_order: Vec<u16>,
    /// Blocks of unknown type.
    pub unknown_blocks: Vec<RawBlock>,
    /// Non-fatal oddities.
    pub oddities: Vec<String>,
}

/// Parses the concatenated client data blocks.
pub fn parse_client_data(data: &[u8]) -> Result<ClientData, DecodeError> {
    let mut r = Reader::new(data);
    let mut out = ClientData::default();
    while !r.is_empty() {
        if out.block_order.len() >= MAX_BLOCKS {
            return Err(r.invalid("gcc client data", "too many blocks"));
        }
        let block_type = r.u16_le("gcc block type")?;
        let len = usize::from(r.u16_le("gcc block length")?);
        let body_len = len
            .checked_sub(4)
            .ok_or_else(|| r.invalid("gcc block length", format!("{len} < 4")))?;
        let body = r.take(body_len, "gcc block body")?;
        if !note_block(&mut out, block_type) {
            apply_block(&mut out, block_type, body)?;
        }
    }
    Ok(out)
}

/// Parses client data blocks the way a tolerant server does: reading stops at the first
/// block that does not fit (length below 4 or past the end), and a known block that does not
/// parse is passed over. Both are noted in [`ClientData::oddities`].
pub fn parse_client_data_lenient(data: &[u8]) -> ClientData {
    let mut r = Reader::new(data);
    let mut out = ClientData::default();
    while r.remaining() >= 4 && out.block_order.len() < MAX_BLOCKS {
        let header = r
            .u16_le("gcc block type")
            .and_then(|t| Ok((t, r.u16_le("gcc block length")?)));
        let Ok((block_type, len)) = header else {
            break;
        };
        let body = usize::from(len)
            .checked_sub(4)
            .and_then(|n| r.take(n, "gcc block body").ok());
        let Some(body) = body else {
            out.oddities.push(format!(
                "block 0x{block_type:04x} of length {len} does not fit: reading stopped"
            ));
            break;
        };
        if !note_block(&mut out, block_type)
            && let Err(e) = apply_block(&mut out, block_type, body)
        {
            out.oddities
                .push(format!("block 0x{block_type:04x} passed over: {e}"));
        }
    }
    out
}

/// Records the block in the order; `true` when it is a repeat to be ignored.
fn note_block(out: &mut ClientData, block_type: u16) -> bool {
    out.block_order.push(block_type);
    let duplicate = out.block_order.iter().filter(|&&t| t == block_type).count() > 1;
    if duplicate {
        out.oddities
            .push(format!("duplicate block 0x{block_type:04x} ignored"));
    }
    duplicate
}

fn apply_block(out: &mut ClientData, block_type: u16, body: &[u8]) -> Result<(), DecodeError> {
    let mut b = Reader::new(body);
    match block_type {
        CS_CORE => out.core = Some(parse_core(&mut b)?),
        CS_SECURITY => {
            out.security = Some(ClientSecurityData {
                encryption_methods: b.u32_le("cs_sec encryptionMethods")?,
                ext_encryption_methods: b.u32_le("cs_sec extEncryptionMethods")?,
            });
        }
        CS_NET => out.network = Some(parse_network(&mut b)?),
        CS_CLUSTER => {
            out.cluster = Some(ClientClusterData {
                flags: b.u32_le("cs_cluster flags")?,
                redirected_session_id: b.u32_le("cs_cluster session")?,
            });
        }
        CS_MCS_MSGCHANNEL => out.message_channel_flags = Some(b.u32_le("cs_msgchannel")?),
        CS_MULTITRANSPORT => out.multitransport_flags = Some(b.u32_le("cs_multitransport")?),
        CS_MONITOR => out.monitor = Some(body.to_vec()),
        CS_MONITOR_EX => out.monitor_ex = Some(body.to_vec()),
        _ => out.unknown_blocks.push(RawBlock {
            block_type,
            data: body.to_vec(),
        }),
    }
    Ok(())
}

fn parse_core(r: &mut Reader<'_>) -> Result<ClientCoreData, DecodeError> {
    let mut c = ClientCoreData {
        version: r.u32_le("cs_core version")?,
        desktop_width: r.u16_le("cs_core desktopWidth")?,
        desktop_height: r.u16_le("cs_core desktopHeight")?,
        color_depth: r.u16_le("cs_core colorDepth")?,
        sas_sequence: r.u16_le("cs_core SASSequence")?,
        keyboard_layout: r.u32_le("cs_core keyboardLayout")?,
        client_build: r.u32_le("cs_core clientBuild")?,
        client_name: utf16le_lossy(r.take(32, "cs_core clientName")?),
        keyboard_type: r.u32_le("cs_core keyboardType")?,
        keyboard_sub_type: r.u32_le("cs_core keyboardSubType")?,
        keyboard_function_key: r.u32_le("cs_core keyboardFunctionKey")?,
        ime_file_name: utf16le_lossy(r.take(64, "cs_core imeFileName")?),
        ..ClientCoreData::default()
    };
    // Optional fields: each is present only if every earlier one is.
    macro_rules! opt {
        ($field:ident, $read:expr, $size:expr) => {
            if r.remaining() < $size {
                c.extra_bytes = r.remaining();
                return Ok(c);
            }
            c.$field = Some($read);
        };
    }
    opt!(post_beta2_color_depth, r.u16_le("cs_core")?, 2);
    opt!(client_product_id, r.u16_le("cs_core")?, 2);
    opt!(serial_number, r.u32_le("cs_core")?, 4);
    opt!(high_color_depth, r.u16_le("cs_core")?, 2);
    opt!(supported_color_depths, r.u16_le("cs_core")?, 2);
    opt!(early_capability_flags, r.u16_le("cs_core")?, 2);
    opt!(
        client_dig_product_id,
        utf16le_lossy(r.take(64, "cs_core")?),
        64
    );
    opt!(connection_type, r.u8("cs_core")?, 1);
    opt!(pad1octet, r.u8("cs_core")?, 1);
    opt!(server_selected_protocol, r.u32_le("cs_core")?, 4);
    opt!(desktop_physical_width, r.u32_le("cs_core")?, 4);
    opt!(desktop_physical_height, r.u32_le("cs_core")?, 4);
    opt!(desktop_orientation, r.u16_le("cs_core")?, 2);
    opt!(desktop_scale_factor, r.u32_le("cs_core")?, 4);
    opt!(device_scale_factor, r.u32_le("cs_core")?, 4);
    c.extra_bytes = r.remaining();
    Ok(c)
}

fn parse_network(r: &mut Reader<'_>) -> Result<ClientNetworkData, DecodeError> {
    let channel_count = r.u32_le("cs_net channelCount")?;
    let mut channels = Vec::new();
    let declared = usize::try_from(channel_count).unwrap_or(usize::MAX);
    for _ in 0..declared.min(MAX_CHANNELS) {
        let name_raw = r.array::<8>("cs_net channel name")?;
        let options = r.u32_le("cs_net channel options")?;
        channels.push(ChannelDef {
            name: ascii_lossy(&name_raw),
            name_raw,
            options,
        });
    }
    Ok(ClientNetworkData {
        channel_count,
        channels,
    })
}

fn put_block(out: &mut Vec<u8>, block_type: u16, body: &[u8]) -> Result<(), EncodeError> {
    let len = body
        .len()
        .checked_add(4)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(EncodeError("gcc server data block"))?;
    out.put_u16_le(block_type);
    out.put_u16_le(len);
    out.extend_from_slice(body);
    Ok(())
}

/// `TS_UD_SC_CORE`.
pub fn put_server_core(
    out: &mut Vec<u8>,
    version: u32,
    client_requested_protocols: Option<u32>,
    early_capability_flags: Option<u32>,
) -> Result<(), EncodeError> {
    let mut body = Vec::with_capacity(12);
    body.put_u32_le(version);
    if let Some(p) = client_requested_protocols {
        body.put_u32_le(p);
        if let Some(f) = early_capability_flags {
            body.put_u32_le(f);
        }
    }
    put_block(out, SC_CORE, &body)
}

/// `TS_UD_SC_SEC1` without server random or certificate (no standard RDP security).
pub fn put_server_security(
    out: &mut Vec<u8>,
    encryption_method: u32,
    encryption_level: u32,
) -> Result<(), EncodeError> {
    let mut body = Vec::with_capacity(8);
    body.put_u32_le(encryption_method);
    body.put_u32_le(encryption_level);
    put_block(out, SC_SECURITY, &body)
}

/// `TS_UD_SC_SEC1` of standard RDP security: method, level, the 32-byte server random and the
/// server certificate ([MS-RDPBCGR] 2.2.1.4.3). With method and level zero, only the first
/// two fields are written.
pub fn put_server_security_standard(
    out: &mut Vec<u8>,
    encryption_method: u32,
    encryption_level: u32,
    server_random: &[u8],
    server_certificate: &[u8],
) -> Result<(), EncodeError> {
    if encryption_method == 0 && encryption_level == 0 {
        return put_server_security(out, 0, 0);
    }
    let random_len =
        u32::try_from(server_random.len()).map_err(|_| EncodeError("sc_sec1 serverRandom"))?;
    let cert_len = u32::try_from(server_certificate.len())
        .map_err(|_| EncodeError("sc_sec1 serverCertificate"))?;
    let mut body = Vec::with_capacity(
        16usize
            .saturating_add(server_random.len())
            .saturating_add(server_certificate.len()),
    );
    body.put_u32_le(encryption_method);
    body.put_u32_le(encryption_level);
    body.put_u32_le(random_len);
    body.put_u32_le(cert_len);
    body.extend_from_slice(server_random);
    body.extend_from_slice(server_certificate);
    put_block(out, SC_SECURITY, &body)
}

/// `TS_UD_SC_NET`.
pub fn put_server_network(
    out: &mut Vec<u8>,
    io_channel: u16,
    channel_ids: &[u16],
    pad_odd_count: bool,
) -> Result<(), EncodeError> {
    let count = u16::try_from(channel_ids.len()).map_err(|_| EncodeError("sc_net channels"))?;
    let mut body = Vec::new();
    body.put_u16_le(io_channel);
    body.put_u16_le(count);
    for id in channel_ids {
        body.put_u16_le(*id);
    }
    if pad_odd_count && count % 2 == 1 {
        body.put_u16_le(0);
    }
    put_block(out, SC_NET, &body)
}

/// `TS_UD_SC_MCS_MSGCHANNEL`.
pub fn put_server_message_channel(out: &mut Vec<u8>, channel: u16) -> Result<(), EncodeError> {
    put_block(out, SC_MCS_MSGCHANNEL, &channel.to_le_bytes())
}

/// `TS_UD_SC_MULTITRANSPORT`.
pub fn put_server_multitransport(out: &mut Vec<u8>, flags: u32) -> Result<(), EncodeError> {
    put_block(out, SC_MULTITRANSPORT, &flags.to_le_bytes())
}

/// Fields of the GCC Conference Create Response.
#[derive(Clone, Debug)]
pub struct ConferenceCreateResponse<'a> {
    /// `nodeID` (at least 1001).
    pub node_id: u16,
    /// `tag`.
    pub tag: u32,
    /// `result` (0 = success).
    pub result: u8,
    /// Server-to-client H.221 key (`McDn`).
    pub h221_key: [u8; 4],
    /// `connectPDU` length to declare; `None` writes the real length.
    pub connect_pdu_length: Option<u16>,
    /// The server data blocks.
    pub user_data: &'a [u8],
}

/// Encodes a `ConnectData` with a Conference Create Response.
pub fn encode_conference_create_response(
    p: &ConferenceCreateResponse<'_>,
) -> Result<Vec<u8>, EncodeError> {
    encode_conference_create_response_with(p, false)
}

/// [`encode_conference_create_response`], writing the `userData` length in two octets when
/// `two_octet_length` is set (some servers always do).
pub fn encode_conference_create_response_with(
    p: &ConferenceCreateResponse<'_>,
    two_octet_length: bool,
) -> Result<Vec<u8>, EncodeError> {
    let mut pdu = Vec::new();
    // ConnectGCCPDU: conferenceCreateResponse (1), userData present.
    pdu.push(0x14);
    per::write_integer16(&mut pdu, p.node_id, 1001);
    per::write_integer(&mut pdu, p.tag);
    // Extension bit, 3-bit result, padding.
    pdu.push((p.result & 0x07) << 4);
    pdu.push(1); // one UserData set
    pdu.push(0xC0); // value present, h221NonStandard
    per::write_octet_string(&mut pdu, &p.h221_key, 4)?;
    if two_octet_length {
        per::write_length_two_octets(&mut pdu, p.user_data.len())?;
    } else {
        per::write_length(&mut pdu, p.user_data.len())?;
    }
    pdu.extend_from_slice(p.user_data);

    let mut out = Vec::with_capacity(pdu.len().saturating_add(9));
    out.push(0); // Key: object
    out.push(T124_OID.len() as u8);
    out.extend_from_slice(&T124_OID);
    let declared = match p.connect_pdu_length {
        Some(v) => usize::from(v),
        None => pdu.len(),
    };
    per::write_length(&mut out, declared)?;
    out.extend_from_slice(&pdu);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The GCC part of the Connect Initial in [MS-RDPBCGR] 4.1.3 (after the BER userData
    /// header).
    pub(crate) fn spec_gcc_request() -> Vec<u8> {
        let mut v = vec![
            0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01, 0x81, 0x2a, 0x00, 0x08, 0x00, 0x10, 0x00,
            0x01, 0xc0, 0x00, 0x44, 0x75, 0x63, 0x61, 0x81, 0x1c,
        ];
        v.extend_from_slice(&spec_client_blocks());
        v
    }

    pub(crate) fn spec_client_blocks() -> Vec<u8> {
        let mut v = vec![
            0x01, 0xc0, 0xd8, 0x00, 0x04, 0x00, 0x08, 0x00, 0x00, 0x05, 0x00, 0x04, 0x01, 0xca,
            0x03, 0xaa, 0x09, 0x04, 0x00, 0x00, 0xce, 0x0e, 0x00, 0x00,
        ];
        // clientName "ELTONS-DEV2" (as dumped; the annotation says ELTONS-TEST2).
        let name: &[u8] = &[
            0x45, 0x00, 0x4c, 0x00, 0x54, 0x00, 0x4f, 0x00, 0x4e, 0x00, 0x53, 0x00, 0x2d, 0x00,
            0x44, 0x00, 0x45, 0x00, 0x56, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        v.extend_from_slice(name);
        v.extend_from_slice(&[
            0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00,
        ]);
        v.extend_from_slice(&[0u8; 64]);
        v.extend_from_slice(&[
            0x01, 0xca, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x07, 0x00, 0x01, 0x00,
        ]);
        let dig: &[u8] = &[
            0x36, 0x00, 0x39, 0x00, 0x37, 0x00, 0x31, 0x00, 0x32, 0x00, 0x2d, 0x00, 0x37, 0x00,
            0x38, 0x00, 0x33, 0x00, 0x2d, 0x00, 0x30, 0x00, 0x33, 0x00, 0x35, 0x00, 0x37, 0x00,
            0x39, 0x00, 0x37, 0x00, 0x34, 0x00, 0x2d, 0x00, 0x34, 0x00, 0x32, 0x00, 0x37, 0x00,
            0x31, 0x00, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        v.extend_from_slice(dig);
        v.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        v.extend_from_slice(&[
            0x04, 0xc0, 0x0c, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // cluster
            0x02, 0xc0, 0x0c, 0x00, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // security
            0x03, 0xc0, 0x2c, 0x00, 0x03, 0x00, 0x00, 0x00, // net
            0x72, 0x64, 0x70, 0x64, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x80, 0x63, 0x6c,
            0x69, 0x70, 0x72, 0x64, 0x72, 0x00, 0x00, 0x00, 0xa0, 0xc0, 0x72, 0x64, 0x70, 0x73,
            0x6e, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
        ]);
        v
    }

    #[test]
    fn spec_conference_create_request() {
        let data = spec_gcc_request();
        let req = parse_conference_create_request(&data).unwrap();
        assert_eq!(req.connect_pdu_length, 0x12a);
        assert_eq!(req.h221_key, H221_CLIENT_KEY);
        assert_eq!(req.user_data.len(), 0x11c);
        let cd = parse_client_data(req.user_data).unwrap();
        let core = cd.core.unwrap();
        assert_eq!(core.version, 0x0008_0004);
        assert_eq!((core.desktop_width, core.desktop_height), (1280, 1024));
        assert_eq!(core.color_depth, 0xca01);
        assert_eq!(core.keyboard_layout, 0x409);
        assert_eq!(core.client_build, 3790);
        assert_eq!(core.client_name, "ELTONS-DEV2");
        assert_eq!(core.keyboard_function_key, 12);
        assert_eq!(core.high_color_depth, Some(24));
        assert_eq!(core.supported_color_depths, Some(7));
        assert_eq!(core.early_capability_flags, Some(1));
        assert_eq!(
            core.client_dig_product_id.as_deref(),
            Some("69712-783-0357974-42714")
        );
        assert_eq!(core.server_selected_protocol, Some(0));
        assert_eq!(core.desktop_physical_width, None);
        assert_eq!(core.extra_bytes, 0);
        assert_eq!(
            cd.cluster,
            Some(ClientClusterData {
                flags: 0x0d,
                redirected_session_id: 0
            })
        );
        assert_eq!(cd.security.unwrap().encryption_methods, 0x1b);
        let net = cd.network.unwrap();
        let names: Vec<_> = net.channels.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["rdpdr", "cliprdr", "rdpsnd"]);
        assert_eq!(net.channels[1].options, 0xc0a0_0000);
        assert_eq!(cd.block_order, [CS_CORE, CS_CLUSTER, CS_SECURITY, CS_NET]);
    }

    /// The GCC part and the first server blocks of [MS-RDPBCGR] 4.1.4, with the security block
    /// replaced (the example uses standard RDP security).
    #[test]
    fn spec_conference_create_response_header() {
        let mut blocks = Vec::new();
        put_server_core(&mut blocks, 0x0008_0004, Some(0), None).unwrap();
        put_server_network(&mut blocks, 1003, &[1004, 1005, 1006], true).unwrap();
        assert_eq!(
            blocks,
            [
                0x01, 0x0c, 0x0c, 0x00, 0x04, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x0c,
                0x10, 0x00, 0xeb, 0x03, 0x03, 0x00, 0xec, 0x03, 0xed, 0x03, 0xee, 0x03, 0x00, 0x00
            ]
        );
        // The spec's user data is 0x108 bytes long; reproduce the header with that length.
        let filler = vec![0u8; 0x108];
        let out = encode_conference_create_response(&ConferenceCreateResponse {
            node_id: 0x760a + 1001,
            tag: 1,
            result: 0,
            h221_key: *b"McDn",
            connect_pdu_length: Some(0x2a),
            user_data: &filler,
        })
        .unwrap();
        assert_eq!(
            out.get(..23).unwrap(),
            [
                0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01, 0x2a, 0x14, 0x76, 0x0a, 0x01, 0x01, 0x00,
                0x01, 0xc0, 0x00, 0x4d, 0x63, 0x44, 0x6e, 0x81, 0x08
            ]
        );
    }

    #[test]
    fn truncated_core_is_tolerated_and_bad_blocks_rejected() {
        let blocks = spec_client_blocks();
        // Cut the core block right after the mandatory part (128 bytes) and fix its length.
        let mut core = blocks.get(..4 + 128).unwrap().to_vec();
        core[2] = 132;
        let cd = parse_client_data(&core).unwrap();
        assert_eq!(cd.core.unwrap().post_beta2_color_depth, None);
        assert!(parse_client_data(&[0x01, 0xc0, 0x02, 0x00]).is_err());
        assert!(parse_client_data(&[0x01, 0xc0, 0xff, 0x00, 0x00]).is_err());
    }
}
