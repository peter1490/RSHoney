//! X.224 (ISO 8073 class 0) TPDUs as used by RDP, and the RDP negotiation structures carried
//! in the Connection Request / Confirm ([MS-RDPBCGR] 2.2.1.1 and 2.2.1.2).

use serde::{Deserialize, Serialize};

use super::reader::{DecodeError, Reader};

/// Connection Request TPDU code (high nibble).
pub const TPDU_CONNECTION_REQUEST: u8 = 0xE0;
/// Connection Confirm TPDU code.
pub const TPDU_CONNECTION_CONFIRM: u8 = 0xD0;
/// Disconnect Request TPDU code.
pub const TPDU_DISCONNECT_REQUEST: u8 = 0x80;
/// Data TPDU code.
pub const TPDU_DATA: u8 = 0xF0;
/// Header of a class-0 Data TPDU with the end-of-TSDU mark.
pub const DATA_HEADER: [u8; 3] = [0x02, TPDU_DATA, 0x80];

/// `TYPE_RDP_NEG_REQ`.
pub const TYPE_RDP_NEG_REQ: u8 = 0x01;
/// `TYPE_RDP_NEG_RSP`.
pub const TYPE_RDP_NEG_RSP: u8 = 0x02;
/// `TYPE_RDP_NEG_FAILURE`.
pub const TYPE_RDP_NEG_FAILURE: u8 = 0x03;
/// `TYPE_RDP_CORRELATION_INFO`.
pub const TYPE_RDP_CORRELATION_INFO: u8 = 0x06;
/// `CORRELATION_INFO_PRESENT` flag of the negotiation request.
pub const CORRELATION_INFO_PRESENT: u8 = 0x08;

const COOKIE_PREFIX: &[u8] = b"Cookie: mstshash=";
/// Longest routing token or cookie line accepted (the TPKT length bounds it anyway).
const MAX_TOKEN_LINE: usize = 1024;

/// The TPDU code of a raw TPDU (high nibble of its second byte).
pub fn tpdu_code(tpdu: &[u8]) -> Option<u8> {
    tpdu.get(1).map(|b| b & 0xF0)
}

/// `RDP_NEG_REQ`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiationRequest {
    /// Request flags (`RESTRICTED_ADMIN_MODE_REQUIRED`, `CORRELATION_INFO_PRESENT`…).
    pub flags: u8,
    /// Declared structure length (8 in well-formed requests).
    pub length: u16,
    /// Bit set of requested security protocols.
    pub requested_protocols: u32,
}

/// `RDP_NEG_CORRELATION_INFO`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationInfo {
    /// Flags byte (0 when well formed).
    pub flags: u8,
    /// Declared length (36 when well formed).
    pub length: u16,
    /// Correlation identifier chosen by the client.
    pub correlation_id: [u8; 16],
    /// Reserved bytes (zero when well formed).
    pub reserved: [u8; 16],
}

/// A parsed X.224 Connection Request with its RDP variable part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionRequest {
    /// The X.224 length indicator.
    pub length_indicator: u8,
    /// Low nibble of the TPDU code byte (credit).
    pub credit: u8,
    /// Destination reference.
    pub dst_ref: u16,
    /// Source reference.
    pub src_ref: u16,
    /// Class and options byte.
    pub class_option: u8,
    /// The `mstshash` identifier, a user-name hint.
    pub cookie: Option<String>,
    /// A routing token line (without CR LF) that is not an `mstshash` cookie.
    pub routing_token: Option<Vec<u8>>,
    /// The routing token, interpreted.
    #[serde(default)]
    pub routing: Option<RoutingToken>,
    /// The negotiation request, if present.
    pub negotiation: Option<NegotiationRequest>,
    /// Correlation information, if present.
    pub correlation: Option<CorrelationInfo>,
    /// Bytes after the last recognised structure.
    pub trailing: Vec<u8>,
    /// Non-fatal oddities noticed while parsing (fingerprint material).
    pub oddities: Vec<String>,
}

/// `Cookie: msts=` prefix of a load-balancing routing token.
const MSTS_PREFIX: &[u8] = b"Cookie: msts=";
/// `tsv://` prefix of a Connection Broker load-balance string.
const TSV_PREFIX: &[u8] = b"tsv://";
/// The plug-in named by Connection Broker load-balance strings before the collection.
const TSV_PLUGIN_PREFIX: &str = "MS Terminal Services Plugin.1.";

/// An interpreted routing token (the line before `RDP_NEG_REQ` that is not an `mstshash`
/// cookie).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoutingToken {
    /// `Cookie: msts=<address>.<port>.<reserved>`: the target server chosen by a session
    /// directory or load balancer. The address is the decimal value of the IPv4 address
    /// read as a little-endian integer, the port the decimal value of the byte-swapped port.
    Msts {
        /// The target address, decoded.
        address: Option<std::net::Ipv4Addr>,
        /// The target port, decoded.
        port: Option<u16>,
        /// The three fields as sent.
        encoded_address: String,
        encoded_port: String,
        reserved: String,
    },
    /// `tsv://...`: a Connection Broker load-balance string naming a collection or a
    /// virtual desktop pool.
    Tsv {
        /// The URL as sent.
        url: String,
        /// The collection or pool, when the string uses the Terminal Services plug-in form.
        collection: Option<String>,
    },
    /// Another `Cookie: name=value` line.
    Cookie { name: String, value: String },
    /// Anything else (raw bytes are in `routing_token`).
    Opaque,
}

impl RoutingToken {
    /// Interprets a routing token line.
    pub fn interpret(line: &[u8]) -> Self {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        if let Some(rest) = line.strip_prefix(MSTS_PREFIX) {
            let rest = text(rest);
            let mut parts = rest.splitn(3, '.');
            let encoded_address = parts.next().unwrap_or_default().to_owned();
            let encoded_port = parts.next().unwrap_or_default().to_owned();
            let reserved = parts.next().unwrap_or_default().to_owned();
            let address = encoded_address
                .parse::<u32>()
                .ok()
                .map(|v| std::net::Ipv4Addr::from(v.to_le_bytes()));
            let port = encoded_port.parse::<u16>().ok().map(u16::swap_bytes);
            return Self::Msts {
                address,
                port,
                encoded_address,
                encoded_port,
                reserved,
            };
        }
        if line.starts_with(TSV_PREFIX) {
            let url = text(line);
            let collection = url
                .get(TSV_PREFIX.len()..)
                .and_then(|r| r.strip_prefix(TSV_PLUGIN_PREFIX))
                .map(str::to_owned);
            return Self::Tsv { url, collection };
        }
        if let Some(rest) = line.strip_prefix(b"Cookie: ".as_slice())
            && let Some(eq) = rest.iter().position(|b| *b == b'=')
        {
            return Self::Cookie {
                name: text(rest.get(..eq).unwrap_or_default()),
                value: text(rest.get(eq.saturating_add(1)..).unwrap_or_default()),
            };
        }
        Self::Opaque
    }
}

/// Which part of the Connection Request was malformed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionRequestError {
    /// The TPDU itself (length indicator, code, cookie terminator).
    Tpdu(DecodeError),
    /// The `RDP_NEG_REQ` structure.
    Negotiation(DecodeError),
}

/// Parses an X.224 Connection Request TPDU (the TPKT payload).
pub fn parse_connection_request(tpdu: &[u8]) -> Result<ConnectionRequest, ConnectionRequestError> {
    use ConnectionRequestError::{Negotiation, Tpdu};
    let mut r = Reader::new(tpdu);
    let li = r.u8("x224 length indicator").map_err(Tpdu)?;
    if usize::from(li).checked_add(1) != Some(tpdu.len()) {
        return Err(Tpdu(r.invalid(
            "x224 length indicator",
            format!("{li} does not match TPDU length {}", tpdu.len()),
        )));
    }
    let code = r.u8("x224 code").map_err(Tpdu)?;
    if code & 0xF0 != TPDU_CONNECTION_REQUEST {
        return Err(Tpdu(
            r.invalid("x224 code", format!("0x{code:02x} is not CR")),
        ));
    }
    let dst_ref = r.u16_be("x224 dst-ref").map_err(Tpdu)?;
    let src_ref = r.u16_be("x224 src-ref").map_err(Tpdu)?;
    let class_option = r.u8("x224 class").map_err(Tpdu)?;
    let mut oddities = Vec::new();

    // Optional routing token or cookie, terminated by CR LF.
    let mut cookie = None;
    let mut routing_token = None;
    if let Some(first) = r.peek_u8()
        && first != TYPE_RDP_NEG_REQ
    {
        let rest = r.rest();
        let window = rest.get(..rest.len().min(MAX_TOKEN_LINE)).unwrap_or(rest);
        let Some(end) = window.windows(2).position(|w| w == b"\r\n") else {
            return Err(Tpdu(r.invalid(
                "x224 routing token",
                "no CR LF terminator in the variable part",
            )));
        };
        let line = r.take(end, "x224 routing token").map_err(Tpdu)?;
        r.skip(2, "x224 routing token terminator").map_err(Tpdu)?;
        if let Some(id) = line.strip_prefix(COOKIE_PREFIX) {
            cookie = Some(String::from_utf8_lossy(id).into_owned());
        } else {
            routing_token = Some(line.to_vec());
        }
    }

    let mut negotiation = None;
    if r.peek_u8() == Some(TYPE_RDP_NEG_REQ) {
        let _type = r.u8("rdp_neg_req type").map_err(Negotiation)?;
        let flags = r.u8("rdp_neg_req flags").map_err(Negotiation)?;
        let length = r.u16_le("rdp_neg_req length").map_err(Negotiation)?;
        let requested_protocols = r.u32_le("rdp_neg_req protocols").map_err(Negotiation)?;
        if length != 8 {
            return Err(Negotiation(DecodeError::Invalid {
                context: "rdp_neg_req length",
                offset: r.position(),
                detail: format!("{length} != 8"),
            }));
        }
        negotiation = Some(NegotiationRequest {
            flags,
            length,
            requested_protocols,
        });
    }

    let mut correlation = None;
    let flagged = negotiation
        .as_ref()
        .is_some_and(|n| n.flags & CORRELATION_INFO_PRESENT != 0);
    if r.peek_u8() == Some(TYPE_RDP_CORRELATION_INFO) && r.remaining() >= 36 {
        let _type = r.u8("correlation type").map_err(Tpdu)?;
        let flags = r.u8("correlation flags").map_err(Tpdu)?;
        let length = r.u16_le("correlation length").map_err(Tpdu)?;
        let correlation_id = r.array::<16>("correlation id").map_err(Tpdu)?;
        let reserved = r.array::<16>("correlation reserved").map_err(Tpdu)?;
        if !flagged {
            oddities.push("correlation info without CORRELATION_INFO_PRESENT".to_owned());
        }
        if length != 36 {
            oddities.push(format!("correlation info length {length}"));
        }
        correlation = Some(CorrelationInfo {
            flags,
            length,
            correlation_id,
            reserved,
        });
    } else if flagged {
        oddities.push("CORRELATION_INFO_PRESENT without correlation info".to_owned());
    }

    let trailing = r.take_rest().to_vec();
    if !trailing.is_empty() {
        oddities.push(format!("{} trailing bytes", trailing.len()));
    }
    let routing = routing_token.as_deref().map(RoutingToken::interpret);
    Ok(ConnectionRequest {
        length_indicator: li,
        credit: code & 0x0F,
        dst_ref,
        src_ref,
        class_option,
        cookie,
        routing_token,
        routing,
        negotiation,
        correlation,
        trailing,
        oddities,
    })
}

/// The rules of a server that walks the variable part of a Connection Request one structure
/// at a time instead of expecting it in the order of [MS-RDPBCGR] 2.2.1.1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRules {
    /// `RDP_NEG_REQ.flags` values the server accepts.
    pub negotiation_flags: Vec<u8>,
    /// Largest `requestedProtocols` accepted, compared as a signed 32-bit integer (so a
    /// value with the top bit set passes).
    pub max_requested_protocols: i32,
}

/// Bytes a correlation info structure needs after its type byte.
const CORRELATION_BODY_LEN: usize = 35;
/// Bytes a negotiation request needs after its type byte.
const NEGOTIATION_BODY_LEN: usize = 7;

/// Parses a Connection Request the way [`ScanRules`] describes.
///
/// The TPDU code must be exactly `0xE0` and the length indicator must cover the whole TPDU.
/// The variable part is then read structure by structure: a byte `0x01` starts a negotiation
/// request (the last one wins), `0x06` correlation information, `C` a cookie or routing
/// token that runs to the next CR LF, and any other byte is skipped. A CR that is not
/// followed by LF consumes the byte after it as well.
pub fn parse_connection_request_scanned(
    tpdu: &[u8],
    rules: &ScanRules,
) -> Result<ConnectionRequest, ConnectionRequestError> {
    use ConnectionRequestError::{Negotiation, Tpdu};
    let mut r = Reader::new(tpdu);
    let li = r.u8("x224 length indicator").map_err(Tpdu)?;
    if li == u8::MAX || usize::from(li).checked_add(1) != Some(tpdu.len()) {
        return Err(Tpdu(r.invalid(
            "x224 length indicator",
            format!("{li} does not match TPDU length {}", tpdu.len()),
        )));
    }
    let code = r.u8("x224 code").map_err(Tpdu)?;
    if code != TPDU_CONNECTION_REQUEST {
        return Err(Tpdu(
            r.invalid("x224 code", format!("0x{code:02x} is not CR")),
        ));
    }
    let dst_ref = r.u16_be("x224 dst-ref").map_err(Tpdu)?;
    let src_ref = r.u16_be("x224 src-ref").map_err(Tpdu)?;
    let class_option = r.u8("x224 class").map_err(Tpdu)?;

    let mut cookie = None;
    let mut routing_token = None;
    let mut negotiation = None;
    let mut correlation = None;
    let mut trailing = Vec::new();
    let mut oddities = Vec::new();
    let mut negotiations = 0usize;
    while !r.is_empty() {
        let kind = r.u8("x224 variable part").map_err(Tpdu)?;
        match kind {
            TYPE_RDP_NEG_REQ => {
                if r.remaining() < NEGOTIATION_BODY_LEN {
                    return Err(Negotiation(r.invalid("rdp_neg_req", "too short")));
                }
                let flags = r.u8("rdp_neg_req flags").map_err(Negotiation)?;
                if !rules.negotiation_flags.contains(&flags) {
                    return Err(Negotiation(
                        r.invalid("rdp_neg_req flags", format!("0x{flags:02x}")),
                    ));
                }
                let length = r.u16_le("rdp_neg_req length").map_err(Negotiation)?;
                if length != 8 {
                    return Err(Negotiation(
                        r.invalid("rdp_neg_req length", format!("{length} != 8")),
                    ));
                }
                let requested_protocols = r.u32_le("rdp_neg_req protocols").map_err(Negotiation)?;
                let signed = i32::from_le_bytes(requested_protocols.to_le_bytes());
                if signed > rules.max_requested_protocols {
                    return Err(Negotiation(r.invalid(
                        "rdp_neg_req protocols",
                        format!("0x{requested_protocols:08x}"),
                    )));
                }
                negotiations = negotiations.saturating_add(1);
                negotiation = Some(NegotiationRequest {
                    flags,
                    length,
                    requested_protocols,
                });
            }
            TYPE_RDP_CORRELATION_INFO => {
                if r.remaining() < CORRELATION_BODY_LEN {
                    return Err(Tpdu(r.invalid("correlation info", "too short")));
                }
                let flags = r.u8("correlation flags").map_err(Tpdu)?;
                let length = r.u16_le("correlation length").map_err(Tpdu)?;
                let correlation_id = r.array::<16>("correlation id").map_err(Tpdu)?;
                let reserved = r.array::<16>("correlation reserved").map_err(Tpdu)?;
                correlation = Some(CorrelationInfo {
                    flags,
                    length,
                    correlation_id,
                    reserved,
                });
            }
            b'C' => {
                let rest = r.rest();
                let mut at = 0usize;
                let mut end = None;
                while let Some(&b) = rest.get(at) {
                    at = at.saturating_add(1);
                    if b == b'\r'
                        && let Some(&next) = rest.get(at)
                    {
                        at = at.saturating_add(1);
                        if next == b'\n' {
                            end = Some(at.saturating_sub(2));
                            break;
                        }
                    }
                }
                if let Some(end) = end {
                    let mut line = vec![b'C'];
                    line.extend_from_slice(rest.get(..end.min(MAX_TOKEN_LINE)).unwrap_or_default());
                    if let Some(id) = line.strip_prefix(COOKIE_PREFIX) {
                        cookie = Some(String::from_utf8_lossy(id).into_owned());
                    } else {
                        routing_token = Some(line);
                    }
                } else {
                    oddities.push("cookie line without CR LF".to_owned());
                }
                r.skip(at, "x224 cookie").map_err(Tpdu)?;
            }
            other => trailing.push(other),
        }
    }
    if negotiations > 1 {
        oddities.push(format!("{negotiations} negotiation requests"));
    }
    if !trailing.is_empty() {
        oddities.push(format!("{} unrecognised bytes skipped", trailing.len()));
    }
    let routing = routing_token.as_deref().map(RoutingToken::interpret);
    Ok(ConnectionRequest {
        length_indicator: li,
        credit: code & 0x0F,
        dst_ref,
        src_ref,
        class_option,
        cookie,
        routing_token,
        routing,
        negotiation,
        correlation,
        trailing,
        oddities,
    })
}

/// The negotiation structure appended to a Connection Confirm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NegotiationResponse {
    /// `RDP_NEG_RSP`.
    Selected {
        /// Response flags.
        flags: u8,
        /// Selected protocol bit.
        protocol: u32,
    },
    /// `RDP_NEG_FAILURE`.
    Failure {
        /// Flags byte.
        flags: u8,
        /// Failure code.
        code: u32,
    },
}

/// Encodes a Connection Confirm TPDU (without TPKT header).
pub fn encode_connection_confirm(
    dst_ref: u16,
    src_ref: u16,
    class_option: u8,
    negotiation: Option<&NegotiationResponse>,
) -> Vec<u8> {
    let li: u8 = if negotiation.is_some() { 14 } else { 6 };
    let mut out = Vec::with_capacity(15);
    out.push(li);
    out.push(TPDU_CONNECTION_CONFIRM);
    out.extend_from_slice(&dst_ref.to_be_bytes());
    out.extend_from_slice(&src_ref.to_be_bytes());
    out.push(class_option);
    match negotiation {
        Some(NegotiationResponse::Selected { flags, protocol }) => {
            out.extend_from_slice(&[TYPE_RDP_NEG_RSP, *flags, 8, 0]);
            out.extend_from_slice(&protocol.to_le_bytes());
        }
        Some(NegotiationResponse::Failure { flags, code }) => {
            out.extend_from_slice(&[TYPE_RDP_NEG_FAILURE, *flags, 8, 0]);
            out.extend_from_slice(&code.to_le_bytes());
        }
        None => {}
    }
    out
}

/// Encodes a Disconnect Request TPDU (without TPKT header).
pub fn encode_disconnect_request(dst_ref: u16, src_ref: u16, reason: u8) -> Vec<u8> {
    let mut out = vec![6, TPDU_DISCONNECT_REQUEST];
    out.extend_from_slice(&dst_ref.to_be_bytes());
    out.extend_from_slice(&src_ref.to_be_bytes());
    out.push(reason);
    out
}

/// Returns the user data of a class-0 Data TPDU carrying a complete TSDU.
pub fn parse_data(tpdu: &[u8]) -> Result<&[u8], DecodeError> {
    let (eot, data) = parse_data_any_eot(tpdu)?;
    if eot & 0x80 == 0 {
        return Err(Reader::new(tpdu).invalid("x224 data eot", "segmented TSDU not supported"));
    }
    Ok(data)
}

/// [`parse_data`] without looking at the `EOT` octet, which is returned.
pub fn parse_data_any_eot(tpdu: &[u8]) -> Result<(u8, &[u8]), DecodeError> {
    let mut r = Reader::new(tpdu);
    let li = r.u8("x224 data length indicator")?;
    let code = r.u8("x224 data code")?;
    if code != TPDU_DATA {
        return Err(r.invalid("x224 data code", format!("0x{code:02x} is not DT")));
    }
    if li != 2 {
        return Err(r.invalid("x224 data length indicator", format!("{li} != 2")));
    }
    let eot = r.u8("x224 data eot")?;
    Ok((eot, r.take_rest()))
}

/// Encodes a Data TPDU around `payload` (without TPKT header).
pub fn encode_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(3));
    out.extend_from_slice(&DATA_HEADER);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [MS-RDPBCGR] 4.1.1, TPKT header stripped.
    const SPEC_CR: [u8; 40] = [
        0x27, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0x6f, 0x6f, 0x6b, 0x69, 0x65, 0x3a, 0x20,
        0x6d, 0x73, 0x74, 0x73, 0x68, 0x61, 0x73, 0x68, 0x3d, 0x65, 0x6c, 0x74, 0x6f, 0x6e, 0x73,
        0x0d, 0x0a, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn spec_connection_request() {
        let cr = parse_connection_request(&SPEC_CR).unwrap();
        assert_eq!(cr.length_indicator, 0x27);
        assert_eq!(cr.cookie.as_deref(), Some("eltons"));
        assert_eq!(cr.routing_token, None);
        assert_eq!(
            cr.negotiation,
            Some(NegotiationRequest {
                flags: 0,
                length: 8,
                requested_protocols: 0
            })
        );
        assert!(cr.trailing.is_empty());
        assert!(cr.oddities.is_empty());
    }

    #[test]
    fn spec_connection_confirm() {
        // [MS-RDPBCGR] 4.1.2, TPKT header stripped.
        let cc = encode_connection_confirm(
            0,
            0x1234,
            0,
            Some(&NegotiationResponse::Selected {
                flags: 0,
                protocol: 0,
            }),
        );
        assert_eq!(
            cc,
            [
                0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
                0x00
            ]
        );
    }

    #[test]
    fn routing_token_and_correlation() {
        let mut tpdu = vec![0, 0xe0, 0, 0, 0, 0, 0];
        tpdu.extend_from_slice(b"Cookie: msts=3640205228.15629.0000\r\n");
        tpdu.extend_from_slice(&[0x01, 0x08, 0x08, 0x00, 0x0b, 0, 0, 0]);
        tpdu.extend_from_slice(&[0x06, 0x00, 0x24, 0x00]);
        tpdu.extend_from_slice(&[0x11; 16]);
        tpdu.extend_from_slice(&[0; 16]);
        tpdu[0] = u8::try_from(tpdu.len() - 1).unwrap();
        let cr = parse_connection_request(&tpdu).unwrap();
        assert_eq!(cr.cookie, None);
        assert_eq!(
            cr.routing_token.as_deref(),
            Some(&b"Cookie: msts=3640205228.15629.0000"[..])
        );
        assert_eq!(cr.negotiation.unwrap().requested_protocols, 0x0b);
        assert_eq!(cr.correlation.unwrap().correlation_id, [0x11; 16]);
        assert!(cr.oddities.is_empty());
    }

    #[test]
    fn malformed_requests() {
        // Length indicator inconsistent.
        let mut bad = SPEC_CR;
        bad[0] = 0x20;
        assert!(matches!(
            parse_connection_request(&bad),
            Err(ConnectionRequestError::Tpdu(_))
        ));
        // Negotiation length wrong.
        let mut bad = SPEC_CR;
        bad[34] = 9;
        assert!(matches!(
            parse_connection_request(&bad),
            Err(ConnectionRequestError::Negotiation(_))
        ));
        // Cookie without terminator.
        let tpdu = [9, 0xe0, 0, 0, 0, 0, 0, b'C', b'o', b'o'];
        assert!(parse_connection_request(&tpdu).is_err());
        // No variable part at all: legacy request.
        let cr = parse_connection_request(&[6, 0xe0, 0, 0, 0, 0, 0]).unwrap();
        assert!(cr.negotiation.is_none());
    }

    #[test]
    fn data_tpdu() {
        assert_eq!(parse_data(&[2, 0xf0, 0x80, 0x28]).unwrap(), &[0x28]);
        assert!(parse_data(&[2, 0xf0, 0x00, 0x28]).is_err());
        assert!(parse_data(&[2, 0xe0, 0x80]).is_err());
        assert_eq!(encode_data(&[0x28]), vec![2, 0xf0, 0x80, 0x28]);
        assert_eq!(
            encode_disconnect_request(0, 0x1234, 1),
            vec![6, 0x80, 0, 0, 0x12, 0x34, 1]
        );
    }
}
