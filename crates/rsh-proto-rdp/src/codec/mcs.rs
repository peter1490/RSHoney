//! T.125 MCS: Connect Initial / Connect Response (BER) and domain PDUs (PER).

use serde::{Deserialize, Serialize};

use super::ber::{self, LengthForm};
use super::per;
use super::reader::{DecodeError, EncodeError, Reader};

/// `[APPLICATION 101]` Connect-Initial.
pub const CONNECT_INITIAL: u8 = 101;
/// `[APPLICATION 102]` Connect-Response.
pub const CONNECT_RESPONSE: u8 = 102;
/// Lower bound of MCS user and channel identifiers.
pub const BASE_CHANNEL_ID: u16 = 1001;

/// DomainMCSPDU choice numbers.
pub mod choice {
    pub const ERECT_DOMAIN_REQUEST: u8 = 1;
    pub const DISCONNECT_PROVIDER_ULTIMATUM: u8 = 8;
    pub const ATTACH_USER_REQUEST: u8 = 10;
    pub const ATTACH_USER_CONFIRM: u8 = 11;
    pub const CHANNEL_JOIN_REQUEST: u8 = 14;
    pub const CHANNEL_JOIN_CONFIRM: u8 = 15;
    pub const SEND_DATA_REQUEST: u8 = 25;
    pub const SEND_DATA_INDICATION: u8 = 26;
}

/// T.125 `DomainParameters`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainParameters {
    pub max_channel_ids: u32,
    pub max_user_ids: u32,
    pub max_token_ids: u32,
    pub num_priorities: u32,
    pub min_throughput: u32,
    pub max_height: u32,
    pub max_mcs_pdu_size: u32,
    pub protocol_version: u32,
}

impl DomainParameters {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let len = ber::read_tag(r, ber::TAG_SEQUENCE, "mcs domain parameters")?;
        Self::read_body(r.take(len, "mcs domain parameters")?)
    }

    /// Reads the eight integers of a `DomainParameters` body, without its header.
    fn read_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut s = Reader::new(body);
        Ok(Self {
            max_channel_ids: ber::read_integer(&mut s)?,
            max_user_ids: ber::read_integer(&mut s)?,
            max_token_ids: ber::read_integer(&mut s)?,
            num_priorities: ber::read_integer(&mut s)?,
            min_throughput: ber::read_integer(&mut s)?,
            max_height: ber::read_integer(&mut s)?,
            max_mcs_pdu_size: ber::read_integer(&mut s)?,
            protocol_version: ber::read_integer(&mut s)?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::with_capacity(32);
        for v in [
            self.max_channel_ids,
            self.max_user_ids,
            self.max_token_ids,
            self.num_priorities,
            self.min_throughput,
            self.max_height,
            self.max_mcs_pdu_size,
            self.protocol_version,
        ] {
            ber::write_integer(&mut body, v);
        }
        ber::write_tlv(out, ber::TAG_SEQUENCE, &body, LengthForm::Minimal)
    }
}

/// A parsed MCS Connect-Initial.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectInitial {
    pub calling_domain_selector: Vec<u8>,
    pub called_domain_selector: Vec<u8>,
    pub upward_flag: bool,
    pub target_parameters: DomainParameters,
    pub minimum_parameters: DomainParameters,
    pub maximum_parameters: DomainParameters,
    /// The GCC `ConnectData` (PER).
    #[serde(skip)]
    pub user_data: Vec<u8>,
}

/// Parses an MCS Connect-Initial from the X.224 user data.
pub fn parse_connect_initial(data: &[u8]) -> Result<ConnectInitial, DecodeError> {
    let mut r = Reader::new(data);
    let len = ber::read_application_tag(&mut r, CONNECT_INITIAL)?;
    let mut s = Reader::new(r.take(len, "mcs connect-initial")?);
    Ok(ConnectInitial {
        calling_domain_selector: ber::read_octet_string(&mut s)?.to_vec(),
        called_domain_selector: ber::read_octet_string(&mut s)?.to_vec(),
        upward_flag: ber::read_boolean(&mut s)?,
        target_parameters: DomainParameters::read(&mut s)?,
        minimum_parameters: DomainParameters::read(&mut s)?,
        maximum_parameters: DomainParameters::read(&mut s)?,
        user_data: ber::read_octet_string(&mut s)?.to_vec(),
    })
}

/// Parses a Connect Initial the way a server that does not look at the outer BER length
/// does: the fields follow one another and `userData` must end the packet.
pub fn parse_connect_initial_unbounded(data: &[u8]) -> Result<ConnectInitial, DecodeError> {
    let mut r = Reader::new(data);
    let _ = ber::read_application_tag(&mut r, CONNECT_INITIAL)?;
    let initial = ConnectInitial {
        calling_domain_selector: ber::read_octet_string(&mut r)?.to_vec(),
        called_domain_selector: ber::read_octet_string(&mut r)?.to_vec(),
        upward_flag: ber::read_boolean(&mut r)?,
        target_parameters: DomainParameters::read(&mut r)?,
        minimum_parameters: DomainParameters::read(&mut r)?,
        maximum_parameters: DomainParameters::read(&mut r)?,
        user_data: ber::read_octet_string(&mut r)?.to_vec(),
    };
    if !r.is_empty() {
        return Err(r.invalid("mcs connect-initial", "bytes after userData"));
    }
    Ok(initial)
}

/// Reads a tag and a length of any number of octets (the value wraps at 32 bits).
fn loose_header(r: &mut Reader<'_>, tag: &[u8], what: &'static str) -> Result<usize, DecodeError> {
    let found = r.take(tag.len(), what)?;
    if found != tag {
        return Err(r.invalid(what, "unexpected BER tag"));
    }
    let first = r.u8(what)?;
    let length = if first & 0x80 != 0 {
        let mut length = 0u32;
        for _ in 0..first & 0x7F {
            length = (length << 8) | u32::from(r.u8(what)?);
        }
        length
    } else {
        u32::from(first)
    };
    usize::try_from(length).map_err(|_| r.invalid(what, "BER length too large"))
}

fn loose_field<'a>(
    r: &mut Reader<'a>,
    tag: u8,
    what: &'static str,
) -> Result<&'a [u8], DecodeError> {
    let length = loose_header(r, &[tag], what)?;
    r.take(length, what)
}

/// Parses a Connect Initial the way a server does that steps over the domain selectors,
/// `upwardFlag` and the three `DomainParameters` by their declared lengths and looks at
/// nothing inside them. `userData` must end the packet. Parameters that cannot be decoded
/// are returned as zeros, with a flag saying so.
pub fn parse_connect_initial_skipping(data: &[u8]) -> Result<(ConnectInitial, bool), DecodeError> {
    let mut r = Reader::new(data);
    let _ = loose_header(&mut r, &[0x7F, CONNECT_INITIAL], "mcs connect-initial")?;
    let calling = loose_field(&mut r, ber::TAG_OCTET_STRING, "mcs callingDomainSelector")?;
    let called = loose_field(&mut r, ber::TAG_OCTET_STRING, "mcs calledDomainSelector")?;
    let upward = loose_field(&mut r, ber::TAG_BOOLEAN, "mcs upwardFlag")?;
    let mut undecoded = upward.len() != 1;
    let mut parameters = || -> Result<DomainParameters, DecodeError> {
        let body = loose_field(&mut r, ber::TAG_SEQUENCE, "mcs domain parameters")?;
        Ok(DomainParameters::read_body(body).unwrap_or_else(|_| {
            undecoded = true;
            DomainParameters::default()
        }))
    };
    let target_parameters = parameters()?;
    let minimum_parameters = parameters()?;
    let maximum_parameters = parameters()?;
    let user_data = loose_field(&mut r, ber::TAG_OCTET_STRING, "mcs userData")?;
    if !r.is_empty() {
        return Err(r.invalid("mcs connect-initial", "bytes after userData"));
    }
    Ok((
        ConnectInitial {
            calling_domain_selector: calling.to_vec(),
            called_domain_selector: called.to_vec(),
            upward_flag: upward.first().is_some_and(|&b| b != 0),
            target_parameters,
            minimum_parameters,
            maximum_parameters,
            user_data: user_data.to_vec(),
        },
        undecoded,
    ))
}

/// Encodes an MCS Connect-Response around GCC `user_data`.
pub fn encode_connect_response(
    result: u8,
    called_connect_id: u32,
    params: &DomainParameters,
    user_data: &[u8],
    form: LengthForm,
) -> Result<Vec<u8>, EncodeError> {
    let mut body = Vec::with_capacity(user_data.len().saturating_add(48));
    body.extend_from_slice(&[ber::TAG_ENUMERATED, 1, result]);
    ber::write_integer(&mut body, called_connect_id);
    params.write(&mut body)?;
    ber::write_tlv(&mut body, ber::TAG_OCTET_STRING, user_data, form)?;
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    ber::write_application_tag(&mut out, CONNECT_RESPONSE);
    ber::write_length(&mut out, body.len(), form)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// A DomainMCSPDU received from a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainPdu<'a> {
    ErectDomainRequest {
        sub_height: u32,
        sub_interval: u32,
    },
    AttachUserRequest,
    ChannelJoinRequest {
        initiator: u16,
        channel_id: u16,
    },
    SendDataRequest {
        initiator: u16,
        channel_id: u16,
        /// Priority and segmentation bits.
        flags: u8,
        data: &'a [u8],
    },
    DisconnectProviderUltimatum {
        reason: u8,
    },
    /// Any other choice (not expected from a client during connection).
    Other {
        choice: u8,
    },
}

/// How much of a DomainMCSPDU is decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainReading {
    /// The integers of Erect Domain are not decoded: four octets follow the choice, two
    /// more when its bit 0x02 is set, and they are reported as zeros unless they decode.
    pub opaque_erect_domain: bool,
    /// The `userData` length of Send Data Request is not used: the data is the rest of the
    /// packet, and a fragmented length is refused.
    pub ignore_send_data_length: bool,
}

/// Parses a DomainMCSPDU.
pub fn parse_domain_pdu(data: &[u8]) -> Result<DomainPdu<'_>, DecodeError> {
    parse_domain_pdu_with(data, DomainReading::default())
}

/// [`parse_domain_pdu`], reading as `reading` says.
pub fn parse_domain_pdu_with(
    data: &[u8],
    reading: DomainReading,
) -> Result<DomainPdu<'_>, DecodeError> {
    let mut r = Reader::new(data);
    let first = r.u8("mcs domain pdu")?;
    let pdu = match first >> 2 {
        choice::ERECT_DOMAIN_REQUEST if reading.opaque_erect_domain => {
            let octets = if first & 0x02 != 0 { 6 } else { 4 };
            let mut body = Reader::new(r.take(octets, "mcs erect domain")?);
            let decoded =
                per::read_integer(&mut body).and_then(|h| Ok((h, per::read_integer(&mut body)?)));
            let (sub_height, sub_interval) = decoded.unwrap_or_default();
            DomainPdu::ErectDomainRequest {
                sub_height,
                sub_interval,
            }
        }
        choice::ERECT_DOMAIN_REQUEST => DomainPdu::ErectDomainRequest {
            sub_height: per::read_integer(&mut r)?,
            sub_interval: per::read_integer(&mut r)?,
        },
        choice::ATTACH_USER_REQUEST => DomainPdu::AttachUserRequest,
        choice::CHANNEL_JOIN_REQUEST => DomainPdu::ChannelJoinRequest {
            initiator: per::read_integer16(&mut r, BASE_CHANNEL_ID)?,
            channel_id: r.u16_be("mcs channel id")?,
        },
        choice::SEND_DATA_REQUEST => {
            let initiator = per::read_integer16(&mut r, BASE_CHANNEL_ID)?;
            let channel_id = r.u16_be("mcs channel id")?;
            let flags = r.u8("mcs send data flags")?;
            let data = if reading.ignore_send_data_length {
                let length = r.u8("mcs send data length")?;
                match length & 0xC0 {
                    0x80 => {
                        r.u8("mcs send data length")?;
                    }
                    0xC0 => return Err(r.invalid("mcs send data length", "fragmented")),
                    _ => {}
                }
                r.take_rest()
            } else {
                let len = per::read_length(&mut r)?;
                r.take(len, "mcs send data")?
            };
            DomainPdu::SendDataRequest {
                initiator,
                channel_id,
                flags,
                data,
            }
        }
        choice::DISCONNECT_PROVIDER_ULTIMATUM => {
            let second = r.u8("mcs ultimatum reason")?;
            DomainPdu::DisconnectProviderUltimatum {
                reason: ((first & 0x03) << 1) | (second >> 7),
            }
        }
        other => DomainPdu::Other { choice: other },
    };
    Ok(pdu)
}

/// `AttachUserConfirm`; the initiator is present only on success.
pub fn encode_attach_user_confirm(result: u8, initiator: Option<u16>) -> Vec<u8> {
    let present = if initiator.is_some() { 0x02 } else { 0 };
    let mut out = vec![
        (choice::ATTACH_USER_CONFIRM << 2) | present | ((result >> 3) & 0x01),
        (result & 0x07) << 5,
    ];
    if let Some(id) = initiator {
        per::write_integer16(&mut out, id, BASE_CHANNEL_ID);
    }
    out
}

/// `ChannelJoinConfirm`; `channel_id` is present only on success.
pub fn encode_channel_join_confirm(
    result: u8,
    initiator: u16,
    requested: u16,
    channel_id: Option<u16>,
) -> Vec<u8> {
    let present = if channel_id.is_some() { 0x02 } else { 0 };
    let mut out = vec![
        (choice::CHANNEL_JOIN_CONFIRM << 2) | present | ((result >> 3) & 0x01),
        (result & 0x07) << 5,
    ];
    per::write_integer16(&mut out, initiator, BASE_CHANNEL_ID);
    out.extend_from_slice(&requested.to_be_bytes());
    if let Some(id) = channel_id {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out
}

/// `SendDataIndication` with high priority and begin|end segmentation.
pub fn encode_send_data_indication(
    initiator: u16,
    channel_id: u16,
    data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(data.len().saturating_add(8));
    out.push(choice::SEND_DATA_INDICATION << 2);
    per::write_integer16(&mut out, initiator, BASE_CHANNEL_ID);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.push(0x70);
    per::write_length(&mut out, data.len())?;
    out.extend_from_slice(data);
    Ok(out)
}

/// `DisconnectProviderUltimatum` with a 3-bit reason.
pub fn encode_disconnect_provider_ultimatum(reason: u8) -> Vec<u8> {
    vec![
        (choice::DISCONNECT_PROVIDER_ULTIMATUM << 2) | ((reason >> 1) & 0x03),
        (reason & 0x01) << 7,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::gcc;

    /// [MS-RDPBCGR] 4.1.3, after TPKT and X.224 headers.
    fn spec_connect_initial() -> Vec<u8> {
        let mut v = vec![
            0x7f, 0x65, 0x82, 0x01, 0x94, 0x04, 0x01, 0x01, 0x04, 0x01, 0x01, 0x01, 0x01, 0xff,
            0x30, 0x19, 0x02, 0x01, 0x22, 0x02, 0x01, 0x02, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01,
            0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0xff, 0xff, 0x02, 0x01, 0x02, 0x30,
            0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02,
            0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0x04, 0x20, 0x02, 0x01, 0x02, 0x30, 0x1c,
            0x02, 0x02, 0xff, 0xff, 0x02, 0x02, 0xfc, 0x17, 0x02, 0x02, 0xff, 0xff, 0x02, 0x01,
            0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0xff, 0xff, 0x02, 0x01, 0x02,
            0x04, 0x82, 0x01, 0x33,
        ];
        v.extend_from_slice(&gcc::tests::spec_gcc_request());
        v
    }

    #[test]
    fn spec_connect_initial_parses() {
        let data = spec_connect_initial();
        assert_eq!(data.len(), 0x1a0 - 7);
        let ci = parse_connect_initial(&data).unwrap();
        assert_eq!(ci.calling_domain_selector, [1]);
        assert_eq!(ci.called_domain_selector, [1]);
        assert!(ci.upward_flag);
        assert_eq!(ci.target_parameters.max_channel_ids, 34);
        assert_eq!(ci.target_parameters.max_mcs_pdu_size, 65535);
        assert_eq!(ci.minimum_parameters.max_mcs_pdu_size, 1056);
        assert_eq!(ci.maximum_parameters.max_user_ids, 64535);
        assert_eq!(ci.user_data.len(), 0x133);
    }

    #[test]
    fn spec_connect_response_header() {
        // [MS-RDPBCGR] 4.1.4: BER header and domain parameters, with 287 bytes of user data.
        let params = DomainParameters {
            max_channel_ids: 34,
            max_user_ids: 3,
            max_token_ids: 0,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 65528,
            protocol_version: 2,
        };
        let user_data = vec![0u8; 0x11f];
        let out = encode_connect_response(0, 0, &params, &user_data, LengthForm::Minimal).unwrap();
        assert_eq!(
            out.get(..43).unwrap(),
            [
                0x7f, 0x66, 0x82, 0x01, 0x45, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x1a, 0x02,
                0x01, 0x22, 0x02, 0x01, 0x03, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00,
                0x02, 0x01, 0x01, 0x02, 0x03, 0x00, 0xff, 0xf8, 0x02, 0x01, 0x02, 0x04, 0x82, 0x01,
                0x1f
            ]
        );
        assert_eq!(out.len(), 0x151 - 7);
    }

    #[test]
    fn spec_domain_pdus() {
        // 4.1.5 Erect Domain Request.
        assert_eq!(
            parse_domain_pdu(&[0x04, 0x01, 0x00, 0x01, 0x00]).unwrap(),
            DomainPdu::ErectDomainRequest {
                sub_height: 0,
                sub_interval: 0
            }
        );
        // 4.1.6 Attach User Request.
        assert_eq!(
            parse_domain_pdu(&[0x28]).unwrap(),
            DomainPdu::AttachUserRequest
        );
        // 4.1.7 Attach User Confirm.
        assert_eq!(
            encode_attach_user_confirm(0, Some(1007)),
            [0x2e, 0x00, 0x00, 0x06]
        );
        // 4.1.8.1.1 Channel Join Request (user channel).
        assert_eq!(
            parse_domain_pdu(&[0x38, 0x00, 0x06, 0x03, 0xef]).unwrap(),
            DomainPdu::ChannelJoinRequest {
                initiator: 1007,
                channel_id: 1007
            }
        );
        // 4.1.8.1.2 and 4.1.8.2.2 Channel Join Confirm.
        assert_eq!(
            encode_channel_join_confirm(0, 1007, 1007, Some(1007)),
            [0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef]
        );
        assert_eq!(
            encode_channel_join_confirm(0, 1007, 1003, Some(1003)),
            [0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb]
        );
        // 4.2.3 Disconnect Provider Ultimatum (rn-user-requested).
        assert_eq!(encode_disconnect_provider_ultimatum(3), [0x21, 0x80]);
        assert_eq!(
            parse_domain_pdu(&[0x21, 0x80]).unwrap(),
            DomainPdu::DisconnectProviderUltimatum { reason: 3 }
        );
        // 4.1.11 Send Data Indication header (initiator 1002, channel 1003, 28 bytes).
        let sdi = encode_send_data_indication(1002, 1003, &[0u8; 28]).unwrap();
        assert_eq!(
            sdi.get(..7).unwrap(),
            [0x68, 0x00, 0x01, 0x03, 0xeb, 0x70, 0x1c]
        );
    }

    #[test]
    fn spec_send_data_request_header() {
        // 4.1.10 Client Info PDU: `64 00 06 03 eb 70 81 9c` followed by 412 bytes.
        let mut pdu = vec![0x64, 0x00, 0x06, 0x03, 0xeb, 0x70, 0x81, 0x9c];
        pdu.extend_from_slice(&[0xaa; 0x19c]);
        match parse_domain_pdu(&pdu).unwrap() {
            DomainPdu::SendDataRequest {
                initiator,
                channel_id,
                flags,
                data,
            } => {
                assert_eq!((initiator, channel_id, flags), (1007, 1003, 0x70));
                assert_eq!(data.len(), 0x19c);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn non_zero_results_use_per_bit_positions() {
        // rt-no-such-channel (14) spans the low bit of the first octet and three bits of the
        // second.
        assert_eq!(
            encode_channel_join_confirm(14, 1007, 1010, None),
            [0x3d, 0xc0, 0x00, 0x06, 0x03, 0xf2]
        );
    }
}
