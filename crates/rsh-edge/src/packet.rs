//! Classification of raw IP packets.
//!
//! Every byte handed to [`classify`] is attacker-controlled. The classifier only *reads*: it
//! never modifies a packet, never reassembles fragments and never rejects a packet whose
//! destination it can read. What it cannot read (no version nibble, too short to hold the
//! addresses) is reported as [`Unreadable`] and the caller drops and counts it.
//!
//! The sensor forwards a readable packet byte for byte whatever its anomalies; they are
//! reported so that the caller can count them and, where the tunnel needs it, carry the packet
//! in a control envelope ([`crate::frame`]) instead of bare.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Size of an IPv4 header without options.
pub const IPV4_MIN_HEADER: usize = 20;
/// Size of the fixed IPv6 header.
pub const IPV6_HEADER: usize = 40;
/// Most IPv6 extension headers walked before giving up (bounded work per packet).
pub const MAX_V6_EXTENSION_HEADERS: usize = 8;

/// IP version of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpVersion {
    V4,
    V6,
}

/// Anomalies found in a readable packet. A packet with anomalies is still forwarded as is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Anomalies(pub u16);

impl Anomalies {
    /// IPv4 IHL below 5 or pointing past the captured bytes.
    pub const BAD_IHL: u16 = 1 << 0;
    /// The length field announces more bytes than were captured.
    pub const TRUNCATED: u16 = 1 << 1;
    /// Bytes follow the end announced by the length field.
    pub const TRAILING_BYTES: u16 = 1 << 2;
    /// The IPv4 header checksum does not verify.
    pub const BAD_HEADER_CHECKSUM: u16 = 1 << 3;
    /// IPv6 extension header chain runs past the captured bytes or past the walk limit.
    pub const V6_EXTENSIONS_UNPARSED: u16 = 1 << 4;
    /// IPv6 payload length zero with a payload (jumbogram or bogus).
    pub const V6_ZERO_PAYLOAD_LENGTH: u16 = 1 << 5;
    /// IPv4 total length zero (segmentation offload artefact or bogus).
    pub const V4_ZERO_TOTAL_LENGTH: u16 = 1 << 6;
    /// IPv4 reserved ("evil") flag bit set.
    pub const V4_RESERVED_FLAG: u16 = 1 << 7;

    /// True when no anomaly is set.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True when `flag` is set.
    pub fn has(self, flag: u16) -> bool {
        self.0 & flag != 0
    }

    fn set(&mut self, flag: u16) {
        self.0 |= flag;
    }
}

/// Fragmentation fields of a packet that is a fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fragment {
    /// Offset of this fragment's data in the original datagram, in bytes.
    pub offset_bytes: u32,
    /// More fragments follow.
    pub more: bool,
    /// Identification (16 bits for IPv4, 32 for IPv6).
    pub id: u32,
}

/// What the classifier could read from a packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketInfo {
    pub version: IpVersion,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IPv4 protocol field, or the IPv6 upper-layer protocol after the extension headers
    /// that could be walked (the last next-header value read).
    pub protocol: u8,
    /// TTL or hop limit, as received (the sensor never decrements it).
    pub ttl: u8,
    /// Header length as declared (IPv4 IHL × 4) or walked (IPv6 40 + extensions).
    pub header_len: usize,
    /// Length announced by the packet itself: IPv4 total length, IPv6 40 + payload length.
    pub declared_len: usize,
    /// Number of bytes actually present.
    pub captured_len: usize,
    pub fragment: Option<Fragment>,
    pub anomalies: Anomalies,
}

impl PacketInfo {
    /// True when the length field matches the captured bytes exactly: such a packet travels
    /// through the tunnel bare. Otherwise it needs the lossless envelope.
    pub fn length_consistent(&self) -> bool {
        self.declared_len == self.captured_len
    }
}

/// Why a packet's destination could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Unreadable {
    /// Zero bytes.
    Empty,
    /// The version nibble is neither 4 nor 6.
    UnknownVersion { version: u8 },
    /// Too short to contain the fixed header with both addresses.
    TooShort { version: u8, len: usize },
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let b = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    let arr: [u8; 4] = b.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn byte(bytes: &[u8], at: usize) -> Option<u8> {
    bytes.get(at).copied()
}

/// Reads the version nibble, or `None` for an empty slice.
pub fn version_nibble(bytes: &[u8]) -> Option<u8> {
    bytes.first().map(|b| b >> 4)
}

/// Classifies a raw IP packet. Never panics; bounded work (at most
/// [`MAX_V6_EXTENSION_HEADERS`] extension headers are walked).
pub fn classify(bytes: &[u8]) -> Result<PacketInfo, Unreadable> {
    let Some(version) = version_nibble(bytes) else {
        return Err(Unreadable::Empty);
    };
    match version {
        4 => classify_v4(bytes),
        6 => classify_v6(bytes),
        other => Err(Unreadable::UnknownVersion { version: other }),
    }
}

fn classify_v4(bytes: &[u8]) -> Result<PacketInfo, Unreadable> {
    let len = bytes.len();
    let too_short = Unreadable::TooShort { version: 4, len };
    let src_b: [u8; 4] = bytes
        .get(12..16)
        .and_then(|s| s.try_into().ok())
        .ok_or(too_short)?;
    let dst_b: [u8; 4] = bytes
        .get(16..20)
        .and_then(|s| s.try_into().ok())
        .ok_or(too_short)?;
    // Both reads below are inside the 20 bytes we now know exist; `ok_or` keeps them total.
    let first = byte(bytes, 0).ok_or(too_short)?;
    let total = usize::from(be16(bytes, 2).ok_or(too_short)?);
    let flags_frag = be16(bytes, 6).ok_or(too_short)?;
    let ttl = byte(bytes, 8).ok_or(too_short)?;
    let protocol = byte(bytes, 9).ok_or(too_short)?;
    let id = be16(bytes, 4).ok_or(too_short)?;

    let mut anomalies = Anomalies::default();
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER || ihl > len {
        anomalies.set(Anomalies::BAD_IHL);
    } else if !v4_header_checksum_ok(bytes.get(..ihl).unwrap_or_default()) {
        anomalies.set(Anomalies::BAD_HEADER_CHECKSUM);
    }
    if total == 0 {
        anomalies.set(Anomalies::V4_ZERO_TOTAL_LENGTH);
    }
    if total > len {
        anomalies.set(Anomalies::TRUNCATED);
    } else if total < len {
        anomalies.set(Anomalies::TRAILING_BYTES);
    }
    if flags_frag & 0x8000 != 0 {
        anomalies.set(Anomalies::V4_RESERVED_FLAG);
    }
    let more = flags_frag & 0x2000 != 0;
    let offset_bytes = u32::from(flags_frag & 0x1fff) * 8;
    let fragment = (more || offset_bytes != 0).then_some(Fragment {
        offset_bytes,
        more,
        id: u32::from(id),
    });

    Ok(PacketInfo {
        version: IpVersion::V4,
        src: IpAddr::V4(Ipv4Addr::from(src_b)),
        dst: IpAddr::V4(Ipv4Addr::from(dst_b)),
        protocol,
        ttl,
        header_len: ihl,
        declared_len: total,
        captured_len: len,
        fragment,
        anomalies,
    })
}

/// Verifies an IPv4 header checksum (one's complement sum over the header is 0xffff).
pub fn v4_header_checksum_ok(header: &[u8]) -> bool {
    internet_checksum(&[header]) == 0
}

/// Internet checksum (RFC 1071) over the concatenation of `parts`, returned ready to be
/// written (complemented). Odd-length parts are handled as if concatenated.
pub fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u64 = 0;
    let mut pending: Option<u8> = None;
    for part in parts {
        for &b in part.iter() {
            match pending.take() {
                Some(hi) => sum += u64::from(u16::from_be_bytes([hi, b])),
                None => pending = Some(b),
            }
        }
    }
    if let Some(hi) = pending {
        sum += u64::from(u16::from_be_bytes([hi, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // `sum` now fits in 16 bits.
    !(u16::try_from(sum).unwrap_or(u16::MAX))
}

fn classify_v6(bytes: &[u8]) -> Result<PacketInfo, Unreadable> {
    let len = bytes.len();
    let too_short = Unreadable::TooShort { version: 6, len };
    let src_b: [u8; 16] = bytes
        .get(8..24)
        .and_then(|s| s.try_into().ok())
        .ok_or(too_short)?;
    let dst_b: [u8; 16] = bytes
        .get(24..40)
        .and_then(|s| s.try_into().ok())
        .ok_or(too_short)?;
    let payload_len = usize::from(be16(bytes, 4).ok_or(too_short)?);
    let mut next = byte(bytes, 6).ok_or(too_short)?;
    let ttl = byte(bytes, 7).ok_or(too_short)?;

    let mut anomalies = Anomalies::default();
    let declared = IPV6_HEADER + payload_len;
    if payload_len == 0 && len > IPV6_HEADER {
        anomalies.set(Anomalies::V6_ZERO_PAYLOAD_LENGTH);
    }
    if declared > len {
        anomalies.set(Anomalies::TRUNCATED);
    } else if declared < len {
        anomalies.set(Anomalies::TRAILING_BYTES);
    }

    // Walk the extension headers, bounded by count and by the captured bytes.
    let mut offset = IPV6_HEADER;
    let mut fragment = None;
    let mut walked = 0usize;
    loop {
        let ext_len = match next {
            // Hop-by-hop, routing, destination options, mobility, HIP, shim6: (len + 1) * 8.
            0 | 43 | 60 | 135 | 139 | 140 => match byte(bytes, offset + 1) {
                Some(l) => (usize::from(l) + 1) * 8,
                None => {
                    anomalies.set(Anomalies::V6_EXTENSIONS_UNPARSED);
                    break;
                }
            },
            // Authentication header: (len + 2) * 4.
            51 => match byte(bytes, offset + 1) {
                Some(l) => (usize::from(l) + 2) * 4,
                None => {
                    anomalies.set(Anomalies::V6_EXTENSIONS_UNPARSED);
                    break;
                }
            },
            // Fragment header: fixed 8 bytes.
            44 => {
                let (Some(off_flags), Some(id)) =
                    (be16(bytes, offset + 2), be32(bytes, offset + 4))
                else {
                    anomalies.set(Anomalies::V6_EXTENSIONS_UNPARSED);
                    break;
                };
                let offset_bytes = u32::from(off_flags >> 3) * 8;
                let more = off_flags & 1 != 0;
                fragment = Some(Fragment {
                    offset_bytes,
                    more,
                    id,
                });
                8
            }
            _ => break,
        };
        let Some(nh) = byte(bytes, offset) else {
            anomalies.set(Anomalies::V6_EXTENSIONS_UNPARSED);
            break;
        };
        let Some(new_offset) = offset.checked_add(ext_len).filter(|o| *o <= len) else {
            anomalies.set(Anomalies::V6_EXTENSIONS_UNPARSED);
            break;
        };
        let was_fragment_header = next == 44;
        next = nh;
        offset = new_offset;
        walked += 1;
        // A non-first fragment carries no upper-layer header: stop at the fragment header.
        if was_fragment_header && fragment.is_some_and(|f| f.offset_bytes != 0) {
            break;
        }
        if walked >= MAX_V6_EXTENSION_HEADERS {
            if matches!(next, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) {
                anomalies.set(Anomalies::V6_EXTENSIONS_UNPARSED);
            }
            break;
        }
    }

    Ok(PacketInfo {
        version: IpVersion::V6,
        src: IpAddr::V6(Ipv6Addr::from(src_b)),
        dst: IpAddr::V6(Ipv6Addr::from(dst_b)),
        protocol: next,
        ttl,
        header_len: offset,
        declared_len: declared,
        captured_len: len,
        fragment,
        anomalies,
    })
}

/// Returns the bytes that make up the IP packet once link-layer padding is removed.
///
/// Ethernet pads frames to a minimum payload (46 bytes); a packet capture at the link layer
/// therefore shows short IP packets followed by padding that was never part of the IP packet.
/// When the captured length is at most `link_min_payload` and the IP length field is smaller,
/// the excess is padding and is cut off. Any other excess is kept: it is anomalous trailing
/// data the attacker sent and it is forwarded losslessly.
pub fn strip_link_padding<'a>(
    bytes: &'a [u8],
    info: &PacketInfo,
    link_min_payload: usize,
) -> (&'a [u8], bool) {
    let min_header = match info.version {
        IpVersion::V4 => IPV4_MIN_HEADER,
        IpVersion::V6 => IPV6_HEADER,
    };
    if info.declared_len < info.captured_len
        && info.captured_len <= link_min_payload
        && info.declared_len >= min_header
        && let Some(trimmed) = bytes.get(..info.declared_len)
    {
        return (trimmed, true);
    }
    (bytes, false)
}

#[cfg(test)]
pub(crate) mod testpkt {
    //! Hand-built packets for unit tests.
    use super::internet_checksum;

    /// An IPv4 packet with a correct header checksum.
    pub fn v4(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        ttl: u8,
        id: u16,
        flags_frag: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = u16::try_from(20 + payload.len()).unwrap_or(u16::MAX);
        let mut p = vec![0x45, 0x00];
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&flags_frag.to_be_bytes());
        p.push(ttl);
        p.push(proto);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        let c = internet_checksum(&[&p]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    /// An IPv6 packet (no extension headers unless `next` and payload say so).
    pub fn v6(src: [u8; 16], dst: [u8; 16], next: u8, hop: u8, payload: &[u8]) -> Vec<u8> {
        let plen = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&plen.to_be_bytes());
        p.push(next);
        p.push(hop);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(payload);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::testpkt::{v4, v6};
    use super::*;

    const A4: [u8; 4] = [203, 0, 113, 7];
    const D4: [u8; 4] = [198, 51, 100, 20];

    fn a6(last: u8) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        a[2] = 0x0d;
        a[3] = 0xb8;
        a[15] = last;
        a
    }

    #[test]
    fn classification_table() {
        struct Case {
            name: &'static str,
            bytes: Vec<u8>,
            expect: Result<(u16, Option<bool>), Unreadable>,
        }
        let good4 = v4(A4, D4, 6, 64, 0x1234, 0x4000, &[1, 2, 3, 4]);
        let mut bad_csum = good4.clone();
        bad_csum[10] ^= 0xff;
        let mut truncated = good4.clone();
        truncated.truncate(22);
        let mut trailing = good4.clone();
        trailing.extend_from_slice(&[0xde, 0xad]);
        let mut bad_ihl = good4.clone();
        bad_ihl[0] = 0x43;
        let mut zero_total = good4.clone();
        zero_total[2] = 0;
        zero_total[3] = 0;
        let frag_first = v4(A4, D4, 17, 64, 7, 0x2000, &[0u8; 16]);
        let frag_last = v4(A4, D4, 17, 64, 7, 0x0002, &[0u8; 8]);
        let good6 = v6(a6(1), a6(2), 58, 64, &[128, 0, 0, 0, 0, 1, 0, 1]);
        let mut frag6_payload = vec![17, 0, 0x00, 0x11, 0, 0, 0, 9]; // offset 2*8, M=1, id 9
        frag6_payload.extend_from_slice(&[0u8; 16]);
        let frag6 = v6(a6(1), a6(2), 44, 64, &frag6_payload);
        let hbh_trunc = v6(a6(1), a6(2), 0, 64, &[6, 5]); // hop-by-hop claims 48 bytes
        let mut jumbo = good6.clone();
        jumbo[4] = 0;
        jumbo[5] = 0;

        let cases = vec![
            Case {
                name: "empty",
                bytes: vec![],
                expect: Err(Unreadable::Empty),
            },
            Case {
                name: "version 5",
                bytes: vec![0x55; 40],
                expect: Err(Unreadable::UnknownVersion { version: 5 }),
            },
            Case {
                name: "v4 too short",
                bytes: good4[..19].to_vec(),
                expect: Err(Unreadable::TooShort {
                    version: 4,
                    len: 19,
                }),
            },
            Case {
                name: "v6 too short",
                bytes: good6[..39].to_vec(),
                expect: Err(Unreadable::TooShort {
                    version: 6,
                    len: 39,
                }),
            },
            Case {
                name: "v4 good",
                bytes: good4.clone(),
                expect: Ok((0, None)),
            },
            Case {
                name: "v4 bad checksum",
                bytes: bad_csum,
                expect: Ok((Anomalies::BAD_HEADER_CHECKSUM, None)),
            },
            Case {
                name: "v4 truncated",
                bytes: truncated,
                expect: Ok((Anomalies::TRUNCATED, None)),
            },
            Case {
                name: "v4 trailing",
                bytes: trailing,
                expect: Ok((Anomalies::TRAILING_BYTES, None)),
            },
            Case {
                name: "v4 bad ihl",
                bytes: bad_ihl,
                expect: Ok((Anomalies::BAD_IHL, None)),
            },
            Case {
                name: "v4 zero total",
                bytes: zero_total,
                expect: Ok((
                    Anomalies::V4_ZERO_TOTAL_LENGTH
                        | Anomalies::TRAILING_BYTES
                        | Anomalies::BAD_HEADER_CHECKSUM,
                    None,
                )),
            },
            Case {
                name: "v4 first fragment",
                bytes: frag_first,
                expect: Ok((0, Some(true))),
            },
            Case {
                name: "v4 last fragment",
                bytes: frag_last,
                expect: Ok((0, Some(false))),
            },
            Case {
                name: "v6 good",
                bytes: good6,
                expect: Ok((0, None)),
            },
            Case {
                name: "v6 fragment",
                bytes: frag6,
                expect: Ok((0, Some(true))),
            },
            Case {
                name: "v6 truncated hop-by-hop",
                bytes: hbh_trunc,
                expect: Ok((Anomalies::V6_EXTENSIONS_UNPARSED, None)),
            },
            Case {
                name: "v6 zero payload length",
                bytes: jumbo,
                expect: Ok((
                    Anomalies::V6_ZERO_PAYLOAD_LENGTH | Anomalies::TRAILING_BYTES,
                    None,
                )),
            },
            Case {
                name: "oversized v4 (65535 announced, 70000 captured)",
                bytes: {
                    let mut p = v4(A4, D4, 17, 64, 1, 0, &vec![0u8; 65515]);
                    p.extend_from_slice(&[0u8; 4465]);
                    p
                },
                expect: Ok((Anomalies::TRAILING_BYTES, None)),
            },
        ];
        for case in cases {
            let got = classify(&case.bytes);
            match (&got, &case.expect) {
                (Err(g), Err(e)) => assert_eq!(g, e, "{}", case.name),
                (Ok(info), Ok((anom, frag_more))) => {
                    assert_eq!(info.anomalies.0, *anom, "{}: {:?}", case.name, info);
                    assert_eq!(info.fragment.map(|f| f.more), *frag_more, "{}", case.name);
                    assert_eq!(info.captured_len, case.bytes.len(), "{}", case.name);
                }
                _ => panic!("{}: got {got:?}, expected {:?}", case.name, case.expect),
            }
        }
    }

    #[test]
    fn reads_fields() {
        let p = v4(A4, D4, 1, 57, 0xbeef, 0x4000, &[8, 0, 0, 0]);
        let info = classify(&p).expect("readable");
        assert_eq!(info.src, IpAddr::V4(Ipv4Addr::from(A4)));
        assert_eq!(info.dst, IpAddr::V4(Ipv4Addr::from(D4)));
        assert_eq!(info.protocol, 1);
        assert_eq!(info.ttl, 57);
        assert!(info.length_consistent());
        let f = v4(A4, D4, 17, 64, 0x0102, 0x2003, &[0u8; 8]);
        let info = classify(&f).expect("readable");
        assert_eq!(
            info.fragment,
            Some(Fragment {
                offset_bytes: 24,
                more: true,
                id: 0x0102
            })
        );
    }

    #[test]
    fn v6_upper_layer_after_extensions() {
        // Destination options (8 bytes) then TCP.
        let mut payload = vec![6, 0, 1, 4, 0, 0, 0, 0];
        payload.extend_from_slice(&[0u8; 20]);
        let p = v6(a6(9), a6(10), 60, 64, &payload);
        let info = classify(&p).expect("readable");
        assert_eq!(info.protocol, 6);
        assert_eq!(info.header_len, 48);
        assert!(info.anomalies.is_empty());
    }

    #[test]
    fn link_padding_only_on_short_frames() {
        let p = v4(A4, D4, 6, 64, 1, 0, &[0u8; 20]); // 40 bytes, padded to 46
        let mut padded = p.clone();
        padded.extend_from_slice(&[0u8; 6]);
        let info = classify(&padded).expect("readable");
        let (out, stripped) = strip_link_padding(&padded, &info, 46);
        assert!(stripped);
        assert_eq!(out, &p[..]);
        // Trailing data on a long packet is the attacker's: kept.
        let mut long = v4(A4, D4, 6, 64, 1, 0, &[0u8; 100]);
        long.extend_from_slice(&[1, 2, 3]);
        let info = classify(&long).expect("readable");
        let (out, stripped) = strip_link_padding(&long, &info, 46);
        assert!(!stripped);
        assert_eq!(out.len(), long.len());
    }

    #[test]
    fn checksum_known_vector() {
        // RFC 1071 example words.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&[&data]), !0xddf2);
        // Odd split across parts equals contiguous.
        assert_eq!(
            internet_checksum(&[&data[..3], &data[3..]]),
            internet_checksum(&[&data])
        );
    }
}
