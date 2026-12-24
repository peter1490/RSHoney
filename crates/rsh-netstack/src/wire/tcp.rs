//! TCP header and option parsing and building (RFC 9293, RFC 7323, RFC 2018).

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{WireError, checksum, ipv4::proto};

/// Minimum TCP header length in bytes.
pub const MIN_HEADER_LEN: usize = 20;
/// Maximum length of the options area in bytes.
pub const MAX_OPTIONS_LEN: usize = 40;

/// Option kinds the stack understands.
pub mod opt {
    /// End of option list.
    pub const EOL: u8 = 0;
    /// No operation.
    pub const NOP: u8 = 1;
    /// Maximum segment size.
    pub const MSS: u8 = 2;
    /// Window scale.
    pub const WSCALE: u8 = 3;
    /// SACK permitted.
    pub const SACK_PERM: u8 = 4;
    /// SACK blocks.
    pub const SACK: u8 = 5;
    /// Timestamps.
    pub const TIMESTAMP: u8 = 8;
}

/// The eight TCP flag bits of byte 13 (CWR, ECE, URG, ACK, PSH, RST, SYN, FIN).
///
/// Serialised as a string of letters, `C E U A P R S F`, in any order on input and in that
/// order on output (for example `"AS"` for SYN-ACK, `"AR"` for RST-ACK, `""` for no flag).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    /// FIN.
    pub const FIN: u8 = 0x01;
    /// SYN.
    pub const SYN: u8 = 0x02;
    /// RST.
    pub const RST: u8 = 0x04;
    /// PSH.
    pub const PSH: u8 = 0x08;
    /// ACK.
    pub const ACK: u8 = 0x10;
    /// URG.
    pub const URG: u8 = 0x20;
    /// ECE.
    pub const ECE: u8 = 0x40;
    /// CWR.
    pub const CWR: u8 = 0x80;

    const LETTERS: [(char, u8); 8] = [
        ('C', Self::CWR),
        ('E', Self::ECE),
        ('U', Self::URG),
        ('A', Self::ACK),
        ('P', Self::PSH),
        ('R', Self::RST),
        ('S', Self::SYN),
        ('F', Self::FIN),
    ];

    /// True when every bit of `mask` is set.
    pub fn has(self, mask: u8) -> bool {
        self.0 & mask == mask
    }

    /// True when any bit of `mask` is set.
    pub fn any(self, mask: u8) -> bool {
        self.0 & mask != 0
    }

    /// Parses a letter string such as `"AS"`.
    pub fn from_letters(s: &str) -> Result<Self, String> {
        let mut bits = 0u8;
        for c in s.chars() {
            let up = c.to_ascii_uppercase();
            match Self::LETTERS.iter().find(|(l, _)| *l == up) {
                Some((_, b)) => bits |= b,
                None => return Err(format!("unknown TCP flag letter {c:?}")),
            }
        }
        Ok(Self(bits))
    }

    /// Letters in canonical `CEUAPRSF` order.
    pub fn letters(self) -> String {
        Self::LETTERS
            .iter()
            .filter(|(_, b)| self.0 & b != 0)
            .map(|(l, _)| *l)
            .collect()
    }
}

impl fmt::Debug for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TcpFlags({})", self.letters())
    }
}

impl Serialize for TcpFlags {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.letters())
    }
}

impl<'de> Deserialize<'de> for TcpFlags {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_letters(&s).map_err(serde::de::Error::custom)
    }
}

/// A decoded TCP header. All fields as received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Data offset in 32-bit words.
    pub data_offset: u8,
    /// The four bits between the data offset and CWR: three reserved bits and NS/AE.
    pub x2: u8,
    /// Flags.
    pub flags: TcpFlags,
    /// Window.
    pub window: u16,
    /// Checksum as received.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent: u16,
}

/// A parsed TCP segment borrowing the input.
#[derive(Clone, Debug)]
pub struct TcpSegment<'a> {
    /// Header fields.
    pub header: TcpHeader,
    /// Verbatim header bytes, options included.
    pub raw_header: &'a [u8],
    /// Options area, verbatim.
    pub options: &'a [u8],
    /// Payload.
    pub payload: &'a [u8],
}

/// Parses a TCP segment. The checksum is not verified here; see [`checksum_ok`].
pub fn parse(buf: &[u8]) -> Result<TcpSegment<'_>, WireError> {
    let fixed = buf.get(..MIN_HEADER_LEN).ok_or(WireError::Truncated)?;
    let data_offset = fixed[12] >> 4;
    let header_len = usize::from(data_offset) * 4;
    if header_len < MIN_HEADER_LEN {
        return Err(WireError::BadHeaderLength);
    }
    let raw_header = buf.get(..header_len).ok_or(WireError::Truncated)?;
    let header = TcpHeader {
        src_port: u16::from_be_bytes([fixed[0], fixed[1]]),
        dst_port: u16::from_be_bytes([fixed[2], fixed[3]]),
        seq: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
        ack: u32::from_be_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]),
        data_offset,
        x2: fixed[12] & 0x0f,
        flags: TcpFlags(fixed[13]),
        window: u16::from_be_bytes([fixed[14], fixed[15]]),
        checksum: u16::from_be_bytes([fixed[16], fixed[17]]),
        urgent: u16::from_be_bytes([fixed[18], fixed[19]]),
    };
    Ok(TcpSegment {
        header,
        raw_header,
        options: raw_header.get(MIN_HEADER_LEN..).unwrap_or(&[]),
        payload: buf.get(header_len..).unwrap_or(&[]),
    })
}

/// True when the TCP checksum of `segment` (the whole TCP segment) verifies.
pub fn checksum_ok(src: IpAddr, dst: IpAddr, segment: &[u8]) -> bool {
    checksum::transport_checksum_ok(src, dst, proto::TCP, segment)
}

/// One option as found on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOption {
    /// Option kind.
    pub kind: u8,
    /// Length byte as received (`None` for EOL and NOP, which have none).
    pub len: Option<u8>,
    /// Option data (without kind and length bytes).
    pub data: Vec<u8>,
}

/// Decoded view of an options area. Parsing never fails: problems are flagged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedOptions {
    /// Every option in order, lossless (up to the point where parsing had to stop).
    pub list: Vec<RawOption>,
    /// MSS value, if a well-formed MSS option was present.
    pub mss: Option<u16>,
    /// Window-scale shift as received (not clamped).
    pub window_scale: Option<u8>,
    /// SACK-permitted present.
    pub sack_permitted: bool,
    /// Timestamp value and echo reply.
    pub timestamp: Option<(u32, u32)>,
    /// SACK blocks (left, right), at most four.
    pub sack_blocks: Vec<(u32, u32)>,
    /// A length byte was missing, too small, too large or inconsistent with the kind.
    pub malformed: bool,
    /// A length byte was missing, too small or too large: what follows could not be read.
    /// Always set together with `malformed`.
    pub broken: bool,
    /// Non-zero bytes followed an EOL option.
    pub data_after_eol: bool,
    /// An option kind appeared twice.
    pub duplicate: bool,
}

impl ParsedOptions {
    /// Compact layout string: `M` MSS, `W` window scale, `S` SACK-permitted, `K` SACK, `T`
    /// timestamp, `N` NOP, `E` EOL, `?n` other kind `n`. Comma-separated, in wire order.
    pub fn layout(&self) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(self.list.len());
        for o in &self.list {
            parts.push(match o.kind {
                opt::EOL => "E".to_owned(),
                opt::NOP => "N".to_owned(),
                opt::MSS => "M".to_owned(),
                opt::WSCALE => "W".to_owned(),
                opt::SACK_PERM => "S".to_owned(),
                opt::SACK => "K".to_owned(),
                opt::TIMESTAMP => "T".to_owned(),
                k => format!("?{k}"),
            });
        }
        parts.join(",")
    }
}

/// Parses an options area (at most [`MAX_OPTIONS_LEN`] bytes are examined).
pub fn parse_options(raw: &[u8]) -> ParsedOptions {
    let raw = raw.get(..raw.len().min(MAX_OPTIONS_LEN)).unwrap_or(&[]);
    let mut out = ParsedOptions::default();
    let mut seen = [false; 256];
    let mut i = 0usize;
    while let Some(&kind) = raw.get(i) {
        match kind {
            opt::EOL => {
                out.list.push(RawOption {
                    kind,
                    len: None,
                    data: Vec::new(),
                });
                let rest = raw.get(i.saturating_add(1)..).unwrap_or(&[]);
                out.data_after_eol = rest.iter().any(|b| *b != 0);
                break;
            }
            opt::NOP => {
                out.list.push(RawOption {
                    kind,
                    len: None,
                    data: Vec::new(),
                });
                i = i.saturating_add(1);
            }
            _ => {
                let Some(&len) = raw.get(i.saturating_add(1)) else {
                    out.malformed = true;
                    out.broken = true;
                    out.list.push(RawOption {
                        kind,
                        len: None,
                        data: Vec::new(),
                    });
                    break;
                };
                let end = i.saturating_add(usize::from(len));
                let data = if len >= 2 {
                    raw.get(i.saturating_add(2)..end)
                } else {
                    None
                };
                let Some(data) = data else {
                    out.malformed = true;
                    out.broken = true;
                    out.list.push(RawOption {
                        kind,
                        len: Some(len),
                        data: raw.get(i.saturating_add(2)..).unwrap_or(&[]).to_vec(),
                    });
                    break;
                };
                let idx = usize::from(kind);
                if seen[idx] {
                    out.duplicate = true;
                }
                seen[idx] = true;
                match (kind, data.len()) {
                    (opt::MSS, 2) => {
                        out.mss
                            .get_or_insert(u16::from_be_bytes([data[0], data[1]]));
                    }
                    (opt::WSCALE, 1) => {
                        out.window_scale.get_or_insert(data[0]);
                    }
                    (opt::SACK_PERM, 0) => out.sack_permitted = true,
                    (opt::TIMESTAMP, 8) => {
                        let v = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                        let e = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                        out.timestamp.get_or_insert((v, e));
                    }
                    (opt::SACK, n) if n % 8 == 0 && n > 0 => {
                        for b in data.chunks_exact(8).take(4) {
                            let l = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                            let r = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
                            out.sack_blocks.push((l, r));
                        }
                    }
                    (opt::MSS | opt::WSCALE | opt::SACK_PERM | opt::TIMESTAMP | opt::SACK, _) => {
                        out.malformed = true;
                    }
                    _ => {}
                }
                out.list.push(RawOption {
                    kind,
                    len: Some(len),
                    data: data.to_vec(),
                });
                i = end;
            }
        }
    }
    out
}

/// Fields of a TCP segment to emit. Options must already be laid out (see
/// [`crate::persona::OptionLayout`]); they are zero-padded to a 4-byte multiple and cut at
/// [`MAX_OPTIONS_LEN`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpOut<'a> {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Reserved/NS nibble.
    pub x2: u8,
    /// Flags.
    pub flags: TcpFlags,
    /// Window field.
    pub window: u16,
    /// Urgent pointer.
    pub urgent: u16,
    /// Options bytes.
    pub options: &'a [u8],
    /// Payload.
    pub payload: &'a [u8],
}

/// Builds a TCP segment with a correct checksum for `src` → `dst`.
pub fn build(out: &TcpOut<'_>, src: IpAddr, dst: IpAddr) -> Vec<u8> {
    let opts = out
        .options
        .get(..out.options.len().min(MAX_OPTIONS_LEN))
        .unwrap_or(&[]);
    let opt_len = opts.len().div_ceil(4) * 4;
    let header_len = MIN_HEADER_LEN + opt_len;
    let mut seg = Vec::with_capacity(header_len + out.payload.len());
    seg.extend_from_slice(&out.src_port.to_be_bytes());
    seg.extend_from_slice(&out.dst_port.to_be_bytes());
    seg.extend_from_slice(&out.seq.to_be_bytes());
    seg.extend_from_slice(&out.ack.to_be_bytes());
    let words = u8::try_from(header_len / 4).unwrap_or(15);
    seg.push((words << 4) | (out.x2 & 0x0f));
    seg.push(out.flags.0);
    seg.extend_from_slice(&out.window.to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(&out.urgent.to_be_bytes());
    seg.extend_from_slice(opts);
    seg.resize(header_len, 0);
    seg.extend_from_slice(out.payload);
    let csum = checksum::transport_checksum(src, dst, proto::TCP, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn flags_letters_round_trip() {
        let f = TcpFlags::from_letters("sa").expect("valid");
        assert_eq!(f.0, TcpFlags::SYN | TcpFlags::ACK);
        assert_eq!(f.letters(), "AS");
        assert!(TcpFlags::from_letters("X").is_err());
        assert_eq!(TcpFlags::from_letters("").expect("empty").0, 0);
    }

    #[test]
    fn parses_nmap_style_options() {
        // WS 10, NOP, MSS 1460, TS (0xffffffff, 0), SACK permitted.
        let raw = [
            3, 3, 10, 1, 2, 4, 0x05, 0xb4, 8, 10, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 4, 2,
        ];
        let p = parse_options(&raw);
        assert_eq!(p.window_scale, Some(10));
        assert_eq!(p.mss, Some(1460));
        assert_eq!(p.timestamp, Some((0xffff_ffff, 0)));
        assert!(p.sack_permitted);
        assert!(!p.malformed);
        assert_eq!(p.layout(), "W,N,M,T,S");
    }

    #[test]
    fn flags_malformed_options() {
        let p = parse_options(&[2, 9, 0]);
        assert!(p.malformed);
        let p = parse_options(&[2]);
        assert!(p.malformed);
        let p = parse_options(&[2, 1, 2, 4, 5, 180]);
        assert!(p.malformed);
        let p = parse_options(&[0, 0, 7, 0]);
        assert!(p.data_after_eol);
    }

    #[test]
    fn build_then_parse_with_checksum() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let seg = build(
            &TcpOut {
                src_port: 1234,
                dst_port: 80,
                seq: 7,
                ack: 9,
                x2: 1,
                flags: TcpFlags(TcpFlags::SYN),
                window: 512,
                urgent: 0,
                options: &[2, 4, 5, 0xb4, 1],
                payload: b"x",
            },
            src,
            dst,
        );
        assert!(checksum_ok(src, dst, &seg));
        let p = parse(&seg).expect("parse");
        assert_eq!(p.header.data_offset, 7);
        assert_eq!(p.header.x2, 1);
        assert_eq!(p.options, &[2, 4, 5, 0xb4, 1, 0, 0, 0]);
        assert_eq!(p.payload, b"x");
    }
}
