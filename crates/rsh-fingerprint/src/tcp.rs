//! Passive TCP SYN / SYN-ACK signatures from raw IPv4/IPv6 + TCP packets, in the p0f v3
//! signature layout:
//!
//! `ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`
//!
//! * `ver` — `4` or `6`;
//! * `ittl` — estimated initial TTL (first of 32, 64, 128, 255 not below the observed TTL).
//!   The p0f-style raw form ([`TcpSignature::p0f_raw`]) writes `observed+distance` instead;
//! * `olen` — IPv4 options length in bytes (0 for IPv6);
//! * `mss` — MSS option value, `0` when absent;
//! * `wsize,scale` — TCP window as p0f writes it in a raw signature (`mss*N` or `mtu*N` when
//!   the window is a multiple of an MSS or MTU candidate, see [`window_form`], else the
//!   decimal value) and window-scale shift, `0` when absent. [`TcpSignature::raw_window_signature`]
//!   keeps the decimal window;
//! * `olayout` — option kinds in order: `eol+N` (N padding bytes after EOL), `nop`, `mss`,
//!   `ws`, `sok`, `sack`, `ts`, `?K` for any other kind K;
//! * `quirks` — comma-separated, in this order: `df`, `id+`, `id-`, `ecn`, `0+`, `flow`,
//!   `seq-`, `ack+`, `ack-`, `uptr+`, `urgf+`, `pushf+`, `ts1-`, `ts2+`, `opt+`, `exws`,
//!   `bad`;
//! * `pclass` — `0` without payload, `+` with payload.
//!
//! The quirk definitions follow the p0f v3 README. The window normalisation follows p0f v3's
//! `detect_win_multi` (`fp_tcp.c`) and the MTU inference its `fingerprint_mtu` (`fp_mtu.c`).
//! Implemented from those sources; not compared with p0f output.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::reader::Reader;

/// TCP flag bits (low byte of the flags field, plus NS as bit 8).
pub mod flags {
    /// FIN.
    pub const FIN: u16 = 0x001;
    /// SYN.
    pub const SYN: u16 = 0x002;
    /// RST.
    pub const RST: u16 = 0x004;
    /// PSH.
    pub const PSH: u16 = 0x008;
    /// ACK.
    pub const ACK: u16 = 0x010;
    /// URG.
    pub const URG: u16 = 0x020;
    /// ECE.
    pub const ECE: u16 = 0x040;
    /// CWR.
    pub const CWR: u16 = 0x080;
    /// NS (ECN nonce, historic).
    pub const NS: u16 = 0x100;
}

/// One TCP option as parsed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "option", rename_all = "snake_case")]
pub enum TcpOption {
    /// End of option list; `padding` bytes follow, `nonzero_padding` if any is not zero.
    Eol {
        /// Bytes after the EOL octet.
        padding: usize,
        /// Some padding byte is not zero.
        nonzero_padding: bool,
    },
    /// No-operation.
    Nop,
    /// Maximum segment size.
    Mss {
        /// Value.
        value: u16,
    },
    /// Window scale.
    WindowScale {
        /// Shift.
        shift: u8,
    },
    /// SACK permitted.
    SackPermitted,
    /// SACK blocks.
    Sack {
        /// Option length.
        len: u8,
    },
    /// Timestamps.
    Timestamp {
        /// TSval.
        tsval: u32,
        /// TSecr.
        tsecr: u32,
    },
    /// Any other option.
    Other {
        /// Option kind.
        kind: u8,
        /// Option data.
        data: Vec<u8>,
    },
}

/// Parsed IP + TCP header fields relevant to fingerprinting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpPacket {
    /// 4 or 6.
    pub ip_version: u8,
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// TTL / hop limit.
    pub ttl: u8,
    /// IPv4 options length (0 for IPv6).
    pub ip_options_len: usize,
    /// IPv4 Don't Fragment.
    pub df: bool,
    /// IPv4 reserved ("evil") bit.
    pub ip_reserved_bit: bool,
    /// IPv4 identification (0 for IPv6).
    pub ip_id: u16,
    /// TOS / traffic class.
    pub tos: u8,
    /// IPv6 flow label (0 for IPv4).
    pub flow_label: u32,
    /// IPv6 extension headers walked, by next-header number.
    pub ipv6_ext_headers: Vec<u8>,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Flags (see [`flags`]).
    pub flags: u16,
    /// Window field.
    pub window: u16,
    /// Urgent pointer.
    pub urgent_ptr: u16,
    /// Options in order.
    pub options: Vec<TcpOption>,
    /// Raw options bytes.
    pub options_raw: Vec<u8>,
    /// An option ran past the header or had an impossible length.
    pub options_malformed: bool,
    /// Payload bytes present after the TCP header (as captured).
    pub payload_len: usize,
    /// The first payload bytes (at most [`PAYLOAD_HEAD`]), to recognise the protocol.
    #[serde(default)]
    pub payload_head: Vec<u8>,
}

/// Payload bytes kept in [`TcpPacket::payload_head`].
pub const PAYLOAD_HEAD: usize = 16;

fn parse_options(raw: &[u8]) -> (Vec<TcpOption>, bool) {
    let mut out = Vec::new();
    let mut r = Reader::new(raw);
    let mut bad = false;
    while let Some(kind) = r.u8() {
        match kind {
            0 => {
                let rest = r.rest();
                out.push(TcpOption::Eol {
                    padding: rest.len(),
                    nonzero_padding: rest.iter().any(|b| *b != 0),
                });
                break;
            }
            1 => out.push(TcpOption::Nop),
            _ => {
                let Some(len) = r.u8() else {
                    bad = true;
                    break;
                };
                if len < 2 {
                    bad = true;
                    break;
                }
                let Some(data) = r.take(usize::from(len) - 2) else {
                    bad = true;
                    break;
                };
                let opt = match (kind, data) {
                    (2, [a, b]) => TcpOption::Mss {
                        value: u16::from_be_bytes([*a, *b]),
                    },
                    (3, [s]) => TcpOption::WindowScale { shift: *s },
                    (4, []) => TcpOption::SackPermitted,
                    (5, _) => TcpOption::Sack { len },
                    (8, [a, b, c, d, e, f, g, h]) => TcpOption::Timestamp {
                        tsval: u32::from_be_bytes([*a, *b, *c, *d]),
                        tsecr: u32::from_be_bytes([*e, *f, *g, *h]),
                    },
                    (2 | 3 | 4 | 8, _) => {
                        bad = true;
                        TcpOption::Other {
                            kind,
                            data: data.to_vec(),
                        }
                    }
                    _ => TcpOption::Other {
                        kind,
                        data: data.to_vec(),
                    },
                };
                out.push(opt);
            }
        }
    }
    (out, bad)
}

struct IpPart {
    version: u8,
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    options_len: usize,
    df: bool,
    reserved: bool,
    id: u16,
    tos: u8,
    flow: u32,
    ext: Vec<u8>,
    payload_start: usize,
    payload_end: usize,
}

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

fn not_proto(want: u8) -> &'static str {
    if want == PROTO_UDP {
        "IP payload is not UDP"
    } else {
        "IP payload is not TCP"
    }
}

/// A UDP datagram with the IP fields the JA4+ latency and protocol fingerprints use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPacket {
    /// 4 or 6.
    pub ip_version: u8,
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// TTL / hop limit.
    pub ttl: u8,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// UDP payload as captured (bounded by the UDP length field).
    pub payload: Vec<u8>,
}

/// Parses a raw IPv4 or IPv6 packet (starting at the IP header) carrying UDP.
pub fn parse_udp_packet(packet: &[u8]) -> Result<UdpPacket, FingerprintError> {
    let ip = match packet.first().map(|b| b >> 4) {
        Some(4) => parse_ipv4(packet, PROTO_UDP)?,
        Some(6) => parse_ipv6(packet, PROTO_UDP)?,
        Some(_) => return Err(FingerprintError::Malformed("not an IP packet".into())),
        None => return Err(FingerprintError::Truncated("empty packet")),
    };
    let seg = packet
        .get(ip.payload_start..ip.payload_end)
        .ok_or(FingerprintError::Truncated("UDP header"))?;
    let mut r = Reader::new(seg);
    let src_port = r.u16().ok_or(FingerprintError::Truncated("UDP header"))?;
    let dst_port = r.u16().ok_or(FingerprintError::Truncated("UDP header"))?;
    let len = usize::from(r.u16().ok_or(FingerprintError::Truncated("UDP header"))?);
    let _csum = r.u16().ok_or(FingerprintError::Truncated("UDP header"))?;
    // A length below the header (0 for IPv6 jumbograms) means "up to the IP payload end".
    let body = if len >= 8 {
        r.take_up_to(len.saturating_sub(8))
    } else {
        r.rest()
    };
    Ok(UdpPacket {
        ip_version: ip.version,
        src: ip.src,
        dst: ip.dst,
        ttl: ip.ttl,
        src_port,
        dst_port,
        payload: body.to_vec(),
    })
}

fn parse_ipv4(p: &[u8], want: u8) -> Result<IpPart, FingerprintError> {
    let mut r = Reader::new(p);
    let vihl = r.u8().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let ihl = usize::from(vihl & 0x0f) * 4;
    if ihl < 20 {
        return Err(FingerprintError::Malformed("IPv4 IHL below 5".into()));
    }
    let tos = r.u8().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let total = usize::from(r.u16().ok_or(FingerprintError::Truncated("IPv4 header"))?);
    let id = r.u16().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let frag = r.u16().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let ttl = r.u8().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let proto = r.u8().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let _csum = r.u16().ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let src = r
        .take(4)
        .ok_or(FingerprintError::Truncated("IPv4 header"))?;
    let dst = r
        .take(4)
        .ok_or(FingerprintError::Truncated("IPv4 header"))?;
    if p.len() < ihl {
        return Err(FingerprintError::Truncated("IPv4 options"));
    }
    if proto != want {
        return Err(FingerprintError::Unsupported(not_proto(want)));
    }
    if frag & 0x1fff != 0 {
        return Err(FingerprintError::Unsupported("non-first IPv4 fragment"));
    }
    let to_addr = |b: &[u8]| -> IpAddr {
        let a: [u8; 4] = b.try_into().unwrap_or([0; 4]);
        IpAddr::from(a)
    };
    // Trust the captured length over a total-length field that claims more.
    let end = if total >= ihl {
        total.min(p.len())
    } else {
        p.len()
    };
    Ok(IpPart {
        version: 4,
        src: to_addr(src),
        dst: to_addr(dst),
        ttl,
        options_len: ihl - 20,
        df: frag & 0x4000 != 0,
        reserved: frag & 0x8000 != 0,
        id,
        tos,
        flow: 0,
        ext: Vec::new(),
        payload_start: ihl,
        payload_end: end,
    })
}

fn parse_ipv6(p: &[u8], want: u8) -> Result<IpPart, FingerprintError> {
    let mut r = Reader::new(p);
    let first = r.u32().ok_or(FingerprintError::Truncated("IPv6 header"))?;
    let payload_len = usize::from(r.u16().ok_or(FingerprintError::Truncated("IPv6 header"))?);
    let mut next = r.u8().ok_or(FingerprintError::Truncated("IPv6 header"))?;
    let hlim = r.u8().ok_or(FingerprintError::Truncated("IPv6 header"))?;
    let src = r
        .take(16)
        .ok_or(FingerprintError::Truncated("IPv6 header"))?;
    let dst = r
        .take(16)
        .ok_or(FingerprintError::Truncated("IPv6 header"))?;
    let to_addr = |b: &[u8]| -> IpAddr {
        let a: [u8; 16] = b.try_into().unwrap_or([0; 16]);
        IpAddr::from(a)
    };
    let mut ext = Vec::new();
    // Walk at most 8 extension headers.
    for _ in 0..8 {
        match next {
            n if n == want => break,
            0 | 43 | 60 => {
                let nh = r
                    .u8()
                    .ok_or(FingerprintError::Truncated("IPv6 extension"))?;
                let len = usize::from(
                    r.u8()
                        .ok_or(FingerprintError::Truncated("IPv6 extension"))?,
                );
                r.take(len * 8 + 6)
                    .ok_or(FingerprintError::Truncated("IPv6 extension"))?;
                ext.push(next);
                next = nh;
            }
            51 => {
                let nh = r.u8().ok_or(FingerprintError::Truncated("IPv6 AH"))?;
                let len = usize::from(r.u8().ok_or(FingerprintError::Truncated("IPv6 AH"))?);
                r.take((len + 2) * 4 - 2)
                    .ok_or(FingerprintError::Truncated("IPv6 AH"))?;
                ext.push(next);
                next = nh;
            }
            44 => {
                let nh = r.u8().ok_or(FingerprintError::Truncated("IPv6 fragment"))?;
                let _res = r.u8();
                let off = r
                    .u16()
                    .ok_or(FingerprintError::Truncated("IPv6 fragment"))?;
                r.take(4)
                    .ok_or(FingerprintError::Truncated("IPv6 fragment"))?;
                if off >> 3 != 0 {
                    return Err(FingerprintError::Unsupported("non-first IPv6 fragment"));
                }
                ext.push(next);
                next = nh;
            }
            _ => return Err(FingerprintError::Unsupported(not_proto(want))),
        }
    }
    if next != want {
        return Err(FingerprintError::LimitExceeded("IPv6 extension headers"));
    }
    let start = r.position();
    let end = 40usize.saturating_add(payload_len).min(p.len());
    Ok(IpPart {
        version: 6,
        src: to_addr(src),
        dst: to_addr(dst),
        ttl: hlim,
        options_len: 0,
        df: false,
        reserved: false,
        id: 0,
        tos: u8::try_from((first >> 20) & 0xff).unwrap_or(0),
        flow: first & 0x000f_ffff,
        ext,
        payload_start: start,
        payload_end: end.max(start),
    })
}

/// Parses a raw IPv4 or IPv6 packet (starting at the IP header) carrying TCP.
pub fn parse_packet(packet: &[u8]) -> Result<TcpPacket, FingerprintError> {
    let ip = match packet.first().map(|b| b >> 4) {
        Some(4) => parse_ipv4(packet, PROTO_TCP)?,
        Some(6) => parse_ipv6(packet, PROTO_TCP)?,
        Some(_) => return Err(FingerprintError::Malformed("not an IP packet".into())),
        None => return Err(FingerprintError::Truncated("empty packet")),
    };
    let seg = packet
        .get(ip.payload_start..ip.payload_end)
        .ok_or(FingerprintError::Truncated("TCP header"))?;
    let mut r = Reader::new(seg);
    let src_port = r.u16().ok_or(FingerprintError::Truncated("TCP header"))?;
    let dst_port = r.u16().ok_or(FingerprintError::Truncated("TCP header"))?;
    let seq = r.u32().ok_or(FingerprintError::Truncated("TCP header"))?;
    let ack = r.u32().ok_or(FingerprintError::Truncated("TCP header"))?;
    let off_flags = r.u16().ok_or(FingerprintError::Truncated("TCP header"))?;
    let window = r.u16().ok_or(FingerprintError::Truncated("TCP header"))?;
    let _csum = r.u16().ok_or(FingerprintError::Truncated("TCP header"))?;
    let urgent_ptr = r.u16().ok_or(FingerprintError::Truncated("TCP header"))?;
    let data_off = usize::from(off_flags >> 12) * 4;
    if data_off < 20 {
        return Err(FingerprintError::Malformed(
            "TCP data offset below 5".into(),
        ));
    }
    let options_raw = r
        .take(data_off - 20)
        .ok_or(FingerprintError::Truncated("TCP options"))?;
    let (options, options_malformed) = parse_options(options_raw);
    Ok(TcpPacket {
        ip_version: ip.version,
        src: ip.src,
        dst: ip.dst,
        ttl: ip.ttl,
        ip_options_len: ip.options_len,
        df: ip.df,
        ip_reserved_bit: ip.reserved,
        ip_id: ip.id,
        tos: ip.tos,
        flow_label: ip.flow,
        ipv6_ext_headers: ip.ext,
        src_port,
        dst_port,
        seq,
        ack,
        flags: off_flags & 0x01ff,
        window,
        urgent_ptr,
        options,
        options_raw: options_raw.to_vec(),
        options_malformed,
        payload_len: r.remaining(),
        payload_head: r.take_up_to(PAYLOAD_HEAD).to_vec(),
    })
}

/// Initial TTL estimate: the first of 32, 64, 128, 255 that is not below `ttl` (as p0f's
/// `guess_dist`).
pub fn initial_ttl(ttl: u8) -> u8 {
    match ttl {
        0..=32 => 32,
        33..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

/// Header bytes of a minimal IPv4 + TCP packet (p0f `MIN_TCP4`).
const MIN_TCP4: u32 = 40;
/// Header bytes of a minimal IPv6 + TCP packet (p0f `MIN_TCP6`).
const MIN_TCP6: u32 = 60;

/// How the window is written in a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "form", rename_all = "snake_case")]
pub enum WindowForm {
    /// The decimal window.
    #[default]
    Value,
    /// `mss*N`.
    MssMultiple {
        /// N.
        factor: u16,
    },
    /// `mtu*N`.
    MtuMultiple {
        /// N.
        factor: u16,
    },
}

/// p0f's window multiplier detection (`detect_win_multi`): the first candidate that divides
/// the window, in p0f's order — MSS; MSS - 12 when timestamps are on (TSval non-zero); the
/// MSS of a 1500-byte IPv4 MTU, and minus 12; the same for IPv6 (IPv6 only); then as MTU:
/// MSS + 40, MSS + the packet's own header length, MSS + 60 (IPv6 only), 1500; then the
/// peer's SYN MSS and minus 12 (SYN-ACK only). Nothing when the window is 0 or the MSS
/// below 100.
pub fn window_form(
    window: u16,
    mss: u16,
    tsval_nonzero: bool,
    ipv6: bool,
    header_len: u32,
    peer_syn_mss: Option<u16>,
) -> WindowForm {
    let win = u32::from(window);
    let mss = u32::from(mss);
    if win == 0 || mss < 100 {
        return WindowForm::Value;
    }
    let mut candidates: Vec<(u32, bool)> = Vec::with_capacity(12);
    candidates.push((mss, false));
    if tsval_nonzero {
        candidates.push((mss.saturating_sub(12), false));
    }
    candidates.push((1500 - MIN_TCP4, false));
    candidates.push((1500 - MIN_TCP4 - 12, false));
    if ipv6 {
        candidates.push((1500 - MIN_TCP6, false));
        candidates.push((1500 - MIN_TCP6 - 12, false));
    }
    candidates.push((mss.saturating_add(MIN_TCP4), true));
    candidates.push((mss.saturating_add(header_len), true));
    if ipv6 {
        candidates.push((mss.saturating_add(MIN_TCP6), true));
    }
    candidates.push((1500, true));
    if let Some(peer) = peer_syn_mss.filter(|m| *m > 0) {
        candidates.push((u32::from(peer), false));
        candidates.push((u32::from(peer).saturating_sub(12), false));
    }
    for (div, mtu) in candidates {
        if div != 0 && win % div == 0 {
            let factor = u16::try_from(win / div).unwrap_or(u16::MAX);
            return if mtu {
                WindowForm::MtuMultiple { factor }
            } else {
                WindowForm::MssMultiple { factor }
            };
        }
    }
    WindowForm::Value
}

/// The link MTU p0f infers from the MSS (`fingerprint_mtu`): MSS + 40 over IPv4, MSS + 60
/// over IPv6. `None` without an MSS.
pub fn inferred_mtu(mss: Option<u16>, ip_version: u8) -> Option<u16> {
    let mss = mss.filter(|m| *m > 0)?;
    let add = if ip_version == 6 { MIN_TCP6 } else { MIN_TCP4 };
    u16::try_from(u32::from(mss).saturating_add(add)).ok()
}

/// One entry of a link-type table: an exact MTU and its label (p0f's `[mtu]` section). The
/// crate ships a small table of measured Linux links ([`measured_mtu_labels`]); for other
/// link types load one compiled from a reference database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtuLabel {
    /// The MTU.
    pub mtu: u16,
    /// What it indicates (for example a link or tunnel type).
    pub label: String,
}

/// The links whose MTU was measured here (`data/mtu-linux.json`, provenance beside it):
/// Ethernet, VXLAN over Ethernet and the Linux loopback. Tunnel types that could not be
/// measured are absent, so their MTU has no label.
pub fn measured_mtu_labels() -> Vec<MtuLabel> {
    serde_json::from_str(include_str!("../data/mtu-linux.json")).unwrap_or_default()
}

/// The label of `mtu` in `table` (exact match, first entry wins), as p0f does.
pub fn link_type(mtu: u16, table: &[MtuLabel]) -> Option<&str> {
    table
        .iter()
        .find(|e| e.mtu == mtu)
        .map(|e| e.label.as_str())
}

/// A passive TCP signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpSignature {
    /// 4 or 6.
    pub ip_version: u8,
    /// Observed TTL.
    pub ttl: u8,
    /// Estimated initial TTL.
    pub initial_ttl: u8,
    /// IPv4 options length.
    pub ip_options_len: usize,
    /// MSS option value.
    pub mss: Option<u16>,
    /// Raw window.
    pub window: u16,
    /// Window scale shift.
    pub window_scale: Option<u8>,
    /// Option layout tokens.
    pub olayout: Vec<String>,
    /// Quirk tokens in canonical order.
    pub quirks: Vec<String>,
    /// Payload present.
    pub payload: bool,
    /// Whether the packet was a SYN-ACK.
    pub syn_ack: bool,
    /// How the window is written in the signature.
    #[serde(default)]
    pub window_form: WindowForm,
    /// IP plus TCP header bytes, options included (IPv6 extension headers excluded).
    #[serde(default)]
    pub header_len: u32,
}

impl TcpSignature {
    fn window_text(&self) -> String {
        match self.window_form {
            WindowForm::Value => self.window.to_string(),
            WindowForm::MssMultiple { factor } => format!("mss*{factor}"),
            WindowForm::MtuMultiple { factor } => format!("mtu*{factor}"),
        }
    }

    fn tail(&self) -> String {
        self.tail_with(&self.window_text())
    }

    fn tail_with(&self, window: &str) -> String {
        format!(
            "{}:{}:{},{}:{}:{}:{}",
            self.ip_options_len,
            self.mss.unwrap_or(0),
            window,
            self.window_scale.unwrap_or(0),
            self.olayout.join(","),
            self.quirks.join(","),
            if self.payload { "+" } else { "0" },
        )
    }

    /// Normalised signature: `ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`.
    pub fn signature(&self) -> String {
        format!("{}:{}:{}", self.ip_version, self.initial_ttl, self.tail())
    }

    /// p0f raw-signature style: TTL written as `observed+distance`.
    pub fn p0f_raw(&self) -> String {
        format!(
            "{}:{}+{}:{}",
            self.ip_version,
            self.ttl,
            self.initial_ttl.saturating_sub(self.ttl),
            self.tail()
        )
    }

    /// The normalised signature with the decimal window instead of `mss*N` / `mtu*N`.
    pub fn raw_window_signature(&self) -> String {
        format!(
            "{}:{}:{}",
            self.ip_version,
            self.initial_ttl,
            self.tail_with(&self.window.to_string())
        )
    }

    /// `mss*N` or `mtu*N` when the window is written as a multiple (p0f notation), if any.
    pub fn window_multiple(&self) -> Option<String> {
        match self.window_form {
            WindowForm::Value => None,
            _ => Some(self.window_text()),
        }
    }

    /// The link MTU inferred from the MSS (see [`inferred_mtu`]).
    pub fn inferred_mtu(&self) -> Option<u16> {
        inferred_mtu(self.mss, self.ip_version)
    }
}

/// Builds the signature of a parsed packet.
pub fn signature(p: &TcpPacket) -> TcpSignature {
    signature_with_peer_mss(p, None)
}

/// Builds the signature of a SYN-ACK knowing the MSS of the SYN it answers, which p0f also
/// tries as a window divisor.
pub fn signature_with_peer_mss(p: &TcpPacket, peer_syn_mss: Option<u16>) -> TcpSignature {
    let mut olayout = Vec::new();
    let mut mss = None;
    let mut ws = None;
    let mut ts1_zero = false;
    let mut tsval_nonzero = false;
    let mut ts2_nonzero = false;
    let mut eol_nonzero = false;
    for o in &p.options {
        olayout.push(match o {
            TcpOption::Eol {
                padding,
                nonzero_padding,
            } => {
                eol_nonzero |= *nonzero_padding;
                format!("eol+{padding}")
            }
            TcpOption::Nop => "nop".into(),
            TcpOption::Mss { value } => {
                mss.get_or_insert(*value);
                "mss".into()
            }
            TcpOption::WindowScale { shift } => {
                ws.get_or_insert(*shift);
                "ws".into()
            }
            TcpOption::SackPermitted => "sok".into(),
            TcpOption::Sack { .. } => "sack".into(),
            TcpOption::Timestamp { tsval, tsecr } => {
                ts1_zero |= *tsval == 0;
                tsval_nonzero |= *tsval != 0;
                ts2_nonzero |= *tsecr != 0;
                "ts".into()
            }
            TcpOption::Other { kind, .. } => format!("?{kind}"),
        });
    }
    let f = p.flags;
    let mut quirks: Vec<&'static str> = Vec::new();
    let mut q = |cond: bool, name: &'static str| {
        if cond {
            quirks.push(name);
        }
    };
    let v4 = p.ip_version == 4;
    q(v4 && p.df, "df");
    q(v4 && p.df && p.ip_id != 0, "id+");
    q(v4 && !p.df && p.ip_id == 0, "id-");
    q(
        p.tos & 0x03 != 0 || f & (flags::ECE | flags::CWR | flags::NS) != 0,
        "ecn",
    );
    q(v4 && p.ip_reserved_bit, "0+");
    q(!v4 && p.flow_label != 0, "flow");
    q(p.seq == 0, "seq-");
    q(
        f & flags::ACK == 0 && p.ack != 0 && f & flags::RST == 0,
        "ack+",
    );
    q(f & flags::ACK != 0 && p.ack == 0, "ack-");
    q(f & flags::URG == 0 && p.urgent_ptr != 0, "uptr+");
    q(f & flags::URG != 0, "urgf+");
    q(f & flags::PSH != 0, "pushf+");
    q(ts1_zero, "ts1-");
    q(ts2_nonzero && f & flags::ACK == 0, "ts2+");
    q(eol_nonzero, "opt+");
    q(ws.is_some_and(|w| w > 14), "exws");
    q(p.options_malformed, "bad");
    let ip_hdr = if v4 {
        20usize.saturating_add(p.ip_options_len)
    } else {
        40
    };
    let header_len = u32::try_from(
        ip_hdr
            .saturating_add(20)
            .saturating_add(p.options_raw.len()),
    )
    .unwrap_or(u32::MAX);
    let syn_ack = f & flags::SYN != 0 && f & flags::ACK != 0;
    let window_form = window_form(
        p.window,
        mss.unwrap_or(0),
        tsval_nonzero,
        !v4,
        header_len,
        peer_syn_mss.filter(|_| syn_ack),
    );
    TcpSignature {
        window_form,
        header_len,
        ip_version: p.ip_version,
        ttl: p.ttl,
        initial_ttl: initial_ttl(p.ttl),
        ip_options_len: p.ip_options_len,
        mss,
        window: p.window,
        window_scale: ws,
        olayout,
        quirks: quirks.into_iter().map(str::to_owned).collect(),
        payload: p.payload_len > 0,
        syn_ack,
    }
}

/// TCP fingerprint of a server's SYN-ACK, for comparing a reference system with a decoy.
/// `syn` is the SYN it answers, when captured: p0f also writes the window as a multiple of
/// that SYN's MSS. Compare two hosts with the same probe SYN, since a SYN-ACK echoes the
/// options offered. Fails if `syn_ack` is not a SYN-ACK or `syn` is not a SYN.
///
/// Value and details are those of [`tcp_fingerprint`].
pub fn syn_ack_fingerprint(
    syn_ack: &[u8],
    syn: Option<&[u8]>,
) -> Result<Fingerprint, FingerprintError> {
    let p = parse_packet(syn_ack)?;
    if p.flags & (flags::SYN | flags::ACK) != flags::SYN | flags::ACK {
        return Err(FingerprintError::NotFound("SYN-ACK"));
    }
    let peer_mss = match syn {
        Some(bytes) => {
            let syn = parse_packet(bytes)?;
            if syn.flags & (flags::SYN | flags::ACK) != flags::SYN {
                return Err(FingerprintError::NotFound("SYN"));
            }
            syn.options.iter().find_map(|o| match o {
                TcpOption::Mss { value } => Some(*value),
                _ => None,
            })
        }
        None => None,
    };
    Ok(fingerprint_of(&p, &signature_with_peer_mss(&p, peer_mss)))
}

/// TCP SYN or SYN-ACK fingerprint of a raw packet. Fails if the packet is neither.
/// Kind is [`FingerprintKind::TcpSyn`] or [`FingerprintKind::TcpSynAck`]; value is the
/// normalised signature, `raw_string` the p0f raw form. Details: `observed_ttl`,
/// `window_multiple`, `raw_window` (the signature with the decimal window), `inferred_mtu`,
/// `ipv6_ext_headers`, `src`, `dst`, `dst_port`.
pub fn tcp_fingerprint(packet: &[u8]) -> Result<Fingerprint, FingerprintError> {
    let p = parse_packet(packet)?;
    if p.flags & flags::SYN == 0 {
        return Err(FingerprintError::NotFound("SYN flag"));
    }
    Ok(fingerprint_of(&p, &signature(&p)))
}

fn fingerprint_of(p: &TcpPacket, s: &TcpSignature) -> Fingerprint {
    let kind = if s.syn_ack {
        FingerprintKind::TcpSynAck
    } else {
        FingerprintKind::TcpSyn
    };
    Fingerprint::new(kind, s.signature(), Some(s.p0f_raw()))
        .with_detail("observed_ttl", s.ttl)
        .with_detail("window_multiple", s.window_multiple())
        .with_detail("raw_window", s.raw_window_signature())
        .with_detail("inferred_mtu", s.inferred_mtu())
        .with_detail("ipv6_ext_headers", p.ipv6_ext_headers.clone())
        .with_detail("src", p.src.to_string())
        .with_detail("dst", p.dst.to_string())
        .with_detail("dst_port", p.dst_port)
}

/// JA4T / JA4TS — part of JA4+, FoxIO License 1.1, feature `ja4plus`.
///
/// `window_options_mss_wscale`: raw window, option kinds in order joined by `-` (`00` if
/// none; EOL appears once), MSS (`%02d`), window scale (`00` when 0, else decimal).
/// Implemented from FoxIO's Wireshark plugin (`ja4t()`), without the retransmission-timing
/// suffix JA4TS adds when several SYN-ACKs are seen.
#[cfg(feature = "ja4plus")]
pub fn ja4t(p: &TcpPacket) -> String {
    let kinds: Vec<String> = p
        .options
        .iter()
        .map(|o| match o {
            TcpOption::Eol { .. } => "0".to_owned(),
            TcpOption::Nop => "1".into(),
            TcpOption::Mss { .. } => "2".into(),
            TcpOption::WindowScale { .. } => "3".into(),
            TcpOption::SackPermitted => "4".into(),
            TcpOption::Sack { .. } => "5".into(),
            TcpOption::Timestamp { .. } => "8".into(),
            TcpOption::Other { kind, .. } => kind.to_string(),
        })
        .collect();
    let opts = if kinds.is_empty() {
        "00".to_owned()
    } else {
        kinds.join("-")
    };
    let mss = p.options.iter().find_map(|o| match o {
        TcpOption::Mss { value } => Some(*value),
        _ => None,
    });
    let ws = p.options.iter().find_map(|o| match o {
        TcpOption::WindowScale { shift } => Some(*shift),
        _ => None,
    });
    let ws = match ws.unwrap_or(0) {
        0 => "00".to_owned(),
        n => n.to_string(),
    };
    format!("{}_{}_{:02}_{}", p.window, opts, mss.unwrap_or(0), ws)
}

/// JA4T (SYN) or JA4TS (SYN-ACK) fingerprint of a raw packet (feature `ja4plus`).
#[cfg(feature = "ja4plus")]
pub fn ja4t_fingerprint(packet: &[u8]) -> Result<Fingerprint, FingerprintError> {
    let p = parse_packet(packet)?;
    if p.flags & flags::SYN == 0 {
        return Err(FingerprintError::NotFound("SYN flag"));
    }
    let kind = if p.flags & flags::ACK != 0 {
        FingerprintKind::Ja4ts
    } else {
        FingerprintKind::Ja4t
    };
    Ok(Fingerprint::new(kind, ja4t(&p), None))
}

/// Builds a raw IPv4 + TCP packet (zero checksums). For tests and lab tooling.
#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp(
    ttl: u8,
    df: bool,
    ip_id: u16,
    flags_bits: u16,
    seq: u32,
    ack: u32,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let opt_len = options.len().div_ceil(4) * 4;
    let tcp_len = 20 + opt_len;
    let total = 20 + tcp_len + payload.len();
    let mut v = Vec::with_capacity(total);
    v.push(0x45);
    v.push(0);
    v.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    v.extend_from_slice(&ip_id.to_be_bytes());
    v.extend_from_slice(&(if df { 0x4000u16 } else { 0 }).to_be_bytes());
    v.push(ttl);
    v.push(6);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&[192, 0, 2, 1]);
    v.extend_from_slice(&[198, 51, 100, 2]);
    v.extend_from_slice(&40000u16.to_be_bytes());
    v.extend_from_slice(&443u16.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&ack.to_be_bytes());
    let off = u16::try_from(tcp_len / 4).unwrap_or(15) << 12;
    v.extend_from_slice(&(off | (flags_bits & 0x01ff)).to_be_bytes());
    v.extend_from_slice(&window.to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(options);
    v.resize(20 + 20 + opt_len, 0);
    v.extend_from_slice(payload);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_ttl_buckets() {
        assert_eq!(initial_ttl(1), 32);
        assert_eq!(initial_ttl(57), 64);
        assert_eq!(initial_ttl(64), 64);
        assert_eq!(initial_ttl(113), 128);
        assert_eq!(initial_ttl(200), 255);
    }

    #[test]
    fn hand_derived_linux_like_syn() {
        // MSS 1460, SACK permitted, timestamps (tsval 1, tsecr 0), NOP, window scale 7:
        // the option layout of a typical Linux SYN. Expected string derived by hand.
        let opts = [
            2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
        ];
        let pkt = build_ipv4_tcp(64, true, 0x1234, flags::SYN, 1000, 0, 64240, &opts, &[]);
        let p = parse_packet(&pkt).expect("parse");
        let s = signature(&p);
        assert_eq!(
            s.signature(),
            "4:64:0:1460:mss*44,7:mss,sok,ts,nop,ws:df,id+:0"
        );
        assert_eq!(
            s.p0f_raw(),
            "4:64+0:0:1460:mss*44,7:mss,sok,ts,nop,ws:df,id+:0"
        );
        assert_eq!(
            s.raw_window_signature(),
            "4:64:0:1460:64240,7:mss,sok,ts,nop,ws:df,id+:0"
        );
        assert_eq!(s.window_multiple(), Some("mss*44".to_owned()));
    }

    #[test]
    fn a_syn_ack_window_that_is_a_multiple_of_the_clients_mss() {
        // The window is 20 times the MSS of the SYN (1337) and of nothing else.
        let window = 20 * 1337;
        let syn_opts = [2, 4, 0x05, 0x39];
        let syn = build_ipv4_tcp(64, true, 1, flags::SYN, 1000, 0, 64240, &syn_opts, &[]);
        let own_mss = [2, 4, 0x05, 0xb4];
        let syn_ack = build_ipv4_tcp(
            64,
            true,
            0,
            flags::SYN | flags::ACK,
            5000,
            1001,
            window,
            &own_mss,
            &[],
        );
        let with = syn_ack_fingerprint(&syn_ack, Some(&syn)).expect("SYN-ACK");
        assert_eq!(
            with.raw_string.as_deref(),
            Some("4:64+0:0:1460:mss*20,0:mss:df:0")
        );
        let without = syn_ack_fingerprint(&syn_ack, None).expect("SYN-ACK");
        assert_eq!(
            without.raw_string.as_deref(),
            Some("4:64+0:0:1460:26740,0:mss:df:0")
        );
    }
}
