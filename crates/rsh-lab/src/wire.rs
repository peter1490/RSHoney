//! Segmenters for binary wire protocols, so that analysis and diff name what differs instead
//! of a window offset: TLS (records, handshake messages and their fields: version, random,
//! session id, cipher suite, each extension in order, each certificate), SSH (identification
//! line, binary packets up to `NEWKEYS`, the `KEXINIT` name-lists, the key-exchange reply) and
//! HTTP/2 (frames, each setting in order, each HPACK field representation of a header block
//! in order).
//!
//! A message is one record, packet or frame: its `status` unit is the record, packet or frame
//! header; its fields are named units in `headers` (the header-order model then covers field
//! order: extension order, setting order, header-block order); opaque payloads (encrypted
//! records and packets, DATA payloads, padding) are `body` units. Nothing here is a product
//! fact: the layouts are those of the protocol specifications (RFC 8446 and 5246, RFC 4253,
//! RFC 9113 and 7541).

use std::ops::Range;

use crate::segment::{Framing, Message, Protocol, Unit, UnitMeta, generic_body_units};

/// Most messages (records, packets, frames) read from one response; the rest is one opaque
/// message.
pub const MAX_MESSAGES: usize = 512;
/// Most named fields in one message; the rest is one field.
pub const MAX_FIELDS: usize = 1024;
/// Largest TLS record payload accepted as such (2^14 + 2048, RFC 5246 §6.2.3).
const TLS_MAX_RECORD: usize = 18_432;
/// Largest SSH packet accepted as such (RFC 4253 §6.1 requires 35000).
const SSH_MAX_PACKET: usize = 35_000;
/// Longest SSH identification line read (RFC 4253 §4.2: 255 with CR LF; some servers send
/// longer ones).
const SSH_MAX_IDENT: usize = 8192;
/// Largest first HTTP/2 frame accepted as such (the initial SETTINGS_MAX_FRAME_SIZE).
const H2_MAX_FIRST_FRAME: usize = 16_384;
/// Longest literal name shown in a field label.
const MAX_LABEL: usize = 48;

/// The wire protocol `data` starts with, if any.
pub fn detect(data: &[u8]) -> Option<Protocol> {
    if tls_record(data, 0).is_some() {
        return Some(Protocol::Tls);
    }
    if data.starts_with(b"SSH-") {
        return Some(Protocol::Ssh);
    }
    if h2_first_frame(data) {
        return Some(Protocol::H2);
    }
    None
}

/// Segments `data`, which [`detect`] found to be `proto`.
pub fn segment(data: &[u8], proto: Protocol) -> Vec<Message> {
    match proto {
        Protocol::Tls => tls(data),
        Protocol::Ssh => ssh(data),
        Protocol::H2 => h2(data),
        _ => Vec::new(),
    }
}

fn u8_at(d: &[u8], p: usize) -> Option<usize> {
    d.get(p).map(|&b| usize::from(b))
}

fn u16_at(d: &[u8], p: usize) -> Option<usize> {
    let b = d.get(p..p.checked_add(2)?)?;
    Some(usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?])))
}

fn u24_at(d: &[u8], p: usize) -> Option<usize> {
    let b = d.get(p..p.checked_add(3)?)?;
    Some(
        (usize::from(*b.first()?) << 16) | (usize::from(*b.get(1)?) << 8) | usize::from(*b.get(2)?),
    )
}

fn u32_at(d: &[u8], p: usize) -> Option<usize> {
    let b = d.get(p..p.checked_add(4)?)?;
    let v = u32::from_be_bytes([*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?]);
    usize::try_from(v).ok()
}

fn unit(range: Range<usize>) -> Unit {
    Unit {
        range,
        meta: UnitMeta::None,
    }
}

fn message(status: Option<Range<usize>>, framing: Framing) -> Message {
    Message {
        status: status.map(unit),
        headers: Vec::new(),
        eoh: None,
        body: Vec::new(),
        framing,
    }
}

/// The rest of `data` from `p`, unparsed.
fn opaque(data: &[u8], p: usize) -> Message {
    let mut m = message(None, Framing::None);
    if p < data.len() {
        m.body.push(unit(p..data.len()));
    }
    m
}

/// Named fields of one message, read in order within `pos..end`. Once a field does not fit,
/// the rest of the range is one field named `<prefix>.rest` and later reads do nothing.
struct Fields<'a, 'm> {
    data: &'a [u8],
    pos: usize,
    end: usize,
    out: &'m mut Vec<(Vec<u8>, Unit)>,
    ok: bool,
}

impl<'a, 'm> Fields<'a, 'm> {
    fn new(data: &'a [u8], r: Range<usize>, out: &'m mut Vec<(Vec<u8>, Unit)>) -> Self {
        let end = r.end.min(data.len());
        Self {
            data,
            pos: r.start.min(end),
            end,
            out,
            ok: true,
        }
    }

    fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    fn push(&mut self, name: &str, r: Range<usize>) {
        if self.out.len() + 1 >= MAX_FIELDS && r.end < self.end {
            self.out
                .push((b"fields.rest".to_vec(), unit(r.start..self.end)));
            self.pos = self.end;
            self.ok = false;
            return;
        }
        self.out.push((name.as_bytes().to_vec(), unit(r)));
    }

    /// The rest of the range as one field (nothing when empty).
    fn rest(&mut self, name: &str) {
        if self.pos < self.end {
            let r = self.pos..self.end;
            self.push(name, r);
        }
        self.pos = self.end;
        self.ok = false;
    }

    /// A field of `n` bytes.
    fn take(&mut self, name: &str, n: usize) -> Option<Range<usize>> {
        if !self.ok {
            return None;
        }
        match self.pos.checked_add(n) {
            Some(e) if e <= self.end => {
                let r = self.pos..e;
                self.push(name, r.clone());
                self.pos = e;
                Some(r)
            }
            _ => {
                self.rest(&format!("{}.rest", name.split('.').next().unwrap_or(name)));
                None
            }
        }
    }

    /// A field made of a `len_bytes`-byte length and that many bytes.
    fn vec(&mut self, name: &str, len_bytes: usize) -> Option<Range<usize>> {
        if !self.ok {
            return None;
        }
        let n = match len_bytes {
            1 => u8_at(self.data, self.pos),
            2 => u16_at(self.data, self.pos),
            3 => u24_at(self.data, self.pos),
            _ => u32_at(self.data, self.pos),
        };
        match n.and_then(|n| n.checked_add(len_bytes)) {
            Some(total) => self.take(name, total),
            None => {
                self.rest(&format!("{}.rest", name.split('.').next().unwrap_or(name)));
                None
            }
        }
    }
}

// ---- TLS -----------------------------------------------------------------------------------

/// Content type and payload length of a plausible TLS record at `p`.
fn tls_record(d: &[u8], p: usize) -> Option<(u8, usize)> {
    let ct = *d.get(p)?;
    let major = *d.get(p.checked_add(1)?)?;
    let minor = *d.get(p.checked_add(2)?)?;
    let len = u16_at(d, p.checked_add(3)?)?;
    ((0x14..=0x18).contains(&ct) && major == 3 && minor <= 4 && len <= TLS_MAX_RECORD)
        .then_some((ct, len))
}

fn handshake_name(t: u8) -> String {
    match t {
        0 => "hello_request".into(),
        1 => "client_hello".into(),
        2 => "server_hello".into(),
        4 => "new_session_ticket".into(),
        5 => "end_of_early_data".into(),
        8 => "encrypted_extensions".into(),
        11 => "certificate".into(),
        12 => "server_key_exchange".into(),
        13 => "certificate_request".into(),
        14 => "server_hello_done".into(),
        15 => "certificate_verify".into(),
        16 => "client_key_exchange".into(),
        20 => "finished".into(),
        22 => "certificate_status".into(),
        24 => "key_update".into(),
        _ => format!("handshake{t}"),
    }
}

fn tls_handshake_fields(f: &mut Fields<'_, '_>, t: u8, name: &str) {
    let n = |s: &str| format!("{name}.{s}");
    match t {
        2 => server_hello_fields(f, name),
        11 => {
            f.take(&n("list_length"), 3);
            while f.ok && f.remaining() >= 3 {
                f.vec(&n("cert"), 3);
            }
            f.rest(&n("rest"));
        }
        12 => {
            if u8_at(f.data, f.pos) == Some(3) {
                f.take(&n("curve"), 3);
                f.vec(&n("public"), 1);
                if f.ok && f.remaining() >= 4 {
                    f.take(&n("signature_algorithm"), 2);
                    f.vec(&n("signature"), 2);
                }
            }
            f.rest(&n("params"));
        }
        4 => {
            f.take(&n("lifetime"), 4);
            f.vec(&n("ticket"), 2);
            f.rest(&n("rest"));
        }
        _ => f.rest(&n("body")),
    }
}

impl Fields<'_, '_> {
    /// An extension: `type(2) length(2) data`.
    fn ext(&mut self, name: &str) -> Option<Range<usize>> {
        let len = u16_at(self.data, self.pos.checked_add(2)?)?;
        self.take(name, len.checked_add(4)?)
    }
}

fn tls(data: &[u8]) -> Vec<Message> {
    let mut out = Vec::new();
    let mut p = 0usize;
    let mut encrypted = false;
    while p < data.len() {
        if out.len() >= MAX_MESSAGES {
            out.push(opaque(data, p));
            break;
        }
        let Some((ct, len)) = tls_record(data, p) else {
            out.push(opaque(data, p));
            break;
        };
        let start = p.saturating_add(5);
        let want = start.saturating_add(len);
        let end = want.min(data.len());
        let mut m = message(
            Some(p..start),
            if want <= data.len() {
                Framing::ContentLength
            } else {
                Framing::Incomplete
            },
        );
        match ct {
            22 if !encrypted => {
                let mut f = Fields::new(data, start..end, &mut m.headers);
                while f.ok && f.remaining() > 0 {
                    if f.remaining() < 4 {
                        f.rest("handshake.fragment");
                        break;
                    }
                    let t = f.data.get(f.pos).copied().unwrap_or(0);
                    let hlen = u24_at(f.data, f.pos.saturating_add(1)).unwrap_or(0);
                    let name = handshake_name(t);
                    let body_end = f.pos.saturating_add(4).saturating_add(hlen);
                    if body_end > f.end {
                        f.rest("handshake.fragment");
                        break;
                    }
                    f.take(&format!("{name}.header"), 4);
                    let mut inner = Fields {
                        data: f.data,
                        pos: f.pos,
                        end: body_end,
                        out: &mut *f.out,
                        ok: true,
                    };
                    tls_handshake_fields(&mut inner, t, &name);
                    f.pos = body_end;
                }
            }
            21 if !encrypted && len == 2 => {
                let mut f = Fields::new(data, start..end, &mut m.headers);
                f.take("alert.level", 1);
                f.take("alert.description", 1);
            }
            20 => {
                let mut f = Fields::new(data, start..end, &mut m.headers);
                f.rest("change_cipher_spec.body");
                encrypted = true;
            }
            _ => {
                if start < end {
                    m.body.push(unit(start..end));
                }
            }
        }
        out.push(m);
        if want > data.len() {
            break;
        }
        p = want;
    }
    out
}

/// ServerHello (RFC 8446 §4.1.3, RFC 5246 §7.4.1.3): each extension is one field, in order.
fn server_hello_fields(f: &mut Fields<'_, '_>, name: &str) {
    let n = |s: &str| format!("{name}.{s}");
    f.take(&n("version"), 2);
    f.take(&n("random"), 32);
    f.vec(&n("session_id"), 1);
    f.take(&n("cipher_suite"), 2);
    f.take(&n("compression"), 1);
    if f.ok && f.remaining() >= 2 {
        f.take(&n("extensions_length"), 2);
        while f.ok && f.remaining() >= 4 {
            let ty = u16_at(f.data, f.pos).unwrap_or(0);
            if f.ext(&format!("{name}.ext.{ty:04x}")).is_none() {
                break;
            }
        }
    }
    f.rest(&n("rest"));
}

// ---- SSH -----------------------------------------------------------------------------------

fn ssh_name(t: u8) -> String {
    match t {
        1 => "disconnect".into(),
        2 => "ignore".into(),
        3 => "unimplemented".into(),
        4 => "debug".into(),
        5 => "service_request".into(),
        6 => "service_accept".into(),
        7 => "ext_info".into(),
        20 => "kexinit".into(),
        21 => "newkeys".into(),
        30 => "kex_init".into(),
        31 => "kex_reply".into(),
        _ => format!("msg{t}"),
    }
}

const KEXINIT_LISTS: [&str; 10] = [
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server",
    "compression_algorithms_server_to_client",
    "languages_client_to_server",
    "languages_server_to_client",
];

fn ssh(data: &[u8]) -> Vec<Message> {
    let mut out = Vec::new();
    let limit = data.len().min(SSH_MAX_IDENT);
    let Some(lf) = data
        .get(..limit)
        .and_then(|d| d.iter().position(|&b| b == b'\n'))
    else {
        let mut m = message(Some(0..limit), Framing::Incomplete);
        if limit < data.len() {
            m.body.push(unit(limit..data.len()));
        }
        out.push(m);
        return out;
    };
    let mut p = lf.saturating_add(1);
    out.push(message(Some(0..p), Framing::NoBody));
    while p < data.len() {
        if out.len() >= MAX_MESSAGES {
            out.push(opaque(data, p));
            break;
        }
        let plen = u32_at(data, p);
        let pad = u8_at(data, p.saturating_add(4));
        let (Some(plen), Some(pad)) = (plen, pad) else {
            out.push(opaque(data, p));
            break;
        };
        // Not a plaintext packet (encrypted, or not SSH): the rest is opaque.
        if !(6..=SSH_MAX_PACKET).contains(&plen) || pad >= plen {
            out.push(opaque(data, p));
            break;
        }
        let end = p.saturating_add(4).saturating_add(plen);
        if end > data.len() {
            let mut m = message(Some(p..p.saturating_add(5)), Framing::Incomplete);
            m.body.push(unit(p.saturating_add(5)..data.len()));
            out.push(m);
            break;
        }
        let payload = p.saturating_add(5)..end.saturating_sub(pad);
        let mut m = message(Some(p..p.saturating_add(5)), Framing::ContentLength);
        let t = data.get(payload.start).copied().unwrap_or(0);
        let name = ssh_name(t);
        {
            let mut f = Fields::new(data, payload.clone(), &mut m.headers);
            let n = |s: &str| format!("{name}.{s}");
            f.take(&n("type"), 1);
            match t {
                20 => {
                    f.take(&n("cookie"), 16);
                    for l in KEXINIT_LISTS {
                        f.vec(&n(l), 4);
                    }
                    f.take(&n("first_kex_packet_follows"), 1);
                    f.take(&n("reserved"), 4);
                }
                31 => {
                    f.vec(&n("host_key"), 4);
                    f.vec(&n("server_public"), 4);
                    f.vec(&n("signature"), 4);
                }
                1 => {
                    f.take(&n("reason"), 4);
                    f.vec(&n("description"), 4);
                    f.vec(&n("language"), 4);
                }
                _ => {}
            }
            f.rest(&n("payload"));
        }
        if payload.end < end {
            m.body.push(unit(payload.end..end));
        }
        out.push(m);
        p = end;
        // After NEWKEYS the packets are encrypted: their boundaries cannot be read.
        if t == 21 {
            if p < data.len() {
                out.push(opaque(data, p));
            }
            break;
        }
    }
    out
}

// ---- HTTP/2 --------------------------------------------------------------------------------

/// A server's first frame: SETTINGS (or GOAWAY) on stream 0.
fn h2_first_frame(d: &[u8]) -> bool {
    let (Some(len), Some(&ty), Some(&flags), Some(stream)) =
        (u24_at(d, 0), d.get(3), d.get(4), u32_at(d, 5))
    else {
        return false;
    };
    if stream & 0x7fff_ffff != 0 || len > H2_MAX_FIRST_FRAME {
        return false;
    }
    match ty {
        4 => len % 6 == 0 && flags & !1 == 0 && (flags == 0 || len == 0),
        7 => len >= 8,
        _ => false,
    }
}

fn h2_name(t: u8) -> String {
    match t {
        0 => "data".into(),
        1 => "headers".into(),
        2 => "priority".into(),
        3 => "rst_stream".into(),
        4 => "settings".into(),
        5 => "push_promise".into(),
        6 => "ping".into(),
        7 => "goaway".into(),
        8 => "window_update".into(),
        9 => "continuation".into(),
        _ => format!("frame{t}"),
    }
}

/// An HPACK integer with an `n`-bit prefix at `p` (RFC 7541 §5.1): value and the offset after.
fn hpack_int(d: &[u8], p: usize, n: u32, end: usize) -> Option<(u64, usize)> {
    if p >= end {
        return None;
    }
    let max = (1u64 << n) - 1;
    let first = u64::from(*d.get(p)?) & max;
    if first < max {
        return Some((first, p.checked_add(1)?));
    }
    let mut v = first;
    let mut shift = 0u32;
    let mut q = p.checked_add(1)?;
    loop {
        if q >= end || shift > 28 {
            return None;
        }
        let b = *d.get(q)?;
        v = v.checked_add(u64::from(b & 0x7f).checked_shl(shift)?)?;
        q = q.checked_add(1)?;
        if b & 0x80 == 0 {
            return Some((v, q));
        }
        shift += 7;
    }
}

/// An HPACK string literal at `p`: Huffman flag, byte range of the octets, offset after.
fn hpack_str(d: &[u8], p: usize, end: usize) -> Option<(bool, Range<usize>, usize)> {
    let h = d.get(p)? & 0x80 != 0;
    let (len, q) = hpack_int(d, p, 7, end)?;
    let e = q.checked_add(usize::try_from(len).ok()?)?;
    (e <= end).then_some((h, q..e, e))
}

/// Label of a literal name: its text, or the hex of its Huffman code.
fn literal_label(d: &[u8], h: bool, r: &Range<usize>) -> String {
    let b = d.get(r.clone()).unwrap_or(&[]);
    if !h
        && b.iter()
            .all(|&c| c.is_ascii_graphic() && c != b'.' && c != b'/')
    {
        let mut s = String::from_utf8_lossy(b).to_ascii_lowercase();
        s.truncate(MAX_LABEL);
        s
    } else {
        let mut s = String::from("h");
        for c in b.iter().take(MAX_LABEL / 2) {
            s.push_str(&format!("{c:02x}"));
        }
        s
    }
}

/// HPACK field representations of a header block fragment (RFC 7541 §6), one field each,
/// labelled by representation and index (or literal name).
fn hpack_fields(f: &mut Fields<'_, '_>) {
    while f.ok && f.remaining() > 0 {
        let d = f.data;
        let p = f.pos;
        let end = f.end;
        let b = d.get(p).copied().unwrap_or(0);
        let (kind, prefix) = if b & 0x80 != 0 {
            ("indexed", 7)
        } else if b & 0x40 != 0 {
            ("incremental", 6)
        } else if b & 0x20 != 0 {
            ("table-size", 5)
        } else if b & 0x10 != 0 {
            ("never", 4)
        } else {
            ("plain", 4)
        };
        let Some((idx, after)) = hpack_int(d, p, prefix, end) else {
            f.rest("hpack.fragment");
            return;
        };
        let parsed = match kind {
            "indexed" | "table-size" => Some((format!("hpack.{kind}-{idx}"), after)),
            _ if idx == 0 => hpack_str(d, after, end).and_then(|(h, name, q)| {
                let (_, _, e) = hpack_str(d, q, end)?;
                Some((format!("hpack.{kind}.{}", literal_label(d, h, &name)), e))
            }),
            _ => hpack_str(d, after, end).map(|(_, _, e)| (format!("hpack.{kind}-{idx}"), e)),
        };
        match parsed {
            Some((label, e)) => {
                f.take(&label, e.saturating_sub(p));
            }
            None => {
                f.rest("hpack.fragment");
                return;
            }
        }
    }
}

fn h2(data: &[u8]) -> Vec<Message> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        if out.len() >= MAX_MESSAGES {
            out.push(opaque(data, p));
            break;
        }
        let (Some(len), Some(&ty), Some(&flags)) = (
            u24_at(data, p),
            data.get(p.saturating_add(3)),
            data.get(p.saturating_add(4)),
        ) else {
            out.push(opaque(data, p));
            break;
        };
        if p.saturating_add(9) > data.len() {
            out.push(opaque(data, p));
            break;
        }
        let start = p.saturating_add(9);
        let want = start.saturating_add(len);
        let end = want.min(data.len());
        let mut m = message(
            Some(p..start),
            if want <= data.len() {
                Framing::ContentLength
            } else {
                Framing::Incomplete
            },
        );
        let name = h2_name(ty);
        let padded = flags & 0x8 != 0 && matches!(ty, 0 | 1 | 5);
        let pad = if padded {
            u8_at(data, start).unwrap_or(0)
        } else {
            0
        };
        // Padding that does not fit: the frame is malformed, its payload one field.
        let pad_ok = !padded || pad.saturating_add(1) <= len;
        {
            let fields_end = if padded && pad_ok {
                end.min(want.saturating_sub(pad))
            } else {
                end
            };
            let mut f = Fields::new(data, start..fields_end, &mut m.headers);
            let n = |s: &str| format!("{name}.{s}");
            if !pad_ok {
                f.rest(&n("payload"));
            } else {
                if padded {
                    f.take(&n("pad_length"), 1);
                }
                match ty {
                    // The payload is body units (below).
                    0 => f.pos = f.end,
                    1 => {
                        if flags & 0x20 != 0 {
                            f.take(&n("priority"), 5);
                        }
                        hpack_fields(&mut f);
                    }
                    9 => hpack_fields(&mut f),
                    5 => {
                        f.take(&n("promised_stream"), 4);
                        hpack_fields(&mut f);
                    }
                    4 => {
                        while f.ok && f.remaining() >= 6 {
                            let id = u16_at(data, f.pos).unwrap_or(0);
                            f.take(&format!("settings.{id:04x}"), 6);
                        }
                        f.rest(&n("rest"));
                    }
                    8 => {
                        f.take(&n("increment"), 4);
                        f.rest(&n("rest"));
                    }
                    7 => {
                        f.take(&n("last_stream"), 4);
                        f.take(&n("error"), 4);
                        f.rest(&n("debug"));
                    }
                    3 => {
                        f.take(&n("error"), 4);
                        f.rest(&n("rest"));
                    }
                    6 => {
                        f.take(&n("data"), 8);
                        f.rest(&n("rest"));
                    }
                    2 => f.rest(&n("body")),
                    _ => f.rest(&n("payload")),
                }
            }
        }
        // DATA payload (lines for text) and padding are body units.
        if ty == 0 && pad_ok {
            let payload_start = start.saturating_add(usize::from(padded));
            let payload_end = if padded {
                end.min(want.saturating_sub(pad))
            } else {
                end
            };
            if payload_start < payload_end {
                m.body
                    .extend(generic_body_units(data, payload_start..payload_end));
            }
        }
        if padded && pad_ok {
            let pad_start = want.saturating_sub(pad).min(end);
            if pad_start < end {
                m.body.push(unit(pad_start..end));
            }
        }
        out.push(m);
        if want > data.len() {
            break;
        }
        p = want;
    }
    out
}
