//! Bounded DNS message parsing and building (RFC 1035, RFC 6891 for EDNS).
//!
//! The parser never panics and never allocates more than a few hundred bytes per name:
//! names are capped at 255 wire octets, compression pointers must point strictly backwards
//! and are followed at most [`MAX_POINTER_JUMPS`] times, and at most [`MAX_RECORDS`] resource
//! records are examined.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Maximum length of a name in wire format, root label included.
pub const MAX_NAME_WIRE: usize = 255;
/// Maximum compression pointers followed while reading one name.
pub const MAX_POINTER_JUMPS: usize = 32;
/// Maximum questions decoded from one message.
pub const MAX_QUESTIONS: usize = 4;
/// Maximum answer, authority and additional records examined (to find EDNS OPT).
pub const MAX_RECORDS: usize = 64;

/// Record type numbers used by the sinkhole.
pub mod rtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const OPT: u16 = 41;
    pub const IXFR: u16 = 251;
    pub const AXFR: u16 = 252;
    pub const ANY: u16 = 255;
}

/// Class numbers.
pub mod class {
    pub const IN: u16 = 1;
    pub const ANY: u16 = 255;
}

/// Response codes.
pub mod rcode {
    pub const NOERROR: u16 = 0;
    pub const FORMERR: u16 = 1;
    pub const SERVFAIL: u16 = 2;
    pub const NXDOMAIN: u16 = 3;
    pub const NOTIMP: u16 = 4;
    pub const REFUSED: u16 = 5;
    pub const BADVERS: u16 = 16;
}

/// Mnemonic of a response code.
pub fn rcode_name(code: u16) -> String {
    match code {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        16 => "BADVERS".into(),
        n => format!("RCODE{n}"),
    }
}

/// Mnemonic of a record type.
pub fn type_name(t: u16) -> String {
    let s = match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        n => return format!("TYPE{n}"),
    };
    s.to_owned()
}

/// Why a message could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("message truncated")]
    Truncated,
    #[error("name longer than 255 octets")]
    NameTooLong,
    #[error("label longer than 63 octets")]
    LabelTooLong,
    #[error("empty label")]
    EmptyLabel,
    #[error("reserved or extended label type")]
    BadLabelType,
    #[error("compression pointer does not point backwards")]
    ForwardPointer,
    #[error("too many compression pointers")]
    TooManyPointers,
    #[error("invalid character in name")]
    BadCharacter,
    #[error("message too large")]
    TooLarge,
}

/// A domain name as a sequence of raw labels (case and bytes preserved).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The root name.
    pub fn root() -> Self {
        Self::default()
    }

    /// The labels, most specific first.
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Whether this is the root name.
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Length in wire format (uncompressed).
    pub fn wire_len(&self) -> usize {
        self.labels
            .iter()
            .map(|l| l.len().saturating_add(1))
            .sum::<usize>()
            .saturating_add(1)
    }

    /// Presentation format without the trailing dot (`"."` for the root). Bytes that are not
    /// printable ASCII, and `.` or `\` inside a label, are escaped as in RFC 4343.
    pub fn to_presentation(&self) -> String {
        if self.labels.is_empty() {
            return ".".to_owned();
        }
        let mut out = String::with_capacity(self.wire_len());
        for (i, label) in self.labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            for &b in label {
                match b {
                    b'.' | b'\\' => {
                        out.push('\\');
                        out.push(char::from(b));
                    }
                    0x21..=0x7e => out.push(char::from(b)),
                    _ => {
                        let _ = write!(out, "\\{b:03}");
                    }
                }
            }
        }
        out
    }

    /// Lower-case presentation form, for matching against policy patterns.
    pub fn to_lowercase(&self) -> String {
        self.to_presentation().to_ascii_lowercase()
    }

    /// Parses a plain name (`mail.example.com`, trailing dot optional). Escapes are not
    /// supported; used for names generated from policy templates.
    pub fn parse(s: &str) -> Result<Self, WireError> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Ok(Self::root());
        }
        let mut labels = Vec::new();
        for part in s.split('.') {
            if part.is_empty() {
                return Err(WireError::EmptyLabel);
            }
            if part.len() > 63 {
                return Err(WireError::LabelTooLong);
            }
            if part.bytes().any(|b| b == b'\\' || !b.is_ascii_graphic()) {
                return Err(WireError::BadCharacter);
            }
            labels.push(part.as_bytes().to_vec());
        }
        let name = Self { labels };
        if name.wire_len() > MAX_NAME_WIRE {
            return Err(WireError::NameTooLong);
        }
        Ok(name)
    }

    /// Appends the uncompressed wire form.
    pub fn write(&self, out: &mut Vec<u8>) {
        for label in &self.labels {
            // Labels are at most 63 octets by construction.
            out.push(u8::try_from(label.len()).unwrap_or(63));
            out.extend_from_slice(label);
        }
        out.push(0);
    }

    /// The last `n` labels.
    pub fn suffix(&self, n: usize) -> Self {
        let skip = self.labels.len().saturating_sub(n);
        Self {
            labels: self.labels.iter().skip(skip).cloned().collect(),
        }
    }
}

/// Fixed header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    /// Query/response bit.
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// Operation code.
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }

    /// Recursion desired.
    pub fn rd(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    /// Checking disabled.
    pub fn cd(&self) -> bool {
        self.flags & 0x0010 != 0
    }
}

/// One question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

/// EDNS(0) parameters from an OPT record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload: u16,
    pub ext_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
}

/// A decoded message (only what the sinkhole needs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub edns: Option<Edns>,
}

fn u16_at(buf: &[u8], pos: usize) -> Result<u16, WireError> {
    let end = pos.checked_add(2).ok_or(WireError::Truncated)?;
    let b: [u8; 2] = buf
        .get(pos..end)
        .and_then(|b| b.try_into().ok())
        .ok_or(WireError::Truncated)?;
    Ok(u16::from_be_bytes(b))
}

fn u32_at(buf: &[u8], pos: usize) -> Result<u32, WireError> {
    let end = pos.checked_add(4).ok_or(WireError::Truncated)?;
    let b: [u8; 4] = buf
        .get(pos..end)
        .and_then(|b| b.try_into().ok())
        .ok_or(WireError::Truncated)?;
    Ok(u32::from_be_bytes(b))
}

/// Decodes the 12-byte header.
pub fn parse_header(buf: &[u8]) -> Result<Header, WireError> {
    Ok(Header {
        id: u16_at(buf, 0)?,
        flags: u16_at(buf, 2)?,
        qdcount: u16_at(buf, 4)?,
        ancount: u16_at(buf, 6)?,
        nscount: u16_at(buf, 8)?,
        arcount: u16_at(buf, 10)?,
    })
}

/// Reads a possibly compressed name starting at `start`. Returns the name and the position
/// just after it in the original stream.
pub fn read_name(buf: &[u8], start: usize) -> Result<(Name, usize), WireError> {
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut pos = start;
    let mut resume: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 1usize; // the root label
    loop {
        let len = *buf.get(pos).ok_or(WireError::Truncated)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    let next = match resume {
                        Some(r) => r,
                        None => pos.checked_add(1).ok_or(WireError::Truncated)?,
                    };
                    return Ok((Name { labels }, next));
                }
                let l = usize::from(len);
                wire_len = wire_len.saturating_add(l).saturating_add(1);
                if wire_len > MAX_NAME_WIRE {
                    return Err(WireError::NameTooLong);
                }
                let from = pos.checked_add(1).ok_or(WireError::Truncated)?;
                let to = from.checked_add(l).ok_or(WireError::Truncated)?;
                let label = buf.get(from..to).ok_or(WireError::Truncated)?;
                labels.push(label.to_vec());
                pos = to;
            }
            0xc0 => {
                let low = *buf
                    .get(pos.checked_add(1).ok_or(WireError::Truncated)?)
                    .ok_or(WireError::Truncated)?;
                let target = usize::from(u16::from_be_bytes([len & 0x3f, low]));
                if target >= pos {
                    return Err(WireError::ForwardPointer);
                }
                jumps = jumps.saturating_add(1);
                if jumps > MAX_POINTER_JUMPS {
                    return Err(WireError::TooManyPointers);
                }
                if resume.is_none() {
                    resume = Some(pos.checked_add(2).ok_or(WireError::Truncated)?);
                }
                pos = target;
            }
            _ => return Err(WireError::BadLabelType),
        }
    }
}

/// Decodes the header, up to [`MAX_QUESTIONS`] questions, and the EDNS OPT record if present.
pub fn parse_message(buf: &[u8]) -> Result<Message, WireError> {
    let header = parse_header(buf)?;
    let mut pos = 12usize;
    let mut questions = Vec::new();
    for _ in 0..usize::from(header.qdcount).min(MAX_QUESTIONS) {
        let (name, next) = read_name(buf, pos)?;
        let qtype = u16_at(buf, next)?;
        let qclass = u16_at(buf, next.checked_add(2).ok_or(WireError::Truncated)?)?;
        pos = next.checked_add(4).ok_or(WireError::Truncated)?;
        questions.push(Question {
            name,
            qtype,
            qclass,
        });
    }
    let mut edns = None;
    if usize::from(header.qdcount) <= MAX_QUESTIONS {
        let records = usize::from(header.ancount)
            .saturating_add(usize::from(header.nscount))
            .saturating_add(usize::from(header.arcount));
        let additional_from =
            usize::from(header.ancount).saturating_add(usize::from(header.nscount));
        for i in 0..records.min(MAX_RECORDS) {
            let (name, next) = read_name(buf, pos)?;
            let rtype = u16_at(buf, next)?;
            let rclass = u16_at(buf, next.checked_add(2).ok_or(WireError::Truncated)?)?;
            let ttl = u32_at(buf, next.checked_add(4).ok_or(WireError::Truncated)?)?;
            let rdlen = u16_at(buf, next.checked_add(8).ok_or(WireError::Truncated)?)?;
            let rdata_start = next.checked_add(10).ok_or(WireError::Truncated)?;
            let end = rdata_start
                .checked_add(usize::from(rdlen))
                .ok_or(WireError::Truncated)?;
            if end > buf.len() {
                return Err(WireError::Truncated);
            }
            if i >= additional_from && rtype == rtype::OPT && name.is_root() && edns.is_none() {
                let [ext_rcode, version, flags_hi, _] = ttl.to_be_bytes();
                edns = Some(Edns {
                    udp_payload: rclass,
                    ext_rcode,
                    version,
                    dnssec_ok: flags_hi & 0x80 != 0,
                });
            }
            pos = end;
        }
    }
    Ok(Message {
        header,
        questions,
        edns,
    })
}

/// Where a record's owner name comes from.
#[derive(Clone, Copy, Debug)]
pub enum Owner<'a> {
    /// The first question's name (compression pointer to offset 12).
    Question,
    /// An explicit name, written uncompressed.
    Name(&'a Name),
}

/// Incremental response builder. Counts are patched in [`Builder::finish`].
#[derive(Clone, Debug)]
pub struct Builder {
    buf: Vec<u8>,
    qd: u16,
    an: u16,
    ns: u16,
    ar: u16,
}

/// Section of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

impl Builder {
    /// Starts a message with `id` and `flags`.
    pub fn new(id: u16, flags: u16) -> Self {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&[0u8; 8]);
        Self {
            buf,
            qd: 0,
            an: 0,
            ns: 0,
            ar: 0,
        }
    }

    /// Current length in bytes.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether only the header has been written.
    pub fn is_empty(&self) -> bool {
        self.buf.len() <= 12
    }

    /// Appends a question. Must come before any record for [`Owner::Question`] to be valid.
    pub fn question(&mut self, q: &Question) {
        q.name.write(&mut self.buf);
        self.buf.extend_from_slice(&q.qtype.to_be_bytes());
        self.buf.extend_from_slice(&q.qclass.to_be_bytes());
        self.qd = self.qd.saturating_add(1);
    }

    /// Appends a resource record.
    pub fn record(
        &mut self,
        section: Section,
        owner: Owner<'_>,
        rtype: u16,
        rclass: u16,
        ttl: u32,
        rdata: &[u8],
    ) -> Result<(), WireError> {
        let rdlen = u16::try_from(rdata.len()).map_err(|_| WireError::TooLarge)?;
        match owner {
            Owner::Question => self.buf.extend_from_slice(&[0xc0, 0x0c]),
            Owner::Name(n) => n.write(&mut self.buf),
        }
        self.buf.extend_from_slice(&rtype.to_be_bytes());
        self.buf.extend_from_slice(&rclass.to_be_bytes());
        self.buf.extend_from_slice(&ttl.to_be_bytes());
        self.buf.extend_from_slice(&rdlen.to_be_bytes());
        self.buf.extend_from_slice(rdata);
        let counter = match section {
            Section::Answer => &mut self.an,
            Section::Authority => &mut self.ns,
            Section::Additional => &mut self.ar,
        };
        *counter = counter.saturating_add(1);
        Ok(())
    }

    /// Appends an EDNS OPT record.
    pub fn opt(&mut self, udp_payload: u16, ext_rcode: u8, dnssec_ok: bool) {
        let flags: u16 = if dnssec_ok { 0x8000 } else { 0 };
        let ttl = u32::from_be_bytes([ext_rcode, 0, (flags >> 8) as u8, 0]);
        let root = Name::root();
        // An empty RDATA always fits.
        let _ = self.record(
            Section::Additional,
            Owner::Name(&root),
            rtype::OPT,
            udp_payload,
            ttl,
            &[],
        );
    }

    /// Patches the section counts and returns the bytes.
    pub fn finish(mut self) -> Vec<u8> {
        let counts = [self.qd, self.an, self.ns, self.ar];
        for (i, c) in counts.iter().enumerate() {
            let at = 4 + i * 2;
            if let Some(slot) = self.buf.get_mut(at..at + 2) {
                slot.copy_from_slice(&c.to_be_bytes());
            }
        }
        self.buf
    }
}

/// RDATA of an A record.
pub fn rdata_a(ip: Ipv4Addr) -> Vec<u8> {
    ip.octets().to_vec()
}

/// RDATA of an AAAA record.
pub fn rdata_aaaa(ip: Ipv6Addr) -> Vec<u8> {
    ip.octets().to_vec()
}

/// RDATA holding a single name (NS, PTR, CNAME).
pub fn rdata_name(name: &Name) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.wire_len());
    name.write(&mut out);
    out
}

/// RDATA of an MX record.
pub fn rdata_mx(preference: u16, exchange: &Name) -> Vec<u8> {
    let mut out = preference.to_be_bytes().to_vec();
    exchange.write(&mut out);
    out
}

/// SOA RDATA fields.
#[derive(Clone, Debug)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

/// RDATA of an SOA record.
pub fn rdata_soa(soa: &Soa) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    soa.mname.write(&mut out);
    soa.rname.write(&mut out);
    for v in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out
}

/// RDATA of a TXT record; each string is split into character-strings of at most 255 bytes.
pub fn rdata_txt(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().saturating_add(2));
    if bytes.is_empty() {
        out.push(0);
        return out;
    }
    for chunk in bytes.chunks(255) {
        out.push(u8::try_from(chunk.len()).unwrap_or(255));
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut b = Builder::new(0x1234, 0x0100);
        b.question(&Question {
            name: Name::parse(name).unwrap(),
            qtype,
            qclass: class::IN,
        });
        b.finish()
    }

    #[test]
    fn roundtrip_query() {
        let q = query("Www.Example.COM", rtype::A);
        let m = parse_message(&q).unwrap();
        assert_eq!(m.header.id, 0x1234);
        assert!(m.header.rd());
        assert_eq!(m.questions.len(), 1);
        assert_eq!(m.questions[0].name.to_presentation(), "Www.Example.COM");
        assert_eq!(m.questions[0].name.to_lowercase(), "www.example.com");
        assert!(m.edns.is_none());
    }

    #[test]
    fn parses_edns() {
        let mut b = Builder::new(1, 0x0100);
        b.question(&Question {
            name: Name::parse("a.b").unwrap(),
            qtype: rtype::AAAA,
            qclass: class::IN,
        });
        b.opt(4096, 0, true);
        let m = parse_message(&b.finish()).unwrap();
        let e = m.edns.unwrap();
        assert_eq!(e.udp_payload, 4096);
        assert!(e.dnssec_ok);
        assert_eq!(e.version, 0);
    }

    #[test]
    fn compression_pointer_backwards_only() {
        // Header, then question whose name is a pointer to itself.
        let mut msg = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse_message(&msg), Err(WireError::ForwardPointer));
        // A valid backwards pointer from an answer record to the question name.
        let mut b = Builder::new(7, 0x8180);
        b.question(&Question {
            name: Name::parse("x.example").unwrap(),
            qtype: rtype::A,
            qclass: class::IN,
        });
        b.record(
            Section::Answer,
            Owner::Question,
            rtype::A,
            class::IN,
            60,
            &rdata_a(Ipv4Addr::new(192, 0, 2, 1)),
        )
        .unwrap();
        let bytes = b.finish();
        let (name, _) = read_name(&bytes, 12 + 11 + 4).unwrap();
        assert_eq!(name.to_presentation(), "x.example");
    }

    #[test]
    fn escapes_odd_bytes() {
        let mut msg = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[3, b'a', b'.', 0xff, 1, b'\\', 0, 0, 16, 0, 1]);
        let m = parse_message(&msg).unwrap();
        assert_eq!(m.questions[0].name.to_presentation(), "a\\.\\255.\\\\");
    }

    #[test]
    fn name_limits() {
        let long_label = "a".repeat(64);
        assert_eq!(Name::parse(&long_label), Err(WireError::LabelTooLong));
        let long_name = vec!["a".repeat(63); 4].join(".");
        assert_eq!(Name::parse(&long_name), Err(WireError::NameTooLong));
        assert_eq!(Name::parse("a..b"), Err(WireError::EmptyLabel));
        assert!(Name::parse(".").unwrap().is_root());
    }

    #[test]
    fn truncated_inputs_error() {
        let q = query("example.com", rtype::A);
        for cut in 0..q.len() {
            assert!(parse_message(&q[..cut]).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn txt_splits_long_strings() {
        let s = "x".repeat(300);
        let r = rdata_txt(&s);
        assert_eq!(r[0], 255);
        assert_eq!(r[256], 45);
        assert_eq!(r.len(), 302);
    }
}
