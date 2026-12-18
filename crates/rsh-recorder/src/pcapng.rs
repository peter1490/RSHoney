//! PCAPNG block encoder (little-endian), sans I/O.
//!
//! Writes the blocks this crate needs — Section Header, Interface Description, Enhanced Packet
//! and Decryption Secrets — into an in-memory buffer that the caller drains to storage in
//! pieces ([`PcapngBuffer::take`]), so a capture of any size is written in bounded memory.
//!
//! Reference: draft-ietf-opsawg-pcapng (block types 0x0A0D0D0A, 1, 6 and 0x0A; option codes
//! `opt_comment` = 1, `shb_userappl` = 4, `if_name` = 2, `if_description` = 3,
//! `if_tsresol` = 9, `epb_flags` = 2; secrets type `TLSK` = 0x544C534B).

/// `LINKTYPE_RAW`: raw IPv4 or IPv6, version taken from the first nibble.
pub const LINKTYPE_RAW: u16 = 101;
/// `LINKTYPE_ETHERNET`.
pub const LINKTYPE_ETHERNET: u16 = 1;
/// Decryption Secrets Block secrets type for an NSS/SSLKEYLOGFILE TLS key log.
pub const SECRETS_TYPE_TLS_KEY_LOG: u32 = 0x544C_534B;

const BT_SHB: u32 = 0x0A0D_0D0A;
const BT_IDB: u32 = 0x0000_0001;
const BT_EPB: u32 = 0x0000_0006;
const BT_DSB: u32 = 0x0000_000A;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;

const OPT_ENDOFOPT: u16 = 0;
const OPT_COMMENT: u16 = 1;
const SHB_USERAPPL: u16 = 4;
const IF_NAME: u16 = 2;
const IF_DESCRIPTION: u16 = 3;
const IF_TSRESOL: u16 = 9;
const EPB_FLAGS: u16 = 2;

/// Packet direction as recorded in `epb_flags` (bits 0–1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketDirection {
    Unknown,
    Inbound,
    Outbound,
}

impl PacketDirection {
    fn bits(self) -> u32 {
        match self {
            Self::Unknown => 0,
            Self::Inbound => 1,
            Self::Outbound => 2,
        }
    }
}

/// Description of one capture interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceDesc {
    pub link_type: u16,
    /// 0 means "no limit".
    pub snaplen: u32,
    pub name: String,
    pub description: Option<String>,
}

/// One packet to write.
#[derive(Clone, Copy, Debug)]
pub struct PacketRecord<'a> {
    /// Index of the interface (order of [`PcapngBuffer::interface`] calls).
    pub interface: u32,
    /// Nanoseconds since the Unix epoch (interfaces are declared with `if_tsresol` = 9).
    pub ts_unix_nanos: u64,
    /// Captured bytes.
    pub data: &'a [u8],
    /// Length on the wire; at least `data.len()`.
    pub original_len: u32,
    pub direction: PacketDirection,
    pub comment: Option<&'a str>,
}

/// Error encoding a block.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PcapngError {
    #[error("block too large for a 32-bit length ({0} bytes)")]
    BlockTooLarge(usize),
    #[error("option value too large ({0} bytes)")]
    OptionTooLarge(usize),
}

/// Growing buffer of encoded PCAPNG blocks.
#[derive(Debug, Default)]
pub struct PcapngBuffer {
    buf: Vec<u8>,
    interfaces: u32,
}

fn pad4(n: usize) -> usize {
    (4 - n % 4) % 4
}

fn push_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn push_option(b: &mut Vec<u8>, code: u16, value: &[u8]) -> Result<(), PcapngError> {
    let len = u16::try_from(value.len()).map_err(|_| PcapngError::OptionTooLarge(value.len()))?;
    push_u16(b, code);
    push_u16(b, len);
    b.extend_from_slice(value);
    b.resize(b.len() + pad4(value.len()), 0);
    Ok(())
}

/// Cuts a string option to what the 16-bit length allows, on a character boundary.
fn bounded_str(s: &str) -> &str {
    const MAX: usize = 65_000;
    if s.len() <= MAX {
        return s;
    }
    let mut end = MAX;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

impl PcapngBuffer {
    /// An empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes currently buffered.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing is buffered.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Removes and returns the buffered bytes.
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    /// Number of interfaces declared so far in the current section.
    pub fn interfaces(&self) -> u32 {
        self.interfaces
    }

    /// Wraps `body` (block-specific fields and options) into a block.
    fn block(&mut self, block_type: u32, body: &[u8]) -> Result<(), PcapngError> {
        let total = body
            .len()
            .checked_add(12)
            .filter(|t| *t <= u32::MAX as usize)
            .ok_or(PcapngError::BlockTooLarge(body.len()))?;
        let total32 = total as u32;
        push_u32(&mut self.buf, block_type);
        push_u32(&mut self.buf, total32);
        self.buf.extend_from_slice(body);
        push_u32(&mut self.buf, total32);
        Ok(())
    }

    /// Section Header Block. Starts a new section (interface numbering restarts).
    pub fn section_header(
        &mut self,
        user_application: &str,
        comment: Option<&str>,
    ) -> Result<(), PcapngError> {
        let mut body = Vec::with_capacity(64);
        push_u32(&mut body, BYTE_ORDER_MAGIC);
        push_u16(&mut body, 1);
        push_u16(&mut body, 0);
        body.extend_from_slice(&u64::MAX.to_le_bytes()); // section length unknown (-1)
        if let Some(c) = comment {
            push_option(&mut body, OPT_COMMENT, bounded_str(c).as_bytes())?;
        }
        push_option(
            &mut body,
            SHB_USERAPPL,
            bounded_str(user_application).as_bytes(),
        )?;
        push_option(&mut body, OPT_ENDOFOPT, &[])?;
        self.block(BT_SHB, &body)?;
        self.interfaces = 0;
        Ok(())
    }

    /// Interface Description Block with nanosecond timestamps. Returns the interface index.
    pub fn interface(&mut self, desc: &InterfaceDesc) -> Result<u32, PcapngError> {
        let mut body = Vec::with_capacity(64);
        push_u16(&mut body, desc.link_type);
        push_u16(&mut body, 0);
        push_u32(&mut body, desc.snaplen);
        push_option(&mut body, IF_NAME, bounded_str(&desc.name).as_bytes())?;
        if let Some(d) = &desc.description {
            push_option(&mut body, IF_DESCRIPTION, bounded_str(d).as_bytes())?;
        }
        push_option(&mut body, IF_TSRESOL, &[9])?;
        push_option(&mut body, OPT_ENDOFOPT, &[])?;
        self.block(BT_IDB, &body)?;
        let idx = self.interfaces;
        self.interfaces = self.interfaces.saturating_add(1);
        Ok(idx)
    }

    /// Decryption Secrets Block. `secrets` is written as-is (for TLS, SSLKEYLOGFILE lines).
    pub fn decryption_secrets(
        &mut self,
        secrets_type: u32,
        secrets: &[u8],
    ) -> Result<(), PcapngError> {
        let len =
            u32::try_from(secrets.len()).map_err(|_| PcapngError::BlockTooLarge(secrets.len()))?;
        let mut body = Vec::with_capacity(secrets.len() + 12);
        push_u32(&mut body, secrets_type);
        push_u32(&mut body, len);
        body.extend_from_slice(secrets);
        body.resize(body.len() + pad4(secrets.len()), 0);
        self.block(BT_DSB, &body)
    }

    /// Enhanced Packet Block.
    pub fn packet(&mut self, p: &PacketRecord<'_>) -> Result<(), PcapngError> {
        let caplen =
            u32::try_from(p.data.len()).map_err(|_| PcapngError::BlockTooLarge(p.data.len()))?;
        let mut body = Vec::with_capacity(p.data.len() + 48);
        push_u32(&mut body, p.interface);
        push_u32(&mut body, (p.ts_unix_nanos >> 32) as u32);
        push_u32(&mut body, (p.ts_unix_nanos & 0xFFFF_FFFF) as u32);
        push_u32(&mut body, caplen);
        push_u32(&mut body, p.original_len.max(caplen));
        body.extend_from_slice(p.data);
        body.resize(body.len() + pad4(p.data.len()), 0);
        let mut any_option = false;
        if let Some(c) = p.comment {
            push_option(&mut body, OPT_COMMENT, bounded_str(c).as_bytes())?;
            any_option = true;
        }
        if p.direction != PacketDirection::Unknown {
            push_option(&mut body, EPB_FLAGS, &p.direction.bits().to_le_bytes())?;
            any_option = true;
        }
        if any_option {
            push_option(&mut body, OPT_ENDOFOPT, &[])?;
        }
        self.block(BT_EPB, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_are_aligned_and_lengths_match() {
        let mut b = PcapngBuffer::new();
        assert!(b.section_header("test", Some("c")).is_ok());
        assert!(
            b.interface(&InterfaceDesc {
                link_type: LINKTYPE_RAW,
                snaplen: 0,
                name: "x".into(),
                description: None,
            })
            .is_ok()
        );
        assert!(
            b.decryption_secrets(SECRETS_TYPE_TLS_KEY_LOG, b"abc")
                .is_ok()
        );
        assert!(
            b.packet(&PacketRecord {
                interface: 0,
                ts_unix_nanos: 5,
                data: b"12345",
                original_len: 5,
                direction: PacketDirection::Inbound,
                comment: None,
            })
            .is_ok()
        );
        let bytes = b.take();
        assert_eq!(bytes.len() % 4, 0);
        // Walk the blocks by their lengths.
        let mut off = 0usize;
        let mut n = 0;
        while off < bytes.len() {
            let len = u32::from_le_bytes([
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]) as usize;
            let trailer = u32::from_le_bytes([
                bytes[off + len - 4],
                bytes[off + len - 3],
                bytes[off + len - 2],
                bytes[off + len - 1],
            ]) as usize;
            assert_eq!(len, trailer);
            off += len;
            n += 1;
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn long_comment_is_bounded_on_char_boundary() {
        let s = "é".repeat(40_000);
        let b = bounded_str(&s);
        assert!(b.len() <= 65_000);
        assert!(s.is_char_boundary(b.len()));
    }
}
