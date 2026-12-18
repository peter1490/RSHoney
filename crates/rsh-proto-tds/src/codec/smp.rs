//! The SMP header ([MC-SMP]) that multiplexes TDS sessions over one connection (MARS).
//!
//! Every SMP packet starts with a 16-byte header: `SMID` (0x53), flags, session id, total
//! length (header included), sequence number and window, little-endian. `SYN` opens a session,
//! `ACK` moves the sender's window, `FIN` closes it and `DATA` carries TDS packets.

/// First byte of every SMP packet.
pub const SMID: u8 = 0x53;
/// Header length.
pub const HEADER_LEN: usize = 16;

/// Flag values.
pub mod flags {
    /// Opens a session.
    pub const SYN: u8 = 0x01;
    /// Window update.
    pub const ACK: u8 = 0x02;
    /// Closes a session.
    pub const FIN: u8 = 0x04;
    /// Carries data.
    pub const DATA: u8 = 0x08;
}

/// An SMP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmpHeader {
    /// Flags.
    pub flags: u8,
    /// Session id.
    pub sid: u16,
    /// Total length, header included.
    pub length: u32,
    /// Sequence number of the last DATA packet the sender sent.
    pub seq: u32,
    /// Highest sequence number the sender accepts from its peer.
    pub window: u32,
}

impl SmpHeader {
    /// Parses a header from the start of `b` (`None` if `b` is short or not SMP).
    pub fn parse(b: &[u8]) -> Option<Self> {
        let h = b.get(..HEADER_LEN)?;
        if h.first() != Some(&SMID) {
            return None;
        }
        let u32_at = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes(h.get(i..i + 4)?.try_into().ok()?))
        };
        Some(Self {
            flags: *h.get(1)?,
            sid: u16::from_le_bytes(h.get(2..4)?.try_into().ok()?),
            length: u32_at(4)?,
            seq: u32_at(8)?,
            window: u32_at(12)?,
        })
    }

    /// Serialises the header.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = SMID;
        b[1] = self.flags;
        b[2..4].copy_from_slice(&self.sid.to_le_bytes());
        b[4..8].copy_from_slice(&self.length.to_le_bytes());
        b[8..12].copy_from_slice(&self.seq.to_le_bytes());
        b[12..16].copy_from_slice(&self.window.to_le_bytes());
        b
    }
}

/// One SMP packet: header then `payload` (empty except for DATA).
pub fn encode(flags: u8, sid: u16, seq: u32, window: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(HEADER_LEN.saturating_add(payload.len())).unwrap_or(u32::MAX);
    let h = SmpHeader {
        flags,
        sid,
        length,
        seq,
        window,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&h.to_bytes());
    out.extend_from_slice(payload);
    out
}
