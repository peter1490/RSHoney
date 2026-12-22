//! SMB1 message signing with extended security (MS-CIFS 3.1.4.1, 3.1.5.1 and 3.3.5.2): the
//! MD5 of the session key and the message, with the sequence number in the place of the
//! signature, cut to 8 bytes.

use md5::{Digest, Md5};

/// `SMB_FLAGS2_SMB_SECURITY_SIGNATURE`.
pub(super) const FLAGS2_SECURITY_SIGNATURE: u16 = 0x0004;
/// Where the signature sits in the header.
const SIGNATURE: std::ops::Range<usize> = 14..22;

/// Signing state of a connection, from the first authenticated session on.
pub(super) struct Signing {
    key: Vec<u8>,
    /// Sequence number of the next request.
    next: u32,
}

impl Signing {
    /// Signing with `session_key` (padded to 16 bytes). The request that set the session up
    /// is number 0 and its response 1, so the next request is number 2.
    pub(super) fn new(session_key: &[u8]) -> Self {
        let mut key = session_key.to_vec();
        if key.len() < 16 {
            key.resize(16, 0);
        }
        Self { key, next: 2 }
    }

    /// The signature of `msg` as message number `seq`; `None` when `msg` has no whole header.
    fn digest(&self, msg: &[u8], seq: u32) -> Option<[u8; 8]> {
        let mut field = [0u8; 8];
        field[..4].copy_from_slice(&seq.to_le_bytes());
        let mut md5 = Md5::new();
        md5.update(&self.key);
        md5.update(msg.get(..SIGNATURE.start)?);
        md5.update(field);
        md5.update(msg.get(SIGNATURE.end..)?);
        md5.finalize().first_chunk::<8>().copied()
    }

    /// Signs `msg` as message number `seq`.
    pub(super) fn sign(&self, msg: &mut [u8], seq: u32) {
        if let Some(low) = msg.get_mut(10) {
            *low |= FLAGS2_SECURITY_SIGNATURE.to_le_bytes()[0];
        }
        let Some(sig) = self.digest(msg, seq) else {
            return;
        };
        if let Some(field) = msg.get_mut(SIGNATURE) {
            field.copy_from_slice(&sig);
        }
    }

    /// Checks the signature of a request and numbers it. `responses` is false for `NT_CANCEL`,
    /// which alone takes one number. The number of the response, or `Err` with that number when
    /// the signature is wrong.
    pub(super) fn check(&mut self, msg: &[u8], responses: bool) -> Result<u32, u32> {
        let seq = self.next;
        let reply = seq.wrapping_add(1);
        self.next = seq.wrapping_add(if responses { 2 } else { 1 });
        match (self.digest(msg, seq), msg.get(SIGNATURE)) {
            (Some(want), Some(got)) if want == got => Ok(reply),
            _ => Err(reply),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signed_message_verifies_at_its_number_only() {
        let mut msg = vec![0xFFu8, b'S', b'M', b'B'];
        msg.resize(35, 0);
        let signer = Signing::new(&[7; 16]);
        signer.sign(&mut msg, 2);
        assert_eq!(msg[10] & 0x04, 0x04);
        let mut verifier = Signing::new(&[7; 16]);
        assert_eq!(verifier.check(&msg, true), Ok(3));
        // The same message again is number 4 to the receiver.
        assert_eq!(verifier.check(&msg, true), Err(5));
        assert_eq!(Signing::new(&[8; 16]).check(&msg, true), Err(3));
        assert_eq!(Signing::new(&[7; 16]).check(&msg[..10], true), Err(3));
    }
}
