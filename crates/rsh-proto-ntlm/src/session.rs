//! NTLM session security (MS-NLMP §3.4): signing and sealing after a verified
//! authentication. Used for the SPNEGO mechListMIC here, and by engines that need GSS
//! wrap/unwrap (RDP CredSSP) or message signatures.

use std::fmt;

use crate::crypto::{Rc4, crc32, hmac_md5, md5};
use crate::flags::NegotiateFlags;
use crate::wire::ct_eq;

/// Which side of the connection this state belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

const CLIENT_SIGN: &[u8] = b"session key to client-to-server signing key magic constant\0";
const SERVER_SIGN: &[u8] = b"session key to server-to-client signing key magic constant\0";
const CLIENT_SEAL: &[u8] = b"session key to client-to-server sealing key magic constant\0";
const SERVER_SEAL: &[u8] = b"session key to server-to-client sealing key magic constant\0";

/// `SIGNKEY` (only defined with extended session security).
pub fn sign_key(exported: &[u8; 16], client_to_server: bool) -> [u8; 16] {
    let magic = if client_to_server {
        CLIENT_SIGN
    } else {
        SERVER_SIGN
    };
    md5(&[exported, magic])
}

/// `SEALKEY` for the given direction.
pub fn seal_key(exported: &[u8; 16], flags: NegotiateFlags, client_to_server: bool) -> Vec<u8> {
    if flags.contains(NegotiateFlags::NEGOTIATE_EXTENDED_SESSIONSECURITY) {
        let base: &[u8] = if flags.contains(NegotiateFlags::NEGOTIATE_128) {
            exported
        } else if flags.contains(NegotiateFlags::NEGOTIATE_56) {
            &exported[..7]
        } else {
            &exported[..5]
        };
        let magic = if client_to_server {
            CLIENT_SEAL
        } else {
            SERVER_SEAL
        };
        md5(&[base, magic]).to_vec()
    } else if flags.contains(NegotiateFlags::NEGOTIATE_LM_KEY) {
        if flags.contains(NegotiateFlags::NEGOTIATE_56) {
            let mut k = exported[..7].to_vec();
            k.push(0xa0);
            k
        } else {
            let mut k = exported[..5].to_vec();
            k.extend_from_slice(&[0xe5, 0x38, 0xb0]);
            k
        }
    } else {
        exported.to_vec()
    }
}

struct Channel {
    sign_key: [u8; 16],
    seal: Rc4,
    seq: u32,
}

/// Failure to verify a signature or unseal a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecurityError {
    #[error("signature does not verify")]
    BadSignature,
    #[error("signature must be 16 bytes")]
    BadSignatureLength,
}

/// Signing and sealing state of one NTLM session (connection-oriented mode).
///
/// With extended session security each direction has its own keys, RC4 state and sequence
/// number. Without it, both directions share one RC4 state and one sequence number, as in
/// NTLMv1.
pub struct SessionSecurity {
    flags: NegotiateFlags,
    ess: bool,
    outbound: Channel,
    inbound: Channel,
}

impl fmt::Debug for SessionSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSecurity")
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl SessionSecurity {
    /// Initialises session security from the exported session key and the negotiated flags.
    pub fn new(exported: &[u8; 16], flags: NegotiateFlags, role: Role) -> Self {
        let ess = flags.contains(NegotiateFlags::NEGOTIATE_EXTENDED_SESSIONSECURITY);
        let make = |client_to_server: bool| Channel {
            sign_key: if ess {
                sign_key(exported, client_to_server)
            } else {
                [0u8; 16]
            },
            seal: Rc4::new(&seal_key(exported, flags, client_to_server)),
            seq: 0,
        };
        let (outbound, inbound) = match role {
            Role::Client => (make(true), make(false)),
            Role::Server => (make(false), make(true)),
        };
        Self {
            flags,
            ess,
            outbound,
            inbound,
        }
    }

    fn channel(&mut self, outbound: bool) -> &mut Channel {
        // Without ESS a single RC4 state and sequence number serve both directions.
        if outbound || !self.ess {
            &mut self.outbound
        } else {
            &mut self.inbound
        }
    }

    fn mac(&mut self, outbound: bool, msg: &[u8]) -> [u8; 16] {
        let ess = self.ess;
        let key_exch = self.flags.contains(NegotiateFlags::NEGOTIATE_KEY_EXCH);
        let ch = self.channel(outbound);
        let seq = ch.seq.to_le_bytes();
        let mut sig = [0u8; 16];
        sig[0] = 1;
        if ess {
            let h = hmac_md5(&ch.sign_key, &[&seq, msg]);
            let mut cs = [0u8; 8];
            cs.copy_from_slice(&h[..8]);
            if key_exch {
                ch.seal.apply(&mut cs);
            }
            sig[4..12].copy_from_slice(&cs);
            sig[12..16].copy_from_slice(&seq);
        } else {
            let mut pad = [0u8; 4];
            ch.seal.apply(&mut pad);
            let mut cs = crc32(msg).to_le_bytes();
            ch.seal.apply(&mut cs);
            let mut sn = [0u8; 4];
            ch.seal.apply(&mut sn);
            for (s, q) in sn.iter_mut().zip(seq) {
                *s ^= q;
            }
            sig[8..12].copy_from_slice(&cs);
            sig[12..16].copy_from_slice(&sn);
        }
        ch.seq = ch.seq.wrapping_add(1);
        sig
    }

    /// `GSS_GetMIC`: the signature of an outbound message.
    pub fn sign(&mut self, msg: &[u8]) -> [u8; 16] {
        self.mac(true, msg)
    }

    /// `GSS_VerifyMIC`: checks the signature of an inbound message.
    pub fn verify(&mut self, msg: &[u8], signature: &[u8]) -> Result<(), SecurityError> {
        if signature.len() != 16 {
            return Err(SecurityError::BadSignatureLength);
        }
        let expect = self.mac(false, msg);
        if ct_eq(&expect, signature) {
            Ok(())
        } else {
            Err(SecurityError::BadSignature)
        }
    }

    /// `GSS_WrapEx`: seals an outbound message; returns the sealed bytes and the signature.
    pub fn seal(&mut self, msg: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut data = msg.to_vec();
        self.channel(true).seal.apply(&mut data);
        let sig = self.mac(true, msg);
        (data, sig)
    }

    /// `GSS_UnwrapEx`: unseals an inbound message and checks its signature.
    pub fn unseal(&mut self, sealed: &[u8], signature: &[u8]) -> Result<Vec<u8>, SecurityError> {
        if signature.len() != 16 {
            return Err(SecurityError::BadSignatureLength);
        }
        let mut data = sealed.to_vec();
        self.channel(false).seal.apply(&mut data);
        let expect = self.mac(false, &data);
        if ct_eq(&expect, signature) {
            Ok(data)
        } else {
            Err(SecurityError::BadSignature)
        }
    }
}
