//! A test-only NTLMSSP double (MD4, HMAC-MD5, RC4) so that real clients can log on anonymously
//! and as the honey account, which also exercises signing and encryption with a session key the
//! client derived on its own.
#![allow(dead_code)]

use hmac::{Hmac, KeyInit, Mac};
use md4::{Digest, Md4};
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Mechanism, TokenExchange,
    TokenExchangeFactory, TokenStep,
};

use super::*;

const SERVER_CHALLENGE: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const NTLMSSP_OID: [u8; 12] = [
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];

// ---------------------------------------------------------------------------------------------
// NTLMSSP test double
// ---------------------------------------------------------------------------------------------

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = <Hmac<md5::Md5> as KeyInit>::new_from_slice(key).unwrap_or_else(|e| panic!("{e}"));
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn field(msg: &[u8], at: usize) -> Vec<u8> {
    let len = le16(msg, at) as usize;
    let off = le32(msg, at + 4) as usize;
    msg.get(off..off + len)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

fn challenge_message(client_flags: u32) -> Vec<u8> {
    const KEEP: u32 = 0x0000_0001 // UNICODE
        | 0x0000_0004 // REQUEST_TARGET
        | 0x0000_0010 // SIGN
        | 0x0000_0020 // SEAL
        | 0x0000_0200 // NTLM
        | 0x0000_8000 // ALWAYS_SIGN
        | 0x0008_0000 // EXTENDED_SESSIONSECURITY
        | 0x0200_0000 // VERSION
        | 0x2000_0000 // 128
        | 0x4000_0000 // KEY_EXCH
        | 0x8000_0000; // 56
    let flags = (client_flags & KEEP) | 0x0001_0000 | 0x0080_0000 | 0x0000_0201;
    let target = utf16("RETAIL");
    // No MsvAvTimestamp: the client then sends no MIC, which keeps SPNEGO free of mechListMIC.
    let mut info = Vec::new();
    for (id, v) in [
        (2u16, "RETAIL"),
        (1, "FS-STORE-012"),
        (4, "retail.example"),
        (3, "fs-store-012.retail.example"),
    ] {
        let v = utf16(v);
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(v.len() as u16).to_le_bytes());
        info.extend_from_slice(&v);
    }
    info.extend_from_slice(&[0, 0, 0, 0]);
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&2u32.to_le_bytes());
    m.extend_from_slice(&(target.len() as u16).to_le_bytes());
    m.extend_from_slice(&(target.len() as u16).to_le_bytes());
    m.extend_from_slice(&56u32.to_le_bytes());
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&SERVER_CHALLENGE);
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(&(info.len() as u16).to_le_bytes());
    m.extend_from_slice(&(info.len() as u16).to_le_bytes());
    m.extend_from_slice(&((56 + target.len()) as u32).to_le_bytes());
    m.extend_from_slice(&[10, 0, 0x63, 0x45, 0, 0, 0, 15]);
    m.extend_from_slice(&target);
    m.extend_from_slice(&info);
    m
}

pub struct NtlmAuth;

struct NtlmExchange {
    spnego: bool,
}

impl NtlmExchange {
    fn wrap_challenge(&self, ntlm: Vec<u8>) -> Vec<u8> {
        if !self.spnego {
            return ntlm;
        }
        let mut seq = der(0xa0, &der(0x0a, &[1]));
        seq.extend_from_slice(&der(0xa1, &NTLMSSP_OID));
        seq.extend_from_slice(&der(0xa2, &der(0x04, &ntlm)));
        der(0xa1, &der(0x30, &seq))
    }

    fn final_token(&self) -> Option<Vec<u8>> {
        self.spnego
            .then(|| der(0xa1, &der(0x30, &der(0xa0, &der(0x0a, &[0])))))
    }
}

impl TokenExchange for NtlmExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        let Some(start) = token.windows(8).position(|w| w == b"NTLMSSP\0") else {
            return TokenStep::Failed {
                output: None,
                reason: "no NTLMSSP message".into(),
            };
        };
        let msg = &token[start..];
        if msg.len() < 16 {
            return TokenStep::Failed {
                output: None,
                reason: "short NTLMSSP message".into(),
            };
        }
        match le32(msg, 8) {
            1 => TokenStep::Continue(self.wrap_challenge(challenge_message(le32(msg, 12)))),
            3 if msg.len() >= 64 => {
                let nt = field(msg, 20);
                let domain = from_utf16(&field(msg, 28));
                let user = from_utf16(&field(msg, 36));
                let workstation = from_utf16(&field(msg, 44));
                let enc_key = field(msg, 52);
                let flags = le32(msg, 60);
                let credential = CapturedCredential {
                    mechanism: "ntlm".into(),
                    username: Some(user.clone()),
                    domain: Some(domain.clone()),
                    workstation: Some(workstation),
                    secret: CapturedSecret::ChallengeResponse {
                        scheme: "ntlmv2".into(),
                        challenge: SERVER_CHALLENGE.to_vec(),
                        response: nt.clone(),
                        crackable: None,
                    },
                };
                let mut decision = AuthDecision::Reject;
                let mut session_key = None;
                if user.eq_ignore_ascii_case(HONEY_USER) && nt.len() > 16 {
                    let nt_hash: [u8; 16] = Md4::digest(utf16(HONEY_PASS)).into();
                    let ntowf =
                        hmac_md5(&nt_hash, &[&utf16(&user.to_uppercase()), &utf16(&domain)]);
                    let proof = hmac_md5(&ntowf, &[&SERVER_CHALLENGE, &nt[16..]]);
                    if proof[..] == nt[..16] {
                        let base = hmac_md5(&ntowf, &[&proof]);
                        let exported = if flags & 0x4000_0000 != 0 && enc_key.len() == 16 {
                            rc4(&base, &enc_key)
                        } else {
                            base.to_vec()
                        };
                        decision = AuthDecision::Accept {
                            principal: format!("RETAIL\\{HONEY_USER}"),
                        };
                        session_key = Some(exported);
                    }
                }
                TokenStep::Complete {
                    output: self.final_token(),
                    credential,
                    decision,
                    session_key,
                }
            }
            t => TokenStep::Failed {
                output: None,
                reason: format!("unexpected NTLMSSP message type {t}"),
            },
        }
    }
}

impl TokenExchangeFactory for NtlmAuth {
    fn start(&self, m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(NtlmExchange {
            spnego: m == Mechanism::Spnego,
        })
    }
}
