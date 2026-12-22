//! An NTLMv2 client written from MS-NLMP §2.2 and §3.3.2 for the tests, independent of the
//! crate's own codec and cryptography: it builds every header layout, puts any AV pair in the
//! response and computes the MIC over whatever transcript a test gives it. Its own
//! arithmetic is checked against the worked example of MS-NLMP §4.2.4.

use hmac::{Hmac, KeyInit, Mac};
use md4::{Digest, Md4};
use md5::Md5;

pub const AV_EOL: u16 = 0;
pub const AV_NB_COMPUTER: u16 = 1;
pub const AV_NB_DOMAIN: u16 = 2;
pub const AV_FLAGS: u16 = 6;
pub const AV_TIMESTAMP: u16 = 7;
pub const AV_SINGLE_HOST: u16 = 8;
pub const AV_CHANNEL_BINDINGS: u16 = 10;

pub const UNICODE: u32 = 0x0000_0001;
pub const OEM: u32 = 0x0000_0002;
pub const REQUEST_TARGET: u32 = 0x0000_0004;
pub const SIGN: u32 = 0x0000_0010;
pub const DATAGRAM: u32 = 0x0000_0040;
pub const NTLM: u32 = 0x0000_0200;
pub const ALWAYS_SIGN: u32 = 0x0000_8000;
pub const ESS: u32 = 0x0008_0000;
pub const TARGET_INFO: u32 = 0x0080_0000;
pub const VERSION: u32 = 0x0200_0000;
pub const KEY_128: u32 = 0x2000_0000;
pub const KEY_EXCH: u32 = 0x4000_0000;

pub fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = Hmac::<Md5>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// `NTOWFv2` (§3.3.2).
pub fn ntowfv2(password: &str, user: &str, domain: &str) -> [u8; 16] {
    let nt: [u8; 16] = Md4::digest(utf16(password)).into();
    hmac_md5(&nt, &[&utf16(&(user.to_uppercase() + domain))])
}

/// RC4 (the test's own, checked by the §4.2.4 encrypted session key).
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[usize::from(i)]);
            s.swap(usize::from(i), usize::from(j));
            b ^ s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))]
        })
        .collect()
}

pub fn av(id: u16, value: &[u8]) -> Vec<u8> {
    let mut out = id.to_le_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
    out.extend_from_slice(value);
    out
}

/// The NTLMv2 computation of §3.3.2: `pairs` are the client's AV pairs without the EOL.
pub struct V2 {
    pub nt_proof: [u8; 16],
    pub nt_response: Vec<u8>,
    pub lm_response: Vec<u8>,
    pub session_base_key: [u8; 16],
}

pub fn v2_response(
    key: &[u8; 16],
    server_challenge: &[u8; 8],
    timestamp: u64,
    client_challenge: &[u8; 8],
    pairs: &[u8],
) -> V2 {
    let mut temp = vec![1, 1, 0, 0, 0, 0, 0, 0];
    temp.extend_from_slice(&timestamp.to_le_bytes());
    temp.extend_from_slice(client_challenge);
    temp.extend_from_slice(&[0; 4]);
    temp.extend_from_slice(pairs);
    temp.extend_from_slice(&av(AV_EOL, &[]));
    temp.extend_from_slice(&[0; 4]);
    let nt_proof = hmac_md5(key, &[server_challenge, &temp]);
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&temp);
    let mut lm_response = hmac_md5(key, &[server_challenge, client_challenge]).to_vec();
    lm_response.extend_from_slice(client_challenge);
    V2 {
        nt_proof,
        nt_response,
        lm_response,
        session_base_key: hmac_md5(key, &[&nt_proof]),
    }
}

/// An AUTHENTICATE message with a header of `header` bytes (52, 60, 64, 72 or 88): the
/// forms of the protocol's history, each ending after a further field.
#[derive(Clone, Default)]
pub struct Authenticate {
    pub header: usize,
    pub lm: Vec<u8>,
    pub nt: Vec<u8>,
    pub domain: Vec<u8>,
    pub user: Vec<u8>,
    pub workstation: Vec<u8>,
    pub session_key: Vec<u8>,
    pub flags: u32,
}

impl Authenticate {
    pub fn build(&self) -> Vec<u8> {
        assert!([52, 60, 64, 72, 88].contains(&self.header));
        let mut out = b"NTLMSSP\0".to_vec();
        out.extend_from_slice(&3u32.to_le_bytes());
        let mut payload = Vec::new();
        let field = |out: &mut Vec<u8>, payload: &mut Vec<u8>, v: &[u8]| {
            let len = u16::try_from(v.len()).unwrap().to_le_bytes();
            out.extend_from_slice(&len);
            out.extend_from_slice(&len);
            let offset = u32::try_from(self.header + payload.len()).unwrap();
            out.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(v);
        };
        for v in [
            &self.lm,
            &self.nt,
            &self.domain,
            &self.user,
            &self.workstation,
        ] {
            field(&mut out, &mut payload, v);
        }
        if self.header >= 60 {
            field(&mut out, &mut payload, &self.session_key);
        }
        if self.header >= 64 {
            out.extend_from_slice(&self.flags.to_le_bytes());
        }
        if self.header >= 72 {
            out.extend_from_slice(&[10, 0, 0x61, 0x4a, 0, 0, 0, 15]);
        }
        if self.header >= 88 {
            out.extend_from_slice(&[0; 16]);
        }
        assert_eq!(out.len(), self.header);
        out.extend_from_slice(&payload);
        out
    }
}

/// Writes the MIC (§3.1.5.1.2) over `transcript` followed by `authenticate` into the MIC
/// field at offset 72.
pub fn set_mic(authenticate: &mut [u8], exported_key: &[u8; 16], transcript: &[&[u8]]) {
    authenticate[72..88].fill(0);
    let mut parts = transcript.to_vec();
    let copy = authenticate.to_vec();
    parts.push(&copy);
    let mic = hmac_md5(exported_key, &parts);
    authenticate[72..88].copy_from_slice(&mic);
}

/// `FILETIME` of a Unix time.
pub fn filetime(unix: u64) -> u64 {
    (unix + 11_644_473_600) * 10_000_000
}

/// What a test reads from a CHALLENGE, at the offsets of §2.2.1.2.
pub struct Challenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
}

pub fn read_challenge(c: &[u8]) -> Challenge {
    assert_eq!(&c[..12], b"NTLMSSP\0\x02\0\0\0");
    Challenge {
        flags: u32::from_le_bytes(c[20..24].try_into().unwrap()),
        server_challenge: c[24..32].try_into().unwrap(),
    }
}
