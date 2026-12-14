//! A minimal NTLM *client*, for tests of this crate and of the engines that embed it (an SMB
//! or HTTP engine test needs something to authenticate with). It is not hardened and not
//! meant for production traffic.

use crate::crypto::{desl, hmac_md5, lm_hash, md4, md5, nt_hash, ntowf_v2, rc4k};
use crate::error::NtlmError;
use crate::flags::NegotiateFlags;
use crate::messages::{
    AUTHENTICATE_TYPE, AV_FLAG_MIC_PRESENT, AvPair, MIC_OFFSET, NEGOTIATE_TYPE, NTLMSSP_SIGNATURE,
    NtlmVersion, av_id, encode_av_pairs, parse_challenge,
};
use crate::persona::Limits;
use crate::session::{Role, SessionSecurity};
use crate::verify::{compute_mic, kxkey_v1};
use crate::wire::{FieldRef, to_oem, to_utf16le};

/// Which response the client computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientMode {
    NtlmV1,
    NtlmV1Ess,
    NtlmV2,
}

/// Test NTLM client.
#[derive(Clone, Debug)]
pub struct NtlmClient {
    pub user: String,
    pub domain: String,
    pub password: String,
    pub workstation: String,
    pub mode: ClientMode,
    /// Flags of the NEGOTIATE; the AUTHENTICATE carries `flags & challenge flags`.
    pub flags: NegotiateFlags,
    pub version: Option<NtlmVersion>,
    pub client_challenge: [u8; 8],
    pub random_session_key: [u8; 16],
    /// NTLMv2 blob time when the CHALLENGE has no `MsvAvTimestamp`.
    pub timestamp: u64,
    /// Announce and send a MIC (NTLMv2 only).
    pub send_mic: bool,
    /// `MsvAvTargetName` to add to the NTLMv2 blob.
    pub target_spn: Option<String>,
    negotiate_raw: Vec<u8>,
    exported: Option<([u8; 16], NegotiateFlags)>,
}

impl NtlmClient {
    /// A client with the given credentials and NEGOTIATE flags.
    pub fn new(
        user: &str,
        domain: &str,
        password: &str,
        mode: ClientMode,
        flags: NegotiateFlags,
    ) -> Self {
        Self {
            user: user.to_owned(),
            domain: domain.to_owned(),
            password: password.to_owned(),
            workstation: "WORKSTATION".to_owned(),
            mode,
            flags,
            version: None,
            client_challenge: [0xaa; 8],
            random_session_key: [0x55; 16],
            timestamp: 0,
            send_mic: false,
            target_spn: None,
            negotiate_raw: Vec::new(),
            exported: None,
        }
    }

    /// The NEGOTIATE message (40-byte header when a version is set, 32 otherwise).
    pub fn negotiate(&mut self) -> Vec<u8> {
        let mut flags = self.flags;
        if self.version.is_some() {
            flags |= NegotiateFlags::NEGOTIATE_VERSION;
        }
        let header: u32 = if self.version.is_some() { 40 } else { 32 };
        let mut m = NTLMSSP_SIGNATURE.to_vec();
        m.extend_from_slice(&NEGOTIATE_TYPE.to_le_bytes());
        m.extend_from_slice(&flags.bits().to_le_bytes());
        let empty = FieldRef {
            len: 0,
            max_len: 0,
            offset: header,
        };
        empty.write(&mut m);
        empty.write(&mut m);
        if let Some(v) = self.version {
            m.extend_from_slice(&v.to_bytes());
        }
        self.negotiate_raw = m.clone();
        m
    }

    /// The AUTHENTICATE answering `challenge`.
    pub fn authenticate(&mut self, challenge: &[u8]) -> Result<Vec<u8>, NtlmError> {
        let chal = parse_challenge(challenge, &Limits::default())?;
        let server = chal.server_challenge;
        let mut flags = (self.flags | NegotiateFlags::NEGOTIATE_VERSION) & chal.flags;
        if self.version.is_none() {
            flags = flags.without(NegotiateFlags::NEGOTIATE_VERSION);
        }
        let nt = nt_hash(&self.password);
        let cc = self.client_challenge;
        let (lm, ntr, kx) = match self.mode {
            ClientMode::NtlmV1 => {
                flags = flags.without(NegotiateFlags::NEGOTIATE_EXTENDED_SESSIONSECURITY);
                let lmowf = lm_hash(&self.password);
                let lm = desl(&lmowf, &server).to_vec();
                let base = md4(&nt);
                let kx = kxkey_v1(flags, false, &base, &lmowf, &lm, &server);
                (lm, desl(&nt, &server).to_vec(), kx)
            }
            ClientMode::NtlmV1Ess => {
                flags |= NegotiateFlags::NEGOTIATE_EXTENDED_SESSIONSECURITY;
                let mut lm = cc.to_vec();
                lm.extend_from_slice(&[0u8; 16]);
                let h = md5(&[&server, &cc]);
                let mut c8 = [0u8; 8];
                c8.copy_from_slice(&h[..8]);
                let base = md4(&nt);
                let kx = hmac_md5(&base, &[&server, &cc]);
                (lm, desl(&nt, &c8).to_vec(), kx)
            }
            ClientMode::NtlmV2 => {
                let mut pairs = chal.target_info.pairs.clone();
                let ts = chal.target_info.timestamp();
                if self.send_mic {
                    match pairs.iter_mut().find(|p| p.id == av_id::FLAGS) {
                        Some(p) => {
                            let cur = crate::wire::u32_at(&p.value, 0).unwrap_or(0);
                            p.value = (cur | AV_FLAG_MIC_PRESENT).to_le_bytes().to_vec();
                        }
                        None => pairs.push(AvPair {
                            id: av_id::FLAGS,
                            value: AV_FLAG_MIC_PRESENT.to_le_bytes().to_vec(),
                        }),
                    }
                }
                if let Some(spn) = &self.target_spn {
                    pairs.push(AvPair {
                        id: av_id::TARGET_NAME,
                        value: to_utf16le(spn),
                    });
                }
                let mut blob = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
                blob.extend_from_slice(&ts.unwrap_or(self.timestamp).to_le_bytes());
                blob.extend_from_slice(&cc);
                blob.extend_from_slice(&[0u8; 4]);
                blob.extend_from_slice(&encode_av_pairs(&pairs)?);
                blob.extend_from_slice(&[0u8; 4]);
                let key = ntowf_v2(&nt, &self.user, &self.domain);
                let proof = hmac_md5(&key, &[&server, &blob]);
                let mut ntr = proof.to_vec();
                ntr.extend_from_slice(&blob);
                let lm = if ts.is_some() {
                    vec![0u8; 24]
                } else {
                    let mut l = hmac_md5(&key, &[&server, &cc]).to_vec();
                    l.extend_from_slice(&cc);
                    l
                };
                (lm, ntr, hmac_md5(&key, &[&proof]))
            }
        };
        let (exported, enc_key) = if flags.contains(NegotiateFlags::NEGOTIATE_KEY_EXCH) {
            (self.random_session_key, rc4k(&kx, &self.random_session_key))
        } else {
            (kx, Vec::new())
        };
        let unicode = flags.contains(NegotiateFlags::NEGOTIATE_UNICODE);
        let enc = |s: &str| if unicode { to_utf16le(s) } else { to_oem(s) };
        let with_mic = self.send_mic && self.mode == ClientMode::NtlmV2;
        let header: usize = if with_mic { 88 } else { 72 };
        let payload: [Vec<u8>; 6] = [
            enc(&self.domain),
            enc(&self.user),
            enc(&self.workstation),
            lm,
            ntr,
            enc_key,
        ];
        let mut refs = [FieldRef::default(); 6];
        let mut off = header;
        for (r, p) in refs.iter_mut().zip(payload.iter()) {
            let len = u16::try_from(p.len()).map_err(|_| NtlmError::Encode("field".into()))?;
            *r = FieldRef {
                len,
                max_len: len,
                offset: u32::try_from(off).map_err(|_| NtlmError::Encode("offset".into()))?,
            };
            off = off.saturating_add(p.len());
        }
        let [dom, user, ws, lm_r, nt_r, key_r] = refs;
        let mut m = NTLMSSP_SIGNATURE.to_vec();
        m.extend_from_slice(&AUTHENTICATE_TYPE.to_le_bytes());
        for r in [lm_r, nt_r, dom, user, ws, key_r] {
            r.write(&mut m);
        }
        m.extend_from_slice(&flags.bits().to_le_bytes());
        m.extend_from_slice(&self.version.map(|v| v.to_bytes()).unwrap_or_default());
        if with_mic {
            m.extend_from_slice(&[0u8; 16]);
        }
        for p in &payload {
            m.extend_from_slice(p);
        }
        if with_mic {
            let mic = compute_mic(&exported, &self.negotiate_raw, challenge, &m)
                .ok_or(NtlmError::Encode("MIC".into()))?;
            if let Some(slot) = m.get_mut(MIC_OFFSET..MIC_OFFSET + 16) {
                slot.copy_from_slice(&mic);
            }
        }
        self.exported = Some((exported, flags));
        Ok(m)
    }

    /// The exported session key after [`Self::authenticate`].
    pub fn exported_session_key(&self) -> Option<[u8; 16]> {
        self.exported.map(|(k, _)| k)
    }

    /// Client-side session security after [`Self::authenticate`].
    pub fn session_security(&self) -> Option<SessionSecurity> {
        self.exported
            .map(|(k, f)| SessionSecurity::new(&k, f, Role::Client))
    }
}
