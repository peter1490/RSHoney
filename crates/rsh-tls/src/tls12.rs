//! TLS 1.0, 1.1 and 1.2 server handshake (full handshake; ECDHE or static RSA).

use crate::codec::{Reader, Writer, handshake_message};
use crate::codes::{ext, hs};
use crate::conn::{Conn, Fail, Msg};
use crate::crypto::{HashAlg, ct_eq, prf};
use crate::error::TlsErrorKind;
use crate::hello::ClientHelloInfo;
use crate::identity::ServerIdentity;
use crate::kx::Ephemeral;
use crate::negotiate::{self as neg, Sig12};
use crate::persona::{EmptyExtensions, RandomRule, SessionIdRule, When};
use crate::record::{AeadKey, BlockKey, Cipher, DirState};
use crate::server::Established;
use crate::suites::{Kx, SuiteInfo};

/// Hash used for the TLS ≤ 1.2 handshake transcript.
fn transcript_alg(version: u16, suite: &SuiteInfo) -> HashAlg {
    if version >= 0x0303 {
        suite.prf
    } else {
        HashAlg::Md5Sha1
    }
}

pub(crate) async fn handshake<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &ServerIdentity,
    ch: &ClientHelloInfo,
    version: u16,
) -> Result<Established, Fail> {
    let persona = conn.persona;
    let env = conn.env;
    conn.version = Some(version);

    let (entry, sni_matched) = neg::select_identity(conn, identity, ch)?;
    let alpn = neg::select_alpn(conn, ch)?;
    let choice = neg::select_suite_12(persona, ch, entry, version).ok_or_else(|| {
        Fail::react(
            TlsErrorKind::NoCommonCipher,
            &persona.reactions.no_common_cipher,
        )
    })?;
    let suite = choice.suite;
    let cert = choice.cert;

    // ServerHello.random
    let mut server_random = [0u8; 32];
    env.fill_random(&mut server_random);
    if persona.server_hello.random == RandomRule::UnixTimePrefix {
        let t = u32::try_from(rsh_base::unix_seconds(env))
            .unwrap_or(u32::MAX)
            .to_be_bytes();
        for (d, s) in server_random.iter_mut().zip(t.iter()) {
            *d = *s;
        }
    }
    if let Some(sentinel) = neg::downgrade_sentinel(persona, version) {
        for (d, s) in server_random.iter_mut().skip(24).zip(sentinel.iter()) {
            *d = *s;
        }
    }

    let rules = &persona.server_hello.tls12_extensions;
    let listed = |t: u16| rules.iter().any(|r| r.ext_type.0 == t);
    let ems = listed(ext::EXTENDED_MASTER_SECRET) && ch.has_extension(ext::EXTENDED_MASTER_SECRET);
    let tickets = persona.sessions.tls12_tickets
        && listed(ext::SESSION_TICKET)
        && ch.has_extension(ext::SESSION_TICKET);
    let staple = listed(ext::STATUS_REQUEST)
        && ch.has_extension(ext::STATUS_REQUEST)
        && cert.ocsp_response.is_some();
    let mfl = if listed(ext::MAX_FRAGMENT_LENGTH) {
        neg::max_fragment_code(ch)
    } else {
        None
    };
    let rsl = if listed(ext::RECORD_SIZE_LIMIT) {
        neg::client_record_size_limit(ch)
    } else {
        None
    };

    let session_rule = if tickets {
        persona
            .server_hello
            .session_id_with_ticket
            .unwrap_or(persona.server_hello.session_id)
    } else {
        persona.server_hello.session_id
    };
    let session_id = match session_rule {
        SessionIdRule::Random { length } => {
            let mut b = vec![0u8; usize::from(length.min(32))];
            env.fill_random(&mut b);
            b
        }
        SessionIdRule::Empty => Vec::new(),
        SessionIdRule::Echo => ch.session_id.clone(),
    };

    let exts = neg::build_extensions(rules, ch, |rule| {
        let t = rule.ext_type.0;
        let data = rule.data.clone();
        match t {
            ext::SERVER_NAME => {
                let ack = match persona.sni.ack {
                    crate::persona::SniAck::Matched => sni_matched,
                    crate::persona::SniAck::Any => ch.sni.is_some(),
                };
                ack.then(Vec::new)
            }
            ext::EC_POINT_FORMATS => suite.uses_ecc().then(|| data.unwrap_or_else(|| vec![1, 0])),
            ext::RENEGOTIATION_INFO => Some(vec![0]),
            ext::EXTENDED_MASTER_SECRET => ems.then(Vec::new),
            ext::SESSION_TICKET => tickets.then(Vec::new),
            ext::STATUS_REQUEST => staple.then(Vec::new),
            ext::ALPN => alpn.as_deref().map(neg::alpn_body),
            ext::MAX_FRAGMENT_LENGTH => mfl.map(|c| vec![c]),
            ext::RECORD_SIZE_LIMIT => {
                if rule.when == When::IfOffered && rsl.is_none() {
                    return None;
                }
                Some(data.unwrap_or_else(|| {
                    persona
                        .records
                        .max_fragment
                        .saturating_add(1)
                        .to_be_bytes()
                        .to_vec()
                }))
            }
            ext::HEARTBEAT => Some(data.unwrap_or_else(|| vec![1])),
            ext::SUPPORTED_GROUPS => Some(data.unwrap_or_else(|| neg::groups_body(persona))),
            ext::SUPPORTED_VERSIONS | ext::KEY_SHARE | ext::COOKIE => None,
            _ => Some(data.unwrap_or_default()),
        }
    });

    // ServerHello
    let mut w = Writer::new();
    w.u16(version).bytes(&server_random).vec8(|w| {
        w.bytes(&session_id);
    });
    w.u16(suite.code).u8(0);
    if !exts.is_empty() || persona.server_hello.empty_extensions_block == EmptyExtensions::Empty {
        neg::encode_extensions(&mut w, &exts);
    }
    let sh_body = w
        .finish()
        .map_err(|_| Fail::internal("ServerHello encoding", persona))?;
    let server_hello = handshake_message(hs::SERVER_HELLO, &sh_body)
        .map_err(|_| Fail::internal("ServerHello encoding", persona))?;

    let ch_raw = conn.client_hello_raw.clone().unwrap_or_default();
    conn.transcript.extend_from_slice(&ch_raw);
    conn.queue_handshake(server_hello.clone());

    // Certificate
    let mut w = Writer::new();
    w.vec24(|w| {
        for c in &cert.chain {
            w.vec24(|w| {
                w.bytes(c);
            });
        }
    });
    let body = w
        .finish()
        .map_err(|_| Fail::internal("certificate chain too long", persona))?;
    conn.queue_handshake(
        handshake_message(hs::CERTIFICATE, &body)
            .map_err(|_| Fail::internal("Certificate", persona))?,
    );

    if staple && let Some(ocsp) = &cert.ocsp_response {
        let mut w = Writer::new();
        w.u8(1).vec24(|w| {
            w.bytes(ocsp);
        });
        let body = w
            .finish()
            .map_err(|_| Fail::internal("OCSP response too long", persona))?;
        conn.queue_handshake(
            handshake_message(hs::CERTIFICATE_STATUS, &body)
                .map_err(|_| Fail::internal("CertificateStatus", persona))?,
        );
    }

    let client_random = ch.random.clone();
    let mut ephemeral = None;
    let mut group = None;
    let mut sig_scheme = None;
    if suite.kx == Kx::Ecdhe {
        let g = choice
            .group
            .ok_or_else(|| Fail::internal("no group", persona))?;
        let eph = Ephemeral::generate(g, env)
            .ok_or_else(|| Fail::internal("group not implemented", persona))?;
        let mut params = Writer::new();
        params.u8(3).u16(g).vec8(|w| {
            w.bytes(&eph.public);
        });
        let params = params
            .finish()
            .map_err(|_| Fail::internal("ECDHE params", persona))?;
        let mut signed = client_random.clone();
        signed.extend_from_slice(&server_random);
        signed.extend_from_slice(&params);
        let mut w = Writer::new();
        w.bytes(&params);
        let sig_fail = |e: crate::keys::KeyError| {
            Fail::react(
                TlsErrorKind::Unimplemented {
                    what: format!("signature: {e}"),
                },
                &persona.reactions.no_common_signature,
            )
        };
        match choice.sig {
            Some(Sig12::Scheme(s)) => {
                let sig = cert.key.sign(s, &signed, env).map_err(sig_fail)?;
                w.u16(s).vec16(|w| {
                    w.bytes(&sig);
                });
                sig_scheme = Some(s);
            }
            Some(Sig12::Legacy) => {
                let sig = cert.key.sign_legacy(&signed).map_err(sig_fail)?;
                w.vec16(|w| {
                    w.bytes(&sig);
                });
            }
            None => {
                return Err(Fail::react(
                    TlsErrorKind::NoCommonSignature,
                    &persona.reactions.no_common_signature,
                ));
            }
        }
        let body = w
            .finish()
            .map_err(|_| Fail::internal("ServerKeyExchange", persona))?;
        conn.queue_handshake(
            handshake_message(hs::SERVER_KEY_EXCHANGE, &body)
                .map_err(|_| Fail::internal("ServerKeyExchange", persona))?,
        );
        ephemeral = Some(eph);
        group = Some(g);
    }
    conn.queue_handshake(
        handshake_message(hs::SERVER_HELLO_DONE, &[])
            .map_err(|_| Fail::internal("ServerHelloDone", persona))?,
    );
    conn.flush().await?;

    // ClientKeyExchange
    let cke = match conn.next_message().await? {
        Msg::Handshake {
            typ: hs::CLIENT_KEY_EXCHANGE,
            raw,
        } => raw,
        Msg::Handshake { typ, .. } => {
            return Err(conn.unexpected(crate::codes::content::HANDSHAKE, Some(typ)));
        }
        Msg::Ccs => return Err(conn.unexpected(crate::codes::content::CHANGE_CIPHER_SPEC, None)),
    };
    let bad_kx = || {
        Fail::react(
            TlsErrorKind::BadKeyExchange,
            &persona.reactions.bad_key_exchange,
        )
    };
    let mut r = Reader::new(cke.get(4..).unwrap_or(&[]));
    let premaster = match &ephemeral {
        Some(eph) => {
            let point = r.vec8().ok_or_else(bad_kx)?;
            if !r.is_empty() {
                return Err(bad_kx());
            }
            eph.agree(point).map_err(|_| bad_kx())?
        }
        None => {
            let ct = r.vec16().ok_or_else(bad_kx)?;
            if !r.is_empty() {
                return Err(bad_kx());
            }
            // RFC 5246 §7.4.7.1: never reveal whether decryption failed.
            let mut fallback = vec![0u8; 48];
            env.fill_random(&mut fallback);
            let cv = ch.legacy_version.0.to_be_bytes();
            if let (Some(a), Some(b)) = (cv.first(), cv.get(1)) {
                if let Some(x) = fallback.get_mut(0) {
                    *x = *a;
                }
                if let Some(x) = fallback.get_mut(1) {
                    *x = *b;
                }
            }
            match cert.key.decrypt_premaster(ct) {
                Some(pm) if pm.len() == 48 && pm.get(..2) == Some(&cv[..]) => pm,
                _ => fallback,
            }
        }
    };
    conn.transcript.extend_from_slice(&cke);

    let th_alg = transcript_alg(version, suite);
    let master = if ems {
        let session_hash = conn.transcript_hash(th_alg);
        prf(
            version,
            suite.prf,
            &premaster,
            b"extended master secret",
            &session_hash,
            48,
        )
    } else {
        let mut seed = client_random.clone();
        seed.extend_from_slice(&server_random);
        prf(version, suite.prf, &premaster, b"master secret", &seed, 48)
    };
    let keylog = vec![format!(
        "CLIENT_RANDOM {} {}",
        hex::encode(&client_random),
        hex::encode(&master)
    )];

    let (client_state, server_state) = key_states(
        version,
        suite,
        &master,
        &client_random,
        &server_random,
        persona,
    )
    .ok_or_else(|| Fail::internal("key setup", persona))?;

    // ChangeCipherSpec, then Finished under the new keys.
    match conn.next_message().await? {
        Msg::Ccs => {}
        Msg::Handshake { typ, .. } => {
            return Err(conn.unexpected(crate::codes::content::HANDSHAKE, Some(typ)));
        }
    }
    conn.read = client_state;
    let fin = match conn.next_message().await? {
        Msg::Handshake {
            typ: hs::FINISHED,
            raw,
        } => raw,
        Msg::Handshake { typ, .. } => {
            return Err(conn.unexpected(crate::codes::content::HANDSHAKE, Some(typ)));
        }
        Msg::Ccs => return Err(conn.unexpected(crate::codes::content::CHANGE_CIPHER_SPEC, None)),
    };
    let expected = prf(
        version,
        suite.prf,
        &master,
        b"client finished",
        &conn.transcript_hash(th_alg),
        12,
    );
    if !ct_eq(fin.get(4..).unwrap_or(&[]), &expected) {
        return Err(Fail::react(
            TlsErrorKind::BadFinished,
            &persona.reactions.bad_finished,
        ));
    }
    conn.transcript.extend_from_slice(&fin);

    if tickets {
        let mut ticket = vec![0u8; usize::from(persona.sessions.ticket_len)];
        env.fill_random(&mut ticket);
        let mut w = Writer::new();
        w.u32(persona.sessions.tls12_ticket_lifetime_hint)
            .vec16(|w| {
                w.bytes(&ticket);
            });
        let body = w
            .finish()
            .map_err(|_| Fail::internal("NewSessionTicket", persona))?;
        conn.queue_handshake(
            handshake_message(hs::NEW_SESSION_TICKET, &body)
                .map_err(|_| Fail::internal("NewSessionTicket", persona))?,
        );
    }
    conn.queue_ccs()?;
    conn.set_write(server_state)?;
    let verify = prf(
        version,
        suite.prf,
        &master,
        b"server finished",
        &conn.transcript_hash(th_alg),
        12,
    );
    conn.queue_handshake(
        handshake_message(hs::FINISHED, &verify)
            .map_err(|_| Fail::internal("Finished", persona))?,
    );
    conn.flush().await?;

    let mut max_fragment = usize::from(persona.records.max_fragment);
    if let Some(c) = mfl {
        max_fragment = max_fragment.min(neg::max_fragment_size(c));
    }
    if let Some(l) = rsl {
        max_fragment = max_fragment.min(l);
    }
    Ok(Established {
        version,
        suite: suite.code,
        group,
        sig_scheme,
        alpn,
        sni_matched,
        ems,
        hello_retry: false,
        server_hello_raw: server_hello,
        initial_client_hello_raw: None,
        keylog,
        tls13: None,
        max_fragment,
    })
}

/// Derives the client-to-server (read) and server-to-client (write) protection states.
pub(crate) fn key_states(
    version: u16,
    suite: &SuiteInfo,
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    persona: &crate::TlsPersona,
) -> Option<(DirState, DirState)> {
    let mac_len = suite.mac.key_len();
    let key_len = suite.bulk.key_len();
    let iv_len = suite.bulk.fixed_iv_len(version);
    let total = mac_len
        .checked_mul(2)?
        .checked_add(key_len.checked_mul(2)?)?
        .checked_add(iv_len.checked_mul(2)?)?;
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(client_random);
    let block = prf(version, suite.prf, master, b"key expansion", &seed, total);
    let mut r = Reader::new(&block);
    let c_mac = r.take(mac_len)?.to_vec();
    let s_mac = r.take(mac_len)?.to_vec();
    let c_key = r.take(key_len)?;
    let s_key = r.take(key_len)?;
    let c_iv = r.take(iv_len)?.to_vec();
    let s_iv = r.take(iv_len)?.to_vec();
    let make = |key: &[u8], mac_key: Vec<u8>, iv: Vec<u8>| -> Option<DirState> {
        let cipher = if suite.bulk.is_aead() {
            Cipher::Aead12 {
                key: AeadKey::new(suite.bulk, key).ok()?,
                fixed_iv: iv,
                explicit: persona.records.gcm_explicit_nonce,
            }
        } else {
            Cipher::Cbc {
                key: BlockKey::new(suite.bulk, key).ok()?,
                mac: suite.mac.hash()?,
                mac_key,
                chained_iv: if version <= 0x0301 { Some(iv) } else { None },
            }
        };
        Some(DirState { cipher, seq: 0 })
    };
    Some((make(c_key, c_mac, c_iv)?, make(s_key, s_mac, s_iv)?))
}
