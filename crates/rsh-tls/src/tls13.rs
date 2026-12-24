//! TLS 1.3 server handshake (RFC 8446): (EC)DHE, optional HelloRetryRequest, and PSK
//! resumption (`psk_dhe_ke`) when the persona asks for it. 0-RTT is refused.

use std::collections::HashSet;

use crate::codec::{Writer, handshake_message};
use crate::codes::ExtensionType;
use crate::codes::{content, ext, hs};
use crate::conn::{Conn, Fail, Msg};
use crate::crypto::{HashAlg, ct_eq, derive_secret, hkdf_expand_label, hkdf_extract, hmac};
use crate::error::TlsErrorKind;
use crate::hello::ClientHelloInfo;
use crate::identity::ServerIdentity;
use crate::kx;
use crate::negotiate as neg;
use crate::persona::{CompatCcs, ExtensionRule, Preference, Reaction, TlsPersona, When};
use crate::psk;
use crate::record::{AeadKey, Cipher, DirState};
use crate::server::{Established, Tls13Keys};
use crate::session::{SessionCache, SessionKey, StoredSession, Ticket13};
use crate::suites::{Bulk, SuiteInfo};

/// `ServerHello.random` of a HelloRetryRequest (SHA-256 of "HelloRetryRequest").
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Handshake-stage secrets of the RFC 8446 §7.1 key schedule.
pub(crate) struct HandshakeSecrets {
    pub handshake_secret: Vec<u8>,
    pub client: Vec<u8>,
    pub server: Vec<u8>,
}

/// Derives the handshake secret and both handshake traffic secrets from the PSK (when
/// resuming), the (EC)DHE shared secret and the transcript hash through ServerHello.
pub(crate) fn handshake_secrets(
    hash: HashAlg,
    psk: Option<&[u8]>,
    shared: &[u8],
    th_server_hello: &[u8],
) -> HandshakeSecrets {
    let zeros = vec![0u8; hash.output_len()];
    let empty_hash = hash.hash(&[]);
    let early = hkdf_extract(hash, &[], psk.unwrap_or(&zeros));
    let derived = derive_secret(hash, &early, b"derived", &empty_hash);
    let handshake_secret = hkdf_extract(hash, &derived, shared);
    let client = derive_secret(hash, &handshake_secret, b"c hs traffic", th_server_hello);
    let server = derive_secret(hash, &handshake_secret, b"s hs traffic", th_server_hello);
    HandshakeSecrets {
        handshake_secret,
        client,
        server,
    }
}

/// Application-stage secrets of the key schedule.
pub(crate) struct AppSecrets {
    pub client: Vec<u8>,
    pub server: Vec<u8>,
    pub exporter: Vec<u8>,
}

/// Derives both application traffic secrets and the exporter secret from
/// the handshake secret and the transcript hash through the server Finished.
pub(crate) fn app_secrets(
    hash: HashAlg,
    handshake_secret: &[u8],
    th_server_finished: &[u8],
) -> AppSecrets {
    let zeros = vec![0u8; hash.output_len()];
    let empty_hash = hash.hash(&[]);
    let derived = derive_secret(hash, handshake_secret, b"derived", &empty_hash);
    let master = hkdf_extract(hash, &derived, &zeros);
    AppSecrets {
        client: derive_secret(hash, &master, b"c ap traffic", th_server_finished),
        server: derive_secret(hash, &master, b"s ap traffic", th_server_finished),
        exporter: derive_secret(hash, &master, b"exp master", th_server_finished),
    }
}

/// Finished `verify_data` for a traffic secret and transcript hash (RFC 8446 §4.4.4).
pub(crate) fn finished_verify_data(
    hash: HashAlg,
    traffic_secret: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let key = hkdf_expand_label(hash, traffic_secret, b"finished", &[], hash.output_len());
    hmac(hash, &key, &[transcript_hash])
}

/// Protection state from a TLS 1.3 traffic secret.
pub(crate) fn traffic_state(hash: HashAlg, bulk: Bulk, secret: &[u8]) -> Option<DirState> {
    let key = hkdf_expand_label(hash, secret, b"key", &[], bulk.key_len());
    let iv: [u8; 12] = hkdf_expand_label(hash, secret, b"iv", &[], 12)
        .try_into()
        .ok()?;
    Some(DirState {
        cipher: Cipher::Aead13 {
            key: AeadKey::new(bulk, &key).ok()?,
            iv,
        },
        seq: 0,
    })
}

pub(crate) enum GroupDecision {
    /// Use the client's share for this group.
    Share(u16),
    /// Ask for this group with a HelloRetryRequest.
    Retry(u16),
    None,
}

pub(crate) fn decide_group(persona: &TlsPersona, ch: &ClientHelloInfo) -> GroupDecision {
    if !persona.group_tuples.is_empty() {
        return decide_by_tuples(persona, ch);
    }
    let common = neg::common_groups(persona, ch);
    let shares: Vec<u16> = ch.key_shares.iter().map(|k| k.group.0).collect();
    let Some(best) = common.first().copied() else {
        return GroupDecision::None;
    };
    if shares.contains(&best) {
        return GroupDecision::Share(best);
    }
    if persona.hello_retry.enabled
        && persona.hello_retry.prefer_server_group
        && persona.group_preference == Preference::Server
    {
        return GroupDecision::Retry(best);
    }
    if let Some(g) = common.iter().copied().find(|g| shares.contains(g)) {
        return GroupDecision::Share(g);
    }
    if persona.hello_retry.enabled {
        GroupDecision::Retry(best)
    } else {
        GroupDecision::None
    }
}

/// `group_tuples`: a usable share of the best tuple that holds a group the client lists, or a
/// retry for one of that tuple.
fn decide_by_tuples(persona: &TlsPersona, ch: &ClientHelloInfo) -> GroupDecision {
    let usable = |g: u16| persona.groups.iter().any(|p| p.0 == g) && kx::is_implemented(g);
    let mut tuples: Vec<Vec<u16>> = persona
        .group_tuples
        .iter()
        .map(|t| t.iter().map(|g| g.0).filter(|g| usable(*g)).collect())
        .collect();
    tuples.extend(
        persona
            .groups
            .iter()
            .filter(|g| usable(g.0) && !persona.group_tuples.iter().any(|t| t.contains(g)))
            .map(|g| vec![g.0]),
    );
    let listed: Vec<u16> = ch.supported_groups.iter().map(|g| g.0).collect();
    let shares: Vec<u16> = ch.key_shares.iter().map(|k| k.group.0).collect();
    let order = neg::equal_order(persona);
    for tuple in &tuples {
        let candidates = neg::ordered_common(tuple, &listed, order);
        let Some(best) = candidates.first().copied() else {
            continue;
        };
        let shared = match order {
            Preference::Server => candidates.iter().copied().find(|g| shares.contains(g)),
            Preference::Client => shares.iter().copied().find(|g| candidates.contains(g)),
        };
        match shared {
            Some(g) => return GroupDecision::Share(g),
            None if persona.hello_retry.enabled => return GroupDecision::Retry(best),
            None => {}
        }
    }
    GroupDecision::None
}

fn missing(persona: &TlsPersona, t: u16) -> Fail {
    Fail::react(
        TlsErrorKind::MissingExtension {
            ext_type: ExtensionType(t),
        },
        &persona.reactions.missing_extension,
    )
}

fn check_hello(persona: &TlsPersona, ch: &ClientHelloInfo) -> Result<(), Fail> {
    // A hello that may resume needs signature_algorithms only if it does not.
    let may_resume = persona.sessions.tls13_psk_resumption && ch.has_extension(ext::PRE_SHARED_KEY);
    for t in [
        ext::SUPPORTED_GROUPS,
        ext::KEY_SHARE,
        ext::SIGNATURE_ALGORITHMS,
    ] {
        if !ch.has_extension(t) && !(may_resume && t == ext::SIGNATURE_ALGORITHMS) {
            return Err(missing(persona, t));
        }
    }
    if ch.compression_methods != [0] {
        return Err(Fail::react(
            TlsErrorKind::NoNullCompression,
            &persona.reactions.no_null_compression,
        ));
    }
    Ok(())
}

/// `reactions.unlisted_key_share`.
pub(crate) fn check_key_shares(persona: &TlsPersona, ch: &ClientHelloInfo) -> Result<(), Fail> {
    match &persona.reactions.unlisted_key_share {
        Some(reaction) if *reaction != Reaction::Continue => {
            // Both lists are the client's: a set, so that the work is their sum.
            let listed: HashSet<u16> = ch.supported_groups.iter().map(|g| g.0).collect();
            if ch.key_shares.iter().all(|k| listed.contains(&k.group.0)) {
                Ok(())
            } else {
                Err(Fail::react(TlsErrorKind::BadKeyExchange, reaction))
            }
        }
        _ => Ok(()),
    }
}

/// `reactions.second_hello_without_versions` and `reactions.second_hello_violation`.
fn check_second_hello(persona: &TlsPersona, ch: &ClientHelloInfo) -> Result<(), Fail> {
    let reactions = &persona.reactions;
    let offers_tls13 = ch.supported_versions.iter().any(|v| v.0 == 0x0304);
    let changed = ch.key_shares.len() != 1 || ch.has_extension(ext::EARLY_DATA);
    for (broken, rule) in [
        (!offers_tls13, &reactions.second_hello_without_versions),
        (changed, &reactions.second_hello_violation),
    ] {
        if let (true, Some(reaction)) = (broken, rule)
            && *reaction != Reaction::Continue
        {
            return Err(Fail::react(TlsErrorKind::BadKeyExchange, reaction));
        }
    }
    Ok(())
}

fn want_compat_ccs(persona: &TlsPersona, ch: &ClientHelloInfo) -> bool {
    match persona.records.tls13_compat_ccs {
        CompatCcs::Never => false,
        CompatCcs::Always => true,
        CompatCcs::IfClientSessionId => !ch.session_id.is_empty(),
    }
}

fn enc<T>(
    r: Result<T, crate::codec::Overflow>,
    persona: &TlsPersona,
    what: &str,
) -> Result<T, Fail> {
    r.map_err(|_| Fail::internal(format!("{what} encoding"), persona))
}

/// Encodes a ServerHello or HelloRetryRequest.
fn server_hello_message(
    random: &[u8],
    ch: &ClientHelloInfo,
    suite: u16,
    exts: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>, crate::codec::Overflow> {
    let mut w = Writer::new();
    w.u16(0x0303).bytes(random).vec8(|w| {
        w.bytes(&ch.session_id);
    });
    w.u16(suite).u8(0);
    neg::encode_extensions(&mut w, exts);
    handshake_message(hs::SERVER_HELLO, &w.finish()?)
}

/// RFC 8446 §5.1: a message that is followed by a change of keys ends its record. A hello that
/// does not is refused before anything is answered, a HelloRetryRequest included, as OpenSSL
/// 3.0.13 does.
fn ends_its_record<S: rsh_base::Io>(conn: &Conn<'_, S>) -> Result<(), Fail> {
    if conn.hs_buf.is_empty() {
        Ok(())
    } else {
        Err(conn.unexpected(content::HANDSHAKE, None))
    }
}

pub(crate) async fn handshake<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &ServerIdentity,
    first: ClientHelloInfo,
    cache: Option<&SessionCache>,
) -> Result<Established, Fail> {
    let persona = conn.persona;
    let env = conn.env;
    conn.version = Some(0x0304);
    ends_its_record(conn)?;
    check_hello(persona, &first)?;

    let suite: &'static SuiteInfo = neg::select_suite_13(persona, &first).ok_or_else(|| {
        Fail::react(
            TlsErrorKind::NoCommonCipher,
            &persona.reactions.no_common_cipher,
        )
    })?;
    check_key_shares(persona, &first)?;
    let hash = suite.prf;
    let mut ch = first;
    let mut ch_raw = conn.client_hello_raw.clone().unwrap_or_default();
    let mut ccs_sent = false;
    let mut hello_retry = false;
    let mut initial_client_hello_raw = None;

    let group = match decide_group(persona, &ch) {
        GroupDecision::Share(g) => g,
        GroupDecision::None => {
            return Err(Fail::react(
                TlsErrorKind::NoCommonGroup,
                &persona.reactions.no_common_group,
            ));
        }
        GroupDecision::Retry(g) => {
            // A persona that would refuse the hello's protocols refuses them now; a warning
            // is left for the flight after the retry.
            if persona.alpn.before_hello_retry {
                neg::pick_alpn(persona, &ch)?;
            }
            // Transcript restarts with message_hash(ClientHello1).
            let h1 = hash.hash(&ch_raw);
            let mut synthetic = vec![hs::MESSAGE_HASH, 0, 0];
            synthetic.push(u8::try_from(h1.len()).unwrap_or(0));
            synthetic.extend_from_slice(&h1);
            conn.transcript = synthetic;
            let mut cookie = vec![0u8; usize::from(persona.hello_retry.cookie_len)];
            env.fill_random(&mut cookie);
            let exts = neg::build_extensions(&persona.hello_retry.extensions, &ch, |rule| {
                let data = rule.data.clone();
                match rule.ext_type.0 {
                    ext::SUPPORTED_VERSIONS => Some(vec![0x03, 0x04]),
                    ext::KEY_SHARE => Some(g.to_be_bytes().to_vec()),
                    ext::COOKIE => {
                        if cookie.is_empty() {
                            return None;
                        }
                        let mut w = Writer::new();
                        w.vec16(|w| {
                            w.bytes(&cookie);
                        });
                        w.finish().ok()
                    }
                    _ => Some(data.unwrap_or_default()),
                }
            });
            // Mandatory HRR extensions are always "offered" in a TLS 1.3 hello.
            let hrr = enc(
                server_hello_message(&HRR_RANDOM, &ch, suite.code, &exts),
                persona,
                "HelloRetryRequest",
            )?;
            conn.queue_handshake(hrr);
            if want_compat_ccs(persona, &ch) {
                conn.queue_ccs()?;
                ccs_sent = true;
            }
            conn.flush().await?;
            hello_retry = true;
            initial_client_hello_raw = Some(ch_raw.clone());
            if ch.has_extension(ext::EARLY_DATA) {
                conn.early_data_budget = persona.limits.max_early_data;
            }

            // Second ClientHello (a compatibility CCS may precede it).
            let raw2 = loop {
                match conn.next_message().await? {
                    Msg::Ccs => continue,
                    Msg::Handshake {
                        typ: hs::CLIENT_HELLO,
                        raw,
                    } => break raw,
                    Msg::Handshake { typ, .. } => {
                        return Err(conn.unexpected(content::HANDSHAKE, Some(typ)));
                    }
                }
            };
            let record_version = conn.client_record_version.unwrap_or(0x0301);
            let ch2 =
                crate::server::parse_hello(persona, raw2.get(4..).unwrap_or(&[]), record_version)
                    .map_err(|(fail, _)| fail)?;
            conn.early_data_budget = 0;
            conn.client_hello = Some(Box::new(ch2.clone()));
            conn.client_hello_raw = Some(raw2.clone());
            ends_its_record(conn)?;
            // What is refused of a first ClientHello is refused of the second.
            crate::server::check_framing(persona, &ch2)?;
            crate::server::check_oddities(conn, &ch2, 0x0304)?;
            check_hello(persona, &ch2)?;
            check_key_shares(persona, &ch2)?;
            check_second_hello(persona, &ch2)?;
            let bad = || {
                Fail::react(
                    TlsErrorKind::BadKeyExchange,
                    &persona.reactions.bad_key_exchange,
                )
            };
            if !ch2.key_shares.iter().any(|k| k.group.0 == g)
                || !ch2.supported_versions.iter().any(|v| v.0 == 0x0304)
                || !ch2.offers_suite(suite.code)
            {
                return Err(bad());
            }
            if !cookie.is_empty() {
                let mut w = Writer::new();
                w.vec16(|w| {
                    w.bytes(&cookie);
                });
                if ch2.extension(ext::COOKIE) != w.finish().ok().as_deref() {
                    return Err(bad());
                }
            }
            ch = ch2;
            ch_raw = raw2;
            g
        }
    };
    let resumption = if persona.sessions.tls13_psk_resumption {
        psk::select(&psk::Offer {
            persona,
            cache,
            env,
            hello: &ch,
            hello_raw: &ch_raw,
            transcript: &conn.transcript,
            suite,
        })?
    } else {
        None
    };
    conn.transcript.extend_from_slice(&ch_raw);

    let (entry, sni_matched) = neg::select_identity(conn, identity, &ch)?;
    let alpn = neg::select_alpn(conn, &ch)?;
    // A resumed handshake proves knowledge of the PSK instead of holding a certificate.
    let auth = match resumption {
        Some(_) => None,
        None => {
            if !ch.has_extension(ext::SIGNATURE_ALGORITHMS) {
                return Err(missing(persona, ext::SIGNATURE_ALGORITHMS));
            }
            Some(neg::select_sig_13(persona, &ch, entry).ok_or_else(|| {
                Fail::react(
                    TlsErrorKind::NoCommonSignature,
                    &persona.reactions.no_common_signature,
                )
            })?)
        }
    };

    let share = ch
        .key_shares
        .iter()
        .find(|k| k.group.0 == group)
        .ok_or_else(|| {
            Fail::react(
                TlsErrorKind::BadKeyExchange,
                &persona.reactions.bad_key_exchange,
            )
        })?;
    if !kx::is_implemented(group) {
        return Err(Fail::internal("group not implemented", persona));
    }
    let exponent_bits = persona
        .dhe
        .as_ref()
        .map(|d| usize::from(d.exponent_bits))
        .unwrap_or(0);
    let (server_share, shared) = kx::respond13(group, &share.key_exchange, exponent_bits, env)
        .map_err(|_| {
            Fail::react(
                TlsErrorKind::BadKeyExchange,
                &persona.reactions.bad_key_exchange,
            )
        })?;

    let mut server_random = [0u8; 32];
    env.fill_random(&mut server_random);
    let exts = neg::build_extensions(&persona.server_hello.tls13_extensions, &ch, |rule| {
        let data = rule.data.clone();
        match rule.ext_type.0 {
            ext::SUPPORTED_VERSIONS => Some(vec![0x03, 0x04]),
            ext::KEY_SHARE => {
                let mut w = Writer::new();
                w.u16(group).vec16(|w| {
                    w.bytes(&server_share);
                });
                w.finish().ok()
            }
            ext::COOKIE => None,
            ext::PRE_SHARED_KEY => resumption.as_ref().map(|r| r.index.to_be_bytes().to_vec()),
            _ => Some(data.unwrap_or_default()),
        }
    });
    let server_hello = enc(
        server_hello_message(&server_random, &ch, suite.code, &exts),
        persona,
        "ServerHello",
    )?;
    conn.queue_handshake(server_hello.clone());
    if !ccs_sent && want_compat_ccs(persona, &ch) {
        conn.queue_ccs()?;
    }

    // Handshake secrets.
    let th_sh = conn.transcript_hash(hash);
    let HandshakeSecrets {
        handshake_secret: hs_secret,
        client: c_hs,
        server: s_hs,
    } = handshake_secrets(
        hash,
        resumption.as_ref().map(|r| r.psk.as_slice()),
        &shared,
        &th_sh,
    );
    let s_state = traffic_state(hash, suite.bulk, &s_hs)
        .ok_or_else(|| Fail::internal("key setup", persona))?;
    let c_state = traffic_state(hash, suite.bulk, &c_hs)
        .ok_or_else(|| Fail::internal("key setup", persona))?;
    conn.set_write(s_state)?;

    // EncryptedExtensions.
    let ee_rules: &[ExtensionRule] = resumption
        .as_ref()
        .and(persona.encrypted_extensions_resumption.as_deref())
        .unwrap_or(&persona.encrypted_extensions);
    // A resumed session keeps the length it was made with: the hello's counts for nothing.
    let carried = resumption.as_ref().map(|r| r.max_fragment);
    let mfl = carried
        .unwrap_or_else(|| neg::max_fragment_code(&ch))
        .filter(|_| {
            ee_rules
                .iter()
                .any(|r| r.ext_type.0 == ext::MAX_FRAGMENT_LENGTH)
        });
    if carried.is_some() {
        conn.resume_fragment_length(mfl);
    }
    let rsl = neg::client_record_size_limit(&ch).filter(|_| {
        ee_rules
            .iter()
            .any(|r| r.ext_type.0 == ext::RECORD_SIZE_LIMIT)
    });
    let carried_type = carried.flatten().map(|_| ext::MAX_FRAGMENT_LENGTH);
    let ee_exts = neg::build_extensions_carrying(ee_rules, &ch, carried_type, |rule| {
        let data = rule.data.clone();
        match rule.ext_type.0 {
            ext::SERVER_NAME => neg::acknowledges_name(persona, &ch, sni_matched).then(Vec::new),
            ext::ALPN => alpn.as_deref().map(neg::alpn_body),
            ext::SUPPORTED_GROUPS => {
                let body = data.unwrap_or_else(|| neg::groups_body(persona));
                // The list's first entry follows its two-byte length.
                let preferred = body.get(2..4) == Some(&group.to_be_bytes()[..]);
                (!(preferred && persona.omit_supported_groups_if_preferred)).then_some(body)
            }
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
            // status_request and signed_certificate_timestamp in this list mean "in the leaf
            // CertificateEntry".
            ext::STATUS_REQUEST
            | ext::SCT
            | ext::SUPPORTED_VERSIONS
            | ext::KEY_SHARE
            | ext::COOKIE => None,
            _ => Some(data.unwrap_or_default()),
        }
    });
    let mut w = Writer::new();
    neg::encode_extensions(&mut w, &ee_exts);
    let ee = enc(
        handshake_message(
            hs::ENCRYPTED_EXTENSIONS,
            &enc(w.finish(), persona, "EncryptedExtensions")?,
        ),
        persona,
        "EncryptedExtensions",
    )?;
    conn.queue_handshake(ee);

    let sig_scheme = auth.as_ref().map(|(scheme, _)| *scheme);
    if let Some((sig_scheme, cert)) = auth {
        // Certificate. The leaf entry carries, in persona order, the OCSP staple and the SCT
        // list the client asked for.
        let mut leaf_exts: Vec<(u16, Vec<u8>)> = Vec::new();
        for rule in &persona.encrypted_extensions {
            let t = rule.ext_type.0;
            if !matches!(t, ext::STATUS_REQUEST | ext::SCT) || !neg::offered(&ch, t) {
                continue;
            }
            if t == ext::STATUS_REQUEST
                && let Some(ocsp) = &cert.ocsp_response
            {
                let mut b = Writer::new();
                b.u8(1).vec24(|w| {
                    w.bytes(ocsp);
                });
                leaf_exts.push((t, enc(b.finish(), persona, "CertificateStatus")?));
            }
            if t == ext::SCT
                && let Some(list) = rule.data.as_ref().or(cert.sct_list.as_ref())
            {
                leaf_exts.push((t, list.clone()));
            }
        }
        let mut w = Writer::new();
        w.u8(0).vec24(|w| {
            for (i, c) in cert.chain.iter().enumerate() {
                w.vec24(|w| {
                    w.bytes(c);
                });
                w.vec16(|w| {
                    if i == 0 {
                        for (t, body) in &leaf_exts {
                            w.u16(*t).vec16(|w| {
                                w.bytes(body);
                            });
                        }
                    }
                });
            }
        });
        let certificate = enc(
            handshake_message(hs::CERTIFICATE, &enc(w.finish(), persona, "Certificate")?),
            persona,
            "Certificate",
        )?;
        conn.queue_handshake(certificate);

        // CertificateVerify.
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        signed.extend_from_slice(&conn.transcript_hash(hash));
        let sig = cert.key.sign(sig_scheme, &signed, env).map_err(|e| {
            Fail::react(
                TlsErrorKind::Unimplemented {
                    what: format!("signature: {e}"),
                },
                &persona.reactions.no_common_signature,
            )
        })?;
        let mut w = Writer::new();
        w.u16(sig_scheme).vec16(|w| {
            w.bytes(&sig);
        });
        let cv = enc(
            handshake_message(
                hs::CERTIFICATE_VERIFY,
                &enc(w.finish(), persona, "CertificateVerify")?,
            ),
            persona,
            "CertificateVerify",
        )?;
        conn.queue_handshake(cv);
    }

    // Finished.
    let s_verify = finished_verify_data(hash, &s_hs, &conn.transcript_hash(hash));
    conn.queue_handshake(enc(
        handshake_message(hs::FINISHED, &s_verify),
        persona,
        "Finished",
    )?);
    conn.flush().await?;

    // Application secrets (transcript through server Finished).
    let th_sf = conn.transcript_hash(hash);
    let AppSecrets {
        client: c_ap,
        server: s_ap,
        exporter,
        ..
    } = app_secrets(hash, &hs_secret, &th_sf);
    // Everything after the server's Finished, alerts about the client's flight included, is
    // under the application keys (RFC 8446 §7.3).
    conn.set_write(
        traffic_state(hash, suite.bulk, &s_ap)
            .ok_or_else(|| Fail::internal("key setup", persona))?,
    )?;

    // Client Finished.
    conn.read = c_state;
    if ch.has_extension(ext::EARLY_DATA) {
        conn.early_data_budget = persona.limits.max_early_data;
    }
    let mut ccs_seen = 0u32;
    let fin = loop {
        match conn.next_message().await? {
            Msg::Ccs => {
                ccs_seen = ccs_seen.saturating_add(1);
                if ccs_seen > 1 {
                    let unexpected = || conn.unexpected(content::CHANGE_CIPHER_SPEC, None);
                    match &persona.reactions.tls13_repeated_ccs {
                        Some(Reaction::Continue)
                            if ccs_seen <= persona.limits.max_empty_records => {}
                        Some(Reaction::Continue) | None => return Err(unexpected()),
                        Some(reaction) => {
                            return Err(Fail::react(unexpected().kind, reaction));
                        }
                    }
                }
            }
            Msg::Handshake {
                typ: hs::FINISHED,
                raw,
            } => break raw,
            Msg::Handshake { typ, .. } => {
                return Err(conn.unexpected(content::HANDSHAKE, Some(typ)));
            }
        }
    };
    conn.early_data_budget = 0;
    // The application keys follow the Finished: nothing else may share its record.
    ends_its_record(conn)?;
    let c_verify = finished_verify_data(hash, &c_hs, &th_sf);
    let sent = fin.get(4..).unwrap_or(&[]);
    if !ct_eq(sent, &c_verify) {
        return Err(Fail::react(
            TlsErrorKind::BadFinished,
            persona.reactions.for_finished(sent.len(), c_verify.len()),
        ));
    }
    conn.transcript.extend_from_slice(&fin);

    conn.read = traffic_state(hash, suite.bulk, &c_ap)
        .ok_or_else(|| Fail::internal("key setup", persona))?;

    // NewSessionTicket messages. The tickets are opaque random bytes of the persona's length;
    // with resumption on, each names a session in the cache.
    let rules = &persona.sessions;
    let ticket_count = resumption
        .as_ref()
        .and(rules.tls13_ticket_count_on_resumption)
        .unwrap_or(rules.tls13_ticket_count);
    let store = cache.filter(|_| rules.tls13_psk_resumption && rules.tls13_ticket_lifetime > 0);
    let resumption_master =
        psk::resumption_master_secret(hash, &hs_secret, &conn.transcript_hash(hash));
    let issued_ms = psk::unix_millis(env);
    let origin_ms = resumption.as_ref().map_or(issued_ms, |r| r.origin_ms);
    let lifetime = match resumption {
        Some(_) if rules.tls13_resumption_lifetime_remaining => {
            psk::remaining_lifetime(rules, origin_ms, issued_ms)
        }
        _ => rules.tls13_ticket_lifetime,
    };
    for i in 0..ticket_count {
        let mut age_add = [0u8; 4];
        env.fill_random(&mut age_add);
        let ticket = identity.new_ticket(
            persona.sessions.ticket_len,
            persona.sessions.ticket_key_name_len,
            env,
        );
        let nonce_len = usize::from(persona.sessions.tls13_ticket_nonce_len);
        let counter = u64::from(i).to_be_bytes();
        let mut nonce = vec![0u8; nonce_len];
        for (d, s) in nonce.iter_mut().rev().zip(counter.iter().rev()) {
            *d = *s;
        }
        let mut w = Writer::new();
        w.u32(lifetime).bytes(&age_add);
        w.vec8(|w| {
            w.bytes(&nonce);
        });
        w.vec16(|w| {
            w.bytes(&ticket);
        });
        w.vec16(|_| {});
        let nst = enc(
            handshake_message(
                hs::NEW_SESSION_TICKET,
                &enc(w.finish(), persona, "NewSessionTicket")?,
            ),
            persona,
            "NewSessionTicket",
        )?;
        conn.queue_handshake(nst);
        if let Some(cache) = store {
            cache.insert(
                SessionKey::Ticket13(&ticket),
                StoredSession {
                    persona: persona.name.clone(),
                    version: 0x0304,
                    suite: suite.code,
                    master: psk::ticket_psk(hash, &resumption_master, &nonce),
                    ems: false,
                    ticket13: Some(Ticket13 {
                        age_add: u32::from_be_bytes(age_add),
                        issued_ms,
                        origin_ms,
                    }),
                    created: rsh_base::unix_seconds(env),
                    max_fragment: mfl,
                    sni: ch.sni.clone(),
                },
            );
        }
    }
    conn.flush().await?;

    let cr = hex::encode(&ch.random);
    let keylog = vec![
        format!(
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr} {}",
            hex::encode(&c_hs)
        ),
        format!(
            "SERVER_HANDSHAKE_TRAFFIC_SECRET {cr} {}",
            hex::encode(&s_hs)
        ),
        format!("CLIENT_TRAFFIC_SECRET_0 {cr} {}", hex::encode(&c_ap)),
        format!("SERVER_TRAFFIC_SECRET_0 {cr} {}", hex::encode(&s_ap)),
        format!("EXPORTER_SECRET {cr} {}", hex::encode(&exporter)),
    ];
    let mut max_fragment = usize::from(persona.records.max_fragment);
    if let Some(c) = mfl {
        max_fragment = max_fragment.min(neg::max_fragment_size(c));
    }
    if let Some(l) = rsl {
        // RFC 8449: the limit counts the content type byte in TLS 1.3.
        max_fragment = max_fragment.min(l.saturating_sub(1));
    }
    if hello_retry {
        conn.client_hello = Some(Box::new(ch.clone()));
    }
    Ok(Established {
        version: 0x0304,
        suite: suite.code,
        group: Some(group),
        sig_scheme,
        alpn,
        sni_matched,
        ems: false,
        hello_retry,
        server_hello_raw: server_hello,
        initial_client_hello_raw,
        keylog,
        tls13: Some(Tls13Keys {
            hash,
            bulk: suite.bulk,
            client_secret: c_ap,
            server_secret: s_ap,
        }),
        max_fragment,
        resumed: resumption.is_some(),
        secure_renegotiation: false,
        client_verify: Vec::new(),
        server_verify: Vec::new(),
    })
}
