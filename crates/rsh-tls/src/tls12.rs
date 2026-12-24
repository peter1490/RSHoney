//! TLS 1.0, 1.1 and 1.2 server handshake: full handshake (ECDHE, DHE or static RSA), the
//! abbreviated handshake of session-ID and ticket resumption, and RFC 5746 renegotiation.
//!
//! The handshake is a synchronous state machine ([`Server12`]) fed with handshake messages;
//! it answers with [`Out`] steps (records to queue, key changes, flushes). [`handshake`]
//! drives it over a [`Conn`] for the initial handshake; the established stream drives the
//! same machine for a renegotiation under the current keys.

use rsh_base::Env;

use crate::codec::{Reader, Writer, handshake_message};
use crate::codes::{content, ext, hs, scsv};
use crate::conn::{Conn, Fail, Msg};
use crate::crypto::{HashAlg, ct_eq, prf};
use crate::error::TlsErrorKind;
use crate::hello::ClientHelloInfo;
use crate::identity::{CertifiedKey, ServerIdentity};
use crate::keys::PrivateKey;
use crate::kx::{self, DhKey, Ephemeral};
use crate::negotiate::{self as neg, Sig12};
use crate::persona::{
    EmptyExtensions, ExtensionRule, MissingSignatureAlgorithms, RandomRule, SessionIdRule,
    TlsPersona, When,
};
use crate::record::{AeadKey, BlockKey, Cipher, DirState};
use crate::server::Established;
use crate::session::{SessionCache, SessionKey, StoredSession};
use crate::suites::{self, Auth, Kx, SuiteInfo};

/// Hash used for the TLS ≤ 1.2 handshake transcript.
fn transcript_alg(version: u16, suite: &SuiteInfo) -> HashAlg {
    if version >= 0x0303 {
        suite.prf
    } else {
        HashAlg::Md5Sha1
    }
}

/// Everything a TLS ≤ 1.2 handshake reads besides the messages themselves.
pub(crate) struct Ctx<'a> {
    pub persona: &'a TlsPersona,
    pub identity: &'a ServerIdentity,
    pub env: &'a dyn Env,
    /// Where resumable sessions live (no cache: every handshake is a full one).
    pub cache: Option<&'a SessionCache>,
    /// The previous handshake's binding, when this handshake is a renegotiation.
    pub reneg: Option<&'a RenegBinding>,
}

/// What a renegotiation is bound to (RFC 5746 §3.1).
#[derive(Clone, Debug, Default)]
pub(crate) struct RenegBinding {
    /// The previous handshake negotiated `renegotiation_info`.
    pub secure: bool,
    /// `verify_data` of the client's last Finished.
    pub client_verify: Vec<u8>,
    /// `verify_data` of the server's last Finished.
    pub server_verify: Vec<u8>,
}

/// One step for the transport, applied in order.
pub(crate) enum Out {
    /// A handshake message (header included) to queue under the current write state.
    Handshake(Vec<u8>),
    /// A ChangeCipherSpec record.
    Ccs,
    /// A warning alert (a reaction that lets the handshake continue).
    Warning(u8),
    /// New write protection (queued records are sealed with the old one first).
    SetWrite(DirState),
    /// New read protection, for the records after the client's ChangeCipherSpec.
    SetRead(DirState),
    /// Send everything queued.
    Flush,
    /// The `max_fragment_length` of a resumed session, for what follows.
    FragmentLength(Option<u8>),
}

/// The machine's answer to one message.
pub(crate) struct Step {
    pub outs: Vec<Out>,
    /// The handshake completed.
    pub done: Option<Box<Established>>,
}

/// How the client asked to resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResumeKind {
    Id,
    Ticket,
}

/// Parameters fixed by the ServerHello.
struct Hello {
    version: u16,
    suite: &'static SuiteInfo,
    client_random: Vec<u8>,
    server_random: [u8; 32],
    /// `ServerHello.session_id` as sent.
    session_id: Vec<u8>,
    /// The session ID is ours (random rule) and may be cached.
    cacheable_id: bool,
    /// When the resumed session was made (`None` for a full handshake).
    created: Option<u64>,
    ems: bool,
    /// Encrypt-then-MAC (RFC 7366) was negotiated: a CBC suite and both sides' extension.
    etm: bool,
    /// The opaque ticket issued in this handshake, if any.
    ticket: Option<Vec<u8>>,
    /// A NewSessionTicket is issued in a full handshake.
    issue_ticket: bool,
    alpn: Option<Vec<u8>>,
    sni: Option<String>,
    sni_matched: bool,
    secure_reneg: bool,
    server_hello_raw: Vec<u8>,
    max_fragment: usize,
    /// The `max_fragment_length` code acknowledged, kept with the session.
    max_fragment_code: Option<u8>,
    group: Option<u16>,
    sig_scheme: Option<u16>,
    resumed: bool,
    /// `ClientHello.legacy_version` (static-RSA premaster check).
    client_version: u16,
}

/// The server's half of the key exchange of a full handshake.
enum Kx12 {
    Ecdhe(Ephemeral),
    Dhe(DhKey),
    Rsa(PrivateKey),
}

struct Keys {
    master: Vec<u8>,
    client: Option<DirState>,
    /// Server protection still to install (full handshake), `None` once sent.
    server: Option<DirState>,
    /// The server's `verify_data` when it was already sent (abbreviated handshake).
    server_verify: Option<Vec<u8>>,
}

enum State {
    AwaitKeyExchange { hello: Box<Hello>, kx: Box<Kx12> },
    AwaitCcs { hello: Box<Hello>, keys: Box<Keys> },
    AwaitFinished { hello: Box<Hello>, keys: Box<Keys> },
    Done,
}

/// A TLS ≤ 1.2 server handshake in progress.
pub(crate) struct Server12 {
    state: State,
    transcript: Vec<u8>,
    th_alg: HashAlg,
}

fn unexpected(persona: &TlsPersona, content_type: u8, handshake_type: Option<u8>) -> Fail {
    Fail::react(
        TlsErrorKind::UnexpectedMessage {
            content_type,
            handshake_type,
        },
        &persona.reactions.unexpected_message,
    )
}

fn enc<T>(
    r: Result<T, crate::codec::Overflow>,
    persona: &TlsPersona,
    what: &str,
) -> Result<T, Fail> {
    r.map_err(|_| Fail::internal(format!("{what} encoding"), persona))
}

/// `ServerHello.random`: random, optional Unix-time prefix, optional downgrade sentinel.
fn server_random(persona: &TlsPersona, env: &dyn Env, version: u16) -> [u8; 32] {
    let mut r = [0u8; 32];
    env.fill_random(&mut r);
    if persona.server_hello.random == RandomRule::UnixTimePrefix {
        let t = u32::try_from(rsh_base::unix_seconds(env))
            .unwrap_or(u32::MAX)
            .to_be_bytes();
        for (d, s) in r.iter_mut().zip(t.iter()) {
            *d = *s;
        }
    }
    if let Some(sentinel) = neg::downgrade_sentinel(persona, version) {
        for (d, s) in r.iter_mut().skip(24).zip(sentinel.iter()) {
            *d = *s;
        }
    }
    r
}

/// RFC 5746 checks. Returns whether secure renegotiation holds after this handshake.
fn check_renegotiation_info(ctx: &Ctx<'_>, ch: &ClientHelloInfo) -> Result<bool, Fail> {
    let persona = ctx.persona;
    let listed = persona
        .server_hello
        .tls12_extensions
        .iter()
        .any(|r| r.ext_type.0 == ext::RENEGOTIATION_INFO);
    let Some(binding) = ctx.reneg else {
        return Ok(listed && neg::offered(ch, ext::RENEGOTIATION_INFO));
    };
    let mismatch = || {
        Fail::react(
            TlsErrorKind::RenegotiationInfoMismatch,
            &persona.reactions.renegotiation_info_mismatch,
        )
    };
    // §3.7: the SCSV is never valid in a renegotiation.
    if ch.offers_suite(scsv::EMPTY_RENEGOTIATION_INFO) {
        return Err(mismatch());
    }
    match (binding.secure, ch.extension(ext::RENEGOTIATION_INFO)) {
        (true, Some(body)) => {
            let mut w = Writer::new();
            w.vec8(|w| {
                w.bytes(&binding.client_verify);
            });
            let expected = w.finish().map_err(|_| mismatch())?;
            if ct_eq(body, &expected) {
                Ok(true)
            } else {
                Err(mismatch())
            }
        }
        (true, None) | (false, Some(_)) => Err(mismatch()),
        (false, None) => Ok(false),
    }
}

/// Body of `renegotiation_info` in a ServerHello.
fn renegotiation_info_body(ctx: &Ctx<'_>, secure: bool) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec8(|w| {
        if let Some(b) = ctx.reneg
            && secure
        {
            w.bytes(&b.client_verify).bytes(&b.server_verify);
        }
    });
    w.finish().unwrap_or_else(|_| vec![0])
}

/// The cached session the client asked to resume, if it may be resumed. A warning alert
/// produced by `sessions.ems_mismatch` is pushed to `outs`.
fn find_session(
    ctx: &Ctx<'_>,
    ch: &ClientHelloInfo,
    version: u16,
    outs: &mut Vec<Out>,
) -> Result<Option<(StoredSession, ResumeKind)>, Fail> {
    let persona = ctx.persona;
    let rules = &persona.sessions;
    let Some(cache) = ctx.cache else {
        return Ok(None);
    };
    let mut found = None;
    if rules.tls12_ticket_resumption
        && rules.tls12_tickets
        && let Some(t) = ch.extension(ext::SESSION_TICKET).filter(|t| !t.is_empty())
        && let Some(s) = cache.get(SessionKey::Ticket(t))
    {
        found = Some((s, ResumeKind::Ticket));
    }
    if found.is_none()
        && rules.tls12_session_id_resumption
        && !ch.session_id.is_empty()
        && let Some(s) = cache.get(SessionKey::Id(&ch.session_id))
    {
        found = Some((s, ResumeKind::Id));
    }
    let Some((sess, kind)) = found else {
        return Ok(None);
    };
    if sess.persona != persona.name || sess.version != version {
        return Ok(None);
    }
    let suite_ok = ch.offers_suite(sess.suite)
        && persona.cipher_suites.iter().any(|c| c.0 == sess.suite)
        && suites::lookup(sess.suite).is_some_and(|i| i.usable_in(version) && i.kx != Kx::Tls13);
    if !suite_ok {
        return Ok(None);
    }
    let lifetime = u64::from(rules.tls12_session_lifetime);
    if lifetime > 0 && rsh_base::unix_seconds(ctx.env).saturating_sub(sess.created) > lifetime {
        let key = match kind {
            ResumeKind::Id => SessionKey::Id(&ch.session_id),
            ResumeKind::Ticket => {
                SessionKey::Ticket(ch.extension(ext::SESSION_TICKET).unwrap_or(&[]))
            }
        };
        cache.remove(key);
        return Ok(None);
    }
    // RFC 6066 §3: a session is only resumed for the name it was created for, unless the
    // persona says its server does not hold to that.
    if sess.sni != ch.sni && !rules.tls12_resume_under_other_name {
        return Ok(None);
    }
    let client_ems = ch.has_extension(ext::EXTENDED_MASTER_SECRET);
    if sess.ems && !client_ems {
        // RFC 7627 §5.3: never resume such a session abbreviated.
        if let Some(d) = neg::reaction_outcome(&rules.ems_mismatch, TlsErrorKind::EmsMismatch)? {
            outs.push(Out::Warning(d));
        }
        return Ok(None);
    }
    if !sess.ems && client_ems {
        return Ok(None);
    }
    Ok(Some((sess, kind)))
}

/// Encrypt-then-MAC (RFC 7366 §2): the persona acknowledges it, the client offers it and
/// the suite is a block cipher in CBC mode.
fn negotiates_etm(listed: bool, ch: &ClientHelloInfo, suite: &SuiteInfo) -> bool {
    listed && ch.has_extension(ext::ENCRYPT_THEN_MAC) && !suite.bulk.is_aead()
}

/// Records-size limits negotiated through the ServerHello list `rules`.
fn fragment_limits(rules: &[ExtensionRule], ch: &ClientHelloInfo) -> (Option<u8>, Option<usize>) {
    let listed = |t: u16| rules.iter().any(|r| r.ext_type.0 == t);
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
    (mfl, rsl)
}

fn max_fragment(persona: &TlsPersona, mfl: Option<u8>, rsl: Option<usize>) -> usize {
    let mut max = usize::from(persona.records.max_fragment);
    if let Some(c) = mfl {
        max = max.min(neg::max_fragment_size(c));
    }
    if let Some(l) = rsl {
        max = max.min(l);
    }
    max
}

/// What the ServerHello extension builder needs to know.
struct ShFacts<'a> {
    sni_matched: bool,
    suite: &'static SuiteInfo,
    ems: bool,
    etm: bool,
    ticket_ext: bool,
    staple: bool,
    alpn: Option<&'a [u8]>,
    mfl: Option<u8>,
    rsl: Option<usize>,
    renegotiation_info: Vec<u8>,
    sct_list: Option<&'a [u8]>,
}

fn sh_extensions(
    persona: &TlsPersona,
    rules: &[ExtensionRule],
    ch: &ClientHelloInfo,
    carried: Option<u16>,
    f: &ShFacts<'_>,
) -> Vec<(u16, Vec<u8>)> {
    neg::build_extensions_carrying(rules, ch, carried, |rule| {
        let t = rule.ext_type.0;
        let data = rule.data.clone();
        match t {
            ext::SERVER_NAME => neg::acknowledges_name(persona, ch, f.sni_matched).then(Vec::new),
            ext::EC_POINT_FORMATS => f
                .suite
                .uses_ecc()
                .then(|| data.unwrap_or_else(|| vec![1, 0])),
            ext::RENEGOTIATION_INFO => Some(f.renegotiation_info.clone()),
            ext::EXTENDED_MASTER_SECRET => f.ems.then(Vec::new),
            ext::ENCRYPT_THEN_MAC => f.etm.then(Vec::new),
            ext::SESSION_TICKET => f.ticket_ext.then(Vec::new),
            ext::STATUS_REQUEST => f.staple.then(Vec::new),
            ext::ALPN => f.alpn.map(neg::alpn_body),
            ext::MAX_FRAGMENT_LENGTH => f.mfl.map(|c| vec![c]),
            ext::RECORD_SIZE_LIMIT => {
                if rule.when == When::IfOffered && f.rsl.is_none() {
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
            ext::SCT => data.or_else(|| f.sct_list.map(<[u8]>::to_vec)),
            ext::SUPPORTED_VERSIONS | ext::KEY_SHARE | ext::COOKIE => None,
            _ => Some(data.unwrap_or_default()),
        }
    })
}

fn server_hello_message(
    persona: &TlsPersona,
    version: u16,
    random: &[u8; 32],
    session_id: &[u8],
    suite: u16,
    exts: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>, Fail> {
    let mut w = Writer::new();
    w.u16(version).bytes(random).vec8(|w| {
        w.bytes(session_id);
    });
    w.u16(suite).u8(0);
    if !exts.is_empty() || persona.server_hello.empty_extensions_block == EmptyExtensions::Empty {
        neg::encode_extensions(&mut w, exts);
    }
    let body = enc(w.finish(), persona, "ServerHello")?;
    enc(
        handshake_message(hs::SERVER_HELLO, &body),
        persona,
        "ServerHello",
    )
}

fn new_ticket_message(ctx: &Ctx<'_>) -> Result<(Vec<u8>, Vec<u8>), Fail> {
    let persona = ctx.persona;
    let rules = &persona.sessions;
    let ticket = ctx.identity.new_ticket(
        rules.tls12_ticket_len.unwrap_or(rules.ticket_len),
        rules.ticket_key_name_len,
        ctx.env,
    );
    let mut w = Writer::new();
    w.u32(persona.sessions.tls12_ticket_lifetime_hint)
        .vec16(|w| {
            w.bytes(&ticket);
        });
    let body = enc(w.finish(), persona, "NewSessionTicket")?;
    let msg = enc(
        handshake_message(hs::NEW_SESSION_TICKET, &body),
        persona,
        "NewSessionTicket",
    )?;
    Ok((msg, ticket))
}

impl Server12 {
    /// Starts a handshake for ClientHello `ch` (`ch_raw`: the message with its header) at
    /// `version`. Returns the machine and the server's first flight.
    pub(crate) fn start(
        ctx: &Ctx<'_>,
        ch: &ClientHelloInfo,
        ch_raw: &[u8],
        version: u16,
    ) -> Result<(Self, Vec<Out>), Fail> {
        let persona = ctx.persona;
        let mut outs = Vec::new();
        let (entry, sni_matched, warning) = neg::pick_identity(persona, ctx.identity, ch)?;
        outs.extend(warning.map(Out::Warning));
        let (alpn, warning) = neg::pick_alpn(persona, ch)?;
        outs.extend(warning.map(Out::Warning));
        let secure_reneg = check_renegotiation_info(ctx, ch)?;
        if let Some((sess, kind)) = find_session(ctx, ch, version, &mut outs)? {
            return Self::abbreviated(
                ctx,
                ch,
                ch_raw,
                version,
                (sess, kind),
                alpn,
                sni_matched,
                secure_reneg,
                outs,
            );
        }
        // Resumption, above, needs no signature.
        if persona.tls12_missing_signature_algorithms == MissingSignatureAlgorithms::RefuseHandshake
            && version >= 0x0303
            && !ch.has_extension(ext::SIGNATURE_ALGORITHMS)
        {
            return Err(Fail::react(
                TlsErrorKind::NoCommonSignature,
                &persona.reactions.no_common_signature,
            ));
        }
        let choice = neg::select_suite_12(persona, ch, entry, version).ok_or_else(|| {
            Fail::react(
                TlsErrorKind::NoCommonCipher,
                &persona.reactions.no_common_cipher,
            )
        })?;
        Self::full(
            ctx,
            ch,
            ch_raw,
            version,
            choice,
            alpn,
            sni_matched,
            secure_reneg,
            outs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn full(
        ctx: &Ctx<'_>,
        ch: &ClientHelloInfo,
        ch_raw: &[u8],
        version: u16,
        choice: neg::Choice12<'_>,
        alpn: Option<Vec<u8>>,
        sni_matched: bool,
        secure_reneg: bool,
        mut outs: Vec<Out>,
    ) -> Result<(Self, Vec<Out>), Fail> {
        let persona = ctx.persona;
        let env = ctx.env;
        let suite = choice.suite;
        let cert: &CertifiedKey = choice.cert;
        let random = server_random(persona, env, version);
        let rules = &persona.server_hello.tls12_extensions;
        let listed = |t: u16| rules.iter().any(|r| r.ext_type.0 == t);
        let ems =
            listed(ext::EXTENDED_MASTER_SECRET) && ch.has_extension(ext::EXTENDED_MASTER_SECRET);
        let etm = negotiates_etm(listed(ext::ENCRYPT_THEN_MAC), ch, suite);
        let issue_ticket = persona.sessions.tls12_tickets
            && listed(ext::SESSION_TICKET)
            && ch.has_extension(ext::SESSION_TICKET);
        let staple = listed(ext::STATUS_REQUEST)
            && ch.has_extension(ext::STATUS_REQUEST)
            && suite.auth != Auth::Anon
            && cert.ocsp_response.is_some();
        let (mfl, rsl) = fragment_limits(rules, ch);

        let session_rule = if issue_ticket {
            persona
                .server_hello
                .session_id_with_ticket
                .unwrap_or(persona.server_hello.session_id)
        } else {
            persona.server_hello.session_id
        };
        let (session_id, cacheable_id) = match session_rule {
            SessionIdRule::Random { length } => {
                let mut b = vec![0u8; usize::from(length.min(32))];
                env.fill_random(&mut b);
                let ok = !b.is_empty();
                (b, ok)
            }
            SessionIdRule::Empty => (Vec::new(), false),
            SessionIdRule::Echo => (ch.session_id.clone(), false),
        };

        let facts = ShFacts {
            sni_matched,
            suite,
            ems,
            etm,
            ticket_ext: issue_ticket,
            staple,
            alpn: alpn.as_deref(),
            mfl,
            rsl,
            renegotiation_info: renegotiation_info_body(ctx, secure_reneg),
            sct_list: cert.sct_list.as_deref(),
        };
        let exts = sh_extensions(persona, rules, ch, None, &facts);
        let server_hello =
            server_hello_message(persona, version, &random, &session_id, suite.code, &exts)?;
        let mut transcript = ch_raw.to_vec();
        let mut queue = |msg: Vec<u8>, outs: &mut Vec<Out>| {
            transcript.extend_from_slice(&msg);
            outs.push(Out::Handshake(msg));
        };
        queue(server_hello.clone(), &mut outs);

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
        let anonymous = suite.auth == Auth::Anon;
        if !anonymous {
            queue(
                enc(
                    handshake_message(hs::CERTIFICATE, &body),
                    persona,
                    "Certificate",
                )?,
                &mut outs,
            );
        }

        if staple
            && !anonymous
            && let Some(ocsp) = &cert.ocsp_response
        {
            let mut w = Writer::new();
            w.u8(1).vec24(|w| {
                w.bytes(ocsp);
            });
            let body = w
                .finish()
                .map_err(|_| Fail::internal("OCSP response too long", persona))?;
            queue(
                enc(
                    handshake_message(hs::CERTIFICATE_STATUS, &body),
                    persona,
                    "CertificateStatus",
                )?,
                &mut outs,
            );
        }

        let client_random = ch.random.clone();
        let sig_fail = |e: crate::keys::KeyError| {
            Fail::react(
                TlsErrorKind::Unimplemented {
                    what: format!("signature: {e}"),
                },
                &persona.reactions.no_common_signature,
            )
        };
        let mut group = None;
        let mut sig_scheme = None;
        let kx = match suite.kx {
            Kx::Ecdhe | Kx::Dhe => {
                let (params, kx) = if suite.kx == Kx::Ecdhe {
                    let g = choice
                        .group
                        .ok_or_else(|| Fail::internal("no group", persona))?;
                    let eph = Ephemeral::generate(g, env)
                        .ok_or_else(|| Fail::internal("group not implemented", persona))?;
                    let mut params = Writer::new();
                    params.u8(3).u16(g).vec8(|w| {
                        w.bytes(&eph.public);
                    });
                    group = Some(g);
                    (
                        enc(params.finish(), persona, "ECDHE params")?,
                        Kx12::Ecdhe(eph),
                    )
                } else {
                    let dh = choice
                        .dh
                        .clone()
                        .ok_or_else(|| Fail::internal("no DHE parameters", persona))?;
                    let (bits, pad) = persona
                        .dhe
                        .as_ref()
                        .map(|d| (usize::from(d.exponent_bits), d.pad_public_value))
                        .unwrap_or((0, true));
                    group = dh.group;
                    let key = DhKey::generate(dh, bits, env)
                        .map_err(|_| Fail::internal("DHE key generation", persona))?;
                    let ys = kx::dh_public_encoding(&key.public, pad);
                    let mut params = Writer::new();
                    params
                        .vec16(|w| {
                            w.bytes(&key.params.p);
                        })
                        .vec16(|w| {
                            w.bytes(&key.params.g);
                        })
                        .vec16(|w| {
                            w.bytes(&ys);
                        });
                    (enc(params.finish(), persona, "DHE params")?, Kx12::Dhe(key))
                };
                let mut signed = client_random.clone();
                signed.extend_from_slice(&random);
                signed.extend_from_slice(&params);
                let mut w = Writer::new();
                w.bytes(&params);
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
                    None if anonymous => {}
                    None => {
                        return Err(Fail::react(
                            TlsErrorKind::NoCommonSignature,
                            &persona.reactions.no_common_signature,
                        ));
                    }
                }
                let body = enc(w.finish(), persona, "ServerKeyExchange")?;
                queue(
                    enc(
                        handshake_message(hs::SERVER_KEY_EXCHANGE, &body),
                        persona,
                        "ServerKeyExchange",
                    )?,
                    &mut outs,
                );
                kx
            }
            Kx::Rsa => Kx12::Rsa(cert.key.clone()),
            Kx::Tls13 => return Err(Fail::internal("TLS 1.3 suite in TLS 1.2", persona)),
        };
        queue(
            enc(
                handshake_message(hs::SERVER_HELLO_DONE, &[]),
                persona,
                "ServerHelloDone",
            )?,
            &mut outs,
        );
        outs.push(Out::Flush);

        let hello = Hello {
            version,
            suite,
            client_random,
            server_random: random,
            session_id,
            cacheable_id,
            created: None,
            ems,
            etm,
            ticket: None,
            issue_ticket,
            alpn,
            sni: ch.sni.clone(),
            sni_matched,
            secure_reneg,
            server_hello_raw: server_hello,
            max_fragment: max_fragment(persona, mfl, rsl),
            max_fragment_code: mfl,
            group,
            sig_scheme,
            resumed: false,
            client_version: ch.legacy_version.0,
        };
        Ok((
            Self {
                state: State::AwaitKeyExchange {
                    hello: Box::new(hello),
                    kx: Box::new(kx),
                },
                transcript,
                th_alg: transcript_alg(version, suite),
            },
            outs,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn abbreviated(
        ctx: &Ctx<'_>,
        ch: &ClientHelloInfo,
        ch_raw: &[u8],
        version: u16,
        (sess, kind): (StoredSession, ResumeKind),
        alpn: Option<Vec<u8>>,
        sni_matched: bool,
        secure_reneg: bool,
        mut outs: Vec<Out>,
    ) -> Result<(Self, Vec<Out>), Fail> {
        let persona = ctx.persona;
        let env = ctx.env;
        let suite = suites::lookup(sess.suite)
            .ok_or_else(|| Fail::internal("cached suite not implemented", persona))?;
        let random = server_random(persona, env, version);
        let rules: &[ExtensionRule] = persona
            .server_hello
            .tls12_resumption_extensions
            .as_deref()
            .unwrap_or(&persona.server_hello.tls12_extensions);
        let listed = |t: u16| rules.iter().any(|r| r.ext_type.0 == t);
        let renew = persona.sessions.tls12_tickets
            && persona.sessions.tls12_renew_ticket_on_resumption
            && listed(ext::SESSION_TICKET)
            && ch.has_extension(ext::SESSION_TICKET);
        let (_, rsl) = fragment_limits(rules, ch);
        // A resumed session keeps the length it was made with: the hello's counts for nothing.
        let mfl = sess
            .max_fragment
            .filter(|_| listed(ext::MAX_FRAGMENT_LENGTH));
        outs.push(Out::FragmentLength(mfl));
        // Negotiated anew by each handshake (RFC 7366 §3), not part of the session.
        let etm = negotiates_etm(listed(ext::ENCRYPT_THEN_MAC), ch, suite);
        // Session-ID resumption repeats the ID; ticket resumption echoes the client's
        // (RFC 5077 §3.4). Both are the client's value.
        let session_id = ch.session_id.clone();
        let facts = ShFacts {
            sni_matched,
            suite,
            ems: sess.ems,
            etm,
            ticket_ext: renew,
            staple: false,
            alpn: alpn.as_deref(),
            mfl,
            rsl,
            renegotiation_info: renegotiation_info_body(ctx, secure_reneg),
            sct_list: None,
        };
        let carried = mfl.map(|_| ext::MAX_FRAGMENT_LENGTH);
        let exts = sh_extensions(persona, rules, ch, carried, &facts);
        let server_hello =
            server_hello_message(persona, version, &random, &session_id, suite.code, &exts)?;
        let mut transcript = ch_raw.to_vec();
        transcript.extend_from_slice(&server_hello);
        outs.push(Out::Handshake(server_hello.clone()));
        let mut ticket = None;
        if renew {
            let (msg, t) = new_ticket_message(ctx)?;
            transcript.extend_from_slice(&msg);
            outs.push(Out::Handshake(msg));
            ticket = Some(t);
        }
        let (client_state, server_state) = key_states(
            version,
            suite,
            &sess.master,
            &ch.random,
            &random,
            persona,
            etm,
        )
        .ok_or_else(|| Fail::internal("key setup", persona))?;
        let th_alg = transcript_alg(version, suite);
        let verify = prf(
            version,
            suite.prf,
            &sess.master,
            b"server finished",
            &th_alg.hash(&transcript),
            12,
        );
        let fin = enc(
            handshake_message(hs::FINISHED, &verify),
            persona,
            "Finished",
        )?;
        transcript.extend_from_slice(&fin);
        outs.push(Out::Ccs);
        outs.push(Out::SetWrite(server_state));
        outs.push(Out::Handshake(fin));
        outs.push(Out::Flush);

        let hello = Hello {
            version,
            suite,
            client_random: ch.random.clone(),
            server_random: random,
            session_id,
            cacheable_id: kind == ResumeKind::Id,
            created: Some(sess.created),
            ems: sess.ems,
            etm,
            ticket,
            issue_ticket: false,
            alpn,
            sni: ch.sni.clone(),
            sni_matched,
            secure_reneg,
            server_hello_raw: server_hello,
            max_fragment: max_fragment(persona, mfl, rsl),
            max_fragment_code: mfl,
            group: None,
            sig_scheme: None,
            resumed: true,
            client_version: ch.legacy_version.0,
        };
        let keys = Keys {
            master: sess.master,
            client: Some(client_state),
            server: None,
            server_verify: Some(verify),
        };
        Ok((
            Self {
                state: State::AwaitCcs {
                    hello: Box::new(hello),
                    keys: Box::new(keys),
                },
                transcript,
                th_alg,
            },
            outs,
        ))
    }

    /// Feeds the next client message.
    pub(crate) fn on_message(&mut self, ctx: &Ctx<'_>, msg: Msg) -> Result<Step, Fail> {
        let persona = ctx.persona;
        let state = std::mem::replace(&mut self.state, State::Done);
        match (state, msg) {
            (
                State::AwaitKeyExchange { hello, kx },
                Msg::Handshake {
                    typ: hs::CLIENT_KEY_EXCHANGE,
                    raw,
                },
            ) => {
                let keys = self.key_exchange(ctx, &hello, &kx, &raw)?;
                self.state = State::AwaitCcs {
                    hello,
                    keys: Box::new(keys),
                };
                Ok(Step {
                    outs: Vec::new(),
                    done: None,
                })
            }
            (State::AwaitCcs { hello, mut keys }, Msg::Ccs) => {
                let client = keys
                    .client
                    .take()
                    .ok_or_else(|| Fail::internal("key setup", persona))?;
                self.state = State::AwaitFinished { hello, keys };
                Ok(Step {
                    outs: vec![Out::SetRead(client)],
                    done: None,
                })
            }
            (
                State::AwaitFinished { hello, keys },
                Msg::Handshake {
                    typ: hs::FINISHED,
                    raw,
                },
            ) => self.finished(ctx, *hello, *keys, &raw),
            (_, Msg::Handshake { typ, .. }) => {
                Err(unexpected(persona, content::HANDSHAKE, Some(typ)))
            }
            (_, Msg::Ccs) => Err(unexpected(persona, content::CHANGE_CIPHER_SPEC, None)),
        }
    }

    fn key_exchange(
        &mut self,
        ctx: &Ctx<'_>,
        hello: &Hello,
        kx: &Kx12,
        cke: &[u8],
    ) -> Result<Keys, Fail> {
        let persona = ctx.persona;
        let bad_kx = || {
            Fail::react(
                TlsErrorKind::BadKeyExchange,
                &persona.reactions.bad_key_exchange,
            )
        };
        let mut r = Reader::new(cke.get(4..).unwrap_or(&[]));
        let premaster = match kx {
            Kx12::Ecdhe(eph) => {
                let point = r.vec8().ok_or_else(bad_kx)?;
                if !r.is_empty() {
                    return Err(bad_kx());
                }
                eph.agree(point).map_err(|_| bad_kx())?
            }
            Kx12::Dhe(key) => {
                let yc = r.vec16().ok_or_else(bad_kx)?;
                if !r.is_empty() {
                    return Err(bad_kx());
                }
                kx::strip_premaster(&key.agree(yc).map_err(|_| bad_kx())?)
            }
            Kx12::Rsa(key) => {
                let ct = r.vec16().ok_or_else(bad_kx)?;
                if !r.is_empty() {
                    return Err(bad_kx());
                }
                if let Some(reaction) = &persona.reactions.rsa_premaster_length
                    && *reaction != crate::persona::Reaction::Continue
                    && (ct.is_empty() || key.rsa_modulus_len().is_some_and(|n| ct.len() > n))
                {
                    return Err(Fail::react(TlsErrorKind::BadKeyExchange, reaction));
                }
                // RFC 5246 §7.4.7.1: never reveal whether decryption failed.
                let mut fallback = vec![0u8; 48];
                ctx.env.fill_random(&mut fallback);
                let cv = hello.client_version.to_be_bytes();
                for (d, s) in fallback.iter_mut().zip(cv.iter()) {
                    *d = *s;
                }
                match key.decrypt_premaster(ct) {
                    Some(pm) if pm.len() == 48 && pm.get(..2) == Some(&cv[..]) => pm,
                    _ => fallback,
                }
            }
        };
        self.transcript.extend_from_slice(cke);
        let (version, suite) = (hello.version, hello.suite);
        let master = if hello.ems {
            let session_hash = self.th_alg.hash(&self.transcript);
            prf(
                version,
                suite.prf,
                &premaster,
                b"extended master secret",
                &session_hash,
                48,
            )
        } else {
            let mut seed = hello.client_random.clone();
            seed.extend_from_slice(&hello.server_random);
            prf(version, suite.prf, &premaster, b"master secret", &seed, 48)
        };
        let (client, server) = key_states(
            version,
            suite,
            &master,
            &hello.client_random,
            &hello.server_random,
            persona,
            hello.etm,
        )
        .ok_or_else(|| Fail::internal("key setup", persona))?;
        Ok(Keys {
            master,
            client: Some(client),
            server: Some(server),
            server_verify: None,
        })
    }

    fn finished(
        &mut self,
        ctx: &Ctx<'_>,
        mut hello: Hello,
        mut keys: Keys,
        fin: &[u8],
    ) -> Result<Step, Fail> {
        let persona = ctx.persona;
        let (version, suite) = (hello.version, hello.suite);
        let expected = prf(
            version,
            suite.prf,
            &keys.master,
            b"client finished",
            &self.th_alg.hash(&self.transcript),
            12,
        );
        let client_verify = fin.get(4..).unwrap_or(&[]).to_vec();
        if !ct_eq(&client_verify, &expected) {
            return Err(Fail::react(
                TlsErrorKind::BadFinished,
                persona
                    .reactions
                    .for_finished(client_verify.len(), expected.len()),
            ));
        }
        self.transcript.extend_from_slice(fin);
        let mut outs = Vec::new();
        let server_verify = match keys.server_verify.take() {
            Some(v) => v,
            None => {
                if hello.issue_ticket {
                    let (msg, ticket) = new_ticket_message(ctx)?;
                    self.transcript.extend_from_slice(&msg);
                    outs.push(Out::Handshake(msg));
                    hello.ticket = Some(ticket);
                }
                let server = keys
                    .server
                    .take()
                    .ok_or_else(|| Fail::internal("key setup", persona))?;
                outs.push(Out::Ccs);
                outs.push(Out::SetWrite(server));
                let verify = prf(
                    version,
                    suite.prf,
                    &keys.master,
                    b"server finished",
                    &self.th_alg.hash(&self.transcript),
                    12,
                );
                let msg = enc(
                    handshake_message(hs::FINISHED, &verify),
                    persona,
                    "Finished",
                )?;
                self.transcript.extend_from_slice(&msg);
                outs.push(Out::Handshake(msg));
                outs.push(Out::Flush);
                verify
            }
        };
        self.store_session(ctx, &hello, &keys.master);
        let keylog = vec![format!(
            "CLIENT_RANDOM {} {}",
            hex::encode(&hello.client_random),
            hex::encode(&keys.master)
        )];
        let est = Established {
            version,
            suite: suite.code,
            group: hello.group,
            sig_scheme: hello.sig_scheme,
            alpn: hello.alpn,
            sni_matched: hello.sni_matched,
            ems: hello.ems,
            hello_retry: false,
            server_hello_raw: hello.server_hello_raw,
            initial_client_hello_raw: None,
            keylog,
            tls13: None,
            max_fragment: hello.max_fragment,
            resumed: hello.resumed,
            secure_renegotiation: hello.secure_reneg,
            client_verify,
            server_verify,
        };
        Ok(Step {
            outs,
            done: Some(Box::new(est)),
        })
    }

    /// Makes a completed handshake resumable, as the persona allows.
    fn store_session(&self, ctx: &Ctx<'_>, hello: &Hello, master: &[u8]) {
        let Some(cache) = ctx.cache else {
            return;
        };
        let rules = &ctx.persona.sessions;
        let stored = || StoredSession {
            persona: ctx.persona.name.clone(),
            version: hello.version,
            suite: hello.suite.code,
            master: master.to_vec(),
            ems: hello.ems,
            ticket13: None,
            // A renewed ticket keeps the age of its session.
            created: hello
                .created
                .unwrap_or_else(|| rsh_base::unix_seconds(ctx.env)),
            max_fragment: hello.max_fragment_code,
            sni: hello.sni.clone(),
        };
        if rules.tls12_session_id_resumption
            && hello.cacheable_id
            && !hello.resumed
            && !hello.session_id.is_empty()
        {
            cache.insert(SessionKey::Id(&hello.session_id), stored());
        }
        if rules.tls12_ticket_resumption
            && let Some(t) = &hello.ticket
        {
            cache.insert(SessionKey::Ticket(t), stored());
        }
    }
}

/// Initial TLS ≤ 1.2 handshake over `conn`. `ch_raw` is the ClientHello as the handshake
/// hash takes it: the message with its header, or an SSL 2.0-compatible message without its
/// record header.
pub(crate) async fn handshake<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &ServerIdentity,
    ch: &ClientHelloInfo,
    ch_raw: &[u8],
    version: u16,
    cache: Option<&SessionCache>,
) -> Result<Established, Fail> {
    conn.version = Some(version);
    let ctx = Ctx {
        persona: conn.persona,
        identity,
        env: conn.env,
        cache,
        reneg: None,
    };
    let (mut machine, outs) = Server12::start(&ctx, ch, ch_raw, version)?;
    apply(conn, outs).await?;
    loop {
        let msg = conn.next_message().await?;
        let step = machine.on_message(&ctx, msg)?;
        apply(conn, step.outs).await?;
        if let Some(est) = step.done {
            return Ok(*est);
        }
    }
}

async fn apply<S: rsh_base::Io>(conn: &mut Conn<'_, S>, outs: Vec<Out>) -> Result<(), Fail> {
    for o in outs {
        match o {
            Out::Handshake(m) => conn.queue_handshake(m),
            Out::Ccs => conn.queue_ccs()?,
            Out::Warning(d) => conn.queue_warning_alert(d)?,
            Out::SetWrite(s) => conn.set_write(s)?,
            Out::SetRead(s) => conn.read = s,
            Out::Flush => conn.flush().await?,
            Out::FragmentLength(code) => conn.resume_fragment_length(code),
        }
    }
    Ok(())
}

/// Derives the client-to-server (read) and server-to-client (write) protection states.
pub(crate) fn key_states(
    version: u16,
    suite: &SuiteInfo,
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    persona: &crate::TlsPersona,
    etm: bool,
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
                etm,
            }
        };
        Some(DirState { cipher, seq: 0 })
    };
    Some((make(c_key, c_mac, c_iv)?, make(s_key, s_mac, s_iv)?))
}
