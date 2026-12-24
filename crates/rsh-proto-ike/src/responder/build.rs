//! Turning persona templates into bytes: payload elements, notifications, padding, responder
//! SPIs, cookies and NAT discovery hashes.

use std::net::{IpAddr, SocketAddr};

use rsh_base::Env;

use crate::codec::{
    AuthV2, Body, CertLike, Header, IdV1, IdV2, KeV2, Message, Notify, Payload, SaV1, SaV2, Writer,
    flags, pt,
};
use crate::crypto::HashAlg;
use crate::persona::{
    Condition, CookieInput, CookiePolicy, IdValue, MessageIdRule, NatDTarget, NotifyData,
    NotifySpi, PaddingFill, PaddingRule, SpiChoice, SpiInput, SpiMethod, SpiRule, V1Element,
    V1NotifySpec, V1Payload, V2Element, V2NotifySpec, V2Payload,
};

/// Everything an element may draw on.
#[derive(Default)]
pub(crate) struct ElemCtx<'a> {
    pub peer: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub i_spi: [u8; 8],
    pub r_spi: [u8; 8],
    pub client_vids: &'a [Vec<u8>],
    pub client_notifies: &'a [u16],
    pub client_certreq: bool,
    pub child_sa: bool,
    /// Notification types of the `IKE_AUTH` request.
    pub auth_notifies: &'a [u16],
    /// Attribute types of the configuration request of the `IKE_AUTH` request.
    pub config_request: &'a [u16],
    /// Hash algorithms the client announced for signatures.
    pub hash_algorithms: &'a [u16],
    /// IKEv1: the chosen transform's authentication method, as the client wrote it.
    pub auth_method: Option<u64>,
    pub nat_t: bool,
    pub sa_v1: Option<&'a SaV1>,
    pub sa_v2: Option<&'a SaV2>,
    pub ke: Option<&'a [u8]>,
    pub ke_group: u16,
    /// Reserved field of an IKEv2 key exchange payload.
    pub ke_reserved: u16,
    pub nonce: Option<&'a [u8]>,
    pub id_v1: Option<&'a IdV1>,
    pub hash_v1: Option<&'a [u8]>,
    /// IKEv1 NAT-D payload type and negotiated hash.
    pub natd: Option<(u8, HashAlg)>,
    pub natt_vid: Option<&'a [u8]>,
    pub id_v2: Option<&'a IdV2>,
    pub auth_v2: Option<&'a AuthV2>,
    pub cookie: Option<&'a [u8]>,
    pub preferred_group: Option<u16>,
    pub offending_type: Option<u8>,
    pub eap_identifier: u8,
}

pub(crate) fn eval(c: Option<&Condition>, ctx: &ElemCtx<'_>) -> bool {
    match c {
        None => true,
        Some(Condition::NatT) => ctx.nat_t,
        Some(Condition::ClientVendorId(v)) => ctx.client_vids.iter().any(|x| x == v),
        Some(Condition::ClientVendorIdPrefix(v)) => {
            !v.is_empty() && ctx.client_vids.iter().any(|x| x.starts_with(v))
        }
        Some(Condition::ClientNotify(t)) => ctx.client_notifies.contains(t),
        Some(Condition::ClientCertReq) => ctx.client_certreq,
        Some(Condition::ChildSaRequested) => ctx.child_sa,
        Some(Condition::AuthNotify(t)) => ctx.auth_notifies.contains(t),
        Some(Condition::ConfigRequest(wanted)) => {
            wanted.iter().any(|a| ctx.config_request.contains(a))
        }
        Some(Condition::ClientHashAlgorithm(wanted)) => {
            wanted.iter().any(|a| ctx.hash_algorithms.contains(a))
        }
        Some(Condition::AuthMethod(methods)) => {
            ctx.auth_method.is_some_and(|m| methods.contains(&m))
        }
        Some(Condition::Not(inner)) => !eval(Some(inner), ctx),
        Some(Condition::NoneOf(list)) => !list.iter().any(|c| eval(Some(c), ctx)),
        Some(Condition::All(list)) => list.iter().all(|c| eval(Some(c), ctx)),
        Some(Condition::Any(list)) => list.iter().any(|c| eval(Some(c), ctx)),
    }
}

/// Address bytes: four for IPv4, sixteen for IPv6.
pub(crate) fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn addr_bytes(a: SocketAddr) -> Vec<u8> {
    let mut v = ip_bytes(a.ip());
    v.extend_from_slice(&a.port().to_be_bytes());
    v
}

/// IKEv2 NAT detection hash: `SHA-1(SPIi | SPIr | IP | Port)` (RFC 7296 §2.23).
pub(crate) fn natd_v2(i_spi: &[u8; 8], r_spi: &[u8; 8], a: SocketAddr) -> Vec<u8> {
    HashAlg::Sha1.digest(&[i_spi, r_spi, &addr_bytes(a)])
}

/// IKEv1 NAT discovery hash: `HASH(CKY-I | CKY-R | IP | Port)` (RFC 3947 §3.2).
pub(crate) fn natd_v1(hash: HashAlg, i_spi: &[u8; 8], r_spi: &[u8; 8], a: SocketAddr) -> Vec<u8> {
    hash.digest(&[i_spi, r_spi, &addr_bytes(a)])
}

pub(crate) fn notify_data(d: &NotifyData, ctx: &ElemCtx<'_>) -> Option<Vec<u8>> {
    Some(match d {
        NotifyData::Empty => Vec::new(),
        NotifyData::Hex(b) => b.clone(),
        NotifyData::NatDetectionSource => natd_v2(&ctx.i_spi, &ctx.r_spi, ctx.local?),
        NotifyData::NatDetectionDestination => natd_v2(&ctx.i_spi, &ctx.r_spi, ctx.peer?),
        NotifyData::Cookie => ctx.cookie?.to_vec(),
        NotifyData::PreferredGroup => ctx.preferred_group?.to_be_bytes().to_vec(),
        NotifyData::OffendingPayloadType => vec![ctx.offending_type?],
    })
}

pub(crate) fn id_value(v: &IdValue, local: Option<SocketAddr>) -> Vec<u8> {
    match v {
        IdValue::Text(s) => s.as_bytes().to_vec(),
        IdValue::Hex(b) => b.clone(),
        IdValue::LocalAddress => local.map(|a| ip_bytes(a.ip())).unwrap_or_default(),
    }
}

/// Builds the payloads of an IKEv1 template; elements whose condition is false or whose
/// data is unavailable are skipped.
pub(crate) fn v1_payloads(
    elements: &[V1Element],
    header_byte: u8,
    ctx: &ElemCtx<'_>,
) -> Vec<Payload> {
    let mut out = Vec::new();
    for e in elements {
        if !eval(e.when.as_ref(), ctx) {
            continue;
        }
        let item: Option<(u8, Body)> = match &e.payload {
            V1Payload::Sa => ctx.sa_v1.map(|sa| (pt::V1_SA, Body::SaV1(sa.clone()))),
            V1Payload::KeyExchange => ctx.ke.map(|k| (pt::V1_KE, Body::KeV1 { data: k.to_vec() })),
            V1Payload::Nonce => ctx
                .nonce
                .map(|n| (pt::V1_NONCE, Body::Nonce { data: n.to_vec() })),
            V1Payload::Identification => ctx.id_v1.map(|id| (pt::V1_ID, Body::IdV1(id.clone()))),
            V1Payload::Hash => ctx
                .hash_v1
                .map(|h| (pt::V1_HASH, Body::Hash { data: h.to_vec() })),
            V1Payload::NatD(target) => ctx.natd.and_then(|(ptype, hash)| {
                let addr = match target {
                    NatDTarget::Remote => ctx.peer?,
                    NatDTarget::Local => ctx.local?,
                };
                Some((
                    ptype,
                    Body::NatD {
                        data: natd_v1(hash, &ctx.i_spi, &ctx.r_spi, addr),
                    },
                ))
            }),
            V1Payload::NatTVendorId => ctx
                .natt_vid
                .map(|v| (pt::V1_VID, Body::VendorId { data: v.to_vec() })),
            V1Payload::VendorId(data) => Some((pt::V1_VID, Body::VendorId { data: data.clone() })),
            V1Payload::CertRequest {
                encoding,
                authority,
            } => Some((
                pt::V1_CR,
                Body::CertReq(CertLike {
                    encoding: *encoding,
                    data: authority.clone(),
                }),
            )),
            V1Payload::Certificate { encoding, data } => Some((
                pt::V1_CERT,
                Body::Cert(CertLike {
                    encoding: *encoding,
                    data: data.clone(),
                }),
            )),
            V1Payload::Notify {
                doi,
                protocol_id,
                notify_type,
                spi,
                data,
            } => notify_data(data, ctx).map(|data| {
                (
                    pt::V1_N,
                    Body::Notify(Notify {
                        doi: Some(*doi),
                        protocol_id: *protocol_id,
                        notify_type: *notify_type,
                        spi: spi.clone(),
                        data,
                    }),
                )
            }),
            V1Payload::Raw { payload_type, body } => {
                Some((*payload_type, Body::Raw { data: body.clone() }))
            }
        };
        if let Some((t, body)) = item {
            out.push(Payload::new(t, header_byte, body));
        }
    }
    out
}

/// Builds the payloads of an IKEv2 template.
pub(crate) fn v2_payloads(
    elements: &[V2Element],
    header_byte: u8,
    ctx: &ElemCtx<'_>,
) -> Vec<Payload> {
    let mut out = Vec::new();
    for e in elements {
        if !eval(e.when.as_ref(), ctx) {
            continue;
        }
        let item: Option<(u8, Body)> = match &e.payload {
            V2Payload::Sa => ctx.sa_v2.map(|sa| (pt::V2_SA, Body::SaV2(sa.clone()))),
            V2Payload::KeyExchange => ctx.ke.map(|k| {
                (
                    pt::V2_KE,
                    Body::KeV2(KeV2 {
                        group: ctx.ke_group,
                        reserved: ctx.ke_reserved,
                        data: k.to_vec(),
                    }),
                )
            }),
            V2Payload::Nonce => ctx
                .nonce
                .map(|n| (pt::V2_NONCE, Body::Nonce { data: n.to_vec() })),
            V2Payload::Notify {
                protocol_id,
                notify_type,
                spi,
                data,
            } => notify_data(data, ctx).map(|data| {
                (
                    pt::V2_N,
                    Body::Notify(Notify {
                        doi: None,
                        protocol_id: *protocol_id,
                        notify_type: *notify_type,
                        spi: spi.clone(),
                        data,
                    }),
                )
            }),
            V2Payload::VendorId(data) => Some((pt::V2_V, Body::VendorId { data: data.clone() })),
            V2Payload::CertRequest {
                encoding,
                authority,
            } => Some((
                pt::V2_CERTREQ,
                Body::CertReq(CertLike {
                    encoding: *encoding,
                    data: authority.clone(),
                }),
            )),
            V2Payload::Certificate { encoding, data } => Some((
                pt::V2_CERT,
                Body::Cert(CertLike {
                    encoding: *encoding,
                    data: data.clone(),
                }),
            )),
            V2Payload::IdentificationR => ctx.id_v2.map(|id| (pt::V2_IDR, Body::IdV2(id.clone()))),
            V2Payload::AuthSharedKey => ctx.auth_v2.map(|a| (pt::V2_AUTH, Body::AuthV2(a.clone()))),
            V2Payload::Eap {
                code,
                eap_type,
                data,
            } => Some((
                pt::V2_EAP,
                Body::Eap(crate::codec::EapMessage {
                    code: *code,
                    identifier: ctx.eap_identifier,
                    eap_type: *eap_type,
                    data: data.clone(),
                }),
            )),
            V2Payload::Raw { payload_type, body } => {
                Some((*payload_type, Body::Raw { data: body.clone() }))
            }
        };
        if let Some((t, body)) = item {
            out.push(Payload::new(t, header_byte, body));
        }
    }
    out
}

/// Finalises and encodes an unencrypted message.
pub(crate) fn plain(header: Header, payloads: Vec<Payload>) -> Option<Vec<u8>> {
    let mut m = Message::new(header);
    m.payloads = payloads;
    m.finalize().ok()?;
    m.encode().ok()
}

/// Links and encodes an inner payload chain; returns the first type and the bytes.
pub(crate) fn encode_chain(mut payloads: Vec<Payload>) -> Option<(u8, Vec<u8>)> {
    let types: Vec<u8> = payloads.iter().map(|p| p.payload_type).collect();
    for (i, p) in payloads.iter_mut().enumerate() {
        p.next_payload = types.get(i.saturating_add(1)).copied().unwrap_or(pt::NONE);
    }
    let mut w = Writer::new();
    for p in &payloads {
        p.encode(&mut w).ok()?;
    }
    Some((types.first().copied().unwrap_or(pt::NONE), w.into_vec()))
}

/// Padding bytes per the persona rule. `min` is the count alignment requires.
pub(crate) fn padding(rule: &PaddingRule, min: usize, block: usize, env: &dyn Env) -> Vec<u8> {
    let n = min.saturating_add(usize::from(rule.extra_blocks).saturating_mul(block));
    let mut out = vec![0u8; n];
    match rule.fill {
        PaddingFill::Zeros => {}
        PaddingFill::Incrementing => {
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::try_from(i.saturating_add(1) & 0xff).unwrap_or(0);
            }
        }
        PaddingFill::Random => env.fill_random(&mut out),
    }
    out
}

/// IKEv2 plaintext of an encrypted payload: inner chain, padding, pad-length byte.
pub(crate) fn v2_plaintext(
    inner: &[u8],
    rule: &PaddingRule,
    block: usize,
    aead: bool,
    env: &dyn Env,
) -> Vec<u8> {
    let min = if aead {
        0
    } else {
        let rem = inner.len().saturating_add(1) % block.max(1);
        if rem == 0 {
            0
        } else {
            block.saturating_sub(rem)
        }
    };
    let pad = padding(rule, min, if aead { 4 } else { block }, env);
    let mut out = Vec::with_capacity(inner.len().saturating_add(pad.len()).saturating_add(1));
    out.extend_from_slice(inner);
    out.extend_from_slice(&pad);
    out.push(u8::try_from(pad.len()).unwrap_or(u8::MAX));
    out
}

/// IKEv1 plaintext: chain followed by padding to the block length. With
/// `v1_last_byte_is_length`, at least one padding byte is added and the last one holds the
/// number of padding bytes before it.
pub(crate) fn v1_plaintext(
    inner: &[u8],
    rule: &PaddingRule,
    block: usize,
    env: &dyn Env,
) -> Vec<u8> {
    let b = block.max(1);
    let rem = inner.len() % b;
    let mut out = inner.to_vec();
    if rule.v1_last_byte_is_length {
        let min = b.saturating_sub(rem);
        let mut pad = padding(rule, min, b, env);
        let n = pad.len();
        if let Some(last) = pad.last_mut() {
            *last = u8::try_from(n.saturating_sub(1)).unwrap_or(u8::MAX);
        }
        out.extend_from_slice(&pad);
    } else {
        let min = if rem == 0 && !rule.v1_pad_when_aligned {
            0
        } else {
            b.saturating_sub(rem)
        };
        out.extend_from_slice(&padding(rule, min, b, env));
    }
    out
}

/// Responder SPI per the persona rule; never all zero.
pub(crate) fn responder_spi(
    rule: &SpiRule,
    secret: &[u8],
    env: &dyn Env,
    peer: SocketAddr,
    local: SocketAddr,
    i_spi: &[u8; 8],
) -> [u8; 8] {
    let mut spi = [0u8; 8];
    match &rule.method {
        SpiMethod::Random => env.fill_random(&mut spi),
        SpiMethod::KeyedHash { hash, inputs } => {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            for i in inputs {
                parts.push(match i {
                    SpiInput::PeerAddress => ip_bytes(peer.ip()),
                    SpiInput::PeerPort => peer.port().to_be_bytes().to_vec(),
                    SpiInput::LocalAddress => ip_bytes(local.ip()),
                    SpiInput::InitiatorSpi => i_spi.to_vec(),
                    SpiInput::TimeBucket { secs } => {
                        let t = rsh_base::unix_seconds(env).checked_div(*secs).unwrap_or(0);
                        t.to_be_bytes().to_vec()
                    }
                    SpiInput::Random => rsh_base::random_array::<8>(env).to_vec(),
                });
            }
            parts.push(secret.to_vec());
            let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let d = hash.digest(&refs);
            for (o, b) in spi.iter_mut().zip(d.iter()) {
                *o = *b;
            }
        }
    }
    for (o, b) in spi.iter_mut().zip(rule.fixed_prefix.iter()) {
        *o = *b;
    }
    if spi == [0u8; 8] {
        spi[7] = 1;
    }
    spi
}

/// RFC 7296 §2.6 cookie: `<version id> | Hash(<inputs> | <secret>)`, truncated.
///
/// With a time prefix the leading four bytes are `made_at` (little-endian), which is hashed
/// too, instead of the version of the secret.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cookie(
    policy: &CookiePolicy,
    version: u32,
    secret: &[u8],
    ni: &[u8],
    peer: SocketAddr,
    local: SocketAddr,
    i_spi: &[u8; 8],
    made_at: Option<u32>,
) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for i in &policy.inputs {
        parts.push(match i {
            CookieInput::NonceI => ni.to_vec(),
            CookieInput::PeerAddress => ip_bytes(peer.ip()),
            CookieInput::PeerPort => peer.port().to_be_bytes().to_vec(),
            CookieInput::InitiatorSpi => i_spi.to_vec(),
            CookieInput::LocalAddress => ip_bytes(local.ip()),
        });
    }
    if let Some(t) = made_at {
        parts.push(t.to_le_bytes().to_vec());
    }
    parts.push(secret.to_vec());
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let digest = policy.hash.digest(&refs);
    let vlen = usize::from(policy.version_id_len);
    let vbytes = made_at.map_or(version.to_be_bytes(), u32::to_le_bytes);
    let mut out: Vec<u8> = vbytes
        .get(4usize.saturating_sub(vlen)..)
        .unwrap_or(&[])
        .to_vec();
    let hlen = policy.length.saturating_sub(vlen);
    out.extend_from_slice(digest.get(..hlen).unwrap_or(&digest));
    out
}

fn header_spi(choice: SpiChoice, req: &Header, generated: [u8; 8]) -> [u8; 8] {
    match choice {
        SpiChoice::Zero => [0; 8],
        SpiChoice::Echo => req.responder_spi,
        SpiChoice::Generated => generated,
        SpiChoice::EchoOrGenerated if req.responder_spi == [0; 8] => generated,
        SpiChoice::EchoOrGenerated => req.responder_spi,
    }
}

fn message_id(rule: MessageIdRule, req: &Header, env: &dyn Env) -> u32 {
    match rule {
        MessageIdRule::Zero => 0,
        MessageIdRule::Echo => req.message_id,
        MessageIdRule::Random => u32::from_be_bytes(rsh_base::random_array::<4>(env)),
    }
}

/// An unencrypted IKEv1 notification message.
pub(crate) fn v1_notify(
    spec: &V1NotifySpec,
    req: &Header,
    generated: [u8; 8],
    ctx: &ElemCtx<'_>,
    env: &dyn Env,
) -> Option<Vec<u8>> {
    let r_spi = header_spi(spec.responder_spi, req, generated);
    let spi = match &spec.spi {
        NotifySpi::Cookies => [req.initiator_spi, r_spi].concat(),
        NotifySpi::Fixed(b) => b.clone(),
    };
    let n = Notify {
        doi: Some(spec.doi),
        protocol_id: spec.protocol_id,
        notify_type: spec.notify_type,
        spi,
        data: notify_data(&spec.data, ctx)?,
    };
    let header = Header {
        initiator_spi: req.initiator_spi,
        responder_spi: r_spi,
        next_payload: 0,
        version: spec.version,
        exchange_type: spec.exchange_type,
        flags: spec.flags,
        message_id: message_id(spec.message_id, req, env),
        length: 0,
    };
    let notify = Payload::new(pt::V1_N, spec.payload_header_byte, Body::Notify(n));
    let mut payloads = Vec::new();
    if spec.random_hash
        && let Some(data) = ctx.hash_v1
    {
        payloads.push(Payload::new(
            pt::V1_HASH,
            spec.payload_header_byte,
            Body::Hash {
                data: data.to_vec(),
            },
        ));
    }
    payloads.push(notify);
    plain(header, payloads)
}

/// The header and notification payload of an IKEv2 notification message.
pub(crate) fn v2_notify_parts(
    spec: &V2NotifySpec,
    req: &Header,
    generated: [u8; 8],
    ctx: &ElemCtx<'_>,
    env: &dyn Env,
) -> Option<(Header, Payload)> {
    let n = Notify {
        doi: None,
        protocol_id: spec.protocol_id,
        notify_type: spec.notify_type,
        spi: spec.spi.clone(),
        data: notify_data(&spec.data, ctx)?,
    };
    let header = Header {
        initiator_spi: req.initiator_spi,
        responder_spi: header_spi(spec.responder_spi, req, generated),
        next_payload: 0,
        version: spec.version,
        exchange_type: match spec.exchange_type {
            crate::persona::NumberRule::Echo => req.exchange_type,
            crate::persona::NumberRule::Fixed(x) => x,
        },
        flags: if spec.mirror_initiator_flag && req.flags & flags::V2_INITIATOR == 0 {
            spec.flags | flags::V2_INITIATOR
        } else {
            spec.flags
        },
        message_id: message_id(spec.message_id, req, env),
        length: 0,
    };
    Some((
        header,
        Payload::new(pt::V2_N, spec.payload_header_byte, Body::Notify(n)),
    ))
}
