//! FX-FAST on the KDC side (RFC 6113): opening an armored request, and putting errors and
//! replies inside the armor. Used only when the persona has a `fast` section.
//!
//! The armor key comes from a ticket-granting ticket of this decoy (explicit armor in the AS
//! exchange, the presented TGT itself in the TGS exchange) and the client's subkey, so nothing
//! another realm issued opens anything.

use crate::crypto::{self, Etype, Key};
use crate::kdc::{Ctx, capture_fast_armor};
use crate::msg::fast::{
    FX_FAST_ARMOR_AP_REQUEST, FastArmoredReq, FastReq, FastResponse, decode_fast_request,
    encode_fast_reply,
};
use crate::msg::padata as pa;
use crate::msg::types::encode_padata;
use crate::msg::{ApReq, Authenticator, EncTicketPart, EncryptedData, KdcReq, KrbError, PaData};
use crate::persona::{ErrorCase, FastConfig, Outcome, PaHint};

/// Key usages of RFC 6113 §7 and RFC 4120.
const USAGE_ARMOR_AUTHENTICATOR: u32 = 11;
const USAGE_FAST_REQ_CHKSUM: u32 = 50;
const USAGE_FAST_ENC: u32 = 51;
const USAGE_FAST_REP: u32 = 52;
pub(crate) const USAGE_FAST_FINISHED: u32 = 53;
pub(crate) const USAGE_CHALLENGE_CLIENT: u32 = 54;
pub(crate) const USAGE_CHALLENGE_KDC: u32 = 55;
/// FAST option bits 0..=15 are critical (RFC 6113 §5.4.2).
const CRITICAL_OPTIONS: u32 = 0xFFFF_0000;

/// Why armor could not be opened: the outcome, and the case that tells it apart.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Refused {
    pub outcome: Outcome,
    pub case: Option<ErrorCase>,
}

impl From<Outcome> for Refused {
    fn from(outcome: Outcome) -> Self {
        Self {
            outcome,
            case: None,
        }
    }
}

/// PA-FX-FAST that is not an armored request.
const UNREADABLE: Refused = Refused {
    outcome: Outcome::Malformed,
    case: Some(ErrorCase::FastUnreadable),
};

/// The armor of the request being served.
#[derive(Clone, Debug)]
pub(crate) struct FastState {
    pub armor_key: Key,
    /// The nonce of the armored request body.
    pub nonce: u32,
    /// The long-term key that opened the client's encrypted challenge.
    pub challenge_key: Option<Key>,
}

/// The challenge key of one side (RFC 6113 §5.4.6).
pub(crate) fn challenge_key(armor: &Key, long_term: &Key, side: &[u8]) -> Option<Key> {
    crypto::fx_cf2(armor, long_term, side, b"challengelongterm").ok()
}

fn armor_key(subkey: &Key, ticket_session: &Key) -> Option<Key> {
    crypto::fx_cf2(subkey, ticket_session, b"subkeyarmor", b"ticketarmor").ok()
}

/// Verifies the request checksum over `covered`, decrypts the armored request and checks its
/// options. Returns the request the client really made.
fn open(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    outer: &KdcReq,
    fast: &FastArmoredReq,
    key: Key,
    covered: &[u8],
) -> Result<(KdcReq, FastState), Outcome> {
    let bad = cfg.invalid_armor;
    if fast.req_checksum.cksumtype != key.etype().checksum_type()
        || !matches!(
            crypto::verify_checksum(
                fast.req_checksum.cksumtype,
                &key,
                USAGE_FAST_REQ_CHKSUM,
                covered,
                &fast.req_checksum.checksum,
            ),
            Ok(true)
        )
    {
        return Err(bad);
    }
    if fast.enc_fast_req.etype != key.etype().id() {
        return Err(bad);
    }
    let plain =
        crypto::decrypt(&key, USAGE_FAST_ENC, &fast.enc_fast_req.cipher).map_err(|_| bad)?;
    let mut dec = ctx.decoder();
    let inner = FastReq::decode(&mut dec, &plain).map_err(|_| bad)?;
    if inner.options.value() & CRITICAL_OPTIONS != 0 {
        return Err(cfg.unsupported_option);
    }
    let state = FastState {
        armor_key: key,
        nonce: inner.body.nonce,
        challenge_key: None,
    };
    let request = KdcReq {
        app_tag: outer.app_tag,
        pvno: outer.pvno,
        msg_type: outer.msg_type,
        padata: (!inner.padata.is_empty()).then_some(inner.padata),
        body: inner.body,
        extra: Vec::new(),
    };
    Ok((request, state))
}

/// Opens the explicit armor of an AS-REQ.
pub(crate) fn open_as(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    req: &KdcReq,
) -> Result<(KdcReq, FastState), Refused> {
    let bad = Refused::from(cfg.invalid_armor);
    // The armor ticket is telemetry whether or not it can be used.
    capture_fast_armor(ctx, req);
    let value = req.padata_of(pa::PA_FX_FAST).ok_or(bad)?;
    let mut dec = ctx.decoder();
    let fast = decode_fast_request(&mut dec, &value.value).map_err(|_| UNREADABLE)?;
    let armor = fast.armor.as_ref().ok_or(bad)?;
    if armor.armor_type != FX_FAST_ARMOR_AP_REQUEST {
        return Err(bad);
    }
    let ap = ApReq::decode_bytes(&mut dec, &armor.armor_value, 0).map_err(|_| bad)?;
    let t = &ap.ticket;
    // Only a ticket-granting ticket this decoy issued can be armor.
    if !ctx.is_our_tgs(&t.sname, &t.realm.bytes) {
        return Err(bad);
    }
    let tgt_key = Etype::from_id(t.enc_part.etype)
        .and_then(|e| ctx.handler.state().secrets().tgt_key(e))
        .ok_or(bad)?;
    let plain = crypto::decrypt(tgt_key, 2, &t.enc_part.cipher).map_err(|_| bad)?;
    let ticket = EncTicketPart::decode(&mut dec, &plain).map_err(|_| bad)?;
    let (now, _) = ctx.now();
    let skew = i64::from(ctx.persona.clock_skew_secs);
    if ticket.endtime.unix < now.saturating_sub(skew)
        || crate::kdc::not_yet_valid(&ticket, now, skew)
    {
        return Err(bad);
    }
    let session = ticket.key.to_key().ok_or(bad)?;
    if ap.authenticator.etype != session.etype().id() {
        return Err(bad);
    }
    let auth = crypto::decrypt(
        &session,
        USAGE_ARMOR_AUTHENTICATOR,
        &ap.authenticator.cipher,
    )
    .map_err(|_| bad)?;
    let auth = Authenticator::decode(&mut dec, &auth).map_err(|_| bad)?;
    if auth.crealm.bytes != ticket.crealm.bytes || auth.cname.parts() != ticket.cname.parts() {
        return Err(bad);
    }
    if auth.ctime.unix.saturating_sub(now).saturating_abs() > skew {
        return Err(Refused::from(Outcome::ClockSkew));
    }
    let subkey = auth
        .subkey
        .as_ref()
        .and_then(crate::msg::EncryptionKey::to_key)
        .ok_or(bad)?;
    let key = armor_key(&subkey, &session).ok_or(bad)?;
    open(ctx, cfg, req, &fast, key, &req.body.raw).map_err(Refused::from)
}

/// Opens the implicit armor of a TGS-REQ: the TGT of PA-TGS-REQ is the armor ticket.
/// `ap_req` is the PA-TGS-REQ value, which the request checksum covers.
pub(crate) fn open_tgs(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    req: &KdcReq,
    ap_req: &[u8],
    tgt_session: &Key,
    subkey: Option<&Key>,
) -> Result<(KdcReq, FastState), Refused> {
    let bad = Refused::from(cfg.invalid_armor);
    let value = req.padata_of(pa::PA_FX_FAST).ok_or(bad)?;
    let mut dec = ctx.decoder();
    let fast = decode_fast_request(&mut dec, &value.value).map_err(|_| UNREADABLE)?;
    // Explicit armor is not used with a TGT that already armors the request.
    if fast.armor.is_some() {
        return Err(bad);
    }
    let subkey = subkey.ok_or(bad)?;
    let key = armor_key(subkey, tgt_session).ok_or(bad)?;
    open(ctx, cfg, req, &fast, key, ap_req).map_err(Refused::from)
}

/// The e-data of an armored KRB-ERROR: METHOD-DATA holding only PA-FX-FAST, whose armored
/// response carries the error itself and the persona's padata. `hints` turns persona hints
/// into PA-DATA.
pub(crate) fn armor_error(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    fast: &FastState,
    outcome: Outcome,
    error: &KrbError,
    hints: &dyn Fn(&[PaHint]) -> Vec<PaData>,
) -> Option<Vec<u8>> {
    let inner = KrbError {
        e_data: None,
        ..error.clone()
    }
    .encode();
    let preauth = matches!(outcome, Outcome::PreauthRequired | Outcome::PreauthFailed);
    let mut padata = Vec::new();
    if preauth && cfg.preauth_padata_first {
        padata.extend(hints(&cfg.preauth_padata));
    }
    for h in &cfg.error_padata {
        match h {
            PaHint::FxError { pa_type } => padata.push(PaData::new(*pa_type, inner.clone())),
            other => padata.extend(hints(std::slice::from_ref(other))),
        }
    }
    if preauth && !cfg.preauth_padata_first {
        padata.extend(hints(&cfg.preauth_padata));
    }
    let response = FastResponse {
        padata,
        strengthen_key: None,
        finished: None,
        nonce: fast.nonce,
    };
    let reply = seal(ctx, fast, &response)?;
    Some(encode_padata(&[PaData::new(pa::PA_FX_FAST, reply)]))
}

/// The PA-FX-FAST value carrying `response`.
pub(crate) fn seal(ctx: &Ctx<'_>, fast: &FastState, response: &FastResponse) -> Option<Vec<u8>> {
    let plain = response.encode_with(ctx.persona.encoding.signed_nonce);
    let cipher = crypto::encrypt_with_env(&fast.armor_key, USAGE_FAST_REP, &plain, ctx.env).ok()?;
    Some(encode_fast_reply(&EncryptedData {
        etype: fast.armor_key.etype().id(),
        kvno: None,
        cipher,
        extra: Vec::new(),
    }))
}
