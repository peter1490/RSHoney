//! FX-FAST on the KDC side (RFC 6113): opening an armored request, and putting errors and
//! replies inside the armor. Used only when the persona has a `fast` section.
//!
//! The armor key comes from a ticket-granting ticket of this decoy (explicit armor in the AS
//! exchange, the presented TGT itself in the TGS exchange) and the client's subkey, so nothing
//! another realm issued opens anything.

use crate::crypto::{self, Etype, Key};
use crate::der::{DecodeError, Deviation};
use crate::kdc::{Ctx, answers, capture_fast_armor};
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
/// hide-client-names, FAST option bit 1.
const OPTION_HIDE_CLIENT_NAMES: u32 = 0x4000_0000;
/// Unkeyed checksum types: RSA-MD4, RSA-MD5 and SHA-1. One that matches is still refused.
const UNKEYED_CHECKSUMS: [i32; 3] = [2, 7, 14];

/// Why armor could not be opened: the outcome, the case that tells it apart and, once the
/// armor key is made, the armor the error goes into.
#[derive(Debug)]
pub(crate) struct Refused {
    pub outcome: Outcome,
    pub case: Option<ErrorCase>,
    pub state: Option<Box<FastState>>,
}

impl Refused {
    fn new(outcome: Outcome, case: ErrorCase) -> Self {
        Self {
            outcome,
            case: Some(case),
            state: None,
        }
    }
}

/// PA-FX-FAST that is not an armored request.
fn unreadable() -> Refused {
    Refused::new(Outcome::Malformed, ErrorCase::FastUnreadable)
}

/// The armor of the request being served.
#[derive(Clone, Debug)]
pub(crate) struct FastState {
    pub armor_key: Key,
    /// The nonce of the armored request body.
    pub nonce: u32,
    /// The long-term key that opened the client's encrypted challenge.
    pub challenge_key: Option<Key>,
    /// The client asked not to be named outside the armor, and the persona serves that.
    pub hide_client: bool,
}

/// The challenge key of one side (RFC 6113 §5.4.6).
pub(crate) fn challenge_key(armor: &Key, long_term: &Key, side: &[u8]) -> Option<Key> {
    crypto::fx_cf2(armor, long_term, side, b"challengelongterm").ok()
}

fn armor_key(subkey: &Key, ticket_session: &Key) -> Option<Key> {
    crypto::fx_cf2(subkey, ticket_session, b"subkeyarmor", b"ticketarmor").ok()
}

/// What is wrong with the request checksum, if anything.
fn checksum_fault(key: &Key, checksum: &crate::msg::Checksum, covered: &[u8]) -> Option<ErrorCase> {
    let keyed = checksum.cksumtype == key.etype().checksum_type();
    if !keyed && !UNKEYED_CHECKSUMS.contains(&checksum.cksumtype) {
        return Some(ErrorCase::FastChecksumType);
    }
    let length =
        crypto::checksum(checksum.cksumtype, key, USAGE_FAST_REQ_CHKSUM, &[]).map(|v| v.len());
    if length.is_ok_and(|n| n != checksum.checksum.len()) {
        return Some(ErrorCase::FastChecksumType);
    }
    let verified = matches!(
        crypto::verify_checksum(
            checksum.cksumtype,
            key,
            USAGE_FAST_REQ_CHKSUM,
            covered,
            &checksum.checksum,
        ),
        Ok(true)
    );
    match (verified, keyed) {
        (false, _) => Some(ErrorCase::FastChecksum),
        (true, false) => Some(ErrorCase::FastChecksumUnkeyed),
        (true, true) => None,
    }
}

/// Decrypts the armored request, then checks its checksum over `covered` and its options.
/// Returns the request the client really made. Every fault from here on is answered inside
/// the armor.
fn open(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    outer: &KdcReq,
    fast: &FastArmoredReq,
    key: Key,
    covered: &[u8],
) -> Result<(KdcReq, FastState), Refused> {
    let state = |nonce: u32| FastState {
        armor_key: key.clone(),
        nonce,
        challenge_key: None,
        hide_client: false,
    };
    let refuse = |outcome: Outcome, case: ErrorCase| Refused {
        state: Some(Box::new(state(outer.body.nonce))),
        ..Refused::new(outcome, case)
    };
    let bad = |case: ErrorCase| refuse(cfg.invalid_armor, case);
    let undecryptable = || bad(ErrorCase::FastRequestUndecryptable);
    if fast.enc_fast_req.etype != key.etype().id() {
        // Some servers report a wrong label apart from a request that does not decrypt.
        return Err(if answers(ctx, ErrorCase::FastRequestEtype) {
            bad(ErrorCase::FastRequestEtype)
        } else {
            undecryptable()
        });
    }
    let plain = crypto::decrypt(&key, USAGE_FAST_ENC, &fast.enc_fast_req.cipher)
        .map_err(|_| undecryptable())?;
    let mut dec = ctx.decoder();
    let mut inner =
        FastReq::decode(&mut dec, &plain).map_err(|_| bad(ErrorCase::FastRequestUndecodable))?;
    if ctx.persona.tickets.time32 && !crate::kdc::wrap_times(&mut inner.body) {
        return Err(bad(ErrorCase::FastRequestUndecodable));
    }
    if let Some(case) = checksum_fault(&key, &fast.req_checksum, covered) {
        return Err(bad(case));
    }
    let options = inner.options.value();
    let served = if cfg.hide_client_names {
        OPTION_HIDE_CLIENT_NAMES
    } else {
        0
    };
    if options & CRITICAL_OPTIONS & !served != 0 {
        return Err(refuse(
            cfg.unsupported_option,
            ErrorCase::FastCriticalOption,
        ));
    }
    let state = FastState {
        hide_client: options & served != 0,
        ..state(inner.body.nonce)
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

/// The armor key of AP-REQ armor: the ticket must be a ticket-granting ticket of this decoy,
/// sealed with its key, and the authenticator must carry a subkey (RFC 6113 §5.4.1.1). The
/// checks are made in MIT's order, which decides the answer to armor with several faults.
fn armor_from_ap(ctx: &Ctx<'_>, cfg: &FastConfig, value: &[u8]) -> Result<Key, Refused> {
    let bad = |case: ErrorCase| Refused::new(cfg.invalid_armor, case);
    let mut dec = ctx.decoder();
    let ap = ApReq::decode_bytes(&mut dec, value, 0).map_err(|e| {
        bad(
            if matches!(e, DecodeError::Rejected(Deviation::BadPvno, _)) {
                ErrorCase::FastArmorVersion
            } else {
                ErrorCase::FastArmorUnreadable
            },
        )
    })?;
    let t = &ap.ticket;
    let is_tgs = ctx.is_our_tgs(&t.sname, &t.realm.bytes);
    let service = if is_tgs {
        None
    } else {
        let found = ctx
            .persona
            .realm_matches(&t.realm.bytes)
            .then(|| crate::kdc::service_of(ctx, &t.sname))
            .flatten();
        Some(found.ok_or_else(|| bad(ErrorCase::FastArmorUnknownServer))?)
    };
    let kvno = match &service {
        None => ctx
            .handler
            .principals()
            .ticket_granting()
            .map_or(1, |k| k.kvno),
        Some(s) => s.kvno,
    };
    if t.enc_part.kvno.is_some_and(|k| k != 0 && k != kvno) {
        return Err(bad(ErrorCase::FastArmorKvno));
    }
    let keys = service
        .as_ref()
        .and_then(|s| crate::kdc::principal_keys(ctx, s));
    let ticket_key = Etype::from_id(t.enc_part.etype)
        .and_then(|e| match &service {
            None => ctx
                .handler
                .state()
                .secrets()
                .tgt_key(e)
                .filter(|_| crate::kdc::tgs_accepts(ctx, e)),
            Some(_) => keys.as_ref().and_then(|k| k.get(e)),
        })
        .ok_or_else(|| bad(ErrorCase::FastArmorEtype))?;
    let ticket_bad = || bad(ErrorCase::FastArmorTicket);
    let plain = crypto::decrypt(ticket_key, 2, &t.enc_part.cipher).map_err(|_| ticket_bad())?;
    let ticket = EncTicketPart::decode(&mut dec, &plain).map_err(|_| ticket_bad())?;
    let session = ticket.key.to_key().ok_or_else(ticket_bad)?;
    if ap.authenticator.etype != session.etype().id() {
        return Err(ticket_bad());
    }
    let auth = crypto::decrypt(
        &session,
        USAGE_ARMOR_AUTHENTICATOR,
        &ap.authenticator.cipher,
    )
    .map_err(|_| ticket_bad())?;
    let auth = Authenticator::decode(&mut dec, &auth).map_err(|_| ticket_bad())?;
    if auth.crealm.bytes != ticket.crealm.bytes || auth.cname.parts() != ticket.cname.parts() {
        return Err(bad(ErrorCase::FastArmorClient));
    }
    let (now, _) = ctx.now();
    let skew = i64::from(ctx.persona.clock_skew_secs);
    if ticket.endtime.unix < now.saturating_sub(skew) {
        return Err(bad(ErrorCase::FastArmorExpired));
    }
    if crate::kdc::not_yet_valid(&ticket, now, skew) {
        return Err(ticket_bad());
    }
    if ctx.skewed(auth.ctime.unix, now) {
        return Err(Refused::new(Outcome::ClockSkew, ErrorCase::FastArmorSkew));
    }
    if !is_tgs {
        return Err(bad(ErrorCase::FastArmorNotTgt));
    }
    let subkey = auth
        .subkey
        .as_ref()
        .and_then(crate::msg::EncryptionKey::to_key)
        .ok_or_else(|| bad(ErrorCase::FastArmorNoSubkey))?;
    armor_key(&subkey, &session).ok_or_else(|| bad(ErrorCase::FastArmorNoSubkey))
}

/// Opens the explicit armor of an AS-REQ.
pub(crate) fn open_as(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    req: &KdcReq,
) -> Result<(KdcReq, FastState), Refused> {
    let bad = |case: ErrorCase| Refused::new(cfg.invalid_armor, case);
    // The armor ticket is telemetry whether or not it can be used.
    capture_fast_armor(ctx, req);
    let value = req.padata_of(pa::PA_FX_FAST).ok_or_else(unreadable)?;
    let mut dec = ctx.decoder();
    let fast = decode_fast_request(&mut dec, &value.value).map_err(|_| unreadable())?;
    let armor = fast
        .armor
        .as_ref()
        .ok_or_else(|| bad(ErrorCase::FastArmorMissing))?;
    if armor.armor_type != FX_FAST_ARMOR_AP_REQUEST {
        return Err(bad(ErrorCase::FastArmorType));
    }
    let key = armor_from_ap(ctx, cfg, &armor.armor_value)?;
    open(ctx, cfg, req, &fast, key, &req.body.raw)
}

/// Opens the armor of a TGS-REQ: the TGT of PA-TGS-REQ and its subkey, or (without a subkey)
/// AP-REQ armor. `ap_req` is the PA-TGS-REQ value, which the request checksum covers.
pub(crate) fn open_tgs(
    ctx: &Ctx<'_>,
    cfg: &FastConfig,
    req: &KdcReq,
    ap_req: &[u8],
    tgt_session: &Key,
    subkey: Option<&Key>,
) -> Result<(KdcReq, FastState), Refused> {
    let bad = |case: ErrorCase| Refused::new(cfg.invalid_armor, case);
    let value = req.padata_of(pa::PA_FX_FAST).ok_or_else(unreadable)?;
    let mut dec = ctx.decoder();
    let fast = decode_fast_request(&mut dec, &value.value).map_err(|_| unreadable())?;
    let key = match (&fast.armor, subkey) {
        (Some(a), _) if a.armor_type != FX_FAST_ARMOR_AP_REQUEST => {
            return Err(bad(ErrorCase::FastArmorType));
        }
        (Some(_), Some(_)) => return Err(bad(ErrorCase::FastArmorWithTgs)),
        (Some(a), None) => armor_from_ap(ctx, cfg, &a.armor_value)?,
        (None, Some(k)) => {
            armor_key(k, tgt_session).ok_or_else(|| bad(ErrorCase::FastArmorNoSubkey))?
        }
        (None, None) => return Err(bad(ErrorCase::FastArmorMissing)),
    };
    open(ctx, cfg, req, &fast, key, ap_req)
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
