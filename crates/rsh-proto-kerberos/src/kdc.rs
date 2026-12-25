//! The exchange engine: one request in, one answer out.
//!
//! Transports ([`crate::stream`], [`crate::datagram`]) hand complete messages to
//! [`process`] (KDC requests) or [`process_kpasswd`] (password change) and send what comes
//! back. Everything written comes from the persona; everything encrypted is encrypted under
//! a planted key or under this decoy's own generated ticket-granting keys.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Env};

use crate::crackable;
use crate::crypto::{self, Etype, Key};
use crate::der::{self, DecodeError, Decoder, Deviation};
use crate::events::{
    AnomalyKind, AnomalyRecord, CredentialRecord, CredentialVerdict, ExtensionRecord,
    HoneytokenRecord, HoneytokenUsage, IssuedKind, KdcEvent, KdcEventKind, KpasswdRecord,
    PadataDetail, PadataSummary, PresentedRecord, ReplyRecord, RequestKind, RequestRecord,
    TicketRecord, TicketRejection,
};
use crate::fast::FastState;
use crate::handler::KdcHandler;
use crate::heuristics::SignalKind;
use crate::msg::error::encode_typed_data;
use crate::msg::padata::{self as pa, EtypeInfo2Entry, EtypeInfoEntry, PaEncTsEnc, PaForUser};
use crate::msg::types::{decode_auth_data, encode_padata, escape};
use crate::msg::{
    ApReq, AuthDataEntry, Authenticator, EncKdcRepPart, EncTicketPart, EncryptedData,
    EncryptionKey, HostAddress, KString, KdcRep, KdcReq, KdcReqBody, KerberosFlags, KrbError,
    LastReqEntry, Message, PaData, PrincipalName, Ticket, TransitedEncoding, TypedDataEntry, app,
    decode_message, flags,
};
use crate::persona::{
    Delay, EData, ErrorAction, ErrorCase, FlagRules, HintEtypes, KdcPersona, KeyExpiration,
    KpasswdResult, KpasswdRules, LastReqValue, NoClientKey, Outcome, PaHint, PacBuffer, Preference,
    Presence, RealmSource, RenewPolicy, ReplyName, SnameSource, StateCheck, TgsAuthData,
    TicketEtypeChoice, UnknownClient, UsecMode,
};
use crate::principal::{
    KeySource, Lookup, PlantedKeys, PlantedPassword, Principal, PrincipalKind, PrincipalState,
};
use crate::state::{CachedReply, IssuedTicket, ticket_fingerprint};
use crate::time::KerberosTime;

/// Protocol name passed to `AuthPolicy`.
pub const SERVICE: &str = "kerberos";

/// Key usage of the AS-REQ checksum in the reply (RFC 6806 §11).
const USAGE_AS_REQ_CHECKSUM: u32 = 56;
/// NT-ENTERPRISE name type.
const NT_ENTERPRISE: i32 = 10;
/// Pre-authentication types that authenticate but that the façade does not implement
/// (PKINIT old and new, FAST, encrypted challenge, PKINIT-KX, SPAKE).
const UNSUPPORTED_AUTH: [i32; 6] = [14, 16, 136, 138, 147, 151];
/// Deviation anomalies reported individually per request.
const MAX_DEVIATION_EVENTS: usize = 16;
/// Numbers of a request's lists written into telemetry text (the raw octets hold them all).
const MAX_LISTED: usize = 64;
/// Encryption types kept in a request record.
const MAX_RECORDED_ETYPES: usize = 1024;

/// The request being served.
pub(crate) struct Ctx<'a> {
    pub persona: &'a KdcPersona,
    pub handler: &'a dyn KdcHandler,
    pub env: &'a dyn Env,
    pub conn: &'a ConnInfo,
    /// Monotonic time (budgets, lockouts, facts).
    pub mono: Duration,
    /// Credentials captured, for the session summary.
    pub credentials: &'a AtomicU32,
}

impl Ctx<'_> {
    pub(crate) fn emit(&self, kind: KdcEventKind) {
        let at_unix_ms = self
            .env
            .now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        self.handler
            .on_event(self.conn, &KdcEvent { at_unix_ms, kind });
    }

    pub(crate) fn anomaly(&self, kind: AnomalyKind, detail: impl Into<String>) {
        let mut detail = detail.into();
        if detail.len() > 1024 {
            let mut cut = 1024;
            while !detail.is_char_boundary(cut) {
                cut -= 1;
            }
            detail.truncate(cut);
        }
        self.emit(KdcEventKind::Anomaly(AnomalyRecord { kind, detail }));
    }

    /// Whether `sname` in `realm` is this decoy's ticket-granting service.
    pub(crate) fn is_our_tgs(&self, sname: &PrincipalName, realm: &[u8]) -> bool {
        self.persona.realm_matches(realm) && is_krbtgt_for_us(self.persona, sname) == Some(true)
    }

    /// The clock and the `susec` of a KRB-ERROR: (seconds, microseconds of the time field,
    /// microseconds of `susec`).
    fn error_stamp(&self, mode: UsecMode) -> (i64, u32, u32) {
        let (secs, micros) = self.now();
        match mode {
            UsecMode::Zero => (secs, micros, 0),
            UsecMode::Random => (secs, micros, self.random_u32() % 1_000_000),
            UsecMode::Clock => (secs, micros, micros),
            UsecMode::ClockCount => {
                let (secs, micros) = self.handler.state().stamp(secs, micros);
                (secs, micros, micros)
            }
        }
    }

    /// The time of a FAST finished message or of the KDC's encrypted challenge.
    fn fast_stamp(&self) -> (i64, u32) {
        let (secs, micros) = self.now();
        match self.persona.encoding.susec {
            UsecMode::ClockCount => self.handler.state().stamp(secs, micros),
            _ => (secs, micros),
        }
    }

    /// Whether a client's timestamp is further from the clock than the skew allows.
    pub(crate) fn skewed(&self, unix: i64, now: i64) -> bool {
        let skew = i64::from(self.persona.clock_skew_secs);
        let apart = unix.saturating_sub(now);
        if self.persona.tickets.time32 {
            // Two 32-bit times: the difference wraps.
            #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
            let wrapped = apart as u32 as i32;
            i64::from(wrapped.unsigned_abs()) > skew
        } else {
            apart.saturating_abs() > skew
        }
    }

    pub(crate) fn now(&self) -> (i64, u32) {
        match self.env.now().duration_since(UNIX_EPOCH) {
            Ok(d) => (
                i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                d.subsec_micros(),
            ),
            Err(_) => (0, 0),
        }
    }

    fn mono_secs(&self) -> u64 {
        self.mono.as_secs()
    }

    fn source(&self) -> IpAddr {
        self.conn.peer.ip()
    }

    fn signal(&self, kind: SignalKind, value: &str) {
        for f in self
            .handler
            .state()
            .signal(self.mono_secs(), self.source(), kind, value)
        {
            self.emit(KdcEventKind::Fact(f));
        }
    }

    fn time(&self, unix: i64) -> KerberosTime {
        KerberosTime::format(unix, 0, self.persona.encoding.time_precision)
    }

    fn kstr(&self, b: &[u8]) -> KString {
        KString::with_tag(self.persona.encoding.string_tag, b)
    }

    fn realm(&self) -> KString {
        self.kstr(self.persona.realm.name.as_bytes())
    }

    /// A client's name as a reply carries it. A KDC decodes a name and writes it again, so the
    /// string type is the persona's and unknown fields are gone (MIT 1.22.5 does not echo
    /// them); the request's own spelling stays in the events.
    fn rewritten(&self, name: &PrincipalName) -> PrincipalName {
        PrincipalName {
            name_type: name.name_type,
            components: name
                .components
                .iter()
                .map(|c| self.kstr(&c.bytes))
                .collect(),
            extra: Vec::new(),
        }
    }

    fn krbtgt(&self) -> PrincipalName {
        let tag = self.persona.encoding.string_tag;
        PrincipalName {
            name_type: self.persona.names.krbtgt_name_type,
            components: vec![
                KString::with_tag(tag, b"krbtgt"),
                KString::with_tag(tag, self.persona.realm.name.as_bytes()),
            ],
            extra: Vec::new(),
        }
    }

    fn random_u32(&self) -> u32 {
        let mut b = [0u8; 4];
        self.env.fill_random(&mut b);
        u32::from_le_bytes(b)
    }

    fn draw_delay(&self, d: &Delay) -> u64 {
        let lo = u64::from(d.min_ms);
        let span = u64::from(d.max_ms).saturating_sub(lo);
        if span == 0 {
            return lo;
        }
        lo.saturating_add(u64::from(self.random_u32()) % span.saturating_add(1))
    }

    pub(crate) fn decoder(&self) -> Decoder<'_> {
        Decoder::new(
            &self.persona.decoding.limits,
            &self.persona.decoding.tolerances,
        )
    }

    fn capture(&self, rec: CredentialRecord) {
        self.credentials.fetch_add(1, Ordering::Relaxed);
        self.emit(KdcEventKind::Credential(Box::new(rec)));
    }
}

/// The answer to one request.
#[derive(Debug)]
pub(crate) struct Answer {
    /// Octets to send (without stream framing); `None`: nothing is sent.
    pub bytes: Option<Vec<u8>>,
    /// `None` for success.
    pub outcome: Option<Outcome>,
    /// What the transport does.
    pub action: ErrorAction,
    pub message: &'static str,
    pub error_code: Option<i32>,
    pub delay_ms: u64,
    pub too_big: bool,
    pub dropped: bool,
    /// A ticket was issued and is in `bytes`.
    pub issued: bool,
    /// Events that are true only if `bytes` is delivered.
    pub on_sent: Vec<KdcEventKind>,
}

impl Answer {
    fn success(bytes: Vec<u8>, message: &'static str, on_sent: Vec<KdcEventKind>) -> Self {
        Self {
            bytes: Some(bytes),
            outcome: None,
            action: ErrorAction::Reply,
            message,
            error_code: None,
            delay_ms: 0,
            too_big: false,
            dropped: false,
            issued: true,
            on_sent,
        }
    }
}

/// The digest a repeated request is recognised by.
fn request_digest(raw: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(raw).into()
}

impl Answer {
    /// The reply to a repeated request.
    fn from_cached(c: CachedReply) -> Self {
        Self {
            issued: !c.pending.is_empty(),
            bytes: Some(c.bytes),
            outcome: c.outcome,
            action: c.action,
            message: c.message,
            error_code: c.error_code,
            delay_ms: 0,
            too_big: false,
            dropped: false,
            on_sent: c.pending,
        }
    }
}

/// Emits the reply record and the events that depend on delivery.
pub(crate) fn report(ctx: &Ctx<'_>, ans: &mut Answer) {
    ctx.emit(KdcEventKind::Reply(ReplyRecord {
        outcome: ans.outcome,
        message: if ans.bytes.is_some() {
            ans.message
        } else {
            "none"
        },
        error_code: ans.error_code.filter(|_| ans.bytes.is_some()),
        bytes: ans.bytes.as_ref().map_or(0, Vec::len),
        delay_ms: ans.delay_ms,
        too_big: ans.too_big,
        dropped_amplification: ans.dropped,
    }));
    if ans.bytes.is_some() {
        for e in std::mem::take(&mut ans.on_sent) {
            ctx.emit(e);
        }
    }
}

/// Material for KRB-ERROR fields and hints.
#[derive(Clone, Default)]
pub(crate) struct ErrCtx {
    realm: Option<Vec<u8>>,
    cname: Option<PrincipalName>,
    crealm: Option<Vec<u8>>,
    sname: Option<PrincipalName>,
    ctime: Option<(KerberosTime, Option<u32>)>,
    crealm_override: Option<String>,
    subject: Option<HintSubject>,
    client_etypes: Vec<i32>,
    /// The armor of an opened FAST request: errors and replies go inside it.
    fast: Option<FastState>,
    /// The AS-REQ as received, kept when a reply must carry its checksum.
    raw_request: Option<Vec<u8>>,
    /// The request being answered is a TGS-REQ (`errors.tgs` applies).
    tgs: bool,
}

/// Whose key material hints describe.
#[derive(Clone, Debug)]
struct HintSubject {
    salt: Vec<u8>,
    default_salt: bool,
    etypes: Vec<Etype>,
    iterations: Option<u32>,
}

impl HintSubject {
    fn of(p: &Principal) -> Self {
        Self {
            salt: p.salt.clone(),
            default_salt: p.default_salt,
            etypes: p.etypes.clone(),
            iterations: p.iterations,
        }
    }

    fn phantom(persona: &KdcPersona, parts: &[&[u8]]) -> Self {
        Self {
            salt: crate::principal::default_salt(persona.realm.name.as_bytes(), parts),
            default_salt: true,
            etypes: persona.names.phantom.etypes.clone(),
            iterations: persona.names.phantom.iterations,
        }
    }
}

fn bit(n: u32) -> u32 {
    0x8000_0000u32.checked_shr(n).unwrap_or(0)
}

/// First qualifying type by the given preference.
fn choose(
    pref: Preference,
    supported: &[Etype],
    client: &[i32],
    ok: impl Fn(Etype) -> bool,
) -> Option<Etype> {
    match pref {
        Preference::Client => client
            .iter()
            .filter_map(|i| Etype::from_id(*i))
            .find(|e| supported.contains(e) && ok(*e)),
        Preference::Server => supported
            .iter()
            .copied()
            .find(|e| client.contains(&e.id()) && ok(*e)),
    }
}

fn hint_etypes(ctx: &Ctx<'_>, which: HintEtypes, subj: &HintSubject, client: &[i32]) -> Vec<Etype> {
    let sup = &ctx.persona.encryption.supported;
    let has = |e: Etype| subj.etypes.contains(&e);
    match which {
        HintEtypes::ServerOrder => sup
            .iter()
            .copied()
            .filter(|e| has(*e) && client.contains(&e.id()))
            .collect(),
        HintEtypes::ClientOrder => {
            let mut v: Vec<Etype> = Vec::new();
            for e in client.iter().filter_map(|i| Etype::from_id(*i)) {
                if sup.contains(&e) && has(e) && !v.contains(&e) {
                    v.push(e);
                }
            }
            v
        }
        HintEtypes::AllServerOrder => sup.iter().copied().filter(|e| has(*e)).collect(),
        HintEtypes::Reply => choose(ctx.persona.encryption.reply_etype, sup, client, has)
            .into_iter()
            .collect(),
    }
}

fn s2kparams(e: Etype, subj: &HintSubject, p: Presence) -> Option<Vec<u8>> {
    let default = e.default_iterations()?;
    let n = subj.iterations.unwrap_or(default);
    match p {
        Presence::Always | Presence::AllTypes => Some(n.to_be_bytes().to_vec()),
        Presence::NonDefault if n != default => Some(n.to_be_bytes().to_vec()),
        _ => None,
    }
}

fn salt_for(e: Etype, subj: &HintSubject, p: Presence) -> Option<Vec<u8>> {
    if !e.uses_salt() && p != Presence::AllTypes {
        return None;
    }
    match p {
        Presence::Always | Presence::AllTypes => Some(subj.salt.clone()),
        Presence::NonDefault if !subj.default_salt => Some(subj.salt.clone()),
        _ => None,
    }
}

/// Builds PA-DATA from persona hints, in persona order.
fn build_hints(
    ctx: &Ctx<'_>,
    hints: &[PaHint],
    subj: Option<&HintSubject>,
    client: &[i32],
) -> Vec<PaData> {
    let mut out = Vec::new();
    for h in hints {
        match h {
            PaHint::EtypeInfo2 {
                pa_type,
                etypes,
                salt,
                s2kparams: sp,
                omit_if_empty,
            } => {
                let Some(s) = subj else { continue };
                let list = hint_etypes(ctx, *etypes, s, client);
                if list.is_empty() && *omit_if_empty {
                    continue;
                }
                let entries: Vec<EtypeInfo2Entry> = list
                    .iter()
                    .map(|e| EtypeInfo2Entry {
                        etype: e.id(),
                        salt: salt_for(*e, s, *salt).map(|v| ctx.kstr(&v)),
                        s2kparams: s2kparams(*e, s, *sp),
                    })
                    .collect();
                out.push(PaData::new(*pa_type, pa::encode_etype_info2(&entries)));
            }
            PaHint::EtypeInfo {
                pa_type,
                etypes,
                salt,
                omit_if_empty,
            } => {
                let Some(s) = subj else { continue };
                let list = hint_etypes(ctx, *etypes, s, client);
                if list.is_empty() && *omit_if_empty {
                    continue;
                }
                let entries: Vec<EtypeInfoEntry> = list
                    .iter()
                    .map(|e| EtypeInfoEntry {
                        etype: e.id(),
                        salt: salt_for(*e, s, *salt),
                    })
                    .collect();
                out.push(PaData::new(*pa_type, pa::encode_etype_info(&entries)));
            }
            PaHint::PwSalt { pa_type } => {
                if let Some(s) = subj {
                    out.push(PaData::new(*pa_type, s.salt.clone()));
                }
            }
            PaHint::Empty { pa_type } => out.push(PaData::new(*pa_type, Vec::new())),
            PaHint::EmptyIfKey { pa_type } => {
                let has_key = subj.is_some_and(|s| {
                    !hint_etypes(ctx, HintEtypes::ClientOrder, s, client).is_empty()
                });
                if has_key {
                    out.push(PaData::new(*pa_type, Vec::new()));
                }
            }
            PaHint::Raw { pa_type, hex } => {
                out.push(PaData::new(*pa_type, hex::decode(hex).unwrap_or_default()))
            }
            PaHint::Der { pa_type, value } => out.push(PaData::new(*pa_type, value.encode())),
            // Placeholder filled once the reply key is known (see `build_rep`).
            PaHint::ReqEncPaRep { pa_type } => out.push(PaData::new(*pa_type, Vec::new())),
            // Only meaningful inside an armored error, and where a request is answered.
            PaHint::FxError { .. } | PaHint::PacOptions { .. } => {}
        }
    }
    out
}

/// The persona's answer for `outcome`.
pub(crate) fn error(ctx: &Ctx<'_>, ectx: &ErrCtx, outcome: Outcome) -> Answer {
    error_answer(ctx, ectx, outcome, None)
}

/// The persona's answer for the condition `case`, or else its answer for `outcome`.
fn error_case(ctx: &Ctx<'_>, ectx: &ErrCtx, outcome: Outcome, case: ErrorCase) -> Answer {
    error_answer(ctx, ectx, outcome, Some(case))
}

fn error_answer(ctx: &Ctx<'_>, ectx: &ErrCtx, outcome: Outcome, case: Option<ErrorCase>) -> Answer {
    let p = ctx.persona;
    let mut ans = Answer {
        bytes: None,
        outcome: Some(outcome),
        action: ErrorAction::Silence,
        message: "krb_error",
        error_code: None,
        delay_ms: 0,
        too_big: false,
        dropped: false,
        issued: false,
        on_sent: Vec::new(),
    };
    let Some(spec) = case
        .and_then(|c| p.errors.cases.get(&c))
        .or_else(|| ectx.tgs.then(|| p.errors.tgs.get(&outcome)).flatten())
        .or_else(|| p.error(outcome))
    else {
        return ans;
    };
    ans.action = spec.action;
    ans.error_code = Some(spec.code);
    if matches!(spec.action, ErrorAction::Silence | ErrorAction::Close) {
        return ans;
    }
    let layout = spec.layout.as_ref().unwrap_or(&p.errors.layout);
    let (now, micros, susec) = ctx.error_stamp(p.encoding.susec);
    let req_realm = ectx.realm.as_deref().map(|r| ctx.kstr(r));
    let realm = match layout.realm {
        RealmSource::Canonical => ctx.realm(),
        RealmSource::Request => req_realm.clone().unwrap_or_else(|| ctx.realm()),
    };
    let crealm = if layout.crealm && ectx.cname.is_some() {
        Some(match &ectx.crealm_override {
            Some(t) => ctx.kstr(t.as_bytes()),
            None => match (&ectx.crealm, layout.realm) {
                (Some(c), RealmSource::Request) => ctx.kstr(c),
                _ => realm.clone(),
            },
        })
    } else {
        None
    };
    let sname = match layout.sname {
        SnameSource::Request => ectx
            .sname
            .as_ref()
            .map_or_else(|| ctx.krbtgt(), |n| ctx.rewritten(n)),
        SnameSource::Krbtgt => ctx.krbtgt(),
    };
    let (ctime, cusec) = match (&ectx.ctime, layout.echo_ctime) {
        (Some((t, u)), true) => (Some(t.clone()), Some(u.unwrap_or(0))),
        _ => (None, None),
    };
    let e_data = match &spec.e_data {
        EData::None => None,
        EData::MethodData { entries } => Some(encode_padata(&build_hints(
            ctx,
            entries,
            ectx.subject.as_ref(),
            &ectx.client_etypes,
        ))),
        EData::TypedData { entries } => Some(encode_typed_data(
            &entries
                .iter()
                .map(|e| TypedDataEntry {
                    data_type: e.data_type,
                    data_value: e.hex.as_ref().map(|h| hex::decode(h).unwrap_or_default()),
                })
                .collect::<Vec<_>>(),
        )),
        EData::Der { value } => Some(value.encode()),
        EData::Raw { hex } => Some(hex::decode(hex).unwrap_or_default()),
    };
    let mut err = KrbError {
        pvno: 5,
        msg_type: i64::from(app::KRB_ERROR),
        ctime,
        cusec,
        stime: KerberosTime::format(now, micros, p.encoding.time_precision),
        susec,
        error_code: spec.code,
        crealm,
        cname: if layout.cname {
            ectx.cname.as_ref().map(|n| ctx.rewritten(n))
        } else {
            None
        },
        realm,
        sname,
        e_text: spec.text.as_ref().map(|t| ctx.kstr(t.as_bytes())),
        e_data,
        extra: Vec::new(),
    };
    if let (Some(cfg), Some(state)) = (&p.fast, &ectx.fast) {
        let hints = |h: &[PaHint]| build_hints(ctx, h, ectx.subject.as_ref(), &ectx.client_etypes);
        err.e_data = crate::fast::armor_error(ctx, cfg, state, outcome, &err, &hints);
        // The error outside the armor does not name a client that asked to be hidden.
        if state.hide_client && err.cname.is_some() {
            err.cname = Some(anonymous_name(p.encoding.string_tag));
            if err.crealm.is_some() {
                err.crealm = Some(ctx.kstr(ANONYMOUS_REALM.as_bytes()));
            }
        }
    }
    ans.bytes = Some(err.encode());
    ans
}

/// Replaces an answer larger than `max` by the `response_too_big` outcome, or drops it.
pub(crate) fn fit(ctx: &Ctx<'_>, ectx: &ErrCtx, ans: Answer, max: Option<usize>) -> Answer {
    let Some(max) = max else { return ans };
    if ans.bytes.as_ref().is_none_or(|b| b.len() <= max) {
        return ans;
    }
    let mut alt = error(ctx, ectx, Outcome::ResponseTooBig);
    alt.too_big = true;
    if alt.bytes.as_ref().is_some_and(|b| b.len() > max) {
        alt.bytes = None;
        alt.dropped = true;
    }
    alt
}

fn finish(ctx: &Ctx<'_>, ectx: &ErrCtx, ans: Answer, max: Option<usize>) -> Answer {
    let mut ans = fit(ctx, ectx, ans, max);
    ans.delay_ms = if ans.bytes.is_some() {
        ctx.draw_delay(ctx.persona.delay(ans.outcome))
    } else {
        0
    };
    ans
}

// ---------------------------------------------------------------------------------------------
// Request telemetry
// ---------------------------------------------------------------------------------------------

fn padata_summaries(ctx: &Ctx<'_>, req: &KdcReq) -> Vec<PadataSummary> {
    let Some(list) = &req.padata else {
        return Vec::new();
    };
    list.iter()
        .take(64)
        .map(|d| {
            let mut dec = ctx.decoder();
            let detail = match d.padata_type {
                pa::PA_ENC_TIMESTAMP => Some(match pa::decode_encrypted(&mut dec, &d.value) {
                    Ok(e) => PadataDetail::EncTimestamp {
                        etype: e.etype,
                        kvno: e.kvno,
                        cipher_len: e.cipher.len(),
                    },
                    Err(e) => PadataDetail::Undecodable {
                        error: e.to_string(),
                    },
                }),
                pa::PA_PAC_REQUEST => Some(match pa::decode_pac_request(&mut dec, &d.value) {
                    Ok(include_pac) => PadataDetail::PacRequest { include_pac },
                    Err(e) => PadataDetail::Undecodable {
                        error: e.to_string(),
                    },
                }),
                pa::PA_PAC_OPTIONS => Some(match pa::decode_pac_options(&mut dec, &d.value) {
                    Ok(f) => PadataDetail::PacOptions {
                        flags: hex::encode(&f.bits),
                    },
                    Err(e) => PadataDetail::Undecodable {
                        error: e.to_string(),
                    },
                }),
                pa::PA_FOR_USER => Some(match PaForUser::decode(&mut dec, &d.value) {
                    Ok(f) => PadataDetail::ForUser {
                        user: f.user_name.display(),
                        realm: f.user_realm.display(),
                        auth_package: f.auth_package.display(),
                        cksumtype: f.cksum.cksumtype,
                    },
                    Err(e) => PadataDetail::Undecodable {
                        error: e.to_string(),
                    },
                }),
                pa::PA_FX_FAST => Some(
                    match crate::msg::fast::decode_fast_request(&mut dec, &d.value) {
                        Ok(f) => {
                            let ap = f.armor_ap_req(&mut dec);
                            PadataDetail::FastArmored {
                                armor_type: f.armor.as_ref().map(|a| a.armor_type),
                                armor_ticket: ap.as_ref().map(|a| {
                                    format!(
                                        "{}@{}",
                                        a.ticket.sname.display(),
                                        a.ticket.realm.display()
                                    )
                                }),
                                armor_ticket_etype: ap.as_ref().map(|a| a.ticket.enc_part.etype),
                                armor_ticket_kvno: ap.as_ref().and_then(|a| a.ticket.enc_part.kvno),
                                req_checksum_type: f.req_checksum.cksumtype,
                                enc_fast_req_etype: f.enc_fast_req.etype,
                                enc_fast_req_len: f.enc_fast_req.cipher.len(),
                            }
                        }
                        Err(e) => PadataDetail::Undecodable {
                            error: e.to_string(),
                        },
                    },
                ),
                pa::PA_PK_AS_REQ | pa::PA_PK_AS_REQ_OLD => {
                    Some(
                        match crate::msg::fast::decode_pk_as_req(&mut dec, &d.value) {
                            Ok(mut summary) => {
                                // The DER copies travel in the credential events.
                                for c in &mut summary.certificates {
                                    c.der.clear();
                                }
                                PadataDetail::PkAsReq {
                                    summary: Box::new(summary),
                                }
                            }
                            Err(e) => PadataDetail::Undecodable {
                                error: e.to_string(),
                            },
                        },
                    )
                }
                pa::PA_TGS_REQ => Some(match ApReq::decode_bytes(&mut dec, &d.value, 0) {
                    Ok(a) => PadataDetail::TgsReq {
                        ticket_realm: a.ticket.realm.display(),
                        ticket_sname: a.ticket.sname.display(),
                        ticket_etype: a.ticket.enc_part.etype,
                        ticket_kvno: a.ticket.enc_part.kvno,
                        authenticator_etype: a.authenticator.etype,
                        ap_options: hex::encode(&a.ap_options.bits),
                    },
                    Err(e) => PadataDetail::Undecodable {
                        error: e.to_string(),
                    },
                }),
                _ => None,
            };
            PadataSummary {
                padata_type: d.padata_type,
                name: pa::pa_name(d.padata_type),
                len: d.value.len(),
                detail,
            }
        })
        .collect()
}

fn name_shape(n: Option<&PrincipalName>) -> String {
    n.map_or_else(
        || "-".to_owned(),
        |n| format!("{}:{}", n.name_type, n.components.len()),
    )
}

/// `v` as comma-separated text, cut after [`MAX_LISTED`] entries.
fn listed(v: &[i32]) -> String {
    let mut out = v
        .iter()
        .take(MAX_LISTED)
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if let Some(more) = v.len().checked_sub(MAX_LISTED).filter(|n| *n > 0) {
        out.push_str(&format!(",+{more}"));
    }
    out
}

fn shape(req: &KdcReq) -> String {
    let b = &req.body;
    format!(
        "{};pvno={};opts={:08x};etypes={};pa={};cname={};sname={};realm_tag={:02x};from={};till={};rtime={};nonce_len={};addrs={};encad={};addl={};extra={}",
        if req.app_tag == app::AS_REQ {
            "as"
        } else {
            "tgs"
        },
        req.pvno,
        b.kdc_options.value(),
        listed(&b.etypes),
        listed(&req.padata_types()),
        name_shape(b.cname.as_ref()),
        name_shape(b.sname.as_ref()),
        b.realm.tag,
        b.from.as_ref().map_or_else(
            || "-".to_owned(),
            |t| String::from_utf8_lossy(&t.text).into_owned()
        ),
        String::from_utf8_lossy(&b.till.text),
        b.rtime.as_ref().map_or_else(
            || "-".to_owned(),
            |t| String::from_utf8_lossy(&t.text).into_owned()
        ),
        // Octets of the minimal encoding: tools draw nonces from different ranges.
        match b.nonce {
            0..=0x7f => 1,
            0x80..=0x7fff => 2,
            0x8000..=0x7f_ffff => 3,
            0x80_0000..=0x7fff_ffff => 4,
            _ => 5,
        },
        b.addresses.as_ref().map_or(0, Vec::len),
        u8::from(b.enc_authorization_data.is_some()),
        b.additional_tickets.as_ref().map_or(0, Vec::len),
        req.extra.len() + b.extra.len(),
    )
}

fn request_record(
    ctx: &Ctx<'_>,
    raw: &[u8],
    kind: RequestKind,
    req: Option<&KdcReq>,
    deviations: Vec<crate::der::DecodeAnomaly>,
    decode_error: Option<DecodeError>,
) -> RequestRecord {
    let mut r = RequestRecord {
        transport: ctx.conn.transport,
        kind,
        raw: raw.to_vec(),
        pvno: None,
        msg_type: None,
        client: None,
        realm: None,
        service: None,
        etypes: Vec::new(),
        kdc_options: None,
        kdc_option_names: Vec::new(),
        padata: Vec::new(),
        addresses: Vec::new(),
        from: None,
        till: None,
        rtime: None,
        nonce: None,
        additional_tickets: 0,
        enc_authorization_data: false,
        unknown_fields: 0,
        deviations,
        decode_error,
        shape: String::new(),
    };
    if let Some(req) = req {
        let b = &req.body;
        r.pvno = Some(req.pvno);
        r.msg_type = Some(req.msg_type);
        r.client = b.cname.clone();
        r.realm = Some(b.realm.clone());
        r.service = b.sname.clone();
        r.etypes = b.etypes.iter().copied().take(MAX_RECORDED_ETYPES).collect();
        r.kdc_options = Some(hex::encode(&b.kdc_options.bits));
        r.kdc_option_names = flags::kdc_option_names(b.kdc_options.value());
        r.padata = padata_summaries(ctx, req);
        r.addresses = b
            .addresses
            .as_ref()
            .map(|a| a.iter().map(HostAddress::display).collect())
            .unwrap_or_default();
        r.from = b.from.clone();
        r.till = Some(b.till.clone());
        r.rtime = b.rtime.clone();
        r.nonce = Some(b.nonce);
        r.additional_tickets = b.additional_tickets.as_ref().map_or(0, Vec::len);
        r.enc_authorization_data = b.enc_authorization_data.is_some();
        r.unknown_fields = req.extra.len() + b.extra.len();
        r.shape = shape(req);
    } else {
        r.shape = format!("{kind:?}").to_lowercase();
    }
    r
}

fn etype_signals(ctx: &Ctx<'_>, etypes: &[i32]) {
    let weak = ctx.handler.state().weak_etypes();
    let list = listed(etypes);
    if !etypes.is_empty() && etypes.iter().all(|e| weak.contains(e)) {
        ctx.signal(SignalKind::WeakEtypeOnly, &list);
    } else if etypes.first().is_some_and(|e| weak.contains(e)) {
        ctx.signal(SignalKind::WeakEtypeFirst, &list);
    }
}

// ---------------------------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------------------------

/// Reads the times of a request body as 32-bit values that wrap (`tickets.time32`). `false`:
/// a time is one second before 1970, which a server holding them that way does not decode.
pub(crate) fn wrap_times(body: &mut KdcReqBody) -> bool {
    let mut decodes = true;
    let times = [
        body.from.as_mut(),
        Some(&mut body.till),
        body.rtime.as_mut(),
    ];
    for t in times.into_iter().flatten() {
        decodes &= t.unix != -1;
        t.unix = t.unix.rem_euclid(1 << 32);
    }
    decodes
}

/// [`wrap_times`] for a decoded message.
fn wrap_message_times(mut message: Message) -> Result<Message, DecodeError> {
    if let Message::AsReq(req) | Message::TgsReq(req) = &mut message
        && !wrap_times(&mut req.body)
    {
        return Err(DecodeError::Rejected(Deviation::TimeRange, "KerberosTime"));
    }
    Ok(message)
}

/// Processes one KDC message. `max_reply` bounds the reply (datagrams).
pub(crate) async fn process(ctx: &Ctx<'_>, raw: &[u8], max_reply: Option<usize>) -> Answer {
    let lookaside = ctx.persona.transport.lookaside.as_ref();
    let mut request_key = None;
    let mut dec = ctx.decoder();
    let mut decoded = decode_message(&mut dec, raw);
    let (deviations, _) = dec.take_anomalies();
    if ctx.persona.tickets.time32 {
        decoded = decoded.and_then(wrap_message_times);
    }
    let mut ectx = ErrCtx::default();
    if !deviations.is_empty() {
        let detail = deviations
            .iter()
            .take(MAX_DEVIATION_EVENTS)
            .map(|d| format!("{:?}@{}", d.deviation, d.at))
            .collect::<Vec<_>>()
            .join(" ");
        ctx.anomaly(AnomalyKind::Deviation, detail);
    }
    let ans = match decoded {
        Err(e) => {
            ctx.emit(KdcEventKind::Request(Box::new(request_record(
                ctx,
                raw,
                RequestKind::Undecodable,
                None,
                deviations,
                Some(e.clone()),
            ))));
            ctx.anomaly(AnomalyKind::Malformed, e.to_string());
            ctx.signal(SignalKind::Malformed, &e.to_string());
            let o = if matches!(e, DecodeError::Rejected(Deviation::BadPvno, _)) {
                Outcome::BadPvno
            } else {
                Outcome::Malformed
            };
            error(ctx, &ectx, o)
        }
        Ok(Message::AsReq(req)) | Ok(Message::TgsReq(req)) => {
            let kind = if req.app_tag == app::AS_REQ {
                RequestKind::AsReq
            } else {
                RequestKind::TgsReq
            };
            ctx.emit(KdcEventKind::Request(Box::new(request_record(
                ctx,
                raw,
                kind,
                Some(&req),
                deviations,
                None,
            ))));
            ectx.set_request(&req.body);
            ectx.tgs = kind == RequestKind::TgsReq;
            if let Some(cfg) = lookaside {
                let key = request_digest(raw);
                if let Some(cached) =
                    ctx.handler
                        .state()
                        .replay(cfg, &key, ctx.mono_secs(), max_reply)
                {
                    ctx.emit(KdcEventKind::Extension(ExtensionRecord {
                        kind: "retransmission",
                        detail: hex::encode(key.get(..8).unwrap_or_default()),
                        honoured: true,
                    }));
                    let ans = Answer::from_cached(cached);
                    return finish(ctx, &ectx, ans, max_reply);
                }
                request_key = Some(key);
            }
            let mismatch = (req.msg_type != i64::from(req.app_tag)).then_some(if ectx.tgs {
                ErrorCase::TgsMsgType
            } else {
                ErrorCase::AsMsgType
            });
            if let Some(case) = mismatch.filter(|c| ctx.persona.errors.cases.contains_key(c)) {
                error_case(ctx, &ectx, Outcome::Malformed, case)
            } else if kind == RequestKind::AsReq {
                if wants_enc_pa_rep(ctx.persona) {
                    ectx.raw_request = Some(raw.to_vec());
                }
                match ctx.persona.fast.as_ref() {
                    Some(cfg) if req.padata_of(pa::PA_FX_FAST).is_some() => {
                        match crate::fast::open_as(ctx, cfg, &req) {
                            Ok((inner, state)) => {
                                armored_event(ctx, &inner, true);
                                ectx.set_request(&inner.body);
                                ectx.fast = Some(state);
                                as_exchange(ctx, &inner, &mut ectx).await
                            }
                            Err(refused) => {
                                armored_event(ctx, &req, false);
                                armor_refusal(ctx, &mut ectx, refused)
                            }
                        }
                    }
                    _ => as_exchange(ctx, &req, &mut ectx).await,
                }
            } else {
                if ctx
                    .persona
                    .tgs_exchange
                    .encrypted_pa_data_on_request
                    .iter()
                    .any(|h| matches!(h, PaHint::ReqEncPaRep { .. }))
                {
                    ectx.raw_request = Some(raw.to_vec());
                }
                tgs_exchange(ctx, &req, &mut ectx).await
            }
        }
        Ok(other) => {
            ctx.emit(KdcEventKind::Request(Box::new(request_record(
                ctx,
                raw,
                RequestKind::Other,
                None,
                deviations,
                None,
            ))));
            let what = match &other {
                Message::Other { tag } => format!("tag class {} number {}", tag.class, tag.number),
                m => format!("{:?}", std::mem::discriminant(m)),
            };
            ctx.anomaly(AnomalyKind::UnexpectedMessage, what);
            error(ctx, &ectx, Outcome::MsgTypeUnsupported)
        }
    };
    if let (Some(cfg), Some(key)) = (lookaside, request_key) {
        ctx.handler
            .state()
            .remember_reply(cfg, key, ctx.mono_secs(), &ans, max_reply);
    }
    finish(ctx, &ectx, ans, max_reply)
}

impl ErrCtx {
    /// The fields KRB-ERRORs echo from the request body (the armored one once it is open).
    fn set_request(&mut self, body: &crate::msg::KdcReqBody) {
        self.realm = Some(body.realm.bytes.clone());
        self.crealm = Some(body.realm.bytes.clone());
        self.cname = body.cname.clone();
        self.sname = body.sname.clone();
        self.client_etypes = body.etypes.clone();
    }
}

fn wants_enc_pa_rep(p: &KdcPersona) -> bool {
    p.as_exchange
        .encrypted_pa_data
        .as_ref()
        .is_some_and(|h| h.iter().any(|h| matches!(h, PaHint::ReqEncPaRep { .. })))
}

/// Reports an armored request: whether it opened and what was inside.
fn armored_event(ctx: &Ctx<'_>, request: &KdcReq, opened: bool) {
    let detail = if opened {
        format!(
            "cname={} sname={} padata={:?}",
            request
                .body
                .cname
                .as_ref()
                .map(PrincipalName::display)
                .unwrap_or_default(),
            request
                .body
                .sname
                .as_ref()
                .map(PrincipalName::display)
                .unwrap_or_default(),
            request.padata_types()
        )
    } else {
        "armor not opened".to_owned()
    };
    ctx.emit(KdcEventKind::Extension(ExtensionRecord {
        kind: "fast",
        detail,
        honoured: opened,
    }));
}

/// The realm of the anonymous principal (RFC 8062 §3).
const ANONYMOUS_REALM: &str = "WELLKNOWN:ANONYMOUS";

/// The anonymous principal, `WELLKNOWN/ANONYMOUS` of name type NT-WELLKNOWN (RFC 8062 §3).
fn anonymous_name(tag: u8) -> PrincipalName {
    PrincipalName::with_tag(11, &["WELLKNOWN", "ANONYMOUS"], tag)
}

/// Answer for a transport-level outcome (too large, high bit, rate limit).
pub(crate) fn transport_error(ctx: &Ctx<'_>, outcome: Outcome, max_reply: Option<usize>) -> Answer {
    let ectx = ErrCtx::default();
    let ans = error(ctx, &ectx, outcome);
    finish(ctx, &ectx, ans, max_reply)
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// Planted keys of a principal, if any. Keys from `AuthPolicy::known_password` are derived
/// once per password (from the operator's planted password, never from request data).
pub(crate) fn principal_keys(ctx: &Ctx<'_>, p: &Principal) -> Option<Arc<PlantedKeys>> {
    if p.kind == PrincipalKind::TicketGranting {
        return None;
    }
    match &p.bait.as_ref()?.keys {
        KeySource::Planted(k) => Some(k.clone()),
        KeySource::AuthPolicy => {
            let name = p.display();
            let pw = ctx.handler.auth_policy().known_password(
                SERVICE,
                &name,
                Some(&ctx.persona.realm.name),
            )?;
            let pw = PlantedPassword::new(pw);
            let fp = pw.fingerprint();
            let state = ctx.handler.state();
            if let Some(k) = state.policy_keys(&name, &fp) {
                return Some(k);
            }
            let k = Arc::new(PlantedKeys::derive(&pw, &p.salt, &p.etypes, p.iterations).ok()?);
            state.store_policy_keys(&name, fp, k.clone());
            Some(k)
        }
    }
}

fn workstation(req: &KdcReq) -> Option<String> {
    req.body
        .addresses
        .as_ref()?
        .iter()
        .find(|a| a.addr_type == 20)
        .map(|a| {
            let trimmed: &[u8] = {
                let mut s = a.address.as_slice();
                while let Some((last, rest)) = s.split_last() {
                    if *last == b' ' || *last == 0 {
                        s = rest;
                    } else {
                        break;
                    }
                }
                s
            };
            escape(trimmed)
        })
}

fn joined(n: &PrincipalName) -> Vec<u8> {
    let mut v = Vec::new();
    for (i, c) in n.components.iter().enumerate() {
        if i > 0 {
            v.push(b'/');
        }
        v.extend_from_slice(&c.bytes);
    }
    v
}

// ---------------------------------------------------------------------------------------------
// Authentication service
// ---------------------------------------------------------------------------------------------

/// Result of evaluating PA-ENC-TIMESTAMP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Preauth {
    Absent,
    Verified,
    Skewed,
    Wrong,
    Undecodable,
    PolicyRejected,
    PolicyAccepted,
    Unknown,
}

/// What an AS-REQ asks a ticket for.
enum Target {
    Tgt,
    Service(Arc<Principal>),
}

/// Whether two names are the same under the persona's case rule.
fn same_name(p: &KdcPersona, a: &[&[u8]], b: &[&[u8]]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            if p.names.case_insensitive {
                x.eq_ignore_ascii_case(y)
            } else {
                x == y
            }
        })
}

fn is_krbtgt_for_us(p: &KdcPersona, n: &PrincipalName) -> Option<bool> {
    let parts = n.parts();
    let [first, second] = parts.as_slice() else {
        return None;
    };
    let is_tgs = if p.names.case_insensitive {
        first.eq_ignore_ascii_case(b"krbtgt")
    } else {
        *first == b"krbtgt"
    };
    if !is_tgs {
        return None;
    }
    Some(p.realm_matches(second))
}

/// Why the account of a requested service refuses tickets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceRefusal {
    /// Disabled or locked.
    Disabled,
    Expired,
}

impl ServiceRefusal {
    fn answer(self, ctx: &Ctx<'_>, ectx: &ErrCtx) -> Answer {
        match self {
            Self::Disabled => error(ctx, ectx, Outcome::ServiceDisabled),
            Self::Expired => error_case(
                ctx,
                ectx,
                Outcome::ServiceDisabled,
                ErrorCase::ServiceExpired,
            ),
        }
    }
}

/// Resolves the service of a request (shared by AS and TGS): what is asked for, and whether
/// its account refuses.
fn resolve_target(
    ctx: &Ctx<'_>,
    sname: &PrincipalName,
    from_as: bool,
) -> Result<(Target, Option<ServiceRefusal>), Outcome> {
    let p = ctx.persona;
    match is_krbtgt_for_us(p, sname) {
        Some(true) => return Ok((Target::Tgt, None)),
        // `krbtgt/<other realm>`: a trust the directory holds is a service like any other
        // when the persona says so.
        Some(false) => {
            return ctx
                .handler
                .principals()
                .find(
                    &sname.parts(),
                    Lookup::Service {
                        by_account_name: false,
                    },
                    p.names.case_insensitive,
                )
                .filter(|s| {
                    p.names.issue_trust_tickets
                        && s.state == PrincipalState::Active
                        && s.kind != PrincipalKind::TicketGranting
                })
                .map(|s| (Target::Service(s), None))
                .ok_or(Outcome::CrossRealmRefused);
        }
        None => {}
    }
    // Password-change clients get their `kadmin/changepw` ticket from the AS: without it
    // there is no password change to serve.
    let password_change = p.served.kpasswd && is_changepw(sname);
    if from_as && !p.as_exchange.service_tickets && !password_change {
        return Err(Outcome::Policy);
    }
    let svc = ctx
        .handler
        .principals()
        .find(
            &sname.parts(),
            Lookup::Service {
                by_account_name: p.names.service_by_account_name,
            },
            p.names.case_insensitive,
        )
        .ok_or(Outcome::ServerUnknown)?;
    let refusal = match svc.state {
        PrincipalState::Active => None,
        PrincipalState::Expired => Some(ServiceRefusal::Expired),
        PrincipalState::PasswordExpired if p.accounts.expired_password_services => None,
        _ => Some(ServiceRefusal::Disabled),
    };
    Ok((Target::Service(svc), refusal))
}

/// The answer to armor that could not be opened.
fn armor_refusal(ctx: &Ctx<'_>, ectx: &mut ErrCtx, refused: crate::fast::Refused) -> Answer {
    // A fault found after the armor key was made is answered inside the armor.
    if let Some(state) = refused.state {
        ectx.fast = Some(*state);
    }
    match refused.case.filter(|c| answers(ctx, *c)) {
        Some(case) => error_case(ctx, ectx, refused.outcome, case),
        None => error(ctx, ectx, refused.outcome),
    }
}

/// Whether the persona describes how it answers `case` (which is what turns on the checks
/// that only some products make).
pub(crate) fn answers(ctx: &Ctx<'_>, case: ErrorCase) -> bool {
    ctx.persona.errors.cases.contains_key(&case)
}

fn state_outcome(s: PrincipalState) -> Option<Outcome> {
    match s {
        PrincipalState::Active => None,
        PrincipalState::Disabled => Some(Outcome::ClientDisabled),
        PrincipalState::Locked => Some(Outcome::ClientLocked),
        PrincipalState::Expired => Some(Outcome::ClientExpired),
        PrincipalState::PasswordExpired => Some(Outcome::PasswordExpired),
    }
}

struct EncTsInput<'a> {
    pa: &'a PaData,
    user_raw: Vec<u8>,
    realm_raw: Vec<u8>,
    username: String,
    realm: String,
    workstation: Option<String>,
    subject: &'a HintSubject,
    principal: Option<&'a Principal>,
    keys: Option<&'a PlantedKeys>,
    /// What [`challenge_keys`] made of `keys` for this request. Empty when the factor is not
    /// an encrypted challenge.
    challenge_keys: &'a [(Key, &'a Key)],
    /// Whether this attempt is reported. One that succeeds always is.
    report: bool,
}

/// The client challenge keys of one request, each with the long-term key it mixes in: one for
/// each of the principal's keys, in the order of the client's types and then the principal's.
///
/// The sender chooses both the length of its list of types and the number of challenges, so
/// repeats are dropped and the keys are made once: every challenge is tried with these, and the
/// work of a request grows with its size, never with the product of the two.
fn challenge_keys<'k>(
    armor: &Key,
    keys: &'k PlantedKeys,
    client_etypes: &[i32],
) -> Vec<(Key, &'k Key)> {
    let mut order: Vec<Etype> = Vec::new();
    for e in client_etypes
        .iter()
        .filter_map(|i| Etype::from_id(*i))
        .chain(keys.etypes())
    {
        if !order.contains(&e) {
            order.push(e);
        }
    }
    order
        .into_iter()
        .filter_map(|e| {
            let long_term = keys.get(e)?;
            let k = crate::fast::challenge_key(armor, long_term, b"clientchallengearmor")?;
            Some((k, long_term))
        })
        .collect()
}

/// Decrypts a PA-ENCRYPTED-CHALLENGE with each of the request's challenge keys (the challenge
/// key mixes the armor key with the long-term key, so its etype does not say which one).
/// Returns the plaintext and the long-term key that opened it.
fn open_challenge<'k>(made: &[(Key, &'k Key)], cipher: &[u8]) -> Option<(Vec<u8>, &'k Key)> {
    made.iter().find_map(|(k, long_term)| {
        let pt = crypto::decrypt(k, crate::fast::USAGE_CHALLENGE_CLIENT, cipher).ok()?;
        Some((pt, *long_term))
    })
}

async fn eval_enc_ts(ctx: &Ctx<'_>, inp: EncTsInput<'_>, ectx: &mut ErrCtx) -> Preauth {
    // Inside FAST the factor is the encrypted challenge; otherwise the encrypted timestamp.
    let challenge = inp.pa.padata_type == pa::PA_ENCRYPTED_CHALLENGE && ectx.fast.is_some();
    let factor = if challenge {
        "kerberos-pa-encrypted-challenge"
    } else {
        "kerberos-pa-enc-timestamp"
    };
    let mut dec = ctx.decoder();
    let known = inp.principal.is_some();
    let honeytoken_id = inp
        .principal
        .and_then(|p| p.bait.as_ref())
        .map(|b| b.honeytoken_id.clone());
    let enc = match pa::decode_encrypted(&mut dec, &inp.pa.value) {
        Ok(e) => e,
        Err(_) if !inp.report => return Preauth::Undecodable,
        Err(e) => {
            ctx.anomaly(AnomalyKind::PreauthUndecodable, e.to_string());
            ctx.capture(CredentialRecord {
                credential: CapturedCredential {
                    mechanism: factor.to_owned(),
                    username: Some(inp.username.clone()),
                    domain: Some(inp.realm.clone()),
                    workstation: inp.workstation.clone(),
                    secret: CapturedSecret::ChallengeResponse {
                        scheme: format!("{factor}-undecodable"),
                        challenge: Vec::new(),
                        response: inp.pa.value.clone(),
                        crackable: None,
                    },
                },
                verdict: if known {
                    CredentialVerdict::Wrong
                } else {
                    CredentialVerdict::UnknownPrincipal
                },
                principal_known: known,
                honeytoken_id,
                etype: None,
            });
            ctx.signal(SignalKind::PreauthAttempt, &inp.username);
            ctx.signal(SignalKind::PreauthFailed, &inp.username);
            return Preauth::Undecodable;
        }
    };
    // No cracker knows the encrypted challenge: the armor key is part of it.
    let crack = if challenge {
        None
    } else {
        crackable::pa_enc_timestamp(
            enc.etype,
            &inp.user_raw,
            &inp.realm_raw,
            &inp.subject.salt,
            &enc.cipher,
        )
    };
    let credential = CapturedCredential {
        mechanism: factor.to_owned(),
        username: Some(inp.username.clone()),
        domain: Some(inp.realm.clone()),
        workstation: inp.workstation.clone(),
        secret: CapturedSecret::ChallengeResponse {
            scheme: format!(
                "{factor}-{}",
                Etype::from_id(enc.etype)
                    .map_or_else(|| format!("etype{}", enc.etype), |e| e.name().to_owned())
            ),
            challenge: inp.subject.salt.clone(),
            response: enc.cipher.clone(),
            crackable: crack,
        },
    };
    let (now, _) = ctx.now();
    // The timestamp inside either factor, once a planted key opened it.
    let check_time = |plain: &[u8], ectx: &mut ErrCtx| {
        let mut d2 = ctx.decoder();
        match PaEncTsEnc::decode(&mut d2, plain) {
            Err(_) => Preauth::Wrong,
            Ok(ts) => {
                ectx.ctime = Some((ts.patimestamp.clone(), ts.pausec));
                if ctx.skewed(ts.patimestamp.unix, now) {
                    if inp.report {
                        ctx.anomaly(
                            AnomalyKind::ClockSkew,
                            format!("{factor} {}", String::from_utf8_lossy(&ts.patimestamp.text)),
                        );
                    }
                    Preauth::Skewed
                } else {
                    Preauth::Verified
                }
            }
        }
    };
    let verdict = match (inp.principal, inp.keys) {
        (None, _) => Preauth::Unknown,
        (Some(_), Some(_)) if challenge => match open_challenge(inp.challenge_keys, &enc.cipher) {
            None => Preauth::Wrong,
            Some((pt, long_term)) => {
                let long_term = long_term.clone();
                if let Some(f) = ectx.fast.as_mut() {
                    f.challenge_key = Some(long_term);
                }
                check_time(&pt, ectx)
            }
        },
        (Some(_), Some(keys)) => match Etype::from_id(enc.etype).and_then(|e| keys.get(e)) {
            None => {
                if inp.report {
                    ctx.anomaly(AnomalyKind::PreauthEtype, format!("etype {}", enc.etype));
                }
                Preauth::Wrong
            }
            Some(k) => match crypto::decrypt(k, 1, &enc.cipher) {
                Err(_) => Preauth::Wrong,
                Ok(pt) => check_time(&pt, ectx),
            },
        },
        (Some(_), None) => {
            match ctx
                .handler
                .auth_policy()
                .check(ctx.conn, SERVICE, &credential)
                .await
            {
                AuthDecision::Reject => Preauth::PolicyRejected,
                AuthDecision::Accept { principal } => {
                    ctx.anomaly(
                        AnomalyKind::AcceptedWithoutKey,
                        format!(
                            "policy accepted {} without planted key material",
                            escape(principal.as_bytes())
                        ),
                    );
                    Preauth::PolicyAccepted
                }
            }
        }
    };
    let cv = match verdict {
        Preauth::Verified => CredentialVerdict::Verified,
        Preauth::Skewed => CredentialVerdict::Skewed,
        Preauth::PolicyRejected => CredentialVerdict::PolicyRejected,
        Preauth::PolicyAccepted => CredentialVerdict::PolicyAcceptedWithoutKey,
        Preauth::Unknown => CredentialVerdict::UnknownPrincipal,
        _ => CredentialVerdict::Wrong,
    };
    if !inp.report && !matches!(verdict, Preauth::Verified | Preauth::PolicyAccepted) {
        return verdict;
    }
    ctx.capture(CredentialRecord {
        credential,
        verdict: cv,
        principal_known: known,
        honeytoken_id: honeytoken_id.clone(),
        etype: Some(enc.etype),
    });
    ctx.signal(SignalKind::PreauthAttempt, &inp.username);
    if matches!(
        verdict,
        Preauth::Wrong | Preauth::PolicyRejected | Preauth::Unknown
    ) {
        ctx.signal(SignalKind::PreauthFailed, &inp.username);
    }
    if verdict == Preauth::Verified
        && let (Some(id), Some(p)) = (honeytoken_id, inp.principal)
    {
        ctx.emit(KdcEventKind::Honeytoken(HoneytokenRecord {
            token_id: id,
            principal: p.display(),
            usage: HoneytokenUsage::PasswordUsed,
            etype: enc.etype,
        }));
    }
    verdict
}

async fn as_exchange(ctx: &Ctx<'_>, req: &KdcReq, ectx: &mut ErrCtx) -> Answer {
    let p = ctx.persona;
    let body = &req.body;
    if !p.served.as_req {
        return error(ctx, ectx, Outcome::ServiceNotServed);
    }
    if !p.realm_matches(&body.realm.bytes) {
        if let Some(t) = p.referral_for(&body.realm.bytes) {
            ectx.crealm_override = Some(t.to_owned());
            ctx.emit(KdcEventKind::Extension(ExtensionRecord {
                kind: "referral",
                detail: format!("{} -> {}", body.realm.display(), escape(t.as_bytes())),
                honoured: true,
            }));
            return error(ctx, ectx, Outcome::WrongRealmReferral);
        }
        return error(ctx, ectx, Outcome::WrongRealm);
    }
    let (Some(cname), Some(sname)) = (&body.cname, &body.sname) else {
        ctx.anomaly(AnomalyKind::Malformed, "AS-REQ without cname or sname");
        let case = if body.cname.is_none() {
            ErrorCase::AsMissingCname
        } else {
            ErrorCase::AsMissingSname
        };
        return error_case(ctx, ectx, Outcome::Malformed, case);
    };
    etype_signals(ctx, &body.etypes);
    let postdated = body.kdc_options.has(flags::POSTDATED);
    if postdated {
        ctx.emit(KdcEventKind::Extension(ExtensionRecord {
            kind: "postdate",
            detail: hex::encode(&body.kdc_options.bits),
            honoured: false,
        }));
        if !p.as_exchange.postdate_after_preauth {
            return error(ctx, ectx, Outcome::BadOption);
        }
    }
    let canonicalize = body.kdc_options.has(flags::CANONICALIZE);

    // Name to look up (NT-ENTERPRISE `user@suffix` resolves to `user` when allowed).
    let mut lookup: Vec<Vec<u8>> = cname.components.iter().map(|c| c.bytes.clone()).collect();
    let mut resolvable = true;
    if cname.name_type == NT_ENTERPRISE {
        ctx.signal(SignalKind::EnterpriseName, &cname.display());
        let whole = cname
            .components
            .first()
            .map(|c| c.bytes.as_slice())
            .unwrap_or_default();
        let split = whole
            .iter()
            .rposition(|b| *b == b'@')
            .map(|i| whole.split_at(i));
        let honoured = match split {
            Some((user, at_suffix)) if cname.components.len() == 1 && p.names.enterprise_names => {
                let suffix = at_suffix.get(1..).unwrap_or_default();
                if p.realm_matches(suffix) && !user.is_empty() {
                    lookup = vec![user.to_vec()];
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        resolvable = honoured || (p.names.ignore_name_type && !p.names.enterprise_names);
        ctx.emit(KdcEventKind::Extension(ExtensionRecord {
            kind: "enterprise_name",
            detail: cname.display(),
            honoured,
        }));
    }
    let parts: Vec<&[u8]> = lookup.iter().map(Vec::as_slice).collect();
    let username = cname.display();
    let realm_disp = body.realm.display();
    let ws = workstation(req);
    let principal = if resolvable {
        ctx.handler
            .principals()
            .find(&parts, Lookup::Client, p.names.case_insensitive)
    } else {
        None
    };
    let enc_ts = preauth_factor(req, ectx);
    let types = req.padata_types();
    let unsupported_only = enc_ts.is_none()
        && types.iter().any(|t| {
            UNSUPPORTED_AUTH.contains(t)
                && !(ectx.fast.is_some() && *t == pa::PA_ENCRYPTED_CHALLENGE)
        });
    capture_pkinit(
        ctx,
        req,
        &username,
        &realm_disp,
        ws.clone(),
        principal.as_deref(),
    );
    capture_fast_armor(ctx, req);
    let unsupported_outcome = if !unsupported_only {
        p.as_exchange.unsupported_preauth
    } else if types
        .iter()
        .any(|t| *t == pa::PA_PK_AS_REQ || *t == pa::PA_PK_AS_REQ_OLD)
    {
        p.as_exchange
            .pkinit
            .unwrap_or(p.as_exchange.unsupported_preauth)
    } else if types.contains(&pa::PA_FX_FAST) {
        p.as_exchange
            .fast
            .unwrap_or(p.as_exchange.unsupported_preauth)
    } else {
        p.as_exchange.unsupported_preauth
    };
    if unsupported_only {
        ctx.anomaly(AnomalyKind::UnsupportedPreauth, listed(&types));
    }

    let Some(pr) = principal else {
        // Unknown client.
        ctx.signal(SignalKind::ClientUnknown, &username);
        let subject = HintSubject::phantom(p, &parts);
        if let Some(pa_ts) = enc_ts {
            eval_enc_ts(
                ctx,
                EncTsInput {
                    pa: pa_ts,
                    user_raw: joined(cname),
                    realm_raw: body.realm.bytes.clone(),
                    username: username.clone(),
                    realm: realm_disp.clone(),
                    workstation: ws.clone(),
                    subject: &subject,
                    principal: None,
                    keys: None,
                    challenge_keys: &[],
                    report: true,
                },
                ectx,
            )
            .await;
        } else {
            probe(ctx, &username, &realm_disp, ws.clone(), false, None);
        }
        return match p.names.unknown_client {
            UnknownClient::Distinguishable => error(ctx, ectx, Outcome::ClientUnknown),
            UnknownClient::Indistinguishable => {
                ectx.subject = Some(subject.clone());
                // Same order of checks as for an existing name requiring pre-authentication.
                match resolve_target(ctx, sname, true) {
                    Err(o) => return error(ctx, ectx, o),
                    Ok((_, Some(refusal))) => return refusal.answer(ctx, ectx),
                    Ok((_, None)) => {}
                }
                if choose(
                    p.encryption.reply_etype,
                    &p.encryption.supported,
                    &body.etypes,
                    |e| subject.etypes.contains(&e),
                )
                .is_none()
                {
                    return error(ctx, ectx, Outcome::EtypeUnsupported);
                }
                if enc_ts.is_some() {
                    error(ctx, ectx, Outcome::PreauthFailed)
                } else if unsupported_only {
                    error(ctx, ectx, unsupported_outcome)
                } else {
                    error(ctx, ectx, Outcome::PreauthRequired)
                }
            }
        };
    };

    ctx.signal(SignalKind::ClientKnown, &username);
    ectx.subject = Some(HintSubject::of(&pr));
    let (target, service_refusal) = match resolve_target(ctx, sname, true) {
        Ok(t) => t,
        Err(o) => {
            capture_without_verdict(ctx, req, ectx, &username, &realm_disp, ws.clone(), &pr);
            return error(ctx, ectx, o);
        }
    };
    if p.as_exchange
        .invalid_options
        .iter()
        .any(|b| body.kdc_options.has(*b))
    {
        capture_without_verdict(ctx, req, ectx, &username, &realm_disp, ws.clone(), &pr);
        return error_case(ctx, ectx, Outcome::BadOption, ErrorCase::AsInvalidOptions);
    }
    let reply_etype = choose(
        p.encryption.reply_etype,
        &p.encryption.supported,
        &body.etypes,
        |e| pr.etypes.contains(&e),
    );
    let lockout = p.lockout.as_ref();
    let locked = ctx
        .handler
        .state()
        .is_locked_out(lockout, &pr.display(), ctx.mono_secs());
    let eff_state = if locked {
        PrincipalState::Locked
    } else {
        pr.state
    };
    // An expired password does not stop the one ticket that lets it be changed.
    let st = state_outcome(eff_state).filter(|o| {
        !(*o == Outcome::PasswordExpired && p.kpasswd.ticket.expired_password && is_changepw(sname))
    });
    // The client state that shows before pre-authentication.
    let st_before = st.filter(|_| p.as_exchange.state_check == StateCheck::BeforePreauth);
    if let Some(refusal) = service_refusal {
        let client_counts_first = p.accounts.client_state_first
            && st_before.is_some()
            && !(refusal == ServiceRefusal::Expired
                && matches!(
                    st_before,
                    Some(Outcome::ClientDisabled | Outcome::ClientLocked)
                ));
        if !client_counts_first {
            capture_without_verdict(ctx, req, ectx, &username, &realm_disp, ws.clone(), &pr);
            return refusal.answer(ctx, ectx);
        }
    }
    let refused = match p.as_exchange.no_client_key {
        NoClientKey::Refuse => reply_etype.is_none(),
        // The session key type is settled first; a client without a key of a requested type
        // is refused further down.
        NoClientKey::AfterPreauth => session_choice(ctx, &body.etypes, |e| match &target {
            Target::Tgt => tgs_accepts(ctx, e),
            Target::Service(s) => s.etypes.contains(&e),
        })
        .is_none(),
    };
    if refused {
        capture_without_verdict(ctx, req, ectx, &username, &realm_disp, ws.clone(), &pr);
        // With `no_client_key: after_preauth` an account state that shows before
        // pre-authentication also shows before the encryption type is judged.
        let early = st_before.filter(|_| p.as_exchange.no_client_key == NoClientKey::AfterPreauth);
        return error(ctx, ectx, early.unwrap_or(Outcome::EtypeUnsupported));
    }
    if p.as_exchange.anonymous_needs_anonymous_name
        && body.kdc_options.has(flags::REQUEST_ANONYMOUS)
        && !is_anonymous(cname)
    {
        capture_without_verdict(ctx, req, ectx, &username, &realm_disp, ws.clone(), &pr);
        return match st_before {
            Some(o) => error(ctx, ectx, o),
            None => error_case(ctx, ectx, Outcome::BadOption, ErrorCase::AsAnonymousName),
        };
    }

    let keys = principal_keys(ctx, &pr);
    let verdict = match enc_ts {
        Some(first) => {
            // Some servers try one timestamp after another until one is right.
            let reported = usize::from(p.as_exchange.max_reported_preauth.unwrap_or(64).max(1));
            let mut attempts = usize::from(p.as_exchange.preauth_attempts.unwrap_or(1).max(1));
            // An account without planted keys is judged by the policy, once per timestamp:
            // no more of those than are reported.
            if keys.is_none() {
                attempts = attempts.min(reported);
            }
            let subject = HintSubject::of(&pr);
            // Made once for the request, before its challenges are walked.
            let made = match (&ectx.fast, keys.as_deref()) {
                (Some(f), Some(k)) if first.padata_type == pa::PA_ENCRYPTED_CHALLENGE => {
                    challenge_keys(&f.armor_key, k, &ectx.client_etypes)
                }
                _ => Vec::new(),
            };
            let mut verdict = Preauth::Absent;
            let mut unreported = 0_usize;
            for (i, pa_ts) in req
                .padata
                .iter()
                .flatten()
                .filter(|d| d.padata_type == first.padata_type)
                .take(attempts)
                .enumerate()
            {
                let report = i < reported;
                verdict = eval_enc_ts(
                    ctx,
                    EncTsInput {
                        pa: pa_ts,
                        user_raw: joined(cname),
                        realm_raw: body.realm.bytes.clone(),
                        username: username.clone(),
                        realm: realm_disp.clone(),
                        workstation: ws.clone(),
                        subject: &subject,
                        principal: Some(&pr),
                        keys: keys.as_deref(),
                        challenge_keys: &made,
                        report,
                    },
                    ectx,
                )
                .await;
                if matches!(verdict, Preauth::Verified | Preauth::PolicyAccepted) {
                    break;
                }
                if !report {
                    unreported = unreported.saturating_add(1);
                }
            }
            if unreported > 0 {
                ctx.anomaly(
                    AnomalyKind::PreauthUnreported,
                    format!("{unreported} timestamps of one request not reported"),
                );
            }
            verdict
        }
        None => {
            probe(
                ctx,
                &username,
                &realm_disp,
                ws.clone(),
                true,
                pr.bait.as_ref().map(|b| b.honeytoken_id.clone()),
            );
            ctx.signal(SignalKind::AsReqWithoutPreauth, &username);
            Preauth::Absent
        }
    };
    if matches!(
        verdict,
        Preauth::Wrong | Preauth::PolicyRejected | Preauth::Undecodable
    ) && ctx
        .handler
        .state()
        .record_failure(lockout, &pr.display(), ctx.mono_secs())
    {
        ctx.anomaly(
            AnomalyKind::Deviation,
            format!("lockout engaged for {}", escape(pr.display().as_bytes())),
        );
    }
    if p.as_exchange.state_check == StateCheck::BeforePreauth
        && let Some(o) = st
    {
        return error(ctx, ectx, o);
    }
    let preauthenticated = match verdict {
        Preauth::Verified => true,
        Preauth::Skewed => return error(ctx, ectx, Outcome::ClockSkew),
        Preauth::Wrong | Preauth::Undecodable | Preauth::PolicyRejected | Preauth::Unknown => {
            return error(ctx, ectx, Outcome::PreauthFailed);
        }
        Preauth::PolicyAccepted => {
            return error(ctx, ectx, st.unwrap_or(Outcome::ClientWithoutKey));
        }
        Preauth::Absent => {
            if ectx.fast.is_none()
                && types.contains(&pa::PA_ENCRYPTED_CHALLENGE)
                && let Some(o) = p.as_exchange.challenge_without_fast
            {
                return error(ctx, ectx, o);
            }
            if unsupported_only {
                return error(ctx, ectx, unsupported_outcome);
            }
            if pr.preauth_required {
                return error(ctx, ectx, Outcome::PreauthRequired);
            }
            false
        }
    };
    if let Some(o) = st {
        return error(ctx, ectx, o);
    }
    if let Some(refusal) = service_refusal {
        return refusal.answer(ctx, ectx);
    }
    if postdated {
        return error(ctx, ectx, Outcome::BadOption);
    }
    let Some(keys) = keys else {
        return error(ctx, ectx, Outcome::ClientWithoutKey);
    };
    let Some(reply_etype) = reply_etype else {
        return error_case(
            ctx,
            ectx,
            Outcome::EtypeUnsupported,
            ErrorCase::AsNoClientKey,
        );
    };
    let Some(client_key) = keys.get(reply_etype) else {
        return error(ctx, ectx, Outcome::ClientWithoutKey);
    };
    // Inside FAST this is the armored request: padata outside the armor does not count.
    let enc_pa_rep = req.padata_of(pa::PA_REQ_ENC_PA_REP).is_some();
    issue_as(
        ctx,
        req,
        ectx,
        &pr,
        client_key,
        reply_etype,
        target,
        preauthenticated,
        canonicalize,
        enc_pa_rep,
    )
}

/// Whether a request names the anonymous principal of RFC 8062.
fn is_anonymous(name: &PrincipalName) -> bool {
    matches!(
        name.parts().as_slice(),
        [a, b] if a == b"WELLKNOWN" && b == b"ANONYMOUS"
    )
}

/// The pre-authentication the AS evaluates: the encrypted challenge inside FAST, else the
/// encrypted timestamp.
fn preauth_factor<'a>(req: &'a KdcReq, ectx: &ErrCtx) -> Option<&'a PaData> {
    ectx.fast
        .as_ref()
        .and_then(|_| req.padata_of(pa::PA_ENCRYPTED_CHALLENGE))
        .or_else(|| req.padata_of(pa::PA_ENC_TIMESTAMP))
}

/// Records a no-secret attempt (user-name probe or AS-REQ without pre-authentication).
fn probe(
    ctx: &Ctx<'_>,
    username: &str,
    realm: &str,
    ws: Option<String>,
    known: bool,
    honeytoken_id: Option<String>,
) {
    ctx.capture(CredentialRecord {
        credential: CapturedCredential {
            mechanism: "kerberos-as-req".to_owned(),
            username: Some(username.to_owned()),
            domain: Some(realm.to_owned()),
            workstation: ws,
            secret: CapturedSecret::None,
        },
        verdict: if known {
            CredentialVerdict::Probe
        } else {
            CredentialVerdict::UnknownPrincipal
        },
        principal_known: known,
        honeytoken_id,
        etype: None,
    });
}

/// Captures pre-authentication material of a request refused before it is evaluated.
fn capture_without_verdict(
    ctx: &Ctx<'_>,
    req: &KdcReq,
    ectx: &ErrCtx,
    username: &str,
    realm: &str,
    ws: Option<String>,
    pr: &Principal,
) {
    let hid = pr.bait.as_ref().map(|b| b.honeytoken_id.clone());
    let Some(pa_ts) = preauth_factor(req, ectx) else {
        probe(ctx, username, realm, ws, true, hid);
        return;
    };
    let factor = if pa_ts.padata_type == pa::PA_ENCRYPTED_CHALLENGE {
        "kerberos-pa-encrypted-challenge"
    } else {
        "kerberos-pa-enc-timestamp"
    };
    let mut dec = ctx.decoder();
    let (etype, cipher) = match pa::decode_encrypted(&mut dec, &pa_ts.value) {
        Ok(e) => (Some(e.etype), e.cipher),
        Err(_) => (None, pa_ts.value.clone()),
    };
    let crack = etype
        .filter(|_| pa_ts.padata_type == pa::PA_ENC_TIMESTAMP)
        .and_then(|e| {
            let user = req.body.cname.as_ref().map(joined).unwrap_or_default();
            crackable::pa_enc_timestamp(e, &user, &req.body.realm.bytes, &pr.salt, &cipher)
        });
    ctx.capture(CredentialRecord {
        credential: CapturedCredential {
            mechanism: factor.to_owned(),
            username: Some(username.to_owned()),
            domain: Some(realm.to_owned()),
            workstation: ws,
            secret: CapturedSecret::ChallengeResponse {
                scheme: format!("{factor}-unevaluated"),
                challenge: pr.salt.clone(),
                response: cipher,
                crackable: crack,
            },
        },
        verdict: CredentialVerdict::Wrong,
        principal_known: true,
        honeytoken_id: hid,
        etype,
    });
}

/// Whether the request asks for a renewable ticket, given the end time it gets. `till` is
/// the request's own value (zero: none).
fn wants_renewable(policy: RenewPolicy, opts: &KerberosFlags, till: i64, endtime: i64) -> bool {
    opts.has(flags::RENEWABLE)
        || (opts.has(flags::RENEWABLE_OK)
            && (policy == RenewPolicy::AtLeastEndtime || till > endtime))
}

/// The renew-till a renewable ticket asks for, before the parent ticket's and the persona's
/// limits.
fn wanted_renew_till(
    policy: RenewPolicy,
    opts: &KerberosFlags,
    rtime: Option<&KerberosTime>,
    till: i64,
    endtime: i64,
) -> i64 {
    match policy {
        RenewPolicy::AtLeastEndtime => rtime.map_or(till, infinite).max(endtime),
        RenewPolicy::AsRequested if opts.has(flags::RENEWABLE) => rtime.map_or(i64::MAX, infinite),
        RenewPolicy::AsRequested => till,
    }
}

/// Under `as_requested`, a ticket asked renewable only through renewable-ok is renewable only
/// when its renew-till, after every limit, is past its end time.
fn keep_renew_till(
    policy: RenewPolicy,
    opts: &KerberosFlags,
    renew_till: i64,
    endtime: i64,
) -> Option<i64> {
    let useless =
        policy == RenewPolicy::AsRequested && !opts.has(flags::RENEWABLE) && renew_till <= endtime;
    (!useless).then_some(renew_till)
}

/// Ticket flags from persona rules. `mask` limits the flags that need the parent ticket's
/// consent (forwardable, proxiable, renewable).
fn ticket_flags(
    rules: &FlagRules,
    opts: &KerberosFlags,
    preauth: bool,
    canonicalized: bool,
    mask: Option<u32>,
    renewable: bool,
) -> u32 {
    let consent = bit(flags::FORWARDABLE) | bit(flags::PROXIABLE) | bit(flags::RENEWABLE);
    let mut f = 0u32;
    for b in &rules.always {
        f |= bit(*b);
    }
    for b in &rules.on_request {
        let asked = if *b == flags::RENEWABLE {
            renewable
        } else {
            opts.has(*b)
        };
        if asked {
            let allowed = mask.is_none_or(|m| bit(*b) & consent == 0 || m & bit(*b) != 0);
            if allowed {
                f |= bit(*b);
            }
        }
    }
    if preauth {
        for b in &rules.on_preauth {
            f |= bit(*b);
        }
    }
    if canonicalized {
        for b in &rules.on_canonicalize {
            f |= bit(*b);
        }
    }
    f
}

fn infinite(t: &KerberosTime) -> i64 {
    if t.unix <= 0 { i64::MAX } else { t.unix }
}

/// Everything needed to write one KDC-REP.
struct Issue<'a> {
    rep_tag: u32,
    enc_part_tag: u32,
    cname: PrincipalName,
    crealm: KString,
    sname: PrincipalName,
    ticket_key: &'a Key,
    ticket_kvno: u32,
    session: Key,
    reply_key: &'a Key,
    reply_usage: u32,
    reply_kvno: Option<u32>,
    flags: u32,
    authtime: i64,
    starttime: Option<i64>,
    endtime: i64,
    renew_till: Option<i64>,
    caddr: Option<Vec<HostAddress>>,
    /// The caddr of the reply, when it is not the ticket's.
    reply_caddr: Option<Vec<HostAddress>>,
    /// Authorization data after the PAC and the persona's.
    extra_auth_data: Vec<AuthDataEntry>,
    nonce: u32,
    padata: Vec<PaData>,
    encrypted_pa_data: Option<Vec<PaData>>,
    key_expiration: Option<i64>,
    /// The PAC to put into the ticket, when the persona and the directory provide one.
    pac: Option<PacSource>,
    /// The padata type and the AS-REQ whose checksum `encrypted_pa_data` carries.
    enc_pa_rep: Option<(i32, Vec<u8>)>,
    /// The armor the reply goes into.
    fast: Option<FastState>,
}

fn enc_pa_rep_type(p: &KdcPersona) -> Option<i32> {
    p.as_exchange
        .encrypted_pa_data
        .as_ref()?
        .iter()
        .find_map(|h| match h {
            PaHint::ReqEncPaRep { pa_type } => Some(*pa_type),
            _ => None,
        })
}

/// Where the PAC of a new ticket comes from.
enum PacSource {
    /// Built from the directory (the AS exchange).
    Build(PacFor),
    /// The verified PAC of the presented ticket-granting ticket (the TGS exchange).
    Copy(Vec<u8>),
}

/// The client of a ticket that gets a PAC.
struct PacFor {
    principal: Arc<Principal>,
    requested: Option<bool>,
}

/// The client's PA-PAC-REQUEST, when it sent one.
fn pac_request(ctx: &Ctx<'_>, req: &KdcReq) -> Option<bool> {
    let pa = req.padata_of(pa::PA_PAC_REQUEST)?;
    let mut dec = ctx.decoder();
    pa::decode_pac_request(&mut dec, &pa.value).ok()
}

/// Whether a ticket for `principal` gets a PAC.
fn pac_for(
    ctx: &Ctx<'_>,
    principal: &Arc<Principal>,
    is_tgt: bool,
    requested: Option<bool>,
) -> Option<PacFor> {
    let cfg = ctx.persona.tickets.pac.as_ref()?;
    // A PAC that names no account is built for any principal.
    let names_account = cfg.buffers.iter().any(|b| {
        matches!(
            b,
            PacBuffer::LogonInfo | PacBuffer::UpnDnsInfo | PacBuffer::Requestor
        )
    });
    if names_account {
        principal.pac.as_ref()?;
    }
    let wanted = if is_tgt {
        cfg.in_tgt
    } else {
        cfg.in_service_tickets
    };
    if !wanted || (cfg.honour_pac_request && requested == Some(false)) {
        return None;
    }
    Some(PacFor {
        principal: Arc::clone(principal),
        requested,
    })
}

/// The ticket-granting key that signs PACs (the KDC, ticket and full signatures): the decoy's
/// key of the first supported type, as a KDC signs with its `krbtgt`'s first key.
fn pac_kdc_key<'a>(ctx: &'a Ctx<'_>) -> Option<&'a Key> {
    let secrets = ctx.handler.state().secrets();
    ctx.persona
        .encryption
        .supported
        .iter()
        .find_map(|e| secrets.tgt_key(*e))
}

/// Whether a ticket for `sname` carries the ticket and full PAC signatures: every service
/// ticket, but not `krbtgt/*` or `kadmin/changepw`, which only the KDC reads.
fn signs_ticket(sname: &PrincipalName) -> bool {
    let is_krbtgt = matches!(
        sname.parts().as_slice(),
        [a, _] if a.eq_ignore_ascii_case(b"krbtgt")
    );
    !is_krbtgt && !is_changepw(sname)
}

/// Whether a decrypted ticket may not be used yet: flagged INVALID (postdated, awaiting
/// validation) or starting beyond the clock skew (RFC 4120 §3.3.3).
pub(crate) fn not_yet_valid(etp: &EncTicketPart, now: i64, skew: i64) -> bool {
    etp.flags.has(flags::INVALID)
        || etp
            .starttime
            .as_ref()
            .is_some_and(|s| s.unix > now.saturating_add(skew))
}

/// Longest life of a new ticket for `sname`, in seconds.
fn ticket_lifetime(p: &KdcPersona, sname: Option<&PrincipalName>, is_tgt: bool) -> u32 {
    if is_tgt {
        return p.tickets.tgt_lifetime_secs;
    }
    let longest = p
        .kpasswd
        .ticket
        .lifetime_secs
        .filter(|_| sname.is_some_and(is_changepw))
        .unwrap_or(p.tickets.service_lifetime_secs);
    let Some(name) = sname else {
        return longest;
    };
    max_life(p, &joined(name)).map_or(longest, |l| longest.min(l))
}

/// The `service_max_life` entry of a principal name (`a/b`).
fn max_life(p: &KdcPersona, name: &[u8]) -> Option<u32> {
    p.tickets
        .service_max_life
        .iter()
        .find(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))
        .map(|(_, l)| *l)
}

/// Whether `sname` is the password-change service of RFC 3244.
fn is_changepw(sname: &PrincipalName) -> bool {
    matches!(
        sname.parts().as_slice(),
        [a, b] if a.eq_ignore_ascii_case(b"kadmin") && b.eq_ignore_ascii_case(b"changepw")
    )
}

/// The signed PAC as authorization data. `enc_ticket_part` is the ticket with a one-octet PAC,
/// given for service tickets.
fn pac_entry(
    ctx: &Ctx<'_>,
    source: &PacSource,
    cname: &PrincipalName,
    ticket_key: &Key,
    authtime: i64,
    enc_ticket_part: Option<&[u8]>,
) -> Option<AuthDataEntry> {
    let cfg = ctx.persona.tickets.pac.as_ref()?;
    let kdc_key = pac_kdc_key(ctx)?;
    let built = match source {
        PacSource::Build(pf) => {
            let unnamed = crate::pac::PacIdentity::default();
            let identity = pf.principal.pac.as_ref().unwrap_or(&unnamed);
            // PAC_CLIENT_INFO names the client exactly as the ticket does.
            let client_name = String::from_utf8_lossy(&joined(cname)).into_owned();
            let subject = crate::pac::PacSubject {
                identity,
                client_name: &client_name,
                authtime,
                requested: pf.requested,
            };
            crate::pac::build_pac(cfg, &subject, ticket_key, kdc_key, enc_ticket_part)
        }
        PacSource::Copy(source) => {
            crate::pac::resign_pac(cfg, source, ticket_key, kdc_key, enc_ticket_part)
        }
    };
    match built {
        Ok(bytes) => Some(crate::pac::pac_authorization_data(bytes)),
        Err(e) => {
            tracing::warn!(error = %e, client = %cname.display(), "PAC not built");
            None
        }
    }
}

/// Why a reply could not be written.
struct ReplyFailed;

impl From<crypto::CryptoError> for ReplyFailed {
    fn from(_: crypto::CryptoError) -> Self {
        ReplyFailed
    }
}

/// Encodes the reply; returns it with the issued ticket's fingerprint (also recorded in the
/// decoy's ticket store).
fn build_rep(ctx: &Ctx<'_>, iss: Issue<'_>) -> Result<(Vec<u8>, String), ReplyFailed> {
    let p = ctx.persona;
    let t = &p.tickets;
    let planted: Vec<AuthDataEntry> = t
        .authorization_data
        .iter()
        .map(|a| AuthDataEntry {
            ad_type: a.ad_type,
            ad_data: hex::decode(&a.hex).unwrap_or_default(),
        })
        .collect();
    let mut flags_value = iss.flags;
    if iss.enc_pa_rep.is_some() {
        flags_value |= bit(flags::ENC_PA_REP);
    }
    let flags = KerberosFlags::from_u32(flags_value);
    let extra = iss.extra_auth_data;
    let mut tail = planted.clone();
    tail.extend(extra.iter().filter(|e| !planted.contains(e)).cloned());
    let mut etp = EncTicketPart {
        flags: flags.clone(),
        key: EncryptionKey::from_key(&iss.session),
        crealm: iss.crealm.clone(),
        cname: iss.cname.clone(),
        transited: TransitedEncoding {
            tr_type: t.transited_type,
            contents: hex::decode(&t.transited_hex).unwrap_or_default(),
        },
        authtime: ctx.time(iss.authtime),
        starttime: iss.starttime.map(|s| ctx.time(s)),
        endtime: ctx.time(iss.endtime),
        renew_till: iss.renew_till.map(|r| ctx.time(r)),
        caddr: iss.caddr.clone(),
        authorization_data: (!tail.is_empty()).then(|| tail.clone()),
        extra: Vec::new(),
    };
    if let Some(source) = &iss.pac {
        // The ticket signature covers the ticket with a one-octet stand-in for the PAC.
        let for_signature = signs_ticket(&iss.sname).then(|| {
            let mut stand_in = vec![crate::pac::pac_authorization_data(vec![0])];
            stand_in.extend(tail.iter().cloned());
            etp.authorization_data = Some(stand_in);
            etp.encode()
        });
        let entry = pac_entry(
            ctx,
            source,
            &iss.cname,
            iss.ticket_key,
            iss.authtime,
            for_signature.as_deref(),
        );
        let mut auth_data: Vec<AuthDataEntry> = entry.into_iter().collect();
        auth_data.extend(tail);
        etp.authorization_data = (!auth_data.is_empty()).then_some(auth_data);
    }
    let ticket_cipher = crypto::encrypt_with_env(iss.ticket_key, 2, &etp.encode(), ctx.env)?;
    let fingerprint = ticket_fingerprint(&ticket_cipher);
    ctx.handler.state().record_ticket(&IssuedTicket {
        fingerprint: fingerprint.clone(),
        client: format!("{}@{}", iss.cname.display(), iss.crealm.display()),
        service: iss.sname.display(),
        etype: iss.ticket_key.etype().id(),
        issued_at: ctx.now().0,
        endtime: iss.endtime,
        session_id: ctx.conn.session_id.clone(),
    });
    let ticket = Ticket {
        tkt_vno: 5,
        realm: ctx.realm(),
        sname: iss.sname.clone(),
        enc_part: EncryptedData {
            etype: iss.ticket_key.etype().id(),
            kvno: p.encoding.ticket_kvno.then_some(iss.ticket_kvno),
            cipher: ticket_cipher,
            extra: Vec::new(),
        },
        extra: Vec::new(),
    };

    // Inside FAST the reply key can be strengthened with a key the armor protects.
    let strengthen = match (&iss.fast, &p.fast) {
        (Some(_), Some(cfg)) if cfg.strengthen_key => {
            Some(Key::random(iss.reply_key.etype(), ctx.env))
        }
        _ => None,
    };
    let reply_key = match &strengthen {
        Some(k) => crypto::fx_cf2(k, iss.reply_key, b"strengthenkey", b"replykey")?,
        None => iss.reply_key.clone(),
    };
    let mut encrypted_pa_data = iss.encrypted_pa_data;
    if let Some((pa_type, request)) = &iss.enc_pa_rep {
        let sum = crate::msg::Checksum {
            cksumtype: reply_key.etype().checksum_type(),
            checksum: crypto::checksum(
                reply_key.etype().checksum_type(),
                &reply_key,
                USAGE_AS_REQ_CHECKSUM,
                request,
            )?,
            extra: Vec::new(),
        };
        for d in encrypted_pa_data.iter_mut().flatten() {
            if d.padata_type == *pa_type && d.value.is_empty() {
                d.value = sum.encode();
            }
        }
    }

    let last_req = t
        .last_req
        .iter()
        .map(|l| LastReqEntry {
            lr_type: l.lr_type,
            lr_value: ctx.time(match l.value {
                LastReqValue::Now => iss.authtime,
                LastReqValue::Fixed(v) => v,
            }),
        })
        .collect();
    let part = EncKdcRepPart {
        app_tag: iss.enc_part_tag,
        key: EncryptionKey::from_key(&iss.session),
        last_req,
        nonce: iss.nonce,
        key_expiration: iss.key_expiration.map(|k| ctx.time(k)),
        flags,
        authtime: ctx.time(iss.authtime),
        starttime: iss.starttime.map(|s| ctx.time(s)),
        endtime: ctx.time(iss.endtime),
        renew_till: iss.renew_till.map(|r| ctx.time(r)),
        srealm: ctx.realm(),
        sname: iss.sname,
        caddr: iss.reply_caddr,
        encrypted_pa_data,
        extra: Vec::new(),
    };
    let enc = crypto::encrypt_with_env(
        &reply_key,
        iss.reply_usage,
        &part.encode_with(p.encoding.signed_nonce),
        ctx.env,
    )?;

    let hide_client = iss.fast.as_ref().is_some_and(|s| s.hide_client);
    let mut padata = iss.padata;
    if let Some(state) = &iss.fast {
        if let Some(long_term) = &state.challenge_key {
            // The KDC's half of the encrypted challenge.
            let kdc_key =
                crate::fast::challenge_key(&state.armor_key, long_term, b"kdcchallengearmor")
                    .ok_or(ReplyFailed)?;
            let (now, micros) = ctx.fast_stamp();
            let ts = PaEncTsEnc {
                patimestamp: ctx.time(now),
                pausec: Some(micros),
            };
            let cipher = crypto::encrypt_with_env(
                &kdc_key,
                crate::fast::USAGE_CHALLENGE_KDC,
                &ts.encode(),
                ctx.env,
            )?;
            let at = if p.fast.as_ref().is_some_and(|f| f.challenge_first) {
                0
            } else {
                padata.len()
            };
            padata.insert(
                at,
                PaData::new(
                    pa::PA_ENCRYPTED_CHALLENGE,
                    EncryptedData {
                        etype: kdc_key.etype().id(),
                        kvno: None,
                        cipher,
                        extra: Vec::new(),
                    }
                    .encode(),
                ),
            );
        }
        let armor = &state.armor_key;
        let (now, micros) = ctx.fast_stamp();
        let response = crate::msg::fast::FastResponse {
            padata,
            strengthen_key: strengthen.as_ref().map(EncryptionKey::from_key),
            finished: Some(crate::msg::fast::FastFinished {
                timestamp: ctx.time(now),
                usec: micros,
                crealm: iss.crealm.clone(),
                cname: iss.cname.clone(),
                ticket_checksum: crate::msg::Checksum {
                    cksumtype: armor.etype().checksum_type(),
                    checksum: crypto::checksum(
                        armor.etype().checksum_type(),
                        armor,
                        crate::fast::USAGE_FAST_FINISHED,
                        &ticket.encode(),
                    )?,
                    extra: Vec::new(),
                },
            }),
            nonce: state.nonce,
        };
        let reply = crate::fast::seal(ctx, state, &response).ok_or(ReplyFailed)?;
        padata = vec![PaData::new(pa::PA_FX_FAST, reply)];
    }
    let rep = KdcRep {
        app_tag: iss.rep_tag,
        pvno: 5,
        msg_type: i64::from(iss.rep_tag),
        padata: (!padata.is_empty()).then_some(padata),
        crealm: if hide_client {
            ctx.kstr(ANONYMOUS_REALM.as_bytes())
        } else {
            iss.crealm
        },
        cname: if hide_client {
            anonymous_name(p.encoding.string_tag)
        } else {
            iss.cname
        },
        ticket,
        enc_part: EncryptedData {
            etype: reply_key.etype().id(),
            kvno: iss.reply_kvno,
            cipher: enc,
            extra: Vec::new(),
        },
        extra: Vec::new(),
    };
    Ok((rep.encode(), fingerprint))
}

/// Picks the ticket type.
fn ticket_etype(ctx: &Ctx<'_>, client: &[i32], has: impl Fn(Etype) -> bool) -> Option<Etype> {
    let sup = &ctx.persona.encryption.supported;
    let strongest = sup.iter().copied().find(|e| has(*e));
    match ctx.persona.encryption.ticket_etype {
        TicketEtypeChoice::ServiceStrongest => strongest,
        TicketEtypeChoice::ClientPreference => client
            .iter()
            .filter_map(|i| Etype::from_id(*i))
            .find(|e| sup.contains(e) && has(*e))
            .or(strongest),
    }
}

/// The session key type: among the permitted types the client offered, the first (by the
/// persona's preference) that the service accepts or that every service is assumed to accept.
fn session_choice(ctx: &Ctx<'_>, client: &[i32], accepts: impl Fn(Etype) -> bool) -> Option<Etype> {
    let e = &ctx.persona.encryption;
    let permitted = e.session_etypes.as_deref().unwrap_or(&e.supported);
    choose(e.session_etype, permitted, client, |t| {
        accepts(t) || e.session_assumed.contains(&t)
    })
}

/// Whether the ticket-granting service has a key of type `e`.
pub(crate) fn tgs_accepts(ctx: &Ctx<'_>, e: Etype) -> bool {
    ctx.persona
        .encryption
        .tgs_etypes
        .as_ref()
        .is_none_or(|l| l.contains(&e))
        && ctx.handler.state().secrets().tgt_key(e).is_some()
}

/// Service key material: the decoy's own keys for the ticket-granting service, planted keys
/// for a service.
enum ServiceKeys {
    Tgs,
    Planted(Arc<Principal>, Arc<PlantedKeys>),
}

impl ServiceKeys {
    fn get<'a>(&'a self, ctx: &'a Ctx<'_>, e: Etype) -> Option<&'a Key> {
        match self {
            Self::Tgs => ctx.handler.state().secrets().tgt_key(e),
            Self::Planted(_, k) => k.get(e),
        }
    }

    fn supports(&self, ctx: &Ctx<'_>, e: Etype) -> bool {
        match self {
            Self::Tgs => tgs_accepts(ctx, e),
            Self::Planted(p, k) => p.etypes.contains(&e) && k.get(e).is_some(),
        }
    }

    fn kvno(&self, ctx: &Ctx<'_>) -> u32 {
        match self {
            Self::Tgs => ctx
                .handler
                .principals()
                .ticket_granting()
                .map_or(1, |p| p.kvno),
            Self::Planted(p, _) => p.kvno,
        }
    }
}

fn service_keys(ctx: &Ctx<'_>, target: Target) -> Result<ServiceKeys, Outcome> {
    match target {
        Target::Tgt => Ok(ServiceKeys::Tgs),
        Target::Service(svc) => match principal_keys(ctx, &svc) {
            Some(k) => Ok(ServiceKeys::Planted(svc, k)),
            None => Err(Outcome::ServiceWithoutKey),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn issue_as(
    ctx: &Ctx<'_>,
    req: &KdcReq,
    ectx: &ErrCtx,
    pr: &Arc<Principal>,
    client_key: &Key,
    reply_etype: Etype,
    target: Target,
    preauthenticated: bool,
    canonicalize: bool,
    enc_pa_rep: bool,
) -> Answer {
    let p = ctx.persona;
    let body = &req.body;
    let Some(cname) = &body.cname else {
        return error(ctx, ectx, Outcome::Malformed);
    };
    let is_tgt = matches!(target, Target::Tgt);
    let svc = match service_keys(ctx, target) {
        Ok(s) => s,
        Err(o) => return error(ctx, ectx, o),
    };
    let Some(tk_etype) = ticket_etype(ctx, &body.etypes, |e| svc.supports(ctx, e)) else {
        return error(ctx, ectx, Outcome::EtypeUnsupported);
    };
    let Some(session_etype) = session_choice(ctx, &body.etypes, |e| svc.supports(ctx, e)) else {
        return error(ctx, ectx, Outcome::EtypeUnsupported);
    };
    let Some(ticket_key) = svc.get(ctx, tk_etype) else {
        return error(ctx, ectx, Outcome::EtypeUnsupported);
    };
    let (now, _) = ctx.now();
    // What answers the request's PA-PAC-OPTIONS, asked for or not by PA-REQ-ENC-PA-REP.
    let mut pac_options = Vec::new();
    for h in p.as_exchange.encrypted_pa_data.iter().flatten() {
        let PaHint::PacOptions { pa_type, mask } = h else {
            continue;
        };
        let Some(asked) = req.padata_of(*pa_type) else {
            continue;
        };
        match pac_options_reply(ctx, &asked.value, *mask) {
            Ok(Some(v)) => pac_options.push(PaData::new(*pa_type, v)),
            Ok(None) => {}
            Err(()) if answers(ctx, ErrorCase::AsPacOptionsUndecodable) => {
                return error_case(
                    ctx,
                    ectx,
                    Outcome::Malformed,
                    ErrorCase::AsPacOptionsUndecodable,
                );
            }
            Err(()) => {}
        }
    }
    let mut lifetime = ticket_lifetime(p, body.sname.as_ref(), is_tgt);
    if p.tickets.client_max_life
        && let Some(longest) = max_life(p, pr.name.join("/").as_bytes())
    {
        lifetime = lifetime.min(longest);
    }
    let till = infinite(&body.till);
    let endtime = till.min(now.saturating_add(i64::from(lifetime)));
    if endtime <= now && !(p.tickets.past_endtime && till <= now) {
        return error(ctx, ectx, Outcome::NeverValid);
    }
    let rules = if is_tgt {
        &p.tickets.tgt_flags
    } else {
        &p.tickets.service_flags
    };
    let canonical = PrincipalName {
        name_type: pr.name_type,
        components: pr.name.iter().map(|c| ctx.kstr(c.as_bytes())).collect(),
        extra: Vec::new(),
    };
    let reply_cname = match p.names.reply_cname {
        ReplyName::AsRequested => cname.clone(),
        ReplyName::Canonical => canonical.clone(),
        ReplyName::CanonicalIfRequested => {
            if canonicalize {
                canonical.clone()
            } else {
                cname.clone()
            }
        }
    };
    let canonicalized = canonicalize && reply_cname == canonical;
    let policy = p.tickets.renew_policy;
    let mut fl = ticket_flags(
        rules,
        &body.kdc_options,
        preauthenticated,
        canonicalized,
        None,
        wants_renewable(policy, &body.kdc_options, body.till.unix, endtime),
    );
    let renew_till = if fl & bit(flags::RENEWABLE) != 0 && p.tickets.max_renew_secs > 0 {
        let wanted = wanted_renew_till(
            policy,
            &body.kdc_options,
            body.rtime.as_ref(),
            till,
            endtime,
        );
        let longest = wanted.min(now.saturating_add(i64::from(p.tickets.max_renew_secs)));
        keep_renew_till(policy, &body.kdc_options, longest, endtime)
    } else {
        None
    };
    if renew_till.is_none() {
        fl &= !bit(flags::RENEWABLE);
    }
    let echo_tgs_name = p.names.tgt_sname_as_requested
        && !(canonicalize && p.names.tgt_sname_canonical_if_requested);
    let mut sname = if is_tgt && !echo_tgs_name {
        ctx.krbtgt()
    } else {
        body.sname.clone().unwrap_or_else(|| ctx.krbtgt())
    };
    // The ticket-granting service of a trusted realm is renamed the same way.
    if canonicalize
        && p.names.tgt_sname_canonical_if_requested
        && is_krbtgt_for_us(p, &sname) == Some(false)
    {
        sname.name_type = p.names.krbtgt_name_type;
    }
    let session = Key::random(session_etype, ctx.env);
    let subject = HintSubject::of(pr);
    let mut encrypted_pa_data = p
        .as_exchange
        .encrypted_pa_data
        .as_ref()
        .filter(|_| enc_pa_rep || !p.as_exchange.encrypted_pa_data_on_request)
        .map(|h| {
            // The checksum entry is written only for clients that asked for it.
            let hints: Vec<PaHint> = h
                .iter()
                .filter(|h| enc_pa_rep || !matches!(h, PaHint::ReqEncPaRep { .. }))
                .cloned()
                .collect();
            build_hints(ctx, &hints, Some(&subject), &body.etypes)
        });
    if !pac_options.is_empty() {
        encrypted_pa_data
            .get_or_insert_with(Vec::new)
            .extend(pac_options);
    }
    let built = build_rep(
        ctx,
        Issue {
            rep_tag: app::AS_REP,
            enc_part_tag: p.encoding.enc_as_rep_part_tag,
            cname: ctx.rewritten(&reply_cname),
            crealm: ctx.realm(),
            sname: ctx.rewritten(&sname),
            ticket_key,
            ticket_kvno: svc.kvno(ctx),
            session,
            reply_key: client_key,
            reply_usage: 3,
            reply_kvno: p.encoding.as_rep_enc_part_kvno.then_some(pr.kvno),
            flags: fl,
            authtime: now,
            starttime: p.tickets.starttime.then_some(now),
            endtime,
            renew_till,
            caddr: if p.tickets.caddr {
                sent_addresses(p, body)
            } else {
                None
            },
            reply_caddr: if p.tickets.caddr {
                sent_addresses(p, body)
            } else {
                None
            },
            extra_auth_data: Vec::new(),
            nonce: body.nonce,
            padata: {
                let mut hints = p.as_exchange.reply_padata.clone();
                if let (Some(_), Some(cfg)) = (&ectx.fast, &p.fast) {
                    hints.extend(cfg.reply_padata.iter().cloned());
                }
                build_hints(ctx, &hints, Some(&subject), &[reply_etype.id()])
            },
            encrypted_pa_data,
            enc_pa_rep: enc_pa_rep
                .then(|| enc_pa_rep_type(p).zip(ectx.raw_request.clone()))
                .flatten(),
            fast: ectx.fast.clone(),
            key_expiration: p
                .kpasswd
                .ticket
                .expired_key_expiration
                .filter(|_| pr.state == PrincipalState::PasswordExpired)
                .or(match p.tickets.key_expiration {
                    KeyExpiration::Omit => None,
                    KeyExpiration::Fixed(t) => Some(t),
                    KeyExpiration::AfterSecs(s) => Some(now.saturating_add(i64::from(s))),
                }),
            pac: pac_for(ctx, pr, is_tgt, pac_request(ctx, req)).map(PacSource::Build),
        },
    );
    let (built, fingerprint) = match built {
        Ok(b) => b,
        Err(_) => return error(ctx, ectx, Outcome::EtypeUnsupported),
    };
    let mut on_sent = vec![KdcEventKind::TicketIssued(TicketRecord {
        kind: if is_tgt {
            IssuedKind::Tgt
        } else {
            IssuedKind::Service
        },
        client: format!("{}@{}", reply_cname.display(), p.realm.name),
        service: sname.display(),
        ticket_etype: tk_etype.id(),
        session_etype: session_etype.id(),
        reply_etype: reply_etype.id(),
        endtime,
        fingerprint,
    })];
    if !preauthenticated {
        ctx.signal(SignalKind::AsRepWithoutPreauth, &cname.display());
        if let Some(b) = &pr.bait {
            on_sent.push(KdcEventKind::Honeytoken(HoneytokenRecord {
                token_id: b.honeytoken_id.clone(),
                principal: pr.display(),
                usage: HoneytokenUsage::AsRepIssued,
                etype: reply_etype.id(),
            }));
        }
    }
    if let ServiceKeys::Planted(s, _) = &svc
        && let Some(b) = &s.bait
    {
        on_sent.push(KdcEventKind::Honeytoken(HoneytokenRecord {
            token_id: b.honeytoken_id.clone(),
            principal: s.display(),
            usage: HoneytokenUsage::ServiceTicketIssued,
            etype: tk_etype.id(),
        }));
    }
    Answer::success(built, "as_rep", on_sent)
}

// ---------------------------------------------------------------------------------------------
// Ticket-granting service
// ---------------------------------------------------------------------------------------------

fn reject_ticket(ctx: &Ctx<'_>, mut rec: PresentedRecord, why: TicketRejection) {
    rec.rejection = Some(why);
    ctx.signal(
        SignalKind::TicketRejected,
        &format!("{}@{}", rec.sname, rec.realm),
    );
    ctx.emit(KdcEventKind::TicketPresented(rec));
}

/// The record of a presented ticket, emitted once: when [`send`](Self::send) is called, or
/// when the exchange ends without it.
struct TicketReport<'c, 'a> {
    ctx: &'c Ctx<'a>,
    rec: Option<PresentedRecord>,
    /// The ticket does not serve this request.
    refused: bool,
}

impl TicketReport<'_, '_> {
    fn send(&mut self) {
        if let Some(rec) = self.rec.take() {
            if self.refused {
                reject_ticket(self.ctx, rec, TicketRejection::NotTgt);
            } else {
                self.ctx.emit(KdcEventKind::TicketPresented(rec));
            }
        }
    }
}

impl Drop for TicketReport<'_, '_> {
    fn drop(&mut self) {
        self.send();
    }
}

async fn tgs_exchange(ctx: &Ctx<'_>, req: &KdcReq, ectx: &mut ErrCtx) -> Answer {
    let p = ctx.persona;
    let outer = req;
    let body = &req.body;
    if !p.served.tgs_req {
        return error(ctx, ectx, Outcome::ServiceNotServed);
    }
    etype_signals(ctx, &body.etypes);
    let Some(pa_tgs) = req.padata_of(pa::PA_TGS_REQ) else {
        ctx.anomaly(AnomalyKind::Malformed, "TGS-REQ without PA-TGS-REQ");
        return error_case(ctx, ectx, Outcome::Malformed, ErrorCase::TgsNoApReq);
    };
    let mut dec = ctx.decoder();
    let ap = match ApReq::decode_bytes(&mut dec, &pa_tgs.value, 0) {
        Ok(a) => a,
        Err(e) => {
            ctx.anomaly(AnomalyKind::Malformed, format!("PA-TGS-REQ: {e}"));
            if matches!(e, DecodeError::Rejected(Deviation::BadPvno, _))
                && answers(ctx, ErrorCase::TgsBadVersion)
            {
                return error_case(ctx, ectx, Outcome::BadPvno, ErrorCase::TgsBadVersion);
            }
            return error_case(ctx, ectx, Outcome::Malformed, ErrorCase::TgsBadApReq);
        }
    };
    let t = &ap.ticket;
    let mut rec = PresentedRecord {
        verified: false,
        rejection: None,
        realm: t.realm.display(),
        sname: t.sname.display(),
        etype: t.enc_part.etype,
        kvno: t.enc_part.kvno,
        client: None,
        issued: ctx
            .handler
            .state()
            .find_ticket(&ticket_fingerprint(&t.enc_part.cipher)),
    };
    // use-session-key and mutual-required make no sense to a KDC.
    if (ap.ap_options.has(AP_USE_SESSION_KEY) || ap.ap_options.has(AP_MUTUAL_REQUIRED))
        && answers(ctx, ErrorCase::TgsApOptions)
    {
        ctx.emit(KdcEventKind::TicketPresented(rec));
        return error_case(ctx, ectx, Outcome::Policy, ErrorCase::TgsApOptions);
    }
    let ours = p.realm_matches(&t.realm.bytes);
    let is_tgs = ours && is_krbtgt_for_us(p, &t.sname) == Some(true);
    // A service ticket of this decoy can be used with the service's key: renewed, forwarded,
    // or (to name its client, or to answer as a ticket of another realm's ticket-granting
    // service) checked like a ticket-granting ticket and refused afterwards.
    let mut service_key: Option<Arc<PlantedKeys>> = None;
    let other_realm_tgs = !is_tgs && ours && is_krbtgt_for_us(p, &t.sname) == Some(false);
    let with_service_key = |o: &KerberosFlags| {
        (o.has(flags::RENEW) && p.tgs_exchange.renew_service_tickets)
            || ((o.has(flags::FORWARDED) || o.has(flags::PROXY))
                && p.tgs_exchange.forward_service_tickets)
    };
    // Under FAST the options that count are the armored ones, which are not open yet.
    let armor = p
        .fast
        .as_ref()
        .filter(|cfg| cfg.tgs && outer.padata_of(pa::PA_FX_FAST).is_some());
    let served_with_service_key = with_service_key(&body.kdc_options)
        || armor.is_some()
            && (p.tgs_exchange.renew_service_tickets || p.tgs_exchange.forward_service_tickets);
    let check_before_refusing = p.tgs_exchange.name_client_of_service_tickets
        || (other_realm_tgs && answers(ctx, ErrorCase::TgsServerInstance));
    if !is_tgs {
        if answers(ctx, ErrorCase::TgsTicketUnknownServer) && !(ours && known_server(ctx, &t.sname))
        {
            reject_ticket(ctx, rec, TicketRejection::NotTgt);
            return error_case(
                ctx,
                ectx,
                Outcome::TicketInvalid,
                ErrorCase::TgsTicketUnknownServer,
            );
        }
        if ours && (served_with_service_key || check_before_refusing) {
            service_key = service_of(ctx, &t.sname).and_then(|s| principal_keys(ctx, &s));
        }
        if service_key.is_none() {
            reject_ticket(ctx, rec, TicketRejection::NotTgt);
            if p.tgs_exchange.name_client_of_service_tickets
                && let Some(etp) = decrypt_ticket(ctx, &ap)
            {
                ectx.cname = Some(etp.cname);
                ectx.crealm = Some(etp.crealm.bytes);
            }
            return error(ctx, ectx, Outcome::TicketNotTgt);
        }
    }
    if is_tgs {
        let own_kvno = ctx
            .handler
            .principals()
            .ticket_granting()
            .map_or(1, |k| k.kvno);
        if t.enc_part.kvno.is_some_and(|k| k != 0 && k != own_kvno)
            && answers(ctx, ErrorCase::TgsTicketKvno)
        {
            reject_ticket(ctx, rec, TicketRejection::ForeignOrForged);
            return error_case(ctx, ectx, Outcome::TicketInvalid, ErrorCase::TgsTicketKvno);
        }
        let sealed = p
            .encryption
            .supported
            .iter()
            .copied()
            .find(|e| tgs_accepts(ctx, *e));
        if sealed.is_some_and(|e| e.id() != t.enc_part.etype)
            && answers(ctx, ErrorCase::TgsTicketEtype)
        {
            reject_ticket(ctx, rec, TicketRejection::UnknownEtype);
            return error_case(ctx, ectx, Outcome::TicketInvalid, ErrorCase::TgsTicketEtype);
        }
    }
    let Some(tgt_key) = Etype::from_id(t.enc_part.etype).and_then(|e| match &service_key {
        Some(keys) => keys.get(e),
        None => ctx.handler.state().secrets().tgt_key(e),
    }) else {
        reject_ticket(ctx, rec, TicketRejection::UnknownEtype);
        return error(ctx, ectx, Outcome::TicketInvalid);
    };
    let Ok(pt) = crypto::decrypt(tgt_key, 2, &t.enc_part.cipher) else {
        reject_ticket(ctx, rec, TicketRejection::ForeignOrForged);
        return error(ctx, ectx, Outcome::TicketInvalid);
    };
    let mut d2 = ctx.decoder();
    let Ok(etp) = EncTicketPart::decode(&mut d2, &pt) else {
        reject_ticket(ctx, rec, TicketRejection::Corrupt);
        return error(ctx, ectx, Outcome::TicketInvalid);
    };
    rec.client = Some(format!("{}@{}", etp.cname.display(), etp.crealm.display()));
    ectx.cname = Some(etp.cname.clone());
    ectx.crealm = Some(etp.crealm.bytes.clone());
    let (now, _) = ctx.now();
    let skew = i64::from(p.clock_skew_secs);
    // Whatever is asked, a renewal included: renew-till does not extend the ticket's life.
    if etp.endtime.unix < now.saturating_sub(skew) {
        reject_ticket(ctx, rec, TicketRejection::Expired);
        return error(ctx, ectx, Outcome::TicketExpired);
    }
    if not_yet_valid(&etp, now, skew) {
        reject_ticket(ctx, rec, TicketRejection::NotYetValid);
        return error(ctx, ectx, Outcome::TicketInvalid);
    }
    rec.verified = true;
    // A ticket that is not this realm's ticket-granting ticket serves only the options that
    // name its own server. It is refused below, after the checks a server makes first.
    let not_for_own_server = |b: &KdcReqBody| {
        !is_tgs
            && !(with_service_key(&b.kdc_options)
                && b.sname
                    .as_ref()
                    .is_none_or(|n| same_name(p, &n.parts(), &t.sname.parts())))
    };
    // The ticket is reported once: now, or for an armored request when the body that decides
    // is open (or when the request is refused before that).
    let mut report = TicketReport {
        ctx,
        rec: Some(rec),
        refused: not_for_own_server(body),
    };
    if armor.is_none() {
        report.send();
    }

    // Authenticator.
    let Some(skey) = etp.key.to_key() else {
        return error(ctx, ectx, Outcome::AuthenticatorInvalid);
    };
    if ap.authenticator.etype != skey.etype().id() {
        return error(ctx, ectx, Outcome::AuthenticatorInvalid);
    }
    let Ok(apt) = crypto::decrypt(&skey, 7, &ap.authenticator.cipher) else {
        return error(ctx, ectx, Outcome::AuthenticatorInvalid);
    };
    let mut d3 = ctx.decoder();
    let Ok(auth) = Authenticator::decode(&mut d3, &apt) else {
        return error(ctx, ectx, Outcome::AuthenticatorInvalid);
    };
    ectx.ctime = Some((auth.ctime.clone(), Some(auth.cusec)));
    if auth.crealm.bytes != etp.crealm.bytes || auth.cname.parts() != etp.cname.parts() {
        return error(ctx, ectx, Outcome::ClientMismatch);
    }
    if etp.caddr.as_ref().is_some_and(|a| {
        !a.is_empty()
            && !(p.tgs_exchange.lone_netbios_unbound && is_lone_netbios(a))
            && !names_address(a, ctx.source())
    }) && answers(ctx, ErrorCase::TgsBadAddress)
    {
        return error_case(ctx, ectx, Outcome::TicketInvalid, ErrorCase::TgsBadAddress);
    }
    if ctx.skewed(auth.ctime.unix, now) {
        ctx.anomaly(
            AnomalyKind::ClockSkew,
            format!(
                "authenticator {}",
                String::from_utf8_lossy(&auth.ctime.text)
            ),
        );
        return error(ctx, ectx, Outcome::ClockSkew);
    }
    match &auth.cksum {
        None if p.tgs_exchange.require_checksum => {
            return error_case(
                ctx,
                ectx,
                Outcome::ChecksumInvalid,
                ErrorCase::TgsChecksumMissing,
            );
        }
        None => {}
        Some(c) => {
            if c.cksumtype == crypto::RSA_MD5
                || c.cksumtype == skey.etype().checksum_type()
                || p.tgs_exchange.extra_checksums.contains(&c.cksumtype)
            {
                match crypto::verify_checksum(c.cksumtype, &skey, 6, &body.raw, &c.checksum) {
                    Ok(true) => {}
                    _ => {
                        let length = crypto::checksum(c.cksumtype, &skey, 6, &[]).map(|v| v.len());
                        return if length.is_ok_and(|n| n != c.checksum.len()) {
                            error_case(
                                ctx,
                                ectx,
                                Outcome::ChecksumInvalid,
                                ErrorCase::TgsChecksumLength,
                            )
                        } else {
                            error(ctx, ectx, Outcome::ChecksumInvalid)
                        };
                    }
                }
            } else if p.tgs_exchange.other_key_checksums.contains(&c.cksumtype)
                && answers(ctx, ErrorCase::TgsChecksumKeyMismatch)
            {
                return error_case(
                    ctx,
                    ectx,
                    Outcome::ChecksumInvalid,
                    ErrorCase::TgsChecksumKeyMismatch,
                );
            } else if p.tgs_exchange.accept_unverifiable_checksum {
                ctx.anomaly(
                    AnomalyKind::UnverifiableChecksum,
                    format!("cksumtype {}", c.cksumtype),
                );
            } else {
                return error(ctx, ectx, Outcome::ChecksumUnsupported);
            }
        }
    }
    let subkey = auth.subkey.as_ref().and_then(EncryptionKey::to_key);
    let (reply_key, reply_usage) = match &subkey {
        Some(k) => (k, 9),
        None => (&skey, 8),
    };

    // An armored request: from here on the body and padata are the ones inside the armor.
    let armored = match armor {
        Some(cfg) => {
            match crate::fast::open_tgs(ctx, cfg, outer, &pa_tgs.value, &skey, subkey.as_ref()) {
                Ok((inner, state)) => {
                    armored_event(ctx, &inner, true);
                    ectx.set_request(&inner.body);
                    ectx.cname = Some(etp.cname.clone());
                    ectx.crealm = Some(etp.crealm.bytes.clone());
                    ectx.fast = Some(state);
                    Some(inner)
                }
                Err(refused) => {
                    armored_event(ctx, outer, false);
                    return armor_refusal(ctx, ectx, refused);
                }
            }
        }
        None => None,
    };
    let req = armored.as_ref().unwrap_or(outer);
    let body = &req.body;
    // Inside FAST it is the armored options that count.
    let renew = body.kdc_options.has(flags::RENEW);
    let refused_as_tgt = not_for_own_server(body);
    report.refused = refused_as_tgt;
    report.send();

    // Extensions: recorded, answered per persona, never implemented.
    let ext = |kind: &'static str, detail: String, honoured: bool| {
        ctx.emit(KdcEventKind::Extension(ExtensionRecord {
            kind,
            detail,
            honoured,
        }));
    };
    let opts = &body.kdc_options;
    // What is asked beyond a ticket is recorded first, whatever then answers the request.
    let postdate = opts.has(flags::POSTDATED)
        // may-postdate is the ticket flag of the same number.
        || (opts.has(flags::ALLOW_POSTDATE)
            && !etp.flags.has(flags::ALLOW_POSTDATE)
            && answers(ctx, ErrorCase::TgsAllowPostdate));
    if postdate {
        ext("postdate", hex::encode(&opts.bits), false);
    }
    if opts.has(flags::VALIDATE) {
        ext("validate", hex::encode(&opts.bits), false);
    }
    // An empty list of additional tickets is a list without the ticket.
    let tickets = body.additional_tickets.as_deref().unwrap_or_default();
    let no_second_ticket = tickets.is_empty() && answers(ctx, ErrorCase::TgsNoSecondTicket);
    let second_ticket_missing = (Outcome::BadOption, Some(ErrorCase::TgsNoSecondTicket));
    let mut deferred = None;
    // The refusal of an extension, answered after the faults of the ordinary options.
    let extension = if opts.has(flags::ENC_TKT_IN_SKEY) {
        ext("user_to_user", hex::encode(&opts.bits), false);
        ctx.signal(SignalKind::Delegation, "user_to_user");
        Some(if no_second_ticket {
            second_ticket_missing
        } else {
            (Outcome::UserToUserRefused, None)
        })
    } else {
        // S4U padata that does not decode, and cname-in-addl-tkt without its ticket, are
        // faults a server finds only after it has looked up the server asked for.
        deferred = s4u_fault(ctx, req).or_else(|| {
            (opts.has(flags::CNAME_IN_ADDL_TKT)
                && tickets.is_empty()
                && answers(ctx, ErrorCase::TgsCnameNoTicket))
            .then_some((Outcome::DelegationRefused, ErrorCase::TgsCnameNoTicket))
        });
        let for_user = req
            .padata_of(pa::PA_FOR_USER)
            .or_else(|| req.padata_of(pa::PA_FOR_X509_USER));
        let unasked = !opts.has(flags::CNAME_IN_ADDL_TKT) && p.tgs_exchange.ignore_unasked_tickets;
        if deferred.is_some() {
            ext("delegation", hex::encode(&opts.bits), false);
            ctx.signal(SignalKind::Delegation, "s4u");
            None
        } else if let Some(fu) = for_user {
            let mut d4 = ctx.decoder();
            let detail = match PaForUser::decode(&mut d4, &fu.value) {
                Ok(f) => format!("{}@{}", f.user_name.display(), f.user_realm.display()),
                Err(_) => format!("padata {}", fu.padata_type),
            };
            ext("s4u2self", detail, false);
            ctx.signal(SignalKind::Delegation, "s4u2self");
            Some((Outcome::S4uRefused, None))
        } else if opts.has(flags::CNAME_IN_ADDL_TKT) || (!tickets.is_empty() && !unasked) {
            let detail = tickets.first().map_or_else(String::new, |t| {
                format!("{}@{}", t.sname.display(), t.realm.display())
            });
            ext("s4u2proxy", detail, false);
            ctx.signal(SignalKind::Delegation, "s4u2proxy");
            Some(if no_second_ticket {
                second_ticket_missing
            } else {
                (Outcome::DelegationRefused, None)
            })
        } else {
            None
        }
    };
    let forwarded = opts.has(flags::FORWARDED);
    let proxy = opts.has(flags::PROXY);
    let rules = p.tgs_exchange.option_server_rules;
    // These options are about a ticket already issued: no referral answers for its server.
    let about_issued = forwarded
        || proxy
        || renew
        || opts.has(flags::VALIDATE)
        || opts.has(flags::ENC_TKT_IN_SKEY);
    // A server with these rules has read the realm, and has looked up the server asked for and
    // found the S4U faults, before it judges an option.
    if rules {
        if !p.realm_matches(&body.realm.bytes) {
            return error_case(
                ctx,
                ectx,
                Outcome::CrossRealmRefused,
                ErrorCase::TgsWrongRealm,
            );
        }
        if (about_issued || postdate || opts.has(flags::ALLOW_POSTDATE))
            && let Some(sname) = &body.sname
        {
            match resolve_target(ctx, sname, false) {
                Ok(_) => {}
                Err(Outcome::ServerUnknown | Outcome::CrossRealmRefused)
                    if !about_issued
                        && referral_for(ctx, sname, opts.has(flags::CANONICALIZE)).is_some() => {}
                Err(Outcome::CrossRealmRefused) if about_issued => {
                    return error(ctx, ectx, Outcome::ServerUnknown);
                }
                Err(o) => return error(ctx, ectx, o),
            }
            if let Some((outcome, case)) = deferred {
                return error_case(ctx, ectx, outcome, case);
            }
        }
    }
    let proxied_tgt = rules
        && proxy
        && body
            .sname
            .as_ref()
            .is_some_and(|n| is_krbtgt_for_us(p, n).is_some());
    if forwarded || proxy {
        let allowed = p.tgs_exchange.forward == crate::persona::Allow::Allow;
        let case = if forwarded && !etp.flags.has(flags::FORWARDABLE) {
            Some(ErrorCase::TgsNotForwardable)
        } else if proxy && !etp.flags.has(flags::PROXIABLE) {
            Some(ErrorCase::TgsNotProxiable)
        } else {
            None
        };
        let allowed = allowed && case.is_none();
        ext("forward", hex::encode(&opts.bits), allowed && !proxied_tgt);
        if !allowed {
            return match case {
                Some(c) => error_case(ctx, ectx, Outcome::ForwardRefused, c),
                None => error(ctx, ectx, Outcome::ForwardRefused),
            };
        }
    }
    if postdate {
        return if opts.has(flags::POSTDATED) {
            error(ctx, ectx, Outcome::BadOption)
        } else {
            error_case(ctx, ectx, Outcome::BadOption, ErrorCase::TgsAllowPostdate)
        };
    }
    if opts.has(flags::VALIDATE) {
        return error(ctx, ectx, Outcome::ValidateRefused);
    }
    if renew {
        let honoured = p.tgs_exchange.renew == crate::persona::Allow::Allow
            && etp.flags.has(flags::RENEWABLE)
            && etp.renew_till.is_some();
        ext("renew", hex::encode(&opts.bits), honoured);
        if !honoured {
            return error(ctx, ectx, Outcome::RenewRefused);
        }
    }
    if rules
        && (forwarded || proxy || renew)
        && body
            .sname
            .as_ref()
            .is_some_and(|n| !same_name(p, &n.parts(), &t.sname.parts()))
    {
        ext("option_server", hex::encode(&opts.bits), false);
        return error_case(ctx, ectx, Outcome::BadOption, ErrorCase::TgsServerMismatch);
    }
    if proxied_tgt {
        return error_case(ctx, ectx, Outcome::ForwardRefused, ErrorCase::TgsProxyTgt);
    }
    if let Some((outcome, case)) = extension {
        return match case {
            Some(c) => error_case(ctx, ectx, outcome, c),
            None => error(ctx, ectx, outcome),
        };
    }

    if !p.realm_matches(&body.realm.bytes) {
        return error_case(
            ctx,
            ectx,
            Outcome::CrossRealmRefused,
            ErrorCase::TgsWrongRealm,
        );
    }
    let Some(sname) = &body.sname else {
        ctx.anomaly(AnomalyKind::Malformed, "TGS-REQ without sname");
        return error(ctx, ectx, Outcome::Malformed);
    };
    ctx.signal(SignalKind::TgsRequest, &sname.display());
    let mut referral = None;
    let (target, service_refusal) = match resolve_target(ctx, sname, false) {
        Ok(t) => t,
        Err(o @ (Outcome::ServerUnknown | Outcome::CrossRealmRefused)) => {
            match referral_for(ctx, sname, opts.has(flags::CANONICALIZE)) {
                Some((name, trust)) => {
                    ctx.emit(KdcEventKind::Extension(ExtensionRecord {
                        kind: "cross_realm_referral",
                        detail: format!("{} -> {}", sname.display(), name.display()),
                        honoured: true,
                    }));
                    referral = Some(name);
                    (Target::Service(trust), None)
                }
                None => return error(ctx, ectx, o),
            }
        }
        Err(o) => return error(ctx, ectx, o),
    };
    if let Some((outcome, case)) = deferred {
        return error_case(ctx, ectx, outcome, case);
    }
    if refused_as_tgt {
        return if other_realm_tgs && answers(ctx, ErrorCase::TgsServerInstance) {
            error_case(
                ctx,
                ectx,
                Outcome::TicketNotTgt,
                ErrorCase::TgsServerInstance,
            )
        } else {
            error(ctx, ectx, Outcome::TicketNotTgt)
        };
    }
    if service_refusal == Some(ServiceRefusal::Disabled) {
        return error(ctx, ectx, Outcome::ServiceDisabled);
    }
    let sname = referral.as_ref().unwrap_or(sname);
    let asked = joined(sname);
    // Both are about what a ticket-granting ticket may buy.
    if !renew
        && is_tgs
        && p.tgs_exchange
            .initial_only
            .iter()
            .any(|n| n.as_bytes().eq_ignore_ascii_case(&asked))
    {
        return error_case(ctx, ectx, Outcome::Policy, ErrorCase::TgsInitialOnly);
    }
    if !renew
        && is_tgs
        && is_changepw(sname)
        && let Some(o) = p.kpasswd.ticket.tgs
    {
        return error(ctx, ectx, o);
    }
    if p.tgs_exchange.require_preauth && !etp.flags.has(flags::PRE_AUTHENT) {
        let needed = match &target {
            Target::Tgt => ctx
                .handler
                .principals()
                .ticket_granting()
                .is_some_and(|k| k.preauth_required),
            Target::Service(s) => s.preauth_required,
        };
        if needed {
            return error_case(ctx, ectx, Outcome::Policy, ErrorCase::TgsNoPreauth);
        }
    }
    if let Some(refusal) = service_refusal {
        return refusal.answer(ctx, ectx);
    }
    // A ticket-granting ticket of this realm, or of a trusted one (a referral).
    let is_tgt = matches!(target, Target::Tgt);
    let is_tgs_ticket = is_tgt || referral.is_some();
    let svc = match service_keys(ctx, target) {
        Ok(s) => s,
        Err(o) => return error(ctx, ectx, o),
    };
    let Some(tk_etype) = ticket_etype(ctx, &body.etypes, |e| svc.supports(ctx, e)) else {
        return error(ctx, ectx, Outcome::EtypeUnsupported);
    };
    let Some(session_etype) = session_choice(ctx, &body.etypes, |e| svc.supports(ctx, e)) else {
        return error(ctx, ectx, Outcome::EtypeUnsupported);
    };
    let Some(ticket_key) = svc.get(ctx, tk_etype) else {
        return error(ctx, ectx, Outcome::EtypeUnsupported);
    };

    // Times.
    let lifetime = i64::from(ticket_lifetime(p, Some(sname), is_tgt));
    let till = infinite(&body.till);
    // The renew-till this request asks for, within the presented ticket's and the persona's.
    let asked_renew_till = |end: i64| {
        let policy = p.tickets.renew_policy;
        if !(wants_renewable(policy, opts, body.till.unix, end)
            && etp.flags.has(flags::RENEWABLE)
            && p.tickets.max_renew_secs > 0)
        {
            return None;
        }
        let wanted = wanted_renew_till(policy, opts, body.rtime.as_ref(), till, end);
        let parent = etp.renew_till.as_ref().map_or(i64::MAX, |r| r.unix);
        let longest = wanted
            .min(parent)
            .min(now.saturating_add(i64::from(p.tickets.max_renew_secs)));
        keep_renew_till(policy, opts, longest, end)
    };
    let (endtime, renew_till) = if renew {
        let start = etp.starttime.as_ref().unwrap_or(&etp.authtime).unix;
        let span = etp.endtime.unix.saturating_sub(start).max(0);
        let rt = etp.renew_till.as_ref().map_or(etp.endtime.unix, |r| r.unix);
        let end = now.saturating_add(span).min(rt);
        let renew_till = if p.tgs_exchange.renewable_only_on_request {
            asked_renew_till(end)
        } else {
            etp.renew_till.as_ref().map(|r| r.unix)
        };
        (end, renew_till)
    } else {
        let end = till.min(now.saturating_add(lifetime)).min(etp.endtime.unix);
        (end, asked_renew_till(end))
    };
    // A ticket that has ended, within the clock skew, still buys tickets that end with it.
    let from_ended =
        p.tgs_exchange.issue_from_ended_ticket && !renew && endtime == etp.endtime.unix;
    if endtime <= now && !from_ended && !(p.tickets.past_endtime && !renew && till <= now) {
        return error(ctx, ectx, Outcome::NeverValid);
    }
    if opts.has(flags::DISABLE_TRANSITED_CHECK) && answers(ctx, ErrorCase::TgsTransitCheckDisabled)
    {
        return error_case(
            ctx,
            ectx,
            Outcome::Policy,
            ErrorCase::TgsTransitCheckDisabled,
        );
    }
    let rules = if is_tgt {
        p.tickets
            .tgs_tgt_flags
            .as_ref()
            .unwrap_or(&p.tickets.tgt_flags)
    } else {
        p.tickets
            .tgs_service_flags
            .as_ref()
            .unwrap_or(&p.tickets.service_flags)
    };
    // A renewal that copies the presented ticket takes nothing from the forwarded and proxy
    // options.
    let copies = renew && p.tgs_exchange.renew_copies_ticket;
    let forwarded = forwarded && !copies;
    let proxy = proxy && !copies;
    let mut fl = if renew {
        let kept = if p.tgs_exchange.renewable_only_on_request && renew_till.is_none() {
            etp.flags.value() & !bit(flags::RENEWABLE)
        } else {
            etp.flags.value()
        };
        p.tgs_exchange
            .renew_flags
            .iter()
            .fold(kept, |f, b| f | bit(*b))
    } else {
        ticket_flags(
            rules,
            opts,
            etp.flags.has(flags::PRE_AUTHENT),
            false,
            Some(etp.flags.value()),
            wants_renewable(p.tickets.renew_policy, opts, body.till.unix, endtime),
        )
    };
    if forwarded {
        fl |= bit(flags::FORWARDED);
    }
    if proxy {
        fl |= bit(flags::PROXY);
    }
    if !renew {
        for b in &p.tgs_exchange.copied_flags {
            fl |= etp.flags.value() & bit(*b);
        }
    }
    let renew_till = if fl & bit(flags::RENEWABLE) != 0 {
        renew_till
    } else {
        None
    };
    if renew_till.is_none() {
        fl &= !bit(flags::RENEWABLE);
    }
    let extra_auth_data = match &p.tgs_exchange.authorization_data {
        Some(rules) => match copied_auth_data(ctx, rules, body, &etp, &skey, subkey.as_ref()) {
            Ok(v) => v,
            Err(case) => {
                let outcome = if case == ErrorCase::TgsAuthDataRefused {
                    Outcome::Policy
                } else {
                    Outcome::TicketInvalid
                };
                return error_case(ctx, ectx, outcome, case);
            }
        },
        None => Vec::new(),
    };
    // encrypted-pa-data answering the request's own PA-DATA.
    let mut enc_pa_rep = None;
    let mut answered = Vec::new();
    let protected = req.padata_of(pa::PA_REQ_ENC_PA_REP).is_some();
    for h in &p.tgs_exchange.encrypted_pa_data_on_request {
        match h {
            PaHint::ReqEncPaRep { pa_type } if protected => {
                answered.push(PaData::new(*pa_type, Vec::new()));
                enc_pa_rep = ectx.raw_request.clone().map(|raw| (*pa_type, raw));
            }
            PaHint::PacOptions { pa_type, mask } => {
                let asked = req.padata_of(*pa_type);
                match asked.map(|d| pac_options_reply(ctx, &d.value, *mask)) {
                    Some(Ok(Some(v))) => answered.push(PaData::new(*pa_type, v)),
                    Some(Err(())) if answers(ctx, ErrorCase::TgsPacOptionsUndecodable) => {
                        return error_case(
                            ctx,
                            ectx,
                            Outcome::Malformed,
                            ErrorCase::TgsPacOptionsUndecodable,
                        );
                    }
                    _ => {}
                }
            }
            PaHint::Empty { pa_type } if protected => {
                answered.push(PaData::new(*pa_type, Vec::new()));
            }
            _ => {}
        }
    }
    let mut encrypted_pa_data = p
        .tgs_exchange
        .encrypted_pa_data
        .as_ref()
        .map(|h| build_hints(ctx, h, None, &body.etypes));
    if !answered.is_empty() {
        encrypted_pa_data
            .get_or_insert_with(Vec::new)
            .extend(answered);
    }
    let addresses = sent_addresses(p, body);
    let reply_caddr = if forwarded || proxy {
        addresses.clone()
    } else if p.tgs_exchange.reply_addresses_only_when_changed {
        None
    } else {
        etp.caddr.clone()
    };
    // The PAC of the new ticket is the presented one's, signed again for the new ticket.
    let tgs_pac = copy_pac(ctx, &etp, &t.sname, tgt_key, is_tgs_ticket);
    let session = Key::random(session_etype, ctx.env);
    let built = build_rep(
        ctx,
        Issue {
            rep_tag: app::TGS_REP,
            enc_part_tag: app::ENC_TGS_REP_PART,
            cname: etp.cname.clone(),
            crealm: etp.crealm.clone(),
            sname: ctx.rewritten(if copies { &t.sname } else { sname }),
            ticket_key,
            ticket_kvno: svc.kvno(ctx),
            session,
            reply_key,
            reply_usage,
            reply_kvno: p.encoding.tgs_rep_enc_part_kvno.then(|| {
                ctx.handler
                    .principals()
                    .ticket_granting()
                    .map_or(1, |t| t.kvno)
            }),
            flags: fl,
            authtime: etp.authtime.unix,
            starttime: (p.tickets.starttime
                || (p.tickets.starttime_if_later && now > etp.authtime.unix))
                .then_some(now),
            endtime,
            renew_till,
            caddr: if forwarded || proxy {
                addresses
            } else {
                etp.caddr.clone()
            },
            reply_caddr,
            extra_auth_data,
            nonce: body.nonce,
            padata: build_hints(ctx, &p.tgs_exchange.reply_padata, None, &body.etypes),
            encrypted_pa_data,
            key_expiration: None,
            pac: tgs_pac,
            enc_pa_rep,
            fast: ectx.fast.clone(),
        },
    );
    let (built, fingerprint) = match built {
        Ok(b) => b,
        Err(_) => return error(ctx, ectx, Outcome::EtypeUnsupported),
    };
    let kind = if referral.is_some() {
        IssuedKind::Referral
    } else if renew {
        IssuedKind::Renewed
    } else if forwarded || proxy {
        IssuedKind::Forwarded
    } else if is_tgt {
        IssuedKind::Tgt
    } else {
        IssuedKind::Service
    };
    let mut on_sent = vec![KdcEventKind::TicketIssued(TicketRecord {
        kind,
        client: format!("{}@{}", etp.cname.display(), etp.crealm.display()),
        service: sname.display(),
        ticket_etype: tk_etype.id(),
        session_etype: session_etype.id(),
        reply_etype: reply_key.etype().id(),
        endtime,
        fingerprint,
    })];
    if let ServiceKeys::Planted(s, _) = &svc
        && let Some(b) = &s.bait
    {
        on_sent.push(KdcEventKind::Honeytoken(HoneytokenRecord {
            token_id: b.honeytoken_id.clone(),
            principal: s.display(),
            usage: HoneytokenUsage::ServiceTicketIssued,
            etype: tk_etype.id(),
        }));
    }
    Answer::success(built, "tgs_rep", on_sent)
}

/// The presented TGT's PAC, when the new ticket is to carry one and the TGT's verifies.
fn copy_pac(
    ctx: &Ctx<'_>,
    presented: &EncTicketPart,
    presented_sname: &PrincipalName,
    presented_key: &Key,
    is_tgs_ticket: bool,
) -> Option<PacSource> {
    let cfg = ctx.persona.tickets.pac.as_ref()?;
    let wanted = if is_tgs_ticket {
        cfg.in_tgt
    } else {
        cfg.in_service_tickets
    };
    if !wanted {
        return None;
    }
    let mut dec = ctx.decoder();
    let entries = presented.authorization_data.as_deref()?;
    let pac = crate::pac::find_pac(&mut dec, entries)?;
    let kdc_key = pac_kdc_key(ctx)?;
    // A service ticket's PAC also signs the ticket, with a stand-in where the PAC is.
    let signed = signs_ticket(presented_sname).then(|| {
        let mut stand_in = presented.clone();
        for e in stand_in.authorization_data.iter_mut().flatten() {
            if crate::pac::find_pac(&mut ctx.decoder(), std::slice::from_ref(e)).is_some() {
                *e = crate::pac::pac_authorization_data(vec![0]);
            }
        }
        stand_in.encode()
    });
    match crate::pac::verify_pac(&pac, presented_key, kdc_key, signed.as_deref()) {
        Ok(true) => Some(PacSource::Copy(pac)),
        _ => {
            // Only a PAC planted verbatim by the persona can end up here.
            ctx.anomaly(
                AnomalyKind::Deviation,
                "presented PAC does not verify: not copied",
            );
            None
        }
    }
}

/// AP-OPTIONS bits (RFC 4120 §5.5.1).
const AP_USE_SESSION_KEY: u32 = 1;
const AP_MUTUAL_REQUIRED: u32 = 2;
/// Authorization data types (RFC 4120 §5.2.6).
const AD_IF_RELEVANT: i32 = 1;

/// The account of a service name, if the directory holds one.
pub(crate) fn service_of(ctx: &Ctx<'_>, name: &PrincipalName) -> Option<Arc<Principal>> {
    let p = ctx.persona;
    ctx.handler.principals().find(
        &name.parts(),
        Lookup::Service {
            by_account_name: p.names.service_by_account_name,
        },
        p.names.case_insensitive,
    )
}

/// Whether a presented ticket's server is one this realm would serve.
fn known_server(ctx: &Ctx<'_>, name: &PrincipalName) -> bool {
    service_of(ctx, name).is_some_and(|s| s.state != PrincipalState::Disabled)
}

/// The addresses of a request as a ticket carries them.
fn sent_addresses(p: &KdcPersona, body: &KdcReqBody) -> Option<Vec<HostAddress>> {
    body.addresses
        .clone()
        .filter(|a| !(p.encoding.omit_empty_addresses && a.is_empty()))
}

/// S4U2Self padata that does not decode, when the persona says how it answers that. MIT
/// reads PA-S4U-X509-USER first and PA-FOR-USER only without it.
fn s4u_fault(ctx: &Ctx<'_>, req: &KdcReq) -> Option<(Outcome, ErrorCase)> {
    let mut dec = ctx.decoder();
    let (case, decodes) = if let Some(d) = req.padata_of(pa::PA_FOR_X509_USER) {
        (
            ErrorCase::TgsX509UserUndecodable,
            pa::decodes_as_s4u_x509_user(&mut dec, &d.value),
        )
    } else {
        let d = req.padata_of(pa::PA_FOR_USER)?;
        (
            ErrorCase::TgsForUserUndecodable,
            PaForUser::decode(&mut dec, &d.value).is_ok(),
        )
    };
    (!decodes && answers(ctx, case)).then_some((Outcome::S4uRefused, case))
}

/// Whether the list is one NetBIOS address (RFC 4120 §7.5.3 type 20), which MIT reads as no
/// restriction.
fn is_lone_netbios(addresses: &[HostAddress]) -> bool {
    matches!(addresses, [only] if only.addr_type == 20)
}

/// Whether `source` is one of a ticket's addresses.
fn names_address(addresses: &[HostAddress], source: IpAddr) -> bool {
    let (kind, octets) = match source.to_canonical() {
        IpAddr::V4(a) => (2, a.octets().to_vec()),
        IpAddr::V6(a) => (24, a.octets().to_vec()),
    };
    addresses
        .iter()
        .any(|a| a.addr_type == kind && a.address == octets)
}

/// The PA-PAC-OPTIONS answering `asked` (MS-KILE §2.2.10): its flags within `mask`.
/// `Err`: what was asked does not decode.
fn pac_options_reply(ctx: &Ctx<'_>, asked: &[u8], mask: u32) -> Result<Option<Vec<u8>>, ()> {
    const AT: &str = "PA-PAC-OPTIONS";
    let mut dec = ctx.decoder();
    let seq = dec.single(asked, 0, AT).map_err(drop)?;
    let fields = dec.fields(&seq, 1, AT, &[0]).map_err(drop)?;
    let field = fields.req(0).map_err(drop)?;
    let flags = KerberosFlags::decode(&mut dec, &field, AT).map_err(drop)?;
    let kept = flags.value() & mask;
    Ok((kept != 0)
        .then(|| der::explicit_sequence(&[(0, Some(KerberosFlags::from_u32(kept).encode()))], &[])))
}

/// The authorization data a new ticket takes over: the request's (encrypted in the TGS
/// session key or the subkey) and then the presented ticket's.
fn copied_auth_data(
    ctx: &Ctx<'_>,
    rules: &TgsAuthData,
    body: &KdcReqBody,
    presented: &EncTicketPart,
    session: &Key,
    subkey: Option<&Key>,
) -> Result<Vec<AuthDataEntry>, ErrorCase> {
    const AT: &str = "AuthorizationData";
    let mut found = Vec::new();
    if let Some(enc) = &body.enc_authorization_data {
        let unreadable = ErrorCase::TgsAuthDataUndecryptable;
        // Key usage 4 with the session key; else usage 5 with the subkey.
        let plain = crypto::decrypt(session, 4, &enc.cipher)
            .or_else(|_| crypto::decrypt(subkey.unwrap_or(session), 5, &enc.cipher))
            .map_err(|_| unreadable)?;
        let mut dec = ctx.decoder();
        let seq = dec.single(&plain, 0, AT).map_err(|_| unreadable)?;
        found = decode_auth_data(&mut dec, &seq, 1).map_err(|_| unreadable)?;
    }
    found.extend(presented.authorization_data.iter().flatten().cloned());
    if found
        .iter()
        .any(|e| rules.refuse_types.contains(&e.ad_type))
    {
        return Err(ErrorCase::TgsAuthDataRefused);
    }
    found.retain(|e| !dropped(ctx, rules, e));
    Ok(found)
}

/// Whether an authorization data element is one the KDC does not take over.
fn dropped(ctx: &Ctx<'_>, rules: &TgsAuthData, e: &AuthDataEntry) -> bool {
    if e.ad_type != AD_IF_RELEVANT {
        return rules.drop_types.contains(&e.ad_type);
    }
    let mut dec = ctx.decoder();
    dec.single(&e.ad_data, 0, "AD-IF-RELEVANT")
        .and_then(|seq| decode_auth_data(&mut dec, &seq, 1))
        .is_ok_and(|inner| inner.iter().any(|i| rules.drop_types.contains(&i.ad_type)))
}

/// The referral ticket for a service of a trusted realm: its name (`krbtgt/<realm>`) and the
/// directory principal holding the trust's planted key.
fn referral_for(
    ctx: &Ctx<'_>,
    sname: &PrincipalName,
    canonicalize: bool,
) -> Option<(PrincipalName, Arc<Principal>)> {
    let p = ctx.persona;
    let referrals = &p.tgs_exchange.referrals;
    let parts = sname.parts();
    let realm = match is_krbtgt_for_us(p, sname) {
        // `krbtgt/<trusted realm>` asked for by name.
        Some(false) => {
            let wanted = parts.get(1)?;
            referrals
                .iter()
                .find(|r| r.realm.as_bytes() == *wanted)
                .map(|r| r.realm.as_str())?
        }
        Some(true) => return None,
        // A host of the trusted realm's DNS domain, when the client accepts another name.
        None => {
            if !canonicalize || parts.len() < 2 {
                return None;
            }
            let host = parts.get(1)?;
            let host = host.split(|b| *b == b':').next().unwrap_or_default();
            referrals
                .iter()
                .find(|r| in_domain(host, r.domain.as_bytes()))
                .map(|r| r.realm.as_str())?
        }
    };
    let trust = ctx.handler.principals().find(
        &[b"krbtgt", realm.as_bytes()],
        Lookup::Service {
            by_account_name: false,
        },
        p.names.case_insensitive,
    )?;
    if trust.state != PrincipalState::Active || trust.kind == PrincipalKind::TicketGranting {
        return None;
    }
    let tag = p.encoding.string_tag;
    let name = PrincipalName {
        name_type: p.names.krbtgt_name_type,
        components: vec![
            KString::with_tag(tag, b"krbtgt"),
            KString::with_tag(tag, realm.as_bytes()),
        ],
        extra: Vec::new(),
    };
    Some((name, trust))
}

/// Whether `host` is `domain` or a name below it (ASCII case ignored).
fn in_domain(host: &[u8], domain: &[u8]) -> bool {
    let Some(cut) = host.len().checked_sub(domain.len()) else {
        return false;
    };
    let (head, tail) = host.split_at(cut);
    tail.eq_ignore_ascii_case(domain) && (head.is_empty() || head.ends_with(b"."))
}

// ---------------------------------------------------------------------------------------------
// Password change
// ---------------------------------------------------------------------------------------------

/// `kadmin/changepw` as this decoy writes it.
fn changepw_name(p: &KdcPersona, name_type: i32) -> PrincipalName {
    let tag = p.encoding.string_tag;
    PrincipalName {
        name_type,
        components: vec![
            KString::with_tag(tag, b"kadmin"),
            KString::with_tag(tag, b"changepw"),
        ],
        extra: Vec::new(),
    }
}

/// The answer of the password-change port to a transport-level condition.
pub(crate) fn kpasswd_transport_error(ctx: &Ctx<'_>, outcome: Outcome) -> Answer {
    let ectx = ErrCtx {
        sname: ctx
            .persona
            .kpasswd
            .sname_type
            .map(|t| changepw_name(ctx.persona, t)),
        ..ErrCtx::default()
    };
    let ans = error(ctx, &ectx, outcome);
    finish(ctx, &ectx, ans, None)
}

/// Processes one password-change message. Password changes are never performed: every
/// request gets the persona's failure result.
pub(crate) fn process_kpasswd(ctx: &Ctx<'_>, raw: &[u8], max_reply: Option<usize>) -> Answer {
    let p = ctx.persona;
    let k = &p.kpasswd;
    let ectx = ErrCtx {
        sname: Some(changepw_name(p, k.sname_type.unwrap_or(2))),
        ..ErrCtx::default()
    };
    let mut record = KpasswdRecord {
        version: None,
        ap_req_len: 0,
        body_len: 0,
        ticket_service: None,
        verified: false,
        result_code: k.malformed.code,
        client: None,
        target: None,
        password_captured: false,
        answered_with_priv: false,
        issued: None,
    };
    let mut priv_reply: Option<KpasswdSession> = None;
    let mut request = request_record(ctx, raw, RequestKind::Kpasswd, None, Vec::new(), None);
    if !p.served.kpasswd {
        ctx.emit(KdcEventKind::Request(Box::new(request)));
        let ans = error(ctx, &ectx, Outcome::ServiceNotServed);
        return finish(ctx, &ectx, ans, max_reply);
    }
    let mut result = &k.malformed;
    // The request could not be read at all (`kpasswd.malformed_action` applies).
    let mut unread = true;
    match crate::msg::kpasswd::parse(raw) {
        Err(e) => {
            request.decode_error = Some(e.clone());
            ctx.anomaly(AnomalyKind::KpasswdFraming, e.to_string());
        }
        Ok(frame) => {
            record.version = Some(frame.version);
            record.ap_req_len = frame.ap_req.len();
            record.body_len = frame.body.len();
            if frame.length_mismatch {
                ctx.anomaly(
                    AnomalyKind::KpasswdFraming,
                    format!("declared {} received {}", frame.declared_length, raw.len()),
                );
            }
            let version_served = k
                .accepted_versions
                .as_ref()
                .is_none_or(|v| v.contains(&frame.version));
            if !version_served {
                ctx.anomaly(
                    AnomalyKind::KpasswdFraming,
                    format!("version {:#06x}", frame.version),
                );
            }
            let rules = k.change.as_ref().and_then(|c| c.rules.as_ref());
            // Some servers give up on a request without a KRB-PRIV before reading the AP-REQ.
            let readable = version_served
                && !(k.strict_length && frame.length_mismatch)
                && !(frame.body.is_empty() && rules.is_some_and(|r| r.empty_priv_unread));
            let mut dec = ctx.decoder();
            let ap = ApReq::decode_bytes(&mut dec, &frame.ap_req, 0);
            // A request that is not served is still looked at for the record.
            match ap {
                Err(e) => {
                    request.decode_error = Some(e.clone());
                    ctx.anomaly(AnomalyKind::Malformed, format!("kpasswd AP-REQ: {e}"));
                    // Some servers read the frame and the KRB-PRIV length, and report an
                    // AP-REQ they cannot read as a failed authentication.
                    if readable && k.unreadable_ap_req_is_auth_error && !frame.body.is_empty() {
                        unread = false;
                        result = &k.auth_error;
                    }
                }
                Ok(ap) if readable => {
                    unread = false;
                    let t = &ap.ticket;
                    record.ticket_service =
                        Some(format!("{}@{}", t.sname.display(), t.realm.display()));
                    record.issued = ctx
                        .handler
                        .state()
                        .find_ticket(&ticket_fingerprint(&t.enc_part.cipher));
                    // Only tickets this decoy could have issued can verify: its own keys.
                    let etp = decrypt_ticket(ctx, &ap);
                    record.verified = etp.is_some();
                    record.client = etp
                        .as_ref()
                        .map(|e| format!("{}@{}", e.cname.display(), e.crealm.display()));
                    // A real server takes a ticket for `kadmin/changepw` only (RFC 3244 §2), not
                    // even the ticket-granting ticket.
                    let changepw = is_changepw(&t.sname);
                    if !changepw {
                        ctx.anomaly(
                            AnomalyKind::Deviation,
                            format!("kpasswd AP-REQ with a ticket for {}", t.sname.display()),
                        );
                    }
                    if !record.verified || !changepw {
                        ctx.signal(SignalKind::TicketRejected, &t.sname.display());
                    }
                    result = &k.auth_error;
                    if let (Some(change), Some(etp)) = (&k.change, etp.filter(|_| changepw)) {
                        let (now, _) = ctx.now();
                        let skew = i64::from(p.clock_skew_secs);
                        if etp.endtime.unix < now.saturating_sub(skew) {
                            ctx.anomaly(AnomalyKind::ClockSkew, "kpasswd ticket expired");
                        } else if not_yet_valid(&etp, now, skew) {
                            ctx.anomaly(AnomalyKind::Deviation, "kpasswd ticket not yet valid");
                        } else {
                            match kpasswd_session(ctx, &ap, &etp) {
                                Err(e) => {
                                    ctx.anomaly(
                                        AnomalyKind::Malformed,
                                        format!("kpasswd request: {e}"),
                                    );
                                    result = &change.undecryptable;
                                }
                                Ok(session) => {
                                    // An authenticator outside the skew fails authentication:
                                    // the KRB-PRIV is still read for the record, never answered.
                                    let skewed = ctx.skewed(session.ctime.unix, now);
                                    if skewed {
                                        ctx.anomaly(
                                            AnomalyKind::ClockSkew,
                                            "kpasswd authenticator outside the skew",
                                        );
                                    }
                                    match kpasswd_change(ctx, &frame, &session, &etp) {
                                        Ok(ch) => {
                                            record.target.clone_from(&ch.target);
                                            record.password_captured = true;
                                            capture_new_password(ctx, &ch, &session, &etp);
                                            if !skewed {
                                                result = judge(ctx, change, &ch, &etp);
                                                if change.reply
                                                    == crate::persona::KpasswdReplyForm::Priv
                                                {
                                                    priv_reply = Some(session);
                                                }
                                            }
                                        }
                                        Err(_) if skewed => {}
                                        Err(e) => {
                                            ctx.anomaly(
                                                AnomalyKind::Malformed,
                                                format!("kpasswd request: {e}"),
                                            );
                                            // With rules, the client still gets its answer
                                            // inside a KRB-PRIV.
                                            match &change.rules {
                                                Some(r) => {
                                                    result = match e {
                                                        ChangeFailure::Priv(_) => &r.bad_priv,
                                                        ChangeFailure::Data(_) => &r.bad_data,
                                                    };
                                                    priv_reply = Some(session);
                                                }
                                                None => result = &change.undecryptable,
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(ap) => {
                    record.ticket_service = Some(format!(
                        "{}@{}",
                        ap.ticket.sname.display(),
                        ap.ticket.realm.display()
                    ));
                }
            }
        }
    }
    ctx.emit(KdcEventKind::Request(Box::new(request)));
    record.result_code = result.code;
    if unread && k.malformed_action != ErrorAction::Reply {
        ctx.emit(KdcEventKind::Kpasswd(record));
        return Answer {
            bytes: None,
            outcome: None,
            action: k.malformed_action,
            message: "kpasswd_reply",
            error_code: None,
            delay_ms: 0,
            too_big: false,
            dropped: false,
            issued: false,
            on_sent: Vec::new(),
        };
    }
    let priv_bytes = priv_reply
        .as_ref()
        .and_then(|session| kpasswd_priv_reply(ctx, session, result, k.reply_version));
    record.answered_with_priv = priv_bytes.is_some();
    ctx.emit(KdcEventKind::Kpasswd(record));
    if let Some(bytes) = priv_bytes {
        let mut ans = Answer {
            bytes: Some(bytes),
            outcome: None,
            action: ErrorAction::Reply,
            message: "kpasswd_reply",
            error_code: None,
            delay_ms: 0,
            too_big: false,
            dropped: false,
            issued: false,
            on_sent: Vec::new(),
        };
        if let (Some(max), Some(b)) = (max_reply, &ans.bytes)
            && b.len() > max
        {
            ans.bytes = None;
            ans.dropped = true;
        }
        ans.delay_ms = if ans.bytes.is_some() {
            ctx.draw_delay(&p.pacing.success)
        } else {
            0
        };
        return ans;
    }
    let (now, micros, susec) = ctx.error_stamp(k.susec.unwrap_or(p.encoding.susec));
    let err = KrbError {
        pvno: 5,
        msg_type: i64::from(app::KRB_ERROR),
        ctime: None,
        cusec: None,
        stime: KerberosTime::format(now, micros, p.encoding.time_precision),
        susec,
        error_code: k.error_code,
        crealm: None,
        cname: None,
        realm: ctx.realm(),
        sname: ectx
            .sname
            .as_ref()
            .map_or_else(|| ctx.krbtgt(), |n| ctx.rewritten(n)),
        e_text: k.error_text.as_ref().map(|t| ctx.kstr(t.as_bytes())),
        e_data: Some(crate::msg::kpasswd::result_data(
            result.code,
            result.text.as_bytes(),
        )),
        extra: Vec::new(),
    }
    .encode();
    let bytes = match k.error_framing {
        crate::persona::KpasswdErrorFraming::Bare => Some(err),
        crate::persona::KpasswdErrorFraming::Framed => {
            crate::msg::kpasswd::frame_reply(k.reply_version, &[], &err)
        }
    };
    let mut ans = Answer {
        bytes,
        outcome: None,
        action: ErrorAction::Reply,
        message: "kpasswd_reply",
        error_code: Some(k.error_code),
        delay_ms: 0,
        too_big: false,
        dropped: false,
        issued: false,
        on_sent: Vec::new(),
    };
    if let (Some(max), Some(b)) = (max_reply, &ans.bytes)
        && b.len() > max
    {
        ans.bytes = None;
        ans.dropped = true;
    }
    ans.delay_ms = if ans.bytes.is_some() {
        ctx.draw_delay(&p.pacing.error)
    } else {
        0
    };
    ans
}

/// What a verified authenticator gives the rest of a password-change request.
struct KpasswdSession {
    /// The ticket's session key (AP-REP) and the KRB-PRIV key (subkey or session key).
    session: Key,
    priv_key: Key,
    ctime: KerberosTime,
    cusec: u32,
    seq_number: Option<u32>,
    subkey: Option<EncryptionKey>,
}

/// A decrypted password-change request.
struct ChangeRequest {
    /// The new password, as sent.
    new_password: Vec<u8>,
    /// Set-password target (`name@realm`).
    target: Option<String>,
    target_name: Option<PrincipalName>,
    target_realm: Option<KString>,
}

/// Where the KRB-PRIV of an authenticated request fails.
enum ChangeFailure {
    /// The KRB-PRIV itself.
    Priv(String),
    /// What it carries.
    Data(String),
}

impl std::fmt::Display for ChangeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Priv(e) | Self::Data(e) => f.write_str(e),
        }
    }
}

/// The result of a request that was read: no password is ever changed, but a server with
/// `rules` says why it would not change this one.
fn judge<'a>(
    ctx: &Ctx<'_>,
    change: &'a crate::persona::KpasswdChange,
    ch: &ChangeRequest,
    etp: &EncTicketPart,
) -> &'a KpasswdResult {
    let Some(rules) = &change.rules else {
        return &change.result;
    };
    let other = match (&ch.target_name, &ch.target_realm) {
        (Some(name), Some(realm)) => {
            !same_name(ctx.persona, &name.parts(), &etp.cname.parts())
                || realm.bytes != etp.crealm.bytes
        }
        _ => false,
    };
    if other {
        &rules.not_self
    } else if ch.new_password.is_empty() {
        &rules.empty_password
    } else {
        &change.result
    }
}

/// The ticket of an AP-REQ, decrypted with the decoy's ticket-granting key or with the
/// planted key of its service. What it may be used for is up to the caller.
fn decrypt_ticket(ctx: &Ctx<'_>, ap: &ApReq) -> Option<EncTicketPart> {
    let t = &ap.ticket;
    let e = Etype::from_id(t.enc_part.etype)?;
    let p = ctx.persona;
    let mut plain = ctx
        .handler
        .state()
        .secrets()
        .tgt_key(e)
        .and_then(|k| crypto::decrypt(k, 2, &t.enc_part.cipher).ok());
    if plain.is_none() {
        let svc = ctx.handler.principals().find(
            &t.sname.parts(),
            Lookup::Service {
                by_account_name: p.names.service_by_account_name,
            },
            p.names.case_insensitive,
        );
        if let Some(svc) = svc
            && let Some(keys) = principal_keys(ctx, &svc)
            && let Some(k) = keys.get(e)
        {
            plain = crypto::decrypt(k, 2, &t.enc_part.cipher).ok();
        }
    }
    let plain = plain?;
    let mut dec = ctx.decoder();
    EncTicketPart::decode(&mut dec, &plain).ok()
}

/// Decrypts and checks the authenticator of a password-change request (RFC 3244).
fn kpasswd_session(
    ctx: &Ctx<'_>,
    ap: &ApReq,
    etp: &EncTicketPart,
) -> Result<KpasswdSession, String> {
    let session = etp.key.to_key().ok_or("unusable session key")?;
    let apt = crypto::decrypt(&session, 11, &ap.authenticator.cipher)
        .map_err(|e| format!("authenticator: {e}"))?;
    let mut dec = ctx.decoder();
    let auth = Authenticator::decode(&mut dec, &apt).map_err(|e| format!("authenticator: {e}"))?;
    if auth.cname.parts() != etp.cname.parts() || auth.crealm.bytes != etp.crealm.bytes {
        return Err("authenticator client differs from the ticket".to_owned());
    }
    let priv_key = auth
        .subkey
        .as_ref()
        .and_then(EncryptionKey::to_key)
        .unwrap_or_else(|| session.clone());
    Ok(KpasswdSession {
        session,
        priv_key,
        ctime: auth.ctime,
        cusec: auth.cusec,
        seq_number: auth.seq_number,
        subkey: auth.subkey,
    })
}

/// Decrypts the KRB-PRIV of a password-change request and reads what it carries.
fn kpasswd_change(
    ctx: &Ctx<'_>,
    frame: &crate::msg::kpasswd::KpasswdFrame,
    session: &KpasswdSession,
    etp: &EncTicketPart,
) -> Result<ChangeRequest, ChangeFailure> {
    let rules: Option<&KpasswdRules> = ctx
        .persona
        .kpasswd
        .change
        .as_ref()
        .and_then(|c| c.rules.as_ref());
    let bad_priv = |e: String| ChangeFailure::Priv(format!("KRB-PRIV: {e}"));
    let mut dec = ctx.decoder();
    let kp = crate::msg::KrbPriv::decode_bytes(&mut dec, &frame.body)
        .map_err(|e| bad_priv(e.to_string()))?;
    let pt = crypto::decrypt(&session.priv_key, 13, &kp.enc_part.cipher)
        .map_err(|e| bad_priv(e.to_string()))?;
    let part =
        crate::msg::EncKrbPrivPart::decode(&mut dec, &pt).map_err(|e| bad_priv(e.to_string()))?;
    if rules.is_some_and(|r| r.require_s_address) && part.s_address.is_none() {
        return Err(bad_priv("no s-address".to_owned()));
    }
    if rules.is_some_and(|r| r.check_sequence)
        && part.seq_number.unwrap_or(0) != session.seq_number.unwrap_or(0)
    {
        return Err(bad_priv("sequence number".to_owned()));
    }
    let (new_password, target_name, target_realm) = if frame.version == 0xFF80 {
        // ChangePasswdData ::= SEQUENCE { newpasswd [0] OCTET STRING,
        //   targname [1] PrincipalName OPTIONAL, targrealm [2] Realm OPTIONAL }
        const AT: &str = "ChangePasswdData";
        let bad = |e: DecodeError| ChangeFailure::Data(format!("{AT}: {e}"));
        let tlv = dec.single(&part.user_data, 0, AT).map_err(bad)?;
        let f = dec.fields(&tlv, 1, AT, &[0, 1, 2]).map_err(bad)?;
        let pw = f.req(0).and_then(|t| dec.octets(&t, AT)).map_err(bad)?;
        let name = f
            .get(1)
            .map(|t| PrincipalName::decode(&mut dec, &t, 2))
            .transpose()
            .map_err(bad)?;
        let realm = f
            .get(2)
            .map(|t| KString::decode(&mut dec, &t, AT))
            .transpose()
            .map_err(bad)?;
        if rules.is_some_and(|r| r.target_required) && (name.is_none() || realm.is_none()) {
            return Err(ChangeFailure::Data(format!("{AT}: no target")));
        }
        (pw, name, realm)
    } else {
        (part.user_data, None, None)
    };
    let target = target_name.as_ref().map(|n| {
        format!(
            "{}@{}",
            n.display(),
            target_realm
                .as_ref()
                .map_or_else(|| etp.crealm.display(), KString::display)
        )
    });
    Ok(ChangeRequest {
        new_password,
        target,
        target_name,
        target_realm,
    })
}

/// Reports the new password of a password-change request.
fn capture_new_password(
    ctx: &Ctx<'_>,
    ch: &ChangeRequest,
    session: &KpasswdSession,
    etp: &EncTicketPart,
) {
    let secret = match String::from_utf8(ch.new_password.clone()) {
        Ok(password) => CapturedSecret::Plaintext { password },
        Err(e) => CapturedSecret::PlaintextBytes {
            password: e.into_bytes(),
        },
    };
    let username = ch
        .target_name
        .as_ref()
        .map_or_else(|| etp.cname.display(), PrincipalName::display);
    let domain = ch
        .target_realm
        .as_ref()
        .map_or_else(|| etp.crealm.display(), KString::display);
    let principal = ctx.handler.principals().find(
        &etp.cname.parts(),
        Lookup::Client,
        ctx.persona.names.case_insensitive,
    );
    ctx.capture(CredentialRecord {
        credential: CapturedCredential {
            mechanism: "kpasswd-new-password".to_owned(),
            username: Some(username),
            domain: Some(domain),
            workstation: None,
            secret,
        },
        verdict: CredentialVerdict::PasswordChange,
        principal_known: principal.is_some(),
        honeytoken_id: principal
            .as_ref()
            .and_then(|p| p.bait.as_ref())
            .map(|b| b.honeytoken_id.clone()),
        etype: Some(session.priv_key.etype().id()),
    });
}

/// AP-REP and KRB-PRIV carrying `result`, framed as a password-change reply.
fn kpasswd_priv_reply(
    ctx: &Ctx<'_>,
    ch: &KpasswdSession,
    result: &KpasswdResult,
    version: u16,
) -> Option<Vec<u8>> {
    let p = ctx.persona;
    let change = p.kpasswd.change.as_ref()?;
    let seq = ctx.random_u32();
    let enc_rep = crate::msg::EncApRepPart {
        ctime: ch.ctime.clone(),
        cusec: ch.cusec,
        subkey: ch.subkey.clone().filter(|_| change.echo_subkey),
        seq_number: (change.always_seq_number || ch.seq_number.is_some()).then_some(seq),
    };
    let rep_cipher = crypto::encrypt_with_env(&ch.session, 12, &enc_rep.encode(), ctx.env).ok()?;
    let ap_rep = crate::msg::ApRep {
        pvno: 5,
        msg_type: i64::from(app::AP_REP),
        enc_part: EncryptedData {
            etype: ch.session.etype().id(),
            kvno: None,
            cipher: rep_cipher,
            extra: Vec::new(),
        },
    }
    .encode();
    let (now, micros) = ctx.now();
    let s_address = change.s_address.then(|| match ctx.conn.local.ip() {
        IpAddr::V4(a) => HostAddress {
            addr_type: 2,
            address: a.octets().to_vec(),
            extra: Vec::new(),
        },
        IpAddr::V6(a) => HostAddress {
            addr_type: 24,
            address: a.octets().to_vec(),
            extra: Vec::new(),
        },
    });
    let part = crate::msg::EncKrbPrivPart {
        user_data: crate::msg::kpasswd::result_data(result.code, result.text.as_bytes()),
        timestamp: (!change.no_priv_timestamp).then(|| ctx.time(now)),
        usec: (!change.no_priv_timestamp).then_some(micros),
        seq_number: (change.always_seq_number || ch.seq_number.is_some()).then_some(seq),
        s_address,
        r_address: None,
    };
    let priv_cipher = crypto::encrypt_with_env(&ch.priv_key, 13, &part.encode(), ctx.env).ok()?;
    let krb_priv = crate::msg::KrbPriv {
        pvno: 5,
        msg_type: i64::from(app::KRB_PRIV),
        enc_part: EncryptedData {
            etype: ch.priv_key.etype().id(),
            kvno: None,
            cipher: priv_cipher,
            extra: Vec::new(),
        },
        extra: Vec::new(),
    }
    .encode();
    crate::msg::kpasswd::frame_reply(version, &ap_rep, &krb_priv)
}

/// Records the certificates of a PKINIT request as credentials (never verified or accepted).
fn capture_pkinit(
    ctx: &Ctx<'_>,
    req: &KdcReq,
    username: &str,
    realm: &str,
    workstation: Option<String>,
    principal: Option<&Principal>,
) {
    let Some(pk) = req
        .padata_of(pa::PA_PK_AS_REQ)
        .or_else(|| req.padata_of(pa::PA_PK_AS_REQ_OLD))
    else {
        return;
    };
    let mut dec = ctx.decoder();
    let summary = match crate::msg::fast::decode_pk_as_req(&mut dec, &pk.value) {
        Ok(s) => s,
        Err(e) => {
            ctx.anomaly(AnomalyKind::PreauthUndecodable, format!("PKINIT: {e}"));
            return;
        }
    };
    for cert in summary.certificates {
        // Who the certificate claims to be: a subject or UPN other than the client name is
        // the sign of a certificate obtained for someone else.
        ctx.emit(KdcEventKind::Extension(ExtensionRecord {
            kind: "pkinit",
            detail: format!(
                "subject={:?} issuer={:?} serial={} upns={:?} emails={:?}",
                cert.subject, cert.issuer, cert.serial, cert.upns, cert.emails
            ),
            honoured: false,
        }));
        ctx.capture(CredentialRecord {
            credential: CapturedCredential {
                mechanism: "kerberos-pkinit".to_owned(),
                username: Some(username.to_owned()),
                domain: Some(realm.to_owned()),
                workstation: workstation.clone(),
                secret: CapturedSecret::PublicKey {
                    algorithm: format!("x509:{}", cert.key_algorithm),
                    fingerprint_sha256: cert.sha256.clone(),
                    blob: cert.der,
                },
            },
            verdict: CredentialVerdict::CertificateOffered,
            principal_known: principal.is_some(),
            honeytoken_id: principal
                .and_then(|p| p.bait.as_ref())
                .map(|b| b.honeytoken_id.clone()),
            etype: None,
        });
    }
}

/// Reports the armor ticket of a FAST request as a presented ticket, verified against the
/// decoy's own keys.
pub(crate) fn capture_fast_armor(ctx: &Ctx<'_>, req: &KdcReq) {
    let Some(fx) = req.padata_of(pa::PA_FX_FAST) else {
        return;
    };
    let mut dec = ctx.decoder();
    let Ok(fast) = crate::msg::fast::decode_fast_request(&mut dec, &fx.value) else {
        return;
    };
    let Some(ap) = fast.armor_ap_req(&mut dec) else {
        return;
    };
    let t = &ap.ticket;
    let etp = Etype::from_id(t.enc_part.etype)
        .and_then(|e| ctx.handler.state().secrets().tgt_key(e))
        .and_then(|k| crypto::decrypt(k, 2, &t.enc_part.cipher).ok())
        .and_then(|pt| {
            let mut d2 = ctx.decoder();
            EncTicketPart::decode(&mut d2, &pt).ok()
        });
    ctx.emit(KdcEventKind::TicketPresented(PresentedRecord {
        verified: etp.is_some(),
        rejection: if etp.is_some() {
            None
        } else {
            Some(TicketRejection::ForeignOrForged)
        },
        realm: t.realm.display(),
        sname: t.sname.display(),
        etype: t.enc_part.etype,
        kvno: t.enc_part.kvno,
        client: etp
            .as_ref()
            .map(|e| format!("{}@{}", e.cname.display(), e.crealm.display())),
        issued: ctx
            .handler
            .state()
            .find_ticket(&ticket_fingerprint(&t.enc_part.cipher)),
    }));
    if etp.is_none() {
        ctx.signal(SignalKind::TicketRejected, &t.sname.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_keys_are_made_once_however_long_the_clients_list() {
        let password = PlantedPassword::new("unit-test".to_owned());
        let types = [Etype::Aes256Sha1, Etype::Aes128Sha1, Etype::Rc4Hmac];
        let keys = PlantedKeys::derive(&password, b"salt", &types, Some(1))
            .unwrap_or_else(|e| panic!("{e}"));
        let armor = keys.get(Etype::Aes256Sha1).unwrap_or_else(|| panic!("key"));
        // RC4 first, then types the account has no key for, then one it has, all repeated.
        let mut listed = vec![23; 10_000];
        listed.extend([99, 20].repeat(5_000));
        listed.extend([17; 10_000]);
        let made = challenge_keys(armor, &keys, &listed);
        let long_term: Vec<Etype> = made.iter().map(|(_, k)| k.etype()).collect();
        assert_eq!(
            long_term,
            [Etype::Rc4Hmac, Etype::Aes128Sha1, Etype::Aes256Sha1],
            "one for each key, in the client's order and then the account's"
        );
    }
}
