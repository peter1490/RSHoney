//! Engine events to `rsh_core` events.
//!
//! | Engine event | Events |
//! |---|---|
//! | `PreLogin` | `rshoney.db` `PreLogin`: client version, encryption, instance, thread id, MARS, options in order (fingerprint material) |
//! | `EncryptionNegotiated` | `rshoney.db` `Encryption`: client value, answer, mode |
//! | `Login` | `rshoney.db` `Login7`: host name, application, library, client version and pid, language, database, flags, features; the record with passwords zeroed is stored |
//! | `Credential` | `rshoney.credential` (an account's own password is redacted) |
//! | `SspiLeg`, `FedAuth` | `rshoney.db` `SSPI` / `FedAuth` |
//! | `LoginResult` | `rshoney.db` `LoginResult` |
//! | `Batch`, `Rpc` (every request) | `rshoney.db` (transaction) `SQLBatch` / `RPC`: text (passwords redacted), facts, answer |
//! | a password written by a request | `rshoney.credential` `tds_statement`; it is cut from every other text of the request |
//! | facts of host categories | the statement stored; `rshoney.command` (interface `sql`, never run) and `rshoney.anomaly` `host_statement` |
//! | `outbound_connection` facts | `rshoney.anomaly` `outbound_target` and `rshoney.outbound` (denied) per target |
//! | `Miss`, `Attention`, `TransactionManager` | `rshoney.db` |
//! | `Anomaly`, `Tls` failures | `rshoney.anomaly` |

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use rsh_core::event::{CommandDetail, CommandExecution, DatabaseDetail, Event, Payload, Process};
use rsh_proto_tds::codec::login7::{Feature, feature};
use rsh_proto_tds::codec::ucs2;
use rsh_proto_tds::{
    AnswerInfo, BulkLoad, CallSummary, Fact, MissRequest, ResponseSource, TdsEvent, TdsEventKind,
    TlsOutcome, TokenSpec,
};
use serde_json::{Value, json};

use super::dbcommon::{
    CredentialGuard, EventPump, FileInfo, REDACTED, StoredObject, anomaly_event, body_meta, capped,
    file_event, label, outbound_event,
};
use super::descriptor::HOST_CATEGORIES;
use crate::events::{Basis, annotate_response};
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::redact::{
    Reported, SQL_TOKENS, Written, cut_bytes, declared, mark_left_in, password_argument, trim_cut,
};
use rsh_proto_mysql::secrets::Reports as _;

/// Protocol name in anomaly events.
pub const PROTOCOL: &str = "tds";
/// `rshoney.db` system.
pub const SYSTEM: &str = "mssql";
/// Most column names of a bulk load copied into its file event.
const MAX_BULK_COLUMNS: usize = 256;
/// Most requests remembered between the responder and the engine's request event.
const MAX_STASHED: usize = 64;
/// Most candidate words checked for a password in one text.
const MAX_CANDIDATES: usize = 512;
/// Most outbound targets reported for one request.
const MAX_TARGETS: usize = 16;
/// Most passwords of one request reported as credentials.
const MAX_WRITTEN_CREDENTIALS: usize = 256;
/// Longest account name kept in such a credential.
const MAX_WRITTEN_BYTES: usize = 1024;
/// Longest written password kept in such a credential. A longer one is reported cut, and so
/// is not cut out of the other events.
const MAX_PASSWORD_BYTES: usize = 8 * 1024;

// ---------------------------------------------------------------------------------------------
// Request texts
// ---------------------------------------------------------------------------------------------

/// Full texts of the requests the responder saw, waiting for the engine's `Batch` or `Rpc`
/// event (whose text is capped by the persona). Bounded in entries and bytes.
#[derive(Clone, Debug, Default)]
pub struct Stash {
    inner: Arc<Mutex<Vec<String>>>,
}

impl Stash {
    /// Remembers one request text, cut at `max` bytes.
    pub fn push(&self, text: &str, max: usize) {
        let mut g = self.inner.lock();
        if g.len() < MAX_STASHED {
            g.push(crate::shared::redact::cut_bytes(text, max));
        }
    }

    /// Takes everything remembered.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.inner.lock())
    }
}

/// The first error of a token stream: (number, message template).
pub fn first_error(specs: &[TokenSpec]) -> Option<(String, String)> {
    specs.iter().find_map(|s| match s {
        TokenSpec::Error(m) => Some((
            m.number.to_string(),
            serde_json::to_value(&m.message)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
        )),
        _ => None,
    })
}

// ---------------------------------------------------------------------------------------------
// Password redaction
// ---------------------------------------------------------------------------------------------

/// Candidate secrets of a text: quoted literals and words (with and without surrounding
/// punctuation), deduplicated, at most [`MAX_CANDIDATES`].
fn candidates(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |s: &str, out: &mut Vec<String>| {
        if !s.is_empty() && out.len() < MAX_CANDIDATES && !out.iter().any(|c| c == s) {
            out.push(s.to_owned());
        }
    };
    // Quoted literals ('…' and "…" with doubled-quote escapes, […]).
    for (open, close) in [('\'', '\''), ('"', '"'), ('[', ']')] {
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c != open {
                continue;
            }
            let mut raw = String::new();
            let mut value = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == close {
                    if open == close && chars.peek() == Some(&close) {
                        chars.next();
                        raw.push(c);
                        raw.push(c);
                        value.push(c);
                        continue;
                    }
                    closed = true;
                    break;
                }
                raw.push(c);
                value.push(c);
            }
            if !closed {
                break;
            }
            push(&value, &mut out);
            push(&raw, &mut out);
            if out.len() >= MAX_CANDIDATES {
                return out;
            }
        }
    }
    for word in text.split_whitespace() {
        push(word, &mut out);
        let trimmed = word
            .trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | ';' | '(' | ')' | '[' | ']'));
        push(trimmed, &mut out);
        if let Some(t) = word.strip_prefix("N'") {
            push(t.trim_end_matches(['\'', ',', ';', ')']), &mut out);
        }
        if let Some((_, v)) = trimmed.split_once('=') {
            push(v.trim_matches(['\'', '"']), &mut out);
        }
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

/// `text` with every candidate (quoted literal or word) that holds an account's password
/// replaced by [`REDACTED`], then any password left elsewhere (as a substring); true when
/// something was replaced.
pub fn redact_text(guard: &CredentialGuard, text: &str) -> (String, bool) {
    let mut out = text.to_owned();
    let mut hit = false;
    for c in candidates(text) {
        if guard.reveals_text(&c) && out.contains(c.as_str()) {
            out = out.replace(&c, REDACTED);
            hit = true;
        }
    }
    match guard.auth().redact(&out) {
        Some(shown) => (shown, true),
        None => (out, hit),
    }
}

/// A text the engine took from a request (a command line, an indicator), without the
/// passwords the request writes and reports, or the decoy holds.
fn taken(guard: &CredentialGuard, written: &Written, reported: &Reported, text: &str) -> String {
    redact_text(guard, &written.value(text, reported)).0
}

/// Which argument of `call` gives each variable its value: the one passed by that name, or
/// the one at the place the call's declaration (`@a int, @p nvarchar(20)`) gives it. Names
/// are in lower case. Read once, however many variables are looked up.
fn argument_places(call: &CallSummary) -> HashMap<String, usize> {
    let mut places = HashMap::new();
    for (i, p) in call.params.iter().enumerate() {
        if !p.name.is_empty() {
            places.entry(p.name.to_ascii_lowercase()).or_insert(i);
        }
    }
    // The values follow the declaration, or the statement after it (`sp_prepexec`).
    let after = if call.proc.to_ascii_lowercase().ends_with("sp_prepexec") {
        2
    } else {
        1
    };
    for (i, p) in call.params.iter().enumerate() {
        for (at, name) in p.value.iter().flat_map(|v| declared(v)).enumerate() {
            let place = i.saturating_add(at).saturating_add(after);
            if call.params.get(place).is_some_and(|p| p.name.is_empty()) {
                places.entry(name.to_ascii_lowercase()).or_insert(place);
            }
        }
    }
    places
}

/// The passwords the procedure calls of one request write (in the statements they carry and in
/// the arguments that are passwords by their place), and which arguments, as (call,
/// argument), were read as one. `texts` are the calls as the responder saw them, uncut.
fn written_by_calls(texts: &[String], calls: &[CallSummary]) -> (Written, HashSet<(usize, usize)>) {
    let mut written = Written::in_transact_sql(texts.join(";\n").as_bytes(), SQL_TOKENS);
    let mut read = HashSet::new();
    // For a variable written outside its call: the first call that gives it a value.
    let mut anywhere = HashMap::new();
    for (k, c) in calls.iter().enumerate() {
        let own = argument_places(c);
        for (i, p) in c.params.iter().enumerate() {
            let Some(v) = &p.value else { continue };
            if password_argument(&c.proc, &p.name, i) {
                written.add(v);
                read.insert((k, i));
            } else {
                for name in written.also_in(v.as_bytes()) {
                    if let Some(at) = own.get(&name.to_ascii_lowercase()) {
                        read.insert((k, *at));
                    }
                }
            }
        }
        for (name, i) in own {
            anywhere.entry(name).or_insert((k, i));
        }
    }
    written.resolve_variables(|name| {
        let (k, i) = *anywhere.get(&name.to_ascii_lowercase())?;
        read.insert((k, i));
        calls.get(k)?.params.get(i)?.value.clone()
    });
    written.forget_variable_names(|name| anywhere.contains_key(name));
    (written, read)
}

// ---------------------------------------------------------------------------------------------
// Outbound targets
// ---------------------------------------------------------------------------------------------

/// One connection a statement asks the server to open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Host as written.
    pub host: String,
    /// Port, when written or implied by a URL scheme.
    pub port: Option<u16>,
    /// Where it was found: `unc`, `url`, `connection_string` or `address`.
    pub form: &'static str,
}

fn host_port(s: &str) -> (String, Option<u16>) {
    let s = s.trim();
    // [v6]:port
    if let Some(rest) = s.strip_prefix('[')
        && let Some((h, p)) = rest.split_once(']')
    {
        let port = p.trim_start_matches([':', ',']).parse::<u16>().ok();
        return (h.to_owned(), port);
    }
    if let Some((h, p)) = s.split_once(',') {
        return (h.trim().to_owned(), p.trim().parse::<u16>().ok());
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return (s.to_owned(), None);
    }
    if let Some((h, p)) = s.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_owned(), Some(port));
    }
    (s.to_owned(), None)
}

fn looks_like_host(h: &str) -> bool {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        && h.chars().any(|c| c.is_ascii_alphabetic())
}

fn unc_target(s: &str) -> Option<Target> {
    let pos = s.find("\\\\")?;
    let rest = s.get(pos.saturating_add(2)..)?;
    let host = rest.split(['\\', '/']).next()?.trim();
    if host.is_empty() {
        return None;
    }
    // \\host@port\… and \\host@SSL@port\… (WebDAV).
    let mut parts = host.split('@');
    let name = parts.next()?.to_owned();
    let port = parts.filter_map(|p| p.parse::<u16>().ok()).next_back();
    Some(Target {
        host: name,
        port,
        form: "unc",
    })
}

fn url_target(s: &str) -> Option<Target> {
    let lower = s.to_ascii_lowercase();
    let (scheme, default) = [("https://", 443u16), ("http://", 80), ("ftp://", 21)]
        .into_iter()
        .find(|(p, _)| lower.contains(p))?;
    let pos = lower.find(scheme)?;
    let rest = s.get(pos.saturating_add(scheme.len())..)?;
    let authority = rest.split(['/', '?', '#', '\'', '"', ' ']).next()?;
    let authority = authority.rsplit('@').next()?;
    let (host, port) = host_port(authority);
    if host.is_empty() {
        return None;
    }
    Some(Target {
        host,
        port: port.or(Some(default)),
        form: "url",
    })
}

fn connection_string_targets(s: &str, out: &mut Vec<Target>) {
    for pair in s.split(';') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        if !matches!(
            key.as_str(),
            "server" | "data source" | "address" | "addr" | "network address" | "host" | "hostname"
        ) {
            continue;
        }
        let v = v.trim();
        let v = v
            .strip_prefix("tcp:")
            .or_else(|| v.strip_prefix("TCP:"))
            .unwrap_or(v);
        let (host, port) = host_port(v);
        let host = host.split('\\').next().unwrap_or("").to_owned();
        if !host.is_empty() {
            out.push(Target {
                host,
                port,
                form: "connection_string",
            });
        }
    }
}

/// The connections the strings of `outbound_connection` facts ask for.
pub fn targets(facts: &[Fact]) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    for f in facts
        .iter()
        .filter(|f| f.category == rsh_proto_tds::Category::OutboundConnection)
    {
        for s in f.indicators.iter().chain(f.command_lines.iter()) {
            let before = out.len();
            if let Some(t) = unc_target(s) {
                out.push(t);
            } else if let Some(t) = url_target(s) {
                out.push(t);
            } else {
                connection_string_targets(s, &mut out);
                if out.len() == before {
                    let (host, port) = host_port(s);
                    if looks_like_host(&host) {
                        out.push(Target {
                            host,
                            port,
                            form: "address",
                        });
                    }
                }
            }
        }
    }
    let mut unique: Vec<Target> = Vec::new();
    for t in out {
        if unique.len() < MAX_TARGETS && !unique.contains(&t) {
            unique.push(t);
        }
    }
    unique
}

// ---------------------------------------------------------------------------------------------
// Bridge
// ---------------------------------------------------------------------------------------------

/// Converts one session's engine events.
pub struct Bridge {
    /// Session.
    pub ctx: SessionCtx,
    /// Queue to the bus.
    pub pump: Arc<EventPump>,
    /// Credential events and password redaction.
    pub guard: CredentialGuard,
    /// Basis of answered requests.
    pub basis: Basis,
    /// Full request texts from the responder.
    pub stash: Stash,
    /// Error the persona sends for a miss (number, message template).
    pub miss_error: Option<(String, String)>,
    /// Account and database of the session, once logged in.
    pub session: Mutex<(Option<String>, Option<String>)>,
    /// Lengths, in characters, at which the engine cuts the texts and the extracts of a
    /// request.
    pub cuts: [usize; 2],
    /// Misses of the request being answered.
    pub held_misses: Mutex<Vec<MissRequest>>,
    /// The client is gone: what is recorded from here on was not answered.
    pub unanswered: AtomicBool,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}

/// Whether an integrated-authentication token is more than the opening of an NTLM exchange:
/// the answer to a challenge can be cracked, and a ticket or another mechanism's token is not
/// read here.
fn holds_login(token: &[u8]) -> bool {
    const SIGNATURE: &[u8] = b"NTLMSSP\0";
    const NEGOTIATE: &[u8] = &[1, 0, 0, 0];
    let mut openings = 0u32;
    for (at, w) in token.windows(SIGNATURE.len()).enumerate() {
        if w == SIGNATURE {
            let kind = token.get(at.saturating_add(SIGNATURE.len())..);
            if !kind.is_some_and(|k| k.starts_with(NEGOTIATE)) {
                return true;
            }
            openings = openings.saturating_add(1);
        }
    }
    openings == 0 && !token.is_empty()
}

fn hex_capped(b: &[u8]) -> String {
    crate::shared::redact::cut_hex(b, 512)
}

/// What an event says of one login feature extension. A federated authentication feature
/// carries the token its credential event reports: only its length and library are said.
fn published_feature(f: &Feature) -> Value {
    if f.id == feature::FEDAUTH {
        let library = f.data.first().map(|b| b >> 1);
        json!({"id": f.id, "len": f.data.len(), "library": library})
    } else {
        json!({"id": f.id, "len": f.data.len(), "data": hex_capped(&f.data)})
    }
}

impl Bridge {
    /// Converts one engine event. Never blocks.
    pub fn on_event(&self, ev: &TdsEvent) {
        match &ev.kind {
            TdsEventKind::SessionStart { .. } | TdsEventKind::SessionEnd { .. } => {}
            TdsEventKind::Unanswered { .. } => self.unanswered.store(true, Ordering::Relaxed),
            TdsEventKind::PreLogin {
                prelogin,
                version,
                encryption,
                instance,
                thread_id,
                mars,
                fed_auth_required,
            } => {
                let mut d = self.db("PreLogin");
                d.client_version = version
                    .as_ref()
                    .and_then(|v| serde_json::to_value(v).ok())
                    .map(|v| capped(&v.to_string()));
                d.extra.insert("encryption".into(), json!(encryption));
                d.extra
                    .insert("instance".into(), json!(instance.as_deref().map(capped)));
                d.extra.insert("thread_id".into(), json!(thread_id));
                d.extra.insert("mars".into(), json!(mars));
                d.extra
                    .insert("fed_auth_required".into(), json!(fed_auth_required));
                d.extra.insert(
                    "options".into(),
                    serde_json::to_value(prelogin).unwrap_or(Value::Null),
                );
                self.emit_db(d, false);
            }
            TdsEventKind::EncryptionNegotiated {
                client,
                answer,
                mode,
            } => {
                let mut d = self.db("Encryption");
                d.extra.insert("client".into(), json!(client));
                d.extra.insert("answer".into(), json!(answer));
                d.extra
                    .insert("mode".into(), Value::String(label(mode, "mode")));
                self.emit_db(d, false);
            }
            TdsEventKind::Tls(outcome) => self.tls(outcome),
            TdsEventKind::Login {
                login,
                raw_redacted,
            } => self.login(login, raw_redacted),
            TdsEventKind::Credential {
                credential,
                decision,
            } => {
                // A login that was not served was not judged either.
                let gone = self.unanswered.load(Ordering::Relaxed);
                let mut extra = serde_json::Map::new();
                if gone {
                    extra.insert("answered".into(), Value::Bool(false));
                }
                let decision = (!gone).then_some(decision);
                let e = self
                    .guard
                    .event_with(&self.ctx, credential, decision, extra);
                self.pump.push(e);
            }
            TdsEventKind::SspiLeg {
                leg,
                mechanism,
                client_token,
                server_token_len,
            } => {
                let mut d = self.db("SSPI");
                d.extra.insert("leg".into(), json!(leg));
                d.extra
                    .insert("mechanism".into(), Value::String(capped(mechanism)));
                d.extra.insert(
                    "client_token".into(),
                    Value::String(hex_capped(client_token)),
                );
                d.extra
                    .insert("server_token_len".into(), json!(server_token_len));
                if holds_login(client_token) {
                    d.extra.insert("access".into(), json!("credential"));
                }
                self.emit_db(d, false);
            }
            TdsEventKind::FedAuth { request, token_len } => {
                let mut d = self.db("FedAuth");
                // The token is in its credential event and nowhere else.
                d.extra.insert(
                    "request".into(),
                    json!({
                        "library": request.library,
                        "echo": request.echo,
                        "workflow": request.workflow,
                        "nonce_len": request.nonce.len(),
                    }),
                );
                d.extra.insert("token_len".into(), json!(token_len));
                self.emit_db(d, false);
            }
            TdsEventKind::LoginResult {
                accepted,
                principal,
                reason,
                logged_state,
                tds_version,
                packet_size,
                database,
            } => {
                if *accepted {
                    *self.session.lock() =
                        (principal.as_deref().map(capped), Some(capped(database)));
                }
                let mut d = self.db("LoginResult");
                d.database = Some(capped(database));
                d.error_code = reason.as_ref().map(|r| label(r, "reason"));
                if !self.unanswered.load(Ordering::Relaxed) {
                    d.extra.insert("accepted".into(), json!(accepted));
                }
                d.extra
                    .insert("principal".into(), json!(principal.as_deref().map(capped)));
                d.extra.insert("logged_state".into(), json!(logged_state));
                d.extra
                    .insert("tds_version".into(), json!(format!("{tds_version:#010x}")));
                d.extra.insert("packet_size".into(), json!(packet_size));
                self.emit_db(d, false);
            }
            TdsEventKind::Batch {
                text,
                truncated,
                normalized,
                raw_len,
                facts,
                answer,
                reset_connection,
                ..
            } => {
                let full = self
                    .stash
                    .take()
                    .into_iter()
                    .next_back()
                    .filter(|f| f.starts_with(text.as_str()) || text.starts_with(f.as_str()));
                let written = Written::in_transact_sql(
                    full.as_deref().unwrap_or(text).as_bytes(),
                    SQL_TOKENS,
                );
                let left_out = self.report_written(&written);
                let mut d = self.db("SQLBatch");
                mark_left_out(&mut d, left_out, &written);
                let text = self.whole(text);
                let reported = self.ctx.emitter.reported();
                let cut = written.statement(&text, reported);
                let (shown, honey) = redact_text(&self.guard, &cut);
                let normalized = self.whole(normalized);
                let (norm, _) = redact_text(&self.guard, &written.statement(&normalized, reported));
                let honey = honey || self.guard.reveals_text(&text);
                let wrote = cut != *text;
                d.statement = Some(shown);
                d.statement_truncated = Some(*truncated);
                d.extra.insert("normalized".into(), Value::String(norm));
                d.extra.insert("raw_len".into(), json!(raw_len));
                d.extra
                    .insert("reset_connection".into(), json!(reset_connection));
                mark_redacted(&mut d, honey, wrote);
                self.request(d, &written, facts, answer);
                let stored = full.unwrap_or_else(|| text.into_owned());
                self.host_statement("SQLBatch", written, facts, stored, answer);
            }
            TdsEventKind::Rpc {
                calls,
                unparsed_len,
                facts,
                answer,
                reset_connection,
            } => {
                let full = self.stash.take();
                let (written, read) = written_by_calls(&full, calls);
                let left_out = self.report_written(&written);
                self.release_misses();
                let mut d = self.db("RPC");
                mark_left_out(&mut d, left_out, &written);
                let (calls, honey, wrote) = self.redact_calls(calls, &written, &read);
                d.statement = Some(capped(
                    &calls
                        .iter()
                        .map(|c| c.proc.clone())
                        .collect::<Vec<_>>()
                        .join("; "),
                ));
                d.extra.insert(
                    "calls".into(),
                    serde_json::to_value(&calls).unwrap_or(Value::Null),
                );
                d.extra.insert("unparsed_len".into(), json!(unparsed_len));
                d.extra
                    .insert("reset_connection".into(), json!(reset_connection));
                mark_redacted(&mut d, honey, wrote);
                self.request(d, &written, facts, answer);
                let stored = if full.is_empty() {
                    serde_json::to_string(&calls).unwrap_or_default()
                } else {
                    full.join("\n")
                };
                self.host_statement("RPC", written, facts, stored, answer);
            }
            // The engine reports a call it has no answer for before the request that holds
            // it: held until that request's passwords are reported.
            TdsEventKind::Miss(m @ MissRequest::Rpc { .. }) => {
                let mut held = self.held_misses.lock();
                if held.len() < MAX_STASHED {
                    held.push(m.clone());
                } else {
                    drop(held);
                    self.miss(m);
                }
            }
            TdsEventKind::Miss(m) => self.miss(m),
            TdsEventKind::Attention => self.emit_db(self.db("Attention"), false),
            TdsEventKind::TransactionManager {
                request_type,
                answer,
            } => {
                let mut d = self.db("TransactionManager");
                d.extra.insert("request_type".into(), json!(request_type));
                let none = Written::in_transact_sql(&[], SQL_TOKENS);
                self.request(d, &none, &[], answer);
            }
            TdsEventKind::Anomaly { kind, detail } => {
                self.anomaly(&label(kind, "kind"), detail, &[]);
            }
        }
    }

    /// Publishes the misses held, cut of what the session has reported by now.
    pub fn release_misses(&self) {
        let held = std::mem::take(&mut *self.held_misses.lock());
        held.iter().for_each(|m| self.miss(m));
    }

    fn miss(&self, m: &MissRequest) {
        let mut d = self.db("Miss");
        let mut v = serde_json::to_value(m).unwrap_or(Value::Null);
        if let Some(o) = v.as_object_mut() {
            // Raw bytes can carry a password the text redaction removed.
            o.remove("raw");
            for k in ["text", "normalized", "statement"] {
                if let Some(s) = o.get(k).and_then(Value::as_str) {
                    let s = self.whole(s);
                    // Nothing is reported for a miss: only what the request's own
                    // event reports is cut.
                    let written = Written::in_transact_sql(s.as_bytes(), SQL_TOKENS);
                    let reported = self.ctx.emitter.reported();
                    let (r, _) = redact_text(&self.guard, &written.statement(&s, reported));
                    o.insert(k.into(), Value::String(r));
                }
            }
        }
        d.extra.insert("request".into(), v);
        mark_left_in(
            &mut d.extra,
            "",
            |text| Written::in_transact_sql(text, SQL_TOKENS),
            self.ctx.emitter.reported(),
        );
        if let Some((code, message)) = &self.miss_error {
            d.error_code = Some(code.clone());
            d.error_message = Some(capped(message));
        }
        self.emit_db(d, false);
    }

    /// A text as the engine cut it, without the start of a decoy password at its end.
    fn whole<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let cut = self.cuts.contains(&text.chars().count());
        match cut.then(|| trim_cut(text.as_bytes(), 0)).flatten() {
            Some(t) => Cow::Owned(String::from_utf8_lossy(&t).into_owned()),
            None => Cow::Borrowed(text),
        }
    }

    fn db(&self, command: &str) -> DatabaseDetail {
        DatabaseDetail {
            system: Some(SYSTEM.into()),
            command: Some(command.into()),
            ..DatabaseDetail::default()
        }
    }

    fn mark_unanswered(&self, d: &mut DatabaseDetail) {
        if self.unanswered.load(Ordering::Relaxed) {
            d.extra.insert("answered".into(), Value::Bool(false));
        }
    }

    fn emit_db(&self, mut d: DatabaseDetail, transaction: bool) {
        self.mark_unanswered(&mut d);
        let p = Payload::Database(d);
        let e = if transaction {
            self.ctx.emitter.transaction_event(p)
        } else {
            self.ctx.emitter.event(p)
        };
        self.pump.push(e);
    }

    /// An anomaly event.
    pub fn anomaly(&self, code: &str, detail: &str, extra: &[(&str, Value)]) {
        self.pump
            .push(anomaly_event(&self.ctx, PROTOCOL, code, detail, extra));
    }

    fn tls(&self, outcome: &TlsOutcome) {
        match outcome {
            TlsOutcome::Upgraded { .. } | TlsOutcome::LoginOnlyEnded => {}
            TlsOutcome::Failed { error } => self.anomaly("tls_failed", error, &[]),
            TlsOutcome::Unavailable => self.anomaly(
                "tls_unavailable",
                "the persona answered with TLS but the surface has none",
                &[],
            ),
        }
    }

    /// Whether a login record holds a persona password (typed into a field other than the
    /// password, which is zeroed): the strings of the record are UTF-16, at either alignment.
    fn record_holds_password(&self, raw: &[u8]) -> bool {
        let auth = self.guard.auth();
        auth.contains_password(raw)
            || [raw, raw.get(1..).unwrap_or_default()]
                .iter()
                .any(|bytes| auth.contains_password(ucs2::decode_lossy(bytes).as_bytes()))
    }

    fn login(&self, login: &rsh_proto_tds::codec::login7::Login7, raw: &[u8]) {
        let mut d = self.db("Login7");
        d.client_version = Some(format!("{:#010x}", login.client_prog_ver));
        d.application_name = Some(capped(&login.app_name));
        d.database = Some(capped(&login.database));
        let mut put = |k: &str, v: Value| {
            d.extra.insert(k.into(), v);
        };
        put("hostname", Value::String(capped(&login.hostname)));
        put("username", Value::String(capped(&login.username)));
        put("library", Value::String(capped(&login.client_interface)));
        put("server_name", Value::String(capped(&login.server_name)));
        put("language", Value::String(capped(&login.language)));
        put(
            "attach_db_file",
            Value::String(capped(&login.attach_db_file)),
        );
        put("tds_version", json!(format!("{:#010x}", login.tds_version)));
        put("packet_size", json!(login.packet_size));
        put("client_pid", json!(login.client_pid));
        put("connection_id", json!(login.connection_id));
        put(
            "option_flags",
            json!([
                login.option_flags1,
                login.option_flags2,
                login.type_flags,
                login.option_flags3
            ]),
        );
        put("client_time_zone", json!(login.client_time_zone));
        put("client_lcid", json!(login.client_lcid));
        put("client_id", Value::String(hex_capped(&login.client_id)));
        put("sspi_len", json!(login.sspi.len()));
        put("change_password", json!(!login.change_password.is_empty()));
        put(
            "features",
            login.features.iter().map(published_feature).collect(),
        );
        put(
            "issues",
            serde_json::to_value(&login.issues).unwrap_or(Value::Null),
        );
        let ctx = self.ctx.clone();
        // The record's passwords are zeroed; a federated token in it is not.
        let holds = login.features.iter().any(|f| f.fed_auth().is_some())
            || self.record_holds_password(raw);
        self.pump.store(
            body_meta(
                &access::label("tds-login7", holds),
                "application/octet-stream",
            ),
            raw.to_vec(),
            Box::new(move |stored: Option<StoredObject>| {
                let mut d = d;
                if let Some(s) = stored {
                    d.extra.insert("record".into(), marked_object(&s, holds));
                }
                vec![ctx.emitter.event(Payload::Database(d))]
            }),
        );
    }

    /// The decoded data of a bulk load (`INSERT BULK`, `bcp`): stored in the recording as
    /// JSON (columns and the rows the persona's `bulk_load` limits kept), then a file event.
    /// Nothing is inserted anywhere.
    pub fn bulk_load(&self, load: &BulkLoad) {
        let bytes = serde_json::to_vec(load).unwrap_or_default();
        let columns: Vec<String> = load
            .columns
            .iter()
            .take(MAX_BULK_COLUMNS)
            .map(|c| capped(&c.name))
            .collect();
        let mut extra = vec![
            ("bulk_load".to_owned(), json!(true)),
            ("columns".to_owned(), json!(columns)),
            ("column_count".to_owned(), json!(load.columns.len())),
            ("row_count".to_owned(), json!(load.row_count)),
            ("rows_kept".to_owned(), json!(load.rows.len())),
            ("truncated".to_owned(), json!(load.truncated)),
            ("done".to_owned(), json!(load.done)),
            ("undecoded_bytes".to_owned(), json!(load.undecoded_len)),
            ("message_bytes".to_owned(), json!(load.raw_len)),
        ];
        if let Some(e) = &load.error {
            extra.push(("decode_error".to_owned(), json!(capped(e))));
        }
        let info = FileInfo {
            path: None,
            mime_type: Some("application/json".to_owned()),
            via: SYSTEM.to_owned(),
            size: None,
            sha256: None,
            extra,
        };
        let ctx = self.ctx.clone();
        let holds = self.guard.auth().contains_password(&bytes);
        let mut info = info;
        if holds {
            info.extra.push(("access".to_owned(), json!("credential")));
        }
        self.pump.store(
            body_meta(&access::label("tds-bulk-load", holds), "application/json"),
            bytes,
            Box::new(move |stored: Option<StoredObject>| {
                vec![file_event(&ctx, &info, stored.as_ref())]
            }),
        );
    }

    /// One credential per password a request writes, as the SQL engines report theirs.
    /// Returns how many were left without one, past [`MAX_WRITTEN_CREDENTIALS`].
    fn report_written(&self, written: &Written) -> usize {
        let all = written.secrets();
        // One credential per password and account; a password read both with and without its
        // account is reported once, with it.
        let with_account: HashSet<&[u8]> = all
            .iter()
            .filter(|s| s.is_written() && s.account.is_some())
            .map(|s| s.value.as_slice())
            .collect();
        let mut seen = HashSet::new();
        let secrets = all
            .iter()
            .filter(|s| s.is_written() && !s.value.is_empty())
            .filter(|s| s.account.is_some() || !with_account.contains(s.value.as_slice()))
            .filter(|s| seen.insert((s.value.as_slice(), s.account.as_deref())))
            .collect::<Vec<_>>();
        let left_out = secrets.len().saturating_sub(MAX_WRITTEN_CREDENTIALS);
        for s in secrets.into_iter().take(MAX_WRITTEN_CREDENTIALS) {
            let mut value = s.value.clone();
            value.truncate(MAX_PASSWORD_BYTES);
            let secret = match (&s.scheme, String::from_utf8(value)) {
                (Some(scheme), v) => CapturedSecret::Hash {
                    scheme: scheme.clone(),
                    value: v.unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
                },
                (None, Ok(password)) => CapturedSecret::Plaintext { password },
                (None, Err(e)) => CapturedSecret::PlaintextBytes {
                    password: e.into_bytes(),
                },
            };
            let (user, database) = self.session.lock().clone();
            let credential = CapturedCredential {
                mechanism: "tds_statement".into(),
                username: s
                    .account
                    .as_deref()
                    .map(|a| cut_bytes(a, MAX_WRITTEN_BYTES))
                    .or(user),
                domain: database,
                workstation: None,
                secret,
            };
            let e = self
                .guard
                .event(&self.ctx, &credential, Some(&AuthDecision::Reject));
            self.pump.push(e);
        }
        left_out
    }

    /// The calls with their passwords cut (`read`: the arguments one was read from); whether
    /// one of the decoy's was among them, and whether one the request writes was.
    fn redact_calls(
        &self,
        calls: &[CallSummary],
        written: &Written,
        read: &HashSet<(usize, usize)>,
    ) -> (Vec<CallSummary>, bool, bool) {
        let (mut honey, mut wrote) = (false, false);
        let reported = self.ctx.emitter.reported();
        // A value the engine capped holds the start of its password.
        let is_reported = |v: &str| {
            reported.reports(v.as_bytes())
                || (self.cuts.contains(&v.chars().count()) && reported.begins(v.as_bytes()))
        };
        let out = calls
            .iter()
            .enumerate()
            .map(|(k, c)| {
                let mut c = c.clone();
                for (i, p) in c.params.iter_mut().enumerate() {
                    let Some(v) = &p.value else { continue };
                    let whole = self.whole(v);
                    let shown = if self.guard.reveals_text(&whole) {
                        honey = true;
                        redact_text(&self.guard, &written.statement(&whole, reported)).0
                    } else if read.contains(&(k, i)) && is_reported(v) {
                        wrote = true;
                        REDACTED.to_owned()
                    } else {
                        let cut = written.value(&whole, reported);
                        if cut == v.as_str() {
                            continue;
                        }
                        wrote |= cut != whole;
                        cut.into_owned()
                    };
                    p.value = Some(shown);
                }
                c
            })
            .collect();
        (out, honey, wrote)
    }

    /// The `rshoney.db` transaction event of a request.
    fn request(
        &self,
        mut d: DatabaseDetail,
        written: &Written,
        facts: &[Fact],
        answer: &AnswerInfo,
    ) {
        if answer.source == ResponseSource::Miss
            && let Some((code, message)) = &self.miss_error
        {
            d.error_code = Some(code.clone());
            d.error_message = Some(capped(message));
        }
        d.extra.insert(
            "answer".into(),
            json!({ "source": label(&answer.source, ""), "rule": answer.rule }),
        );
        if !facts.is_empty() {
            let reported = self.ctx.emitter.reported();
            let facts: Vec<Value> = facts
                .iter()
                .map(|f| {
                    json!({
                        "rule": f.rule,
                        "category": label(&f.category, ""),
                        "matched": taken(&self.guard, written, reported, &self.whole(&f.matched)),
                        "command_lines": f.command_lines.iter().map(|c| taken(&self.guard, written, reported, &self.whole(c))).collect::<Vec<_>>(),
                        "indicators": f.indicators.iter().map(|c| taken(&self.guard, written, reported, &self.whole(c))).collect::<Vec<_>>(),
                    })
                })
                .collect();
            d.extra.insert("facts".into(), Value::Array(facts));
        }
        self.mark_unanswered(&mut d);
        let mut e = self.ctx.emitter.transaction_event(Payload::Database(d));
        // Nothing was sent for a request that was not answered.
        let basis = match answer.source {
            ResponseSource::Miss | ResponseSource::Degraded => Some(Basis::Degraded),
            ResponseSource::Real => Some(Basis::Twin),
            ResponseSource::Exact => Some(self.basis),
            ResponseSource::Unanswered => None,
        };
        if let Some(basis) = basis {
            annotate_response(&mut e, basis, answer.rule.as_deref());
        }
        crate::metrics::Metrics::inc(&self.ctx.metrics.requests);
        self.ctx.metrics.decoy(
            &self.ctx.conn.decoy_id,
            crate::metrics::DecoyCounter::Request,
        );
        self.pump.push(e);
    }

    /// Statements of host categories: stored as sent, then one command event per fact, an
    /// anomaly, and the denied outbound connections. Nothing is run or contacted.
    fn host_statement(
        &self,
        via: &str,
        written: Written,
        facts: &[Fact],
        text: String,
        answer: &AnswerInfo,
    ) {
        let mut host: Vec<Fact> = facts
            .iter()
            .filter(|f| HOST_CATEGORIES.contains(&f.category))
            .cloned()
            .collect();
        if host.is_empty() {
            return;
        }
        let targets = targets(&host);
        for f in &mut host {
            for text in f.command_lines.iter_mut().chain(f.indicators.iter_mut()) {
                if let Cow::Owned(cut) = self.whole(text) {
                    *text = cut;
                }
            }
        }
        let ctx = self.ctx.clone();
        let guard = self.guard.clone();
        // A statement that writes a password, or holds one of the decoy's, is marked.
        let holds =
            !written.secrets().is_empty() || self.guard.auth().contains_password(text.as_bytes());
        let request = HostRequest {
            via: via.to_owned(),
            written,
            facts: host,
            targets,
            answer: answer.clone(),
            holds,
        };
        self.pump.store(
            body_meta(&access::label("tds-statement", holds), "application/sql"),
            text.into_bytes(),
            Box::new(move |stored: Option<StoredObject>| {
                host_events(&ctx, &guard, &request, stored.as_ref())
            }),
        );
    }
}

/// The reference of a stored object, saying so when it holds a credential.
fn marked_object(stored: &StoredObject, holds: bool) -> Value {
    let mut object = serde_json::to_value(stored.object_ref()).unwrap_or(Value::Null);
    if holds && let Some(o) = object.as_object_mut() {
        o.insert("access".into(), "credential".into());
    }
    object
}

/// Says in the event that a password was cut from it, and which kind.
fn mark_left_out(d: &mut DatabaseDetail, left_out: usize, written: &Written) {
    // Those without a credential event are not cut: they stay in the statement.
    if left_out > 0 {
        d.extra
            .insert("passwords_not_reported".into(), json!(left_out));
    }
    // There were more than were even counted.
    if written.holds_more() {
        d.extra.insert("passwords_uncounted".into(), json!(true));
    }
    // It holds what no credential event does.
    if left_out > 0 || written.holds_more() {
        d.extra.insert("access".into(), json!("credential"));
    }
}

fn mark_redacted(d: &mut DatabaseDetail, honey: bool, wrote: bool) {
    let what = if honey {
        "account_password"
    } else if wrote {
        "written_password"
    } else {
        return;
    };
    d.extra
        .insert("secret_redacted".into(), Value::String(what.into()));
}

/// A request of host categories, waiting for its statement to be stored.
struct HostRequest {
    via: String,
    written: Written,
    facts: Vec<Fact>,
    targets: Vec<Target>,
    answer: AnswerInfo,
    /// The stored statement holds a credential.
    holds: bool,
}

fn host_events(
    ctx: &SessionCtx,
    guard: &CredentialGuard,
    request: &HostRequest,
    stored: Option<&StoredObject>,
) -> Vec<Event> {
    let HostRequest {
        via,
        written,
        facts,
        targets,
        answer,
        holds,
    } = request;
    let mut out = Vec::new();
    let object = stored.map(|s| marked_object(s, *holds));
    let reported = ctx.emitter.reported();
    let categories: Vec<String> = facts.iter().map(|f| label(&f.category, "")).collect();
    for f in facts {
        let lines: Vec<String> = f
            .command_lines
            .iter()
            .map(|c| taken(guard, written, reported, c))
            .collect();
        let matched = taken(guard, written, reported, &f.matched);
        let mut detail = CommandDetail {
            interface: Some("sql".into()),
            synthetic: Some(true),
            ..CommandDetail::default()
        };
        detail
            .extra
            .insert("category".into(), Value::String(label(&f.category, "")));
        detail
            .extra
            .insert("rule".into(), Value::String(f.rule.clone()));
        detail
            .extra
            .insert("via".into(), Value::String(via.to_owned()));
        detail.extra.insert(
            "indicators".into(),
            json!(
                f.indicators
                    .iter()
                    .map(|c| taken(guard, written, reported, c))
                    .collect::<Vec<_>>()
            ),
        );
        detail.extra.insert(
            "answer".into(),
            json!({ "source": label(&answer.source, ""), "rule": answer.rule }),
        );
        detail.extra.insert("executed".into(), Value::Bool(false));
        if let Some(o) = &object {
            detail.extra.insert("statement".into(), o.clone());
        }
        out.push(ctx.emitter.event(Payload::Command(CommandExecution {
            process: Process {
                command_line: Some(capped(lines.first().unwrap_or(&matched))),
                name: Some(capped(&matched)),
                args: (!lines.is_empty()).then(|| lines.iter().map(|l| capped(l)).collect()),
                ..Process::default()
            },
            detail: Some(detail),
        })));
    }
    let mut extra: Vec<(&str, Value)> = vec![("categories", json!(categories))];
    if let Some(o) = &object {
        extra.push(("statement", o.clone()));
    }
    out.push(anomaly_event(
        ctx,
        PROTOCOL,
        "host_statement",
        &format!(
            "{via} would act on the host ({}); captured, nothing was run",
            categories.join(", ")
        ),
        &extra,
    ));
    for t in targets {
        out.push(anomaly_event(
            ctx,
            PROTOCOL,
            "outbound_target",
            &format!(
                "{via} names {}:{}; no connection was made",
                t.host,
                t.port.map(|p| p.to_string()).unwrap_or_default()
            ),
            &[
                ("host", Value::String(capped(&t.host))),
                ("port", json!(t.port)),
                ("form", Value::String(t.form.into())),
            ],
        ));
        out.push(outbound_event(ctx, "tds-remote-data", &t.host, t.port));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_proto_tds::Category;

    fn fact(lines: &[&str], indicators: &[&str]) -> Fact {
        Fact {
            rule: "outbound-remote-data".into(),
            category: Category::OutboundConnection,
            matched: "OPENROWSET".into(),
            command_lines: lines.iter().map(|s| (*s).to_owned()).collect(),
            indicators: indicators.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn targets_from_every_form() {
        let t = targets(&[fact(
            &["LINKED", "SQLNCLI", "198.51.100.9,1500", "db.corp.example"],
            &[
                "Server=192.0.2.44,14330;Trusted_Connection=yes;",
                "\\\\203.0.113.5@8080\\share\\x",
                "http://files.example:8000/a.dll",
                "Data Source=tcp:sql02.corp.example\\INST;",
            ],
        )]);
        let pairs: Vec<(String, Option<u16>, &str)> =
            t.iter().map(|t| (t.host.clone(), t.port, t.form)).collect();
        assert!(pairs.contains(&("192.0.2.44".into(), Some(14330), "connection_string")));
        assert!(pairs.contains(&("203.0.113.5".into(), Some(8080), "unc")));
        assert!(pairs.contains(&("files.example".into(), Some(8000), "url")));
        assert!(pairs.contains(&("sql02.corp.example".into(), None, "connection_string")));
        assert!(pairs.contains(&("198.51.100.9".into(), Some(1500), "address")));
        assert!(pairs.contains(&("db.corp.example".into(), None, "address")));
        assert!(!pairs.iter().any(|p| p.0 == "LINKED" || p.0 == "SQLNCLI"));
    }

    #[test]
    fn other_categories_name_no_target() {
        let mut f = fact(&["192.0.2.1"], &[]);
        f.category = Category::CommandExecution;
        assert!(targets(&[f]).is_empty());
    }

    #[test]
    fn the_argument_a_password_was_read_from_is_known() {
        let call = |proc: &str, params: &[(&str, &str)]| CallSummary {
            proc: proc.into(),
            option_flags: 0,
            params: params
                .iter()
                .map(|(name, value)| rsh_proto_tds::ParamSummary {
                    name: (*name).into(),
                    type_code: 231,
                    value: Some((*value).into()),
                    len: value.len(),
                })
                .collect(),
            complete: true,
        };
        let statement = "CREATE LOGIN f WITH PASSWORD = @p";
        let calls = [
            call(
                "sp_prepexec",
                &[
                    ("", "1"),
                    ("", "@a int, @p nvarchar(20)"),
                    ("", statement),
                    ("", "same"),
                    ("", "same"),
                ],
            ),
            call("sp_password", &[("@new", "other"), ("@loginame", "other")]),
        ];
        let (_, read) = written_by_calls(&[], &calls);
        assert_eq!(read, HashSet::from([(0, 4), (1, 0)]));
    }

    #[test]
    fn candidates_cover_literals_and_words() {
        let c = candidates(
            "EXEC xp_cmdshell N'net user x P@ss w0rd!' ; ALTER LOGIN [sa] WITH PASSWORD='it''s'",
        );
        for want in [
            "net user x P@ss w0rd!",
            "P@ss",
            "w0rd!",
            "sa",
            "it's",
            "it''s",
        ] {
            assert!(c.iter().any(|x| x == want), "{want} in {c:?}");
        }
    }

    #[test]
    fn stash_is_bounded() {
        let s = Stash::default();
        for _ in 0..200 {
            s.push("ééé", 3);
        }
        let all = s.take();
        assert_eq!(all.len(), MAX_STASHED);
        assert_eq!(all[0], "é");
        assert!(s.take().is_empty());
    }

    proptest::proptest! {
        #[test]
        fn target_parsing_never_panics(s in ".{0,200}", t in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200)) {
            let text = String::from_utf8_lossy(&t).into_owned();
            let _ = targets(&[fact(&[&s, &text], &[&text, &s])]);
            let _ = candidates(&s);
            let _ = candidates(&text);
        }
    }
}
