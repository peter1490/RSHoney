//! Engine events to `rsh_core` events, and the sink that receives would-be files.
//!
//! | Engine event | Events |
//! |---|---|
//! | `Command` (every command) | `rshoney.db` (transaction): name as sent, arguments (secrets redacted), outcome, reply error |
//! | `Credential` (AUTH, HELLO AUTH) | `rshoney.credential` (an account's own password is redacted) |
//! | `ClientInfo` | `rshoney.db` (`client_info`): HELLO protocol, client name, library name and version |
//! | `Persistence` (SAVE after CONFIG SET dir/dbfilename) | `rshoney.file` (the would-be file, stored) and `rshoney.anomaly` `file_write_attempt` |
//! | `ReplicationRequest` with a master | `rshoney.anomaly` `replication_target` and `rshoney.outbound` (denied) |
//! | `Admin` MIGRATE, CLUSTER MEET, FAILOVER TO | `rshoney.anomaly` `admin_command`, plus `outbound_target` and `rshoney.outbound` (denied) |
//! | `ModuleLoad`, `ConfigSet`, `Monitor`, other `Admin` | `rshoney.anomaly` |
//! | `Script` | `rshoney.command` (interface `lua`; never run) |
//! | `ProtocolError`, `Anomaly`, `ProtectedModeRefusal` | `rshoney.anomaly` |

use std::borrow::Cow;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_core::event::{CommandDetail, CommandExecution, DatabaseDetail, Payload, Process};
use rsh_proto_redis::{
    Arg, Outcome, PersistMeta, PersistOutcome, PersistWriter, PersistenceSink, RedisEvent,
    RedisEventKind,
};
use serde_json::{Value, json};

use super::dbcommon::{
    CredentialGuard, EventPump, FileInfo, REDACTED, anomaly_event, body_meta, capped, file_event,
    label, outbound_event,
};
use crate::events::{Basis, annotate_response};
use crate::services::SessionCtx;
use crate::shared::redact::trim_cut;

/// Engine name in events.
pub const PROTOCOL: &str = "redis";

// ---------------------------------------------------------------------------------------------
// Would-be files
// ---------------------------------------------------------------------------------------------

/// A would-be file received by the sink, waiting for the engine's `Persistence` event.
#[derive(Debug)]
struct PendingFile {
    content: Vec<u8>,
    cut: bool,
}

/// The persistence sink of one session: keeps the content of the latest would-be file in
/// memory (at most `max` bytes) until the engine reports it.
#[derive(Clone, Debug)]
pub struct SessionSink {
    pending: Arc<Mutex<Option<PendingFile>>>,
    max: usize,
}

impl SessionSink {
    /// A sink keeping at most `max` bytes of a file.
    pub fn new(max: usize) -> Self {
        Self {
            pending: Arc::new(Mutex::new(None)),
            max,
        }
    }

    fn take(&self) -> Option<PendingFile> {
        self.pending.lock().take()
    }
}

struct Writer {
    sink: SessionSink,
    content: Vec<u8>,
    cut: bool,
}

impl PersistWriter for Writer {
    fn write(&mut self, chunk: &[u8]) {
        let room = self.sink.max.saturating_sub(self.content.len());
        let part = chunk.get(..room.min(chunk.len())).unwrap_or(&[]);
        self.content.extend_from_slice(part);
        if part.len() < chunk.len() {
            self.cut = true;
        }
    }

    fn finish(self: Box<Self>, _outcome: &PersistOutcome) {
        let Writer { sink, content, cut } = *self;
        *sink.pending.lock() = Some(PendingFile { content, cut });
    }
}

impl PersistenceSink for SessionSink {
    fn open(&self, _meta: &PersistMeta) -> Box<dyn PersistWriter> {
        Box::new(Writer {
            sink: self.clone(),
            content: Vec::new(),
            cut: false,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// Converts one session's engine events.
pub struct Bridge {
    /// Session.
    pub ctx: SessionCtx,
    /// Queue to the bus.
    pub pump: Arc<EventPump>,
    /// Credential events and password redaction.
    pub guard: CredentialGuard,
    /// Would-be files.
    pub sink: SessionSink,
    /// Basis of answered commands.
    pub basis: Basis,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}

/// `a`, without the start of a persona password that the engine's cut left at its end (a
/// digest is set when, and only when, the engine kept a prefix).
fn trimmed(a: &Arg) -> Cow<'_, Arg> {
    if a.sha256.is_none() {
        return Cow::Borrowed(a);
    }
    let cut = |b: &[u8]| trim_cut(b, b.len());
    let mut out = a.clone();
    if let Some(t) = a.text.as_deref().and_then(|t| cut(t.as_bytes())) {
        out.text = Some(String::from_utf8_lossy(&t).into_owned());
    }
    if let Some(h) = a.hex.as_deref().and_then(|h| hex::decode(h).ok())
        && let Some(h) = cut(&h)
    {
        out.hex = Some(hex::encode(h));
    }
    Cow::Owned(out)
}

fn arg_text(a: &Arg) -> String {
    let a = trimmed(a);
    match (&a.text, &a.hex) {
        (Some(t), _) => t.clone(),
        (None, Some(h)) => format!("0x{h}"),
        (None, None) => String::new(),
    }
}

fn arg_json(a: &Arg) -> Value {
    serde_json::to_value(trimmed(a).as_ref()).unwrap_or(Value::Null)
}

fn redacted(a: &Arg) -> Arg {
    Arg {
        len: a.len,
        text: Some(REDACTED.to_owned()),
        hex: None,
        sha256: None,
    }
}

fn is(a: Option<&Arg>, word: &str) -> bool {
    a.and_then(|a| a.text.as_deref())
        .is_some_and(|t| t.eq_ignore_ascii_case(word))
}

/// Indexes (in `args`, after the command name) of arguments that carry a secret.
fn secret_positions(name: &str, args: &[Arg]) -> Vec<usize> {
    let mut out = Vec::new();
    let upper = name.to_ascii_uppercase();
    match upper.as_str() {
        "AUTH" => out.extend(0..args.len()),
        "HELLO" | "MIGRATE" => {
            let mut i = 0usize;
            while i < args.len() {
                if is(args.get(i), "AUTH") {
                    // HELLO … AUTH user pass; MIGRATE … AUTH pass.
                    let skip = usize::from(upper == "HELLO");
                    out.push(i.saturating_add(1).saturating_add(skip));
                } else if is(args.get(i), "AUTH2") {
                    out.push(i.saturating_add(2));
                }
                i = i.saturating_add(1);
            }
        }
        "CONFIG" if is(args.first(), "SET") => {
            let mut i = 1usize;
            while i < args.len() {
                if is(args.get(i), "requirepass") || is(args.get(i), "masterauth") {
                    out.push(i.saturating_add(1));
                }
                i = i.saturating_add(2);
            }
        }
        "ACL" => {
            for (i, a) in args.iter().enumerate() {
                if a.text.as_deref().is_some_and(|t| t.starts_with('>')) {
                    out.push(i);
                }
            }
        }
        _ => {}
    }
    out
}

impl Bridge {
    /// The arguments with secrets replaced: those the command syntax marks as secret, and any
    /// argument that is an account's password.
    pub fn redact(&self, name: &str, args: &[Arg]) -> Vec<Arg> {
        let marked = secret_positions(name, args);
        args.iter()
            .enumerate()
            .map(|(i, a)| {
                let reveals = a.sha256.is_none()
                    && a.text
                        .as_deref()
                        .is_some_and(|t| self.guard.reveals_text(t));
                // The emitter cannot see inside hexadecimal.
                let reveals = reveals
                    || a.hex
                        .as_deref()
                        .and_then(|h| hex::decode(h).ok())
                        .is_some_and(|b| self.guard.auth().contains_password(&b));
                if marked.contains(&i) || reveals {
                    redacted(a)
                } else {
                    trimmed(a).into_owned()
                }
            })
            .collect()
    }

    fn anomaly(&self, code: &str, detail: &str, extra: &[(&str, Value)]) {
        self.pump
            .push(anomaly_event(&self.ctx, PROTOCOL, code, detail, extra));
    }

    fn outbound(&self, code: &str, command: &str, host: &Arg, port: Option<&Arg>) {
        let host_text = arg_text(host);
        let port_text = port.map(arg_text);
        let port_num = port_text.as_deref().and_then(|p| p.parse::<u16>().ok());
        self.anomaly(
            code,
            &format!(
                "{command} names {host_text}:{}; no connection was made",
                port_text.as_deref().unwrap_or("")
            ),
            &[
                ("command", Value::String(command.to_owned())),
                ("host", arg_json(host)),
                ("port", port.map_or(Value::Null, arg_json)),
            ],
        );
        self.pump.push(outbound_event(
            &self.ctx,
            &format!("redis-{}", command.to_ascii_lowercase().replace(' ', "-")),
            &host_text,
            port_num,
        ));
    }

    fn command(&self, ev: &RedisEvent) {
        let RedisEventKind::Command {
            index,
            name,
            args,
            argc,
            inline,
            pipelined,
            db,
            authenticated,
            outcome,
        } = &ev.kind
        else {
            return;
        };
        let name_text = arg_text(name);
        let args = self.redact(&name_text, args);
        let mut statement = name_text.clone();
        for a in &args {
            statement.push(' ');
            statement.push_str(&arg_text(a));
        }
        let truncated = name.sha256.is_some()
            || args.iter().any(|a| a.sha256.is_some())
            || *argc > args.len()
            || statement.chars().count() > super::dbcommon::MAX_EVENT_TEXT;
        let (error_code, error_message) = match outcome {
            Outcome::Error { text } => (
                text.split_whitespace().next().map(str::to_owned),
                Some(capped(text)),
            ),
            _ => (None, None),
        };
        let mut detail = DatabaseDetail {
            system: Some(PROTOCOL.into()),
            command: Some(capped(&name_text)),
            statement: Some(capped(&statement)),
            statement_truncated: Some(truncated),
            database: Some(db.to_string()),
            error_code,
            error_message,
            ..DatabaseDetail::default()
        };
        detail.extra.insert("index".into(), json!(index));
        detail.extra.insert("argc".into(), json!(argc));
        detail.extra.insert("inline".into(), json!(inline));
        detail.extra.insert("pipelined".into(), json!(pipelined));
        detail
            .extra
            .insert("authenticated".into(), json!(authenticated));
        detail
            .extra
            .insert("outcome".into(), Value::String(label(outcome, "outcome")));
        detail.extra.insert(
            "args".into(),
            Value::Array(args.iter().map(arg_json).collect()),
        );
        let mut e = self
            .ctx
            .emitter
            .transaction_event(Payload::Database(detail));
        let basis = match outcome {
            Outcome::Miss => Basis::Degraded,
            _ => self.basis,
        };
        annotate_response(&mut e, basis, None);
        crate::metrics::Metrics::inc(&self.ctx.metrics.requests);
        self.ctx.metrics.decoy(
            &self.ctx.conn.decoy_id,
            crate::metrics::DecoyCounter::Request,
        );
        self.pump.push(e);
    }

    fn persisted(&self, ev: &RedisEvent) {
        let RedisEventKind::Persistence {
            trigger,
            dir,
            dbfilename,
            path,
            size,
            sha256,
            truncated,
            keys,
        } = &ev.kind
        else {
            return;
        };
        self.anomaly(
            "file_write_attempt",
            &format!("{trigger} would write {path}; nothing was written"),
            &[
                ("trigger", Value::String(trigger.clone())),
                ("path", Value::String(capped(path))),
            ],
        );
        let pending = self.sink.take();
        let cut = pending.as_ref().is_some_and(|p| p.cut);
        let info = FileInfo {
            path: Some(path.clone()),
            mime_type: Some("application/octet-stream".into()),
            via: PROTOCOL.into(),
            size: Some(*size),
            sha256: Some(sha256.clone()),
            extra: vec![
                ("trigger".into(), Value::String(trigger.clone())),
                ("dir".into(), Value::String(capped(dir))),
                ("dbfilename".into(), Value::String(capped(dbfilename))),
                ("keys".into(), json!(keys)),
                ("prefix_only".into(), json!(*truncated || cut)),
            ],
        };
        let ctx = self.ctx.clone();
        match pending {
            Some(p) => self.pump.store(
                body_meta("redis-persistence", "application/octet-stream"),
                p.content,
                Box::new(move |stored| vec![file_event(&ctx, &info, stored.as_ref())]),
            ),
            None => self.pump.push(file_event(&ctx, &info, None)),
        }
    }

    fn script(&self, ev: &RedisEvent) {
        let RedisEventKind::Script {
            command,
            sha1,
            script,
            numkeys,
            keys,
            args,
            answered,
        } = &ev.kind
        else {
            return;
        };
        let mut argv: Vec<String> = keys.iter().map(arg_text).collect();
        argv.extend(self.redact("", args).iter().map(arg_text));
        let mut detail = CommandDetail {
            interface: Some("lua".into()),
            synthetic: Some(true),
            ..CommandDetail::default()
        };
        detail
            .extra
            .insert("command".into(), Value::String(command.clone()));
        if let Some(s) = sha1 {
            detail.extra.insert("sha1".into(), Value::String(s.clone()));
        }
        if let Some(n) = numkeys {
            detail.extra.insert("numkeys".into(), json!(n));
        }
        detail.extra.insert("answered".into(), json!(answered));
        if let Some(s) = script {
            detail.extra.insert("script".into(), arg_json(s));
        }
        let e = self.ctx.emitter.event(Payload::Command(CommandExecution {
            process: Process {
                command_line: script.as_ref().map(|s| capped(&arg_text(s))),
                name: Some(command.clone()),
                args: Some(argv.iter().map(|a| capped(a)).collect()),
                ..Process::default()
            },
            detail: Some(detail),
        }));
        self.pump.push(e);
    }

    fn admin(&self, command: &str, args: &[Arg]) {
        let args = self.redact(command, args);
        self.anomaly(
            "admin_command",
            &format!("{command} captured; not carried out"),
            &[
                ("command", Value::String(command.to_owned())),
                ("args", Value::Array(args.iter().map(arg_json).collect())),
            ],
        );
        match command {
            "MIGRATE" => {
                if let Some(host) = args.first() {
                    self.outbound("outbound_target", "MIGRATE", host, args.get(1));
                }
            }
            "CLUSTER" if is(args.first(), "MEET") => {
                if let Some(host) = args.get(1) {
                    self.outbound("outbound_target", "CLUSTER MEET", host, args.get(2));
                }
            }
            "FAILOVER" => {
                if let Some(i) = args.iter().position(|a| is(Some(a), "TO"))
                    && let Some(host) = args.get(i.saturating_add(1))
                {
                    self.outbound(
                        "outbound_target",
                        "FAILOVER",
                        host,
                        args.get(i.saturating_add(2)),
                    );
                }
            }
            _ => {}
        }
    }

    /// Handles one engine event. Never blocks.
    pub fn on_event(&self, ev: &RedisEvent) {
        match &ev.kind {
            RedisEventKind::SessionStart { .. } | RedisEventKind::SessionEnd { .. } => {}
            RedisEventKind::Command { .. } => self.command(ev),
            RedisEventKind::Credential {
                credential,
                form,
                via,
                decision,
            } => {
                let e = self.guard.event_with(
                    &self.ctx,
                    credential,
                    Some(decision),
                    [
                        ("form".to_owned(), Value::String(label(form, "form"))),
                        ("via".to_owned(), Value::String(via.clone())),
                    ]
                    .into_iter()
                    .collect(),
                );
                self.pump.push(e);
            }
            RedisEventKind::ClientInfo {
                source,
                protocol,
                name,
                lib_name,
                lib_ver,
            } => {
                let mut detail = DatabaseDetail {
                    system: Some(PROTOCOL.into()),
                    command: Some("client_info".into()),
                    application_name: name
                        .as_ref()
                        .or(lib_name.as_ref())
                        .map(|a| capped(&arg_text(a))),
                    client_version: lib_ver.as_ref().map(|a| capped(&arg_text(a))),
                    ..DatabaseDetail::default()
                };
                detail
                    .extra
                    .insert("source".into(), Value::String(label(source, "source")));
                if let Some(p) = protocol {
                    detail
                        .extra
                        .insert("hello_protocol".into(), Value::String(capped(p)));
                }
                for (k, v) in [
                    ("client_name", name),
                    ("lib_name", lib_name),
                    ("lib_ver", lib_ver),
                ] {
                    if let Some(a) = v {
                        detail.extra.insert(k.into(), arg_json(a));
                    }
                }
                self.pump
                    .push(self.ctx.emitter.event(Payload::Database(detail)));
            }
            RedisEventKind::Persistence { .. } => self.persisted(ev),
            RedisEventKind::ConfigSet {
                param,
                value,
                accepted,
            } => {
                let p = arg_text(param);
                let secret = matches!(
                    p.to_ascii_lowercase().as_str(),
                    "requirepass" | "masterauth"
                ) || value
                    .text
                    .as_deref()
                    .is_some_and(|t| self.guard.reveals_text(t));
                let value = if secret {
                    redacted(value)
                } else {
                    value.clone()
                };
                self.anomaly(
                    "config_set",
                    &format!("CONFIG SET {p} (session-local)"),
                    &[
                        ("param", arg_json(param)),
                        ("value", arg_json(&value)),
                        ("accepted", json!(accepted)),
                    ],
                );
            }
            RedisEventKind::ReplicationRequest {
                command,
                host,
                port,
                reset,
            } => {
                if !*reset {
                    self.outbound("replication_target", command, host, Some(port));
                }
            }
            RedisEventKind::ModuleLoad {
                subcommand,
                path,
                args,
            } => self.anomaly(
                "module_load",
                &format!("MODULE {subcommand} {}; nothing was loaded", arg_text(path)),
                &[
                    ("path", arg_json(path)),
                    ("args", Value::Array(args.iter().map(arg_json).collect())),
                ],
            ),
            RedisEventKind::Script { .. } => self.script(ev),
            RedisEventKind::Admin { command, args } => self.admin(command, args),
            RedisEventKind::Monitor => self.anomaly("monitor", "MONITOR entered", &[]),
            RedisEventKind::Subscribe { .. }
            | RedisEventKind::Publish { .. }
            | RedisEventKind::Miss { .. } => {}
            RedisEventKind::ProtocolError { error, input_hex } => self.anomaly(
                "protocol_error",
                &label(error, "kind"),
                &[
                    ("error", serde_json::to_value(error).unwrap_or(Value::Null)),
                    ("input_hex", Value::String(input_hex.clone())),
                ],
            ),
            RedisEventKind::Anomaly { kind, detail } => {
                self.anomaly(&label(kind, "kind"), detail, &[]);
            }
            RedisEventKind::ProtectedModeRefusal => {
                self.anomaly("protected_mode_refusal", "refused by protected mode", &[]);
            }
        }
    }

    /// An anomaly of the service itself (keyspace load or save).
    pub fn service_anomaly(&self, code: &str, detail: &str) {
        self.anomaly(code, detail, &[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(t: &str) -> Arg {
        Arg::new(t.as_bytes(), 256)
    }

    #[test]
    fn secret_arguments_are_located() {
        assert_eq!(secret_positions("auth", &[a("u"), a("p")]), vec![0, 1]);
        assert_eq!(
            secret_positions(
                "HELLO",
                &[a("3"), a("AUTH"), a("u"), a("p"), a("SETNAME"), a("n")]
            ),
            vec![3]
        );
        assert_eq!(
            secret_positions(
                "migrate",
                &[
                    a("h"),
                    a("1"),
                    a(""),
                    a("0"),
                    a("5"),
                    a("AUTH2"),
                    a("u"),
                    a("p")
                ]
            ),
            vec![7]
        );
        assert_eq!(
            secret_positions(
                "config",
                &[a("SET"), a("requirepass"), a("x"), a("dir"), a("/")]
            ),
            vec![2]
        );
        assert_eq!(
            secret_positions("acl", &[a("SETUSER"), a("bob"), a(">pw"), a("on")]),
            vec![2]
        );
        assert!(secret_positions("get", &[a("k")]).is_empty());
        assert!(secret_positions("HELLO", &[a("AUTH")]).len() == 1);
    }

    proptest::proptest! {
        #[test]
        fn locating_secrets_never_panics(words in proptest::collection::vec(".{0,8}", 0..12), name in ".{0,8}") {
            let args: Vec<Arg> = words.iter().map(|w| a(w)).collect();
            for i in secret_positions(&name, &args) {
                proptest::prop_assert!(i <= args.len().saturating_add(2));
            }
        }
    }
}
