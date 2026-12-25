//! The FTP control-connection state machine.

use std::borrow::Cow;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env, TlsSummary,
};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use crate::command::{self, EprtError, EpsvArg};
use crate::control::{Control, EXCERPT, Line, LineLimit, StreamError};
use crate::data::{AddressFamily, PassiveListener, PassiveRequest, pasv_tuple};
use crate::events::{
    AnomalyKind, DataDirection, EndReason, FsOp, FtpEvent, FtpEventKind, LineEndingSeen, TlsOutcome,
};
use crate::framing::{Form, Mode};
use crate::fs::{DirEntry, FileKind, FsError, FtpFileSystem, Walk};
use crate::handler::{FtpHandler, UnixIdentity};
use crate::hello::{self, FirstBytes};
use crate::listing::{self, MlsKind};
use crate::path::{self, FtpPath, PathShape};
use crate::persona::{
    AccountCheck, AfterAuthInput, Announce, AnonymousPassword, EbcdicNewline, EmptyArgument,
    EprtParse, ExtraInput, FlushPolicy, FtpPersona, KNOWN_VERBS, ListArgument, MlstPath, MlstRules,
    OkFail, OverLongLine, SiteChmod, SiteCopy, SiteCopyCommand, format_unix,
};
use crate::reply::Reply;
use crate::site::{CopyError, SiteVerb, symbolic_mode};
use crate::template::{RenderContext, TransferView};
use crate::{FtpSummary, SERVICE};

/// Whether `user` is listed in the accounts file of `c`, and whether in its denied file.
async fn account(fs: Arc<dyn FtpFileSystem>, c: &AccountCheck, user: &[u8]) -> (bool, bool) {
    let read = async |path: &str| {
        let path = FtpPath::parse(path);
        fs.read(&path, 0, 65_536).await.unwrap_or_default()
    };
    let known = read(&c.accounts_file)
        .await
        .split(|&b| b == b'\n')
        .any(|l| l.split(|&b| b == b':').next() == Some(user));
    let denied = match &c.denied_file {
        Some(path) => read(path)
            .await
            .split(|&b| b == b'\n')
            .any(|l| !l.starts_with(b"#") && l.trim_ascii() == user),
        None => false,
    };
    (known, denied)
}

/// The verbs whose argument is a path, for `paths.tilde.rewrites_argument`.
const PATH_VERBS: &[&str] = &[
    "APPE", "CWD", "DELE", "LIST", "MKD", "NLST", "RETR", "RMD", "RNFR", "RNTO", "SIZE", "STOR",
    "STOU", "XCWD", "XMKD", "XRMD",
];
/// Most events held back until the command of a running transfer is recorded.
const MAX_DEFERRED: usize = 64;
/// Most reply codes recorded per command event.
const MAX_REPLY_CODES: usize = 16;
/// Most active targets kept in the summary.
const MAX_TARGETS: usize = 32;

/// What a write does, as `unix_writes` judges it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// A file is made or its content written.
    Content,
    /// A directory entry is made, removed or renamed.
    Entry,
}

/// What the loop does next.
#[derive(Debug)]
pub(crate) enum Flow {
    Continue,
    Close(EndReason),
}

/// Per-reply template values beyond the session ones.
#[derive(Default, Clone, Copy)]
pub(crate) struct Extra<'a> {
    pub path: Option<&'a [u8]>,
    pub arg: Option<&'a [u8]>,
    pub size: Option<u64>,
    pub offset: Option<u64>,
    pub mtime: Option<&'a str>,
    pub command: Option<&'a str>,
    pub command_raw: Option<&'a [u8]>,
    pub operand: Option<&'a [u8]>,
    pub site_arg: Option<&'a [u8]>,
    pub reason: Option<&'a str>,
    pub pasv: Option<&'a str>,
    pub port: Option<u16>,
    pub address: Option<&'a str>,
    pub bytes: Option<u64>,
    pub facts: Option<&'a str>,
    pub target: Option<&'a str>,
    pub session_bytes: Option<u64>,
    pub transfer: Option<TransferView<'a>>,
    /// `{user}`, where it is not the name given.
    pub user: Option<&'a [u8]>,
}

pub(crate) enum LoginState {
    None,
    User { raw: Vec<u8>, anonymous: bool },
    In { principal: String },
}

pub(crate) enum DataSetup {
    None,
    Passive {
        listener: Box<dyn PassiveListener>,
    },
    Active {
        target: SocketAddr,
    },
    /// A refusal ended the passive connection: the next transfer moves nothing. The
    /// connection that was waiting is kept half closed until another setup replaces this.
    Spent {
        _held: Option<BoxedIo>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XferType {
    Ascii,
    Image,
}

/// How long a refused transfer looks for a data connection that is already there.
const SPENT_ACCEPT: Duration = Duration::from_millis(20);

/// Why `SIZE` or `MDTM` has no answer.
enum StatFail {
    /// The argument.
    Path(PathFail),
    /// A directory.
    Directory,
    /// The filesystem.
    Fs(FsError),
}

/// Why a path argument cannot be used.
enum PathFail {
    /// No argument and the persona has a reply for that.
    Missing,
    /// The path cannot exist.
    Invalid,
}

pub(crate) struct Session {
    pub conn: ConnInfo,
    pub persona: Arc<FtpPersona>,
    pub handler: Arc<dyn FtpHandler>,
    pub env: Arc<dyn Env>,
    pub ctl: Control,
    pub start: Duration,
    pub deadline: Instant,
    pub login_deadline: Option<Instant>,
    pub seq: u64,
    pub login: LoginState,
    pub user_raw: Option<Vec<u8>>,
    /// The name of the last `USER` line that was recorded and not served: it goes with the
    /// passwords of such lines and changes nothing in the session.
    unserved_user: Option<Vec<u8>>,
    pub failed_logins: u32,
    pub fs: Option<Arc<dyn FtpFileSystem>>,
    pub root: FtpPath,
    pub cwd: FtpPath,
    pub writable: bool,
    pub upload_dirs: Vec<FtpPath>,
    pub xtype: XferType,
    /// `MODE`, `STRU R` and the line end of `TYPE E`, where the persona offers them.
    pub mode: Mode,
    pub record: bool,
    pub ebcdic: Option<u8>,
    pub rest: u64,
    pub rnfr: Option<FtpPath>,
    /// Set by `RNFR` until `RNTO` where `commands.rnfr_pending` holds other commands off.
    rnfr_gate: bool,
    /// Source named by `SITE CPFR`.
    pub cpfr: Option<FtpPath>,
    /// The verb of the current command as the client wrote it (upper-cased, before aliases).
    given_verb: String,
    /// The verb being served, after aliases (what `paths.tilde` goes by).
    active_verb: String,
    /// When the session last logged in or finished a data transfer.
    pub last_transfer: Instant,
    /// The data connection never came and the persona closes the session for that.
    pub data_timed_out: bool,
    pub tls: Option<TlsSummary>,
    pub pbsz: bool,
    pub prot_private: bool,
    pub data: DataSetup,
    pub epsv_all: bool,
    pub mlst_enabled: Vec<bool>,
    pub replies_this_cmd: Vec<u16>,
    pub path_anomaly_sent: bool,
    /// Input was still unprocessed when the session ended.
    pub unread_at_close: bool,
    /// Events emitted after the current command's event (an `ABOR` read during a transfer).
    pub deferred: Vec<FtpEventKind>,
    // Summary counters.
    pub commands: u32,
    pub credentials: u32,
    pub listings: u32,
    pub downloads: u32,
    pub uploads: u32,
    pub bytes_downloaded: u64,
    pub bytes_uploaded: u64,
    /// Bytes moved on data connections, listings included (`{session_bytes}`).
    pub data_bytes: u64,
    /// The peer of the data connection in use.
    pub data_peer: Option<(Option<SocketAddr>, DataDirection)>,
    /// Running a command that arrived during a transfer.
    nested: bool,
    pub active_targets: Vec<SocketAddr>,
    pub anonymous: bool,
    /// Refusals sent by the pre-login gate.
    pub pre_rejections: u32,
    /// `SITE UMASK` value.
    pub umask: u32,
    /// Unix identity of the principal, when permissions are enforced.
    pub unix: Option<UnixIdentity>,
    /// Home directory of the principal (full path).
    pub home: FtpPath,
    /// Clients connected when the session started.
    pub client_count: u32,
}

impl Session {
    pub fn new(
        io: rsh_base::BoxedIo,
        conn: ConnInfo,
        persona: Arc<FtpPersona>,
        handler: Arc<dyn FtpHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let l = &persona.limits;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(l.max_session_secs);
        let ctl = Control::new(
            io,
            Arc::clone(&handler),
            l.max_session_input_bytes,
            Duration::from_secs(l.write_timeout_secs),
            deadline,
        );
        let login_deadline = persona
            .timeouts
            .login_secs
            .map(|s| now + Duration::from_secs(s));
        let mlst_enabled = persona
            .mlst
            .as_ref()
            .map(|m| m.facts.iter().map(|f| f.default).collect())
            .unwrap_or_default();
        let start = env.monotonic();
        let tls = conn.tls.clone();
        let prot_private =
            tls.is_some() && persona.tls.as_ref().is_some_and(|t| t.implicit_private);
        let umask = persona
            .commands
            .site
            .as_ref()
            .and_then(|s| s.umask.as_ref())
            .map(|u| u.initial)
            .or(persona.login.umask)
            .unwrap_or(0);
        let client_count = handler.client_count(&conn);
        Self {
            conn,
            persona,
            handler,
            env,
            ctl,
            start,
            deadline,
            login_deadline,
            seq: 0,
            login: LoginState::None,
            user_raw: None,
            unserved_user: None,
            failed_logins: 0,
            fs: None,
            root: FtpPath::root(),
            cwd: FtpPath::root(),
            writable: false,
            upload_dirs: Vec::new(),
            xtype: XferType::Ascii,
            mode: Mode::Stream,
            record: false,
            ebcdic: None,
            rest: 0,
            rnfr: None,
            rnfr_gate: false,
            cpfr: None,
            given_verb: String::new(),
            active_verb: String::new(),
            last_transfer: Instant::now(),
            data_timed_out: false,
            pbsz: tls.is_some(),
            tls,
            prot_private,
            data: DataSetup::None,
            epsv_all: false,
            mlst_enabled,
            replies_this_cmd: Vec::new(),
            path_anomaly_sent: false,
            unread_at_close: false,
            deferred: Vec::new(),
            commands: 0,
            credentials: 0,
            listings: 0,
            downloads: 0,
            uploads: 0,
            bytes_downloaded: 0,
            bytes_uploaded: 0,
            data_bytes: 0,
            data_peer: None,
            nested: false,
            active_targets: Vec::new(),
            anonymous: false,
            pre_rejections: 0,
            umask,
            unix: None,
            home: FtpPath::root(),
            client_count,
        }
    }

    pub(crate) fn emit(&mut self, kind: FtpEventKind) {
        let elapsed = self.env.monotonic().saturating_sub(self.start);
        let ev = FtpEvent {
            seq: self.seq,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            kind,
        };
        self.seq = self.seq.saturating_add(1);
        self.handler.on_event(&self.conn, &ev);
    }

    pub(crate) fn anomaly(&mut self, kind: AnomalyKind, detail: &str, raw: Option<&[u8]>) {
        self.emit(FtpEventKind::Anomaly {
            kind,
            detail: detail.to_owned(),
            raw: raw.map(|r| r.get(..r.len().min(EXCERPT)).unwrap_or(&[]).to_vec()),
            shapes: Vec::new(),
        });
    }

    fn principal(&self) -> Option<&str> {
        match &self.login {
            LoginState::In { principal, .. } => Some(principal),
            _ => None,
        }
    }

    /// The principal, or empty before login.
    /// How data travels on the data connection.
    pub(crate) fn form(&self) -> Form {
        Form {
            mode: self.mode,
            record: self.record,
            ebcdic: self.ebcdic,
            text: self.xtype == XferType::Ascii,
        }
    }

    pub(crate) fn principal_name(&self) -> String {
        self.principal().unwrap_or_default().to_owned()
    }

    pub(crate) fn logged_in(&self) -> bool {
        matches!(self.login, LoginState::In { .. })
    }

    /// The jail view of a full path.
    pub(crate) fn display(&self, p: &FtpPath) -> Vec<u8> {
        p.relative_to(&self.root).to_bytes()
    }

    pub(crate) fn now_unix(&self) -> i64 {
        i64::try_from(rsh_base::unix_seconds(self.env.as_ref())).unwrap_or(i64::MAX)
    }

    pub(crate) fn render(&self, r: &Reply, x: &Extra<'_>) -> Vec<u8> {
        let cwd = self.display(&self.cwd);
        let words = self
            .persona
            .commands
            .stat
            .as_ref()
            .and_then(|s| s.words.as_ref());
        let ctx = RenderContext {
            type_word: words.map(|w| match self.xtype {
                XferType::Ascii if self.ebcdic.is_some() => {
                    w.ebcdic.as_ref().unwrap_or(&w.ascii).as_str()
                }
                XferType::Ascii => w.ascii.as_str(),
                XferType::Image => w.binary.as_str(),
            }),
            control_word: words.map(|w| {
                if self.tls.is_some() {
                    w.control_tls.as_str()
                } else {
                    w.control_plain.as_str()
                }
            }),
            data_word: words.map(|w| {
                if self.prot_private {
                    w.data_private.as_str()
                } else {
                    w.data_clear.as_str()
                }
            }),
            client_count: Some(self.client_count),
            umask: Some(self.umask),
            user: x.user.or(self.user_raw.as_deref()),
            principal: self.principal(),
            cwd: Some(&cwd),
            path: x.path,
            arg: x.arg,
            size: x.size,
            offset: x.offset,
            mtime: x.mtime,
            command: x.command,
            operand: x.operand,
            site_arg: x.site_arg,
            reason: x.reason,
            session_bytes: x.session_bytes.or(Some(self.data_bytes)),
            transfer: x.transfer,
            stop_at_newline: self.persona.wire.echo_stops_at_newline,
            echo_max: self
                .persona
                .wire
                .echo_max_bytes
                .unwrap_or(crate::MAX_ECHO_BYTES),
            pasv: x.pasv,
            port: x.port,
            address: x.address,
            bytes: x.bytes,
            facts: x.facts,
            command_raw: x.command_raw,
            target: x.target,
            ..RenderContext::new(
                self.env.as_ref(),
                &self.conn,
                &self.persona.identity.hostname,
                self.persona.date_format.as_ref(),
            )
        };
        r.render(&ctx, self.persona.wire.reply_line_ending)
    }

    /// Sends a reply. Returns `Close` if the reply closes the connection or cannot be written.
    pub(crate) async fn reply(&mut self, r: &Reply, x: &Extra<'_>) -> Flow {
        if r.delay_ms > 0 {
            if let Err(e) = self.ctl.flush().await {
                return Flow::Close(stream_end(e));
            }
            tokio::time::sleep(Duration::from_millis(r.delay_ms)).await;
        }
        let bytes = self.render(r, x);
        self.queue_raw(&bytes, r.code);
        let flush = self.persona.wire.pipelining.flush == FlushPolicy::EachReply
            || self.ctl.buffered() == 0;
        if flush && let Err(e) = self.ctl.flush().await {
            return Flow::Close(stream_end(e));
        }
        if r.close {
            return Flow::Close(EndReason::PolicyClose);
        }
        Flow::Continue
    }

    /// Queues already-rendered reply bytes.
    pub(crate) fn queue_raw(&mut self, bytes: &[u8], code: u16) {
        self.ctl.queue(bytes);
        if self.replies_this_cmd.len() < MAX_REPLY_CODES {
            self.replies_this_cmd.push(code);
        }
    }

    /// Sends a reply and closes afterwards whatever it says.
    pub(crate) async fn reply_then_close(&mut self, r: Option<&Reply>, reason: EndReason) -> Flow {
        if let Some(r) = r {
            let r = r.clone();
            if let Flow::Close(EndReason::Io { error }) = self.reply(&r, &Extra::default()).await {
                return Flow::Close(EndReason::Io { error });
            }
        }
        Flow::Close(reason)
    }

    pub async fn run(mut self) -> FtpSummary {
        let tls = self.tls.is_some();
        self.emit(FtpEventKind::SessionStart { tls });
        let reason = self.serve().await;
        self.emit(FtpEventKind::SessionEnd(reason.clone()));
        let reset_connection = self.persona.wire.unread_input_resets
            && self.unread_at_close
            && !matches!(
                reason,
                EndReason::ClientClosed | EndReason::WriteTimeout | EndReason::Io { .. }
            );
        let close_notify = self.persona.tls.as_ref().is_none_or(|t| t.close_notify);
        if self.tls.is_some() && !close_notify {
            self.ctl.close_without_shutdown().await;
        } else {
            let release = Duration::from_micros(self.persona.timeouts.close_release_us);
            self.ctl.close(release).await;
        }
        let elapsed = self.env.monotonic().saturating_sub(self.start);
        FtpSummary {
            end_reason: reason,
            reset_connection,
            user: self
                .user_raw
                .as_ref()
                .or(self.unserved_user.as_ref())
                .map(|u| String::from_utf8_lossy(u).into_owned()),
            authenticated_as: self.principal().map(str::to_owned),
            anonymous: self.anonymous,
            tls: self.tls.clone(),
            commands: self.commands,
            credentials: self.credentials,
            failed_logins: self.failed_logins,
            listings: self.listings,
            downloads: self.downloads,
            uploads: self.uploads,
            bytes_downloaded: self.bytes_downloaded,
            bytes_uploaded: self.bytes_uploaded,
            active_targets: self.active_targets.clone(),
            bytes_in: self.ctl.bytes_in,
            bytes_out: self.ctl.bytes_out,
            peak_buffered: self.ctl.peak,
            duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        }
    }

    async fn serve(&mut self) -> EndReason {
        let reason = self.converse().await;
        // Looked at before the leftover is taken for the record.
        self.unread_at_close = self.ctl.buffered() > 0;
        self.unserved_input(&reason).await;
        reason
    }

    async fn converse(&mut self) -> EndReason {
        let p = Arc::clone(&self.persona);
        if p.greeting.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(p.greeting.delay_ms)).await;
        }
        if let Flow::Close(r) = self.reply(&p.greeting.reply, &Extra::default()).await {
            return r;
        }
        loop {
            if let Flow::Close(r) = self.next_command().await {
                return r;
            }
        }
    }

    /// The session limit, or the login limit when that comes first and nobody is logged in.
    fn read_deadline(&self) -> Instant {
        let session = match self.login_deadline {
            Some(d) if !self.logged_in() => d.min(self.deadline),
            _ => self.deadline,
        };
        self.no_transfer_deadline()
            .map_or(session, |d| d.min(session))
    }

    fn no_transfer_deadline(&self) -> Option<Instant> {
        let secs = self.persona.timeouts.no_transfer_secs?;
        self.logged_in()
            .then(|| self.last_transfer + Duration::from_secs(secs))
    }

    async fn next_command(&mut self) -> Flow {
        let p = Arc::clone(&self.persona);
        self.ctl.set_deadline(self.read_deadline());
        let timeout = Duration::from_secs(p.timeouts.idle_secs);
        let limit = self.line_limit();
        match self.ctl.read_line(limit, timeout, p.wire.line_ending).await {
            Ok(line) => self.handle_line(line).await,
            Err(StreamError::Timeout) => {
                let now = Instant::now();
                if now >= self.deadline {
                    self.reply_then_close(p.replies.session_limit.as_ref(), EndReason::SessionLimit)
                        .await
                } else if self.no_transfer_deadline().is_some_and(|d| now >= d) {
                    self.reply_then_close(
                        p.replies.no_transfer_timeout.as_ref(),
                        EndReason::IdleTimeout,
                    )
                    .await
                } else if !self.logged_in() && self.login_deadline.is_some_and(|d| now >= d) {
                    self.reply_then_close(p.replies.login_timeout.as_ref(), EndReason::LoginTimeout)
                        .await
                } else {
                    self.reply_then_close(p.replies.idle_timeout.as_ref(), EndReason::IdleTimeout)
                        .await
                }
            }
            Err(StreamError::Eof { partial }) => {
                // The line was never finished: nothing was asked about it.
                self.partial_line(&partial, false);
                Flow::Close(EndReason::ClientClosed)
            }
            Err(StreamError::Shutdown) => {
                self.reply_then_close(p.replies.shutdown.as_ref(), EndReason::Shutdown)
                    .await
            }
            Err(e) => Flow::Close(stream_end(e)),
        }
    }

    async fn handle_line(&mut self, mut line: Line) -> Flow {
        let p = Arc::clone(&self.persona);
        if p.wire.strip_trailing_crs && !line.too_long {
            while line.content.last() == Some(&b'\r') {
                line.content.pop();
            }
        }
        self.commands = self.commands.saturating_add(1);
        self.replies_this_cmd.clear();
        self.path_anomaly_sent = false;
        self.line_anomalies(&line);
        let mut redacted = false;
        let mut verb_for_event = String::new();
        let credentials = self.credentials;
        let flow = 'cmd: {
            if line.too_long {
                self.over_long_anomaly(&line);
                match &p.limits.over_long_line {
                    OverLongLine::Reply { reply } => {
                        break 'cmd self.reply(reply, &Extra::default()).await;
                    }
                    OverLongLine::Disconnect { reply } => {
                        break 'cmd self
                            .reply_then_close(reply.as_ref(), EndReason::PolicyClose)
                            .await;
                    }
                    OverLongLine::Truncate => {}
                    OverLongLine::Discard { close_above } => {
                        break 'cmd match close_above {
                            Some(max) if line.length > *max => Flow::Close(EndReason::PolicyClose),
                            _ => Flow::Continue,
                        };
                    }
                }
            }
            let telnet = command::strip_telnet(&line.content, p.wire.telnet);
            self.telnet_anomaly(&telnet.sequences);
            if !telnet.reply.is_empty() {
                self.ctl.queue(&telnet.reply);
            }
            let parsed = command::split(&telnet.cleaned, &p.wire);
            if let Some(c) = &p.silent_close
                && (c.verbs.iter().any(|v| v.as_bytes() == parsed.verb_raw)
                    || c.prefixes
                        .iter()
                        .any(|v| telnet.cleaned.starts_with(v.as_bytes())))
            {
                verb_for_event = parsed.verb.clone().unwrap_or_default();
                break 'cmd Flow::Close(EndReason::PolicyClose);
            }
            let spaced =
                p.wire.leading_space_is_empty_line && telnet.cleaned.first() == Some(&b' ');
            if spaced || (parsed.verb_raw.is_empty() && parsed.arg.is_none()) {
                break 'cmd match &p.replies.empty_line {
                    Some(r) => self.reply(r, &Extra::default()).await,
                    None => Flow::Continue,
                };
            }
            let Some(verb) = parsed.verb.clone() else {
                self.binary_verb_anomaly(&parsed.verb_raw);
                // Upper-cased like any verb, and echoed byte for byte.
                let shown = parsed.verb_raw.to_ascii_uppercase();
                let x = Extra {
                    command_raw: Some(&shown),
                    ..Extra::default()
                };
                if self.logged_in() {
                    break 'cmd self.reply(&p.replies.unknown_command, &x).await;
                }
                let r = p
                    .pre_login
                    .unknown
                    .clone()
                    .unwrap_or_else(|| p.replies.unknown_command.clone());
                break 'cmd self.pre_login_refusal(&r, &x).await;
            };
            self.given_verb.clone_from(&verb);
            let verb = p.aliases.get(&verb).cloned().unwrap_or(verb);
            verb_for_event.clone_from(&verb);
            self.active_verb.clone_from(&verb);
            self.argument_anomaly(&verb, parsed.arg.as_deref());
            if verb == "PASS" {
                redacted = true;
            }
            if self.rnfr_gate
                && let Some(pending) = &p.commands.rnfr_pending
            {
                if !pending.allowed.contains(&verb) {
                    if pending.ends.contains(&verb) {
                        self.rnfr = None;
                    }
                    let x = Extra {
                        arg: parsed.arg.as_deref(),
                        command: Some(&verb),
                        ..Extra::default()
                    };
                    break 'cmd self.reply(&pending.reply, &x).await;
                }
                // `RNTO` ends the wait whatever it says: without a name it is answered by
                // its form, and the name is forgotten.
                if verb == "RNTO" {
                    self.rnfr_gate = false;
                    if parsed.arg.is_none() {
                        self.rnfr = None;
                    }
                }
            }
            if verb != "RNTO" && !p.commands.rnfr_persists {
                self.rnfr = None;
            }
            if let Some(d) = p.command_delays.get(&verb) {
                let delay = d.pick(self.env.as_ref());
                if !delay.is_zero() {
                    if let Err(e) = self.ctl.flush().await {
                        break 'cmd Flow::Close(stream_end(e));
                    }
                    tokio::time::sleep(delay).await;
                }
            }
            // A password is never refused for what it holds.
            if verb != "PASS"
                && let Some(f) = &p.argument_filter
                && let Some(a) = parsed.arg.as_deref()
                && contains_in_order(a, &f.contains_in_order)
            {
                let x = Extra {
                    arg: Some(a),
                    command: Some(&verb),
                    ..Extra::default()
                };
                if f.drops_data {
                    self.drop_data_setup().await;
                }
                break 'cmd self.reply(&f.reply, &x).await;
            }
            if let Some(r) = p.custom_commands.get(&verb) {
                let x = Extra {
                    arg: parsed.arg.as_deref(),
                    command: Some(&verb),
                    ..Extra::default()
                };
                break 'cmd self.reply(r, &x).await;
            }
            let rewritten = parsed
                .arg
                .as_deref()
                .filter(|_| p.paths.tilde.rewrites_argument && PATH_VERBS.contains(&verb.as_str()))
                .map(|a| self.expand_home(a).into_owned());
            self.dispatch(&verb, rewritten.as_deref().or(parsed.arg.as_deref()))
                .await
        };
        // `PASS` behind a space or a tab is not read as one, and still carries a password.
        let misread = (!redacted).then(|| misread_pass(&line.content)).flatten();
        redacted |= misread.is_some();
        let raw = if redacted {
            let mut r = line.content.clone();
            let at = misread.or_else(|| r.iter().position(|&b| b == b' ').map(|sp| sp + 1));
            if let Some(at) = at {
                let password = r.split_off(at);
                // Refused without a check (no USER, already logged in, TLS required).
                if self.credentials == credentials && !password.is_empty() {
                    self.refused_password(password, true);
                }
            }
            r
        } else {
            line.content.clone()
        };
        let replies = std::mem::take(&mut self.replies_this_cmd);
        let event = FtpEventKind::Command {
            verb: verb_for_event,
            raw,
            redacted,
            line_ending: line.ending,
            replies,
            served: true,
        };
        if self.nested {
            // Recorded after the command of the transfer it interrupted.
            self.defer(event);
            return flow;
        }
        self.emit(event);
        for ev in std::mem::take(&mut self.deferred) {
            self.emit(ev);
        }
        if matches!(flow, Flow::Continue)
            && p.wire.pipelining.extra_input == ExtraInput::Discard
            && self.ctl.buffered() > 0
        {
            self.record_discarded();
        }
        flow
    }

    /// Holds a record back until the command of the running transfer is made. A flood of
    /// commands during one transfer is not held in memory: its records are made then.
    pub(crate) fn defer(&mut self, event: FtpEventKind) {
        self.deferred.push(event);
        if self.deferred.len() >= MAX_DEFERRED {
            for ev in std::mem::take(&mut self.deferred) {
                self.emit(ev);
            }
        }
    }

    /// Runs a command that arrived during a transfer. The future is boxed: a command runs a
    /// transfer, and a transfer runs commands (never one that starts another transfer).
    pub(crate) fn serve_nested<'a>(
        &'a mut self,
        line: Line,
    ) -> Pin<Box<dyn Future<Output = Flow> + Send + 'a>> {
        Box::pin(async move {
            let replies = std::mem::take(&mut self.replies_this_cmd);
            let given = self.given_verb.clone();
            let active = self.active_verb.clone();
            let path_sent = self.path_anomaly_sent;
            self.nested = true;
            let flow = self.handle_line(line).await;
            self.nested = false;
            self.replies_this_cmd = replies;
            self.given_verb = given;
            self.active_verb = active;
            self.path_anomaly_sent = path_sent;
            flow
        })
    }

    fn line_limit(&self) -> LineLimit {
        let l = &self.persona.limits;
        LineLimit {
            max: l.line_max,
            with_terminator: l.line_max_includes_terminator,
            immediate: l.over_long_line_immediate
                && matches!(l.over_long_line, OverLongLine::Disconnect { .. }),
        }
    }

    /// What is odd in the bytes of a line, whatever its command.
    fn line_anomalies(&mut self, line: &Line) {
        if line.ending == LineEndingSeen::Lf {
            self.anomaly(
                AnomalyKind::BareLfLineEnding,
                "command line ended by LF without CR",
                Some(&line.content),
            );
        }
        if line.content.contains(&0) {
            self.anomaly(
                AnomalyKind::NulByte,
                "NUL byte in command line",
                Some(&line.content),
            );
        }
        if line.content.contains(&b'\r') {
            self.anomaly(
                AnomalyKind::BareCr,
                "CR inside a command line",
                Some(&line.content),
            );
        }
    }

    fn over_long_anomaly(&mut self, line: &Line) {
        self.anomaly(
            AnomalyKind::OverLongLine,
            &format!(
                "{} bytes, limit {}",
                line.length, self.persona.limits.line_max
            ),
            Some(&line.content),
        );
    }

    fn telnet_anomaly(&mut self, sequences: &[Vec<u8>]) {
        if let Some(first) = sequences.first() {
            let detail = format!("{} Telnet sequence(s)", sequences.len());
            self.anomaly(AnomalyKind::TelnetSequence, &detail, Some(first));
        }
    }

    fn binary_verb_anomaly(&mut self, verb_raw: &[u8]) {
        self.anomaly(
            AnomalyKind::BinaryVerb,
            "verb is not printable ASCII",
            Some(verb_raw),
        );
    }

    fn argument_anomaly(&mut self, verb: &str, arg: Option<&[u8]>) {
        if let Some(a) = arg
            && a.len() > self.persona.limits.argument_anomaly_len
        {
            self.anomaly(
                AnomalyKind::OversizedArgument,
                &format!("{verb}: {} bytes", a.len()),
                Some(a),
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // Input that is recorded and not served
    // -----------------------------------------------------------------------------------------

    /// The session is over. What the client had sent and the server will not serve is still
    /// recorded: the lines already received, and, when the client is gone, those that arrive
    /// within `limits.close_grace_ms` and `close_grace_bytes`. Nothing is answered or run.
    async fn unserved_input(&mut self, reason: &EndReason) {
        let p = Arc::clone(&self.persona);
        self.ctl.discard_output();
        // A client is gone when the session ends for that. Otherwise the server ended it, and
        // reading on would change how the connection closes.
        let gone = matches!(
            reason,
            EndReason::ClientClosed | EndReason::WriteTimeout | EndReason::Io { .. }
        );
        let grace = Duration::from_millis(p.limits.close_grace_ms);
        if gone && !grace.is_zero() {
            self.ctl
                .read_on(Instant::now() + grace, p.limits.close_grace_bytes);
        } else {
            self.ctl.stop_reading();
        }
        let limit = self.line_limit();
        loop {
            match self.ctl.read_line(limit, grace, p.wire.line_ending).await {
                Ok(line) => self.record_line(&line),
                Err(StreamError::Eof { partial }) => {
                    self.partial_line(&partial, false);
                    break;
                }
                Err(_) => {
                    let partial = self.ctl.take_partial();
                    self.partial_line(&partial, false);
                    break;
                }
            }
        }
    }

    /// Records the input behind a command that the persona's server drops unread.
    fn record_discarded(&mut self) {
        let p = Arc::clone(&self.persona);
        let limit = self.line_limit();
        while let Some(line) = self.ctl.buffered_line(limit, p.wire.line_ending) {
            self.record_line(&line);
        }
        let partial = self.ctl.take_partial();
        self.partial_line(&partial, false);
    }

    /// One line received and not served.
    fn record_line(&mut self, line: &Line) {
        let p = Arc::clone(&self.persona);
        let mut content = line.content.clone();
        if p.wire.strip_trailing_crs && !line.too_long {
            while content.last() == Some(&b'\r') {
                content.pop();
            }
        }
        let line = Line {
            content,
            ..line.clone()
        };
        self.commands = self.commands.saturating_add(1);
        self.line_anomalies(&line);
        if line.too_long {
            self.over_long_anomaly(&line);
        }
        let telnet = command::strip_telnet(&line.content, p.wire.telnet);
        self.telnet_anomaly(&telnet.sequences);
        let parsed = command::split(&telnet.cleaned, &p.wire);
        let verb = match parsed.verb {
            Some(v) => p.aliases.get(&v).cloned().unwrap_or(v),
            None => {
                if !parsed.verb_raw.is_empty() {
                    self.binary_verb_anomaly(&parsed.verb_raw);
                }
                String::new()
            }
        };
        self.argument_anomaly(&verb, parsed.arg.as_deref());
        if verb == "USER" {
            // The name the password behind it goes with.
            self.unserved_user.clone_from(&parsed.arg);
        }
        let mut raw = line.content.clone();
        let misread = (verb != "PASS").then(|| misread_pass(&raw)).flatten();
        let redacted = verb == "PASS" || misread.is_some();
        if redacted {
            let at = misread.or_else(|| raw.iter().position(|&b| b == b' ').map(|sp| sp + 1));
            if let Some(at) = at {
                let password = raw.split_off(at);
                if !password.is_empty() {
                    self.refused_password(password, false);
                }
            }
        }
        self.emit(FtpEventKind::Command {
            verb,
            raw,
            redacted,
            line_ending: line.ending,
            replies: Vec::new(),
            served: false,
        });
    }

    /// A line the client did not finish. A password begun in it is reported as one, and cut
    /// from what the anomaly quotes.
    fn partial_line(&mut self, partial: &[u8], served: bool) {
        if partial.is_empty() {
            return;
        }
        let cleaned = command::strip_telnet(partial, self.persona.wire.telnet).cleaned;
        let password_at = misread_pass(&cleaned);
        let quoted = match password_at {
            Some(at) => cleaned.get(..at).unwrap_or_default(),
            None => partial,
        };
        self.anomaly(
            AnomalyKind::UnterminatedLine,
            "connection closed in the middle of a line",
            Some(quoted),
        );
        if let Some(password) = password_at.and_then(|at| cleaned.get(at..)) {
            self.refused_password(password.to_vec(), served);
        }
    }

    /// Sends a pre-login refusal, or `pre_login.too_many` once `max_rejections` were sent.
    async fn pre_login_refusal(&mut self, r: &Reply, x: &Extra<'_>) -> Flow {
        let p = Arc::clone(&self.persona);
        if let Some(max) = p.pre_login.max_rejections
            && self.pre_rejections >= max
        {
            return self
                .reply_then_close(p.pre_login.too_many.as_ref(), EndReason::PolicyClose)
                .await;
        }
        self.pre_rejections = self.pre_rejections.saturating_add(1);
        self.reply(r, x).await
    }

    async fn dispatch(&mut self, verb: &str, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        // `LANG` is a command of this engine only where the persona has it.
        let known = (KNOWN_VERBS.contains(&verb) || p.gated_commands.contains_key(verb))
            && (verb != "LANG" || p.commands.lang.is_some());
        let allowed = p.pre_login.allowed.iter().any(|v| v == verb)
            && !(self.tls.is_some() && p.pre_login.plain_only.iter().any(|v| v == verb));
        if !self.logged_in() && verb != "USER" && verb != "PASS" && !allowed {
            let r = if known {
                p.pre_login.reply.clone()
            } else {
                p.pre_login
                    .unknown
                    .clone()
                    .unwrap_or_else(|| p.replies.unknown_command.clone())
            };
            let x = Extra {
                arg,
                command: Some(verb),
                ..Extra::default()
            };
            return self.pre_login_refusal(&r, &x).await;
        }
        if let Some(r) = p.gated_commands.get(verb) {
            let x = Extra {
                arg,
                command: Some(verb),
                ..Extra::default()
            };
            return self.reply(r, &x).await;
        }
        if !known {
            let x = Extra {
                arg,
                command: Some(verb),
                ..Extra::default()
            };
            return self.reply(&p.replies.unknown_command, &x).await;
        }
        if !p.implements(verb) {
            let x = Extra {
                command: Some(verb),
                ..Extra::default()
            };
            return self.reply(&p.replies.not_implemented, &x).await;
        }
        let c = &p.commands;
        let x = Extra {
            arg,
            command: Some(verb),
            ..Extra::default()
        };
        let bare_after_login = c
            .after_login_without_argument
            .get(verb)
            .filter(|_| arg.is_none() && self.logged_in());
        let fixed_form = if bare_after_login.is_some() {
            bare_after_login
        } else if self.logged_in() && c.after_login.contains_key(verb) {
            c.after_login.get(verb)
        } else if arg.is_none() {
            c.without_argument.get(verb)
        } else {
            c.with_argument.get(verb)
        };
        if let Some(r) = fixed_form {
            return self.reply(r, &x).await;
        }
        match verb {
            "USER" => self.cmd_user(arg).await,
            "PASS" => self.cmd_pass(arg).await,
            "QUIT" => {
                let r = c.quit.clone();
                match self.reply(&r, &x).await {
                    Flow::Close(EndReason::Io { error }) => Flow::Close(EndReason::Io { error }),
                    _ => Flow::Close(EndReason::Quit),
                }
            }
            "ACCT" => self.fixed(c.acct.as_ref(), &x).await,
            "NOOP" => self.fixed(c.noop.as_ref(), &x).await,
            "SYST" => self.fixed(c.syst.as_ref(), &x).await,
            "ALLO" => {
                let number = arg.is_none_or(|a| {
                    let word = a.split(|&b| b == b' ').next().unwrap_or_default();
                    !word.is_empty() && word.iter().all(u8::is_ascii_digit)
                });
                match &c.allo_bad {
                    Some(r) if !number => self.reply(r, &x).await,
                    _ => self.fixed(c.allo.as_ref(), &x).await,
                }
            }
            "MFF" => match &c.mff {
                Some(m) => self.cmd_mff(arg, m).await,
                None => Flow::Continue,
            },
            "MFMT" => match &c.mfmt {
                Some(m) => self.cmd_mfmt(arg, m).await,
                None => Flow::Continue,
            },
            "SMNT" => self.fixed(c.smnt.as_ref(), &x).await,
            "HOST" => self.fixed(c.host.as_ref(), &x).await,
            "LANG" => {
                let Some(l) = &c.lang else {
                    return Flow::Continue;
                };
                let listed = arg.is_none_or(|a| {
                    l.languages
                        .iter()
                        .any(|t| t.as_bytes().eq_ignore_ascii_case(a))
                });
                let r = if listed { &l.ok } else { &l.unsupported };
                self.reply(r, &x).await
            }
            "FEAT" => {
                let Some(f) = &c.feat else {
                    return Flow::Continue;
                };
                let r = match (&self.tls, &f.tls) {
                    (Some(_), Some(t)) => t,
                    _ => &f.plain,
                };
                // `{facts}`: every `MLST` fact, those `OPTS MLST` left on starred.
                let facts: String = p
                    .mlst
                    .iter()
                    .flat_map(|m| m.facts.iter().zip(&self.mlst_enabled))
                    .map(|(f, on)| format!("{}{};", f.name, if *on { "*" } else { "" }))
                    .collect();
                let x = Extra {
                    facts: Some(&facts),
                    ..x
                };
                self.reply(r, &x).await
            }
            "HELP" => {
                let Some(h) = &c.help else {
                    return Flow::Continue;
                };
                let mut named = arg;
                if h.first_word
                    && let Some(a) = arg
                {
                    let mut words = a.split(|&b| b == b' ').filter(|w| !w.is_empty());
                    let first = words.next();
                    if let Some(r) = &h.site_with_more
                        && first.is_some_and(|w| w.eq_ignore_ascii_case(b"SITE"))
                        && words.next().is_some()
                    {
                        return self.reply(r, &x).await;
                    }
                    named = first;
                }
                let topic = named.and_then(|a| {
                    h.topics
                        .get(&String::from_utf8_lossy(a).to_ascii_uppercase())
                });
                if let Some(r) = topic {
                    return self.reply(r, &x).await;
                }
                match (named, &h.command) {
                    (Some(a), Some(r)) => {
                        let cmd = String::from_utf8_lossy(a).to_ascii_uppercase();
                        let x = Extra {
                            command: Some(&cmd),
                            ..x
                        };
                        self.reply(r, &x).await
                    }
                    _ => self.reply(&h.general, &x).await,
                }
            }
            "STAT" => self.cmd_stat(arg).await,
            "SITE" => {
                let Some(s) = &c.site else {
                    return Flow::Continue;
                };
                let Some(a) = arg else {
                    return self.reply(&s.missing_arg, &x).await;
                };
                let sp = a
                    .iter()
                    .position(|&b| command::is_separator(b, &p.wire))
                    .unwrap_or(a.len());
                let sub = String::from_utf8_lossy(a.get(..sp).unwrap_or(&[])).to_ascii_uppercase();
                let mut rest = a.get(sp.saturating_add(1)..).filter(|r| !r.is_empty());
                let every_space = sub == "COPY"
                    && s.copy_command
                        .as_ref()
                        .is_some_and(|c| c.single_space_words);
                if matches!(sub.as_str(), "CPFR" | "CPTO" | "COPY")
                    && !every_space
                    && s.copy.as_ref().is_some_and(|c| c.skips_extra_spaces)
                {
                    rest = rest.map(<[u8]>::trim_ascii_start).filter(|r| !r.is_empty());
                }
                let x = Extra {
                    arg: rest,
                    command: Some(&sub),
                    site_arg: Some(a),
                    ..Extra::default()
                };
                let copy_without_path = rest.is_none() && (sub == "CPFR" || sub == "CPTO");
                if !self.logged_in()
                    && !copy_without_path
                    && let Some(r) = s.before_login.get(&sub)
                {
                    return self.reply(r, &x).await;
                }
                if sub == "HELP"
                    && let Some(rest) = rest
                {
                    let topic = rest.split(|&b| b == b' ').next().unwrap_or_default();
                    let topic = String::from_utf8_lossy(topic).to_ascii_uppercase();
                    if let Some(r) = s.help_topics.get(&topic).or(s.help_with_argument.as_ref()) {
                        return self.reply(r, &x).await;
                    }
                }
                let op = match sub.as_str() {
                    "CHGRP" => s.chgrp.as_ref().map(|r| (SiteVerb::Chgrp, r)),
                    "UTIME" => s.utime.as_ref().map(|r| (SiteVerb::Utime, r)),
                    "MKDIR" => s.mkdir.as_ref().map(|r| (SiteVerb::Mkdir, r)),
                    "RMDIR" => s.rmdir.as_ref().map(|r| (SiteVerb::Rmdir, r)),
                    "SYMLINK" => s.symlink.as_ref().map(|r| (SiteVerb::Symlink, r)),
                    _ => None,
                };
                if let Some((op, r)) = op {
                    return self.site_op(op, a, rest, r).await;
                }
                if sub == "UMASK"
                    && let Some(u) = &s.umask
                {
                    return match rest {
                        None => self.reply(&u.show, &x).await,
                        Some(v) => {
                            self.umask = parse_octal_prefix(v) & 0o777;
                            self.reply(&u.set, &x).await
                        }
                    };
                }
                if sub == "CHMOD"
                    && let Some(c) = &s.chmod
                {
                    return self.site_chmod(a, rest, c).await;
                }
                if (sub == "CPFR" || sub == "CPTO")
                    && let Some(c) = &s.copy
                {
                    return self.site_copy(sub == "CPTO", a, rest, c).await;
                }
                if sub == "COPY"
                    && let Some(cc) = &s.copy_command
                    && let Some(c) = &s.copy
                {
                    return self.site_copy_command(a, rest, cc, c).await;
                }
                let r = s.commands.get(&sub).unwrap_or(&s.unknown);
                self.reply(r, &x).await
            }
            "PWD" => self.fixed(c.pwd.as_ref(), &x).await,
            "CWD" => self.cmd_cwd(arg, c.cwd.as_ref()).await,
            "CDUP" => self.cmd_cwd(Some(b".."), c.cdup.as_ref()).await,
            "MKD" => self.cmd_fs(FsOp::Mkdir, arg, c.mkd.as_ref()).await,
            "RMD" => self.cmd_fs(FsOp::Rmdir, arg, c.rmd.as_ref()).await,
            "DELE" => self.cmd_fs(FsOp::Delete, arg, c.dele.as_ref()).await,
            "RNFR" => self.cmd_rnfr(arg).await,
            "RNTO" => self.cmd_rnto(arg).await,
            "SIZE" => self.cmd_size(arg).await,
            "MDTM" => self.cmd_mdtm(arg).await,
            "REST" => {
                let Some(r) = &c.rest else {
                    return Flow::Continue;
                };
                if let Some(extra) = &r.extra_words
                    && arg.is_some_and(|a| a.contains(&b' '))
                {
                    return self.reply(extra, &x).await;
                }
                let mut n = arg
                    .and_then(|a| std::str::from_utf8(a).ok())
                    .map(|s| {
                        if r.like_strtoull {
                            s.strip_prefix('+').unwrap_or(s)
                        } else {
                            s
                        }
                    })
                    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|s| match s.parse::<u64>() {
                        Ok(n) => Some(n),
                        Err(_) if r.like_strtoull => Some(u64::MAX),
                        Err(_) => None,
                    });
                if let Some(max) = r.lenient_max_digits {
                    let digits = arg.map_or(0, <[u8]>::len);
                    if digits > max as usize {
                        n = Some(0);
                    }
                    n = Some(n.unwrap_or(0));
                }
                if let Some(refusal) = &r.ascii_refused
                    && self.xtype == XferType::Ascii
                    && n.is_some_and(|n| n > 0)
                {
                    return self.reply(refusal, &x).await;
                }
                match n {
                    Some(n) => {
                        self.rest = n;
                        let x = Extra {
                            offset: Some(n),
                            ..x
                        };
                        self.reply(&r.ok, &x).await
                    }
                    None => self.reply(&r.bad, &x).await,
                }
            }
            "TYPE" => self.cmd_type(arg).await,
            "MODE" | "STRU" => {
                let (pr, accepted) = if verb == "MODE" {
                    (c.mode.as_ref(), b"S".as_slice())
                } else {
                    (c.stru.as_ref(), b"F".as_slice())
                };
                let Some(pr) = pr else { return Flow::Continue };
                let ok = arg.is_some_and(|a| a.eq_ignore_ascii_case(accepted));
                let key = arg.map(|a| String::from_utf8_lossy(a).to_ascii_uppercase());
                let offered = match (verb == "MODE", key.as_deref()) {
                    (true, Some("B")) => c.mode_block.as_ref().map(|r| (r, Some(Mode::Block))),
                    (true, Some("C")) => c
                        .mode_compressed
                        .as_ref()
                        .map(|r| (r, Some(Mode::Compressed))),
                    (false, Some("R")) => c.stru_record.as_ref().map(|r| (r, None)),
                    _ => None,
                };
                let r = if let Some((r, mode)) = offered {
                    match mode {
                        Some(mode) => self.mode = mode,
                        None => self.record = true,
                    }
                    r
                } else if ok {
                    if verb == "MODE" {
                        self.mode = Mode::Stream;
                    } else {
                        self.record = false;
                    }
                    &pr.accepted
                } else {
                    key.as_ref()
                        .and_then(|k| pr.values.get(k))
                        .unwrap_or(&pr.other)
                };
                self.reply(r, &x).await
            }
            "REIN" => {
                self.login = LoginState::None;
                self.fs = None;
                self.root = FtpPath::root();
                self.cwd = FtpPath::root();
                self.writable = false;
                self.upload_dirs.clear();
                self.xtype = XferType::Ascii;
                self.mode = Mode::Stream;
                self.record = false;
                self.ebcdic = None;
                self.rest = 0;
                self.data = DataSetup::None;
                self.epsv_all = false;
                self.cpfr = None;
                self.rnfr = None;
                self.rnfr_gate = false;
                self.fixed(c.rein.as_ref(), &x).await
            }
            "ABOR" => {
                let Some(a) = &c.abor else {
                    return Flow::Continue;
                };
                if !a.idle_keeps_data {
                    self.data = DataSetup::None;
                }
                self.reply(&a.idle, &x).await
            }
            "OPTS" => self.cmd_opts(arg).await,
            "PASV" => self.cmd_pasv(false, arg).await,
            "EPSV" => self.cmd_pasv(true, arg).await,
            "PORT" | "EPRT" => self.cmd_port(verb, arg).await,
            "MLSD" => self.cmd_list(verb, arg).await,
            "LIST" | "NLST" => {
                let flow = self.cmd_list(verb, arg).await;
                self.spend_refused_setup().await;
                flow
            }
            "MLST" => self.cmd_mlst(arg).await,
            "RETR" => {
                let flow = self.cmd_retr(arg).await;
                self.spend_refused_setup().await;
                flow
            }
            "STOR" | "APPE" | "STOU" => {
                let flow = self.cmd_store(verb, arg).await;
                self.spend_refused_setup().await;
                flow
            }
            "AUTH" => self.cmd_auth(arg).await,
            "PBSZ" => {
                let Some(t) = &p.tls else {
                    return Flow::Continue;
                };
                if self.tls.is_none() {
                    return self.reply(&t.pbsz_before_auth, &x).await;
                }
                if let Some(r) = t.pbsz_missing.as_ref().filter(|_| arg.is_none()) {
                    return self.reply(r, &x).await;
                }
                self.pbsz = true;
                let r = match &t.pbsz_nonzero {
                    Some(r) if arg.is_some_and(|a| a != b"0") => r,
                    _ => &t.pbsz_ok,
                };
                self.reply(r, &x).await
            }
            "PROT" => {
                let Some(t) = &p.tls else {
                    return Flow::Continue;
                };
                if self.tls.is_none() || (t.prot_requires_pbsz && !self.pbsz) {
                    return self.reply(&t.prot_before_pbsz, &x).await;
                }
                if let Some(r) = t.prot_missing.as_ref().filter(|_| arg.is_none()) {
                    return self.reply(r, &x).await;
                }
                let level = arg.map(<[u8]>::to_ascii_uppercase);
                match level.as_deref() {
                    Some(b"C") => {
                        self.prot_private = false;
                        self.reply(&t.prot_clear, &x).await
                    }
                    Some(b"P") => {
                        self.prot_private = true;
                        self.reply(&t.prot_private, &x).await
                    }
                    Some(b"S" | b"E") => self.reply(&t.prot_unsupported, &x).await,
                    _ => self.reply(&t.prot_unknown, &x).await,
                }
            }
            "CCC" => {
                let r = p.tls.as_ref().and_then(|t| {
                    let plain = t.ccc_without_tls.as_ref().filter(|_| self.tls.is_none());
                    plain.or(t.ccc.as_ref())
                });
                let flow = self.fixed(r, &x).await;
                // Taking TLS off again is not possible: the server's side of the connection
                // ends here (`close_notify`), and what the client goes on to send is dropped.
                if self.tls.is_some() && matches!(flow, Flow::Close(_)) {
                    let idle = Duration::from_secs(p.timeouts.idle_secs);
                    self.ctl.shut_write_and_drain(idle).await;
                }
                flow
            }
            _ => self.reply(&p.replies.unknown_command, &x).await,
        }
    }

    async fn fixed(&mut self, r: Option<&Reply>, x: &Extra<'_>) -> Flow {
        match r {
            Some(r) => self.reply(r, x).await,
            None => Flow::Continue,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Login
    // -----------------------------------------------------------------------------------------

    fn is_anonymous_name(&self, name: &[u8]) -> bool {
        self.persona.anonymous.as_ref().is_some_and(|a| {
            a.usernames
                .iter()
                .any(|u| u.as_bytes().eq_ignore_ascii_case(name))
        })
    }

    async fn cmd_user(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let Some(name) = arg else {
            // A product that takes a missing name as an empty one answers like `USER <name>`.
            if let Some(r) = &p.login.user_without_argument {
                if !self.logged_in() {
                    self.login = LoginState::None;
                    return self.reply(r, &Extra::default()).await;
                }
                if let Some(r) = &p.login.user_after_login {
                    return self.reply(r, &Extra::default()).await;
                }
            }
            let r = p
                .replies
                .missing_argument
                .as_ref()
                .unwrap_or(&p.replies.syntax_error);
            return self.reply(r, &Extra::default()).await;
        };
        if self.logged_in() {
            if let Some(r) = &p.login.same_user_after_login
                && self.user_raw.as_deref() == Some(name)
            {
                return self.reply(r, &Extra::default()).await;
            }
            if let Some(r) = &p.login.user_after_login {
                return self.reply(r, &Extra::default()).await;
            }
            self.login = LoginState::None;
            self.fs = None;
        }
        if let Some(r) = &p.login.user_too_long
            && p.login.max_user_bytes.is_some_and(|max| name.len() > max)
        {
            // A name given before stays in force.
            return self.reply(r, &Extra::default()).await;
        }
        let anonymous = self.is_anonymous_name(name);
        self.user_raw = Some(name.to_vec());
        self.unserved_user = None;
        if let Some(t) = &p.tls
            && self.tls.is_some()
            && let Some(refused) = &t.refused_users
            && refused
                .names
                .iter()
                .any(|n| n.as_bytes().eq_ignore_ascii_case(name))
        {
            self.login = LoginState::None;
            return self.reply(&refused.reply, &Extra::default()).await;
        }
        if let Some(t) = &p.tls
            && t.require_before_login
            && self.tls.is_none()
            && !(anonymous && t.anonymous_exempt)
        {
            self.login = LoginState::None;
            return self.reply(&t.login_requires_tls, &Extra::default()).await;
        }
        self.login = LoginState::User {
            raw: name.to_vec(),
            anonymous,
        };
        let r = match (&p.anonymous, anonymous) {
            (Some(a), true) => &a.user_ok,
            _ => &p.login.user_ok,
        };
        let first_word = p.login.user_echo_first_word.then(|| {
            name.split(|&b| command::is_separator(b, &p.wire))
                .find(|w| !w.is_empty())
                .unwrap_or_default()
        });
        let x = Extra {
            user: first_word,
            ..Extra::default()
        };
        self.reply(r, &x).await
    }

    /// Records a password that was refused without asking the policy: the command event hides
    /// it, so this is the only event that has it.
    fn refused_password(&mut self, password: Vec<u8>, served: bool) {
        let unserved = self.unserved_user.as_ref().filter(|_| !served);
        let user = unserved.or(self.user_raw.as_ref()).cloned();
        self.credentials = self.credentials.saturating_add(1);
        self.emit(FtpEventKind::Credential {
            credential: CapturedCredential {
                mechanism: "password".to_owned(),
                username: user
                    .as_deref()
                    .map(|u| String::from_utf8_lossy(u).into_owned()),
                domain: None,
                workstation: None,
                secret: match String::from_utf8(password) {
                    Ok(password) => CapturedSecret::Plaintext { password },
                    Err(e) => CapturedSecret::PlaintextBytes {
                        password: e.into_bytes(),
                    },
                },
            },
            username_raw: user.unwrap_or_default(),
            decision: AuthDecision::Reject,
            served,
        });
    }

    async fn cmd_pass(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let (user, anonymous) = match &self.login {
            LoginState::In { .. } => {
                return self
                    .reply(&p.login.already_logged_in, &Extra::default())
                    .await;
            }
            LoginState::None => {
                return self
                    .reply(&p.login.pass_without_user, &Extra::default())
                    .await;
            }
            LoginState::User { raw, anonymous } => (raw.clone(), *anonymous),
        };
        let password = arg.unwrap_or_default().to_vec();
        let delay = p.login.check_delay.pick(self.env.as_ref());
        if !delay.is_zero() {
            if let Err(e) = self.ctl.flush().await {
                return Flow::Close(stream_end(e));
            }
            tokio::time::sleep(delay).await;
        }
        let secret = match String::from_utf8(password.clone()) {
            Ok(s) => CapturedSecret::Plaintext { password: s },
            Err(_) => CapturedSecret::PlaintextBytes { password },
        };
        let credential = CapturedCredential {
            mechanism: if anonymous { "anonymous" } else { "password" }.to_owned(),
            username: Some(String::from_utf8_lossy(&user).into_owned()),
            domain: None,
            workstation: None,
            secret,
        };
        let decision = match (&p.anonymous, anonymous) {
            (Some(a), true) => {
                let pw = arg.unwrap_or_default();
                let ok = match a.password {
                    AnonymousPassword::Any => true,
                    AnonymousPassword::NonEmpty => !pw.is_empty(),
                    AnonymousPassword::EmailLike => pw.contains(&b'@'),
                };
                if ok {
                    AuthDecision::Accept {
                        principal: a.principal.clone(),
                    }
                } else {
                    AuthDecision::Reject
                }
            }
            _ => {
                self.handler
                    .auth_policy()
                    .check(&self.conn, SERVICE, &credential)
                    .await
            }
        };
        // A name the system has no usable account for is refused at once; a name on the
        // denied list is refused whatever the policy said.
        let (decision, checkable) = match &p.login.account_check {
            Some(c) if !anonymous => {
                let fs = self.handler.filesystem(&self.conn, "");
                let (known, denied) = account(fs, c, &user).await;
                let decision = if denied {
                    AuthDecision::Reject
                } else {
                    decision
                };
                (decision, known && !denied)
            }
            _ => (decision, true),
        };
        self.credentials = self.credentials.saturating_add(1);
        self.emit(FtpEventKind::Credential {
            credential,
            username_raw: user.clone(),
            decision: decision.clone(),
            served: true,
        });
        match decision {
            AuthDecision::Reject => {
                self.login = LoginState::None;
                self.failed_logins = self.failed_logins.saturating_add(1);
                let r = match (&p.anonymous, anonymous) {
                    (Some(a), true) => &a.bad_password,
                    _ => &p.login.failed,
                };
                if let Some(d) = &p.login.failed_delay
                    && checkable
                {
                    let delay = d.pick(self.env.as_ref());
                    if !delay.is_zero() {
                        if let Err(e) = self.ctl.flush().await {
                            return Flow::Close(stream_end(e));
                        }
                        tokio::time::sleep(delay).await;
                    }
                }
                if let Flow::Close(reason) = self.reply(r, &Extra::default()).await {
                    return Flow::Close(reason);
                }
                if p.limits
                    .max_failed_logins
                    .is_some_and(|m| self.failed_logins >= m)
                {
                    return self
                        .reply_then_close(p.login.limit_reply.as_ref(), EndReason::LoginLimit)
                        .await;
                }
                Flow::Continue
            }
            AuthDecision::Accept { principal } => {
                self.start_session(principal, anonymous, &user).await
            }
        }
    }

    async fn start_session(&mut self, principal: String, anonymous: bool, user: &[u8]) -> Flow {
        let p = Arc::clone(&self.persona);
        let fs = self.handler.filesystem(&self.conn, &principal);
        let (root, cwd, writable, uploads) = match (&p.anonymous, anonymous) {
            (Some(a), true) => {
                let root = FtpPath::parse(&a.root);
                let uploads = a
                    .upload_dirs
                    .iter()
                    .map(|d| FtpPath::parse(d).under(&root))
                    .collect();
                (root.clone(), root, a.writable, uploads)
            }
            _ => {
                let ctx = RenderContext {
                    user: Some(user),
                    principal: Some(&principal),
                    ..RenderContext::new(
                        self.env.as_ref(),
                        &self.conn,
                        &p.identity.hostname,
                        p.date_format.as_ref(),
                    )
                };
                let rendered = p.login.home.render(&ctx);
                let home = FtpPath::parse(&String::from_utf8_lossy(&rendered));
                let exists = fs.stat(&home).await.is_ok_and(|m| m.is_dir());
                let home = if exists {
                    home
                } else if let Some(r) = &p.login.missing_home {
                    self.login = LoginState::None;
                    let r = r.clone();
                    return self.reply(&r, &Extra::default()).await;
                } else {
                    FtpPath::root()
                };
                let root = if p.login.chroot {
                    home.clone()
                } else {
                    FtpPath::root()
                };
                (root, home, p.login.writable, Vec::new())
            }
        };
        self.unix = if p.unix_permissions {
            self.handler.unix_identity(&self.conn, &principal)
        } else {
            None
        };
        self.home = cwd.clone();
        self.last_transfer = Instant::now();
        self.fs = Some(fs);
        self.root = root;
        self.cwd = cwd;
        self.writable = writable;
        self.upload_dirs = uploads;
        self.anonymous = anonymous;
        self.mlst_enabled = p
            .mlst
            .as_ref()
            .map(|m| m.facts.iter().map(|f| f.default).collect())
            .unwrap_or_default();
        self.login = LoginState::In {
            principal: principal.clone(),
        };
        let root_display = self.root.display_lossy();
        self.emit(FtpEventKind::Login {
            principal,
            anonymous,
            root: root_display,
        });
        let r = match (&p.anonymous, anonymous) {
            (Some(a), true) => &a.logged_in,
            _ => &p.login.logged_in,
        };
        self.reply(r, &Extra::default()).await
    }

    // -----------------------------------------------------------------------------------------
    // Paths and filesystem commands
    // -----------------------------------------------------------------------------------------

    fn resolve_arg(&mut self, arg: Option<&[u8]>) -> Result<FtpPath, PathFail> {
        let p = Arc::clone(&self.persona);
        let Some(a) = arg else {
            if p.replies.missing_argument.is_some() {
                return Err(PathFail::Missing);
            }
            return match p.paths.empty_argument {
                EmptyArgument::CurrentDirectory => Ok(self.cwd.clone()),
                EmptyArgument::Invalid => Err(PathFail::Invalid),
            };
        };
        self.resolve_path(a).ok_or(PathFail::Invalid)
    }

    /// Resolves a path argument: `~` as the persona has it, then the working directory.
    pub(crate) fn resolve_path(&mut self, a: &[u8]) -> Option<FtpPath> {
        let p = Arc::clone(&self.persona);
        let expanded = self.expand_home(a);
        let r = path::resolve(
            &self.cwd,
            &self.root,
            &expanded,
            &p.paths,
            p.limits.max_path_bytes,
        );
        if !r.shapes.is_empty() {
            self.path_anomaly(&r.shapes, a);
        }
        r.path
    }

    /// Where `chdir(2)` would arrive: `a` walked one name at a time from the working
    /// directory, each link followed as it is met, so that `..` leaves the directory
    /// actually reached. A link that leads out of the session's root is not followed.
    async fn physical(&mut self, fs: &dyn FtpFileSystem, a: &[u8]) -> Result<FtpPath, FsError> {
        let a = self.expand_home(a).into_owned();
        let mut at = if a.first() == Some(&b'/') {
            self.root.clone()
        } else {
            self.cwd.clone()
        };
        for name in a.split(|&b| b == b'/') {
            match name {
                b"" | b"." => {}
                b".." => {
                    if at != self.root {
                        at = at.parent();
                    }
                }
                name => {
                    let next = at.join(name);
                    let walk = fs.walk(&next, true).await;
                    if let Some(e) = self.walk_refusal(&walk) {
                        return Err(e);
                    }
                    walk.node?;
                    at = if walk.path.starts_with(&self.root) {
                        walk.path
                    } else {
                        next
                    };
                }
            }
        }
        Ok(at)
    }

    /// Applies `paths.tilde_home` and `paths.tilde`: `~` and `~/...` start at the home
    /// directory, `~name` at the listed user's.
    pub(crate) fn expand_home<'a>(&self, a: &'a [u8]) -> Cow<'a, [u8]> {
        let paths = &self.persona.paths;
        if !paths.tilde_home || !self.logged_in() || a.first() != Some(&b'~') {
            return Cow::Borrowed(a);
        }
        let tilde = &paths.tilde;
        let listed = |verbs: &[String]| verbs.contains(&self.active_verb);
        if listed(&tilde.ignored_by) {
            return Cow::Borrowed(a);
        }
        let slash = a.iter().position(|&b| b == b'/').unwrap_or(a.len());
        let name = a.get(1..slash).unwrap_or_default();
        let mut out = if name.is_empty() {
            self.display(&self.home)
        } else {
            if slash == a.len()
                && tilde
                    .bare_user_expanded_by
                    .as_deref()
                    .is_some_and(|v| !listed(v))
            {
                return Cow::Borrowed(a);
            }
            let home = std::str::from_utf8(name)
                .ok()
                .and_then(|n| tilde.users.get(n));
            let Some(home) = home else {
                return Cow::Borrowed(a);
            };
            home.clone().into_bytes()
        };
        if out.last() == Some(&b'/') {
            out.pop();
        }
        out.extend_from_slice(a.get(slash..).unwrap_or_default());
        if out.is_empty() {
            out.push(b'/');
        }
        Cow::Owned(out)
    }

    /// Whether the session may use permission `bit` (4 read, 2 write, 1 search) on a node.
    /// Always true when permissions are not enforced.
    pub(crate) fn may(&self, meta: &crate::fs::FileMeta, bit: u32) -> bool {
        match &self.unix {
            None => true,
            Some(id) => id.allows(meta.mode, meta.uid, meta.gid, bit),
        }
    }

    /// Whether the session owns a node, as `chmod` requires. Always true when permissions
    /// are not enforced.
    pub(crate) fn owns(&self, meta: &crate::fs::FileMeta) -> bool {
        self.unix
            .as_ref()
            .is_none_or(|id| id.uid == 0 || id.uid == meta.uid)
    }

    /// Why the session cannot go the way of `walk`: a name on it that is not a directory
    /// or that it may not search, else what stopped the walk.
    pub(crate) fn walk_refusal(&self, walk: &Walk) -> Option<FsError> {
        let refused = walk.passed.iter().find_map(|m| {
            if !m.is_dir() {
                Some(FsError::NotADirectory)
            } else {
                (!self.may(m, 1)).then_some(FsError::PermissionDenied)
            }
        });
        refused.or_else(|| walk.stopped.clone())
    }

    /// Whether every directory above `path` grants search permission (the path can be
    /// reached), links followed. Always true when permissions are not enforced.
    pub(crate) async fn may_reach(&mut self, fs: &dyn FtpFileSystem, path: &FtpPath) -> bool {
        if self.unix.is_none() {
            return true;
        }
        let walk = fs.walk(path, true).await;
        self.walk_refusal(&walk).is_none()
    }

    /// Whether Unix permissions let the session make `change` to `target`. Always true
    /// without `unix_writes`.
    pub(crate) async fn unix_allows(
        &mut self,
        fs: &dyn FtpFileSystem,
        target: &FtpPath,
        change: Change,
    ) -> bool {
        if !self.persona.unix_writes || self.unix.as_ref().is_none_or(|id| id.uid == 0) {
            return true;
        }
        // A change of content goes through a link to what it names; a change of the name
        // is about the link.
        let walk = fs.walk(target, change == Change::Content).await;
        if self.walk_refusal(&walk).is_some() {
            return false;
        }
        let node = walk.node.ok();
        // Replacing a file asks the file, everything else its directory.
        if change == Change::Content
            && let Some(m) = &node
            && !m.is_dir()
        {
            return self.may(m, 2);
        }
        match walk.passed.last().or(node.as_ref()) {
            Some(dir) if dir.is_dir() && self.may(dir, 2) && self.may(dir, 1) => {
                let sticky = change == Change::Entry && dir.mode & 0o1000 != 0;
                !sticky || self.owns(dir) || node.as_ref().is_none_or(|m| self.owns(m))
            }
            _ => false,
        }
    }

    /// Moves the modification time of the directory holding `path`, after an entry there
    /// was made, removed or renamed (`unix_writes`).
    pub(crate) async fn touch_parent(&mut self, fs: &dyn FtpFileSystem, path: &FtpPath) {
        if !self.persona.unix_writes {
            return;
        }
        let now = self.now_unix();
        if let Err(e) = fs.set_mtime(&path.parent(), now).await {
            tracing::debug!(error = %e, "directory time not kept");
        }
    }

    /// Gives a symbolic link the session has just made to the session's user
    /// (`unix_writes`): the link itself, never what it names. A link has no mode of its
    /// own.
    pub(crate) async fn claim_link(&mut self, fs: &dyn FtpFileSystem, path: &FtpPath) {
        if !self.persona.unix_writes {
            return;
        }
        let Some(id) = &self.unix else {
            return;
        };
        let name = self.principal_name();
        if let Err(e) = fs.set_link_owner(path, id.uid, id.gid, &name).await {
            tracing::debug!(error = %e, "owner not kept");
        }
    }

    /// Gives a node the session has just created to its identity, with `mode` less the
    /// umask (`unix_writes`). A filesystem that keeps neither is left as it is.
    pub(crate) async fn claim_new(&mut self, fs: &dyn FtpFileSystem, path: &FtpPath, mode: u32) {
        if !self.persona.unix_writes {
            return;
        }
        let Some(id) = &self.unix else {
            return;
        };
        let name = self.principal_name();
        if let Err(e) = fs.set_owner(path, id.uid, id.gid, &name).await {
            tracing::debug!(error = %e, "owner not kept");
        }
        if let Err(e) = fs.set_mode(path, mode & !self.umask).await {
            tracing::debug!(error = %e, "mode not kept");
        }
    }

    pub(crate) fn path_anomaly(&mut self, shapes: &[PathShape], raw: &[u8]) {
        if self.path_anomaly_sent {
            return;
        }
        self.path_anomaly_sent = true;
        self.emit(FtpEventKind::Anomaly {
            kind: AnomalyKind::PathTraversal,
            detail: "suspicious path argument".to_owned(),
            raw: Some(raw.get(..raw.len().min(EXCERPT)).unwrap_or(&[]).to_vec()),
            shapes: shapes.to_vec(),
        });
    }

    /// Replies for a path failure: the missing-argument reply or `fail`.
    async fn path_fail(&mut self, f: PathFail, fail: &Reply, x: &Extra<'_>) -> Flow {
        let p = Arc::clone(&self.persona);
        match (f, &p.replies.missing_argument) {
            (PathFail::Missing, Some(r)) => self.reply(r, x).await,
            _ => self.reply(fail, x).await,
        }
    }

    pub(crate) fn fs(&self) -> Option<Arc<dyn FtpFileSystem>> {
        self.fs.clone()
    }

    async fn cmd_cwd(&mut self, arg: Option<&[u8]>, r: Option<&OkFail>) -> Flow {
        let Some(r) = r.cloned() else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let mut target = match self.resolve_arg(arg) {
            Ok(t) => t,
            Err(f) => return self.path_fail(f, &r.fail, &x).await,
        };
        let mut blocked = match self.fs() {
            Some(fs) => {
                let verb = self.active_verb.clone();
                self.way_error(fs.as_ref(), &target, &verb).await
            }
            None => None,
        };
        if self.persona.commands.cwd_resolves_links
            && let (Some(a), Some(fs)) = (arg, self.fs())
        {
            match self.physical(fs.as_ref(), a).await {
                Ok(found) => {
                    target = found;
                    blocked = None;
                }
                Err(e) => blocked = blocked.or(Some(e)),
            }
            // Resolving a path first, it finds nothing under a name that is too long.
            if blocked == Some(FsError::NameTooLong) {
                blocked = Some(FsError::NotFound);
            }
        }
        let ok = match self.fs() {
            _ if blocked.is_some() => Err(blocked.unwrap_or(FsError::NotFound)),
            Some(fs) => match self.examine(fs.as_ref(), &target).await {
                Ok(m) if !m.is_dir() => Err(FsError::NotADirectory),
                Ok(m) if !self.may(&m, 1) => Err(FsError::PermissionDenied),
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            },
            None => Err(FsError::NotFound),
        };
        let shown = self.display(&target);
        let verb = self.given_verb.clone();
        let x = Extra {
            path: Some(&shown),
            command: Some(&verb),
            ..x
        };
        match ok {
            Ok(()) => {
                self.cwd = target;
                self.reply(&r.ok, &x).await
            }
            Err(e) => self.refused(&r.fail, &x, &e).await,
        }
    }

    /// Replies with a failure, `{reason}` saying why.
    pub(crate) async fn refused(&mut self, r: &Reply, x: &Extra<'_>, e: &FsError) -> Flow {
        let why = self.reason(e);
        let x = Extra {
            reason: Some(&why),
            ..*x
        };
        self.reply(r, &x).await
    }

    pub(crate) fn can_write(&self, path: &FtpPath, upload: bool) -> bool {
        self.writable
            || (upload
                && self
                    .upload_dirs
                    .iter()
                    .any(|d| path.parent().starts_with(d)))
    }

    async fn cmd_fs(&mut self, op: FsOp, arg: Option<&[u8]>, r: Option<&OkFail>) -> Flow {
        let Some(r) = r.cloned() else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let target = match self.resolve_arg(arg) {
            Ok(t) => t,
            Err(f) => return self.path_fail(f, &r.fail, &x).await,
        };
        let shown = self.display(&target);
        let verb = self.given_verb.clone();
        let x = Extra {
            path: Some(&shown),
            command: Some(&verb),
            ..x
        };
        let commands = &self.persona.commands;
        let resolves_dots = commands.rmd_resolves_dots;
        let dele_directory_first = commands.dele_checks_directory_first;
        // rmdir(2) refuses a path that ends in `.` (EINVAL) or `..` (ENOTEMPTY).
        let last = arg.and_then(|a| a.split(|&b| b == b'/').rfind(|c| !c.is_empty()));
        if op == FsOp::Rmdir && !resolves_dots {
            let dot = match last {
                Some(b".") => Some(FsError::InvalidArgument),
                Some(b"..") => Some(FsError::NotEmpty),
                _ => None,
            };
            if let Some(e) = dot {
                return self.refused(&r.fail, &x, &e).await;
            }
        }
        // The root is in use: rmdir(2) refuses it before anything else.
        if op == FsOp::Rmdir && target.is_root() {
            return self.refused(&r.fail, &x, &FsError::Busy).await;
        }
        // What the name itself is: `unlink(2)` removes a link, whatever it leads to.
        if op == FsOp::Delete
            && dele_directory_first
            && let Some(fs) = self.fs()
            && self
                .lstat(fs.as_ref(), &target)
                .await
                .is_ok_and(|m| m.is_dir())
        {
            return self.refused(&r.fail, &x, &FsError::IsADirectory).await;
        }
        if let Some(fs) = self.fs()
            && let Some(e) = {
                let verb = self.active_verb.clone();
                self.way_error(fs.as_ref(), &target, &verb).await
            }
        {
            return self.refused(&r.fail, &x, &e).await;
        }
        if !self.can_write(&target, false) {
            let deny = self.persona.replies.permission_denied.clone();
            self.emit(FtpEventKind::FsChange {
                op,
                path: target.display_lossy(),
                to: None,
                error: Some(FsError::PermissionDenied),
            });
            return self.reply(&deny, &x).await;
        }
        let Some(fs) = self.fs() else {
            return self.reply(&r.fail, &x).await;
        };
        let now = self.now_unix();
        let res = if !self.unix_allows(fs.as_ref(), &target, Change::Entry).await {
            // A missing directory on the way is reported as such, and so is a missing name
            // to be removed (unlink(2) looks before it checks).
            let looked = match op {
                FsOp::Mkdir => target.parent(),
                _ => target.clone(),
            };
            match self.examine(fs.as_ref(), &looked).await {
                Err(e) => Err(e),
                // mkdir(2) says a name is taken before it says the parent is closed.
                Ok(_) if op == FsOp::Mkdir && self.examine(fs.as_ref(), &target).await.is_ok() => {
                    Err(FsError::AlreadyExists)
                }
                Ok(_) => Err(FsError::PermissionDenied),
            }
        } else {
            match op {
                FsOp::Mkdir => fs.mkdir(&target, now).await,
                FsOp::Rmdir => fs.remove_dir(&target).await,
                FsOp::Delete => fs.remove_file(&target).await,
                FsOp::Rename
                | FsOp::Chmod
                | FsOp::Copy
                | FsOp::SetTime
                | FsOp::ChangeGroup
                | FsOp::Symlink => Err(FsError::Unsupported),
            }
        };
        if res.is_ok() {
            if op == FsOp::Mkdir {
                self.claim_new(fs.as_ref(), &target, 0o777).await;
            }
            self.touch_parent(fs.as_ref(), &target).await;
        }
        self.emit(FtpEventKind::FsChange {
            op,
            path: target.display_lossy(),
            to: None,
            error: res.clone().err(),
        });
        match res {
            Ok(()) => self.reply(&r.ok, &x).await,
            Err(e) => self.refused(&r.fail, &x, &e).await,
        }
    }

    /// Resolves a path argument of a SITE sub-command.
    pub(crate) fn site_path(&mut self, raw: &[u8]) -> Option<FtpPath> {
        self.resolve_path(raw)
    }

    /// `SITE CHMOD <octal> <path>`.
    async fn site_chmod(&mut self, site_arg: &[u8], rest: Option<&[u8]>, c: &SiteChmod) -> Flow {
        let a = rest.unwrap_or_default();
        let (mode_raw, path_raw) = match a.iter().position(|&b| b == b' ') {
            Some(i) => (
                a.get(..i).unwrap_or_default(),
                a.get(i.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (a, &[][..]),
        };
        let x = Extra {
            arg: Some(mode_raw),
            site_arg: Some(site_arg),
            operand: Some(path_raw),
            ..Extra::default()
        };
        let octal = !mode_raw.is_empty() && mode_raw.iter().all(|b| (b'0'..=b'7').contains(b));
        // A symbolic clause is applied to the file's own mode, once it is known.
        let mut clause = None;
        let mode = if c.lenient_mode {
            (!mode_raw.is_empty()).then(|| parse_octal_prefix(mode_raw))
        } else if c.symbolic {
            if octal {
                Some(parse_octal_prefix(mode_raw))
            } else {
                symbolic_mode(0, mode_raw, self.umask).inspect(|_| clause = Some(mode_raw))
            }
        } else {
            std::str::from_utf8(mode_raw)
                .ok()
                .filter(|m| m.len() <= 4 && octal)
                .and_then(|m| u32::from_str_radix(m, 8).ok())
        };
        let mask = c.mode_mask.unwrap_or(0o7777);
        let mode = mode.map(|m| m & mask);
        if (mode.is_some() || mode_raw.is_empty())
            && path_raw.is_empty()
            && let Some(r) = &c.missing_path
        {
            return self.reply(r, &x).await;
        }
        let Some(mode) = mode.filter(|_| !path_raw.is_empty()) else {
            return self.reply(&c.bad_argument, &x).await;
        };
        let target = self.site_path(path_raw);
        let fs = self.fs();
        let (Some(target), Some(fs)) = (target, fs) else {
            return self.reply(&c.fail, &x).await;
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        let mut mode = mode;
        if let Some(text) = clause
            && let Ok(m) = fs.stat(&target).await
        {
            mode = symbolic_mode(m.mode & 0o7777, text, self.umask).map_or(mode, |m| m & mask);
        }
        if let Some(e) = self.way_error(fs.as_ref(), &target, "CHMOD").await {
            return self.refused(&c.fail, &x, &e).await;
        }
        let allowed = self.can_write(&target, false)
            && self.may_reach(fs.as_ref(), &target).await
            && fs.stat(&target).await.map_or(true, |m| self.owns(&m));
        let res = if allowed {
            fs.set_mode(&target, mode).await
        } else {
            match self.examine(fs.as_ref(), &target).await {
                Err(e) => Err(e),
                Ok(_) => Err(FsError::PermissionDenied),
            }
        };
        self.emit(FtpEventKind::FsChange {
            op: FsOp::Chmod,
            path: target.display_lossy(),
            to: Some(format!("{mode:o}")),
            error: res.clone().err(),
        });
        match res {
            Ok(()) => self.reply(&c.ok, &x).await,
            Err(e) => {
                let r = match (&e, &c.denied) {
                    (FsError::PermissionDenied, Some(d)) => d,
                    _ => &c.fail,
                };
                self.refused(r, &x, &e).await
            }
        }
    }

    /// `SITE CPFR <path>` and `SITE CPTO <path>`: a copy inside the virtual filesystem.
    async fn site_copy(
        &mut self,
        to: bool,
        site_arg: &[u8],
        rest: Option<&[u8]>,
        c: &SiteCopy,
    ) -> Flow {
        let x = Extra {
            site_arg: Some(site_arg),
            arg: rest,
            ..Extra::default()
        };
        let Some(raw) = rest else {
            if to {
                if self.cpfr.is_some()
                    && let Some(r) = &c.bare_cpto_pending
                {
                    return self.reply(r, &x).await;
                }
                // Whatever source was held is given up.
                self.cpfr = None;
                let r = c.bare_cpto.as_ref().unwrap_or(&c.cpto_fail);
                return self.reply(r, &x).await;
            }
            let r = c.bare_cpfr.as_ref().unwrap_or(&c.cpfr_fail);
            return self.reply(r, &x).await;
        };
        let target = self.site_path(raw);
        let fs = self.fs();
        let (Some(target), Some(fs)) = (target, fs) else {
            let r = if to { &c.cpto_fail } else { &c.cpfr_fail };
            return self.refused(r, &x, &FsError::NotFound).await;
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            operand: Some(raw),
            ..x
        };
        if !to {
            let looked = if c.copies_links {
                self.lstat(fs.as_ref(), &target).await
            } else {
                self.examine(fs.as_ref(), &target).await
            };
            let found = match looked {
                Ok(m) if m.is_dir() && !c.directories => Err(FsError::IsADirectory),
                Ok(m) if c.cpfr_checks_read && !self.may(&m, 4) => Err(FsError::PermissionDenied),
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            };
            return match found {
                Ok(()) => {
                    if !(c.first_cpfr_wins && self.cpfr.is_some()) {
                        self.cpfr = Some(target);
                    }
                    self.reply(&c.cpfr_ok, &x).await
                }
                Err(e) => {
                    if !c.first_cpfr_wins {
                        self.cpfr = None;
                    }
                    self.refused(&c.cpfr_fail, &x, &e).await
                }
            };
        }
        let Some(from) = self.cpfr.take() else {
            return self.reply(&c.cpto_without_cpfr, &x).await;
        };
        let size = fs.stat(&from).await.map(|m| m.size).unwrap_or(0);
        let x = Extra {
            size: Some(size),
            ..x
        };
        let res = self.copy_reported(fs.as_ref(), &from, &target, c).await;
        match res {
            Ok(()) => self.reply(&c.cpto_ok, &x).await,
            Err(e) => self.copy_refused(&c.cpto_fail, &x, c, &e).await,
        }
    }

    /// Makes a copy for `SITE CPTO` or `SITE COPY` and records it.
    async fn copy_reported(
        &mut self,
        fs: &dyn FtpFileSystem,
        from: &FtpPath,
        to: &FtpPath,
        c: &SiteCopy,
    ) -> Result<(), CopyError> {
        let res = if self.can_write(to, true) {
            self.copy_node(fs, from, to, c).await
        } else {
            Err(FsError::PermissionDenied.into())
        };
        self.emit(FtpEventKind::FsChange {
            op: FsOp::Copy,
            path: from.display_lossy(),
            to: Some(to.display_lossy()),
            error: res.as_ref().err().map(CopyError::cause),
        });
        res
    }

    /// Refuses a copy, with the persona's own words where a directory copy has them.
    async fn copy_refused(
        &mut self,
        reply: &Reply,
        x: &Extra<'_>,
        c: &SiteCopy,
        e: &CopyError,
    ) -> Flow {
        let word = match e {
            CopyError::Destination(
                FsError::PermissionDenied | FsError::NotADirectory | FsError::NameTooLong,
            ) => &c.directory_denied_reason,
            CopyError::Unreadable => &c.unreadable_directory_reason,
            CopyError::Destination(_) | CopyError::Other(_) => &None,
        };
        if let Some(word) = word {
            let x = Extra {
                reason: Some(word),
                ..*x
            };
            return self.reply(reply, &x).await;
        }
        self.refused(reply, x, &e.cause()).await
    }

    /// `SITE COPY <source> <destination>`.
    async fn site_copy_command(
        &mut self,
        site_arg: &[u8],
        rest: Option<&[u8]>,
        cc: &SiteCopyCommand,
        c: &SiteCopy,
    ) -> Flow {
        let x = Extra {
            site_arg: Some(site_arg),
            arg: rest,
            ..Extra::default()
        };
        let given = rest.unwrap_or_default();
        let words: Vec<&[u8]> = if cc.single_space_words {
            given
                .strip_suffix(b" ")
                .unwrap_or(given)
                .split(|&b| b == b' ' || b == b'\t')
                .collect()
        } else {
            given
                .split(|&b| b == b' ')
                .filter(|w| !w.is_empty())
                .collect()
        };
        let pair = <[&[u8]; 2]>::try_from(words)
            .ok()
            .filter(|w| w.iter().all(|w| !w.is_empty()));
        let Some([source, destination]) = pair else {
            return self.reply(&cc.usage, &x).await;
        };
        let from = self.site_path(source);
        let to = self.site_path(destination);
        let fs = self.fs();
        let (Some(from), Some(to), Some(fs)) = (from, to, fs) else {
            return self.refused(&cc.fail, &x, &FsError::NotFound).await;
        };
        let shown = self.display(&to);
        let size = fs.stat(&from).await.map(|m| m.size).unwrap_or(0);
        let x = Extra {
            path: Some(&shown),
            size: Some(size),
            ..x
        };
        match self.copy_reported(fs.as_ref(), &from, &to, c).await {
            Ok(()) => self.reply(&cc.ok, &x).await,
            Err(e) => self.copy_refused(&cc.fail, &x, c, &e).await,
        }
    }

    async fn cmd_rnfr(&mut self, arg: Option<&[u8]>) -> Flow {
        let Some(r) = self.persona.commands.rnfr.clone() else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let target = match self.resolve_arg(arg) {
            Ok(t) => t,
            Err(f) => return self.path_fail(f, &r.fail, &x).await,
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        if let Some(fs) = self.fs()
            && let Some(e) = self.way_error(fs.as_ref(), &target, "RNFR").await
        {
            return self.refused(&r.fail, &x, &e).await;
        }
        if !self.can_write(&target, false) {
            let deny = self.persona.replies.permission_denied.clone();
            return self.reply(&deny, &x).await;
        }
        let exists = match self.fs() {
            Some(fs) => fs.stat(&target).await.map(|_| ()),
            None => Err(FsError::NotFound),
        };
        match exists {
            Ok(()) => {
                self.rnfr = Some(target);
                self.rnfr_gate = self.persona.commands.rnfr_pending.is_some();
                self.reply(&r.ok, &x).await
            }
            Err(e) => self.refused(&r.fail, &x, &e).await,
        }
    }

    async fn cmd_rnto(&mut self, arg: Option<&[u8]>) -> Flow {
        let Some(r) = self.persona.commands.rnto.clone() else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let Some(from) = self.rnfr.take() else {
            return self.reply(&r.without_rnfr, &x).await;
        };
        let to = match self.resolve_arg(arg) {
            Ok(t) => t,
            Err(f) => return self.path_fail(f, &r.fail, &x).await,
        };
        let shown = self.display(&to);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        if let Some(fs) = self.fs()
            && let Some(e) = self.way_error(fs.as_ref(), &to, "RNTO").await
        {
            return self.refused(&r.fail, &x, &e).await;
        }
        if !self.can_write(&to, false) {
            let deny = self.persona.replies.permission_denied.clone();
            return self.reply(&deny, &x).await;
        }
        // The reason a file that would replace a directory is refused with, once the
        // directories themselves allow the change.
        let in_the_way = match (&r.file_onto_directory_reason, self.fs()) {
            (Some(why), Some(fs))
                if !from.starts_with(&to)
                    && fs.stat(&from).await.is_ok_and(|m| !m.is_dir())
                    && fs.stat(&to).await.is_ok_and(|m| m.is_dir())
                    && self.unix_allows(fs.as_ref(), &from, Change::Entry).await
                    && self.unix_allows(fs.as_ref(), &to, Change::Entry).await =>
            {
                Some(why.clone())
            }
            _ => None,
        };
        if let Some(why) = &in_the_way {
            let x = Extra {
                reason: Some(why),
                ..x
            };
            return self.reply(&r.fail, &x).await;
        }
        let now = self.now_unix();
        let res = match self.fs() {
            Some(_) if from.is_root() || to.is_root() => Err(FsError::Busy),
            // rename(2) refuses a move onto a directory above the source, or into the
            // source itself, before it asks who may change anything.
            Some(_) if to != from && from.starts_with(&to) => Err(FsError::NotEmpty),
            Some(_) if to != from && to.starts_with(&from) => Err(FsError::InvalidArgument),
            Some(fs) => {
                if self.unix_allows(fs.as_ref(), &from, Change::Entry).await
                    && self.unix_allows(fs.as_ref(), &to, Change::Entry).await
                {
                    let res = fs.rename(&from, &to, now).await;
                    if res.is_ok() {
                        self.touch_parent(fs.as_ref(), &from).await;
                        self.touch_parent(fs.as_ref(), &to).await;
                    }
                    res
                } else {
                    Err(FsError::PermissionDenied)
                }
            }
            None => Err(FsError::NotFound),
        };
        self.emit(FtpEventKind::FsChange {
            op: FsOp::Rename,
            path: from.display_lossy(),
            to: Some(to.display_lossy()),
            error: res.clone().err(),
        });
        match res {
            Ok(()) => self.reply(&r.ok, &x).await,
            Err(e) => self.refused(&r.fail, &x, &e).await,
        }
    }

    async fn stat_file(
        &mut self,
        arg: Option<&[u8]>,
    ) -> Result<(FtpPath, crate::fs::FileMeta), StatFail> {
        let target = self.resolve_arg(arg).map_err(StatFail::Path)?;
        let fs = self.fs().ok_or(StatFail::Fs(FsError::NotFound))?;
        let verb = self.active_verb.clone();
        if let Some(e) = self.way_error(fs.as_ref(), &target, &verb).await {
            return Err(StatFail::Fs(e));
        }
        match self.examine(fs.as_ref(), &target).await {
            Ok(m) if !m.is_dir() => Ok((target, m)),
            Ok(_) => Err(StatFail::Directory),
            Err(e) => Err(StatFail::Fs(e)),
        }
    }

    /// The reply for a file that cannot be asked about.
    async fn stat_refused(
        &mut self,
        f: StatFail,
        fail: &Reply,
        directory: Option<&Reply>,
        x: &Extra<'_>,
    ) -> Flow {
        match f {
            StatFail::Path(f) => self.path_fail(f, fail, x).await,
            StatFail::Directory => {
                let r = directory.unwrap_or(fail);
                self.refused(r, x, &FsError::IsADirectory).await
            }
            StatFail::Fs(e) => self.refused(fail, x, &e).await,
        }
    }

    async fn cmd_size(&mut self, arg: Option<&[u8]>) -> Flow {
        let Some(r) = self.persona.commands.size.clone() else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        if self.xtype == XferType::Ascii
            && let Some(refused) = &r.ascii_refused
        {
            return self.reply(refused, &x).await;
        }
        match self.stat_file(arg).await {
            Ok((path, meta)) => {
                let shown = self.display(&path);
                let x = Extra {
                    path: Some(&shown),
                    size: Some(meta.size),
                    ..x
                };
                self.reply(&r.ok, &x).await
            }
            Err(f) => {
                self.stat_refused(f, &r.fail, r.is_directory.as_ref(), &x)
                    .await
            }
        }
    }

    async fn cmd_mdtm(&mut self, arg: Option<&[u8]>) -> Flow {
        let Some(r) = self.persona.commands.mdtm.clone() else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        if let Some(set) = &r.set
            && let Some((time, file)) = arg.and_then(time_and_file)
            // An argument that names something as a whole is asked about, not split.
            && !matches!(
                self.stat_file(arg).await,
                Ok(_) | Err(StatFail::Directory)
            )
        {
            let time = time.clamp(set.time_min, set.time_max);
            return match self.set_time(file, time).await {
                Some(path) => {
                    let shown = self.display(&path);
                    let x = Extra {
                        path: Some(&shown),
                        ..x
                    };
                    self.reply(&set.ok, &x).await
                }
                None => self.reply(&set.fail, &x).await,
            };
        }
        match self.stat_file(arg).await {
            Ok((path, meta)) => {
                let shown = self.display(&path);
                let mtime =
                    format_unix(&r.format, meta.mtime, r.utc_offset_minutes).unwrap_or_default();
                let x = Extra {
                    path: Some(&shown),
                    mtime: Some(&mtime),
                    size: Some(meta.size),
                    ..x
                };
                self.reply(&r.ok, &x).await
            }
            Err(f) => {
                self.stat_refused(f, &r.fail, r.is_directory.as_ref(), &x)
                    .await
            }
        }
    }

    /// Sets the time of the regular file `name` names, if it is the user's own. `None`:
    /// nothing was set.
    async fn set_time(&mut self, name: &[u8], time: i64) -> Option<FtpPath> {
        let target = self.site_path(name)?;
        let fs = self.fs()?;
        let own = self.may_reach(fs.as_ref(), &target).await
            && fs
                .stat(&target)
                .await
                .is_ok_and(|m| m.kind == FileKind::File && self.owns(&m));
        if !own {
            return None;
        }
        let res = fs.set_mtime(&target, time).await;
        self.emit(FtpEventKind::FsChange {
            op: FsOp::SetTime,
            path: target.display_lossy(),
            to: Some(time.to_string()),
            error: res.clone().err(),
        });
        res.is_ok().then_some(target)
    }

    async fn cmd_type(&mut self, arg: Option<&[u8]>) -> Flow {
        let t = self.persona.commands.type_.clone();
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let a = arg.map(<[u8]>::to_ascii_uppercase).unwrap_or_default();
        let words: Vec<&[u8]> = a
            .split(|&b| b == b' ')
            .filter(|w| t.exact_spacing || !w.is_empty())
            .collect();
        let loose: Option<&[u8]> = match words.as_slice() {
            [first @ (b"A" | b"I"), _] if t.any_second_word => Some(first),
            _ => None,
        };
        let loose_words = loose.map(|w| [w]);
        match loose_words
            .as_ref()
            .map_or(words.as_slice(), |w| w.as_slice())
        {
            [b"A"] | [b"A", b"N"] => {
                self.xtype = XferType::Ascii;
                self.ebcdic = None;
                self.reply(&t.ascii, &x).await
            }
            [b"I"] => {
                self.xtype = XferType::Image;
                self.ebcdic = None;
                self.reply(&t.image, &x).await
            }
            [b"E"] | [b"E", b"N"] if self.persona.commands.type_ebcdic.is_some() => {
                let Some(e) = self.persona.commands.type_ebcdic.clone() else {
                    return Flow::Continue;
                };
                // A text type: the conversions of TYPE A apply before the code page.
                self.xtype = XferType::Ascii;
                self.ebcdic = Some(match e.newline {
                    EbcdicNewline::Nl => 0x15,
                    EbcdicNewline::Lf => 0x25,
                });
                self.reply(&e.reply, &x).await
            }
            [b"L", b"8"] | [b"L8"] if t.local8.is_some() => {
                self.xtype = XferType::Image;
                self.ebcdic = None;
                let r = t.local8.clone().unwrap_or_else(|| t.unknown.clone());
                self.reply(&r, &x).await
            }
            w => {
                let key = w
                    .iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                let r = t.values.get(&key).unwrap_or(&t.unknown);
                self.reply(r, &x).await
            }
        }
    }

    async fn cmd_opts(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let Some(o) = &p.commands.opts else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let upper = arg.map(<[u8]>::to_ascii_uppercase).unwrap_or_default();
        if o.utf8_exact {
            if upper == b"UTF8 ON" {
                return self.reply(&o.utf8_on, &x).await;
            }
            if p.mlst.is_none() || !upper.starts_with(b"MLST") {
                return self.reply(&o.unknown, &x).await;
            }
        }
        let words: Vec<&[u8]> = upper
            .split(|&b| b == b' ')
            .filter(|w| !w.is_empty())
            .collect();
        if (!o.utf8_on_words.is_empty() || !o.utf8_off_words.is_empty())
            && let [b"UTF8", values @ ..] = words.as_slice()
        {
            let among = |list: &[String]| matches!(values, [v] if list.iter().any(|w| w.as_bytes().eq_ignore_ascii_case(v)));
            let r = if among(&o.utf8_on_words) {
                &o.utf8_on
            } else if among(&o.utf8_off_words) {
                o.utf8_off.as_ref().unwrap_or(&o.unknown)
            } else {
                o.utf8_missing.as_ref().unwrap_or(&o.unknown)
            };
            return self.reply(r, &x).await;
        }
        if !o.utf8_on_words.is_empty() && words.first() == Some(&b"UTF-8".as_slice()) {
            return self.reply(&o.unknown, &x).await;
        }
        if let Some(r) = &o.utf8_missing
            && matches!(words.as_slice(), [b"UTF8" | b"UTF-8"])
        {
            return self.reply(r, &x).await;
        }
        match words.as_slice() {
            [b"UTF8" | b"UTF-8", b"ON"] | [b"UTF8" | b"UTF-8"] => self.reply(&o.utf8_on, &x).await,
            [b"UTF8" | b"UTF-8", b"OFF"] => {
                let r = o.utf8_off.as_ref().unwrap_or(&o.unknown);
                self.reply(r, &x).await
            }
            [b"MLST", rest @ ..] if p.mlst.is_some() => {
                let Some(m) = &p.mlst else {
                    return Flow::Continue;
                };
                let list = rest.first().copied().unwrap_or_default();
                let list = if m.opts_facts_terminated {
                    // What follows the last `;` is not a fact.
                    list.iter()
                        .rposition(|&b| b == b';')
                        .map_or(&[][..], |i| list.get(..=i).unwrap_or(list))
                } else {
                    list
                };
                let wanted: Vec<Vec<u8>> = list
                    .split(|&b| b == b';')
                    .filter(|f| !f.is_empty())
                    .map(<[u8]>::to_vec)
                    .collect();
                if let Some(r) = &m.opts_extra_words
                    && rest.len() > 1
                {
                    return self.reply(r, &x).await;
                }
                self.mlst_enabled = m
                    .facts
                    .iter()
                    .map(|f| {
                        wanted
                            .iter()
                            .any(|w| w.eq_ignore_ascii_case(f.name.as_bytes()))
                    })
                    .collect();
                let facts = if m.opts_in_client_order {
                    listing::requested_names(m, list)
                } else {
                    listing::enabled_names(m, &self.mlst_enabled)
                };
                let x = Extra {
                    facts: Some(&facts),
                    ..x
                };
                let r = match &m.opts_ok_none {
                    Some(r) if rest.is_empty() => r,
                    _ => &m.opts_ok,
                };
                self.reply(r, &x).await
            }
            _ => self.reply(&o.unknown, &x).await,
        }
    }

    // -----------------------------------------------------------------------------------------
    // STAT and MLST (listings on the control connection)
    // -----------------------------------------------------------------------------------------

    async fn cmd_stat(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let Some(s) = &p.commands.stat else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        if arg.is_none() || !self.logged_in() {
            let r = match &s.general_after_transfer {
                Some(r) if self.logged_in() && self.data_bytes > 0 => r,
                _ => &s.general,
            };
            return self.reply(r, &x).await;
        }
        if p.listing.argument == ListArgument::DirectoryOrFilter {
            return self.stat_filtered(arg).await;
        }
        let args = listing::parse_list_args_with(
            arg,
            p.listing.flags,
            p.listing.honoured_flags.as_deref().unwrap_or("aAd"),
        );
        let target = match args.path.as_deref() {
            Some(a) => self.resolve_path(a),
            None => Some(self.cwd.clone()),
        };
        let found = match target.as_ref() {
            Some(t) => {
                let all = args.all || s.path_all;
                let directory = args.directory && !s.ignores_directory_flag;
                self.long_lines(t, args.path.as_deref(), &args, all, directory)
                    .await
            }
            None => Err(FsError::NotFound),
        };
        let shown = target.as_ref().map(|t| self.display(t)).unwrap_or_default();
        let operand = args.path.clone().unwrap_or_else(|| b".".to_vec());
        let x = Extra {
            path: Some(&shown),
            operand: Some(&operand),
            arg: if s.operand_arg { Some(&operand) } else { arg },
            ..Extra::default()
        };
        let (lines, entries, is_file) = match found {
            Ok(l) => l,
            Err(e) => match &s.not_found {
                Some(nf) => return self.refused(nf, &x, &e).await,
                None => Default::default(),
            },
        };
        let code = match s.file_code {
            Some(c) if is_file => c,
            _ => s.path_code,
        };
        self.send_stat_listing(&lines, entries, target, code, &x);
        Flow::Continue
    }

    /// `STAT <path>` with `listing.argument: directory_or_filter`.
    async fn stat_filtered(&mut self, arg: Option<&[u8]>) -> Flow {
        let all = self
            .persona
            .commands
            .stat
            .as_ref()
            .is_some_and(|s| s.path_all);
        let l = self.filtered_listing(arg, true, all).await;
        let shown = l.dir.as_ref().map(|t| self.display(t)).unwrap_or_default();
        let x = Extra {
            arg,
            path: Some(&shown),
            ..Extra::default()
        };
        let entries = l.lines.len();
        let code = self
            .persona
            .commands
            .stat
            .as_ref()
            .map_or(211, |s| s.path_code);
        self.send_stat_listing(&l.lines, entries, l.dir, code, &x);
        Flow::Continue
    }

    /// Queues a `STAT <path>` reply around listing lines and records it.
    fn send_stat_listing(
        &mut self,
        lines: &[Vec<u8>],
        entries: usize,
        target: Option<FtpPath>,
        code: u16,
        x: &Extra<'_>,
    ) {
        let p = Arc::clone(&self.persona);
        let Some(s) = &p.commands.stat else {
            return;
        };
        let eol = p.wire.reply_line_ending.bytes();
        let mut out = format!("{code:03}-").into_bytes();
        out.extend(self.render_template(&s.path_first, x));
        out.extend_from_slice(eol);
        let mut bytes = 0u64;
        for l in lines {
            out.extend_from_slice(s.path_line_prefix.as_bytes());
            out.extend_from_slice(l);
            out.extend_from_slice(eol);
            bytes = bytes.saturating_add(l.len() as u64);
        }
        out.extend(format!("{code:03} ").into_bytes());
        out.extend(self.render_template(&s.path_last, x));
        out.extend_from_slice(eol);
        self.queue_raw(&out, code);
        self.listings = self.listings.saturating_add(1);
        self.emit(FtpEventKind::Listing {
            verb: "STAT".into(),
            path: target.map(|t| t.display_lossy()).unwrap_or_default(),
            entries: u32::try_from(entries).unwrap_or(u32::MAX),
            bytes,
        });
    }

    pub(crate) fn render_template(&self, t: &crate::template::Template, x: &Extra<'_>) -> Vec<u8> {
        let r = Reply {
            code: 200,
            text: Vec::new(),
            continuation: crate::reply::Continuation::CodeDash,
            raw: Some(t.clone()),
            delay_ms: 0,
            close: false,
        };
        self.render(&r, x)
    }

    /// Long-listing lines for a path: a directory's entries, or one line for a file (or for
    /// the directory itself with `-d`), the number of entries among them (the `total` line
    /// excluded), and whether the path is a file.
    pub(crate) async fn long_lines(
        &mut self,
        target: &FtpPath,
        given: Option<&[u8]>,
        args: &listing::ListArgs,
        all: bool,
        directory: bool,
    ) -> Result<(Vec<Vec<u8>>, usize, bool), FsError> {
        let p = Arc::clone(&self.persona);
        let fs = self.fs().ok_or(FsError::NotFound)?;
        // A link named by itself is listed as a link unless it leads, from here, to a
        // directory.
        let mut link = None;
        if p.listing.link_argument_from_cwd
            && !directory
            && let Ok(m) = self.lstat(fs.as_ref(), target).await
            && let FileKind::Symlink { target: to } = &m.kind
        {
            // A link that leads nowhere is no file to list.
            fs.stat(target).await?;
            let from_cwd = self.resolve_quiet(to);
            let leads_to_directory = match from_cwd {
                Some(d) => fs.stat(&d).await.is_ok_and(|m| m.is_dir()),
                None => false,
            };
            if !leads_to_directory {
                link = Some(if args.follow {
                    self.examine(fs.as_ref(), target).await?
                } else {
                    m
                });
            }
        }
        if args.empty_for_link_slash
            && given.is_some_and(|g| g.len() > 1 && g.last() == Some(&b'/'))
            && self
                .lstat(fs.as_ref(), target)
                .await
                .is_ok_and(|m| matches!(m.kind, FileKind::Symlink { .. }))
        {
            return Ok((Vec::new(), 0, false));
        }
        let meta = match &link {
            Some(m) => m.clone(),
            None => self.examine(fs.as_ref(), target).await?,
        };
        let directory = directory || link.is_some();
        let unreadable = meta.is_dir() && !directory && !self.may(&meta, 4);
        if unreadable && !p.listing.unreadable_is_empty {
            return Err(FsError::PermissionDenied);
        }
        if unreadable {
            return Ok((Vec::new(), 0, false));
        }
        let is_file = !meta.is_dir();
        let now = self.now_unix();
        let rules = &p.listing;
        let mut out = Vec::new();
        let mut header = 0usize;
        if meta.is_dir() && !directory {
            let entries = fs.list(target, p.limits.max_listing_entries).await?;
            let mut entries = listing::prepare(rules, entries, all);
            if args.follow {
                // `-L` shows what each link leads to; one that leads nowhere is left out.
                let mut followed = Vec::with_capacity(entries.len());
                for mut e in entries {
                    if matches!(e.meta.kind, FileKind::Symlink { .. }) {
                        let Ok(meta) = fs.stat(&target.join(&e.name)).await else {
                            continue;
                        };
                        e.meta = meta;
                    }
                    followed.push(e);
                }
                entries = followed;
            }
            let dots =
                all && rules.dot_entries && !(args.almost_all && rules.almost_all_without_dots);
            if let Some(t) = &rules.total_line {
                let mut blocks = listing::total_blocks(&entries);
                if dots {
                    blocks = blocks.saturating_add(meta.size.div_ceil(1024).saturating_mul(2));
                }
                let x = Extra {
                    size: Some(blocks),
                    ..Extra::default()
                };
                out.push(self.render_template(t, &x));
                header = 1;
            }
            if dots {
                // The jail root is its own parent, as in a chroot.
                let parent = if *target == self.root {
                    meta.clone()
                } else {
                    fs.stat(&target.parent())
                        .await
                        .unwrap_or_else(|_| meta.clone())
                };
                let dot = |name: &[u8], meta| DirEntry {
                    name: name.to_vec(),
                    meta,
                };
                entries.splice(0..0, [dot(b".", meta.clone()), dot(b"..", parent)]);
            }
            listing::reorder(&mut entries, args);
            for e in entries {
                let style = self.line_style(fs.as_ref(), target, &e, args).await;
                out.push(listing::styled_line(rules, &e.name, &e.meta, now, style));
            }
        } else {
            let name = given.map_or_else(|| b".".to_vec(), <[u8]>::to_vec);
            if args.hide_dot_names
                && name
                    .split(|&b| b == b'/')
                    .rfind(|c| !c.is_empty())
                    .is_some_and(|c| c.first() == Some(&b'.'))
            {
                return Ok((Vec::new(), 0, false));
            }
            let mut m = meta;
            // Show a link as a link when it was named directly.
            if !(args.follow && link.is_some())
                && let Some(n) = target.name()
                && let Ok(entries) = fs
                    .list(&target.parent(), p.limits.max_listing_entries)
                    .await
                && let Some(e) = entries.iter().find(|e| e.name == n)
                && matches!(e.meta.kind, FileKind::Symlink { .. })
            {
                m = e.meta.clone();
            }
            let entry = DirEntry { name, meta: m };
            let dir = target.parent();
            let style = self.line_style(fs.as_ref(), &dir, &entry, args).await;
            out.push(listing::styled_line(
                rules,
                &entry.name,
                &entry.meta,
                now,
                style,
            ));
        }
        let entries = out.len().saturating_sub(header);
        Ok((out, entries, is_file))
    }

    /// How the options of `args` render the entry `e` of `dir`.
    pub(crate) async fn line_style(
        &mut self,
        fs: &dyn FtpFileSystem,
        dir: &FtpPath,
        e: &DirEntry,
        args: &listing::ListArgs,
    ) -> listing::LineStyle {
        let mut target_suffix = None;
        if args.classify && matches!(e.meta.kind, FileKind::Symlink { .. }) {
            // `name` may be a path (a link named on the command line).
            let path = match e.name.first() {
                Some(b'/') => FtpPath::parse(&String::from_utf8_lossy(&e.name)),
                _ => dir.join(&e.name),
            };
            if let Ok(m) = fs.stat(&path).await {
                target_suffix = if m.is_dir() {
                    Some(b'/')
                } else {
                    (m.mode & 0o111 != 0).then_some(b'*')
                };
            }
        }
        listing::LineStyle {
            numeric: args.numeric,
            human: args.human,
            classify: args.classify,
            target_suffix,
        }
    }

    async fn cmd_mlst(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let Some(m) = &p.mlst else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let target = match self.resolve_arg(arg) {
            Ok(t) => t,
            Err(f) => return self.path_fail(f, &m.not_found, &x).await,
        };
        // A link listed as one keeps its own facts; `about` is what it leads to.
        let mut about = None;
        let meta = match self.fs() {
            Some(fs) => {
                let link = if m.links_as_links {
                    self.lstat(fs.as_ref(), &target).await.ok()
                } else {
                    None
                };
                match link.filter(|l| matches!(l.kind, FileKind::Symlink { .. })) {
                    Some(link) => {
                        let walk = fs.walk(&target, true).await;
                        walk.node.map(|found| {
                            about = Some((walk.path, found));
                            link
                        })
                    }
                    None => self.examine(fs.as_ref(), &target).await,
                }
            }
            None => Err(FsError::NotFound),
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        let meta = match meta {
            Ok(m) => m,
            Err(e) => return self.refused(&m.not_found, &x, &e).await,
        };
        let name = match (m.mlst_path, arg, &about) {
            (MlstPath::AsGiven, Some(a), _) => a.to_vec(),
            (MlstPath::Absolute, _, Some((path, _))) => self.display(path),
            _ => shown.clone(),
        };
        let operand = arg.map_or_else(|| shown.clone(), <[u8]>::to_vec);
        let x = Extra {
            operand: Some(&operand),
            ..x
        };
        let (path, meant) = match &about {
            Some((path, found)) => (path, found),
            None => (&target, &meta),
        };
        let who = self.fact_who(m, path, meant);
        let facts = listing::facts(
            m,
            &self.mlst_enabled,
            &meta,
            MlsKind::Entry,
            &path.to_bytes(),
            &who,
        );
        let eol = p.wire.reply_line_ending.bytes();
        let mut out = format!("{:03}-", m.mlst_code).into_bytes();
        out.extend(self.render_template(&m.mlst_first, &x));
        out.extend_from_slice(eol);
        out.push(b' ');
        out.extend_from_slice(&facts);
        out.push(b' ');
        out.extend(name.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
        out.extend_from_slice(eol);
        out.extend(format!("{:03} ", m.mlst_code).into_bytes());
        out.extend(self.render_template(&m.mlst_last, &x));
        out.extend_from_slice(eol);
        self.queue_raw(&out, m.mlst_code);
        self.listings = self.listings.saturating_add(1);
        self.emit(FtpEventKind::Listing {
            verb: "MLST".into(),
            path: target.display_lossy(),
            entries: 1,
            bytes: facts.len() as u64,
        });
        Flow::Continue
    }

    /// What the facts of a node say about this session.
    pub(crate) fn fact_who(
        &self,
        rules: &MlstRules,
        path: &FtpPath,
        meta: &crate::fs::FileMeta,
    ) -> listing::FactWho {
        let by_mode = self.unix.is_some() && self.persona.unix_writes;
        listing::FactWho {
            writable: self.can_write(path, false) && (!by_mode || self.may(meta, 2)),
            readable: self.may(meta, 4),
            name: rules.session_user_names.then(|| self.principal_name()),
        }
    }

    // -----------------------------------------------------------------------------------------
    // TLS
    // -----------------------------------------------------------------------------------------

    async fn cmd_auth(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let Some(t) = &p.tls else {
            return Flow::Continue;
        };
        let x = Extra {
            arg,
            ..Extra::default()
        };
        if self.logged_in()
            && let Some(r) = &t.auth_after_login
        {
            return self.reply(r, &x).await;
        }
        if self.tls.is_some() {
            return self.reply(&t.already_active, &x).await;
        }
        let Some(a) = arg else {
            let r = p
                .replies
                .missing_argument
                .as_ref()
                .unwrap_or(&p.replies.syntax_error);
            return self.reply(r, &x).await;
        };
        let mech = String::from_utf8_lossy(a).to_ascii_uppercase();
        if !t.mechanisms.contains(&mech) {
            return self.reply(&t.auth_unknown, &x).await;
        }
        if self.handler.tls_upgrader().is_none() {
            return self.reply(&t.unavailable, &x).await;
        }
        if let Flow::Close(r) = self.reply(&t.auth_ok, &x).await {
            return Flow::Close(r);
        }
        if let Err(e) = self.ctl.flush().await {
            return Flow::Close(stream_end(e));
        }
        let pipelined = self.ctl.buffered();
        let (discarded, carried) = if pipelined > 0 {
            self.anomaly(
                AnomalyKind::AuthTlsInjection,
                &format!("{pipelined} plain-text bytes pipelined after AUTH"),
                None,
            );
            match t.pipelined_after_auth {
                AfterAuthInput::Discard => {
                    self.record_discarded();
                    (pipelined as u64, 0)
                }
                AfterAuthInput::Process => (0, pipelined as u64),
            }
        } else {
            (0, 0)
        };
        let Some(mut io) = self.ctl.take_io() else {
            return Flow::Close(EndReason::Io {
                error: "stream unavailable".into(),
            });
        };
        let handler = Arc::clone(&self.handler);
        let Some(up) = handler.tls_upgrader() else {
            return Flow::Close(EndReason::Io {
                error: "upgrader vanished".into(),
            });
        };
        let deadline = Instant::now() + Duration::from_secs(p.timeouts.tls_handshake_secs);
        if let Some(bad) = &t.bad_hello {
            match tokio::time::timeout_at(deadline, hello::read_header(&mut io)).await {
                Ok(Ok(head)) => {
                    let reply = match hello::classify(&head) {
                        FirstBytes::Tls => None,
                        FirstBytes::Http => Some(bad.http.as_ref().unwrap_or(&bad.reply)),
                        FirstBytes::Proxy => Some(bad.proxy.as_ref().unwrap_or(&bad.reply)),
                        FirstBytes::Other => Some(&bad.reply),
                    };
                    if let Some(reply) = reply {
                        self.ctl.set_io(io);
                        let error = "not a TLS record".to_owned();
                        self.emit(FtpEventKind::Tls(TlsOutcome::Failed {
                            error: error.clone(),
                        }));
                        self.anomaly(
                            AnomalyKind::NotTlsAfterAuth,
                            "no TLS record after AUTH",
                            Some(&head),
                        );
                        if let Flow::Close(r) = self.reply(reply, &x).await {
                            return Flow::Close(r);
                        }
                        return Flow::Close(EndReason::TlsFailed { error });
                    }
                    io = Box::new(hello::Replay::new(head, io));
                }
                Ok(Err(e)) => {
                    let error = e.to_string();
                    self.emit(FtpEventKind::Tls(TlsOutcome::Failed {
                        error: error.clone(),
                    }));
                    return Flow::Close(EndReason::TlsFailed { error });
                }
                Err(_) => {
                    let error = "handshake timeout".to_owned();
                    self.emit(FtpEventKind::Tls(TlsOutcome::Failed {
                        error: error.clone(),
                    }));
                    return Flow::Close(EndReason::TlsFailed { error });
                }
            }
        }
        let res = tokio::time::timeout_at(deadline, up.upgrade(io, &self.conn)).await;
        match res {
            Ok(Ok((io, summary))) => {
                self.ctl.set_io(io);
                self.tls = Some(summary.clone());
                self.conn.tls = Some(summary.clone());
                if (mech == "SSL" && t.ssl_implies_private) || t.private_mechanisms.contains(&mech)
                {
                    self.pbsz = true;
                    self.prot_private = true;
                }
                self.emit(FtpEventKind::Tls(TlsOutcome::Upgraded {
                    mechanism: mech,
                    tls: summary,
                    discarded_bytes: discarded,
                    carried_bytes: carried,
                }));
                Flow::Continue
            }
            Ok(Err(e)) => {
                self.emit(FtpEventKind::Tls(TlsOutcome::Failed { error: e.0.clone() }));
                Flow::Close(EndReason::TlsFailed { error: e.0 })
            }
            Err(_) => {
                let error = "handshake timeout".to_owned();
                self.emit(FtpEventKind::Tls(TlsOutcome::Failed {
                    error: error.clone(),
                }));
                Flow::Close(EndReason::TlsFailed { error })
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Data-connection setup
    // -----------------------------------------------------------------------------------------

    fn control_family(&self) -> AddressFamily {
        AddressFamily::of(self.conn.peer.ip())
    }

    /// Gives up the data setup. A connection already made to a passive port sees the end of
    /// the data: closing the listener under it would reset it.
    async fn drop_data_setup(&mut self) {
        if let DataSetup::Passive { mut listener } =
            std::mem::replace(&mut self.data, DataSetup::None)
        {
            let waiting = tokio::time::timeout(SPENT_ACCEPT, listener.accept());
            if let Ok(Ok((mut io, _))) = waiting.await {
                let _ = tokio::time::timeout(SPENT_ACCEPT, io.shutdown()).await;
            }
        }
    }

    /// After a transfer command: a passive setup it did not use was refused.
    async fn spend_refused_setup(&mut self) {
        if !self.persona.transfer.refusal_closes_data
            || !matches!(self.data, DataSetup::Passive { .. })
        {
            return;
        }
        if let DataSetup::Passive { mut listener } =
            std::mem::replace(&mut self.data, DataSetup::Spent { _held: None })
        {
            // A connection already made sees the end of the data rather than a reset.
            let waiting = tokio::time::timeout(SPENT_ACCEPT, listener.accept());
            if let Ok(Ok((mut io, _))) = waiting.await {
                let _ = tokio::time::timeout(SPENT_ACCEPT, io.shutdown()).await;
                self.data = DataSetup::Spent { _held: Some(io) };
            }
        }
    }

    async fn cmd_pasv(&mut self, extended: bool, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let pr = &p.passive;
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let reply = if extended {
            pr.epsv.as_ref()
        } else {
            pr.pasv.as_ref()
        };
        let Some(reply) = reply else {
            return Flow::Continue;
        };
        let family = self.control_family();
        if extended {
            match command::parse_epsv(arg, pr.epsv_ignores_extra_words) {
                EpsvArg::All => {
                    self.epsv_all = true;
                    return self.reply(&pr.epsv_all, &x).await;
                }
                EpsvArg::Protocol(1) if family == AddressFamily::V4 => {}
                EpsvArg::Protocol(2) if family == AddressFamily::V6 => {}
                EpsvArg::Protocol(_) => return self.reply(&pr.epsv_bad_protocol, &x).await,
                EpsvArg::Bad => {
                    self.anomaly(AnomalyKind::BadAddressArgument, "bad EPSV argument", arg);
                    let r = pr
                        .epsv_bad_argument
                        .as_ref()
                        .unwrap_or(&p.replies.syntax_error);
                    return self.reply(r, &x).await;
                }
                EpsvArg::None => {}
            }
        } else {
            if self.epsv_all {
                return self.reply(&pr.after_epsv_all, &x).await;
            }
            if family == AddressFamily::V6 {
                return self.reply(&pr.pasv_on_ipv6, &x).await;
            }
        }
        self.data = DataSetup::None;
        let req = PassiveRequest {
            family,
            port_range: pr.port_range,
            extended,
        };
        let handler = Arc::clone(&self.handler);
        let listener = match handler.data_channels().open_passive(&self.conn, req).await {
            Ok(l) => l,
            Err(_) => return self.reply(&pr.unavailable, &x).await,
        };
        let bound = listener.local_addr();
        let ip: IpAddr = match &pr.announce {
            Announce::ControlLocal => self.conn.local.ip(),
            Announce::Listener => bound.ip(),
            Announce::Fixed { address } => *address,
        };
        let announced = SocketAddr::new(ip, bound.port());
        let tuple = pasv_tuple(ip, bound.port());
        if !extended && tuple.is_none() {
            return self.reply(&pr.unavailable, &x).await;
        }
        let tuple = tuple.unwrap_or_default();
        let address = ip.to_string();
        self.data = DataSetup::Passive { listener };
        self.emit(FtpEventKind::PassiveOpened {
            verb: if extended { "EPSV" } else { "PASV" }.into(),
            listener: bound,
            announced,
        });
        let x = Extra {
            pasv: Some(&tuple),
            port: Some(bound.port()),
            address: Some(&address),
            ..x
        };
        self.reply(reply, &x).await
    }

    async fn cmd_port(&mut self, verb: &str, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let a = &p.active;
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let ok = if verb == "PORT" {
            a.port.as_ref()
        } else {
            a.eprt.as_ref()
        };
        let Some(ok) = ok else { return Flow::Continue };
        let eprt = verb == "EPRT";
        if self.epsv_all && !(eprt && p.passive.epsv_all_allows_eprt) {
            let own = a.eprt_after_epsv_all.as_ref().filter(|_| eprt);
            let r = own.or(a.after_epsv_all.as_ref());
            return self.reply(r.unwrap_or(&p.passive.after_epsv_all), &x).await;
        }
        if a.clear_setup_first {
            self.data = DataSetup::None;
        }
        let parsed = match (verb, arg, a.eprt_parse) {
            ("PORT", Some(arg), _) => command::parse_port(arg).ok_or(EprtError::Syntax),
            ("EPRT", arg, EprtParse::Lenient) => {
                command::parse_eprt_lenient(arg.unwrap_or_default())
            }
            ("EPRT", Some(arg), EprtParse::Strict) => command::parse_eprt(arg),
            ("EPRT", Some(arg), EprtParse::ProtocolFirst) => {
                command::parse_eprt_protocol_first(arg)
            }
            _ => Err(EprtError::Syntax),
        };
        let target = match parsed {
            Ok(t) => t,
            Err(e) => {
                self.anomaly(
                    AnomalyKind::BadAddressArgument,
                    &format!("bad {verb} argument"),
                    arg,
                );
                let r = match (e, eprt) {
                    (EprtError::Protocol, _) => &a.eprt_bad_protocol,
                    (EprtError::Syntax, true) => {
                        a.eprt_bad_syntax.as_ref().unwrap_or(&a.bad_syntax)
                    }
                    (EprtError::Syntax, false) => &a.bad_syntax,
                };
                return self.reply(r, &x).await;
            }
        };
        if let Some(r) = a.port_zero.as_ref().filter(|_| !eprt && target.port() == 0) {
            self.anomaly(
                AnomalyKind::BadAddressArgument,
                &format!("bad {verb} argument"),
                arg,
            );
            return self.reply(r, &x).await;
        }
        let foreign = canonical(target.ip()) != canonical(self.conn.peer.ip());
        let privileged = target.port() < 1024;
        let text = target.to_string();
        if foreign {
            self.anomaly(
                AnomalyKind::BounceAttempt,
                &format!("{verb} to {text}"),
                arg,
            );
        }
        if privileged {
            self.anomaly(
                AnomalyKind::PrivilegedPort,
                &format!("{verb} to {text}"),
                arg,
            );
        }
        if self.active_targets.len() < MAX_TARGETS {
            self.active_targets.push(target);
        }
        let refusal = if foreign && a.refuse_foreign.is_some() {
            a.refuse_foreign.as_ref()
        } else if privileged && a.refuse_privileged.is_some() {
            a.refuse_privileged.as_ref()
        } else {
            None
        };
        self.emit(FtpEventKind::ActiveTarget {
            verb: verb.into(),
            target,
            foreign,
            privileged,
            accepted: refusal.is_none(),
        });
        let x = Extra {
            target: Some(&text),
            ..x
        };
        if let Some(r) = refusal {
            let r = match (&a.eprt_refused, eprt) {
                (Some(e), true) => e,
                _ => r,
            };
            return self.reply(r, &x).await;
        }
        self.data = DataSetup::Active { target };
        self.reply(ok, &x).await
    }
}

/// The leading octal digits of `v` (C `strtoul`-like, no sign or space), 0 if none.
/// Overflow wraps; only the low bits matter to the caller.
fn parse_octal_prefix(v: &[u8]) -> u32 {
    v.iter()
        .take_while(|b| (b'0'..=b'7').contains(b))
        .fold(0u32, |acc, &b| {
            acc.wrapping_shl(3)
                .wrapping_add(u32::from(b.wrapping_sub(b'0')))
        })
}

/// An IPv4-mapped IPv6 address compared as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Whether `haystack` holds every needle, one after the other.
fn contains_in_order(haystack: &[u8], needles: &[String]) -> bool {
    let mut rest = haystack;
    for n in needles {
        let n = n.as_bytes();
        let Some(at) = rest.windows(n.len().max(1)).position(|w| w == n) else {
            return false;
        };
        rest = rest.get(at.saturating_add(n.len())..).unwrap_or_default();
    }
    true
}

pub(crate) fn peer_matches(a: IpAddr, b: IpAddr) -> bool {
    canonical(a) == canonical(b)
}

pub(crate) fn stream_end(e: StreamError) -> EndReason {
    match e {
        StreamError::Timeout => EndReason::IdleTimeout,
        StreamError::WriteTimeout => EndReason::WriteTimeout,
        StreamError::Eof { .. } => EndReason::ClientClosed,
        StreamError::Io(error) => EndReason::Io { error },
        StreamError::InputLimit => EndReason::InputLimit,
        StreamError::Shutdown => EndReason::Shutdown,
    }
}

/// Where the password starts in a line that is `PASS` behind spaces or tabs, or with a tab
/// after it.
fn misread_pass(line: &[u8]) -> Option<usize> {
    let start = line.iter().position(|&b| !matches!(b, b' ' | b'\t'))?;
    let after = start.checked_add(4)?;
    (line.get(start..after)?.eq_ignore_ascii_case(b"PASS")
        && matches!(line.get(after), Some(b' ' | b'\t'))
        && line.len() > after + 1)
        .then_some(after + 1)
}

/// `YYYYMMDD[HHMMSS[.sss]] <file>` as vsftpd reads it: the argument starts with a digit and
/// its first word is 8 or 14 bytes long, or longer than 15 with a `.` as the fifteenth. Every
/// field is read like C `atoi` (a field the word does not reach is 0), and a value out of
/// range carries into the next one.
fn time_and_file(arg: &[u8]) -> Option<(i64, &[u8])> {
    let at = arg.iter().position(|&b| b == b' ')?;
    let (word, rest) = arg.split_at(at);
    let shaped = matches!(word.len(), 8 | 14) || (word.len() > 15 && word.get(14) == Some(&b'.'));
    if !shaped || !word.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    // At most four bytes a field, so nothing overflows.
    let field =
        |from: usize, to: usize| -> i64 { atoi(word.get(from..to.min(word.len())).unwrap_or(&[])) };
    let month0 = field(4, 6) - 1;
    let year = field(0, 4) + month0.div_euclid(12);
    let month = month0.rem_euclid(12) + 1;
    let days = days_from_civil(year, month) + field(6, 8) - 1;
    let time = days * 86_400 + field(8, 10) * 3_600 + field(10, 12) * 60 + field(12, 14);
    Some((time, rest.get(1..).unwrap_or_default()))
}

/// C `atoi` of a short field: leading white space, a sign, then digits; 0 without them.
fn atoi(field: &[u8]) -> i64 {
    let mut rest = field;
    while let [b' ' | b'\t'..=b'\r', tail @ ..] = rest {
        rest = tail;
    }
    let (negative, digits) = match rest {
        [b'-', tail @ ..] => (true, tail),
        [b'+', tail @ ..] => (false, tail),
        all => (false, all),
    };
    let value = digits
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0i64, |n, &b| {
            n.saturating_mul(10)
                .saturating_add(i64::from(b.saturating_sub(b'0')))
        });
    if negative { -value } else { value }
}

/// Days from 1970-01-01 to the first of `month` (1 to 12) of `year`.
pub(crate) fn days_from_civil(year: i64, month: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_password_behind_a_space_or_a_tab_is_found() {
        for (line, at) in [
            (&b" PASS pw"[..], Some(6)),
            (b"\t\tpass pw", Some(7)),
            (b"PASS\tpw", Some(5)),
            (b" PASSWD pw", None),
            (b" PASS", None),
            (b" PASS ", None),
            (b"USER PASS x", None),
            (b"", None),
        ] {
            assert_eq!(super::misread_pass(line), at, "{line:?}");
        }
    }

    use super::parse_octal_prefix;

    #[test]
    fn octal_prefix_table() {
        // As vsftpd 3.0.5 answered SITE UMASK (masked with 0o777 by the caller).
        for (arg, want) in [
            (&b"22"[..], 0o22),
            (b"abc", 0),
            (b"0777", 0o777),
            (b"12345", 0o12345),
            (b"18", 0o1),
            (b"8", 0),
            (b" ", 0),
            (b"", 0),
        ] {
            assert_eq!(parse_octal_prefix(arg), want, "{arg:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn octal_prefix_never_panics(
            arg in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        ) {
            let _ = parse_octal_prefix(&arg);
        }

        #[test]
        fn octal_prefix_reads_octal(v in 0u32..0o1000) {
            proptest::prop_assert_eq!(parse_octal_prefix(format!("{v:o}x9").as_bytes()), v);
        }
    }
}
