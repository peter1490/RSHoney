//! Sessions on the decoy's twin (`twin_shell`).
//!
//! At the first session channel after a login the honey table accepted, the connection gets a
//! twin and logs in to its SSH server as the same account with the same password; from then on
//! shells and commands are carried there ([`channel`]) and SFTP and SCP work on its files
//! ([`files`]). The engine goes on serving the client: identification, algorithms, host keys
//! and authentication are the persona's. The connections of one actor hold one twin, shared
//! with the channels forwarding hands to it and kept for a while after the last
//! ([`TwinManager::share_for`]); each logs in to it by itself.
//!
//! When no twin can be had, the descriptor says whether the emulator answers or the session
//! is refused, separately for an actor this decoy gave a twin before, who knows what that
//! machine looks like. Who was answered by the emulator keeps it for a while.

mod channel;
mod client;
mod evidence;
pub(crate) mod files;
pub(crate) mod lines;
mod record;
mod screen;
mod sftp;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{AuthDecision, BoxFuture, CapturedSecret};
use rsh_core::event::{Payload, TwinDetail, TwinState};
use rsh_proto_ssh::backend::{ExitStatus, SessionIo, SessionKind, SessionRequest};
use rsh_proto_ssh::{AuthAttempt, DataStream, SshPersona};
use russh::keys::PublicKey;
use serde_json::json;
use tokio::io::AsyncRead;
use tokio::sync::{OnceCell, watch};
use tokio_util::sync::CancellationToken;

use self::channel::{Stops, Streams};
pub(crate) use self::client::ClientProfile;
use self::client::{Link, Misbehaved, Profile};
use self::evidence::{Evidence, EvidenceLimits, Origin};
use self::files::TwinFs;
use self::record::Tape;
use self::sftp::SftpLimits;
use super::descriptor::{AfterEmulator, TwinFallback, TwinShellLimits, TwinShellSpec};
use super::shell::ActiveGuard;
use super::telemetry::{Note, Telemetry};
use crate::services::{DecoyContext, SessionCtx};
use crate::shared::auth::HoneyAuth;
use crate::twin::{DecoyTwin, QualifiedActor, Refusal, TwinManager, TwinShare};

/// Descriptor kind of an SSH host key, private or public.
const KIND_HOST_KEY: &str = "ssh-hostkey";
/// Most channels whose clear text is recorded at once.
const MAX_TAPES: usize = 64;

/// The one twin a connection holds, for its sessions and its forwarded channels. Taking a
/// second one would end the first when either is released.
#[derive(Default)]
pub(crate) struct SharedSlot {
    slot: tokio::sync::Mutex<Option<Arc<TwinShare>>>,
}

impl SharedSlot {
    /// The connection's twin, acquired with `acquire` when it holds none yet. A twin that
    /// was taken back stays the connection's: it never gets another. The caller bounds the
    /// time.
    pub async fn acquire(
        &self,
        acquire: impl Future<Output = Result<TwinShare, Refusal>>,
    ) -> Result<Arc<TwinShare>, Refusal> {
        let mut slot = self.slot.lock().await;
        if let Some(held) = slot.as_ref() {
            return Ok(held.clone());
        }
        let acquired = Arc::new(acquire.await?);
        *slot = Some(acquired.clone());
        Ok(acquired)
    }

    async fn release(&self) {
        self.slot.lock().await.take();
    }
}

struct TwinPath {
    decoy: Arc<DecoyTwin>,
    manager: Arc<TwinManager>,
}

/// The hand-over settings of one instance.
pub(crate) struct TwinShell {
    path: Option<TwinPath>,
    service: String,
    fallback: TwinFallback,
    fallback_after_twin: TwinFallback,
    after_emulator: AfterEmulator,
    emulator_memory_secs: u64,
    /// How long an actor's twin is kept without a connection.
    keep: Duration,
    /// The keys the twin may present; any when empty.
    expected: Arc<Vec<PublicKey>>,
    profile: Profile,
    connect_timeout: Duration,
    login_timeout: Duration,
    limits: TwinShellLimits,
    auth: Arc<HoneyAuth>,
    symlink_target_first: bool,
}

impl std::fmt::Debug for TwinShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwinShell")
            .field("service", &self.service)
            .field("twin", &self.path.is_some())
            .finish_non_exhaustive()
    }
}

impl TwinShell {
    /// The settings of the descriptor's `twin_shell` block.
    pub fn build(
        spec: &TwinShellSpec,
        persona: &SshPersona,
        ctx: &DecoyContext<'_>,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<Self>, String> {
        let path = match (&ctx.twin, &ctx.shared.twins) {
            (Some(decoy), Some(manager)) => Some(TwinPath {
                decoy: decoy.clone(),
                manager: manager.clone(),
            }),
            _ => {
                warnings.push(
                    "twin_shell: the decoy has no twin policy: every session uses the fallback"
                        .into(),
                );
                None
            }
        };
        if spec.service.is_empty() {
            return Err("twin_shell.service is empty".into());
        }
        let mut expected = Vec::with_capacity(spec.host_keys.len());
        for name in &spec.host_keys {
            let text = ctx
                .catalog
                .descriptor(KIND_HOST_KEY, name)
                .map_err(|e| format!("twin_shell host key {name}: {e}"))?;
            expected.push(
                client::host_public_key(&text)
                    .map_err(|e| format!("twin_shell host key {name}: {e}"))?,
            );
        }
        let client = match &spec.client {
            Some(c) => c.clone(),
            None => ClientProfile::captured()?,
        };
        let profile = Profile::new(&client).map_err(|e| format!("twin_shell.client: {e}"))?;
        if spec.client.is_some() && !profile.not_offered.is_empty() {
            warnings.push(format!(
                "twin_shell.client: not offered to the twin, as this build cannot speak them: {}",
                profile.not_offered.join(", ")
            ));
        }
        Ok(Arc::new(Self {
            path,
            service: spec.service.clone(),
            fallback: spec.fallback,
            fallback_after_twin: spec.fallback_after_twin,
            after_emulator: spec.fallback_after_emulator,
            emulator_memory_secs: spec.emulator_memory_secs,
            keep: Duration::from_secs(spec.keep_secs),
            expected: Arc::new(expected),
            profile,
            connect_timeout: Duration::from_millis(spec.connect_timeout_ms),
            login_timeout: Duration::from_millis(spec.login_timeout_ms),
            limits: spec.limits.clone(),
            auth: Arc::new(ctx.auth.clone()),
            symlink_target_first: persona
                .sftp
                .as_ref()
                .is_some_and(|s| s.symlink_target_first),
        }))
    }

    /// The hand-over of one connection.
    pub fn for_connection(
        self: &Arc<Self>,
        ctx: SessionCtx,
        telemetry: Telemetry,
        output_bytes: usize,
    ) -> Arc<TwinConn> {
        Arc::new(TwinConn {
            shared: self.clone(),
            ctx,
            telemetry,
            output_bytes,
            slot: Arc::new(SharedSlot::default()),
            login: Mutex::new(None),
            outcome: OnceCell::new(),
            answered_by: watch::Sender::new(None),
            tapes: Mutex::new(HashMap::new()),
        })
    }
}

/// The login the connection was let in with.
#[derive(Clone)]
struct Login {
    username: String,
    principal: String,
    /// Never logged, never put in an event: the credential event has it already.
    password: Option<String>,
    honey: bool,
}

/// A twin the connection is logged in to.
pub(crate) struct Attached {
    link: Arc<Link>,
    /// Its files, for SFTP and SCP.
    pub files: Arc<TwinFs>,
    /// The connection's hold of its twin.
    slot: Arc<TwinShare>,
    id: String,
    pool: String,
    /// The account logged in to on it.
    user: String,
}

/// Who answers the connection's sessions.
pub(crate) enum Outcome {
    Twin(Arc<Attached>),
    Emulator,
    Refused,
}

/// One connection's hand-over.
pub(crate) struct TwinConn {
    shared: Arc<TwinShell>,
    ctx: SessionCtx,
    telemetry: Telemetry,
    /// Most output kept with a command.
    output_bytes: usize,
    slot: Arc<SharedSlot>,
    login: Mutex<Option<Login>>,
    outcome: OnceCell<Outcome>,
    /// The revocation of the twin that answers the sessions, once one does.
    answered_by: watch::Sender<Option<CancellationToken>>,
    /// The clear text of each channel on the twin, by channel number.
    tapes: Mutex<HashMap<u32, Tape>>,
}

impl TwinConn {
    /// The twin slot forwarded channels share with the sessions.
    pub fn slot(&self) -> Arc<SharedSlot> {
        self.slot.clone()
    }

    /// Resolves when the twin that answers the sessions is taken back: a kill switch, the
    /// pool's limits. Never, while none does.
    pub async fn taken_back(&self) {
        let mut answered_by = self.answered_by.subscribe();
        let revoked = match answered_by.wait_for(Option::is_some).await {
            Ok(revoked) => revoked.clone(),
            Err(_) => None,
        };
        match revoked {
            Some(revoked) => revoked.cancelled().await,
            None => std::future::pending().await,
        }
    }

    /// An authentication attempt that succeeded.
    pub fn accepted(&self, attempt: &AuthAttempt) {
        let password = match &attempt.credential.secret {
            CapturedSecret::Plaintext { password } => Some(password.clone()),
            CapturedSecret::PlaintextBytes { password } => String::from_utf8(password.clone()).ok(),
            _ => None,
        };
        let principal = match &attempt.policy_decision {
            AuthDecision::Accept { principal } => principal.clone(),
            _ => String::new(),
        };
        let mut login = self.login.lock();
        // With several methods required, the password is the one to keep.
        if password.is_some() || login.is_none() {
            *login = Some(Login {
                username: attempt.credential.username.clone().unwrap_or_default(),
                principal,
                password,
                honey: self.shared.auth.is_honey_credential(&attempt.credential),
            });
        }
    }

    /// Who answers, once decided.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.get()
    }

    /// Decides who answers: the first call does, within the descriptor's times.
    pub async fn decide(&self) -> &Outcome {
        self.outcome.get_or_init(|| self.choose()).await
    }

    async fn choose(&self) -> Outcome {
        let decoy = &self.ctx.conn.decoy_id;
        let actor = self.ctx.actor.as_deref();
        let known = match (&self.shared.path, actor) {
            (Some(path), Some(actor)) => {
                path.manager.recall_actor(decoy, actor).await;
                path.manager.qualified_actor(decoy, actor)
            }
            _ => None,
        };
        let had_twin = known.as_ref().is_some_and(|q| q.had_twin);
        let fallback = |had_twin| {
            if had_twin {
                self.shared.fallback_after_twin
            } else {
                self.shared.fallback
            }
        };
        let Some(path) = &self.shared.path else {
            return match fallback(had_twin) {
                TwinFallback::Emulator => Outcome::Emulator,
                TwinFallback::Refuse => Outcome::Refused,
            };
        };
        let met_emulator = !had_twin
            && self.shared.after_emulator == AfterEmulator::Emulator
            && known.as_ref().is_some_and(|q| {
                q.met_emulator_at != 0
                    && rsh_base::unix_seconds(path.manager.env().as_ref())
                        .saturating_sub(q.met_emulator_at)
                        < self.shared.emulator_memory_secs
            });
        if met_emulator {
            return self.emulator(path);
        }
        let login = self.login.lock().clone();
        let Some(login) = login.filter(|l| l.honey) else {
            // Not a login a twin is for.
            return match (had_twin, fallback(had_twin)) {
                (true, TwinFallback::Refuse) => Outcome::Refused,
                _ => self.emulator(path),
            };
        };
        match self.attach(path, &login).await {
            Ok(attached) => {
                if let Some(actor) = actor {
                    path.manager.qualify_actor(
                        decoy,
                        actor,
                        QualifiedActor {
                            had_twin: true,
                            ..QualifiedActor::default()
                        },
                    );
                }
                Outcome::Twin(Arc::new(attached))
            }
            Err((twin, reason)) => {
                self.twin_event(TwinDetail {
                    id: twin,
                    pool: Some(path.decoy.pool.clone()),
                    state: Some(TwinState::Unavailable),
                    reason: Some(reason),
                    ..TwinDetail::default()
                })
                .await;
                // Asked again: another connection of the actor may have met the twin
                // meanwhile.
                let session = &self.ctx.conn.session_id;
                let had_twin = had_twin
                    || actor.is_some_and(|a| path.manager.actor_has_twin(decoy, a, session));
                match fallback(had_twin) {
                    TwinFallback::Emulator => self.emulator(path),
                    TwinFallback::Refuse => Outcome::Refused,
                }
            }
        }
    }

    /// The emulator answers, and the actor is remembered as one it did.
    fn emulator(&self, path: &TwinPath) -> Outcome {
        if let Some(actor) = self.ctx.actor.as_deref() {
            path.manager.qualify_actor(
                &self.ctx.conn.decoy_id,
                actor,
                QualifiedActor {
                    met_emulator_at: rsh_base::unix_seconds(path.manager.env().as_ref()),
                    ..QualifiedActor::default()
                },
            );
        }
        Outcome::Emulator
    }

    /// A twin, logged in to; or the twin it got as far as, and why not.
    async fn attach(
        &self,
        path: &TwinPath,
        login: &Login,
    ) -> Result<Attached, (Option<String>, String)> {
        let shared = &self.shared;
        let Some(password) = &login.password else {
            return Err((
                None,
                "the login gave no password to log in to the twin with".into(),
            ));
        };
        let conn = &self.ctx.conn;
        let actor = self.ctx.actor.as_deref();
        let mut facts = path.manager.first_byte_facts(
            &conn.decoy_id,
            actor,
            conn.peer.ip(),
            &conn.session_id,
            Some(path.decoy.exposure.clone()),
        );
        facts.honey_credential_used = true;
        let requester = TwinManager::requester(actor, conn.peer.ip());
        let within = Duration::from_millis(shared.limits.acquire_timeout_ms);
        let acquire = path
            .manager
            .share_for(&path.decoy, actor, &facts, &requester, shared.keep);
        // Dropping the wait leaves the acquisition to finish and give its twin back.
        let slot = tokio::select! {
            slot = tokio::time::timeout(within, self.slot.acquire(acquire)) => slot
                .map_err(|_| (None, "no twin in time".to_owned()))?
                .map_err(|refusal| (None, refusal.to_string()))?,
            () = self.ctx.cancel.cancelled() => return Err((None, "the session ended".into())),
        };
        let id = slot.lease().twin_id().to_string();
        let failed = |why: String| {
            slot.failed();
            (Some(id.clone()), why)
        };
        let user = super::account(&login.principal, &login.username);
        let telemetry = self.telemetry.clone();
        let misbehaved: Misbehaved = Arc::new(move |detail| {
            telemetry.send(Note::Anomaly {
                protocol: "service",
                code: "twin_opened_channel".into(),
                detail,
            });
        });
        let login = async {
            let stream = rsh_twin::relay::connect_service(
                slot.lease(),
                &shared.service,
                shared.connect_timeout,
            )
            .await
            .map_err(|e| failed(format!("twin service {}: {e}", shared.service)))?;
            Link::open(
                &shared.profile,
                stream,
                shared.expected.clone(),
                &user,
                password,
                shared.login_timeout,
                misbehaved,
            )
            .await
            .map_err(|e| failed(e.to_string()))
        };
        let revoked = slot.lease().revoked();
        let link = tokio::select! {
            link = login => link?,
            () = revoked.cancelled() => return Err(failed("the twin was taken back".into())),
            () = self.ctx.cancel.cancelled() => return Err(failed("the session ended".into())),
        };
        let link = Arc::new(link);
        slot.shown();
        // From now on the twin is the machine the client is on.
        self.answered_by.send_replace(Some(slot.lease().revoked()));
        let mut detail = TwinDetail {
            id: Some(id.clone()),
            pool: Some(path.decoy.pool.clone()),
            state: Some(TwinState::Attached),
            ..TwinDetail::default()
        };
        detail.extra.insert(
            "ssh_session".into(),
            json!({"service": shared.service, "user": user, "host_key": link.host_key}),
        );
        self.twin_event(detail).await;
        let limits = &shared.limits;
        let files = TwinFs::new(
            link.clone(),
            self.telemetry.clone(),
            SftpLimits {
                packet: limits.sftp_max_packet_bytes,
                names: limits.sftp_max_names,
                listing_bytes: limits.sftp_max_listing_bytes,
                request: Duration::from_millis(limits.request_timeout_ms),
            },
            shared.symlink_target_first,
            slot.lease().revoked(),
            slot.lease().activity(),
        );
        Ok(Attached {
            link,
            user: user.to_string(),
            files: Arc::new(files),
            slot,
            id,
            pool: path.decoy.pool.clone(),
        })
    }

    async fn twin_event(&self, detail: TwinDetail) {
        let event = self.ctx.emitter.event(Payload::Twin(detail));
        self.telemetry.deliver(Note::Event(Box::new(event))).await;
    }

    /// Starts recording the clear text of a channel on the twin.
    pub fn record_channel(&self, channel: u32) {
        let mut tapes = self.tapes.lock();
        if tapes.len() < MAX_TAPES || tapes.contains_key(&channel) {
            let tape = Tape::new(
                &self.ctx.recorder,
                self.ctx.conn.clone(),
                self.ctx.wire.as_ref().map(rsh_recorder::StreamHandle::id),
                &format!("ssh-twin-channel:{channel}"),
            );
            tapes.insert(channel, tape);
        }
    }

    /// A channel number is given again: what was recorded of the earlier one is complete.
    pub fn retire_channel(&self, channel: u32) {
        self.tapes.lock().remove(&channel);
    }

    /// Data of a channel, as the engine saw it.
    pub fn data(&self, channel: u32, stream: DataStream, data: &[u8]) {
        if let Some(tape) = self.tapes.lock().get_mut(&channel) {
            match stream {
                DataStream::Stdin => tape.inbound(data),
                _ => tape.outbound(data),
            }
        }
    }

    /// Runs a shell or a command on the twin.
    pub fn run(
        self: &Arc<Self>,
        attached: Arc<Attached>,
        request: SessionRequest,
        io: SessionIo,
        input: Option<Arc<super::input::Input>>,
        running: ActiveGuard,
    ) -> BoxFuture<'static, ExitStatus> {
        let conn = self.clone();
        Box::pin(async move {
            let _running = running;
            let SessionIo {
                stdin,
                stdout,
                stderr,
                signals,
                ..
            } = io;
            // What a command reads of its input is reported as the emulator's is.
            let stdin: Box<dyn AsyncRead + Unpin + Send> = match input {
                Some(input) => Box::new(super::input::Recorded::new(stdin, input)),
                None => Box::new(stdin),
            };
            let streams = Streams {
                stdin,
                stdout,
                stderr,
                signals,
            };
            conn.carry(&attached, &request, streams).await
        })
    }

    async fn carry(
        &self,
        attached: &Attached,
        request: &SessionRequest,
        streams: Streams<Box<dyn AsyncRead + Unpin + Send>>,
    ) -> ExitStatus {
        let limits = &self.shared.limits;
        let within = Duration::from_millis(limits.request_timeout_ms);
        let stops = Stops {
            revoked: attached.slot.lease().revoked(),
            cancel: self.ctx.cancel.clone(),
            activity: attached.slot.lease().activity(),
        };
        let opened = tokio::select! {
            opened = channel::open(&attached.link, request, within) => opened,
            () = stops.revoked.cancelled() => None,
            () = stops.cancel.cancelled() => None,
        };
        let Some(opened) = opened else {
            self.telemetry
                .deliver(Note::Anomaly {
                    protocol: "service",
                    code: "twin_channel_refused".into(),
                    detail: format!("channel {}: the twin started no program", request.channel),
                })
                .await;
            return ExitStatus::None;
        };
        let origin = Origin {
            channel: request.channel,
            decoy_id: self.ctx.conn.decoy_id.clone(),
            session_id: self.ctx.conn.session_id.clone(),
            account: attached.user.clone(),
        };
        let bounds = EvidenceLimits {
            output_bytes: self.output_bytes,
            line_bytes: limits.max_line_bytes,
            commands: limits.max_commands,
            alternate_lines: limits.max_alternate_lines,
            typed_bytes: limits.max_typed_bytes,
            reader_work: limits.reader_work,
            reader_work_per_byte: limits.reader_work_per_byte,
        };
        let size = |v: u32| u16::try_from(v).unwrap_or(u16::MAX);
        let evidence = match (&request.kind, &request.pty) {
            (SessionKind::Exec { command }, None) => {
                Evidence::exec(origin, bounds, command.clone())
            }
            (SessionKind::Exec { command }, Some(pty)) => Evidence::exec_on_terminal(
                origin,
                bounds,
                command.clone(),
                size(pty.cols),
                size(pty.rows),
            ),
            (_, Some(pty)) => Evidence::terminal(origin, bounds, size(pty.cols), size(pty.rows)),
            (_, None) => Evidence::lines(origin, bounds),
        };
        channel::carry(
            opened,
            streams,
            evidence,
            self.telemetry.clone(),
            stops,
            Duration::from_millis(limits.line_quiet_ms),
        )
        .await
    }

    /// Why the connection leaves `attached`, in the farm's own words.
    async fn why_detached(&self, attached: &Attached) -> String {
        let ended = "ssh connection ended";
        let Some(manager) = self.shared.path.as_ref().map(|p| &p.manager) else {
            return ended.into();
        };
        let session = &self.ctx.conn.session_id;
        if attached.slot.lease().is_revoked() {
            let cause = manager.why_taken(&attached.id, session).await;
            return format!("the twin was taken back: {cause}");
        }
        if self.ctx.cancel.is_cancelled()
            && let Some(cause) = manager.why_stopped(session).await
        {
            return format!("{ended}: {cause}");
        }
        ended.into()
    }

    /// The connection is over: uploads are completed on the twin, and the twin is released.
    pub async fn finish(&self) {
        self.tapes.lock().clear();
        if let Some(Outcome::Twin(attached)) = self.outcome.get() {
            // Before the uploads are completed, which may take a while.
            let reason = self.why_detached(attached).await;
            attached
                .files
                .flush(Duration::from_millis(self.shared.limits.flush_timeout_ms))
                .await;
            self.twin_event(TwinDetail {
                id: Some(attached.id.clone()),
                pool: Some(attached.pool.clone()),
                state: Some(TwinState::Detached),
                reason: Some(reason),
                ..TwinDetail::default()
            })
            .await;
        }
        self.slot.release().await;
    }
}
