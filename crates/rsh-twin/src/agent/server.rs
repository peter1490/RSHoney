//! The agent's server: a [`TwinDriver`] behind a Unix socket.
//!
//! Its callers are not trusted beyond what they were given: who may connect is checked on
//! every connection, a `prepare` must name a kind of the agent's own with an equal spec (only
//! its limits may be lower), and connections, frames, operations and twins are all bounded. A
//! caller that stalls or goes away holds nothing up, and leaves nothing behind: operations run
//! in tasks of their own, a twin made for a caller that left is destroyed, and so are all twins
//! when no request comes for [`ServerOptions::abandon_after`].

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::FutureExt as _;
use parking_lot::Mutex;
use tokio::io::AsyncReadExt as _;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::config::ServerOptions;
use super::protocol::{
    Description, ErrorKind, FrameError, KindDescription, Reply, Request, WireError, decode_request,
    encode_reply, read_frame, without_paths, write_frame,
};
use crate::driver::TwinDriver;
use crate::error::TwinError;
use crate::id::{TwinId, TwinKind};
use crate::spec::TwinSpec;

/// How long a stopping agent goes on answering after its twins are gone, at least and at
/// most.
const DRAIN_QUIET: Duration = Duration::from_millis(500);
const DRAIN_MAX: Duration = Duration::from_secs(10);

/// A twin the agent answers for.
struct Twin {
    kind: TwinKind,
    /// Its `prepare` is still running: the id stays taken until it ends.
    preparing: bool,
    /// A destroy has been asked for: the `prepare` still running undoes itself.
    doomed: bool,
    /// Cancelled when the agent has destroyed it.
    gone: CancellationToken,
}

/// What shows that somebody still cares about the twins.
struct Activity {
    last: Instant,
    /// Operations under way.
    busy: usize,
}

/// Why an operation was not done.
enum Failure {
    Twin(TwinError),
    Busy(&'static str),
    /// The caller counted on another instance.
    Restarted,
}

/// A name for one run of twins: 128 bits of the system's randomness.
fn instance() -> Result<String, TwinError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| TwinError::config(format!("the system gives no randomness: {e}")))?;
    Ok(format!("{:032x}", u128::from_ne_bytes(bytes)))
}

impl From<TwinError> for Failure {
    fn from(e: TwinError) -> Self {
        Self::Twin(e)
    }
}

struct Inner {
    driver: Arc<dyn TwinDriver>,
    options: ServerOptions,
    kinds: BTreeMap<TwinKind, TwinSpec>,
    slots: Vec<IpAddr>,
    twins: Mutex<HashMap<TwinId, Twin>>,
    /// The ids whose destroy is under way. Locked after `twins`.
    ending: Mutex<HashMap<TwinId, Turns>>,
    /// Held by the sweep that runs.
    sweeping: tokio::sync::Mutex<()>,
    connections: Arc<Semaphore>,
    requests: Semaphore,
    watches: Semaphore,
    activity: Mutex<Activity>,
    /// Renewed when the agent destroys its twins unasked (see [`Description::instance`]).
    instance: Mutex<String>,
    /// Set for good once the agent stops: nothing more is made.
    stopping: AtomicBool,
}

/// The agent's server. Cheap to clone.
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("driver", &self.inner.driver.name())
            .field("socket", &self.inner.options.socket.path)
            .finish_non_exhaustive()
    }
}

/// The destroys of one id.
#[derive(Default)]
struct Turns {
    /// Held by the one that runs.
    lock: Arc<tokio::sync::Mutex<()>>,
    /// Running and waiting.
    count: usize,
}

/// A destroy under way: its id is not given out until the last one of it is dropped.
struct Ending<'a> {
    inner: &'a Inner,
    id: &'a TwinId,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        let mut ending = self.inner.ending.lock();
        if let Some(turns) = ending.get_mut(self.id) {
            turns.count = turns.count.saturating_sub(1);
            if turns.count == 0 {
                ending.remove(self.id);
            }
        }
    }
}

/// Counts an operation as under way until it is dropped.
struct Busy(Arc<Inner>);

impl Drop for Busy {
    fn drop(&mut self) {
        let mut a = self.0.activity.lock();
        a.busy = a.busy.saturating_sub(1);
        a.last = Instant::now();
    }
}

impl Server {
    /// A server of `driver` for the kinds given, whose slots have the addresses `slots`.
    pub fn new(
        options: ServerOptions,
        driver: Arc<dyn TwinDriver>,
        kinds: Vec<TwinSpec>,
        slots: Vec<IpAddr>,
    ) -> Result<Self, TwinError> {
        options.validate()?;
        let mut by_name = BTreeMap::new();
        for spec in kinds {
            spec.validate()?;
            if let Some(twice) = by_name.insert(spec.kind.clone(), spec) {
                return Err(TwinError::config(format!(
                    "kind {} is given twice",
                    twice.kind
                )));
            }
        }
        if by_name.is_empty() {
            return Err(TwinError::config("the agent needs at least one kind"));
        }
        let watches = options.max_twins.saturating_mul(2).saturating_add(16);
        Ok(Self {
            inner: Arc::new(Inner {
                connections: Arc::new(Semaphore::new(options.limits.max_connections)),
                requests: Semaphore::new(options.limits.max_requests),
                watches: Semaphore::new(watches.min(Semaphore::MAX_PERMITS)),
                driver,
                kinds: by_name,
                slots,
                twins: Mutex::new(HashMap::new()),
                ending: Mutex::new(HashMap::new()),
                sweeping: tokio::sync::Mutex::new(()),
                activity: Mutex::new(Activity {
                    last: Instant::now(),
                    busy: 0,
                }),
                instance: Mutex::new(instance()?),
                stopping: AtomicBool::new(false),
                options,
            }),
        })
    }

    /// The twins the server holds (for tests and logs).
    pub fn twins(&self) -> Vec<TwinId> {
        let mut ids: Vec<TwinId> = self.inner.twins.lock().keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Destroys what an earlier run of the driver left. To be done before [`serve`](Self::serve).
    pub async fn sweep_leftovers(&self) -> Result<usize, TwinError> {
        let ms = self.inner.options.timeouts.destroy_ms.saturating_mul(2);
        bounded("sweep", ms, self.inner.driver.sweep()).await
    }

    /// Binds the socket with its mode and group. A socket file nobody answers on is replaced;
    /// anything else there is left, and refused.
    pub fn bind(&self) -> Result<UnixListener, TwinError> {
        let socket = &self.inner.options.socket;
        let path = &socket.path;
        let fail = |why: String| TwinError::config(format!("socket {}: {why}", path.display()));
        let io = |e: std::io::Error| fail(e.to_string());
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(fail("there is a file that is not a socket".into()));
                }
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => return Err(fail("another process answers on it".into())),
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(path).map_err(io)?;
                    }
                    Err(e) => return Err(io(e)),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        let listener = UnixListener::bind(path).map_err(io)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(socket.mode)).map_err(io)?;
        if let Some(group) = socket.group {
            std::os::unix::fs::chown(path, None, Some(group)).map_err(io)?;
        }
        Ok(listener)
    }

    /// Serves until `shutdown` fires, then destroys every twin, answers what the callers
    /// still have to ask and removes the socket. `Err` when a twin could not be destroyed.
    pub async fn serve(
        &self,
        listener: UnixListener,
        shutdown: CancellationToken,
    ) -> Result<(), TwinError> {
        let abandon = tokio::spawn(self.clone().abandon());
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => self.accepted(accepted).await,
            }
        }
        abandon.abort();
        {
            // Under the lock a `prepare` takes its place in: none does from here on.
            let _twins = self.inner.twins.lock();
            self.inner.stopping.store(true, Ordering::SeqCst);
        }
        info!("stopping: destroying every twin");
        let me = self.clone();
        let mut drain = tokio::spawn(async move { me.destroy_all().await });
        let mut drained: Option<Instant> = None;
        // Whether the drain left nothing, as far as the driver can tell.
        let mut clean = false;
        loop {
            tokio::select! {
                accepted = listener.accept() => self.accepted(accepted).await,
                all = &mut drain, if drained.is_none() => {
                    drained = Some(Instant::now());
                    clean = matches!(all, Ok(Ok(_)));
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            if let Some(at) = drained
                && (self.quiet() || at.elapsed() >= DRAIN_MAX)
            {
                break;
            }
        }
        // A `prepare` that was running may have ended after the sweep.
        let mut swept = Ok(0);
        if !clean || !self.inner.twins.lock().is_empty() {
            swept = self.destroy_all().await;
        }
        let _ = std::fs::remove_file(&self.inner.options.socket.path);
        let left = self.inner.twins.lock().len();
        if left > 0 {
            return Err(TwinError::driver(
                self.inner.driver.name(),
                "shutdown",
                format!("{left} twin(s) could not be destroyed"),
            ));
        }
        swept?;
        info!("stopped: no twin is left");
        Ok(())
    }

    fn quiet(&self) -> bool {
        let a = self.inner.activity.lock();
        a.busy == 0
            && a.last.elapsed() >= DRAIN_QUIET
            && self.inner.connections.available_permits()
                == self.inner.options.limits.max_connections
    }

    async fn accepted(
        &self,
        accepted: std::io::Result<(UnixStream, tokio::net::unix::SocketAddr)>,
    ) {
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => {
                // Out of descriptors, most likely: not a reason to spin.
                warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                return;
            }
        };
        let uid = match stream.peer_cred() {
            Ok(cred) => cred.uid(),
            Err(e) => {
                warn!(error = %e, "a connection whose user cannot be told was refused");
                return;
            }
        };
        if !self.inner.options.socket.allow_uids.contains(&uid) {
            warn!(
                uid,
                "a connection from a user that is not allowed was refused"
            );
            return;
        }
        let Ok(permit) = self.inner.connections.clone().try_acquire_owned() else {
            warn!("too many connections: one was refused");
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            me.connection(stream).await;
            drop(permit);
        });
    }

    fn patience(&self) -> Duration {
        Duration::from_millis(self.inner.options.limits.request_timeout_ms)
    }

    fn touch(&self) {
        self.inner.activity.lock().last = Instant::now();
    }

    fn begin(&self) -> Busy {
        let mut a = self.inner.activity.lock();
        a.busy = a.busy.saturating_add(1);
        a.last = Instant::now();
        drop(a);
        Busy(self.inner.clone())
    }

    /// One connection: one request, one reply.
    async fn connection(&self, stream: UnixStream) {
        let (mut read, mut write) = stream.into_split();
        let limit = self.inner.options.limits.max_frame_bytes;
        let body = match timeout(self.patience(), read_frame(&mut read, limit)).await {
            Err(_) => {
                debug!("a caller sent no request in time");
                return;
            }
            Ok(Err(e @ (FrameError::TooLarge(_) | FrameError::Empty))) => {
                warn!(error = %e, "a request was refused");
                self.refuse(&mut write, e.to_string()).await;
                return;
            }
            Ok(Err(e)) => {
                debug!(error = %e, "a connection ended before its request");
                return;
            }
            Ok(Ok(body)) => body,
        };
        let request = match decode_request(&body) {
            Ok(request) => request,
            Err(why) => {
                // Without the text the caller sent.
                warn!("a request that could not be read was refused");
                debug!(why = %without_paths(&why), "unreadable request");
                self.refuse(&mut write, why).await;
                return;
            }
        };
        self.touch();
        if let Request::Watch { id } = &request {
            self.watch(id.clone(), &mut read, &mut write).await;
            return;
        }
        let made = match &request {
            Request::Prepare { id, .. } => Some(id.clone()),
            _ => None,
        };
        let busy = self.begin();
        let me = self.clone();
        // In a task of its own: a caller that goes away cancels nothing half-way.
        let mut task = tokio::spawn(async move {
            let reply = me.operate(request).await;
            drop(busy);
            reply
        });
        let (reply, gone) = tokio::select! {
            reply = &mut task => (reply, false),
            () = gone(&mut read) => ((&mut task).await, true),
        };
        let reply = reply.unwrap_or_else(|e| {
            warn!(error = %e, "an operation failed to end");
            Reply::Error(WireError::new(ErrorKind::Driver, "the operation failed"))
        });
        let delivered = !gone && self.reply(&mut write, &reply).await;
        if !delivered
            && reply == Reply::Done
            && let Some(id) = made
        {
            warn!(twin = %id, "nobody waits for the twin that was made: destroying it");
            let busy = self.begin();
            if let Err(e) = self.destroy(&id).await {
                warn!(twin = %id, error = %e, "it could not be destroyed");
            }
            drop(busy);
        }
    }

    async fn refuse(&self, write: &mut OwnedWriteHalf, why: String) {
        let error = WireError::new(ErrorKind::Protocol, why);
        self.reply(write, &Reply::Error(error)).await;
    }

    /// Whether the caller took the reply.
    async fn reply(&self, write: &mut OwnedWriteHalf, reply: &Reply) -> bool {
        let limit = self.inner.options.limits.max_frame_bytes;
        let body = encode_reply(reply)
            .ok()
            .filter(|b| b.len() <= limit)
            .or_else(|| {
                warn!("a reply did not fit in a frame");
                let error = WireError::new(ErrorKind::Driver, "the reply does not fit in a frame");
                encode_reply(&Reply::Error(error)).ok()
            });
        let Some(body) = body else {
            return false;
        };
        matches!(
            timeout(self.patience(), write_frame(write, &body, limit)).await,
            Ok(Ok(()))
        )
    }

    /// Waits for the twin to end, for as long as the caller waits.
    async fn watch(&self, id: TwinId, read: &mut OwnedReadHalf, write: &mut OwnedWriteHalf) {
        let gone_token = self.inner.twins.lock().get(&id).map(|t| t.gone.clone());
        let reply = match gone_token {
            None => Reply::Ended("the twin agent has no twin of this id".into()),
            Some(token) => {
                let Ok(_place) = self.inner.watches.try_acquire() else {
                    let error = WireError::new(ErrorKind::Busy, "too many watches");
                    self.reply(write, &Reply::Error(error)).await;
                    return;
                };
                let ended = AssertUnwindSafe(self.inner.driver.watch(&id)).catch_unwind();
                let reason = tokio::select! {
                    // Destroyed by request: that is the reason, whatever the driver saw.
                    biased;
                    () = token.cancelled() => "the twin agent destroyed the twin".to_owned(),
                    () = gone(read) => return,
                    reason = ended => reason.map_or_else(
                        |_| "the driver panicked while watching".to_owned(),
                        |r| without_paths(&r),
                    ),
                };
                info!(twin = %id, op = "watch", %reason, "twin ended");
                Reply::Ended(reason)
            }
        };
        self.reply(write, &reply).await;
    }

    /// Does one operation and logs it.
    async fn operate(&self, request: Request) -> Reply {
        let op = request.op();
        let twin = request.twin().cloned();
        let kind = match &request {
            Request::Prepare { spec, .. } => Some(spec.kind.clone()),
            _ => twin
                .as_ref()
                .and_then(|id| self.inner.twins.lock().get(id).map(|t| t.kind.clone())),
        };
        let started = Instant::now();
        let result = self.perform(request).await;
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let twin = twin.as_ref().map_or("-", TwinId::as_str);
        let kind = kind.as_ref().map_or("-", TwinKind::as_str);
        let routine = matches!(
            op,
            "describe" | "health" | "endpoints" | "owned_twins" | "network_identity"
        );
        match result {
            Ok(reply) => {
                if routine {
                    debug!(op, twin, kind, ms, outcome = "ok");
                } else {
                    info!(op, twin, kind, ms, outcome = "ok");
                }
                reply
            }
            Err(Failure::Busy(why)) => {
                warn!(op, twin, kind, ms, outcome = "refused", why);
                Reply::Error(WireError::new(ErrorKind::Busy, why))
            }
            Err(Failure::Restarted) => {
                let why = "the twin agent was restarted";
                warn!(op, twin, kind, ms, outcome = "refused", why);
                Reply::Error(WireError::new(ErrorKind::Restarted, why))
            }
            Err(Failure::Twin(e)) => {
                warn!(op, twin, kind, ms, outcome = "failed", error = %e);
                Reply::Error(WireError::from_twin(&e))
            }
        }
    }

    /// A place among the operations running at once.
    async fn turn(&self) -> Result<tokio::sync::SemaphorePermit<'_>, Failure> {
        match timeout(self.patience(), self.inner.requests.acquire()).await {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(Failure::Busy("too many operations at once")),
        }
    }

    async fn perform(&self, request: Request) -> Result<Reply, Failure> {
        let driver = &self.inner.driver;
        let t = &self.inner.options.timeouts;
        Ok(match request {
            Request::Describe => Reply::Description(self.describe()),
            Request::Prepare { id, spec, instance } => {
                if instance != *self.inner.instance.lock() {
                    return Err(Failure::Restarted);
                }
                self.prepare(id, &spec).await?
            }
            Request::Start { id } => {
                let _turn = self.turn().await?;
                bounded("start", t.start_ms, driver.start(&id)).await?;
                Reply::Done
            }
            Request::Health { id } => {
                let _turn = self.turn().await?;
                Reply::Health(bounded("health", t.health_ms, driver.health(&id)).await?)
            }
            Request::Endpoints { id } => {
                let _turn = self.turn().await?;
                Reply::Endpoints(bounded("endpoints", t.health_ms, driver.endpoints(&id)).await?)
            }
            Request::Pause { id } => {
                let _turn = self.turn().await?;
                bounded("pause", t.pause_ms, driver.pause(&id)).await?;
                Reply::Done
            }
            Request::Resume { id } => {
                let _turn = self.turn().await?;
                bounded("resume", t.pause_ms, driver.resume(&id)).await?;
                Reply::Done
            }
            // Never waits for a turn: it is what frees resources.
            Request::Destroy { id } => {
                self.destroy(&id).await?;
                Reply::Done
            }
            Request::Sweep => Reply::Count(self.destroy_all().await?),
            Request::OwnedTwins => {
                let _turn = self.turn().await?;
                Reply::Twins(bounded("owned_twins", t.destroy_ms, driver.owned_twins()).await?)
            }
            Request::SweepUnattributed => {
                let _turn = self.turn().await?;
                let n = bounded("sweep", t.destroy_ms, driver.sweep_unattributed()).await?;
                Reply::Count(u64::try_from(n).unwrap_or(u64::MAX))
            }
            Request::NetworkIdentity { id } => {
                let _turn = self.turn().await?;
                let asked = async { Ok(driver.network_identity(&id).await) };
                Reply::Identity(bounded("network_identity", t.health_ms, asked).await?)
            }
            // Answered by `watch`.
            Request::Watch { .. } => return Err(Failure::Busy("not an operation")),
        })
    }

    fn describe(&self) -> Description {
        let driver = &self.inner.driver;
        Description {
            instance: self.inner.instance.lock().clone(),
            driver: driver.name().to_owned(),
            kinds: self
                .inner
                .kinds
                .values()
                .map(|spec| KindDescription {
                    kind: spec.kind.clone(),
                    capabilities: driver.capabilities(spec),
                })
                .collect(),
            slots: self.inner.slots.clone(),
            abandon_after_ms: u64::try_from(self.inner.options.abandon_after.as_millis())
                .unwrap_or(u64::MAX),
        }
    }

    async fn prepare(&self, id: TwinId, spec: &TwinSpec) -> Result<Reply, Failure> {
        let Some(own) = self.inner.kinds.get(&spec.kind) else {
            return Err(TwinError::UnknownKind(spec.kind.to_string()).into());
        };
        let max = own.limits;
        // The agent's own, but for the limits: a farm lowers them to those of the pool it was
        // given.
        let own = TwinSpec {
            limits: spec.limits,
            ..own.clone()
        };
        let over = !spec.limits.within(&max);
        if own != *spec || over {
            // Which part, so that the operator knows where to look.
            let parts = [
                ("services", own.services != spec.services),
                ("limits", over),
                ("network", own.network != spec.network),
                ("backend", own.backend != spec.backend),
            ];
            let differing: Vec<&str> = parts.iter().filter(|p| p.1).map(|p| p.0).collect();
            return Err(TwinError::Config(format!(
                "the spec of kind {} differs from the twin agent's ({})",
                spec.kind,
                differing.join(", ")
            ))
            .into());
        }
        own.limits.validate()?;
        let _turn = self.turn().await?;
        {
            let mut twins = self.inner.twins.lock();
            if self.inner.stopping.load(Ordering::SeqCst) {
                return Err(Failure::Busy("the twin agent is stopping"));
            }
            // What a destroy still removes must not be the new twin's.
            if self.inner.ending.lock().contains_key(&id) {
                return Err(Failure::Busy(
                    "the twin of this id is still being destroyed",
                ));
            }
            if twins.contains_key(&id) {
                return Err(TwinError::driver(
                    self.inner.driver.name(),
                    "prepare",
                    "a twin of this id is live",
                )
                .into());
            }
            if twins.len() >= self.inner.options.max_twins {
                return Err(TwinError::NoCapacity {
                    kind: own.kind.to_string(),
                    reason: "the twin agent holds as many twins as it may".into(),
                }
                .into());
            }
            twins.insert(
                id.clone(),
                Twin {
                    kind: own.kind.clone(),
                    preparing: true,
                    doomed: false,
                    gone: CancellationToken::new(),
                },
            );
        }
        let ms = self.inner.options.timeouts.prepare_ms;
        let made = bounded("prepare", ms, self.inner.driver.prepare(&id, &own)).await;
        let doomed = {
            let mut twins = self.inner.twins.lock();
            twins.get_mut(&id).is_none_or(|t| {
                t.preparing = false;
                t.doomed
            })
        };
        match made {
            Ok(()) if !doomed => Ok(Reply::Done),
            // Made in part, or destroyed while it was being made.
            made => {
                if let Err(e) = self.destroy(&id).await {
                    warn!(twin = %id, error = %e, "a twin that was not wanted could not be destroyed");
                }
                Err(made
                    .err()
                    .unwrap_or(TwinError::UnknownTwin(id.to_string()))
                    .into())
            }
        }
    }

    /// Destroys one twin. The destroys of an id take turns, and until the last has ended no
    /// `prepare` of it is taken: a driver finds what it removes by the id. A `prepare`
    /// already running is not waited for; the driver's destroy ends it.
    async fn destroy(&self, id: &TwinId) -> Result<(), TwinError> {
        let (lock, _ending) = {
            let mut twins = self.inner.twins.lock();
            if let Some(t) = twins.get_mut(id) {
                t.doomed = true;
            }
            let mut ending = self.inner.ending.lock();
            let turns = ending.entry(id.clone()).or_default();
            turns.count = turns.count.saturating_add(1);
            let ending = Ending {
                inner: &self.inner,
                id,
            };
            (turns.lock.clone(), ending)
        };
        let _turn = lock.lock().await;
        let ms = self.inner.options.timeouts.destroy_ms;
        bounded("destroy", ms, self.inner.driver.destroy(id)).await?;
        self.forget(id);
        Ok(())
    }

    /// A destroyed twin: its watches hear of it. Its id stays taken while its `prepare` runs.
    fn forget(&self, id: &TwinId) {
        let mut twins = self.inner.twins.lock();
        if let Some(t) = twins.get(id) {
            t.gone.cancel();
            if !t.preparing {
                twins.remove(id);
            }
        }
    }

    /// Destroys every twin of the driver. Returns how many objects the driver says it removed.
    ///
    /// Sweeps take turns among themselves and for none of the other operations': like a
    /// destroy, a sweep is what frees resources.
    async fn destroy_all(&self) -> Result<u64, TwinError> {
        let _one = self.inner.sweeping.lock().await;
        let ids: Vec<TwinId> = {
            let mut twins = self.inner.twins.lock();
            twins.values_mut().for_each(|t| t.doomed = true);
            twins.keys().cloned().collect()
        };
        match self.sweep_leftovers().await {
            Ok(n) => {
                ids.iter().for_each(|id| self.forget(id));
                Ok(u64::try_from(n).unwrap_or(u64::MAX))
            }
            Err(e) => {
                warn!(error = %e, "the sweep failed: destroying the twins one by one");
                let (mut n, mut failed) = (0u64, false);
                for id in &ids {
                    match self.destroy(id).await {
                        Ok(()) => n = n.saturating_add(1),
                        Err(e) => {
                            failed = true;
                            warn!(twin = %id, error = %e, "destroy failed");
                        }
                    }
                }
                // The sweep may have failed on something the agent does not hold.
                let ms = self.inner.options.timeouts.destroy_ms;
                let listed = bounded("owned_twins", ms, self.inner.driver.owned_twins()).await;
                let nothing = listed.is_ok_and(|l| l.is_none_or(|ids| ids.is_empty()));
                if failed || !nothing {
                    return Err(TwinError::driver(
                        self.inner.driver.name(),
                        "sweep",
                        format!("something is left: {e}"),
                    ));
                }
                Ok(n)
            }
        }
    }

    /// Destroys every twin when no request has come for long: the farm is gone.
    async fn abandon(self) {
        let after = self.inner.options.abandon_after;
        let every = (after / 4).clamp(Duration::from_millis(20), Duration::from_secs(5));
        loop {
            tokio::time::sleep(every).await;
            let idle = {
                let a = self.inner.activity.lock();
                a.busy == 0 && a.last.elapsed() >= after
            };
            if idle && !self.inner.twins.lock().is_empty() {
                warn!(
                    after_secs = after.as_secs_f64(),
                    "no request for too long: destroying every twin"
                );
                // Before the slots are free: a caller that wakes up is refused until it has
                // let go of these twins.
                match instance() {
                    Ok(new) => *self.inner.instance.lock() = new,
                    Err(e) => warn!(error = %e, "the instance could not be renewed"),
                }
                let busy = self.begin();
                if let Err(e) = self.destroy_all().await {
                    warn!(error = %e, "not every twin could be destroyed");
                }
                drop(busy);
            }
        }
    }
}

/// Resolves when the caller has closed its side, or has sent more than its one request.
async fn gone(read: &mut OwnedReadHalf) {
    let mut byte = [0u8; 1];
    let _ = read.read(&mut byte).await;
}

/// A driver call in bounded time. One that panics has failed.
async fn bounded<T>(
    op: &'static str,
    ms: u64,
    call: impl std::future::Future<Output = Result<T, TwinError>>,
) -> Result<T, TwinError> {
    let after = Duration::from_millis(ms);
    match timeout(after, AssertUnwindSafe(call).catch_unwind()).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(TwinError::driver("agent", op, "the driver panicked")),
        Err(_) => Err(TwinError::Timeout { op, after }),
    }
}
