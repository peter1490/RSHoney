//! The farm's side of the [twin agent](crate::agent): a [`TwinDriver`] whose driver runs in
//! another process, reached through a Unix socket.
//!
//! An agent that is away gives errors the pool handles, never a panic or a wait without end,
//! and nothing has to be reconnected: every call opens its own connection. What matters is to
//! tell the pool what is true of a twin:
//!
//! * A `prepare` that never reached the agent made nothing, so the `destroy` that follows it
//!   succeeds. Without that, an absent agent would leave the pool with a twin it cannot
//!   destroy, and the pool would freeze.
//! * A `destroy` rides through a restart of the agent ([`AgentDriverConfig::retry_ms`]).
//! * A restarted agent gives its slots out again from the first, while the pool may still
//!   hold leases on twins that were in them: another session's traffic would bear the same
//!   address. Each agent therefore names itself
//!   ([`Description::instance`](crate::agent::protocol::Description::instance)). On a new name
//!   every watch of a twin of the one before ends, and nothing is made until the pool has
//!   destroyed them all.
//!
//! While twins live, the driver asks the agent to describe itself now and then, so that the
//! agent knows its farm is there ([`ServerOptions::abandon_after`]).
//!
//! [`ServerOptions::abandon_after`]: crate::agent::ServerOptions::abandon_after

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};
use tracing::{debug, info, warn};

use crate::agent::protocol::{
    DEFAULT_MAX_FRAME, Description, ErrorKind, FRAME_LIMITS, Reply, Request, WireError,
    decode_reply, encode_request, read_frame, write_frame,
};
use crate::driver::{
    DriverCapabilities, EnforcedLimits, ServiceEndpoint, TwinDriver, TwinHealth,
    TwinNetworkIdentity,
};
use crate::error::TwinError;
use crate::id::{TwinId, is_safe_abs_path};
use crate::pool::DriverTimeouts;
use crate::spec::TwinSpec;

/// How long a connection may take to be accepted.
const CONNECT: Duration = Duration::from_secs(2);
/// Added to the driver's own bound, so that the agent's answer comes first.
const MARGIN: Duration = Duration::from_secs(5);
/// Longest a `health` or `endpoints` call waits for an agent that does not answer the door.
const BRIEF_RETRY: Duration = Duration::from_secs(1);
/// A description older than this is asked for again before a twin is made.
const DESCRIPTION_AGE: Duration = Duration::from_secs(30);
/// Ids remembered of `prepare`s that never reached the agent, and of destroys given up on.
const REMEMBERED: usize = 4096;

fn d_retry() -> u64 {
    10_000
}
fn d_max_frame() -> usize {
    DEFAULT_MAX_FRAME
}

/// The driver the agent is expected to run. It is configured, not asked for, so that a farm
/// whose agent is away can still check its kinds against it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentBackend {
    /// The only driver `rsh-twin-agent` runs.
    #[default]
    Firecracker,
    /// Tests only.
    Memory,
}

impl AgentBackend {
    /// The driver's name, as [`TwinDriver::name`] gives it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::Memory => "memory",
        }
    }
}

/// Where the agent is (the farm's `twins.driver: { kind: agent, config: … }`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDriverConfig {
    /// The agent's socket.
    pub socket: PathBuf,
    /// The driver it runs.
    #[serde(default)]
    pub driver: AgentBackend,
    /// How long a call waits for its answer: the pool's bounds, a little more.
    #[serde(default)]
    pub timeouts: DriverTimeouts,
    /// How long a `destroy` waits for an agent that is restarting.
    #[serde(default = "d_retry")]
    pub retry_ms: u64,
    /// Largest frame read or written.
    #[serde(default = "d_max_frame")]
    pub max_frame_bytes: usize,
}

impl AgentDriverConfig {
    /// The defaults for a socket.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            driver: AgentBackend::default(),
            timeouts: DriverTimeouts::default(),
            retry_ms: d_retry(),
            max_frame_bytes: d_max_frame(),
        }
    }

    pub fn validate(&self) -> Result<(), TwinError> {
        if !self.socket.to_str().is_some_and(is_safe_abs_path)
            || self.socket.as_os_str().len() > 103
        {
            return Err(TwinError::config(
                "agent socket: an absolute path of at most 103 bytes",
            ));
        }
        if !FRAME_LIMITS.contains(&self.max_frame_bytes) {
            return Err(TwinError::config(format!(
                "agent max_frame_bytes must be within {FRAME_LIMITS:?}"
            )));
        }
        let t = &self.timeouts;
        if [
            t.prepare_ms,
            t.start_ms,
            t.health_ms,
            t.pause_ms,
            t.destroy_ms,
        ]
        .contains(&0)
        {
            return Err(TwinError::config("agent timeouts must be positive"));
        }
        Ok(())
    }
}

/// Why a call got no usable answer.
#[derive(Debug)]
enum CallError {
    /// The agent never had the request.
    NotSent(String),
    /// Sent, or partly: what became of it is not known.
    Lost(String),
    /// No answer in time.
    Timeout(Duration),
    /// The agent's own refusal or failure.
    Wire(WireError),
}

impl CallError {
    /// Whether asking again may work: the agent is away, restarting or busy.
    fn passing(&self) -> bool {
        match self {
            Self::NotSent(_) | Self::Lost(_) => true,
            Self::Wire(w) => w.kind == ErrorKind::Busy,
            Self::Timeout(_) => false,
        }
    }
}

/// A bounded set, oldest forgotten first.
#[derive(Debug, Default)]
struct Ids {
    order: VecDeque<TwinId>,
    set: HashSet<TwinId>,
}

impl Ids {
    fn insert(&mut self, id: &TwinId) {
        if self.set.insert(id.clone()) {
            self.order.push_back(id.clone());
        }
        while self.order.len() > REMEMBERED {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }

    fn remove(&mut self, id: &TwinId) -> bool {
        let had = self.set.remove(id);
        if had {
            self.order.retain(|o| o != id);
        }
        had
    }

    fn contains(&self, id: &TwinId) -> bool {
        self.set.contains(id)
    }
}

#[derive(Debug, Default)]
struct State {
    /// What the agent last said of itself, and when.
    described: Option<(Description, Instant)>,
    /// `prepare`s that never reached the agent.
    never_sent: Ids,
    /// Ids of which some `prepare` may have reached it: never to be counted among those.
    asked: Ids,
    /// Destroys that found no agent: asked once more, not waited for again.
    given_up: Ids,
    /// Twins made here and not destroyed, each with the instance of the agent that made it.
    live: HashMap<TwinId, String>,
}

struct Shared {
    config: AgentDriverConfig,
    state: Mutex<State>,
    /// The agent's instance, as last described. Empty before the first description.
    instance: watch::Sender<String>,
    /// Whether the last call reached the agent, to say once when that changes.
    reachable: AtomicBool,
    heartbeat: AtomicBool,
}

/// A [`TwinDriver`] through the twin agent.
pub struct AgentDriver {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for AgentDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentDriver")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

impl Shared {
    fn name(&self) -> &'static str {
        self.config.driver.name()
    }

    /// One connection, one request, one reply. `wait: None`: as long as it takes.
    async fn exchange(
        &self,
        request: &Request,
        wait: Option<Duration>,
    ) -> Result<Reply, CallError> {
        let body = encode_request(request).map_err(CallError::NotSent)?;
        let max = self.config.max_frame_bytes;
        if body.len() > max {
            return Err(CallError::NotSent(
                "the request does not fit in a frame".into(),
            ));
        }
        let io = timeout(CONNECT, UnixStream::connect(&self.config.socket))
            .await
            .map_err(|_| CallError::NotSent("connecting took too long".into()))?
            .map_err(|e| CallError::NotSent(e.to_string()))?;
        let exchange = async {
            let mut io = io;
            write_frame(&mut io, &body, max)
                .await
                .map_err(|e| CallError::Lost(e.to_string()))?;
            let reply = read_frame(&mut io, max)
                .await
                .map_err(|e| CallError::Lost(e.to_string()))?;
            decode_reply(&reply).map_err(CallError::Lost)
        };
        let reply = match wait {
            Some(wait) => timeout(wait, exchange)
                .await
                .map_err(|_| CallError::Timeout(wait))??,
            None => exchange.await?,
        };
        match reply {
            Reply::Error(e) => Err(CallError::Wire(e)),
            reply => Ok(reply),
        }
    }

    /// [`exchange`](Self::exchange), noting whether the agent is there.
    async fn call(&self, request: &Request, wait: Option<Duration>) -> Result<Reply, CallError> {
        let result = self.exchange(request, wait).await;
        match &result {
            Err(CallError::NotSent(why)) => {
                if self.reachable.swap(false, Ordering::SeqCst) {
                    warn!(socket = %self.config.socket.display(), %why, "the twin agent does not answer");
                }
            }
            Ok(_) | Err(CallError::Wire(_)) => {
                if !self.reachable.swap(true, Ordering::SeqCst) {
                    info!(socket = %self.config.socket.display(), "the twin agent answers");
                }
            }
            Err(_) => {}
        }
        result
    }

    /// Calls again, for `within`, while the agent is away or busy.
    async fn call_within(
        &self,
        request: &Request,
        wait: Duration,
        within: Duration,
    ) -> Result<Reply, CallError> {
        let start = Instant::now();
        let mut pause = Duration::from_millis(50);
        loop {
            match self.call(request, Some(wait)).await {
                Err(e) if e.passing() && start.elapsed().saturating_add(pause) < within => {
                    sleep(pause).await;
                    pause = pause.saturating_mul(2).min(Duration::from_secs(1));
                }
                result => return result,
            }
        }
    }

    fn error(&self, op: &'static str, e: CallError) -> TwinError {
        let driver = self.name();
        match e {
            CallError::NotSent(why) => {
                TwinError::driver(driver, op, format!("the twin agent does not answer: {why}"))
            }
            CallError::Lost(why) => TwinError::driver(
                driver,
                op,
                format!("the twin agent's answer was lost: {why}"),
            ),
            CallError::Timeout(after) => TwinError::Timeout { op, after },
            CallError::Wire(w) => w.into_twin(driver, op),
        }
    }

    fn unexpected(&self, op: &'static str, reply: &Reply) -> TwinError {
        debug!(?reply, "an answer that was not asked for");
        TwinError::driver(self.name(), op, "the twin agent gave an unexpected answer")
    }

    async fn done(&self, request: &Request, wait: u64, within: Duration) -> Result<(), TwinError> {
        let op = request.op();
        let wait = Duration::from_millis(wait).saturating_add(MARGIN);
        match self.call_within(request, wait, within).await {
            Ok(Reply::Done) => Ok(()),
            Ok(other) => Err(self.unexpected(op, &other)),
            Err(e) => Err(self.error(op, e)),
        }
    }

    /// Asks the agent what it is.
    async fn describe(&self) -> Result<Description, CallError> {
        let wait = Duration::from_millis(self.config.timeouts.health_ms);
        match self.call(&Request::Describe, Some(wait)).await? {
            Reply::Description(d) => {
                self.state.lock().described = Some((d.clone(), Instant::now()));
                self.instance.send_if_modified(|seen| {
                    let new = *seen != d.instance;
                    if new {
                        if !seen.is_empty() {
                            warn!("the twin agent was restarted: its twins of before are gone");
                        }
                        seen.clone_from(&d.instance);
                    }
                    new
                });
                Ok(d)
            }
            _ => Err(CallError::Lost("not a description".into())),
        }
    }

    /// The last description if it is recent, else a new one.
    async fn described(&self) -> Result<Description, CallError> {
        let held = self
            .state
            .lock()
            .described
            .as_ref()
            .filter(|(_, at)| at.elapsed() < DESCRIPTION_AGE)
            .map(|(d, _)| d.clone());
        match held {
            Some(d) => Ok(d),
            None => self.describe().await,
        }
    }

    /// The pause between two signs of life.
    fn heartbeat_every(&self) -> Duration {
        let after = self
            .state
            .lock()
            .described
            .as_ref()
            .map_or(120_000, |(d, _)| d.abandon_after_ms);
        (Duration::from_millis(after) / 3).clamp(Duration::from_millis(50), Duration::from_secs(60))
    }
}

/// Says now and then that the farm is there, for as long as it holds twins. Ends with the
/// driver.
fn heartbeat(shared: &Arc<Shared>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if shared.heartbeat.swap(true, Ordering::SeqCst) {
        return;
    }
    let weak = Arc::downgrade(shared);
    runtime.spawn(async move {
        loop {
            let Some(every) = weak.upgrade().map(|s| s.heartbeat_every()) else {
                return;
            };
            sleep(every).await;
            let Some(shared) = weak.upgrade() else {
                return;
            };
            if !shared.state.lock().live.is_empty() {
                let _ = shared.describe().await;
            }
        }
    });
}

impl AgentDriver {
    /// A driver for the agent at `config.socket`. Nothing is connected yet, and the agent need
    /// not be there.
    pub fn new(config: AgentDriverConfig) -> Result<Self, TwinError> {
        config.validate()?;
        Ok(Self {
            shared: Arc::new(Shared {
                config,
                state: Mutex::new(State::default()),
                instance: watch::Sender::new(String::new()),
                // So that a first failure is said.
                reachable: AtomicBool::new(true),
                heartbeat: AtomicBool::new(false),
            }),
        })
    }

    /// What the agent says of itself now.
    pub async fn describe(&self) -> Result<Description, TwinError> {
        self.shared
            .describe()
            .await
            .map_err(|e| self.shared.error("describe", e))
    }

    async fn prepare_inner(&self, id: &TwinId, spec: &TwinSpec) -> Result<(), TwinError> {
        let shared = &self.shared;
        let asked_before = {
            let mut st = shared.state.lock();
            // Whatever was known of the id is not once a request is on its way.
            st.never_sent.remove(id);
            st.asked.contains(id)
        };
        // This attempt made nothing: with none before it, there is nothing to destroy.
        let made_nothing = || {
            if !asked_before {
                let mut st = shared.state.lock();
                st.asked.remove(id);
                st.never_sent.insert(id);
            }
        };
        let not_sent = |e: CallError| {
            if matches!(e, CallError::NotSent(_)) {
                made_nothing();
            }
            shared.error("prepare", e)
        };
        let description = shared.described().await.map_err(|e| {
            // Nothing was asked for yet, however the question failed.
            made_nothing();
            shared.error("prepare", e)
        })?;
        if description.driver != shared.name() {
            made_nothing();
            return Err(TwinError::Config(format!(
                "the twin agent runs the {} driver, this farm expects {}",
                description.driver,
                shared.name()
            )));
        }
        let mut instance = description.instance;
        let wait = Duration::from_millis(shared.config.timeouts.prepare_ms).saturating_add(MARGIN);
        // Twice at most: an agent restarted since it was last described refuses the first.
        let mut again = true;
        let reply = loop {
            if shared.state.lock().live.values().any(|of| *of != instance) {
                made_nothing();
                return Err(TwinError::driver(
                    shared.name(),
                    "prepare",
                    "the twin agent was restarted: the twins of before are destroyed first",
                ));
            }
            let request = Request::Prepare {
                id: id.clone(),
                spec: Box::new(spec.clone()),
                instance: instance.clone(),
            };
            // From here on, also if this call is dropped, the agent may have it.
            shared.state.lock().asked.insert(id);
            match shared.call(&request, Some(wait)).await {
                Err(CallError::Wire(w)) if w.kind == ErrorKind::Restarted => {
                    shared.state.lock().described = None;
                    // Described at once, so that the watches of the twins of before end.
                    match shared.describe().await {
                        Ok(now) if again => (again, instance) = (false, now.instance),
                        _ => {
                            made_nothing();
                            return Err(shared.error("prepare", CallError::Wire(w)));
                        }
                    }
                }
                reply => break reply,
            }
        };
        match reply {
            Ok(Reply::Done) => {
                shared.state.lock().live.insert(id.clone(), instance);
                heartbeat(shared);
                Ok(())
            }
            Ok(other) => Err(shared.unexpected("prepare", &other)),
            // The agent does not say which kind had no room: the caller knows.
            Err(e) => Err(match not_sent(e) {
                TwinError::NoCapacity { reason, .. } => TwinError::NoCapacity {
                    kind: spec.kind.to_string(),
                    reason,
                },
                e => e,
            }),
        }
    }

    async fn destroy_inner(&self, id: &TwinId) -> Result<(), TwinError> {
        let shared = &self.shared;
        let within = {
            let mut st = shared.state.lock();
            if st.never_sent.remove(id) {
                return Ok(());
            }
            if st.given_up.contains(id) {
                Duration::ZERO
            } else {
                Duration::from_millis(shared.config.retry_ms)
            }
        };
        let request = Request::Destroy { id: id.clone() };
        let result = match shared
            .done(&request, shared.config.timeouts.destroy_ms, within)
            .await
        {
            // It holds nothing of the twin.
            Err(TwinError::UnknownTwin(_)) => Ok(()),
            result => result,
        };
        let mut st = shared.state.lock();
        match &result {
            Ok(()) => {
                st.live.remove(id);
                st.asked.remove(id);
                st.given_up.remove(id);
            }
            Err(_) => st.given_up.insert(id),
        }
        result
    }
}

impl TwinDriver for AgentDriver {
    fn name(&self) -> &'static str {
        self.shared.name()
    }

    fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
        let held = self
            .shared
            .state
            .lock()
            .described
            .as_ref()
            .and_then(|(d, _)| d.kinds.iter().find(|k| k.kind == spec.kind))
            .map(|k| k.capabilities);
        // Until the agent has spoken, claim what the kind says of its image and nothing the
        // driver would have to enforce.
        held.unwrap_or(DriverCapabilities {
            pause: true,
            snapshot_restore: false,
            default_route: spec.network.gateway.is_some(),
            dns: !spec.network.dns_servers.is_empty(),
            enforced: EnforcedLimits::default(),
        })
    }

    fn prepare<'a>(
        &'a self,
        id: &'a TwinId,
        spec: &'a TwinSpec,
    ) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(self.prepare_inner(id, spec))
    }

    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let request = Request::Start { id: id.clone() };
            self.shared
                .done(
                    &request,
                    self.shared.config.timeouts.start_ms,
                    Duration::ZERO,
                )
                .await
        })
    }

    fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
        Box::pin(async move {
            let shared = &self.shared;
            let wait =
                Duration::from_millis(shared.config.timeouts.health_ms).saturating_add(MARGIN);
            let request = Request::Health { id: id.clone() };
            match shared.call_within(&request, wait, BRIEF_RETRY).await {
                Ok(Reply::Health(health)) => Ok(health),
                Ok(other) => Err(shared.unexpected("health", &other)),
                Err(e) => Err(shared.error("health", e)),
            }
        })
    }

    fn endpoints<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
        Box::pin(async move {
            let shared = &self.shared;
            let wait =
                Duration::from_millis(shared.config.timeouts.health_ms).saturating_add(MARGIN);
            let request = Request::Endpoints { id: id.clone() };
            match shared.call_within(&request, wait, BRIEF_RETRY).await {
                Ok(Reply::Endpoints(endpoints)) => Ok(endpoints),
                Ok(other) => Err(shared.unexpected("endpoints", &other)),
                Err(e) => Err(shared.error("endpoints", e)),
            }
        })
    }

    fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let request = Request::Pause { id: id.clone() };
            self.shared
                .done(
                    &request,
                    self.shared.config.timeouts.pause_ms,
                    Duration::ZERO,
                )
                .await
        })
    }

    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let request = Request::Resume { id: id.clone() };
            self.shared
                .done(
                    &request,
                    self.shared.config.timeouts.pause_ms,
                    Duration::ZERO,
                )
                .await
        })
    }

    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(self.destroy_inner(id))
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        Box::pin(async move {
            let shared = &self.shared;
            let wait = Duration::from_millis(shared.config.timeouts.destroy_ms)
                .saturating_mul(2)
                .saturating_add(MARGIN);
            match shared.call(&Request::Sweep, Some(wait)).await {
                Ok(Reply::Count(n)) => {
                    shared.state.lock().live.clear();
                    Ok(usize::try_from(n).unwrap_or(usize::MAX))
                }
                Ok(other) => Err(shared.unexpected("sweep", &other)),
                Err(e) => Err(shared.error("sweep", e)),
            }
        })
    }

    fn owned_twins(&self) -> BoxFuture<'_, Result<Option<Vec<TwinId>>, TwinError>> {
        Box::pin(async move {
            let shared = &self.shared;
            // The pool's first question: the answer to what the agent is comes with it.
            shared
                .describe()
                .await
                .map_err(|e| shared.error("owned_twins", e))?;
            let wait =
                Duration::from_millis(shared.config.timeouts.destroy_ms).saturating_add(MARGIN);
            match shared.call(&Request::OwnedTwins, Some(wait)).await {
                Ok(Reply::Twins(twins)) => Ok(twins),
                Ok(other) => Err(shared.unexpected("owned_twins", &other)),
                Err(e) => Err(shared.error("owned_twins", e)),
            }
        })
    }

    fn sweep_unattributed(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        Box::pin(async move {
            let shared = &self.shared;
            let wait =
                Duration::from_millis(shared.config.timeouts.destroy_ms).saturating_add(MARGIN);
            match shared.call(&Request::SweepUnattributed, Some(wait)).await {
                Ok(Reply::Count(n)) => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
                Ok(other) => Err(shared.unexpected("sweep_unattributed", &other)),
                Err(e) => Err(shared.error("sweep_unattributed", e)),
            }
        })
    }

    fn watch<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let made_by = self.shared.state.lock().live.get(id).cloned();
            let mut current = self.shared.instance.subscribe();
            let restarted = async move {
                match made_by {
                    Some(of) => {
                        let _ = current.wait_for(|now| *now != of).await;
                    }
                    None => std::future::pending().await,
                }
            };
            let restarted_reason = || "the twin agent was restarted".to_owned();
            let reason = tokio::select! {
                () = restarted => return restarted_reason(),
                reason = self.ask_until_ended(id) => reason,
            };
            // Who says so may be another agent than the one that made the twin.
            let _ = self.shared.describe().await;
            let now = self.shared.instance.borrow().clone();
            match self.shared.state.lock().live.get(id) {
                Some(of) if *of != now => restarted_reason(),
                _ => reason,
            }
        })
    }

    fn network_identity<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Option<TwinNetworkIdentity>> {
        Box::pin(self.identity_inner(id))
    }
}

impl AgentDriver {
    /// `watch`, on as many connections as it takes.
    async fn ask_until_ended(&self, id: &TwinId) -> String {
        let request = Request::Watch { id: id.clone() };
        let mut pause = Duration::from_millis(100);
        loop {
            match self.shared.call(&request, None).await {
                Ok(Reply::Ended(reason)) => return reason,
                Err(CallError::Wire(w)) if w.kind == ErrorKind::UnknownTwin => {
                    return "the twin agent has no twin of this id".to_owned();
                }
                // Away, restarting or busy: asked again. The health checks go on
                // meanwhile.
                other => debug!(twin = %id, ?other, "watch again"),
            }
            sleep(pause).await;
            pause = pause.saturating_mul(2).min(Duration::from_secs(5));
            // Another agent may be answering by now: the other watches hear of it too.
            let _ = self.shared.describe().await;
        }
    }

    async fn identity_inner(&self, id: &TwinId) -> Option<TwinNetworkIdentity> {
        let shared = &self.shared;
        let wait = Duration::from_millis(shared.config.timeouts.health_ms);
        let request = Request::NetworkIdentity { id: id.clone() };
        let identity = match shared.call_within(&request, wait, BRIEF_RETRY).await {
            Ok(Reply::Identity(identity)) => identity?,
            _ => return None,
        };
        // A driver with slots names a twin's traffic by its slot: an identity that is not
        // one of them would attribute it to nothing, or to another.
        let description = shared.described().await.ok()?;
        let in_slot = |ip: &IpAddr| description.slots.contains(ip);
        if !description.slots.is_empty()
            && (identity.source_addresses.is_empty()
                || !identity.source_addresses.iter().all(in_slot))
        {
            warn!(twin = %id, "the twin agent gave an identity that is no slot's");
            return None;
        }
        Some(identity)
    }
}
