//! `rsh-lab serve`: the lab's worker (docs/03 §9, §10, §13).
//!
//! It connects **out** to the control plane, takes one job at a time under a lease, does it
//! here, and reports. The control plane never connects to the lab. Its key lets it do that and
//! nothing else.
//!
//! What a job brings is data: request bytes written by attackers, which go only to a reference
//! without network ([`crate::isolation`]); and names of profile versions and references,
//! accepted only as plain names of directories of this checkout ([`refs`]).

pub mod client;
pub mod compare;
pub mod gate;
pub mod refs;
pub mod replay;
pub mod wire;

mod candidate;
mod measure;
mod stacks;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use tokio::sync::watch;

use client::{Api, CallError, Token};
use compare::{compare, status_code};
use refs::{Lab, Published, Reference};
use replay::{Answer, Replayed, Request, is_request};
use wire::{
    ClaimedJob, Comparison, Corpus, CorpusPublication, JobKind, JobSpec, MeasureReport,
    PublishedCorpus, ReplayReport, Report, Response, SessionRequest, SkippedRequest,
};

use crate::capture::model::OutcomeKind;
use crate::corpus::{Severity, lint_paths, load_set};
use crate::isolation::{Docker, DockerCli};

/// Largest request replayed.
pub const MAX_INPUT_BYTES: usize = 64 << 10;
/// Largest answer uploaded; longer ones are cut, and the report says so.
pub const MAX_ARTIFACT_BYTES: usize = 64 << 10;
/// Most requests of one job.
pub const MAX_REQUESTS: usize = 200;
/// Longest reason or note sent.
const MAX_TEXT: usize = 480;
/// Longest wait between two tries of a control plane that does not answer.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Most probe sets published.
const MAX_SETS: usize = 200;
/// Times a result is sent while the control plane does not answer or cannot take it. It
/// takes the same result again until it has kept it.
const REPORT_TRIES: u32 = 5;

/// Why a job was not done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobError {
    /// Said to the control plane: never holds a byte of a request.
    pub reason: String,
    /// Trying again could work.
    pub retryable: bool,
}

impl JobError {
    /// It cannot be done: trying again would not help.
    pub fn refused(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retryable: false,
        }
    }

    /// It could not be done now.
    pub fn busy(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retryable: true,
        }
    }

    fn call(e: CallError) -> Self {
        // A refusal of the control plane stands; a failure to reach it may pass.
        match e.status() {
            Some(400..=499) if !matches!(e.status(), Some(408 | 409 | 429)) => {
                Self::refused(e.to_string())
            }
            _ => Self::busy(e.to_string()),
        }
    }
}

/// How the worker runs.
pub struct Options {
    /// The control plane (`https://…`, or `http://` to this machine).
    pub server: String,
    /// The lab worker key.
    pub token: Token,
    /// The RSHoney checkout whose references and bundles the jobs are about.
    pub root: PathBuf,
    /// Kinds of job taken (empty: all).
    pub kinds: Vec<JobKind>,
    /// What `patched`, `unpatched` or `<profile>:patched` mean: reference names.
    pub labels: BTreeMap<String, String>,
    /// Lease asked for, seconds; renewed while a job runs.
    pub lease_seconds: u64,
    /// Wait between two claims when there is nothing to do.
    pub poll: Duration,
    /// Longest one job runs.
    pub job_timeout: Duration,
    /// Repetitions of each replayed request.
    pub reps: u32,
    /// Repetitions of each probe of a score or drift check, instead of those the bundle's
    /// captures used.
    pub measure_reps: Option<u32>,
    /// Job directories kept under `lab/out/runner/jobs`.
    pub keep_jobs: usize,
    /// Docker (`None`: the `docker` command of this machine).
    pub docker: Option<Arc<dyn Docker>>,
}

impl Options {
    /// The defaults for a control plane, a key and a checkout.
    pub fn new(server: impl Into<String>, token: Token, root: impl Into<PathBuf>) -> Self {
        Self {
            server: server.into(),
            token,
            root: root.into(),
            kinds: Vec::new(),
            labels: BTreeMap::new(),
            lease_seconds: 600,
            poll: Duration::from_secs(10),
            job_timeout: Duration::from_secs(3600),
            reps: 3,
            measure_reps: None,
            keep_jobs: 200,
            docker: None,
        }
    }
}

/// What became of one job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    /// Job.
    pub job: String,
    /// Kind.
    pub kind: JobKind,
    /// The state the control plane left it in (`done`, `queued`, `failed`), or `lost` when the
    /// lease was lost and nothing was reported.
    pub state: String,
    /// Why it was not done.
    pub failure: Option<String>,
}

/// The worker.
pub struct Worker {
    api: Arc<Api>,
    lab: Lab,
    env: Arc<dyn Env>,
    kinds: Vec<JobKind>,
    lease_seconds: u64,
    poll: Duration,
    job_timeout: Duration,
    reps: u32,
    measure_reps: Option<u32>,
    keep_jobs: usize,
    docker: Option<Arc<dyn Docker>>,
    /// Digest of the probe sets last published.
    published: std::sync::Mutex<Option<String>>,
}

fn cut(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_TEXT)
        .collect()
}

/// Resolves when `stop` turns true; never if its sender is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    while !*stop.borrow_and_update() {
        if stop.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

impl Worker {
    /// A worker of the control plane and checkout of `options`.
    pub fn new(options: Options, env: Arc<dyn Env>) -> Result<Self, anyhow::Error> {
        if options.reps == 0 || options.reps > 20 {
            anyhow::bail!("reps: 1 to 20");
        }
        let api = Api::new(&options.server, options.token)?;
        let lab =
            Lab::open(&options.root, options.labels).map_err(|e| anyhow::anyhow!(e.reason))?;
        Ok(Self {
            api: Arc::new(api),
            lab,
            env,
            kinds: if options.kinds.is_empty() {
                JobKind::ALL.to_vec()
            } else {
                options.kinds
            },
            lease_seconds: options.lease_seconds.clamp(30, 1800),
            poll: options.poll.max(Duration::from_secs(1)),
            job_timeout: options.job_timeout,
            reps: options.reps,
            measure_reps: options.measure_reps,
            keep_jobs: options.keep_jobs.max(1),
            docker: options.docker,
            published: std::sync::Mutex::new(None),
        })
    }

    fn docker(&self) -> Result<Arc<dyn Docker>, JobError> {
        match &self.docker {
            Some(d) => Ok(d.clone()),
            None => DockerCli::local()
                .map(|d| Arc::new(d) as Arc<dyn Docker>)
                .map_err(|e| JobError::busy(e.to_string())),
        }
    }

    /// Tells the control plane which probe sets this lab has, when they changed. It only
    /// takes this from a worker that holds a job.
    async fn publish_corpora(&self, job: &ClaimedJob) {
        let sets = corpora(self.lab.root());
        let digest = serde_json::to_vec(&sets)
            .ok()
            .map(|b| crate::util::sha256_hex(&b));
        if let Ok(last) = self.published.lock()
            && *last == digest
        {
            return;
        }
        let publication = CorpusPublication {
            job: job.id.clone(),
            lease: job.lease.clone(),
            sets,
        };
        match self.api.corpora(&publication).await {
            Ok(done) => {
                tracing::info!(sets = publication.sets.len(), "published the probe sets");
                if !done.kept.is_empty() {
                    tracing::warn!(
                        sets = done.kept.join(", "),
                        "published before with other content, which was kept: give them a new \
                         version"
                    );
                }
                if !done.not_stored.is_empty() {
                    // Sent again with the next job: room may have been made.
                    tracing::warn!(
                        sets = done.not_stored.join(", "),
                        "not stored: the control plane keeps no more probe set versions"
                    );
                } else if let Ok(mut last) = self.published.lock() {
                    *last = digest;
                }
            }
            Err(e) => tracing::warn!("probe sets not published: {e}"),
        }
    }

    /// Takes one job and does it. `None` when there is none.
    pub async fn run_once(&self) -> Result<Option<Done>, CallError> {
        self.lab.clear_stale_stacks().await;
        let (_keep, mut never) = watch::channel(false);
        self.work(&mut never).await
    }

    /// Takes jobs until `stop` turns true. A job being done then is given back.
    pub async fn serve(&self, mut stop: watch::Receiver<bool>) -> Result<(), CallError> {
        self.lab.clear_stale_stacks().await;
        let mut backoff = self.poll;
        while !*stop.borrow() {
            let wait = match self.work(&mut stop).await {
                Ok(Some(done)) => {
                    tracing::info!(
                        job = %done.job,
                        kind = done.kind.as_str(),
                        state = %done.state,
                        failure = done.failure.as_deref().unwrap_or(""),
                        "job"
                    );
                    backoff = self.poll;
                    continue;
                }
                Ok(None) => {
                    backoff = self.poll;
                    self.poll
                }
                // The key is wrong, expired or revoked: nothing will change by waiting.
                Err(e) if e.status() == Some(401) => return Err(e),
                Err(e) => {
                    tracing::warn!("{e}");
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                    backoff
                }
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stopped(&mut stop) => {}
            }
        }
        Ok(())
    }

    async fn work(&self, stop: &mut watch::Receiver<bool>) -> Result<Option<Done>, CallError> {
        // A claim is a change on the record: only claim when there is something to take.
        let waiting = self.api.waiting().await?;
        if !self
            .kinds
            .iter()
            .any(|k| waiting.iter().any(|w| w == k.as_str()))
        {
            return Ok(None);
        }
        let Some(job) = self.api.claim(&self.kinds, self.lease_seconds).await? else {
            return Ok(None);
        };
        let kind = job.spec.kind();
        tracing::info!(job = %job.id, kind = kind.as_str(), attempt = job.attempt, "claimed");
        let (lost_tx, lost) = tokio::sync::oneshot::channel::<()>();
        let heartbeat = tokio::spawn(heartbeat(
            self.api.clone(),
            job.id.clone(),
            job.lease.clone(),
            Duration::from_secs(self.lease_seconds / 3),
            lost_tx,
        ));
        self.publish_corpora(&job).await;
        let dir = self.lab.work().join("jobs").join(&job.id);
        let outcome = self
            .bounded(self.execute(&job, &dir), lost_signal(lost), stop)
            .await;
        prune(&self.lab.work().join("jobs"), self.keep_jobs);
        // The lease is renewed until the control plane has the result: keeping it may take
        // longer than what is left of it.
        let delivered = match outcome {
            Some(outcome) => Some(self.conclude(&job, outcome, stop).await),
            None => None,
        };
        heartbeat.abort();
        let _ = heartbeat.await;
        let (state, failure) = match delivered {
            Some(delivered) => delivered?,
            None => ("lost".into(), Some("the lease was lost".into())),
        };
        Ok(Some(Done {
            job: job.id,
            kind,
            state,
            failure,
        }))
    }

    /// Reports how the job went: the state it is left in, and why it failed.
    async fn conclude(
        &self,
        job: &ClaimedJob,
        outcome: Result<Report, JobError>,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<(String, Option<String>), CallError> {
        let (report, mut failure) = match outcome {
            Ok(report) => (report, None),
            Err(e) => {
                let reason = cut(&e.reason);
                (
                    Report::Failed {
                        reason: reason.clone(),
                        retryable: e.retryable,
                    },
                    Some(reason),
                )
            }
        };
        let state = match self.deliver(job, &report, stop).await {
            Ok(state) => state,
            // The control plane does not take this result: say so, rather than let the lease
            // lapse and the same result be made again.
            Err(e) if failure.is_none() && !matches!(e.status(), Some(409) | None) => {
                let reason = cut(&format!("the result was not taken: {e}"));
                failure = Some(reason.clone());
                let failed = Report::Failed {
                    reason,
                    retryable: e.status().is_some_and(|s| s >= 500),
                };
                self.deliver(job, &failed, stop).await?
            }
            Err(e) => return Err(e),
        };
        Ok((state, failure))
    }

    /// Sends a report, again while the control plane does not answer or cannot keep it.
    async fn deliver(
        &self,
        job: &ClaimedJob,
        report: &Report,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<String, CallError> {
        let mut wait = Duration::from_secs(1);
        for _ in 1..REPORT_TRIES {
            match self.report(job, report).await {
                Err(e) if passing(&e) => tracing::warn!(job = %job.id, "result: {e}"),
                done => return done,
            }
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                // Stopping: one last try, at once.
                () = stopped(stop) => break,
            }
            wait = wait.saturating_mul(2).min(MAX_BACKOFF);
        }
        self.report(job, report).await
    }

    /// `job` done within its time, unless the lease is lost (`None`) or the worker stops.
    async fn bounded(
        &self,
        job: impl Future<Output = Result<Report, JobError>>,
        lost: impl Future<Output = ()>,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<Result<Report, JobError>> {
        tokio::select! {
            done = tokio::time::timeout(self.job_timeout, job) => Some(done.unwrap_or_else(|_| {
                Err(JobError::busy(format!(
                    "not done in {} s",
                    self.job_timeout.as_secs()
                )))
            })),
            () = lost => None,
            () = stopped(stop) => Some(Err(JobError::busy("the lab worker was stopped"))),
        }
    }

    async fn report(&self, job: &ClaimedJob, report: &Report) -> Result<String, CallError> {
        let size = serde_json::to_vec(report).map_or(usize::MAX, |b| b.len());
        if size > client::MAX_REPORT_BYTES {
            let failed = Report::Failed {
                reason: "the result is larger than the control plane takes".into(),
                retryable: false,
            };
            return self.api.result(&job.id, &job.lease, &failed).await;
        }
        self.api.result(&job.id, &job.lease, report).await
    }

    async fn execute(&self, job: &ClaimedJob, dir: &Path) -> Result<Report, JobError> {
        std::fs::create_dir_all(dir)
            .map_err(|e| JobError::busy(format!("{}: {e}", dir.display())))?;
        match &job.spec {
            JobSpec::MissReplay {
                profile,
                reference,
                protocol,
                request_sha256,
                ..
            } => {
                self.miss(
                    job,
                    profile,
                    reference.as_deref(),
                    protocol,
                    request_sha256,
                    dir,
                )
                .await
            }
            JobSpec::SessionReplay {
                profile,
                reference,
                requests,
                ..
            } => {
                self.session(job, profile.as_deref(), reference.as_deref(), requests, dir)
                    .await
            }
            JobSpec::Score {
                profile,
                bundle_sha256,
                corpora,
            } => self
                .measure(profile, bundle_sha256, None, corpora, false, dir)
                .await
                .map(Report::Score),
            JobSpec::Drift {
                profile,
                bundle_sha256,
                reference,
                corpora,
            } => self
                .measure(
                    profile,
                    bundle_sha256,
                    reference.as_deref(),
                    corpora,
                    true,
                    dir,
                )
                .await
                .map(Report::Drift),
        }
    }

    /// Measures this checkout's bundle of `profile`, if it is the registered one.
    async fn measure(
        &self,
        profile: &str,
        bundle_sha256: &str,
        reference: Option<&str>,
        corpora: &[Corpus],
        fresh: bool,
        dir: &Path,
    ) -> Result<MeasureReport, JobError> {
        let published = self.lab.published(profile)?;
        if published.manifest_sha256 != bundle_sha256 {
            return Err(JobError::refused(format!(
                "this lab's bundle of {} is not the registered one: its manifest differs",
                published.profile
            )));
        }
        let reference = self.reference(Some(&published), reference).await?;
        measure::measure(measure::Measure {
            lab: &self.lab,
            published: &published,
            reference: &reference,
            fresh,
            corpora,
            reps: self.measure_reps,
            dir,
            env: self.env.clone(),
        })
        .await
    }

    /// The request stored under `sha256`, if it is one that can be replayed.
    async fn request(
        &self,
        job: &ClaimedJob,
        protocol: &str,
        sha256: &str,
    ) -> Result<Request, JobError> {
        let protocol = protocol.to_ascii_lowercase();
        if protocol != "http" && protocol != "https" {
            return Err(JobError::refused(
                "only HTTP requests can be replayed: another protocol's request means nothing \
                 without the session before it",
            ));
        }
        let bytes = self
            .api
            .input(&job.id, &job.lease, sha256)
            .await
            .map_err(JobError::call)?
            .ok_or_else(|| JobError::refused("the stored request is gone"))?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(JobError::refused("the stored request is too large"));
        }
        if !is_request(&bytes) {
            return Err(JobError::refused(
                "the stored bytes do not begin with a request line: only a part of this request \
                 was kept, so it cannot be replayed",
            ));
        }
        Ok(Request {
            protocol,
            sha256: sha256.to_owned(),
            bytes,
        })
    }

    /// The reference a job means, ready to start.
    async fn reference(
        &self,
        published: Option<&Published>,
        asked: Option<&str>,
    ) -> Result<Reference, JobError> {
        let name = self.lab.reference_name(published, asked)?;
        let reference = self.lab.reference(&name, published)?;
        self.lab.prepare(&reference).await?;
        Ok(reference)
    }

    async fn replay(
        &self,
        reference: &Reference,
        requests: &[Request],
        dir: &Path,
    ) -> Result<Replayed, JobError> {
        replay::replay(
            self.docker()?,
            self.env.clone(),
            reference,
            requests,
            self.reps,
            dir,
            &dir.join("captures"),
        )
        .await
    }

    /// Uploads what the reference answered and compares it with the decoy's answer. The
    /// second value says the reference behaved abnormally.
    async fn response(
        &self,
        job: &ClaimedJob,
        transaction: Option<String>,
        answer: &Answer,
        decoy: Option<&[u8]>,
    ) -> Result<(Response, bool), JobError> {
        let first = answer.replies.first().map_or(&[][..], Vec::as_slice);
        let kept = first.get(..MAX_ARTIFACT_BYTES).unwrap_or(first);
        let response_sha256 = if kept.is_empty() {
            None
        } else {
            Some(
                self.api
                    .upload(&job.id, &job.lease, kept)
                    .await
                    .map_err(JobError::call)?,
            )
        };
        let compared = compare(&answer.replies, decoy);
        let reset = first.is_empty()
            && matches!(
                answer.outcome,
                OutcomeKind::Rst | OutcomeKind::Refused | OutcomeKind::ConnectTimeout
            );
        let error = status_code(first).is_some_and(|s| s >= 500 && !matches!(s, 501 | 505));
        let misbehaved = answer.stopped || reset || error;
        let mut notes = Vec::new();
        if answer.stopped {
            notes.push("the reference stopped or restarted after this request".to_owned());
        }
        if first.is_empty() {
            notes.push(format!("no byte received: {}", answer.outcome));
        }
        notes.extend(compared.detail);
        Ok((
            Response {
                transaction,
                response_sha256,
                length: u64::try_from(first.len()).unwrap_or(u64::MAX),
                truncated: first.len() > kept.len(),
                comparison: if misbehaved {
                    Some(Comparison::Misbehaved)
                } else {
                    compared.comparison
                },
                differences: compared.differences,
                detail: (!notes.is_empty()).then(|| cut(&notes.join("; "))),
            },
            misbehaved,
        ))
    }

    async fn miss(
        &self,
        job: &ClaimedJob,
        profile: &str,
        reference: Option<&str>,
        protocol: &str,
        sha256: &str,
        dir: &Path,
    ) -> Result<Report, JobError> {
        let request = self.request(job, protocol, sha256).await?;
        let published = self.lab.published(profile);
        // Without the bundle, only a reference the job names can be used.
        let published = match published {
            Ok(p) => Some(p),
            Err(e) if reference.is_none() => return Err(e),
            Err(_) => None,
        };
        let reference = self.reference(published.as_ref(), reference).await?;
        let replayed = self
            .replay(&reference, std::slice::from_ref(&request), dir)
            .await?;
        let answer = replayed.answers.get(&request.sha256).ok_or_else(|| {
            JobError::refused(
                replayed
                    .unsent
                    .get(&request.sha256)
                    .cloned()
                    .unwrap_or_else(|| "the request was not sent".into()),
            )
        })?;
        let (response, misbehaved) = self.response(job, None, answer, None).await?;
        let mut proposed = None;
        let mut detail = None;
        let capture = replayed
            .provenance
            .capture_ids
            .first()
            .map(|id| dir.join("captures").join(id));
        match (&published, capture) {
            _ if misbehaved => {
                detail = Some("no candidate route: the reference behaved abnormally".to_owned());
            }
            (Some(published), Some(capture)) => {
                let out = dir.join("candidate");
                match candidate::propose(
                    &self.lab,
                    published,
                    &reference,
                    &capture,
                    &out,
                    self.env.clone(),
                )
                .await
                {
                    Ok((route, _)) => proposed = Some(route),
                    Err(why) => detail = Some(cut(&format!("no candidate route: {why}"))),
                }
            }
            _ => {
                detail = Some(
                    "no candidate route: this lab has no bundle of the profile to compile with"
                        .to_owned(),
                );
            }
        }
        Ok(Report::MissReplay(ReplayReport {
            provenance: replayed.provenance,
            responses: vec![response],
            skipped: Vec::new(),
            reference_misbehaved: misbehaved,
            proposed,
            detail,
        }))
    }

    async fn session(
        &self,
        job: &ClaimedJob,
        profile: Option<&str>,
        reference: Option<&str>,
        requests: &[SessionRequest],
        dir: &Path,
    ) -> Result<Report, JobError> {
        let mut skipped = Vec::new();
        let mut sent: Vec<(&SessionRequest, String)> = Vec::new();
        let mut unique = BTreeMap::new();
        for q in requests.iter().take(MAX_REQUESTS) {
            let skip = |skipped: &mut Vec<SkippedRequest>, why: &str| {
                skipped.push(SkippedRequest {
                    transaction: Some(q.transaction.clone()),
                    reason: cut(why),
                });
            };
            let Some(sha256) = &q.request_sha256 else {
                skip(&mut skipped, "the raw request was not kept");
                continue;
            };
            match self.request(job, &q.protocol, sha256).await {
                Ok(request) => {
                    sent.push((q, request.sha256.clone()));
                    unique.entry(request.sha256.clone()).or_insert(request);
                }
                Err(e) if !e.retryable => skip(&mut skipped, &e.reason),
                Err(e) => return Err(e),
            }
        }
        if unique.is_empty() {
            let why = skipped
                .first()
                .map_or("it has no request", |s| s.reason.as_str());
            return Err(JobError::refused(format!(
                "no request of this session can be replayed: {why}"
            )));
        }
        let published = profile.and_then(|p| self.lab.published(p).ok());
        let reference = self.reference(published.as_ref(), reference).await?;
        let requests: Vec<Request> = unique.into_values().collect();
        let replayed = self.replay(&reference, &requests, dir).await?;
        let mut responses = Vec::new();
        let mut misbehaved = false;
        for (q, sha256) in sent {
            let Some(answer) = replayed.answers.get(&sha256) else {
                skipped.push(SkippedRequest {
                    transaction: Some(q.transaction.clone()),
                    reason: cut(replayed
                        .unsent
                        .get(&sha256)
                        .map_or("not sent", String::as_str)),
                });
                continue;
            };
            let decoy = match &q.decoy_response_sha256 {
                Some(d) => self
                    .api
                    .input(&job.id, &job.lease, d)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!("the decoy's answer could not be read: {e}");
                        None
                    }),
                None => None,
            };
            let (response, bad) = self
                .response(job, Some(q.transaction.clone()), answer, decoy.as_deref())
                .await?;
            misbehaved |= bad;
            responses.push(response);
        }
        Ok(Report::SessionReplay(ReplayReport {
            provenance: replayed.provenance,
            responses,
            skipped,
            reference_misbehaved: misbehaved,
            proposed: None,
            detail: Some(
                "each request was sent on its own connection, without the session before it"
                    .to_owned(),
            ),
        }))
    }
}

/// The same request may be answered later.
fn passing(e: &CallError) -> bool {
    matches!(e, CallError::Transport(_)) || e.status().is_some_and(|s| s >= 500)
}

/// Renews the lease every `every`, and says so when it is gone.
async fn heartbeat(
    api: Arc<Api>,
    job: String,
    lease: String,
    every: Duration,
    lost: tokio::sync::oneshot::Sender<()>,
) {
    loop {
        tokio::time::sleep(every).await;
        match api.heartbeat(&job, &lease).await {
            Ok(()) => {}
            // Another worker holds the job, or it is gone.
            Err(e) if matches!(e.status(), Some(401 | 403 | 404 | 409)) => {
                tracing::warn!(job, "lease lost: {e}");
                let _ = lost.send(());
                return;
            }
            Err(e) => tracing::warn!(job, "heartbeat: {e}"),
        }
    }
}

async fn lost_signal(lost: tokio::sync::oneshot::Receiver<()>) {
    if lost.await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Removes the oldest directories of `dir` beyond `keep`.
fn prune(dir: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            meta.is_dir()
                .then(|| Some((meta.modified().ok()?, e.path())))?
        })
        .collect();
    found.sort_by(|a, b| b.cmp(a));
    for (_, path) in found.into_iter().skip(keep) {
        if let Err(e) = std::fs::remove_dir_all(&path) {
            tracing::warn!("{}: {e}", path.display());
        }
    }
}

/// The probe sets of the checkout, as published.
fn corpora(root: &Path) -> Vec<PublishedCorpus> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join("lab/corpus"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs.into_iter().take(MAX_SETS) {
        let set = match load_set(&dir) {
            Ok(set) => set,
            Err(e) => {
                tracing::warn!("{}: {e}", dir.display());
                continue;
            }
        };
        let name_ok = (1..=64).contains(&set.set.len())
            && set.set.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
        if !name_ok {
            continue;
        }
        let diags = lint_paths(std::slice::from_ref(&dir));
        let lint = if diags.iter().any(|d| d.severity == Severity::Error) {
            "errors"
        } else if diags.is_empty() {
            "ok"
        } else {
            "warnings"
        };
        let words = |mut v: Vec<String>| {
            v.sort();
            v.dedup();
            v.retain(|w| w.len() <= 128);
            v.truncate(200);
            v
        };
        out.push(PublishedCorpus {
            version: set.version,
            description: set
                .description
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(500)
                .collect(),
            probes: u64::try_from(set.probes.len()).unwrap_or(u64::MAX),
            services: words(set.probes.iter().map(|p| p.service.clone()).collect()),
            tags: words(set.probes.iter().flat_map(|p| p.tags.clone()).collect()),
            sha256: Some(set.sha256.clone()),
            lint: Some(lint.to_owned()),
            set: set.set,
        });
    }
    out
}
