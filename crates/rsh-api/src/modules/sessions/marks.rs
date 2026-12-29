//! The access mark: what of a session's recording holds, or may hold, a credential, and who
//! is given it.
//!
//! The farm writes `access=credential` at the end of an artifact's label in the recording's
//! manifest, and `access: credential` / `request_access: credential` in the event that names
//! the object (`crates/rsh-farm/README.md`, "Access mark"). Whatever is marked is served in
//! clear only to who holds `credentials.cleartext`, which the matrix gives only through a named
//! grant, and every such read is audited like the reveal of a password (action
//! [`REVEAL_ACTION`], before anything is served). Everybody else gets the metadata and a member
//! that says why the bytes are withheld: never the bytes, never a part of them.
//!
//! The same rule holds for the **captures** (packet captures, TLS key log, notes and the
//! recorded streams) of a session that holds anything marked, a credential event or not, and
//! for the reference system's lab answers to a marked request (they can repeat it).
//!
//! A raw download is decided by **identifying** the object, never by failing to find a mark
//! ([`raw`]): a session's manifest, a capture of a remembered session, a package the platform
//! built. Anything else is served only to who reads clear passwords. What the platform built
//! is registered apart ([`BUILT_OBJECTS`](crate::backend::objects::BUILT_OBJECTS)) from what
//! was read of recordings
//! ([`RECORDING_OBJECTS`]), so that nothing an attacker sends can leave no room for it.
//!
//! The **headers** of a marked request that are secrets by themselves ([`blank_headers`]) are
//! not read in its event either, nor searched.
//!
//! Everything is decided on what the server read: the manifest (checked against its digest) and
//! the session's events. A manifest that the session names and that cannot be read, or a
//! session with more events than can be read, marks every object of that recording. The mark is
//! a lower bound: what nothing marks stays what it is otherwise (an attacker's bytes, never
//! served raw).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use rsh_core::ports::{ObjectStore, PortError, StoredObject};
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use rsh_recorder::{ArtifactKind, SessionManifest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::evidence::{LabEvidence, MAX_MANIFEST_BYTES, MAX_REFERENCES};
use super::model::{SessionRecord, SessionStore};
use super::objects::{ObjectKind, runnable_or_renderable};
use super::replay::{FrameDirection, FrameOrigin, SourceFrame};
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::authz::{Access, Decision, Permission};
use crate::backend::objects::BuiltObject;
use crate::error::ApiError;
use crate::list::filter::Filter;
use crate::list::{FieldSet, ListQuery};
use crate::macros::api_enum;
use crate::store::{Repository, StoreError};

/// The label suffix of a marked artifact (the farm escapes a name that a client chooses, so
/// that it cannot end this way).
pub const CREDENTIAL_MARK: &str = ";access=credential";
/// The audit action of every read of something withheld: the password reveal's.
pub const REVEAL_ACTION: &str = "revealCredentialSecret";
/// What the JSON of an event holds when it carries a mark.
pub const MARK_TEXTS: [&str; 4] = [
    "\"access\":\"credential\"",
    "\"request_access\":\"credential\"",
    "\"passwords_not_reported\"",
    "\"passwords_uncounted\"",
];
/// Longest the one question about a captured file may take ([`of_sample`]).
pub const MARK_QUESTION_TIMEOUT: Duration = Duration::from_secs(10);
/// Most sessions remembered for one object, and looked at to decide about it.
pub const MAX_OWNERS: usize = 16;
/// Most events of a session read to find its marks.
const MAX_MARK_TRANSACTIONS: usize = usize::MAX;
/// Deepest nesting of an event that is examined.
const MAX_DEPTH: usize = 32;

api_enum! {
    /// Why bytes (or the text of an event) are withheld from a caller without
    /// `credentials.cleartext`.
    pub enum Withheld {
        /// Known to hold, or to possibly hold, a credential (`access=credential`), or the
        /// reference system's answer to such a request.
        Credential => "credential",
        /// A capture (packet capture, key log, notes, recorded stream) of a session that
        /// holds a credential or something marked.
        CredentialSession => "credential_session",
        /// The session's recording manifest cannot be read, so what the recording holds is
        /// not known.
        RecordingUnreadable => "recording_unreadable",
        /// What the object is cannot be established: no session is known to list it and the
        /// platform did not build it.
        OwnerUnknown => "owner_unknown",
        /// Whether a captured file holds a credential could not be established.
        MarkUnknown => "mark_unknown",
    }
}

impl Withheld {
    /// The sentence a refusal gives.
    pub fn detail(self) -> &'static str {
        match self {
            Withheld::Credential => {
                "withheld: it holds, or may hold, a credential (access=credential)"
            }
            Withheld::CredentialSession => {
                "withheld: a capture of a session that holds a credential"
            }
            Withheld::RecordingUnreadable => {
                "withheld: the session's recording manifest cannot be read, so what it holds is \
                 not known"
            }
            Withheld::OwnerUnknown => {
                "withheld: what this object is cannot be established (for a capture, read its \
                 session's custody record first: GET /api/v1/sessions/{id}/custody)"
            }
            Withheld::MarkUnknown => {
                "withheld: whether it holds a credential could not be established"
            }
        }
    }
}

/// What the server remembers of a recording object, to find its session again from a digest
/// alone (packet captures, key logs and notes are named by the manifest only). Bodies are not
/// remembered: there are as many as an attacker cares to send.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RecordingObject {
    /// Sessions whose manifest or lab evidence lists it (at most [`MAX_OWNERS`]).
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// A manifest whose artifacts are all remembered.
    #[serde(default)]
    pub indexed: bool,
}

/// The collection of [`RecordingObject`]s, keyed by the hexadecimal SHA-256.
pub const RECORDING_OBJECTS: &str = "recording_object";

/// The marks of one session.
#[derive(Clone, Debug, Default)]
pub struct SessionMarks {
    /// A credential was presented in the session.
    pub credential_session: bool,
    /// The manifest cannot be read, or not all events can.
    pub unreadable: bool,
    /// Digests that are marked (manifest labels, events, lab answers to marked requests).
    objects: BTreeSet<Sha256Digest>,
    /// Packet captures, key log and notes of the manifest.
    captures: BTreeSet<Sha256Digest>,
    /// The bodies the manifest lists.
    bodies: BTreeSet<Sha256Digest>,
    /// The manifest's own digest.
    manifest: Option<Sha256Digest>,
    /// Transactions whose request is marked.
    requests: BTreeSet<TransactionId>,
    /// Transactions whose event text holds a password that nothing cut.
    text: BTreeSet<TransactionId>,
}

impl SessionMarks {
    /// Whether anything in the session holds a credential: its captures hold the same bytes.
    pub fn any(&self) -> bool {
        self.credential_session
            || !self.objects.is_empty()
            || !self.requests.is_empty()
            || !self.text.is_empty()
    }

    /// Why the object `sha` of this session is withheld, if it is.
    pub fn object(&self, sha: &Sha256Digest) -> Option<Withheld> {
        if self.objects.contains(sha) {
            Some(Withheld::Credential)
        } else if self.any() && self.captures.contains(sha) {
            Some(Withheld::CredentialSession)
        } else if self.unreadable {
            Some(Withheld::RecordingUnreadable)
        } else {
            None
        }
    }

    /// Why the request of `transaction` is withheld, if it is. This also covers what answers
    /// it outside the recording (a reference system's answer in the lab).
    pub fn request(&self, transaction: TransactionId) -> Option<Withheld> {
        if self.requests.contains(&transaction) || self.text.contains(&transaction) {
            Some(Withheld::Credential)
        } else if self.unreadable {
            Some(Withheld::RecordingUnreadable)
        } else {
            None
        }
    }

    /// Whether the event of `transaction` holds a password in its text.
    pub fn text(&self, transaction: TransactionId) -> bool {
        self.text.contains(&transaction)
    }

    /// Why a replay frame is withheld, if it is.
    pub fn frame(&self, f: &SourceFrame) -> Option<Withheld> {
        if f.direction == FrameDirection::ClientToServer
            && f.transaction
                .is_some_and(|t| self.requests.contains(&t) || self.text.contains(&t))
        {
            return Some(Withheld::Credential);
        }
        match f.origin {
            // Rebuilt from the event: the farm cut the reported passwords, and what it could
            // not cut is in `text`.
            FrameOrigin::Event => None,
            // The recorder's streams are captures.
            FrameOrigin::Recorded if self.any() => Some(Withheld::CredentialSession),
            FrameOrigin::Recorded | FrameOrigin::Object => self.object(&Sha256Digest::of(&f.bytes)),
        }
    }
}

fn is_credential(m: &Map<String, Value>, key: &str) -> bool {
    m.get(key).and_then(Value::as_str) == Some("credential")
}

/// What one event says: whether it is marked, its request, and the digests it names.
#[derive(Default)]
struct EventMark {
    /// Some part says `access: credential`.
    access: bool,
    /// The capture says `request_access: credential`.
    request: bool,
    /// Passwords were left in the text.
    text: bool,
    /// Every object digest named.
    named: Vec<Sha256Digest>,
}

fn walk(v: &Value, depth: usize, out: &mut EventMark) {
    if depth > MAX_DEPTH {
        // Too deep to examine: treated as marked.
        out.access = true;
        return;
    }
    match v {
        Value::Object(m) => {
            out.access |= is_credential(m, "access");
            out.request |= is_credential(m, "request_access");
            out.text |=
                m.contains_key("passwords_not_reported") || m.contains_key("passwords_uncounted");
            for (k, child) in m {
                // The manifest is the recording's index, not an object of what was sent.
                if (k == "sha256" || k.ends_with("_sha256"))
                    && k != "manifest_sha256"
                    && let Some(d) = child.as_str().and_then(|s| s.parse().ok())
                {
                    out.named.push(d);
                }
                walk(child, depth + 1, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|c| walk(c, depth + 1, out)),
        _ => {}
    }
}

/// The marks the events of `record` carry (no manifest).
pub fn event_marks(record: &SessionRecord) -> SessionMarks {
    let mut marks = SessionMarks {
        credential_session: record.summary.credential_count > 0,
        ..SessionMarks::default()
    };
    for t in &record.transactions {
        let Ok(v) = serde_json::to_value(&t.event) else {
            marks.unreadable = true;
            continue;
        };
        marks.credential_session |= v
            .pointer("/rshoney/credential")
            .is_some_and(|c| !c.is_null());
        let mut e = EventMark::default();
        walk(&v, 0, &mut e);
        // A statement, batch or command whose detail says it holds a credential.
        let statement_marked = ["/rshoney/db", "/rshoney/command"].iter().any(|p| {
            v.pointer(p)
                .and_then(Value::as_object)
                .is_some_and(|m| is_credential(m, "access"))
        });
        if e.text || statement_marked {
            marks.text.insert(t.id);
        }
        if e.access {
            marks.requests.insert(t.id);
            marks.objects.extend(e.named);
            marks.objects.extend(t.request_sha256);
        } else if e.request {
            marks.requests.insert(t.id);
            marks.objects.extend(t.request_sha256);
            for p in [
                "/rshoney/capture/request_sha256",
                "/rshoney/capture/request_body_sha256",
            ] {
                marks.objects.extend(
                    v.pointer(p)
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<Sha256Digest>().ok()),
                );
            }
        }
    }
    marks
}

/// The digest of the session's sealed manifest: what the events report, else the summary's.
fn manifest_digest(record: &SessionRecord) -> Option<Sha256Digest> {
    record
        .transactions
        .iter()
        .rev()
        .find_map(|t| {
            t.event
                .rshoney
                .capture
                .as_ref()?
                .extra
                .get("manifest_sha256")?
                .as_str()?
                .parse()
                .ok()
        })
        .or(record.summary.capture_sha256)
}

async fn read_manifest(
    objects: &dyn ObjectStore,
    session: SessionId,
    sha: Sha256Digest,
) -> Option<SessionManifest> {
    let bytes = match objects.get(&sha).await {
        Ok(Some(b)) => b,
        Ok(None) => return None,
        Err(e) => {
            tracing::warn!(error = %e, "manifest unreadable");
            return None;
        }
    };
    if bytes.len() > MAX_MANIFEST_BYTES || Sha256Digest::of(&bytes) != sha {
        return None;
    }
    let m: SessionManifest = serde_json::from_slice(&bytes).ok()?;
    (m.session_id == session.to_string()).then_some(m)
}

/// Adds the manifest's marks to `marks`.
fn manifest_marks(marks: &mut SessionMarks, manifest: &SessionManifest) {
    for a in &manifest.artifacts {
        let sha = Sha256Digest(a.sha256.0);
        match &a.kind {
            ArtifactKind::Body { label, .. } => {
                marks.bodies.insert(sha);
                if label
                    .as_deref()
                    .is_some_and(|l| l.ends_with(CREDENTIAL_MARK))
                {
                    marks.objects.insert(sha);
                }
            }
            ArtifactKind::PacketCapture { .. }
            | ArtifactKind::TlsKeyLog { .. }
            | ArtifactKind::Notes { .. } => {
                marks.captures.insert(sha);
            }
        }
    }
}

fn index(ctx: &Ctx) -> Result<Arc<dyn Repository<RecordingObject>>, ApiError> {
    ctx.port::<dyn Repository<RecordingObject>>()
}

/// Remembers that `session` lists `sha` (`indexed`: its manifest, with everything it lists
/// remembered). `false`: not recorded, the collection being full or unavailable. A digest that
/// is not remembered is not identified, so it is withheld.
async fn remember(
    repo: &dyn Repository<RecordingObject>,
    sha: &Sha256Digest,
    session: SessionId,
    indexed: bool,
) -> bool {
    let key = sha.to_hex();
    let result = async {
        for _ in 0..3 {
            let cur = repo.get(&key).await?;
            let mut next = cur.as_ref().map(|c| c.value.clone()).unwrap_or_default();
            next.indexed |= indexed;
            if !next.sessions.contains(&session) && next.sessions.len() < MAX_OWNERS {
                next.sessions.push(session);
            }
            let written = match cur {
                None => repo.insert(&key, next).await.map(|_| ()),
                Some(c) if c.value == next => return Ok(true),
                Some(c) => repo.update(&key, c.revision, next).await.map(|_| ()),
            };
            match written {
                Ok(()) => return Ok(true),
                Err(StoreError::AlreadyExists | StoreError::Conflict { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok::<bool, StoreError>(false)
    }
    .await;
    result.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "recording object not indexed");
        false
    })
}

/// Records in [`BUILT_OBJECTS`](crate::backend::objects::BUILT_OBJECTS) that the platform built and stored `sha` (an archive, a
/// report, a package); that it was built from something marked is only ever added. `false`:
/// not recorded, so the object would be withheld: the caller must not hand it out.
pub async fn register_built(
    repo: &dyn Repository<BuiltObject>,
    sha: &Sha256Digest,
    record: BuiltObject,
) -> bool {
    let key = sha.to_hex();
    let result = async {
        for _ in 0..3 {
            let written = match repo.get(&key).await? {
                None => repo.insert(&key, record.clone()).await.map(|_| ()),
                Some(c) if c.value.marked || !record.marked => return Ok(true),
                Some(c) => {
                    let mut next = c.value.clone();
                    next.marked = true;
                    repo.update(&key, c.revision, next).await.map(|_| ())
                }
            };
            match written {
                Ok(()) => return Ok(true),
                Err(StoreError::AlreadyExists | StoreError::Conflict { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok::<bool, StoreError>(false)
    }
    .await;
    result.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "built object not registered");
        false
    })
}

fn built(sha: &Sha256Digest, what: &str, size: u64, at: Timestamp, marked: bool) -> BuiltObject {
    BuiltObject {
        what: what.to_owned(),
        reference: sha.to_hex(),
        size,
        built_at: at,
        marked,
    }
}

/// [`register_built`] for a request handler.
pub async fn mark_built(ctx: &Ctx, stored: &StoredObject, marked: bool) -> Result<(), ApiError> {
    let repo = ctx.port::<dyn Repository<BuiltObject>>()?;
    let record = built(
        &stored.sha256,
        "sample_archive",
        stored.size,
        ctx.now(),
        marked,
    );
    if register_built(repo.as_ref(), &stored.sha256, record).await {
        Ok(())
    } else {
        Err(ApiError::unavailable().detail("the built object could not be recorded"))
    }
}

/// What is registered of `sha` as built by the platform.
async fn registered(ctx: &Ctx, sha: &Sha256Digest) -> Result<Option<BuiltObject>, ApiError> {
    let repo = ctx.port::<dyn Repository<BuiltObject>>()?;
    Ok(repo.get(&sha.to_hex()).await?.map(|v| v.value))
}

/// An [`ObjectStore`] whose writes are the platform's own (the packagers and the report
/// renderer of a deployment): each is registered as built before it is reported as stored.
pub struct BuiltStore {
    inner: Arc<dyn ObjectStore>,
    registry: Arc<dyn Repository<BuiltObject>>,
    env: Arc<dyn Env>,
}

impl BuiltStore {
    /// Writing to `inner`, registering in `registry`.
    pub fn new(
        inner: Arc<dyn ObjectStore>,
        registry: Arc<dyn Repository<BuiltObject>>,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            inner,
            registry,
            env,
        }
    }
}

impl ObjectStore for BuiltStore {
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>> {
        Box::pin(async move {
            let stored = self.inner.put(data).await?;
            let now = Timestamp::now(self.env.as_ref());
            let record = built(&stored.sha256, "package", stored.size, now, false);
            if !register_built(self.registry.as_ref(), &stored.sha256, record).await {
                return Err(PortError::Unavailable(
                    "the built object could not be recorded".to_owned(),
                ));
            }
            Ok(stored)
        })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        self.inner.get(sha256)
    }

    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>> {
        self.inner.exists(sha256)
    }
}

/// The marks of `record`, a session read with every one of its events (`truncated` when not
/// every one could be).
async fn marks_of(
    ctx: &Ctx,
    record: &SessionRecord,
    truncated: bool,
) -> Result<SessionMarks, ApiError> {
    let id = record.summary.id;
    let mut marks = event_marks(record);
    marks.unreadable |= truncated;
    let repo = index(ctx)?;
    if let Some(sha) = manifest_digest(record) {
        marks.manifest = Some(sha);
        let objects = ctx.port::<dyn ObjectStore>()?;
        match read_manifest(objects.as_ref(), id, sha).await {
            Some(m) => manifest_marks(&mut marks, &m),
            None => {
                marks.unreadable = true;
                marks.captures.insert(sha);
            }
        }
        // A pcap the events name directly is a capture too.
        if let Some(p) = record.summary.capture_sha256
            && p != sha
        {
            marks.captures.insert(p);
        }
        // What the manifest lists is remembered once, so that a download can identify it.
        let done = repo
            .get(&sha.to_hex())
            .await?
            .is_some_and(|v| v.value.indexed && v.value.sessions.contains(&id));
        if !done {
            let mut all = remember(repo.as_ref(), &sha, id, false).await;
            for c in &marks.captures {
                all &= remember(repo.as_ref(), c, id, false).await;
            }
            // Only a readable manifest is complete.
            if all && !marks.unreadable {
                remember(repo.as_ref(), &sha, id, true).await;
            }
        }
    }
    Ok(marks)
}

/// The marks of the session `id` (`None`: no such session). Lab answers to its marked
/// requests are marked too.
pub async fn of_session(ctx: &Ctx, id: SessionId) -> Result<Option<SessionMarks>, ApiError> {
    let sessions = ctx.port::<dyn SessionStore>()?;
    let Some((record, truncated)) = sessions.get(id, MAX_MARK_TRANSACTIONS).await? else {
        return Ok(None);
    };
    let mut marks = marks_of(ctx, &record, truncated).await?;
    if let Ok(lab) = ctx.port::<dyn LabEvidence>() {
        let repo = index(ctx)?;
        for r in lab.references(id, MAX_REFERENCES).await? {
            if marks.request(r.transaction).is_some() {
                let sha = Sha256Digest::of(&r.bytes);
                marks.objects.insert(sha);
                remember(repo.as_ref(), &sha, id, false).await;
            }
        }
    }
    Ok(Some(marks))
}

/// What the raw download of an object is.
pub enum Raw {
    /// Identified: a session's manifest, an unmarked capture, a package of the platform.
    Open,
    /// An attacker's bytes: never raw, for nobody.
    Never(String),
    /// Only to who reads clear passwords, recorded as a reveal.
    Reveal(Withheld),
}

/// Whether `bytes` (of digest `sha`) are the manifest of the session they name, as that
/// session records it. Reads that one session; what the manifest lists is then remembered.
async fn is_manifest(ctx: &Ctx, sha: &Sha256Digest, bytes: &[u8]) -> Result<bool, ApiError> {
    if bytes.len() > MAX_MANIFEST_BYTES || bytes.first() != Some(&b'{') {
        return Ok(false);
    }
    let Ok(m) = serde_json::from_slice::<SessionManifest>(bytes) else {
        return Ok(false);
    };
    let Ok(id) = m.session_id.parse::<SessionId>() else {
        return Ok(false);
    };
    let sessions = ctx.port::<dyn SessionStore>()?;
    let Some((record, truncated)) = sessions.get(id, MAX_MARK_TRANSACTIONS).await? else {
        return Ok(false);
    };
    if record.summary.capture_sha256 != Some(*sha) && manifest_digest(&record) != Some(*sha) {
        return Ok(false);
    }
    marks_of(ctx, &record, truncated).await?;
    Ok(true)
}

/// What the raw download of `sha`, an object that is not catalogued as captured content, is.
/// Nothing here searches the events: an object is identified by what it is (a manifest), by
/// what the server remembered when it read its session or built it, or not at all.
pub async fn raw(
    ctx: &Ctx,
    sha: &Sha256Digest,
    kind: Option<ObjectKind>,
    bytes: &[u8],
) -> Result<Raw, ApiError> {
    let built = registered(ctx, sha).await?;
    if built.as_ref().is_some_and(|b| b.marked) {
        return Ok(Raw::Reveal(Withheld::Credential));
    }
    if built.is_some() || kind == Some(ObjectKind::Package) || is_manifest(ctx, sha, bytes).await? {
        return Ok(Raw::Open);
    }
    let known = index(ctx)?
        .get(&sha.to_hex())
        .await?
        .map(|v| v.value)
        .unwrap_or_default();
    let mut capture = false;
    for id in known.sessions.into_iter().take(MAX_OWNERS) {
        // A session whose events are gone says nothing.
        let Some(marks) = of_session(ctx, id).await? else {
            continue;
        };
        if marks.bodies.contains(sha) {
            return Ok(Raw::Never("A body of a recorded session".to_owned()));
        }
        if marks.captures.contains(sha) {
            capture = true;
            if let Some(why) = marks.object(sha) {
                return Ok(Raw::Reveal(why));
            }
        } else if marks.objects.contains(sha) {
            return Ok(Raw::Reveal(Withheld::Credential));
        }
    }
    if capture {
        return Ok(Raw::Open);
    }
    if let Some(why) = runnable_or_renderable(bytes) {
        return Ok(Raw::Never(format!(
            "An object of unknown origin that looks like {why}"
        )));
    }
    Ok(Raw::Reveal(Withheld::OwnerUnknown))
}

/// Why the bytes of the captured file `sha` are withheld from a caller without
/// `credentials.cleartext`, if they are. Looks, in order, at what the server remembers, at
/// the sessions the artifact catalogue names (`seen_in`), and asks the events store one
/// question over the time the file was seen. A `holder` of the permission is not asked that
/// question: what the first two do not settle is then recorded as not established.
pub async fn of_sample(
    ctx: &Ctx,
    sha: &Sha256Digest,
    seen_in: &[SessionId],
    seen: (Timestamp, Timestamp),
    holder: bool,
) -> Result<Option<Withheld>, ApiError> {
    if registered(ctx, sha).await?.is_some_and(|b| b.marked) {
        return Ok(Some(Withheld::Credential));
    }
    let known = index(ctx)?
        .get(&sha.to_hex())
        .await?
        .map(|v| v.value)
        .unwrap_or_default();
    let mut owners = known.sessions;
    for s in seen_in.iter().take(MAX_OWNERS) {
        if !owners.contains(s) {
            owners.push(*s);
        }
    }
    let mut unread = false;
    for id in owners {
        // Only what is marked counts here: an ordinary file needs no manifest.
        match of_session(ctx, id).await {
            Ok(Some(marks)) if marks.objects.contains(sha) => {
                return Ok(Some(Withheld::Credential));
            }
            Ok(_) => {}
            // A session that cannot be read is not a session that marks nothing.
            Err(e) => {
                tracing::warn!(error = ?e, "a session naming a captured file cannot be read");
                unread = true;
            }
        }
    }
    if unread || holder {
        return Ok(Some(Withheld::MarkUnknown));
    }
    let sessions = ctx.port::<dyn SessionStore>()?;
    let question = sessions.marked_naming(sha, seen.0, seen.1);
    match tokio::time::timeout(MARK_QUESTION_TIMEOUT, question).await {
        Ok(Ok(false)) => Ok(None),
        Ok(Ok(true)) => Ok(Some(Withheld::Credential)),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "the mark of a captured file could not be asked");
            Ok(Some(Withheld::MarkUnknown))
        }
        Err(_) => Ok(Some(Withheld::MarkUnknown)),
    }
}

/// Whether the text of an event is hidden from a search by who may not read it.
pub fn hides_text(event: &rsh_core::Event) -> bool {
    let Ok(v) = serde_json::to_value(event) else {
        return true;
    };
    let mut e = EventMark::default();
    walk(&v, 0, &mut e);
    e.access || e.text
}

/// Whether a search looks at the text of events (an `event.*` field or free text).
pub fn searches_text(query: &ListQuery) -> bool {
    fn text(f: &Filter, fields: &FieldSet) -> bool {
        match f {
            Filter::And(c) | Filter::Or(c) => c.iter().any(|c| text(c, fields)),
            Filter::Not(c) => text(c, fields),
            Filter::Term(t) => t.field.is_none_or(|i| {
                fields
                    .at(i)
                    .is_none_or(|def| def.name.starts_with("event."))
            }),
        }
    }
    query.filter.as_ref().is_some_and(|f| text(f, query.fields))
}

/// Whether an event says that its request, or its text, holds a credential.
pub fn event_holds_credential(event: &rsh_core::Event) -> bool {
    let Ok(v) = serde_json::to_value(event) else {
        return true;
    };
    let mut e = EventMark::default();
    walk(&v, 0, &mut e);
    e.access || e.request || e.text
}

/// The caller's right to read what is withheld, without recording a refusal: a view that
/// merely leaves bytes out is not an attempt to read them.
pub async fn cleartext(ctx: &Ctx) -> Option<Decision> {
    ctx.state
        .authz()
        .decide(
            ctx.principal(),
            Access::Permission(Permission::CleartextPasswords),
            ctx.now(),
        )
        .await
        .ok()
}

/// The audit record of a reveal, written before anything is served (`503` when it cannot be):
/// who, which object, under which grant and why.
pub async fn reveal(
    ctx: &Ctx,
    decision: &Decision,
    object_kind: &str,
    object_id: impl ToString,
    detail: Value,
) -> Result<(), ApiError> {
    let grant = decision.grant();
    let mut all = json!({
        "permission": Permission::CleartextPasswords.as_str(),
        "grant": grant.map(|g| g.id.to_string()),
        "reason": grant.map(|g| g.reason.clone()),
    });
    if let (Value::Object(all), Value::Object(detail)) = (&mut all, detail) {
        all.extend(detail);
    }
    ctx.audit(
        AuditEvent::object(object_kind, object_id)
            .action(REVEAL_ACTION)
            .detail(all),
    )
    .await?;
    Ok(())
}

/// Removes from an event the text that holds a password nothing cut: the statement, the
/// command line (with its arguments and the name taken from it), and every text of the two
/// details (only counts, flags, `access` and `outcome` stay).
pub fn scrub_event(event: &mut rsh_core::Event) {
    fn keep(extra: &mut rsh_core::event::Extra) {
        extra.retain(|k, v| {
            matches!(k.as_str(), "access" | "outcome") || v.is_boolean() || v.is_number()
        });
    }
    if let Some(db) = event.rshoney.db.as_mut() {
        db.statement = None;
        db.error_message = None;
        keep(&mut db.extra);
    }
    if let Some(c) = event.rshoney.command.as_mut() {
        keep(&mut c.extra);
    }
    if let Some(p) = event.process.as_mut() {
        p.command_line = None;
        p.args = None;
        // The first word of the line: all of it, when the line is a password.
        p.name = None;
    }
    if let Some(x) = event.rshoney.ssh.as_mut().and_then(|s| s.exec.as_mut()) {
        x.command = None;
    }
}

/// What stands for the value of a secret header of a marked request.
pub const WITHHELD_VALUE: &str = "[withheld: credential]";
/// The request headers whose value is a credential by itself: the farm cuts only the
/// passwords it reported.
pub const SECRET_HEADERS: [&str; 3] = ["authorization", "cookie", "proxy-authorization"];

fn secret_header(name: Option<&str>) -> bool {
    name.is_some_and(|n| {
        SECRET_HEADERS
            .iter()
            .any(|h| n.trim().eq_ignore_ascii_case(h))
    })
}

/// The copy of the flagged headers the pipeline puts in the event.
fn normalised_headers(event: &mut rsh_core::Event) -> Option<&mut Vec<Value>> {
    let pipeline = event.rshoney.extra.get_mut("pipeline")?;
    pipeline
        .get_mut("normalised")?
        .get_mut("headers")?
        .as_array_mut()
}

/// Replaces, in an event whose request or text is marked, the value of every
/// [`SECRET_HEADERS`] field wherever the event carries request headers; names, order and
/// everything else stay. `true`: there was such a value.
pub fn blank_headers(event: &mut rsh_core::Event) -> bool {
    let sent = event
        .rshoney
        .http
        .as_ref()
        .and_then(|h| h.request_headers.as_ref())
        .is_some_and(|h| h.iter().any(|h| secret_header(h.name.as_deref())));
    let copied = normalised_headers(event).is_some_and(|h| {
        h.iter()
            .any(|h| secret_header(h.get("name").and_then(Value::as_str)))
    });
    if !(sent || copied) || !event_holds_credential(event) {
        return false;
    }
    if let Some(headers) = event
        .rshoney
        .http
        .as_mut()
        .and_then(|h| h.request_headers.as_mut())
    {
        for h in headers
            .iter_mut()
            .filter(|h| secret_header(h.name.as_deref()))
        {
            h.value = Some(WITHHELD_VALUE.to_owned());
            h.extra.clear();
        }
    }
    for h in normalised_headers(event).into_iter().flatten() {
        if let Some(h) = h.as_object_mut()
            && secret_header(h.get("name").and_then(Value::as_str))
        {
            h.insert("value".to_owned(), Value::from(WITHHELD_VALUE));
        }
    }
    true
}

/// What a search over the text of events sees of `record` without the right to read what is
/// marked: an event marked for its text is not looked at, and a secret header is blank.
pub fn searchable(record: &SessionRecord) -> SessionRecord {
    let mut shown = record.clone();
    shown.transactions.retain(|t| !hides_text(&t.event));
    for t in &mut shown.transactions {
        blank_headers(&mut t.event);
    }
    shown
}

/// Removes what holds a credential from an event before something without a caller to ask
/// (the test of a rule draft, a draft derived from a session) reads it.
pub fn without_marked_text(event: &mut rsh_core::Event) {
    if hides_text(event) {
        scrub_event(event);
    }
    blank_headers(event);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_says_what_holds_a_credential() {
        let mark = |doc: Value| {
            let mut v = serde_json::to_value(rsh_core::Event::new(
                rsh_core::Timestamp::from_unix_seconds(1_700_000_000).unwrap(),
                rsh_core::event::Dataset::Http,
            ))
            .unwrap();
            for (k, x) in doc.as_object().unwrap() {
                v["rshoney"][k] = x.clone();
            }
            event_holds_credential(&serde_json::from_value(v).unwrap())
        };
        use serde_json::json;
        assert!(mark(json!({"capture": {"request_access": "credential"}})));
        assert!(mark(json!({"db": {"access": "credential"}})));
        assert!(mark(json!({"command": {"passwords_not_reported": 2}})));
        assert!(!mark(json!({"capture": {"request_sha256": "00"}})));
        assert!(!mark(json!({"smb": {"access": "read"}})));
    }

    #[test]
    fn a_search_and_a_rule_under_test_do_not_see_a_secret_header() {
        let mut v = serde_json::to_value(rsh_core::Event::new(
            rsh_core::Timestamp::from_unix_seconds(1_700_000_000).unwrap(),
            rsh_core::event::Dataset::Http,
        ))
        .unwrap();
        v["rshoney"]["capture"] = json!({"request_access": "credential"});
        v["rshoney"]["http"] = json!({"request_headers": [
            {"name": "Cookie", "value": "sid=synthetic"},
            {"name": "Accept", "value": "text/html"},
        ]});
        let e: rsh_core::Event = serde_json::from_value(v).unwrap();
        let env = rsh_base::TestEnv::new(1_700_000_000, 3);
        let record = crate::modules::sessions::model::record_from_events(
            SessionId::generate(&env),
            vec![(TransactionId::generate(&env), e.clone())],
        )
        .unwrap();
        let mut ruled = e;
        without_marked_text(&mut ruled);
        for event in [&searchable(&record).transactions[0].event, &ruled] {
            let text = serde_json::to_string(event).unwrap();
            assert!(!text.contains("synthetic"), "{text}");
            assert!(text.contains("Cookie") && text.contains("text/html"));
            assert!(text.contains(WITHHELD_VALUE));
        }
    }

    #[test]
    fn a_rule_under_test_does_not_see_a_marked_statement() {
        let statement = |access: bool| {
            let mut v = serde_json::to_value(rsh_core::Event::new(
                rsh_core::Timestamp::from_unix_seconds(1_700_000_000).unwrap(),
                rsh_core::event::Dataset::Http,
            ))
            .unwrap();
            v["rshoney"]["db"] = json!({"statement": "SELECT 'x'"});
            if access {
                v["rshoney"]["db"]["access"] = json!("credential");
            }
            let mut e: rsh_core::Event = serde_json::from_value(v).unwrap();
            without_marked_text(&mut e);
            e.rshoney.db.and_then(|d| d.statement)
        };
        assert_eq!(statement(true), None);
        assert!(statement(false).is_some());
    }

    #[test]
    fn a_marked_command_keeps_no_word_of_its_line() {
        use serde_json::json;
        let mut v = serde_json::to_value(rsh_core::Event::new(
            rsh_core::Timestamp::from_unix_seconds(1_700_000_000).unwrap(),
            rsh_core::event::Dataset::Command,
        ))
        .unwrap();
        v["rshoney"]["command"] = json!({"access": "credential"});
        v["process"] = json!({
            "name": "synthetic-secret",
            "args": ["synthetic-secret"],
            "command_line": "synthetic-secret",
        });
        let mut e: rsh_core::Event = serde_json::from_value(v).unwrap();
        without_marked_text(&mut e);
        let text = serde_json::to_string(&e).unwrap();
        assert!(!text.contains("synthetic-secret"), "{text}");
    }

    #[test]
    fn what_is_hidden_from_a_search_is_what_holds_it_in_its_text() {
        let hidden = |doc: Value| {
            let mut v = serde_json::to_value(rsh_core::Event::new(
                rsh_core::Timestamp::from_unix_seconds(1_700_000_000).unwrap(),
                rsh_core::event::Dataset::Http,
            ))
            .unwrap();
            for (k, x) in doc.as_object().unwrap() {
                v["rshoney"][k] = x.clone();
            }
            hides_text(&serde_json::from_value(v).unwrap())
        };
        assert!(hidden(json!({"db": {"access": "credential"}})));
        assert!(hidden(json!({"command": {"passwords_uncounted": true}})));
        // A marked request field: the farm cut it, the rest of the event is searched.
        assert!(!hidden(
            json!({"capture": {"request_access": "credential"}})
        ));
    }
}
