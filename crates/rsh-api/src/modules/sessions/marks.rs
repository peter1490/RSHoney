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
//! recorded streams) of a session in which a credential was presented, and for the reference
//! system's lab answers to a marked request (they can repeat it).
//!
//! Everything is decided on what the server read: the manifest (checked against its digest) and
//! the session's events. A manifest that the session names and that cannot be read, or a
//! session with more events than can be read, marks every object of that recording. The mark is
//! a lower bound: what nothing marks stays what it is otherwise (an attacker's bytes, never
//! served raw).

use std::collections::BTreeSet;
use std::sync::Arc;

use rsh_core::ports::ObjectStore;
use rsh_core::{SessionId, Sha256Digest, TransactionId};
use rsh_recorder::{ArtifactKind, SessionManifest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::evidence::{LabEvidence, MAX_MANIFEST_BYTES, MAX_REFERENCES};
use super::model::{SessionRecord, SessionStore};
use super::objects::ObjectKind;
use super::replay::{FrameDirection, FrameOrigin, SourceFrame};
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::authz::{Access, Decision, Permission};
use crate::error::ApiError;
use crate::macros::api_enum;
use crate::store::{Repository, StoreError};

/// The label suffix of a marked artifact (the farm escapes a name that a client chooses, so
/// that it cannot end this way).
pub const CREDENTIAL_MARK: &str = ";access=credential";
/// The audit action of every read of something withheld: the password reveal's.
pub const REVEAL_ACTION: &str = "revealCredentialSecret";
/// Most sessions looked at to decide about one object named by several of them.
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
        /// A capture (packet capture, key log, notes, recorded stream) of a session in which
        /// a credential was presented.
        CredentialSession => "credential_session",
        /// The session's recording manifest cannot be read, so what the recording holds is
        /// not known.
        RecordingUnreadable => "recording_unreadable",
        /// Which session the capture belongs to cannot be established.
        OwnerUnknown => "owner_unknown",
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
                "withheld: a capture of a session in which a credential was presented"
            }
            Withheld::RecordingUnreadable => {
                "withheld: the session's recording manifest cannot be read, so what it holds is \
                 not known"
            }
            Withheld::OwnerUnknown => {
                "withheld: the session this capture belongs to cannot be established (read that \
                 session's custody record first: GET /api/v1/sessions/{id}/custody)"
            }
        }
    }
}

/// What the server remembers of a recording object, to find its session again from a digest
/// alone (packet captures, key logs and notes are named by the manifest only), or because it was
/// built from something marked.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RecordingObject {
    /// Sessions whose manifest or lab evidence lists it (at most [`MAX_OWNERS`]).
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// Built from a marked object (an encrypted archive of a marked sample).
    #[serde(default)]
    pub marked: bool,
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
    /// The manifest's own digest.
    manifest: Option<Sha256Digest>,
    /// Transactions whose request is marked.
    requests: BTreeSet<TransactionId>,
    /// Transactions whose event text holds a password that nothing cut.
    text: BTreeSet<TransactionId>,
}

impl SessionMarks {
    /// Why the object `sha` of this session is withheld, if it is.
    pub fn object(&self, sha: &Sha256Digest) -> Option<Withheld> {
        if self.objects.contains(sha) {
            Some(Withheld::Credential)
        } else if self.credential_session && self.captures.contains(sha) {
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
            FrameOrigin::Recorded if self.credential_session => Some(Withheld::CredentialSession),
            FrameOrigin::Recorded | FrameOrigin::Object => {
                self.object(&Sha256Digest::of(&f.bytes))
            }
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
            out.text |= m.contains_key("passwords_not_reported")
                || m.contains_key("passwords_uncounted");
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

/// Remembers that `session`'s recording (or lab evidence) lists `sha`. Best effort: a digest
/// that is not remembered is withheld when its session cannot be found otherwise.
async fn remember(
    repo: &dyn Repository<RecordingObject>,
    sha: &Sha256Digest,
    session: Option<SessionId>,
    marked: bool,
) {
    let key = sha.to_hex();
    let result = async {
        for _ in 0..3 {
            match repo.get(&key).await? {
                None => {
                    let v = RecordingObject {
                        sessions: session.into_iter().collect(),
                        marked,
                    };
                    match repo.insert(&key, v).await {
                        Ok(_) => return Ok(()),
                        Err(StoreError::AlreadyExists) => continue,
                        Err(e) => return Err(e),
                    }
                }
                Some(cur) => {
                    let mut next = cur.value.clone();
                    next.marked |= marked;
                    if let Some(s) = session
                        && !next.sessions.contains(&s)
                        && next.sessions.len() < MAX_OWNERS
                    {
                        next.sessions.push(s);
                    }
                    if next == cur.value {
                        return Ok(());
                    }
                    match repo.update(&key, cur.revision, next).await {
                        Ok(_) => return Ok(()),
                        Err(StoreError::Conflict { .. }) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok::<(), StoreError>(())
    }
    .await;
    if let Err(e) = result {
        tracing::warn!(error = %e, "recording object not indexed");
    }
}

/// Records that `sha` was built from something marked (an archive of a marked sample). An
/// error means it could not be recorded: the caller must not hand the object out.
pub async fn mark_built(ctx: &Ctx, sha: &Sha256Digest) -> Result<(), ApiError> {
    let repo = index(ctx)?;
    remember(repo.as_ref(), sha, None, true).await;
    match repo.get(&sha.to_hex()).await? {
        Some(v) if v.value.marked => Ok(()),
        _ => Err(ApiError::unavailable().detail("the access mark could not be recorded")),
    }
}

/// The marks of `record`, a session read with every one of its events (`truncated` when not
/// every one could be).
async fn marks_of(ctx: &Ctx, record: &SessionRecord, truncated: bool) -> Result<SessionMarks, ApiError> {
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
        remember(repo.as_ref(), &sha, Some(id), false).await;
        for c in &marks.captures {
            remember(repo.as_ref(), c, Some(id), false).await;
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
                remember(repo.as_ref(), &sha, Some(id), false).await;
            }
        }
    }
    Ok(Some(marks))
}

/// Whether bytes look like a capture the recorder writes (packet capture, TLS key log, notes):
/// those are named by manifests only.
fn stream_shaped(bytes: &[u8]) -> bool {
    let magic: [&[u8]; 5] = [
        b"\x0a\x0d\x0d\x0a",
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    ];
    if magic.iter().any(|m| bytes.starts_with(m)) {
        return true;
    }
    let head = bytes.get(..bytes.len().min(4096)).unwrap_or_default();
    let line = head.split(|b| *b == b'\n').next().unwrap_or_default();
    let keylog: [&[u8]; 6] = [
        b"CLIENT_RANDOM ",
        b"CLIENT_EARLY_TRAFFIC_SECRET ",
        b"CLIENT_HANDSHAKE_TRAFFIC_SECRET ",
        b"SERVER_HANDSHAKE_TRAFFIC_SECRET ",
        b"EXPORTER_SECRET ",
        b"CLIENT_TRAFFIC_SECRET_0 ",
    ];
    // A note line is `{"at":…,"mono_ns":…,"kind":…`.
    keylog.iter().any(|p| line.starts_with(p))
        || (line.starts_with(b"{\"at\":") && line.windows(10).any(|w| w == b"\"mono_ns\":"))
}

/// Why the object `sha` is marked by any of the sessions it belongs to (those whose events
/// name it, those remembered, and `extra`), and whether any session was found for it.
async fn by_owners(
    ctx: &Ctx,
    sha: &Sha256Digest,
    known: Option<RecordingObject>,
    extra: &[SessionId],
) -> Result<(Option<Withheld>, bool), ApiError> {
    let sessions = ctx.port::<dyn SessionStore>()?;
    let mut owners = sessions.naming(sha, MAX_OWNERS).await?;
    for s in known
        .into_iter()
        .flat_map(|k| k.sessions)
        .chain(extra.iter().copied().take(MAX_OWNERS))
    {
        if !owners.contains(&s) {
            owners.push(s);
        }
    }
    let mut found = false;
    for id in owners {
        if let Some(marks) = of_session(ctx, id).await? {
            found = true;
            if let Some(why) = marks.object(sha) {
                return Ok((Some(why), true));
            }
        }
    }
    Ok((None, found))
}

/// Why the raw bytes of the object `sha` are withheld, if they are: by every session that
/// names it, by what the server remembers of it, and, for a recording that looks like a
/// capture and that no session can be found for, because its mark cannot be read.
pub async fn of_object(
    ctx: &Ctx,
    sha: &Sha256Digest,
    kind: Option<ObjectKind>,
    bytes: &[u8],
) -> Result<Option<Withheld>, ApiError> {
    let known = index(ctx)?.get(&sha.to_hex()).await?.map(|v| v.value);
    if known.as_ref().is_some_and(|k| k.marked) {
        return Ok(Some(Withheld::Credential));
    }
    // A package the platform built is nobody's recording.
    if kind == Some(ObjectKind::Package) {
        return Ok(None);
    }
    let (why, found) = by_owners(ctx, sha, known, &[]).await?;
    if why.is_none() && !found && kind == Some(ObjectKind::Recording) && stream_shaped(bytes) {
        return Ok(Some(Withheld::OwnerUnknown));
    }
    Ok(why)
}

/// Why the bytes of the captured file `sha` are withheld, if they are; `seen_in` are sessions
/// the artifact catalogue says it was seen in.
pub async fn of_sample(
    ctx: &Ctx,
    sha: &Sha256Digest,
    seen_in: &[SessionId],
) -> Result<Option<Withheld>, ApiError> {
    let known = index(ctx)?.get(&sha.to_hex()).await?.map(|v| v.value);
    if known.as_ref().is_some_and(|k| k.marked) {
        return Ok(Some(Withheld::Credential));
    }
    Ok(by_owners(ctx, sha, known, seen_in).await?.0)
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
/// command line, and every text of the two details (only counts, flags, `access` and
/// `outcome` stay).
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
    }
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
        assert!(mark(
            json!({"capture": {"request_access": "credential"}})
        ));
        assert!(mark(json!({"db": {"access": "credential"}})));
        assert!(mark(json!({"command": {"passwords_not_reported": 2}})));
        assert!(!mark(json!({"capture": {"request_sha256": "00"}})));
        assert!(!mark(json!({"smb": {"access": "read"}})));
    }

    #[test]
    fn captures_are_recognised() {
        for yes in [
            &b"\x0a\x0d\x0d\x0a...."[..],
            b"\xd4\xc3\xb2\xa1",
            b"CLIENT_RANDOM 00 11\n",
            b"SERVER_HANDSHAKE_TRAFFIC_SECRET 00 11\n",
            b"{\"at\":\"x\",\"mono_ns\":1,\"kind\":\"k\"}\n",
        ] {
            assert!(stream_shaped(yes), "{yes:?}");
        }
        for no in [&b"PK\x03\x04"[..], b"%PDF-1.7", b"{\"a\":1}", b""] {
            assert!(!stream_shaped(no), "{no:?}");
        }
    }
}
