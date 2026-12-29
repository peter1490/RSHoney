//! The bytes of twin traffic in the recordings, and their File events.
//!
//! An object goes into the recording of the session the traffic is named for, where the
//! session's other files are, so that it is listed, verified and expires with it. When no
//! open session can be named, it goes into a recording of its own under the last session (or
//! under a new identifier when nothing is known), sealed once that session is over and
//! announced by a `rshoney.connection` event that carries its manifest: retention deletes
//! only what a recording names.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use rsh_base::{ConnInfo, Transport};
use rsh_core::event::{ObjectRef, Payload};
use rsh_core::ids::SessionId;
use rsh_recorder::{
    BodyMeta, BodyRole, RecorderError, SessionHandle, SessionRecorder, Sha256Digest,
};

use crate::shared::access;

use super::Bound;
use super::limits::OutboundLimits;
use super::registry::{Kept, Naming, Who};

/// The decoy named by a recording of traffic nobody can be named for.
const UNATTRIBUTED: &str = "unattributed";
/// Objects remembered to be stored once per recording.
const SEEN: usize = 4_096;
/// Time a late recording may take to be sealed.
const SEAL_TIMEOUT: Duration = Duration::from_secs(30);

/// A recording made after its session, or for nobody.
struct Late {
    recorder: SessionRecorder,
    kept: Kept,
    opened: Duration,
    last: Duration,
    who: Who,
    session_id: String,
}

/// An object that was stored, or why it was not.
#[derive(Debug)]
pub(crate) enum Stored {
    /// Kept: where, whether it holds a credential, and the recording that lists it.
    Kept {
        object: ObjectRef,
        credential: bool,
        recording: String,
    },
    /// The recording lists these bytes already.
    Again { object: ObjectRef },
    /// The recording is at its limit.
    Full { recording: String },
    /// The store failed.
    Failed(String),
}

/// What the worker keeps between objects.
#[derive(Default)]
pub(crate) struct Recordings {
    late: HashMap<String, Late>,
    seen: HashMap<(String, String), ObjectRef>,
    full_said: HashSet<String>,
}

/// The object itself.
pub(crate) struct Object<'a> {
    pub(crate) role: BodyRole,
    pub(crate) label: &'a str,
    pub(crate) bytes: &'a [u8],
    /// The twin's address, for a recording nobody is named for.
    pub(crate) client: SocketAddr,
}

fn object_ref(sha256: &Sha256Digest, size: u64, truncated: bool) -> ObjectRef {
    ObjectRef {
        sha256: Some(sha256.to_hex()),
        size: Some(size),
        truncated: truncated.then_some(true),
        ..ObjectRef::default()
    }
}

impl Recordings {
    /// Whether this recording has not said yet that it is full.
    pub(crate) fn say_full(&mut self, recording: &str) -> bool {
        if self.full_said.len() >= SEEN {
            self.full_said.clear();
        }
        self.full_said.insert(recording.to_owned())
    }

    fn remember(&mut self, recording: &str, object: &ObjectRef) {
        if self.seen.len() >= SEEN {
            self.seen.clear();
        }
        if let Some(sha) = &object.sha256 {
            self.seen
                .insert((recording.to_owned(), sha.clone()), object.clone());
        }
    }

    /// Stores `object` in the recording `who`'s traffic belongs to.
    pub(crate) async fn store(&mut self, bound: &Bound, who: &Who, object: Object<'_>) -> Stored {
        let limits = bound.limits.clone();
        let holds = bound.holds_password(who, object.bytes);
        let mut meta = BodyMeta::new(object.role);
        meta.label = Some(access::label(object.label, holds));
        meta.media_type = Some("application/octet-stream".into());
        // An open session keeps its own objects.
        let live = matches!(who.naming, Naming::Session | Naming::Actor)
            .then_some(who.session.as_ref())
            .flatten()
            .filter(|s| s.identity.is_some() && bound.is_open(&s.id));
        if let Some(session) = live
            && let Some(identity) = &session.identity
        {
            let stored = self
                .put(
                    &identity.recorder,
                    &session.kept,
                    &limits,
                    &session.id,
                    meta.clone(),
                    object.bytes,
                    holds,
                )
                .await;
            if let Some(stored) = stored {
                return stored;
            }
        }
        // The session is over (or was never one): a recording made after it.
        let key = who
            .session
            .as_ref()
            .map_or(UNATTRIBUTED, |s| s.id.as_str())
            .to_owned();
        // Bytes the session's recording lists already need no recording of their own.
        let digest = Sha256Digest::of(object.bytes).to_hex();
        if let Some(object) = self.seen.get(&(key.clone(), digest)) {
            return Stored::Again {
                object: object.clone(),
            };
        }
        if !self.late.contains_key(&key) {
            if self.late.len() >= limits.max_late_recordings {
                return Stored::Full { recording: key };
            }
            let late = bound.open_late(who, object.client);
            self.late.insert(key.clone(), late);
        }
        let now = bound.env.monotonic();
        let Some(mut late) = self.late.remove(&key) else {
            return Stored::Full { recording: key };
        };
        late.last = now;
        let handle = late.recorder.handle();
        let stored = self
            .put(
                &handle,
                &late.kept,
                &limits,
                &late.session_id,
                meta,
                object.bytes,
                holds,
            )
            .await
            .unwrap_or_else(|| Stored::Failed("the late recording has finished".into()));
        self.late.insert(key, late);
        stored
    }

    /// Stores into `recorder`; `None` when it has finished already.
    #[allow(clippy::too_many_arguments)]
    async fn put(
        &mut self,
        recorder: &SessionHandle,
        kept: &Kept,
        limits: &OutboundLimits,
        recording: &str,
        meta: BodyMeta,
        bytes: &[u8],
        holds: bool,
    ) -> Option<Stored> {
        let digest = Sha256Digest::of(bytes);
        if let Some(object) = self.seen.get(&(recording.to_owned(), digest.to_hex())) {
            return Some(Stored::Again {
                object: object.clone(),
            });
        }
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if !kept.take(size, limits.session_objects, limits.session_object_bytes) {
            return Some(Stored::Full {
                recording: recording.to_owned(),
            });
        }
        let timeout = Duration::from_millis(limits.store_timeout_ms);
        match tokio::time::timeout(timeout, recorder.store_body(meta, bytes)).await {
            Ok(Ok(entry)) => {
                let object = object_ref(&entry.sha256, entry.size, entry.truncated);
                self.remember(recording, &object);
                Some(Stored::Kept {
                    object,
                    credential: holds,
                    recording: recording.to_owned(),
                })
            }
            Ok(Err(RecorderError::AlreadyFinished)) => None,
            Ok(Err(e)) => Some(Stored::Failed(e.to_string())),
            Err(_) => Some(Stored::Failed("the object was not stored in time".into())),
        }
    }

    /// Seals the late recordings that are due (all of them with `all`).
    pub(crate) async fn seal(&mut self, bound: &Bound, all: bool) {
        let limits = &bound.limits;
        let now = bound.env.monotonic();
        let quiet = Duration::from_millis(limits.late_quiet_ms);
        let age = Duration::from_millis(limits.late_max_age_ms);
        let due: Vec<String> = self
            .late
            .iter()
            .filter(|(_, l)| {
                all || ((now.saturating_sub(l.last) >= quiet || now.saturating_sub(l.opened) >= age)
                    // An open session's transcript pointer must stay its own recording's.
                    && !bound.is_open(&l.session_id))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in due {
            let Some(late) = self.late.remove(&key) else {
                continue;
            };
            self.seen.retain(|(r, _), _| *r != late.session_id);
            let (who, session_id) = (late.who, late.session_id);
            match tokio::time::timeout(SEAL_TIMEOUT, late.recorder.finish()).await {
                Ok(Ok(done)) => {
                    bound
                        .announce(&who, &session_id, &done.manifest_sha256.to_hex())
                        .await;
                }
                Ok(Err(e)) => {
                    bound
                        .failed(&who, &format!("late recording not sealed: {e}"))
                        .await;
                }
                Err(_) => {
                    bound
                        .failed(&who, "late recording not sealed in time")
                        .await;
                }
            }
        }
    }
}

impl Bound {
    fn open_late(&self, who: &Who, client: SocketAddr) -> Late {
        let identity = who.session.as_ref().and_then(|s| s.identity.as_ref());
        let decoy_id = who
            .session
            .as_ref()
            .map_or(UNATTRIBUTED, |s| s.decoy_id.as_str())
            .to_owned();
        let session_id = who.session.as_ref().map_or_else(
            || SessionId::generate(self.env.as_ref()).to_string(),
            |s| s.id.clone(),
        );
        let conn = match identity {
            Some(i) => ConnInfo {
                tls: None,
                ..i.conn.clone()
            },
            None => ConnInfo {
                peer: client,
                local: client,
                transport: Transport::Tcp,
                decoy_id,
                session_id: session_id.clone(),
                tls: None,
            },
        };
        let now = self.env.monotonic();
        // Named for the last session: whatever open one shared the twin is not its owner.
        let mut who = who.clone();
        if who.naming != Naming::Unknown && who.naming != Naming::Ambiguous {
            who.naming = Naming::AfterSession;
            who.sessions = Vec::new();
        }
        Late {
            recorder: self.recorder.start_session(conn),
            kept: Kept::default(),
            opened: now,
            last: now,
            who,
            session_id,
        }
    }

    /// The `rshoney.connection` event that gives a late recording its manifest.
    async fn announce(&self, who: &Who, session_id: &str, manifest_sha256: &str) {
        let detail = rsh_core::event::ConnectionDetail {
            engine: Some("rsh-fakenet".into()),
            farm_node: Some(self.node.clone()),
            ..rsh_core::event::ConnectionDetail::default()
        };
        let (emitter, mut event) = self.build(
            who,
            Payload::Connection(rsh_core::event::ConnectionEvent {
                detail,
                ..rsh_core::event::ConnectionEvent::default()
            }),
            None,
        );
        event.event.action = Some("twin-recording".into());
        // What registers the recording needs its session, whatever the naming.
        event.rshoney.session = Some(rsh_core::event::SessionBlock {
            id: Some(session_id.to_owned()),
            ..rsh_core::event::SessionBlock::default()
        });
        crate::session::recorded(&mut event, manifest_sha256);
        self.mark(&mut event, who, None, serde_json::Map::new());
        self.publish(&emitter, event, who).await;
    }
}
