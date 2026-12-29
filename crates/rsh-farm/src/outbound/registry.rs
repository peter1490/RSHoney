//! Who a twin's traffic is named for.
//!
//! The twin manager says which sessions hold which twin; the session pipeline says who each
//! session is. What names a piece of traffic is the tag its connection was given when the fake
//! internet accepted it, which says which twin had the address then: never the address,
//! which the next twin has too. A twin's traffic is named for a session only when exactly one
//! open session holds it, for an actor when several do (a twin is shared by one actor's
//! sessions on one decoy), and for the last session, marked as such, when none does. A
//! connection without a tag is unattributed: nothing is guessed.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rsh_base::ConnInfo;
use rsh_fakenet::SessionTag;
use rsh_recorder::SessionHandle;

use crate::events::DecoyStamp;
use crate::shared::auth::HoneyAuth;

/// Closed sessions whose facts are kept for traffic that arrives after them.
const CLOSED_KEPT: usize = 1_024;
/// Sessions one twin remembers as holding it.
const MAX_HOLDERS: usize = 64;
/// Twins remembered at once.
const MAX_TWINS: usize = 4_096;

/// What the pipeline knows of a session.
pub struct SessionIdentity {
    /// The decoy stamp of its events.
    pub stamp: DecoyStamp,
    /// The client's connection to the decoy.
    pub conn: ConnInfo,
    /// The actor key, when the node has one.
    pub actor: Option<String>,
    /// The session's recording.
    pub recorder: SessionHandle,
    /// The passwords no event may carry.
    pub auth: Arc<HoneyAuth>,
}

impl std::fmt::Debug for SessionIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionIdentity")
            .field("decoy", &self.stamp.decoy_id)
            .field("session", &self.conn.session_id)
            .finish_non_exhaustive()
    }
}

/// A session that holds, or held, a twin.
#[derive(Debug)]
pub(crate) struct Session {
    pub(crate) id: String,
    pub(crate) decoy_id: String,
    /// Absent for a session the pipeline did not register.
    pub(crate) identity: Option<SessionIdentity>,
    /// Objects and bytes of twin traffic kept in the session's recording.
    pub(crate) kept: Kept,
}

/// What is kept in one recording.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    objects: AtomicU32,
    bytes: AtomicU64,
}

impl Kept {
    /// Counts `bytes` more, unless that passes a limit.
    pub(crate) fn take(&self, bytes: u64, max_objects: u32, max_bytes: u64) -> bool {
        // Only the record's worker writes these: a read and a write cannot interleave.
        let objects = self.objects.load(Ordering::Relaxed);
        let total = self.bytes.load(Ordering::Relaxed).saturating_add(bytes);
        if objects >= max_objects || total > max_bytes {
            return false;
        }
        self.objects
            .store(objects.saturating_add(1), Ordering::Relaxed);
        self.bytes.store(total, Ordering::Relaxed);
        true
    }
}

impl Session {
    /// A session the pipeline registered.
    pub(crate) fn new(identity: SessionIdentity) -> Self {
        Self {
            id: identity.conn.session_id.clone(),
            decoy_id: identity.stamp.decoy_id.clone(),
            identity: Some(identity),
            kept: Kept::default(),
        }
    }

    /// A session known by its tag alone.
    fn anonymous(decoy_id: &str, session_id: &str) -> Arc<Self> {
        Arc::new(Self {
            id: session_id.to_owned(),
            decoy_id: decoy_id.to_owned(),
            identity: None,
            kept: Kept::default(),
        })
    }
}

/// How a piece of traffic is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Naming {
    /// One open session held the twin.
    Session,
    /// Several open sessions of one actor on one decoy held it.
    Actor,
    /// No open session held it: the last one is named as the last one.
    AfterSession,
    /// The connection had no tag: nobody is named.
    Unattributed,
}

impl Naming {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Naming::Session => "session",
            Naming::Actor => "actor",
            Naming::AfterSession => "after_session",
            Naming::Unattributed => "unattributed",
        }
    }
}

/// Whom one piece of traffic is named for, as it was when the traffic was seen.
#[derive(Clone, Debug)]
pub(crate) struct Who {
    pub(crate) naming: Naming,
    pub(crate) twin_id: Option<String>,
    /// The session (`Session`), the latest of the open ones (`Actor`) or the last one
    /// (`AfterSession`).
    pub(crate) session: Option<Arc<Session>>,
    /// The open sessions, when more than one held the twin.
    pub(crate) sessions: Vec<String>,
    /// The client addresses of those sessions.
    pub(crate) peers: Vec<IpAddr>,
}

impl Who {
    pub(crate) fn unattributed() -> Self {
        Self {
            naming: Naming::Unattributed,
            twin_id: None,
            session: None,
            sessions: Vec::new(),
            peers: Vec::new(),
        }
    }

    /// What the pipeline knows of the named session.
    pub(crate) fn identity(&self) -> Option<&SessionIdentity> {
        self.session.as_ref().and_then(|s| s.identity.as_ref())
    }

    /// What tells two pieces of traffic of one twin apart in a window.
    pub(crate) fn key(&self) -> String {
        let session = self.session.as_ref().map_or("", |s| s.id.as_str());
        format!("{}|{session}", self.naming.as_str())
    }
}

/// A twin and the sessions that hold it.
#[derive(Debug)]
struct Twin {
    holders: Vec<Arc<Session>>,
    last: Arc<Session>,
}

/// The sessions and twins of the node.
#[derive(Debug)]
pub(crate) struct Registry {
    open: HashMap<String, Arc<Session>>,
    closed: HashMap<String, Arc<Session>>,
    closed_order: VecDeque<String>,
    twins: HashMap<String, Twin>,
    /// Closed sessions remembered at most.
    closed_kept: usize,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            open: HashMap::new(),
            closed: HashMap::new(),
            closed_order: VecDeque::new(),
            twins: HashMap::new(),
            closed_kept: CLOSED_KEPT,
        }
    }
}

impl Registry {
    pub(crate) fn open(&mut self, session: Arc<Session>) {
        self.closed.remove(&session.id);
        self.open.insert(session.id.clone(), session);
    }

    pub(crate) fn close(&mut self, session_id: &str) {
        let Some(s) = self.open.remove(session_id) else {
            return;
        };
        if self.closed.insert(session_id.to_owned(), s).is_none() {
            self.closed_order.push_back(session_id.to_owned());
        }
        while self.closed_order.len() > self.closed_kept {
            if let Some(old) = self.closed_order.pop_front() {
                self.closed.remove(&old);
            }
        }
    }

    pub(crate) fn is_open(&self, session_id: &str) -> bool {
        self.open.contains_key(session_id)
    }

    /// Session `session_id` of `decoy_id` holds twin `twin_id`. `false` when the node already
    /// remembers too many twins.
    pub(crate) fn attach(&mut self, twin_id: &str, decoy_id: &str, session_id: &str) -> bool {
        if !self.twins.contains_key(twin_id) && self.twins.len() >= MAX_TWINS {
            return false;
        }
        let holder = self
            .open
            .get(session_id)
            .cloned()
            .unwrap_or_else(|| Session::anonymous(decoy_id, session_id));
        let twin = self
            .twins
            .entry(twin_id.to_owned())
            .or_insert_with(|| Twin {
                holders: Vec::new(),
                last: holder.clone(),
            });
        twin.holders.retain(|h| h.id != holder.id);
        if twin.holders.len() < MAX_HOLDERS {
            twin.holders.push(holder.clone());
        }
        twin.last = holder;
        true
    }

    /// Session `session_id` no longer holds twin `twin_id`; the twin stays known until it is
    /// destroyed.
    pub(crate) fn detach(&mut self, twin_id: &str, session_id: &str) {
        let Some(t) = self.twins.get_mut(twin_id) else {
            return;
        };
        let Some(at) = t.holders.iter().position(|h| h.id == session_id) else {
            return;
        };
        let left = t.holders.remove(at);
        // The last session is the one that held the twin last: the latest of those that stay,
        // else the one that leaves it with nobody.
        t.last = t.holders.last().cloned().unwrap_or(left);
    }

    /// The twin is gone.
    pub(crate) fn destroyed(&mut self, twin_id: &str) {
        self.twins.remove(twin_id);
    }

    /// Whom the traffic of a connection is named for: `tag` is what the fake internet's
    /// directory said when it accepted it. The address it came from says nothing.
    pub(crate) fn resolve(&self, tag: Option<&SessionTag>) -> Who {
        let Some(tag) = tag else {
            return Who::unattributed();
        };
        let Some((twin_id, twin)) =
            (tag.twin_id.as_deref()).and_then(|id| self.twins.get_key_value(id))
        else {
            return self.by_tag(tag);
        };
        let held =
            twin.last.id == tag.session_id || twin.holders.iter().any(|h| h.id == tag.session_id);
        if !held && !self.is_open(&tag.session_id) && !self.closed.contains_key(&tag.session_id) {
            return self.by_tag(tag);
        }
        let open: Vec<&Arc<Session>> = twin
            .holders
            .iter()
            .filter(|h| h.identity.is_none() || self.is_open(&h.id))
            .collect();
        let peer = |s: &Arc<Session>| s.identity.as_ref().map(|i| i.conn.peer.ip().to_canonical());
        let (naming, session, sessions, peers) = match open.as_slice() {
            [] => (
                Naming::AfterSession,
                Some(twin.last.clone()),
                Vec::new(),
                peer(&twin.last).into_iter().collect(),
            ),
            [one] => (
                Naming::Session,
                Some((*one).clone()),
                Vec::new(),
                peer(one).into_iter().collect(),
            ),
            several => {
                let mut peers: Vec<IpAddr> = Vec::new();
                for p in several.iter().filter_map(|s| peer(s)) {
                    if !peers.contains(&p) {
                        peers.push(p);
                    }
                }
                (
                    Naming::Actor,
                    several.last().map(|s| (*s).clone()),
                    several.iter().map(|s| s.id.clone()).collect(),
                    peers,
                )
            }
        };
        Who {
            naming,
            twin_id: Some(twin_id.clone()),
            session,
            sessions,
            peers,
        }
    }

    /// A connection of a twin that is no longer known here, or opened in a session since
    /// forgotten: what its own tag says, and nothing of who has the address now.
    fn by_tag(&self, tag: &SessionTag) -> Who {
        let open = self.open.get(&tag.session_id);
        let (naming, session) = match open.or_else(|| self.closed.get(&tag.session_id)) {
            Some(s) if open.is_some() => (Naming::Session, s.clone()),
            Some(s) => (Naming::AfterSession, s.clone()),
            None => (
                Naming::AfterSession,
                Session::anonymous(&tag.decoy_id, &tag.session_id),
            ),
        };
        let peers = session
            .identity
            .as_ref()
            .map(|i| i.conn.peer.ip().to_canonical())
            .into_iter()
            .collect();
        Who {
            naming,
            twin_id: tag.twin_id.clone(),
            session: Some(session),
            sessions: Vec::new(),
            peers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anonymous(id: &str) -> Arc<Session> {
        Session::anonymous("d1", id)
    }

    fn tag(session: &str, twin: &str) -> SessionTag {
        SessionTag {
            decoy_id: "d1".into(),
            session_id: session.into(),
            twin_id: Some(twin.into()),
        }
    }

    fn named(who: &Who) -> (Naming, Option<&str>, Option<&str>) {
        (
            who.naming,
            who.session.as_ref().map(|s| s.id.as_str()),
            who.twin_id.as_deref(),
        )
    }

    /// Twin `twin` held by the open session `session`.
    fn held(r: &mut Registry, twin: &str, session: &str) {
        r.open(anonymous(session));
        assert!(r.attach(twin, "d1", session));
    }

    /// The session ends and its twin is destroyed.
    fn gone(r: &mut Registry, twin: &str, session: &str) {
        r.detach(twin, session);
        r.close(session);
        r.destroyed(twin);
    }

    #[test]
    fn a_connection_without_a_tag_names_nobody_whoever_has_the_address() {
        let mut r = Registry::default();
        held(&mut r, "t1", "s1");
        let w = r.resolve(None);
        assert_eq!(named(&w), (Naming::Unattributed, None, None));
        assert!(w.peers.is_empty() && w.sessions.is_empty());
    }

    #[test]
    fn the_tags_twin_is_named_for_who_holds_it() {
        let mut r = Registry::default();
        held(&mut r, "t1", "s1");
        held(&mut r, "t2", "s9");
        let t1 = tag("s1", "t1");
        assert_eq!(
            named(&r.resolve(Some(&t1))),
            (Naming::Session, Some("s1"), Some("t1"))
        );
        held(&mut r, "t1", "s2");
        let w = r.resolve(Some(&t1));
        assert_eq!(named(&w), (Naming::Actor, Some("s2"), Some("t1")));
        assert_eq!(w.sessions, ["s1", "s2"]);
        // The one that came later leaves first: the earlier one held it last.
        r.detach("t1", "s2");
        r.detach("t1", "s1");
        assert_eq!(
            named(&r.resolve(Some(&t1))),
            (Naming::AfterSession, Some("s1"), Some("t1"))
        );
    }

    #[test]
    fn a_tag_stays_its_own_after_its_session_was_forgotten() {
        let mut r = Registry {
            closed_kept: 2,
            ..Registry::default()
        };
        held(&mut r, "t1", "x");
        gone(&mut r, "t1", "x");
        for other in ["a", "b", "c"] {
            r.open(anonymous(other));
            r.close(other);
        }
        assert_eq!(r.closed.len(), 2);
        assert!(!r.closed.contains_key("x"));
        held(&mut r, "t2", "y");
        assert_eq!(
            named(&r.resolve(Some(&tag("x", "t1")))),
            (Naming::AfterSession, Some("x"), Some("t1"))
        );
        // Still known, its twin held by a later session: a forgotten tag is its own too.
        held(&mut r, "t3", "old");
        r.detach("t3", "old");
        held(&mut r, "t3", "new");
        r.close("old");
        for other in ["d", "e"] {
            r.open(anonymous(other));
            r.close(other);
        }
        assert_eq!(
            named(&r.resolve(Some(&tag("old", "t3")))),
            (Naming::AfterSession, Some("old"), Some("t3"))
        );
    }

    #[test]
    fn an_actors_second_twin_is_not_given_the_firsts_late_traffic() {
        let mut r = Registry::default();
        held(&mut r, "t1", "x1");
        gone(&mut r, "t1", "x1");
        held(&mut r, "t2", "x2");
        assert_eq!(
            named(&r.resolve(Some(&tag("x1", "t1")))),
            (Naming::AfterSession, Some("x1"), Some("t1"))
        );
        assert_eq!(
            named(&r.resolve(Some(&tag("x2", "t2")))),
            (Naming::Session, Some("x2"), Some("t2"))
        );
    }

    #[test]
    fn closed_sessions_are_bounded() {
        let mut r = Registry::default();
        for i in 0..CLOSED_KEPT + 50 {
            r.open(anonymous(&format!("s{i}")));
            r.close(&format!("s{i}"));
        }
        assert_eq!(r.closed.len(), CLOSED_KEPT);
        assert!(r.open.is_empty());
    }

    #[test]
    fn what_is_kept_in_one_recording_is_bounded() {
        let k = Kept::default();
        assert!(k.take(10, 2, 100));
        assert!(!k.take(91, 2, 100));
        assert!(k.take(90, 2, 100));
        assert!(!k.take(0, 2, 100));
        assert!(!Kept::default().take(u64::MAX, 2, 100));
    }
}
