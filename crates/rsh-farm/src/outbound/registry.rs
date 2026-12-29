//! Who a twin's traffic is named for.
//!
//! The twin manager says which sessions hold which twin, and the addresses (or gateway name)
//! the fake internet sees it under; the session pipeline says who each session is. A twin's
//! traffic is named for a session only when exactly one open session holds it, for an actor
//! when several of one actor on one decoy do, and for the last session, marked as such, when
//! none does. Anything else is marked as unattributed: nothing is guessed.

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

    fn actor(&self) -> Option<&str> {
        self.identity.as_ref().and_then(|i| i.actor.as_deref())
    }

    /// Two sessions are the same traffic's owner when they share decoy and actor. A session
    /// without an actor key is nobody else.
    fn owner(&self) -> (&str, &str) {
        (&self.decoy_id, self.actor().unwrap_or(&self.id))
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
    /// The address belongs to twins of different actors or decoys.
    Ambiguous,
    /// No twin is known under that address.
    Unknown,
}

impl Naming {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Naming::Session => "session",
            Naming::Actor => "actor",
            Naming::AfterSession => "after_session",
            Naming::Ambiguous => "ambiguous",
            Naming::Unknown => "unknown",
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
    pub(crate) fn unknown() -> Self {
        Self::unnamed(Naming::Unknown, None)
    }

    fn unnamed(naming: Naming, twin_id: Option<String>) -> Self {
        Self {
            naming,
            twin_id,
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
    addresses: Vec<IpAddr>,
    gateway: String,
}

/// The sessions and twins of the node.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    open: HashMap<String, Arc<Session>>,
    closed: HashMap<String, Arc<Session>>,
    closed_order: VecDeque<String>,
    twins: HashMap<String, Twin>,
    by_address: HashMap<IpAddr, Vec<String>>,
    by_gateway: HashMap<String, String>,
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
        while self.closed_order.len() > CLOSED_KEPT {
            if let Some(old) = self.closed_order.pop_front() {
                self.closed.remove(&old);
            }
        }
    }

    pub(crate) fn is_open(&self, session_id: &str) -> bool {
        self.open.contains_key(session_id)
    }

    /// Session `session_id` of `decoy_id` holds twin `twin_id`, seen under `addresses` or the
    /// gateway name `gateway`. `false` when the node already remembers too many twins.
    pub(crate) fn attach(
        &mut self,
        twin_id: &str,
        decoy_id: &str,
        session_id: &str,
        addresses: &[IpAddr],
        gateway: &str,
    ) -> bool {
        if !self.twins.contains_key(twin_id) && self.twins.len() >= MAX_TWINS {
            return false;
        }
        let holder = self.open.get(session_id).cloned().unwrap_or_else(|| {
            Arc::new(Session {
                id: session_id.to_owned(),
                decoy_id: decoy_id.to_owned(),
                identity: None,
                kept: Kept::default(),
            })
        });
        let twin = self
            .twins
            .entry(twin_id.to_owned())
            .or_insert_with(|| Twin {
                holders: Vec::new(),
                last: holder.clone(),
                addresses: Vec::new(),
                gateway: String::new(),
            });
        twin.holders.retain(|h| h.id != holder.id);
        if twin.holders.len() < MAX_HOLDERS {
            twin.holders.push(holder.clone());
        }
        twin.last = holder;
        if !gateway.is_empty() {
            twin.gateway = gateway.to_owned();
            self.by_gateway
                .insert(gateway.to_owned(), twin_id.to_owned());
        }
        for ip in addresses {
            let ip = ip.to_canonical();
            if !twin.addresses.contains(&ip) {
                twin.addresses.push(ip);
            }
            let ids = self.by_address.entry(ip).or_default();
            if !ids.iter().any(|i| i == twin_id) {
                ids.push(twin_id.to_owned());
            }
        }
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

    /// The twin is gone: its addresses may be another twin's from now on.
    pub(crate) fn destroyed(&mut self, twin_id: &str) {
        let Some(t) = self.twins.remove(twin_id) else {
            return;
        };
        for ip in &t.addresses {
            if let Some(ids) = self.by_address.get_mut(ip) {
                ids.retain(|i| i != twin_id);
                if ids.is_empty() {
                    self.by_address.remove(ip);
                }
            }
        }
        if self
            .by_gateway
            .get(&t.gateway)
            .is_some_and(|i| i == twin_id)
        {
            self.by_gateway.remove(&t.gateway);
        }
    }

    /// Whom traffic from `ip` is named for. `gateway` is the name the relaying gateway gave
    /// (only it is looked at then: the addresses inside twins repeat). `tag` is the session
    /// the fake internet's directory named when the connection was accepted.
    pub(crate) fn resolve(
        &self,
        ip: IpAddr,
        gateway: Option<&str>,
        tag: Option<&SessionTag>,
    ) -> Who {
        let ids: Vec<&String> = match gateway {
            Some(g) => self.by_gateway.get(g).into_iter().collect(),
            None => self
                .by_address
                .get(&ip.to_canonical())
                .map(|v| v.iter().collect())
                .unwrap_or_default(),
        };
        self.name(&ids, tag)
    }

    /// Whom the traffic of the twins `session_id` holds or held is named for, for an object
    /// the fake internet hands over with the session tag only.
    pub(crate) fn resolve_tagged(&self, ip: IpAddr, tag: Option<&SessionTag>) -> Who {
        let Some(t) = tag else {
            return self.resolve(ip, None, None);
        };
        let ids: Vec<&String> = self
            .twins
            .iter()
            .filter(|(_, tw)| {
                tw.holders.iter().any(|h| h.id == t.session_id) || tw.last.id == t.session_id
            })
            .map(|(id, _)| id)
            .collect();
        if ids.is_empty() {
            return self.by_tag(Some(t));
        }
        self.name(&ids, tag)
    }

    fn name(&self, ids: &[&String], tag: Option<&SessionTag>) -> Who {
        let twins: Vec<(&String, &Twin)> = ids
            .iter()
            .filter_map(|id| self.twins.get_key_value(*id))
            .collect();
        let Some(&(first_id, first)) = twins.first() else {
            return self.by_tag(tag);
        };
        // A connection the directory named for an owner none of these twins has had was
        // opened by a twin that is gone, whose address one of these now has.
        if let Some(then) = tag.and_then(|t| {
            self.open
                .get(&t.session_id)
                .or_else(|| self.closed.get(&t.session_id))
        }) && twins.iter().all(|(_, t)| {
            t.last.owner() != then.owner() && t.holders.iter().all(|h| h.owner() != then.owner())
        }) {
            return self.by_tag(tag);
        }
        let twin_id = (twins.len() == 1).then(|| first_id.clone());
        let holds = |s: &Arc<Session>| s.identity.is_none() || self.is_open(&s.id);
        let mut open: Vec<&Arc<Session>> = Vec::new();
        for (_, t) in &twins {
            for h in t.holders.iter().filter(|h| holds(h)) {
                if !open.iter().any(|o| o.id == h.id) {
                    open.push(h);
                }
            }
        }
        // Everyone the traffic could come from: a twin nobody holds now is still its last
        // session's.
        let owner = first.last.owner();
        if twins.iter().any(|(_, t)| t.last.owner() != owner)
            || open.iter().any(|s| s.owner() != owner)
        {
            return Who::unnamed(Naming::Ambiguous, twin_id);
        }
        let peer = |s: &Arc<Session>| s.identity.as_ref().map(|i| i.conn.peer.ip().to_canonical());
        let (naming, session, sessions, peers) = match open.as_slice() {
            [] => {
                // The last holder of the twins: they are one owner's.
                let last = twins
                    .iter()
                    .map(|(_, t)| &t.last)
                    .max_by(|a, b| a.id.cmp(&b.id))
                    .unwrap_or(&first.last);
                (
                    Naming::AfterSession,
                    Some(last.clone()),
                    Vec::new(),
                    peer(last).into_iter().collect(),
                )
            }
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
            twin_id,
            session,
            sessions,
            peers,
        }
    }

    /// A connection the directory named for a session whose twin is no longer known here: it
    /// was accepted while that session held the address.
    fn by_tag(&self, tag: Option<&SessionTag>) -> Who {
        let Some(tag) = tag else {
            return Who::unknown();
        };
        let open = self.open.get(&tag.session_id);
        let (naming, session) = match open.or_else(|| self.closed.get(&tag.session_id)) {
            Some(s) if open.is_some() => (Naming::Session, s.clone()),
            Some(s) => (Naming::AfterSession, s.clone()),
            None => (
                Naming::AfterSession,
                Arc::new(Session {
                    id: tag.session_id.clone(),
                    decoy_id: tag.decoy_id.clone(),
                    identity: None,
                    kept: Kept::default(),
                }),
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
            twin_id: None,
            session: Some(session),
            sessions: Vec::new(),
            peers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    fn anonymous(id: &str, decoy: &str) -> Arc<Session> {
        Arc::new(Session {
            id: id.into(),
            decoy_id: decoy.into(),
            identity: None,
            kept: Kept::default(),
        })
    }

    fn tag(session: &str) -> SessionTag {
        SessionTag {
            decoy_id: "d1".into(),
            session_id: session.into(),
        }
    }

    #[test]
    fn an_unknown_address_names_nobody() {
        let r = Registry::default();
        let w = r.resolve(ip("192.0.2.1"), None, None);
        assert_eq!(w.naming, Naming::Unknown);
        assert!(w.session.is_none() && w.twin_id.is_none());
    }

    #[test]
    fn one_holder_is_named_and_a_second_owner_makes_it_ambiguous() {
        let mut r = Registry::default();
        r.open(anonymous("s1", "d1"));
        r.open(anonymous("s2", "d2"));
        assert!(r.attach("t1", "d1", "s1", &[ip("10.0.0.2")], "g1"));
        let w = r.resolve(ip("10.0.0.2"), None, None);
        assert_eq!(w.naming, Naming::Session);
        assert_eq!(w.session.as_ref().map(|s| s.id.as_str()), Some("s1"));
        assert_eq!(w.twin_id.as_deref(), Some("t1"));
        // The same inside address for another twin of another decoy: nobody.
        assert!(r.attach("t2", "d2", "s2", &[ip("10.0.0.2")], "g2"));
        let w = r.resolve(ip("10.0.0.2"), None, None);
        assert_eq!(w.naming, Naming::Ambiguous);
        assert!(w.session.is_none());
        // Its gateway's name still tells which.
        let w = r.resolve(ip("10.0.0.2"), Some("g2"), None);
        assert_eq!(w.session.as_ref().map(|s| s.id.as_str()), Some("s2"));
        // A gateway nobody knows names nobody, whatever the address.
        let w = r.resolve(ip("10.0.0.2"), Some("g9"), None);
        assert_eq!(w.naming, Naming::Unknown);
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_same_address() {
        let mut r = Registry::default();
        r.open(anonymous("s1", "d1"));
        r.attach("t1", "d1", "s1", &[ip("10.0.0.2")], "g1");
        let w = r.resolve(ip("::ffff:10.0.0.2"), None, None);
        assert_eq!(w.naming, Naming::Session);
    }

    #[test]
    fn a_twin_without_a_holder_is_its_last_sessions_until_it_is_destroyed() {
        let mut r = Registry::default();
        r.open(anonymous("s1", "d1"));
        r.attach("t1", "d1", "s1", &[ip("10.0.0.2")], "g1");
        r.detach("t1", "s1");
        r.close("s1");
        let w = r.resolve(ip("10.0.0.2"), None, None);
        assert_eq!(w.naming, Naming::AfterSession);
        assert_eq!(w.session.as_ref().map(|s| s.id.as_str()), Some("s1"));
        r.destroyed("t1");
        assert_eq!(
            r.resolve(ip("10.0.0.2"), None, None).naming,
            Naming::Unknown
        );
        // A connection accepted while the session held the address keeps its name.
        let w = r.resolve(ip("10.0.0.2"), None, Some(&tag("s1")));
        assert_eq!(w.naming, Naming::AfterSession);
    }

    #[test]
    fn the_last_session_is_the_one_that_held_the_twin_last() {
        let mut r = Registry::default();
        r.open(anonymous("s1", "d1"));
        r.open(anonymous("s2", "d1"));
        r.attach("t1", "d1", "s1", &[ip("10.0.0.2")], "g1");
        r.attach("t1", "d1", "s2", &[ip("10.0.0.2")], "g1");
        // The one that came later leaves first.
        r.detach("t1", "s2");
        r.detach("t1", "s1");
        let w = r.resolve(ip("10.0.0.2"), None, None);
        assert_eq!(w.naming, Naming::AfterSession);
        assert_eq!(w.session.as_ref().map(|s| s.id.as_str()), Some("s1"));
    }

    #[test]
    fn a_gone_twins_connection_is_not_named_for_who_has_its_address_now() {
        let mut r = Registry::default();
        r.open(anonymous("s1", "d1"));
        r.attach("t1", "d1", "s1", &[ip("10.0.0.2")], "g1");
        r.detach("t1", "s1");
        r.close("s1");
        r.destroyed("t1");
        r.open(anonymous("s2", "d1"));
        r.attach("t2", "d1", "s2", &[ip("10.0.0.2")], "g2");
        let w = r.resolve(ip("10.0.0.2"), None, Some(&tag("s1")));
        assert_eq!(w.naming, Naming::AfterSession);
        assert_eq!(w.session.as_ref().map(|s| s.id.as_str()), Some("s1"));
        assert!(w.twin_id.is_none());
        // What the new twin opens is its own.
        let w = r.resolve(ip("10.0.0.2"), None, Some(&tag("s2")));
        assert_eq!(w.session.as_ref().map(|s| s.id.as_str()), Some("s2"));
    }

    #[test]
    fn closed_sessions_are_bounded() {
        let mut r = Registry::default();
        for i in 0..CLOSED_KEPT + 50 {
            r.open(anonymous(&format!("s{i}"), "d1"));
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
