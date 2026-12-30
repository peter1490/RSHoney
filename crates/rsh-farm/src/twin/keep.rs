//! One twin for each actor of a decoy, held by the manager ([`TwinManager::share_for`]).
//!
//! The connections of an actor share it, at the same time or one after the other, and it is
//! kept for a while after the last one, so that a file copied in by one connection is there for
//! the next, and what was started there goes on running. The pool's own limits hold: a twin the
//! pool takes back is not given again, the decoy's longest session ends it, it counts against
//! the decoy's and the pool's sizes while it is kept, and a kept twin without a connection is
//! given up when another actor finds no place.
//!
//! The twin's traffic is the latest connection's that holds it, and stays that one's while none
//! does.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_twin::{DestroyReason, Requester, SessionFacts, TwinKind, TwinLease};
use tokio::sync::watch;
use tokio::task::AbortHandle;

use super::{DecoyTwin, Refusal, TwinManager, TwinSlot};

/// Decoy id and actor key.
type Key = (String, String);
/// What the acquisition gave, once it has.
type Got = Option<Result<Arc<TwinSlot>, Refusal>>;

/// The twins held for actors.
#[derive(Default)]
pub(super) struct Keeper {
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    by_actor: HashMap<Key, Entry>,
    /// Numbers entries, members and the order in which twins were left.
    last: u64,
}

impl Held {
    fn next(&mut self) -> u64 {
        self.last = self.last.wrapping_add(1);
        self.last
    }
}

struct Entry {
    id: u64,
    pool: String,
    kind: TwinKind,
    got: watch::Receiver<Got>,
    /// The connections that hold it, the latest last.
    members: Vec<Member>,
    /// A connection was served by the twin: only such a twin is kept without one.
    shown: bool,
    keep: Duration,
    /// While no connection holds it.
    idle: Option<Idle>,
}

struct Member {
    id: u64,
    session: String,
    /// It could not use the twin.
    failed: bool,
}

/// A twin without a connection: since when, and what releases it.
struct Idle {
    since: u64,
    timer: AbortHandle,
}

impl Drop for Idle {
    fn drop(&mut self) {
        self.timer.abort();
    }
}

impl Entry {
    fn slot(&self) -> Option<Arc<TwinSlot>> {
        match self.got.borrow().as_ref() {
            Some(Ok(slot)) => Some(slot.clone()),
            _ => None,
        }
    }

    /// The latest connection that can use the twin, else the latest one.
    fn latest(&self) -> Option<&Member> {
        self.members
            .iter()
            .rev()
            .find(|m| !m.failed)
            .or_else(|| self.members.last())
    }

    /// Says who holds the twin now.
    fn holders_changed(&self) {
        if let Some(slot) = self.slot() {
            let sessions: Vec<&str> = self.members.iter().map(|m| m.session.as_str()).collect();
            slot.held_by(&sessions, self.latest().map(|m| m.session.as_str()));
        }
    }
}

/// Why an acquisition found no place.
pub(super) enum Shortage {
    /// The decoy has its twins.
    Decoy(String),
    /// The desired pool is at its size.
    Pool(String),
    /// The node's pool has no twin of the kind to give.
    Kind(TwinKind),
}

/// A connection's place among those that hold a kept twin.
struct Membership {
    manager: Arc<TwinManager>,
    key: Key,
    entry: u64,
    member: u64,
}

impl Membership {
    fn entry(&self, f: impl FnOnce(&mut Entry, u64)) {
        let mut held = self.manager.keeper.held.lock();
        if let Some(entry) = held.by_actor.get_mut(&self.key)
            && entry.id == self.entry
        {
            f(entry, self.member);
        }
    }
}

impl Drop for Membership {
    fn drop(&mut self) {
        self.manager.leave(&self.key, self.entry, self.member);
    }
}

/// A connection's hold of a twin. Dropping it gives it up: the twin is released, or kept for
/// the actor's next connection.
pub struct TwinShare {
    slot: Arc<TwinSlot>,
    /// Absent: the twin is the connection's alone.
    membership: Option<Membership>,
}

impl std::fmt::Debug for TwinShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwinShare")
            .field("slot", &self.slot)
            .field("kept", &self.membership.is_some())
            .finish()
    }
}

impl TwinShare {
    /// The lease of the twin.
    pub fn lease(&self) -> &TwinLease {
        &self.slot.lease
    }

    /// The connection was served by the twin: the actor has met it, and it is worth keeping.
    pub fn shown(&self) {
        if let Some(membership) = &self.membership {
            membership.entry(|entry, _| entry.shown = true);
        }
    }

    /// The connection could not use the twin.
    pub fn failed(&self) {
        if let Some(membership) = &self.membership {
            membership.entry(|entry, id| {
                if let Some(member) = entry.members.iter_mut().find(|m| m.id == id) {
                    member.failed = true;
                }
                entry.holders_changed();
            });
        }
    }
}

impl TwinManager {
    /// The twin of a connection of `actor`: the one the actor holds on the decoy, or a new one,
    /// which is then kept for `keep` after its last connection. Connections that come together
    /// wait for one acquisition. Without an actor key the twin is the connection's alone, as
    /// with [`Self::acquire_for`].
    pub async fn share_for(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        actor: Option<&str>,
        facts: &SessionFacts,
        requester: &Requester,
        keep: Duration,
    ) -> Result<TwinShare, Refusal> {
        let Some(actor) = actor.filter(|a| !a.is_empty()) else {
            let slot = self.acquire_for(dt, facts, requester).await?;
            return Ok(TwinShare {
                slot: Arc::new(slot),
                membership: None,
            });
        };
        self.may_serve(dt)?;
        if self.session_killed(&facts.session_id) {
            return Err(Refusal::Killed);
        }
        let key = (dt.decoy_id.clone(), actor.to_owned());
        let (membership, mut got) = self.join(key, dt, facts, requester, keep);
        let got = got
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|g| g.clone());
        let slot = got.unwrap_or_else(|| Err(Refusal::Pool("twin acquisition failed".into())))?;
        membership.entry(|entry, _| entry.holders_changed());
        Ok(TwinShare {
            slot,
            membership: Some(membership),
        })
    }

    /// Whether `actor` has met a twin of `decoy`, or is about to in another connection than
    /// `session`: what a connection that got none asks before it falls back.
    pub fn actor_has_twin(&self, decoy: &str, actor: &str, session: &str) -> bool {
        if self
            .qualified_actor(decoy, actor)
            .is_some_and(|q| q.had_twin)
        {
            return true;
        }
        let held = self.keeper.held.lock();
        held.by_actor
            .get(&(decoy.to_owned(), actor.to_owned()))
            .is_some_and(|e| e.shown || e.members.iter().any(|m| !m.failed && m.session != session))
    }

    /// Takes a place in the entry of `key`, starting its acquisition when there is none.
    fn join(
        self: &Arc<Self>,
        key: Key,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: &Requester,
        keep: Duration,
    ) -> (Membership, watch::Receiver<Got>) {
        let mut held = self.keeper.held.lock();
        // A twin the pool took back, or one of another pool than the decoy's now, is not given.
        let stale = held.by_actor.get(&key).is_some_and(|e| {
            e.pool != dt.pool || e.kind != dt.kind || e.slot().is_some_and(|s| s.lease.is_revoked())
        });
        let stale = if stale {
            held.by_actor.remove(&key)
        } else {
            None
        };
        let member = held.next();
        let fresh = held.next();
        let entry = held.by_actor.entry(key.clone()).or_insert_with(|| {
            let (done, got) = watch::channel(None);
            self.acquire_kept(key.clone(), fresh, dt, facts, requester, done);
            Entry {
                id: fresh,
                pool: dt.pool.clone(),
                kind: dt.kind.clone(),
                got,
                members: Vec::new(),
                shown: false,
                keep,
                idle: None,
            }
        });
        entry.idle = None;
        entry.members.push(Member {
            id: member,
            session: facts.session_id.clone(),
            failed: false,
        });
        let (id, got) = (entry.id, entry.got.clone());
        drop(held);
        drop(stale);
        let membership = Membership {
            manager: self.clone(),
            key,
            entry: id,
            member,
        };
        (membership, got)
    }

    /// Acquires the twin of entry `id` in a task of its own: the connections that asked may
    /// leave meanwhile.
    fn acquire_kept(
        self: &Arc<Self>,
        key: Key,
        id: u64,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: &Requester,
        done: watch::Sender<Got>,
    ) {
        let manager = self.clone();
        let (dt, facts, requester) = (dt.clone(), facts.clone(), requester.clone());
        // The lease is the twin's, not the first connection's: ending that one leaves the
        // others theirs.
        let mut random = [0u8; 8];
        self.env.fill_random(&mut random);
        let pinned = format!("kept-{:016x}", u64::from_le_bytes(random));
        tokio::spawn(async move {
            let got = manager
                .acquire_inner(&dt, &facts, Some(&requester), Some(&pinned))
                .await
                .map(Arc::new);
            manager.acquired(&key, id, dt.max_session, got, &done);
        });
    }

    fn acquired(
        self: &Arc<Self>,
        key: &Key,
        id: u64,
        max_session: Duration,
        got: Result<Arc<TwinSlot>, Refusal>,
        done: &watch::Sender<Got>,
    ) {
        let mut held = self.keeper.held.lock();
        let Some(entry) = held.by_actor.get(key).filter(|e| e.id == id) else {
            // Given up meanwhile: a switch, or the policy.
            done.send_replace(Some(Err(Refusal::Killed)));
            return;
        };
        let nobody = entry.members.is_empty();
        match &got {
            Ok(slot) if !nobody => {
                self.watch_kept(key.clone(), id, slot, max_session);
                done.send_replace(Some(got));
                entry.holders_changed();
            }
            // Refused, or nobody waited for it.
            _ => {
                done.send_replace(Some(got));
                let gone = held.by_actor.remove(key);
                drop(held);
                drop(gone);
            }
        }
    }

    /// Releases the entry when the pool takes its twin back, and ends the twin at the decoy's
    /// longest session.
    fn watch_kept(
        self: &Arc<Self>,
        key: Key,
        id: u64,
        slot: &Arc<TwinSlot>,
        max_session: Duration,
    ) {
        let manager = self.clone();
        let revoked = slot.lease.revoked();
        let pinned = slot.session.clone();
        let twin = slot.lease.twin_id().to_string();
        tokio::spawn(async move {
            tokio::select! {
                () = revoked.cancelled() => {}
                () = tokio::time::sleep(max_session) => {
                    manager.causes.note(&twin, "time limit");
                    manager.pool.end_session(&pinned, DestroyReason::SessionTimeLimit).await;
                }
            }
            manager.release_if(&key, |e| e.id == id);
        });
    }

    fn release_if(&self, key: &Key, when: impl FnOnce(&Entry) -> bool) {
        let gone = {
            let mut held = self.keeper.held.lock();
            if held.by_actor.get(key).is_some_and(when) {
                held.by_actor.remove(key)
            } else {
                None
            }
        };
        drop(gone);
    }

    /// A connection gives its place up.
    fn leave(self: &Arc<Self>, key: &Key, id: u64, member: u64) {
        let mut held = self.keeper.held.lock();
        let since = held.next();
        let Some(entry) = held.by_actor.get_mut(key).filter(|e| e.id == id) else {
            return;
        };
        entry.members.retain(|m| m.id != member);
        entry.holders_changed();
        if !entry.members.is_empty() {
            return;
        }
        // The acquisition still runs: what it gives is released unless somebody came back.
        let Some(slot) = entry.slot() else {
            return;
        };
        let runtime = tokio::runtime::Handle::try_current();
        let keep = entry.keep;
        match runtime {
            Ok(runtime) if entry.shown && !keep.is_zero() && !slot.lease.is_revoked() => {
                let (manager, key) = (self.clone(), key.clone());
                let timer = runtime.spawn(async move {
                    tokio::time::sleep(keep).await;
                    manager.release_if(&key, |e| {
                        e.id == id && e.idle.as_ref().is_some_and(|i| i.since == since)
                    });
                });
                entry.idle = Some(Idle {
                    since,
                    timer: timer.abort_handle(),
                });
            }
            _ => {
                let gone = held.by_actor.remove(key);
                drop(held);
                drop(gone);
            }
        }
    }

    /// Ends the twin of an entry that was taken out, though connections may still hold it.
    fn destroy(&self, entry: Entry) {
        let Some(slot) = entry.slot() else {
            return;
        };
        let pool = self.pool.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                pool.end_session(&slot.session, DestroyReason::Revoked)
                    .await;
                drop(slot);
            });
        }
    }

    /// A kill switch stopped `session`: its twin goes when no other connection holds it.
    pub(super) fn kill_kept(&self, session: &str) {
        let mut gone = Vec::new();
        {
            let mut held = self.keeper.held.lock();
            let keys: Vec<Key> = held
                .by_actor
                .iter_mut()
                .filter_map(|(key, entry)| {
                    let had = entry.members.iter().any(|m| m.session == session);
                    entry.members.retain(|m| m.session != session);
                    let last = entry.members.is_empty()
                        && (had || entry.slot().is_some_and(|s| s.tagged() == session));
                    if had {
                        entry.holders_changed();
                    }
                    last.then(|| key.clone())
                })
                .collect();
            gone.extend(keys.iter().filter_map(|k| held.by_actor.remove(k)));
        }
        for entry in gone {
            self.destroy(entry);
        }
    }

    /// The decoys with a kept twin.
    pub fn kept_decoys(&self) -> Vec<String> {
        let held = self.keeper.held.lock();
        let mut decoys: Vec<String> = held.by_actor.keys().map(|(d, _)| d.clone()).collect();
        decoys.sort_unstable();
        decoys.dedup();
        decoys
    }

    /// Ends the kept twins of the decoys and pools `gone` says, for `cause`: a switch, or
    /// the desired state.
    pub(crate) fn end_kept(&self, cause: &'static str, gone: impl Fn(&str, &str) -> bool) {
        let entries: Vec<Entry> = {
            let mut held = self.keeper.held.lock();
            let keys: Vec<Key> = held
                .by_actor
                .iter()
                .filter(|((decoy, _), entry)| gone(decoy, &entry.pool))
                .map(|(key, _)| key.clone())
                .collect();
            keys.iter()
                .filter_map(|k| held.by_actor.remove(k))
                .collect()
        };
        for entry in entries {
            if let Some(slot) = entry.slot() {
                self.causes.note(&slot.lease.twin_id().to_string(), cause);
            }
            self.destroy(entry);
        }
    }

    /// Lets go of every kept twin: the node stops, and the pool destroys them.
    pub(super) fn forget_kept(&self) {
        let gone = std::mem::take(&mut self.keeper.held.lock().by_actor);
        drop(gone);
    }

    /// Gives up the kept twin without a connection that was left longest ago and frees the
    /// place `short` names, one of `actor` excepted. Whether one was.
    pub(super) async fn give_up_idle(&self, short: &Shortage, actor: Option<&str>) -> bool {
        // Whether the kind's own size is what binds, before the lock.
        let kind_full = match short {
            Shortage::Kind(kind) => self.pool.kind_size(kind).is_some_and(|size| {
                self.pool.metrics().kinds.get(kind).is_some_and(|m| {
                    [
                        m.preparing,
                        m.warm,
                        m.assigned,
                        m.paused,
                        m.destroying,
                        m.zombie,
                    ]
                    .into_iter()
                    .fold(0usize, usize::saturating_add)
                        >= size.max_twins
                })
            }),
            _ => false,
        };
        let entry = {
            let mut held = self.keeper.held.lock();
            let oldest = |fits: &dyn Fn(&Key, &Entry) -> bool| {
                held.by_actor
                    .iter()
                    .filter(|(k, e)| {
                        e.members.is_empty()
                            && e.idle.is_some()
                            && Some(k.1.as_str()) != actor
                            && fits(k, e)
                    })
                    .min_by_key(|(_, e)| e.idle.as_ref().map(|i| i.since))
                    .map(|(k, _)| k.clone())
            };
            let key = match short {
                Shortage::Decoy(decoy) => oldest(&|k, _| k.0 == *decoy),
                Shortage::Pool(pool) => oldest(&|_, e| e.pool == *pool),
                Shortage::Kind(kind) => oldest(&|_, e| e.kind == *kind)
                    // The node's total is what binds: any kept twin makes a place.
                    .or_else(|| (!kind_full).then(|| oldest(&|_, _| true)).flatten()),
            };
            key.and_then(|k| held.by_actor.remove(&k))
        };
        let Some(entry) = entry else {
            return false;
        };
        if let Some(slot) = entry.slot() {
            self.pool
                .end_session(&slot.session, DestroyReason::SessionEnded)
                .await;
        }
        drop(entry);
        if matches!(short, Shortage::Kind(_)) {
            self.pool.replenish().await;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use rsh_base::TestEnv;
    use rsh_fakenet::SessionDirectory;
    use rsh_recorder::MemorySink;
    use rsh_twin::{Condition, Decision, MemoryDriver, QualificationPolicy, Rule};

    use super::*;
    use crate::config::TwinsSection;
    use crate::twin::TwinGate;

    const KEEP: Duration = Duration::from_secs(60);

    /// A node whose pool has room for three twins.
    async fn node(driver: Arc<MemoryDriver>) -> Arc<TwinManager> {
        let cfg: TwinsSection = serde_json::from_value(serde_json::json!({
            "driver": { "kind": "memory", "targets": {} },
            "maintain_interval_ms": 20,
            "pool": {
                "kinds": [{
                    "spec": {
                        "kind": "ssh",
                        "services": [{ "name": "ssh", "port": 22 }],
                        "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative())
                            .unwrap_or_else(|e| panic!("{e}")),
                        "network": serde_json::to_value(rsh_twin::NetworkAttachment::default())
                            .unwrap_or_else(|e| panic!("{e}")),
                        "backend": { "driver": "docker", "image": "illustrative" },
                    },
                    "warm": 1, "max_twins": 3,
                    "session_time_limit_ms": 300_000, "session_idle_limit_ms": 300_000,
                }],
                "max_total_twins": 3, "probe_max_age_ms": 30_000, "probe_timeout_ms": 1_000,
                "allow_without_probes": true, "destroy_attempts": 1,
                "timeouts": { "ready_poll_ms": 10 },
            },
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        driver.set_service_target(
            "ssh",
            "127.0.0.1:9".parse().unwrap_or_else(|e| panic!("{e}")),
        );
        TwinManager::start(
            cfg,
            None,
            Arc::new(TestEnv::default()),
            TwinGate::new(),
            Arc::new(MemorySink::new()),
            Vec::new(),
            Some(driver),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"))
    }

    /// A [`node`], and a decoy that takes `decoy_cap` of its twins.
    async fn manager(decoy_cap: usize) -> (Arc<TwinManager>, DecoyTwin) {
        let twins = node(Arc::new(MemoryDriver::new())).await;
        let decoy = DecoyTwin {
            decoy_id: "d1".into(),
            pool: "ssh".into(),
            kind: TwinKind::new("ssh").unwrap_or_else(|e| panic!("{e}")),
            policy: QualificationPolicy {
                rules: vec![Rule {
                    name: "honey".into(),
                    effect: Decision::Grant,
                    when: Condition {
                        honey_credential_used: Some(true),
                        ..Condition::default()
                    },
                }],
            },
            max_concurrent: decoy_cap,
            max_session: Duration::from_secs(600),
            exposure: "lab".into(),
            egress: Ok(()),
            egress_notes: Vec::new(),
        };
        // The warm twin is made by the pool's maintenance, in its own time.
        eventually(|| twins.metrics().kinds.values().any(|k| k.warm > 0)).await;
        (twins, decoy)
    }

    async fn eventually(mut done: impl FnMut() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("not in time");
    }

    fn assigned(twins: &TwinManager) -> usize {
        twins.metrics().kinds.values().map(|k| k.assigned).sum()
    }

    async fn share(
        twins: &Arc<TwinManager>,
        decoy: &DecoyTwin,
        actor: Option<&str>,
        session: &str,
        keep: Duration,
    ) -> Result<TwinShare, Refusal> {
        let facts = SessionFacts {
            session_id: session.to_owned(),
            honey_credential_used: true,
            ..SessionFacts::default()
        };
        let source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let requester = TwinManager::requester(actor, source);
        twins
            .share_for(decoy, actor, &facts, &requester, keep)
            .await
    }

    /// A connection that was served by its twin.
    async fn served(
        twins: &Arc<TwinManager>,
        decoy: &DecoyTwin,
        actor: &str,
        session: &str,
    ) -> TwinShare {
        let share = share(twins, decoy, Some(actor), session, KEEP)
            .await
            .unwrap_or_else(|e| panic!("{session}: {e}"));
        share.shown();
        share
    }

    fn id(share: &TwinShare) -> String {
        share.lease().twin_id().to_string()
    }

    /// Whose the traffic of the twin's gateway is.
    fn traffic(twins: &TwinManager, twin: &str) -> Option<String> {
        twins
            .directory
            .lookup_via(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(twin))
            .map(|t| t.session_id)
    }

    #[tokio::test]
    async fn the_connections_of_an_actor_hold_one_twin_and_the_next_one_finds_it() {
        let (twins, decoy) = manager(3).await;
        // Two at once, one acquisition.
        let (a, b) = tokio::join!(
            served(&twins, &decoy, "alice", "s1"),
            served(&twins, &decoy, "alice", "s2")
        );
        let first = id(&a);
        assert_eq!(id(&b), first);
        assert_eq!(assigned(&twins), 1);
        drop((a, b));
        assert_eq!(assigned(&twins), 1, "kept without a connection");
        let c = served(&twins, &decoy, "alice", "s3").await;
        assert_eq!(id(&c), first);
        // Another actor, and a connection without an actor key, have their own.
        let d = served(&twins, &decoy, "bob", "s4").await;
        assert_ne!(id(&d), first);
        let e = share(&twins, &decoy, None, "s5", KEEP).await;
        let e = e.unwrap_or_else(|e| panic!("{e}"));
        assert!(id(&e) != first && id(&e) != id(&d));
        drop(e);
        eventually(|| assigned(&twins) == 2).await;
        twins.shutdown().await;
    }

    /// Every decoy of a node waits for its start.
    #[tokio::test(start_paused = true)]
    async fn a_twin_that_takes_its_time_keeps_no_decoy_waiting() {
        let driver = Arc::new(MemoryDriver::new());
        driver.set_all_unhealthy(true);
        let begun = tokio::time::Instant::now();
        let twins = node(driver.clone()).await;
        let took = begun.elapsed();
        assert!(took <= Duration::from_secs(6), "{took:?}");
        assert!(twins.metrics().kinds.values().all(|k| k.warm == 0));
        // It joins when it is there.
        driver.set_all_unhealthy(false);
        eventually(|| twins.metrics().kinds.values().any(|k| k.warm > 0)).await;
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn no_twin_outlives_the_node() {
        let (twins, decoy) = manager(3).await;
        let held = served(&twins, &decoy, "alice", "s1").await;
        let kept = served(&twins, &decoy, "bob", "s2").await;
        drop(kept);
        assert_eq!(assigned(&twins), 2);
        twins.shutdown().await;
        let left = |twins: &TwinManager| {
            let kinds = twins.metrics().kinds;
            kinds
                .values()
                .map(|k| k.preparing + k.warm + k.assigned + k.paused + k.destroying + k.zombie)
                .sum::<usize>()
        };
        assert_eq!(left(&twins), 0, "{:?}", twins.metrics());
        assert!(held.lease().is_revoked());

        // Those a switch had paused go as well.
        let (twins, decoy) = manager(3).await;
        let held = served(&twins, &decoy, "alice", "s1").await;
        twins.pool().freeze("a switch").await;
        assert!(left(&twins) > 0);
        twins.shutdown().await;
        assert_eq!(left(&twins), 0, "{:?}", twins.metrics());
        drop(held);
    }

    #[tokio::test]
    async fn a_kept_twin_goes_after_its_time_and_one_nobody_was_served_by_at_once() {
        let (twins, decoy) = manager(3).await;
        let never = share(&twins, &decoy, Some("alice"), "s1", KEEP).await;
        let never = never.unwrap_or_else(|e| panic!("{e}"));
        never.failed();
        drop(never);
        eventually(|| assigned(&twins) == 0).await;

        let keep = Duration::from_millis(100);
        let a = share(&twins, &decoy, Some("alice"), "s2", keep).await;
        let a = a.unwrap_or_else(|e| panic!("{e}"));
        a.shown();
        let (first, revoked) = (id(&a), a.lease().revoked());
        drop(a);
        assert!(!revoked.is_cancelled());
        eventually(|| revoked.is_cancelled()).await;
        eventually(|| assigned(&twins) == 0).await;
        let b = served(&twins, &decoy, "alice", "s3").await;
        assert_ne!(id(&b), first);
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn the_twins_traffic_is_the_latest_connections_also_without_one() {
        let (twins, decoy) = manager(3).await;
        let a = served(&twins, &decoy, "alice", "s1").await;
        let twin = id(&a);
        assert_eq!(traffic(&twins, &twin).as_deref(), Some("s1"));
        let b = served(&twins, &decoy, "alice", "s2").await;
        assert_eq!(traffic(&twins, &twin).as_deref(), Some("s2"));
        drop(b);
        assert_eq!(traffic(&twins, &twin).as_deref(), Some("s1"));
        let c = served(&twins, &decoy, "alice", "s3").await;
        drop(a);
        assert_eq!(traffic(&twins, &twin).as_deref(), Some("s3"));
        drop(c);
        assert_eq!(
            traffic(&twins, &twin).as_deref(),
            Some("s3"),
            "never nobody"
        );
        twins.shutdown().await;
        eventually(|| traffic(&twins, &twin).is_none()).await;
    }

    /// What the VM opens after its twin was taken back is nobody's: the entry goes with the
    /// lease, not up to seconds later with the slot.
    #[tokio::test]
    async fn a_twin_taken_back_loses_its_name_before_its_slot_is_released() {
        let (twins, decoy) = manager(3).await;
        let held = share(&twins, &decoy, None, "s1", KEEP).await;
        let held = held.unwrap_or_else(|e| panic!("{e}"));
        let twin = id(&held);
        assert_eq!(traffic(&twins, &twin).as_deref(), Some("s1"));
        twins
            .pool()
            .end_session(&held.slot.session, rsh_twin::DestroyReason::Revoked)
            .await;
        assert!(held.lease().is_revoked());
        eventually(|| traffic(&twins, &twin).is_none()).await;
        drop(held);
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn the_kill_of_one_session_leaves_the_others_the_actors_twin() {
        let (twins, decoy) = manager(3).await;
        let a = served(&twins, &decoy, "alice", "s1").await;
        let b = served(&twins, &decoy, "alice", "s2").await;
        let revoked = a.lease().revoked();
        let twin = id(&a);
        twins.kill_session("s2");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!revoked.is_cancelled(), "the first still holds it");
        assert_eq!(traffic(&twins, &twin).as_deref(), Some("s1"));
        drop(b);
        // The only session left: its twin goes with it.
        twins.kill_session("s1");
        eventually(|| revoked.is_cancelled()).await;
        drop(a);
        assert_eq!(assigned(&twins), 0);
        assert!(matches!(
            share(&twins, &decoy, Some("alice"), "s1", KEEP).await,
            Err(Refusal::Killed)
        ));

        // A kept twin whose last session is stopped goes too.
        let c = served(&twins, &decoy, "alice", "s3").await;
        let revoked = c.lease().revoked();
        drop(c);
        twins.kill_session("other");
        twins.kill_session("s3");
        eventually(|| revoked.is_cancelled()).await;
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn a_kept_twin_without_a_connection_makes_place_for_another_actor() {
        let (twins, decoy) = manager(2).await;
        let a = served(&twins, &decoy, "alice", "s1").await;
        let b = served(&twins, &decoy, "bob", "s2").await;
        // Both are held: nothing to give up.
        assert!(matches!(
            share(&twins, &decoy, Some("carol"), "s3", KEEP).await,
            Err(Refusal::DecoyCap)
        ));
        let (alices, bobs) = (id(&a), id(&b));
        drop(a);
        drop(b);
        // Alice left first.
        let c = served(&twins, &decoy, "carol", "s4").await;
        assert_ne!(id(&c), alices);
        let b = served(&twins, &decoy, "bob", "s5").await;
        assert_eq!(id(&b), bobs, "the one left last stays");
        assert!(matches!(
            share(&twins, &decoy, Some("alice"), "s6", KEEP).await,
            Err(Refusal::DecoyCap)
        ));
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn a_twin_the_pool_takes_back_or_the_decoy_loses_is_not_given_again() {
        let (twins, decoy) = manager(3).await;
        let a = served(&twins, &decoy, "alice", "s1").await;
        let (first, revoked) = (id(&a), a.lease().revoked());
        drop(a);
        // The decoy is stopped.
        assert_eq!(twins.kept_decoys(), ["d1"]);
        twins.end_kept("kill switch", |decoy, _| decoy == "d1");
        eventually(|| revoked.is_cancelled()).await;
        assert!(twins.kept_decoys().is_empty());

        let b = served(&twins, &decoy, "alice", "s2").await;
        assert_ne!(id(&b), first);
        let second = id(&b);
        // The pool takes everything back (a freeze).
        twins.pool().freeze("test").await;
        assert!(b.lease().is_revoked());
        drop(b);
        eventually(|| twins.kept_decoys().is_empty()).await;
        twins
            .pool()
            .unfreeze()
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        eventually(|| twins.metrics().kinds.values().any(|k| k.warm > 0)).await;
        let c = served(&twins, &decoy, "alice", "s3").await;
        assert_ne!(id(&c), second);

        // The decoy's longest session ends a kept twin too.
        drop(c);
        twins.end_kept("kill switch", |_, _| true);
        let short = DecoyTwin {
            max_session: Duration::from_millis(100),
            ..decoy.clone()
        };
        eventually(|| twins.metrics().kinds.values().any(|k| k.warm > 0)).await;
        let d = served(&twins, &short, "dan", "s4").await;
        let revoked = d.lease().revoked();
        eventually(|| revoked.is_cancelled()).await;
        twins.shutdown().await;
    }
}
