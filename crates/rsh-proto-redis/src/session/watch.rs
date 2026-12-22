//! `WATCH` and `UNWATCH` (`data_types.watch`): `EXEC` answers a null array when a watched
//! key was written, appeared, expired or was flushed since.

use std::sync::Arc;

use bytes::Bytes;

use super::{Done, Session};
use crate::handler::RedisHandler;
use crate::keyspace::Mark;

struct Watched {
    /// The keyspace view the key is watched in.
    view: String,
    db: u32,
    key: Bytes,
    mark: Mark,
}

/// The keys one connection watches; released when dropped.
pub(super) struct WatchSet {
    h: Arc<dyn RedisHandler>,
    items: Vec<Watched>,
}

impl WatchSet {
    pub(super) fn new(h: Arc<dyn RedisHandler>) -> Self {
        Self {
            h,
            items: Vec::new(),
        }
    }

    pub(super) fn clear(&mut self, now_ms: u64) {
        for w in self.items.drain(..) {
            self.h
                .store()
                .with_view(&w.view, now_ms, |v| v.unwatch(w.db, &w.key));
        }
    }
}

impl Drop for WatchSet {
    fn drop(&mut self) {
        // The connection's task was dropped: give the watches back to the store.
        // That is no use of the view: when it was last used stays as it is.
        for w in self.items.drain(..) {
            self.h.store().release(&w.view, |v| v.unwatch(w.db, &w.key));
        }
    }
}

impl Session {
    pub(super) fn watch_cmd(&mut self, args: &[Bytes]) -> Done {
        let view = self.h.principal_key(&self.conn, self.principal.as_deref());
        let now = self.now_ms();
        let db = self.db;
        // As many keys as a transaction may queue commands.
        let max = self.p.limits.max_multi_queue;
        for key in args.get(1..).unwrap_or(&[]) {
            let known = self
                .watches
                .items
                .iter()
                .any(|w| w.db == db && w.key == *key && w.view == view);
            if known || self.watches.items.len() >= max {
                continue;
            }
            let mark = self
                .watches
                .h
                .store()
                .with_view(&view, now, |v| v.watch(db, key));
            if let Some(mark) = mark {
                self.watches.items.push(Watched {
                    view: view.clone(),
                    db,
                    key: key.clone(),
                    mark,
                });
            }
        }
        Done::reply(self.ok())
    }

    pub(super) fn unwatch_all(&mut self) {
        let now = self.now_ms();
        self.watches.clear(now);
    }

    /// A watched key changed since `WATCH`.
    pub(super) fn watch_broken(&self) -> bool {
        let now = self.now_ms();
        self.watches.items.iter().any(|w| {
            self.watches
                .h
                .store()
                .with_view(&w.view, now, |v| v.watch_broken(w.db, &w.key, w.mark))
        })
    }
}
