//! Server-wide state of the connection's scope: configuration overrides, the `REPLICAOF`
//! role, persistence counters, write accounting and `maxmemory`.

use std::sync::Arc;

use bytes::Bytes;

use super::{Done, Reply, Session, Vars, has_flag, int};
use crate::keyspace::Slot;
use crate::rdb::{CompactLimits, Encoding};
use crate::state::{FeedItem, ServerState};

/// What a command hands to the replication stream instead of itself, when the persona
/// rewrites (`replication.propagate.rewrite`).
#[derive(Default)]
pub(super) enum Prop {
    /// Itself, if it is flagged `write`.
    #[default]
    AsSent,
    /// Nothing: it changed nothing.
    Nothing,
    /// These commands.
    Instead(Vec<Vec<Bytes>>),
}

/// Finishes what time has finished: a background save whose duration ran out, and the AOF
/// rewrite that waited for it.
pub(super) fn settle(s: &mut ServerState, now_ms: u64) {
    if s.bgsave_until_ms.is_some_and(|t| t <= now_ms) {
        s.bgsave_until_ms = None;
        if s.aof_scheduled {
            s.aof_scheduled = false;
            s.aof_rewrites = s.aof_rewrites.saturating_add(1);
            s.forks = s.forks.saturating_add(1);
        }
    }
}

/// Bytes of `argv` as a RESP array of bulk strings.
pub(super) fn resp_len(argv: &[Bytes]) -> u64 {
    let digits = |n: usize| u64::try_from(n.to_string().len()).unwrap_or(u64::MAX);
    let mut n = 3u64.saturating_add(digits(argv.len()));
    for a in argv {
        let len = u64::try_from(a.len()).unwrap_or(u64::MAX);
        n = n
            .saturating_add(5)
            .saturating_add(digits(a.len()))
            .saturating_add(len);
    }
    n
}

/// `argv` as a RESP array of bulk strings.
pub(super) fn resp_command(argv: &[Bytes], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("*{}\r\n", argv.len()).as_bytes());
    for a in argv {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
}

/// `s` cut to at most `max` bytes on a character boundary.
pub(super) fn bounded(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

impl Session {
    /// Whose server-wide state this connection reads and changes.
    pub(super) fn scope(&self) -> String {
        self.h.state_scope(&self.conn, self.principal.as_deref())
    }

    /// Runs `f` on the scope's state, after settling what time has finished.
    pub(super) fn with_state<R: Default>(&self, f: impl FnOnce(&mut ServerState) -> R) -> R {
        let scope = self.scope();
        let now = self.now_ms();
        let mut f = Some(f);
        let mut out = None;
        self.h.shared_state().update(&scope, &mut |s| {
            settle(s, now);
            if let Some(g) = f.take() {
                out = Some(g(s));
            }
        });
        match (out, f) {
            (Some(r), _) => r,
            // An implementation that did not run the closure: a fresh state.
            (None, Some(g)) => g(&mut ServerState::default()),
            (None, None) => R::default(),
        }
    }

    /// Placeholders backed by the scope's state.
    pub(super) fn state_value(&self, name: &str) -> Option<String> {
        let now = self.now_ms();
        let base_changes = self.p.dynamics.base_changes_since_save;
        let start = self.start_secs();
        let default_replid = self
            .p
            .replication
            .as_ref()
            .map(|r| self.render(&r.replid, &[]))
            .unwrap_or_default();
        let backlog_size: u64 = if name.starts_with("repl_backlog_") {
            self.config_value("repl-backlog-size")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(u64::MAX)
        } else {
            0
        };
        self.with_state(|s| {
            // The backlog exists once a replica has attached.
            let histlen = if s.replid.is_some() {
                s.repl_offset.min(backlog_size)
            } else {
                0
            };
            Some(match name {
                "connected_slaves" => s.replicas.len().to_string(),
                "repl_backlog_active" => u8::from(s.replid.is_some()).to_string(),
                "repl_backlog_first" => if s.replid.is_some() {
                    s.repl_offset.saturating_sub(histlen).saturating_add(1)
                } else {
                    0
                }
                .to_string(),
                "repl_backlog_histlen" => histlen.to_string(),
                "master_replid" | "replid" => s.replid.clone().unwrap_or(default_replid),
                "master_repl_offset" | "offset" => s.repl_offset.to_string(),
                "sync_full" => s.sync_full.to_string(),
                "rdb_saves" => s.rdb_saves.to_string(),
                "rdb_last_save_time" => s.last_save_secs.unwrap_or(start).to_string(),
                "rdb_bgsave_in_progress" => {
                    u8::from(s.bgsave_until_ms.is_some_and(|t| t > now)).to_string()
                }
                "rdb_changes_since_last_save" => if s.last_save_secs.is_some() {
                    s.changes_since_save
                } else {
                    base_changes.saturating_add(s.changes_since_save)
                }
                .to_string(),
                "aof_rewrite_scheduled" => u8::from(s.aof_scheduled).to_string(),
                "aof_rewrites" => s.aof_rewrites.to_string(),
                "total_forks" => s.forks.to_string(),
                _ => return None,
            })
        })
    }

    /// `CONFIG SET` value of `name`, else the persona's.
    pub(super) fn config_value(&self, name: &str) -> Option<String> {
        self.with_state(|s| s.config_value(name).map(str::to_owned))
            .or_else(|| {
                self.p
                    .config
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(name))
                    .map(|c| c.value.clone())
            })
    }

    /// Stores accepted `CONFIG SET` values.
    pub(super) fn store_config(&mut self, accepted: Vec<(String, String)>) {
        let max = self.p.limits.max_state_value;
        let requirepass = accepted
            .iter()
            .rev()
            .find(|(k, _)| k == "requirepass")
            .map(|(_, v)| v.clone());
        self.with_state(|s| {
            for (k, v) in accepted {
                s.set_config(&k, &bounded(v, max));
            }
        });
        if let Some(pw) = requirepass {
            self.acl_requirepass(&pw);
        }
        self.apply_lfu();
    }

    /// Tells the keyspace whether accesses are counted (an LFU `maxmemory-policy`).
    pub(super) fn apply_lfu(&mut self) {
        let lfu = self
            .config_value("maxmemory-policy")
            .is_some_and(|v| v.contains("lfu"));
        let parameters = lfu.then(|| {
            let number = |name: &str, default: u64| {
                self.config_value(name)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(default)
            };
            let mut seed = [0u8; 8];
            self.env.fill_random(&mut seed);
            (
                number("lfu-log-factor", 10),
                number("lfu-decay-time", 1),
                u64::from_le_bytes(seed),
            )
        });
        self.view(|v| v.set_lfu(parameters));
    }

    /// Master named by `REPLICAOF` in this scope.
    pub(super) fn replica_of(&self) -> Option<(String, String)> {
        self.with_state(|s| s.replica_of.clone())
    }

    /// Records `REPLICAOF host port` (`None`: `NO ONE`).
    pub(super) fn set_replica_of(&mut self, master: Option<(String, String)>) {
        let max = self.p.limits.max_state_value;
        let master = master.map(|(h, p)| (bounded(h, max), bounded(p, max)));
        self.with_state(|s| s.replica_of = master);
    }

    /// `LASTSAVE`.
    pub(super) fn lastsave(&self) -> Reply {
        let saved = self.with_state(|s| s.last_save_secs);
        let p = Arc::clone(&self.p);
        int(saved
            .and_then(|t| i64::try_from(t).ok())
            .unwrap_or_else(|| self.int_spec(&p.replies.lastsave)))
    }

    /// Counts a save in the scope's state.
    pub(super) fn count_save(&mut self, background: bool) {
        let now = self.now_ms();
        let run = if background {
            u64::try_from(
                self.p
                    .persistence
                    .bgsave
                    .draw(self.env.as_ref())
                    .as_millis(),
            )
            .unwrap_or(u64::MAX)
        } else {
            0
        };
        self.with_state(|s| {
            s.rdb_saves = s.rdb_saves.saturating_add(1);
            s.last_save_secs = Some(now / 1000);
            s.changes_since_save = 0;
            if background {
                s.forks = s.forks.saturating_add(1);
                if run > 0 {
                    s.bgsave_until_ms = Some(now.saturating_add(run));
                }
            }
        });
    }

    /// `SAVE` and `BGSAVE`.
    pub(super) fn save_cmd(&mut self, canon: &str, up: &str) -> Done {
        let p = Arc::clone(&self.p);
        let now = self.now_ms();
        let running = self.with_state(|s| s.bgsave_until_ms.is_some_and(|t| t > now));
        if canon == "bgsave"
            && running
            && let Some(spec) = &p.replies.bgsave_in_progress
        {
            return Done::reply(self.build(spec, &[]));
        }
        self.persist(up);
        self.count_save(canon == "bgsave");
        let spec = if canon == "save" {
            &p.replies.save
        } else {
            &p.replies.bgsave
        };
        Done::reply(self.build(spec, &[]))
    }

    /// `BGREWRITEAOF`: scheduled behind a running background save when the persona says so.
    pub(super) fn bgrewriteaof(&mut self, up: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        self.admin(up, args);
        let now = self.now_ms();
        let scheduled = p.replies.bgrewriteaof_scheduled.is_some();
        let waits = self.with_state(|s| {
            if scheduled && s.bgsave_until_ms.is_some_and(|t| t > now) {
                s.aof_scheduled = true;
                true
            } else {
                s.aof_rewrites = s.aof_rewrites.saturating_add(1);
                s.forks = s.forks.saturating_add(1);
                false
            }
        });
        match (&p.replies.bgrewriteaof_scheduled, waits) {
            (Some(spec), true) => Done::reply(self.build(spec, &[])),
            _ => Done::reply(self.build(&p.replies.bgrewriteaof, &[])),
        }
    }

    /// A command succeeded: counted as a change when it wrote, and handed to the scope's
    /// replicas when the persona propagates writes.
    pub(super) fn wrote(&mut self, flags: &[String], args: &[Bytes], failed: bool) {
        let cmds = self.stream_of(flags, args, failed);
        self.stream(cmds);
    }

    /// The persona streams what a command changed, not the command as sent.
    pub(super) fn rewrites(&self) -> bool {
        self.p
            .replication
            .as_ref()
            .and_then(|r| r.propagate.as_ref())
            .is_some_and(|p| p.rewrite)
    }

    /// The commands this one puts on the replication stream, each with its database; a write
    /// is counted.
    pub(super) fn stream_of(
        &mut self,
        flags: &[String],
        args: &[Bytes],
        failed: bool,
    ) -> Vec<(u32, Vec<Bytes>)> {
        let prop = std::mem::take(&mut self.prop);
        if failed {
            return Vec::new();
        }
        let cmds = match prop {
            Prop::Nothing if self.rewrites() => return Vec::new(),
            Prop::Instead(cmds) if self.rewrites() => cmds,
            _ if has_flag(flags, "write") => vec![args.to_vec()],
            _ => return Vec::new(),
        };
        self.with_state(|s| s.changes_since_save = s.changes_since_save.saturating_add(1));
        let db = self.db;
        cmds.into_iter().map(|c| (db, c)).collect()
    }

    /// Moves the replication offset over `cmds` and hands them to the replicas.
    pub(super) fn stream(&mut self, cmds: Vec<(u32, Vec<Bytes>)>) {
        let Some(select) = self
            .p
            .replication
            .as_ref()
            .and_then(|r| r.propagate.as_ref())
            .map(|p| p.select.clone())
        else {
            return;
        };
        for (db, argv) in cmds {
            let v: Vars = vec![("db", db.to_string())];
            let select: Vec<Bytes> = select
                .iter()
                .map(|t| Bytes::from(self.render(t, &v)))
                .collect();
            let len = resp_len(&argv);
            self.with_state(|s| {
                // The offset moves only once a replica created the backlog.
                if s.replid.is_some() {
                    if s.stream_db != Some(db) {
                        s.repl_offset = s.repl_offset.saturating_add(resp_len(&select));
                        s.stream_db = Some(db);
                    }
                    s.repl_offset = s.repl_offset.saturating_add(len);
                }
            });
            let item = FeedItem {
                origin: self.client_id,
                db,
                argv: Arc::from(argv),
            };
            let scope = self.scope();
            self.h.shared_state().propagate(&scope, item);
        }
    }

    /// The command must be refused for memory: it is flagged `denyoom`, `maxmemory` is set and
    /// the used memory exceeds it.
    pub(super) fn over_maxmemory(&self, flags: &[String]) -> bool {
        let Some(m) = &self.p.maxmemory else {
            return false;
        };
        if !has_flag(flags, "denyoom") {
            return false;
        }
        let Some(v) = self.config_value(&m.param) else {
            return false;
        };
        let kind = self
            .p
            .config
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&m.param))
            .and_then(|c| c.kind.as_ref());
        let limit = match kind {
            Some(k) => k.parse(v.as_bytes()),
            None => v.trim().parse::<i64>().ok(),
        };
        let Some(limit) = limit.and_then(|n| u64::try_from(n).ok()).filter(|&n| n > 0) else {
            return false;
        };
        let used: u64 = self.render(&m.used, &[]).trim().parse().unwrap_or(0);
        used > limit
    }

    /// RDB encodings from the persona and the scope's configuration.
    pub(super) fn rdb_encoding(&self) -> Encoding {
        let ps = &self.p.persistence;
        let lzf = ps
            .compression
            .as_ref()
            .and_then(|n| self.config_value(n))
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"));
        let compact = ps.compact.as_ref().and_then(|c| {
            let num = |n: &str| -> Option<i64> { self.config_value(n)?.trim().parse().ok() };
            let size = |n: &str| -> Option<usize> { usize::try_from(num(n)?).ok() };
            Some(CompactLimits {
                hash_max_entries: size(&c.hash_max_entries)?,
                hash_max_value: size(&c.hash_max_value)?,
                set_max_intset_entries: size(&c.set_max_intset_entries)?,
                set_max_listpack_entries: size(&c.set_max_listpack_entries)?,
                set_max_listpack_value: size(&c.set_max_listpack_value)?,
                list_max_listpack_size: num(&c.list_max_listpack_size)?,
            })
        });
        Encoding { compact, lzf }
    }

    /// Thresholds of listpack sorted sets, when the persona names the parameters.
    pub(super) fn rdb_zset_limits(&self) -> Option<(usize, usize)> {
        let c = self.p.persistence.compact.as_ref()?;
        let size = |n: &Option<String>| -> Option<usize> {
            self.config_value(n.as_ref()?)?.trim().parse().ok()
        };
        Some((size(&c.zset_max_entries)?, size(&c.zset_max_value)?))
    }

    /// The view's keys and values per database, in hash-table order.
    pub(super) fn ordered_dump(&self) -> Vec<(u32, Vec<(Bytes, Slot)>)> {
        let mut out = Vec::new();
        for db in 0..self.p.server.databases {
            let (_, keys) = self.table_order(db);
            if keys.is_empty() {
                continue;
            }
            let entries: Vec<(Bytes, Slot)> = self.view(|v| {
                keys.into_iter()
                    .filter_map(|(_, k)| v.slot(db, &k).map(|e| (k, e)))
                    .collect()
            });
            if !entries.is_empty() {
                out.push((db, entries));
            }
        }
        out
    }
}
