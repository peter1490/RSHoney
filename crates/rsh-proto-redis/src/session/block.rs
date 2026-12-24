//! Blocking commands (`data_types.blocking`): `BLPOP`, `BRPOP`, `BLMOVE`, `BRPOPLPUSH`,
//! `BLMPOP`, `BZPOPMIN`, `BZPOPMAX`, `BZMPOP`, `XREAD BLOCK` and `XREADGROUP BLOCK`. A blocked command is queued
//! on each of its keys; the connection that writes a key serves those waiting on it, the one
//! that has waited longest first. A blocked connection buffers what the client sends
//! meanwhile and is not idle-timed out. Inside `EXEC` nothing waits.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::server::Prop;
use super::zset::double;
use super::{Done, Reply, Session, arg, bulk, io_reason, list, null};
use crate::data_types::BlockingSpec;
use crate::events::{AnomalyKind, EndReason, Outcome};
use crate::handler::RedisHandler;
use crate::keyspace::{Stored, View};
use crate::resp::Value;
use crate::values::{parse_bound, parse_score};
pub(super) use crate::waiting::BlockOp;
use crate::waiting::{Job, Waiter};

/// A command waiting for data.
pub(super) struct Blocked {
    /// Full command name, for the statistics.
    pub(super) name: String,
    /// Command flags, for propagation.
    pub(super) flags: Vec<String>,
    op: BlockOp,
    args: Vec<Bytes>,
    /// `None`: no timeout of its own.
    until: Option<Instant>,
}

impl Session {
    /// Parks the command. Inside `EXEC` it answers as if its timeout had passed.
    pub(super) fn block(&mut self, op: BlockOp, timeout_ms: Option<u64>, args: &[Bytes]) -> Done {
        if self.exec_queue.is_some() || self.in_script {
            self.prop = Prop::Nothing;
            return Done::reply(match op {
                BlockOp::Move { .. } => null(),
                _ => Reply::V(Value::NullArray),
            });
        }
        let until = timeout_ms.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
        self.blocked = Some(Box::new(Blocked {
            name: String::new(),
            flags: Vec::new(),
            op,
            args: args.to_vec(),
            until,
        }));
        Done {
            replies: vec![],
            outcome: Outcome::Blocked,
            end: None,
            miss: false,
        }
    }

    /// A timeout in seconds; `None` in the result: wait for ever.
    fn timeout_secs(
        &mut self,
        spec: &BlockingSpec,
        value: &[u8],
        canon: &str,
        args: &[Bytes],
    ) -> Result<Option<u64>, Done> {
        let Some(secs) = parse_bound(value) else {
            return Err(Done::reply(self.err(&spec.timeout_invalid, canon, args)));
        };
        let ms = (secs * 1000.0).ceil();
        #[allow(clippy::cast_precision_loss)]
        let max = i64::MAX as f64;
        if ms > max {
            return Err(Done::reply(self.err(
                &spec.timeout_out_of_range,
                canon,
                args,
            )));
        }
        if ms < 0.0 {
            return Err(Done::reply(self.err(&spec.timeout_negative, canon, args)));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ms = ms as u64;
        // The reference reads a long double, which still holds what is nothing as a double:
        // a positive timeout too small for one is a millisecond, not for ever.
        let tiny = ms == 0 && !value.starts_with(b"-") && parse_score(value).is_none();
        Ok((ms > 0 || tiny).then_some(ms.max(1)))
    }

    /// The blocking commands; `None`: not one of them, or the persona has no block for the
    /// type.
    pub(super) fn blocking_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.blocking.clone()?;
        let has_lists = self.p.data_types.lists.is_some();
        let has_zsets = self.p.data_types.sorted_sets.is_some();
        let (op, timeout) = match canon {
            "blpop" | "brpop" | "bzpopmin" | "bzpopmax" => {
                let list = canon.starts_with("bl") || canon == "brpop";
                if (list && !has_lists) || (!list && !has_zsets) {
                    return None;
                }
                let timeout = args.last().map_or(&[][..], |a| &a[..]);
                let timeout = match self.timeout_secs(&spec, timeout, canon, args) {
                    Ok(t) => t,
                    Err(d) => return Some(d),
                };
                let keys = args
                    .get(1..args.len().saturating_sub(1))
                    .unwrap_or(&[])
                    .to_vec();
                let op = if list {
                    BlockOp::Pop {
                        keys,
                        left: canon == "blpop",
                    }
                } else {
                    BlockOp::ZPop {
                        keys,
                        max: canon == "bzpopmax",
                    }
                };
                (op, timeout)
            }
            "blmove" | "brpoplpush" => {
                if !has_lists {
                    return None;
                }
                let at = if canon == "blmove" { 5 } else { 3 };
                let timeout = match self.timeout_secs(&spec, arg(args, at), canon, args) {
                    Ok(t) => t,
                    Err(d) => return Some(d),
                };
                let (from_left, to_left) = if canon == "blmove" {
                    match (list::side(arg(args, 3)), list::side(arg(args, 4))) {
                        (Some(a), Some(b)) => (a, b),
                        _ => {
                            let syntax = self.p.errors.syntax.clone();
                            return Some(Done::reply(self.err(&syntax, canon, args)));
                        }
                    }
                } else {
                    (false, true)
                };
                let op = BlockOp::Move {
                    src: args.get(1).cloned().unwrap_or_default(),
                    dst: args.get(2).cloned().unwrap_or_default(),
                    from_left,
                    to_left,
                };
                (op, timeout)
            }
            "blmpop" => {
                let lists = self.list_spec()?;
                let parsed = self.parse_mpop(
                    args,
                    2,
                    ("LEFT", "RIGHT"),
                    &lists.numkeys_zero,
                    &lists.count_zero,
                    canon,
                );
                let (keys, right, count) = match parsed {
                    Ok(x) => x,
                    Err(d) => return Some(d),
                };
                let timeout = match self.timeout_secs(&spec, arg(args, 1), canon, args) {
                    Ok(t) => t,
                    Err(d) => return Some(d),
                };
                let op = BlockOp::Mpop {
                    keys,
                    left: !right,
                    count,
                };
                (op, timeout)
            }
            "bzmpop" => {
                let zsets = self.p.data_types.sorted_sets.clone()?;
                let parsed = self.parse_mpop(
                    args,
                    2,
                    ("MIN", "MAX"),
                    &zsets.numkeys_zero,
                    &zsets.count_zero,
                    canon,
                );
                let (keys, max, count) = match parsed {
                    Ok(x) => x,
                    Err(d) => return Some(d),
                };
                let timeout = match self.timeout_secs(&spec, arg(args, 1), canon, args) {
                    Ok(t) => t,
                    Err(d) => return Some(d),
                };
                (BlockOp::ZMpop { keys, max, count }, timeout)
            }
            _ => return None,
        };
        Some(match self.attempt(&op, args, canon, false) {
            Ok(Some(reply)) => Done::reply(reply),
            Ok(None) => self.block(op, timeout, args),
            Err(d) => d,
        })
    }

    /// Answers `op` from what the keys hold now; `Ok(None)`: nothing yet. While `waiting`, a
    /// key of another type is not an error: the command keeps waiting.
    fn attempt(
        &mut self,
        op: &BlockOp,
        args: &[Bytes],
        canon: &str,
        waiting: bool,
    ) -> Result<Option<Reply>, Done> {
        match op {
            BlockOp::Pop { keys, left } => {
                for key in keys {
                    let one = std::slice::from_ref(key);
                    match self.pop_first(one, *left, 1, canon, args) {
                        Ok(Some((key, items))) => {
                            let name: &[u8] = if *left { b"LPOP" } else { b"RPOP" };
                            self.prop = Prop::Instead(vec![vec![
                                Bytes::copy_from_slice(name),
                                key.clone(),
                            ]]);
                            let mut out = vec![Value::Bulk(key)];
                            out.extend(items.into_iter().map(Value::Bulk));
                            return Ok(Some(Reply::V(Value::Array(out))));
                        }
                        Ok(None) => {}
                        Err(d) if !waiting => return Err(d),
                        Err(_) => {}
                    }
                }
                Ok(None)
            }
            BlockOp::Mpop { keys, left, count } => {
                for key in keys {
                    let one = std::slice::from_ref(key);
                    match self.pop_first(one, *left, *count, canon, args) {
                        Ok(Some((key, items))) => {
                            self.prop = Self::pop_prop(&key, *left, items.len());
                            return Ok(Some(Self::mpop_list_reply(key, items)));
                        }
                        Ok(None) => {}
                        Err(d) if !waiting => return Err(d),
                        Err(_) => {}
                    }
                }
                Ok(None)
            }
            BlockOp::ZPop { keys, max } => {
                for key in keys {
                    match self.zpop_members(key, *max, 1) {
                        Ok(Some(items)) => {
                            let Some((m, s)) = items.into_iter().next() else {
                                continue;
                            };
                            self.prop = Self::zpop_prop(key, *max, None);
                            return Ok(Some(Reply::V(Value::Array(vec![
                                Value::Bulk(key.clone()),
                                Value::Bulk(m),
                                double(s),
                            ]))));
                        }
                        Ok(None) => {}
                        Err(e) if !waiting => {
                            return Err(Done::reply(self.kerr(e, canon, args)));
                        }
                        Err(_) => {}
                    }
                }
                Ok(None)
            }
            BlockOp::ZMpop { keys, max, count } => {
                for key in keys {
                    match self.zpop_members(key, *max, *count) {
                        Ok(Some(items)) if !items.is_empty() => {
                            self.prop = Self::zpop_prop(key, *max, Some(items.len()));
                            return Ok(Some(Reply::V(self.zmpop_reply(key.clone(), items))));
                        }
                        Ok(_) => {}
                        Err(e) if !waiting => {
                            return Err(Done::reply(self.kerr(e, canon, args)));
                        }
                        Err(_) => {}
                    }
                }
                Ok(None)
            }
            BlockOp::Move {
                src,
                dst,
                from_left,
                to_left,
            } => match self.lmove_now(src, dst, *from_left, *to_left) {
                Ok(Some(x)) => {
                    let mut cmd = vec![
                        Bytes::from_static(if canon == "blmove" {
                            b"LMOVE"
                        } else {
                            b"RPOPLPUSH"
                        }),
                        src.clone(),
                        dst.clone(),
                    ];
                    if canon == "blmove" {
                        cmd.extend(args.get(3..5).unwrap_or(&[]).iter().cloned());
                    }
                    self.prop = Prop::Instead(vec![cmd]);
                    Ok(Some(bulk(x)))
                }
                Ok(None) => Ok(None),
                Err(e) => {
                    // While waiting, only a destination of another type answers.
                    let db = self.db;
                    let source_is_list = self.view(|v| {
                        v.peek_slot(db, src, |s| {
                            matches!(s.map(|s| &s.data), Some(Stored::List(_)))
                        })
                    });
                    if waiting && !source_is_list {
                        Ok(None)
                    } else {
                        Err(Done::reply(self.kerr(e, canon, args)))
                    }
                }
            },
            BlockOp::XReadGroup { keys, read } => {
                let streams: Vec<_> = keys.iter().map(|k| (k.clone(), None)).collect();
                match self.group_read(read, &streams) {
                    Ok(v) => Ok(v.map(Reply::V)),
                    Err(e) => {
                        let p = Arc::clone(&self.p);
                        match p
                            .data_types
                            .streams
                            .as_ref()
                            .and_then(|s| s.groups.as_deref())
                        {
                            Some(g) => Err(self.read_error(g, e, &read.group, canon, args)),
                            None => Ok(None),
                        }
                    }
                }
            }
            BlockOp::XRead { streams, limit } => match self.xread_reply(streams, *limit) {
                Ok(v) => Ok(v.map(Reply::V)),
                Err(e) if !waiting => Err(Done::reply(self.kerr(e, canon, args))),
                Err(_) => Ok(None),
            },
        }
    }

    /// Serves the commands blocked on keys that this view's writes touched.
    pub(super) fn serve_waiting(&mut self) {
        if !self.h.store().has_ready(&self.view_name()) {
            return;
        }
        let h = Arc::clone(&self.h);
        let turn = h.store().serving();
        self.serve_ready();
        drop(turn);
    }

    /// Key by key in the order they were written, the longest waiting command first. The
    /// caller holds the store's `serving`.
    fn serve_ready(&mut self) {
        let (db, proto) = (self.db, self.proto);
        let prop = std::mem::replace(&mut self.prop, Prop::AsSent);
        while let Some(key) = self.view(|v| v.waiting().next_ready()) {
            for id in self.view(|v| v.waiting().queued(&key)) {
                let Some(job) = self.view(|v| v.waiting().job(id)) else {
                    continue;
                };
                if job.op.wakes_without_key() || self.view(|v| v.exists(key.0, &key.1)) {
                    self.serve_one(id, &job);
                }
            }
        }
        (self.db, self.proto, self.prop) = (db, proto, prop);
    }

    /// Runs a queued command for the connection that waits for it, if it can be answered now.
    fn serve_one(&mut self, id: u64, job: &Job) {
        (self.db, self.proto, self.prop) = (job.db, job.proto, Prop::AsSent);
        // The command is run again as its connection's user, who may have lost the right to
        // it meanwhile: nothing is taken then.
        let denied = self.acl_denial_of(job.user.as_deref(), &job.name, &job.flags, &job.args);
        let replies = if let Some((user, denied)) = denied {
            self.stat_reject(&job.name);
            self.acl_log_denial(&user, &job.name, &denied, |w| &w.toplevel);
            vec![self.acl_refusal(&user, &job.name, &denied)]
        } else {
            let replies = match self.attempt(&job.op, &job.args, &job.canon, true) {
                Ok(Some(reply)) => vec![reply],
                Ok(None) => return,
                Err(d) => d.replies,
            };
            self.served(&job.name, &job.flags, &job.args, &replies);
            replies
        };
        if let Some(waiter) = self.view(|v| v.waiting().remove(id)) {
            // A connection that has gone loses the data, as with a real server.
            let _ = waiter.tx.send(replies);
        }
    }

    /// Counts a command that waited, and streams what it did.
    fn served(&mut self, name: &str, flags: &[String], args: &[Bytes], replies: &[Reply]) {
        let failed = replies.iter().any(|r| r.error_text().is_some());
        self.stat_call(name, failed);
        self.wrote(flags, args, failed);
    }

    /// Answers a command from the data there is, or queues it behind those that wait already.
    /// The queue's mark on the view: the receiver of the reply and how to leave the queue.
    fn enter_queue(&mut self, b: Blocked) -> Result<Queued, Vec<Reply>> {
        let h = Arc::clone(&self.h);
        let turn = h.store().serving();
        // Those who have waited longer go first.
        self.serve_ready();
        let canon = b.name.split('|').next().unwrap_or_default().to_owned();
        self.prop = Prop::AsSent;
        let replies = match self.attempt(&b.op, &b.args, &canon, true) {
            Ok(Some(reply)) => Some(vec![reply]),
            Ok(None) => None,
            Err(d) => Some(d.replies),
        };
        if let Some(replies) = replies {
            self.served(&b.name, &b.flags, &b.args, &replies);
            self.serve_ready();
            return Err(replies);
        }
        let keys = b.op.keys();
        let (tx, rx) = oneshot::channel();
        let until = b.until;
        let waiter = Waiter {
            keys,
            tx,
            job: Arc::new(Job {
                name: b.name,
                canon,
                flags: b.flags,
                op: b.op,
                args: b.args,
                user: self.user.clone(),
                db: self.db,
                proto: self.proto,
                client: self.client_id,
            }),
        };
        let id = h.store().waiter_id();
        let max = self.p.limits.max_blocked_per_key;
        let job = Arc::clone(&waiter.job);
        let queued = self.view(|v| v.waiting().enqueue(id, waiter, max));
        let view = self.view_name();
        drop(turn);
        if !queued {
            self.anomaly(AnomalyKind::BlockedQueueFull, job.canon.clone());
        }
        Ok(Queued {
            ticket: Ticket {
                h,
                view,
                id: queued.then_some(id),
            },
            rx: queued.then_some(rx),
            job,
            until,
        })
    }

    /// Waits until the blocked command is answered or times out. What the client sends
    /// meanwhile is kept for later.
    pub(super) async fn wait_blocked(&mut self) -> Result<(), EndReason> {
        let Some(b) = self.blocked.take() else {
            return Ok(());
        };
        let mut q = match self.enter_queue(*b) {
            Ok(q) => q,
            Err(replies) => return self.push(&replies),
        };
        loop {
            let deadline = self.deadline;
            let wake = q.until.map_or(deadline, |u| u.min(deadline));
            let h = Arc::clone(&self.h);
            tokio::select! {
                // A reply sent before the timeout is passed on.
                biased;
                r = served(&mut q.rx) => match r {
                    Ok(replies) => return self.push(&replies),
                    // The view was dropped with its queues: only the timeout is left.
                    Err(_) => q.rx = None,
                },
                () = h.shutdown_signal() => return Err(EndReason::ServerShutdown),
                () = tokio::time::sleep_until(wake) => {
                    // Served in the meantime, or out of the queue for good.
                    if let Some(replies) = q.leave() {
                        return self.push(&replies);
                    }
                    if wake >= deadline {
                        return Err(EndReason::SessionTimeout);
                    }
                    self.prop = Prop::Nothing;
                    self.served(&q.job.name, &q.job.flags, &q.job.args, &[]);
                    return self.push(&[Reply::V(Value::NullArray)]);
                }
                r = self.io.read(&mut self.rbuf) => match r {
                    Ok(0) => return Err(EndReason::ClientClosed),
                    Ok(n) => {
                        self.received(n)?;
                        if self.buf.len() > self.p.limits.max_query_buffer {
                            return Err(EndReason::QueryBufferLimit);
                        }
                    }
                    Err(e) => return Err(io_reason(&e)),
                },
            }
        }
    }
}

/// The reply of a queued command; never when it is in no queue.
async fn served(
    rx: &mut Option<oneshot::Receiver<Vec<Reply>>>,
) -> Result<Vec<Reply>, oneshot::error::RecvError> {
    match rx {
        Some(rx) => rx.await,
        None => std::future::pending().await,
    }
}

/// A command in the queues of its keys.
struct Queued {
    ticket: Ticket,
    rx: Option<oneshot::Receiver<Vec<Reply>>>,
    job: Arc<Job>,
    until: Option<Instant>,
}

impl Queued {
    /// Leaves the queues; the reply when it had been served already.
    fn leave(&mut self) -> Option<Vec<Reply>> {
        let h = Arc::clone(&self.ticket.h);
        let _turn = h.store().serving();
        let replies = self.rx.as_mut().and_then(|rx| rx.try_recv().ok());
        self.ticket.remove();
        replies
    }
}

/// Takes a command out of the queues however its wait ends.
struct Ticket {
    h: Arc<dyn RedisHandler>,
    view: String,
    id: Option<u64>,
}

impl Ticket {
    /// The caller holds the store's `serving`.
    fn remove(&mut self) {
        if let Some(id) = self.id.take() {
            let gone = |v: &mut View<'_>| drop(v.waiting().remove(id));
            self.h.store().release(&self.view, gone);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.id.is_some() {
            let h = Arc::clone(&self.h);
            let _turn = h.store().serving();
            self.remove();
        }
    }
}
