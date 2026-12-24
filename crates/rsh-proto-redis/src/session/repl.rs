//! Replication as a master (`persona.replication`): `REPLCONF`, `PSYNC` and `SYNC`, the full
//! resynchronisation payload serialised from the connection's view of the keyspace, then the
//! replication stream (periodic `ping`, writes of the scope's other connections).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;

use super::server::{resp_command, resp_len};
use super::{Done, Reply, Session, Vars, arg, io_reason, lossy, parse_int};
use crate::events::{AnomalyKind, EndReason, Outcome};
use crate::handler::RedisHandler;
use crate::rdb::{self, RdbHeader};
use crate::resp::Value;
use crate::state::{FeedItem, Replica};

/// A full resynchronisation answered, its payload not sent yet.
#[derive(Debug)]
pub(super) struct Pending {
    replid: String,
    offset: u64,
    /// The reply to `PSYNC` is still to be written.
    announce: bool,
}

/// An attached replica's stream.
pub(super) struct Link {
    next_ping: Option<Instant>,
    period: Duration,
    ping: Vec<Bytes>,
    rx: Option<broadcast::Receiver<FeedItem>>,
    /// Database of the last command sent.
    db: Option<u32>,
    /// Nothing is sent until the replica acknowledges.
    held: bool,
    /// Commands that arrived while `held`, and what they take: at most the output limit.
    waiting: VecDeque<FeedItem>,
    waiting_bytes: usize,
    /// Lists the replica in the scope's state until the link is dropped.
    _listed: Listed,
}

/// Entry of the scope's replica list, removed when dropped.
struct Listed {
    h: Arc<dyn RedisHandler>,
    scope: String,
    id: u64,
}

impl Drop for Listed {
    fn drop(&mut self) {
        let id = self.id;
        self.h
            .shared_state()
            .update(&self.scope, &mut |s| s.replicas.retain(|r| r.id != id));
    }
}

/// Replicas one scope lists.
const MAX_LISTED: usize = 64;

/// What woke a replication link up.
enum Wake {
    Read(Result<Result<usize, std::io::Error>, tokio::time::error::Elapsed>),
    Shutdown,
    Ping,
    Feed(Result<FeedItem, RecvError>),
}

async fn ping_due(at: Option<Instant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

async fn feed(rx: &mut Option<broadcast::Receiver<FeedItem>>) -> Result<FeedItem, RecvError> {
    match rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

impl Session {
    /// `REPLCONF`: `capa eof` and `rdb-only` are remembered; the reply is the persona's for
    /// the option. `None`: an option the persona does not list (recordings answer).
    pub(super) fn replconf(&mut self, args: &[Bytes]) -> Option<Done> {
        let r = self.p.replication.clone()?;
        // Options come in pairs.
        if args.len().is_multiple_of(2) {
            let syntax = self.p.errors.syntax.clone();
            return Some(Done::reply(self.err(&syntax, "replconf", args)));
        }
        for pair in args.get(1..).unwrap_or(&[]).chunks(2) {
            let (k, v) = (arg(pair, 0), arg(pair, 1));
            if k.eq_ignore_ascii_case(b"capa") && v.eq_ignore_ascii_case(b"eof") {
                self.capa_eof = true;
            }
            if k.eq_ignore_ascii_case(b"rdb-only") {
                self.rdb_only = v == b"1";
            }
            if k.eq_ignore_ascii_case(b"listening-port") {
                self.replica_port = parse_int(v).and_then(|p| u16::try_from(p).ok());
            }
            if k.eq_ignore_ascii_case(b"ack")
                && let Some(offset) = parse_int(v).and_then(|n| u64::try_from(n).ok())
            {
                self.acknowledged(offset);
            }
        }
        let opt = lossy(arg(args, 1));
        let listed = r
            .replconf
            .iter()
            .find(|o| o.option.eq_ignore_ascii_case(&opt));
        if let Some(refused) = self.replconf_refusal(args) {
            return Some(refused);
        }
        let Some(o) = listed else {
            // The options the server knows and the persona lists no answer for.
            return self
                .p
                .data_types
                .core
                .is_some()
                .then(|| Done::reply(self.ok()));
        };
        Some(match &o.reply {
            Some(spec) => Done::reply(self.build(spec, &[])),
            None => Done {
                replies: vec![],
                outcome: Outcome::Silent,
                end: None,
                miss: false,
            },
        })
    }

    /// The captured refusals of `data_types.core`: an option the server does not know, and a
    /// port that is not a number.
    fn replconf_refusal(&mut self, args: &[Bytes]) -> Option<Done> {
        let p = Arc::clone(&self.p);
        let c = p.data_types.core.as_deref()?;
        const KNOWN: [&str; 8] = [
            "listening-port",
            "ip-address",
            "capa",
            "ack",
            "getack",
            "rdb-only",
            "rdb-filter-only",
            "rdb-channel",
        ];
        for pair in args.get(1..).unwrap_or(&[]).chunks(2) {
            let (k, v) = (arg(pair, 0), arg(pair, 1));
            if !KNOWN.iter().any(|x| k.eq_ignore_ascii_case(x.as_bytes())) {
                let vars = vec![("arg", lossy(k))];
                let reply = self.err_with(&c.replconf_unknown, "replconf", args, vars);
                return Some(Done::reply(reply));
            }
            let flag =
                k.eq_ignore_ascii_case(b"rdb-only") || k.eq_ignore_ascii_case(b"rdb-channel");
            if flag && let Some(range) = &c.replconf_flag_range {
                match parse_int(v) {
                    Some(0 | 1) => {}
                    Some(_) => {
                        return Some(Done::reply(self.err(range, "replconf", args)));
                    }
                    None => {
                        let e = &p.errors.not_integer;
                        return Some(Done::reply(self.err(e, "replconf", args)));
                    }
                }
            }
            if k.eq_ignore_ascii_case(b"rdb-filter-only")
                && let Some(spec) = &c.replconf_filter
                && !v.is_empty()
                && !v.eq_ignore_ascii_case(b"functions")
            {
                let vars = vec![("arg", lossy(v))];
                let reply = self.err_with(spec, "replconf", args, vars);
                return Some(Done::reply(reply));
            }
            if k.eq_ignore_ascii_case(b"listening-port") && parse_int(v).is_none() {
                return Some(Done::reply(self.err(
                    &p.errors.not_integer,
                    "replconf",
                    args,
                )));
            }
        }
        None
    }

    /// `PSYNC` and `SYNC`: a full resynchronisation. The payload follows once the reply is
    /// written (see [`Self::replicate`]). `None`: not answered here (inside `EXEC`).
    pub(super) fn sync_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let r = self.p.replication.clone()?;
        if self.exec_queue.is_some() {
            return None;
        }
        self.admin(&canon.to_ascii_uppercase(), args);
        if self.link.is_some() || self.sync.is_some() {
            return Some(match &r.resync {
                Some(s) => Done::reply(self.build(s, &[])),
                None => self.miss(canon, args),
            });
        }
        let diskless = if self.capa_eof {
            r.diskless.as_ref()
        } else {
            None
        };
        // Such a payload is prepared before anything is answered.
        let announce = canon == "psync" && diskless.is_some_and(|d| d.reply_after_delay);
        let first = r
            .new_replid
            .as_ref()
            .map_or_else(|| self.render(&r.replid, &[]), |t| self.render(t, &[]));
        let (replid, offset) = self.with_state(|s| {
            if s.replid.is_none() {
                s.replid = Some(first.clone());
            }
            s.sync_full = s.sync_full.saturating_add(1);
            s.forks = s.forks.saturating_add(1);
            (s.replid.clone().unwrap_or_default(), s.repl_offset)
        });
        self.extra_delay = r.fullresync_delay.draw(self.env.as_ref());
        let d = if canon == "psync" && !announce {
            let v: Vars = vec![("replid", replid.clone()), ("offset", offset.to_string())];
            Done::reply(self.build(&r.fullresync, &v))
        } else {
            Done::many(vec![])
        };
        self.sync = Some(Pending {
            replid,
            offset,
            announce,
        });
        Some(d)
    }

    /// `REPLCONF ACK` from an attached replica.
    fn acknowledged(&mut self, offset: u64) {
        let Some(link) = self.link.as_mut() else {
            return;
        };
        link.held = false;
        let (id, now) = (self.client_id, self.now_ms());
        self.with_state(|s| {
            if let Some(r) = s.replicas.iter_mut().find(|r| r.id == id) {
                r.ack = offset;
                r.ack_ms = now;
            }
        });
    }

    /// The attached replicas of the scope.
    pub(super) fn replicas(&self) -> Vec<Replica> {
        self.with_state(|s| s.replicas.clone())
    }

    /// The `INFO` lines of the attached replicas.
    pub(super) fn replica_lines(&self) -> String {
        let Some(line) = self
            .p
            .replication
            .as_ref()
            .and_then(|r| r.replica_line.as_ref())
        else {
            return String::new();
        };
        let now = self.now_ms();
        let lines: Vec<String> = self
            .replicas()
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let v: Vars = vec![
                    ("index", i.to_string()),
                    ("ip", r.ip.clone()),
                    ("port", r.port.to_string()),
                    ("offset", r.ack.to_string()),
                    ("lag", (now.saturating_sub(r.ack_ms) / 1000).to_string()),
                ];
                self.render(line, &v)
            })
            .collect();
        lines.join("\r\n")
    }

    /// `ROLE` of a master with replicas; `None`: the persona's reply as it is.
    pub(super) fn role_with_replicas(&self) -> Option<Reply> {
        let entry = self.p.replication.as_ref()?.replica_role.clone()?;
        let replicas = self.replicas();
        if replicas.is_empty() {
            return None;
        }
        let Reply::V(Value::Array(mut role)) = self.build(&self.p.replies.role, &[]) else {
            return None;
        };
        let entries = replicas
            .iter()
            .filter_map(|r| {
                let v: Vars = vec![
                    ("ip", r.ip.clone()),
                    ("port", r.port.to_string()),
                    ("offset", r.ack.to_string()),
                ];
                match self.build(&entry, &v) {
                    Reply::V(v) => Some(v),
                    Reply::Raw(_) => None,
                }
            })
            .collect();
        *role.last_mut()? = Value::Array(entries);
        Some(Reply::V(Value::Array(role)))
    }

    /// What an attached replica's command gets: `None` to answer it as usual.
    pub(super) fn link_rule(&self, args: &[Bytes]) -> Option<Done> {
        self.link.as_ref()?;
        let allowed = self.p.replication.as_ref()?.link_commands.as_ref()?;
        let listed = allowed.iter().any(|entry| {
            let mut words = entry.split_ascii_whitespace();
            words
                .by_ref()
                .zip(args.iter())
                .all(|(w, a)| a.eq_ignore_ascii_case(w.as_bytes()))
                && words.next().is_none()
                && args.len() >= entry.split_ascii_whitespace().count()
        });
        // `REPLCONF` runs: an acknowledgement is recorded.
        if listed && arg(args, 0).eq_ignore_ascii_case(b"replconf") {
            return None;
        }
        Some(Done {
            replies: vec![],
            outcome: Outcome::Silent,
            end: (!listed).then_some(EndReason::PolicyClose),
            miss: false,
        })
    }

    /// Waits `total`, writing the keepalive bytes every period meanwhile.
    async fn wait_keepalive(
        &mut self,
        total: Duration,
        keepalive: Option<(Vec<u8>, Duration, bool)>,
    ) -> Result<(), EndReason> {
        let end = Instant::now()
            .checked_add(total)
            .unwrap_or(self.deadline)
            .min(self.deadline);
        // Bytes also written at the start and at the end of a wait.
        let at_ends =
            keepalive.as_ref().is_some_and(|(_, _, at_ends)| *at_ends) && !total.is_zero();
        if at_ends && let Some((bytes, ..)) = &keepalive {
            self.out.extend_from_slice(bytes);
            self.flush().await;
        }
        loop {
            let now = Instant::now();
            // Nothing left to keep alive for a client that cannot be written to.
            if now >= end || self.unwritable.is_some() {
                return Ok(());
            }
            let left = end - now;
            let step = keepalive.as_ref().map_or(left, |(_, p, _)| (*p).min(left));
            let h = Arc::clone(&self.h);
            tokio::select! {
                () = tokio::time::sleep(step) => {}
                () = h.shutdown_signal() => return Err(EndReason::ServerShutdown),
            }
            if let Some((bytes, ..)) = &keepalive
                && (at_ends || Instant::now() < end)
            {
                self.out.extend_from_slice(bytes);
                self.flush().await;
            }
        }
    }

    /// Sends the payload of a full resynchronisation, then attaches the stream.
    pub(super) async fn replicate(&mut self, req: Pending) -> Result<(), EndReason> {
        let Some(r) = self.p.replication.clone() else {
            return Ok(());
        };
        let diskless = if self.capa_eof {
            r.diskless.as_ref()
        } else {
            None
        };
        let delay = diskless.map_or(r.payload_delay, |d| d.delay);
        let keepalive = r.keepalive.as_ref().and_then(|k| {
            Some((
                crate::parse_hex(&k.hex).ok()?,
                Duration::from_millis(k.period_ms.max(1)),
                k.immediately,
            ))
        });
        let wait = delay.draw(self.env.as_ref());
        self.wait_keepalive(wait, keepalive).await?;

        let offset = if req.announce {
            self.with_state(|s| s.repl_offset)
        } else {
            req.offset
        };
        let vars: Vars = vec![("replid", req.replid), ("offset", offset.to_string())];
        if req.announce {
            let reply = self.build(&r.fullresync, &vars);
            let mut out = std::mem::take(&mut self.out);
            self.encode(&reply, &mut out);
            self.out = out;
        }
        let aux = if r.aux.is_empty() {
            &self.p.persistence.aux
        } else {
            &r.aux
        };
        let header = RdbHeader {
            version: self.p.persistence.rdb_version.clone(),
            aux: aux
                .iter()
                .map(|(k, t)| (k.clone(), self.render(t, &vars)))
                .collect(),
            checksum: self.p.persistence.checksum,
        };
        let enc = self.rdb_encoding();
        let dump = self.ordered_dump();
        // Writes from here on reach the replica through the stream.
        let rx = if r.propagate.is_some() && !self.rdb_only {
            let scope = self.scope();
            self.h.shared_state().subscribe(&scope)
        } else {
            None
        };
        let max = r.max_payload_bytes;
        let mut payload = Vec::new();
        let mut over = false;
        let zset = self.rdb_zset_limits();
        let keys = rdb::write_slots(&header, &enc, zset, &dump, &mut |chunk| {
            if over || payload.len().saturating_add(chunk.len()) > max {
                over = true;
            } else {
                payload.extend_from_slice(chunk);
            }
        });
        if over {
            self.anomaly(AnomalyKind::PayloadLimit, format!("view over {max} bytes"));
            return Err(EndReason::OutputLimit);
        }
        let sha = hex::encode(Sha256::digest(&payload));
        let mut out = Vec::with_capacity(payload.len().saturating_add(96));
        if let Some(d) = diskless {
            let mark = self.render(&d.mark, &[]);
            out.extend_from_slice(b"$EOF:");
            out.extend_from_slice(mark.as_bytes());
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&payload);
            out.extend_from_slice(mark.as_bytes());
        } else {
            out.extend_from_slice(format!("${}\r\n", payload.len()).as_bytes());
            out.extend_from_slice(&payload);
        }
        self.out.extend_from_slice(&out);
        self.flush().await;
        if diskless.is_none() {
            // A disk-based payload is a save.
            self.count_save(false);
        }
        self.anomaly(
            AnomalyKind::ReplicaSync,
            format!(
                "{} payload, {} bytes, {keys} keys, sha256 {sha}",
                if diskless.is_some() {
                    "diskless"
                } else {
                    "disk"
                },
                payload.len()
            ),
        );
        if self.rdb_only {
            return Ok(());
        }
        let (next_ping, period, ping) = match &r.ping {
            Some(pg) => (
                Instant::now().checked_add(pg.first.draw(self.env.as_ref())),
                Duration::from_millis(pg.period_ms.max(1)),
                pg.command.iter().map(|c| Bytes::from(c.clone())).collect(),
            ),
            None => (None, Duration::from_secs(1), Vec::new()),
        };
        let listed = Listed {
            h: Arc::clone(&self.h),
            scope: self.scope(),
            id: self.client_id,
        };
        let entry = Replica {
            id: self.client_id,
            ip: self.conn.peer.ip().to_string(),
            port: self.replica_port.unwrap_or(0),
            ack: 0,
            ack_ms: self.now_ms(),
        };
        self.with_state(|s| {
            if s.replicas.len() < MAX_LISTED {
                s.replicas.push(entry);
            }
        });
        self.link = Some(Link {
            next_ping,
            period,
            ping,
            rx,
            db: None,
            held: diskless.is_some_and(|d| d.stream_after_ack),
            waiting: VecDeque::new(),
            waiting_bytes: 0,
            _listed: listed,
        });
        Ok(())
    }

    /// Reads on a replication link, sending the stream while waiting. Returns the bytes read.
    pub(super) async fn link_read(
        &mut self,
        until: Instant,
        reason: EndReason,
    ) -> Result<usize, EndReason> {
        let Some(mut link) = self.link.take() else {
            return Err(reason);
        };
        let res = loop {
            let h = Arc::clone(&self.h);
            let next = (!link.held).then(|| link.waiting.pop_front()).flatten();
            let wake = if let Some(item) = next {
                Wake::Feed(Ok(item))
            } else {
                tokio::select! {
                    r = tokio::time::timeout_at(until, self.io.read(&mut self.rbuf)) => {
                        Wake::Read(r)
                    }
                    () = h.shutdown_signal() => Wake::Shutdown,
                    () = ping_due(link.next_ping), if !link.held => Wake::Ping,
                    m = feed(&mut link.rx) => Wake::Feed(m),
                }
            };
            match wake {
                // Taken out of the feed, which would keep it in memory for this replica alone.
                Wake::Feed(Ok(item)) if link.held => {
                    let len: usize = item.argv.iter().map(|a| a.len().saturating_add(32)).sum();
                    link.waiting_bytes = link.waiting_bytes.saturating_add(len);
                    if link.waiting_bytes > self.p.limits.max_output_buffer {
                        break Err(EndReason::OutputLimit);
                    }
                    link.waiting.push_back(item);
                    continue;
                }
                Wake::Read(Err(_)) => break Err(reason.clone()),
                Wake::Read(Ok(Ok(0))) => break Err(EndReason::ClientClosed),
                Wake::Read(Ok(Ok(n))) => break Ok(n),
                Wake::Read(Ok(Err(e))) => break Err(io_reason(&e)),
                Wake::Shutdown => break Err(EndReason::ServerShutdown),
                Wake::Ping => {
                    link.next_ping = link
                        .next_ping
                        .and_then(|t| t.checked_add(link.period))
                        .map(|t| t.max(Instant::now()));
                    let len = resp_len(&link.ping);
                    resp_command(&link.ping, &mut self.out);
                    self.with_state(|s| s.repl_offset = s.repl_offset.saturating_add(len));
                }
                Wake::Feed(Ok(item)) => {
                    if item.origin != self.client_id {
                        if link.db != Some(item.db)
                            && let Some(pr) = self
                                .p
                                .replication
                                .as_ref()
                                .and_then(|r| r.propagate.as_ref())
                        {
                            let v: Vars = vec![("db", item.db.to_string())];
                            let sel: Vec<Bytes> = pr
                                .select
                                .iter()
                                .map(|t| Bytes::from(self.render(t, &v)))
                                .collect();
                            resp_command(&sel, &mut self.out);
                        }
                        link.db = Some(item.db);
                        resp_command(&item.argv, &mut self.out);
                    }
                }
                Wake::Feed(Err(RecvError::Lagged(n))) => {
                    self.anomaly(AnomalyKind::ReplicaLagged, format!("{n} commands skipped"));
                }
                Wake::Feed(Err(RecvError::Closed)) => link.rx = None,
            }
            if self.out.len() >= self.p.limits.max_output_buffer {
                break Err(EndReason::OutputLimit);
            }
            self.flush().await;
            if let Some(e) = &self.unwritable {
                break Err(e.clone());
            }
        };
        self.link = Some(link);
        res
    }
}
