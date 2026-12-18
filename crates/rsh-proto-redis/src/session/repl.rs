//! Replication as a master (`persona.replication`): `REPLCONF`, `PSYNC` and `SYNC`, the full
//! resynchronisation payload serialised from the connection's view of the keyspace, then the
//! replication stream (periodic `ping`, writes of the scope's other connections).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;

use super::server::{resp_command, resp_len};
use super::{Done, Session, Vars, arg, io_reason, lossy};
use crate::events::{AnomalyKind, EndReason, Outcome};
use crate::rdb::{self, RdbHeader};
use crate::state::FeedItem;

/// A full resynchronisation answered, its payload not sent yet.
#[derive(Debug)]
pub(super) struct Pending {
    replid: String,
    offset: u64,
}

/// An attached replica's stream.
pub(super) struct Link {
    next_ping: Option<Instant>,
    period: Duration,
    ping: Vec<Bytes>,
    rx: Option<broadcast::Receiver<FeedItem>>,
    /// Database of the last command sent.
    db: Option<u32>,
}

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
        for pair in args.get(1..).unwrap_or(&[]).chunks(2) {
            let (k, v) = (arg(pair, 0), arg(pair, 1));
            if k.eq_ignore_ascii_case(b"capa") && v.eq_ignore_ascii_case(b"eof") {
                self.capa_eof = true;
            }
            if k.eq_ignore_ascii_case(b"rdb-only") {
                self.rdb_only = v == b"1";
            }
        }
        let opt = lossy(arg(args, 1));
        let o = r
            .replconf
            .iter()
            .find(|o| o.option.eq_ignore_ascii_case(&opt))?;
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
        let d = if canon == "psync" {
            let v: Vars = vec![("replid", replid.clone()), ("offset", offset.to_string())];
            Done::reply(self.build(&r.fullresync, &v))
        } else {
            Done::many(vec![])
        };
        self.sync = Some(Pending { replid, offset });
        Some(d)
    }

    /// Waits `total`, writing the keepalive bytes every period meanwhile.
    async fn wait_keepalive(
        &mut self,
        total: Duration,
        keepalive: Option<(Vec<u8>, Duration)>,
    ) -> Result<(), EndReason> {
        let end = Instant::now()
            .checked_add(total)
            .unwrap_or(self.deadline)
            .min(self.deadline);
        loop {
            let now = Instant::now();
            if now >= end {
                return Ok(());
            }
            let left = end - now;
            let step = keepalive.as_ref().map_or(left, |(_, p)| (*p).min(left));
            let h = Arc::clone(&self.h);
            tokio::select! {
                () = tokio::time::sleep(step) => {}
                () = h.shutdown_signal() => return Err(EndReason::ServerShutdown),
            }
            if let Some((bytes, _)) = &keepalive
                && Instant::now() < end
            {
                self.out.extend_from_slice(bytes);
                self.flush().await?;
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
            ))
        });
        let wait = delay.draw(self.env.as_ref());
        self.wait_keepalive(wait, keepalive).await?;

        let vars: Vars = vec![("replid", req.replid), ("offset", req.offset.to_string())];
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
        let keys = rdb::write_encoded(&header, &enc, &dump, &mut |chunk| {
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
        self.flush().await?;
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
        self.link = Some(Link {
            next_ping,
            period,
            ping,
            rx,
            db: None,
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
            let wake = tokio::select! {
                r = tokio::time::timeout_at(until, self.io.read(&mut self.rbuf)) => Wake::Read(r),
                () = h.shutdown_signal() => Wake::Shutdown,
                () = ping_due(link.next_ping) => Wake::Ping,
                m = feed(&mut link.rx) => Wake::Feed(m),
            };
            match wake {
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
            if let Err(e) = self.flush().await {
                break Err(e);
            }
        };
        self.link = Some(link);
        res
    }
}
