//! Oplocks, leases and durable handles (MS-SMB2 3.3.5.9, 3.3.4.6, 3.3.4.7, 3.3.5.22).
//!
//! Conflicts are tracked between the opens of one connection, and between the connections that
//! share a [`crate::CachingScope`]. So are share modes (MS-FSA 2.1.5.1.2), and the `CREATE`s
//! that wait for a break to be acknowledged.

use std::time::Duration;

use tokio::time::Instant;

use super::path::parse_create_name;
use super::{Conn, FrameOutcome, Lease, Open, Reply, Request, nt};
use crate::events::{AnomalyKind, SmbEvent};
use crate::fs::OpenId;
use crate::scope::{Conflict, Delivery, Done, Holding, LeaseId, Others, Sharing};
use crate::smb2::{self, FileId, Header, cmd, flags, msg};
use crate::wire::{Put, Reader, from_utf16le};

/// `SMB2_OPLOCK_LEVEL_*`.
pub(crate) const LEVEL_NONE: u8 = 0x00;
pub(crate) const LEVEL_II: u8 = 0x01;
pub(crate) const LEVEL_EXCLUSIVE: u8 = 0x08;
pub(crate) const LEVEL_BATCH: u8 = 0x09;
pub(crate) const LEVEL_LEASE: u8 = 0xFF;

/// `SMB2_LEASE_*_CACHING`.
const LEASE_R: u32 = 0x1;
const LEASE_H: u32 = 0x2;
const LEASE_W: u32 = 0x4;

/// `SMB2_LEASE_FLAG_BREAK_IN_PROGRESS`.
const LEASE_FLAG_BREAKING: u32 = 0x0000_0002;
/// `SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET`.
const LEASE_FLAG_PARENT_SET: u32 = 0x0000_0004;
/// `SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED`.
const BREAK_ACK_REQUIRED: u32 = 0x0000_0001;

/// The access rights an open may hold without disturbing anyone's caching: a "stat open"
/// (`FILE_READ_ATTRIBUTES`, `FILE_WRITE_ATTRIBUTES`, `SYNCHRONIZE`).
const STAT_ACCESS: u32 = 0x0000_0080 | 0x0000_0100 | 0x0010_0000;

fn is_stat_open(access: u32) -> bool {
    access & !STAT_ACCESS == 0
}

/// The state of a lease that holds `current` after a request for `asked`. A lease is upgraded
/// only by a request for a strict superset of what it holds that can be granted whole (MS-SMB2
/// 3.3.5.9.8); a new one (`current` 0) gets what can be shared of the request.
fn next_lease_state(current: u32, asked: u32, others: bool) -> u32 {
    // Write caching is never shared.
    let shareable = if others {
        valid_state(asked & !LEASE_W)
    } else {
        asked
    };
    if current == 0 {
        shareable
    } else if asked & current == current && shareable == asked {
        asked
    } else {
        current
    }
}

/// Strength of an oplock level, for comparisons (unknown levels count as none).
fn rank(level: u8) -> u8 {
    match level {
        LEVEL_II => 1,
        LEVEL_EXCLUSIVE => 2,
        LEVEL_BATCH => 3,
        _ => 0,
    }
}

/// A lease state reduced to one of the valid combinations (none, R, RH, RW, RWH).
fn valid_state(s: u32) -> u32 {
    if s & LEASE_R == 0 {
        0
    } else {
        s & (LEASE_R | LEASE_H | LEASE_W)
    }
}

/// Largest `CREATE` kept while it waits; a longer one does not wait.
const MAX_PARKED_BYTES: usize = 64 * 1024;
/// How often a waiting `CREATE` looks again before it only waits for its deadline.
const MAX_LOOKS: u8 = 8;

/// A new open, before anything of it is done.
pub(crate) struct Newcomer<'a> {
    /// [`Open::file_key`] of the file.
    pub(crate) file: &'a str,
    /// `RequestedOplockLevel` and the create contexts.
    pub(crate) requested: u8,
    pub(crate) contexts: &'a [(Vec<u8>, Vec<u8>)],
    pub(crate) sharing: Sharing,
    /// The open replaces the content.
    pub(crate) truncating: bool,
    /// The file is there already.
    pub(crate) exists: bool,
}

/// What becomes of a new open.
pub(crate) enum Arbitration {
    /// Made now, beside the file's other opens.
    Open(Others),
    /// Refused with this status.
    Refused(u32),
    /// Waits for breaks to be acknowledged.
    Wait {
        file: String,
        lease_key: Option<[u8; 16]>,
        others: Vec<Delivery>,
    },
}

/// A `CREATE` answered `STATUS_PENDING`, to be run again.
pub(crate) struct ParkedCreate {
    pub(crate) hdr: Header,
    msg: Vec<u8>,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    encrypted: bool,
    pub(crate) async_id: u64,
    file: String,
    lease_key: Option<[u8; 16]>,
    /// The other connections that have to give something up first.
    others: Vec<Delivery>,
    pub(crate) deadline: Instant,
    looks: u8,
}

/// An open or a lease whose break has not been acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    Open(u64),
    Lease([u8; 16]),
}

/// `now` plus `ms` milliseconds; "about a century" when that is past the clock.
fn later(now: Instant, ms: u64) -> Instant {
    now.checked_add(Duration::from_millis(ms))
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 86_400)))
        .unwrap_or(now)
}

/// An `SMB2_CREATE_REQUEST_LEASE` (`RqLs`) context, version 1 or 2.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LeaseRequest {
    pub(crate) key: [u8; 16],
    pub(crate) state: u32,
    /// Version 2: parent lease key (when flagged) and epoch.
    pub(crate) v2: Option<(Option<[u8; 16]>, u16)>,
}

fn parse_lease(data: &[u8]) -> Option<LeaseRequest> {
    let mut r = Reader::new(data);
    let key = r.array::<16>()?;
    let state = r.u32()?;
    let lflags = r.u32()?;
    let _duration = r.u64()?;
    let v2 = if data.len() >= 52 {
        let parent = r.array::<16>()?;
        let epoch = r.u16()?;
        Some((
            (lflags & LEASE_FLAG_PARENT_SET != 0).then_some(parent),
            epoch,
        ))
    } else {
        None
    };
    Some(LeaseRequest { key, state, v2 })
}

/// Caching granted to a new open.
pub(crate) struct CachingGrant {
    /// `OplockLevel` of the `CREATE` response.
    pub(crate) response_level: u8,
    /// Oplock level held by the open (0 with a lease).
    pub(crate) oplock: u8,
    pub(crate) lease_key: Option<[u8; 16]>,
    /// Body of the `RqLs` response context.
    pub(crate) lease_context: Option<Vec<u8>>,
    /// Batch oplock or handle-caching lease: what a durable handle needs.
    pub(crate) handle_caching: bool,
}

impl CachingGrant {
    fn fixed(level: u8) -> Self {
        Self {
            response_level: level,
            oplock: LEVEL_NONE,
            lease_key: None,
            lease_context: None,
            handle_caching: false,
        }
    }
}

fn find_context<'a>(contexts: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> Option<&'a [u8]> {
    contexts
        .iter()
        .find(|(n, _)| n.as_slice() == name)
        .map(|(_, d)| d.as_slice())
}

/// One open or lease that caches a file, and how it must be broken.
enum Holder {
    Oplock { volatile: u64, to: u8 },
    Lease { key: [u8; 16], to: u32 },
}

impl Conn {
    /// Settles a new open with the file's other opens: share modes, the breaks it causes, and
    /// whether it has to wait for them.
    pub(crate) fn arbitrate(&mut self, new: &Newcomer<'_>) -> Arbitration {
        let p = self.persona.clone();
        let op = p.files.oplocks.filter(|_| self.neg.is_some());
        let violation = p.status.sharing_violation.filter(|_| new.exists);
        if op.is_none() && violation.is_none() {
            return Arbitration::Open(Others::default());
        }
        let lease = match op {
            Some(_) if new.requested == LEVEL_LEASE => {
                find_context(new.contexts, b"RqLs").and_then(parse_lease)
            }
            _ => None,
        };
        let own_key = lease.map(|l| l.key);
        if own_key.is_some_and(|k| self.leases.get(&k).is_some_and(|e| e.file != new.file)) {
            // MS-SMB2 3.3.5.9.8: a lease key names one file.
            return Arbitration::Refused(p.status.invalid_parameter);
        }
        let lease_id = own_key.and_then(|key| self.lease_id(key));
        // An attribute-only open disturbs nobody, unless it truncates.
        let stat = is_stat_open(new.sharing.access) && !new.truncating;
        let holding = Holding {
            file: new.file.to_owned(),
            lease: lease_id,
            stat: stat && lease_id.is_none(),
            exclusive: false,
            handle: false,
            breaking: false,
            sharing: new.sharing,
        };
        let mut others = Others::default();
        for o in self.opens.values() {
            if o.file_key().as_deref() == Some(new.file) {
                others.see(&self.holding(new.file, o), &holding);
            }
        }
        if let Some(scope) = &self.scope {
            let elsewhere = scope.claim(holding, violation.is_some());
            // The claim lasts until the scope hears what this connection really holds.
            self.scope_dirty = true;
            others.any |= elsewhere.any;
            others.exclusive |= elsewhere.exclusive;
            others.breaking |= elsewhere.breaking;
            others.clash |= elsewhere.clash;
            others.clash_cached |= elsewhere.clash_cached;
        }
        let clash = violation.is_some() && others.clash;
        let breaks = op.is_some_and(|o| o.send_breaks);
        // A holder that caches its handle is told first, and may close (MS-FSA 2.1.5.1.2).
        if clash
            && !(breaks && others.clash_cached)
            && let Some(status) = violation
        {
            return Arbitration::Refused(status);
        }
        let waits = breaks
            && op.is_some_and(|o| o.ack_timeout_ms > 0)
            && self.may_wait
            && (self.resuming.is_some()
                || self.parked.len() < p.limits.max_waiting_creates as usize);
        let blocking = clash || (!stat && (others.exclusive || others.breaking));
        let mut told = Vec::new();
        if let Some(op) = op
            && breaks
            && ((others.any && !stat) || clash)
        {
            if new.truncating {
                self.break_all(new.file, own_key);
            } else {
                if clash {
                    self.break_handles(new.file, own_key, new.sharing, op.max_level);
                }
                if !stat {
                    self.break_writers(new.file, own_key, op.max_level);
                }
            }
            if let Some(scope) = &self.scope {
                told = scope.publish(new.file, || Conflict::Opened {
                    file: new.file.to_owned(),
                    lease: lease_id,
                    truncated: new.truncating,
                    asks: clash.then_some(new.sharing),
                    waits: waits && blocking,
                });
            }
        }
        if waits
            && blocking
            && (self.breaking_besides(new.file, own_key)
                || !told.is_empty()
                || others.exclusive
                || others.breaking)
        {
            return Arbitration::Wait {
                file: new.file.to_owned(),
                lease_key: own_key,
                others: told,
            };
        }
        self.delivering.extend(told);
        match violation {
            Some(status) if others.clash => Arbitration::Refused(status),
            _ => Arbitration::Open(others),
        }
    }

    /// Decides the oplock or lease of a new open of `file` (an [`Open::file_key`]) that
    /// [`Conn::arbitrate`] found beside `others`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grant_caching(
        &mut self,
        file: &str,
        is_directory: bool,
        requested: u8,
        contexts: &[(Vec<u8>, Vec<u8>)],
        access: u32,
        session_id: u64,
        tree_id: u32,
        truncated: bool,
        others: Others,
    ) -> CachingGrant {
        let p = self.persona.clone();
        let Some(op) = p.files.oplocks else {
            return CachingGrant::fixed(p.files.oplock_level);
        };
        let Some(neg) = self.neg.as_ref() else {
            return CachingGrant::fixed(LEVEL_NONE);
        };
        let (dialect, caps) = (neg.dialect, neg.entry.capabilities);
        let lease = if requested == LEVEL_LEASE {
            find_context(contexts, b"RqLs").and_then(parse_lease)
        } else {
            None
        };
        // An attribute-only open disturbs nobody, unless it truncates.
        let stat = is_stat_open(access) && !truncated;
        // Write caching that this open does not break leaves nothing for it to cache.
        let shut_out = stat && others.exclusive;
        // A file with byte-range locks gives no new read caching (MS-FSA 2.1.5.17).
        let locked = self.locks.any_locked(file);
        let others = others.any;
        if requested == LEVEL_LEASE {
            let Some(l) = lease else {
                return CachingGrant::fixed(LEVEL_NONE);
            };
            if dialect < 0x0210 || caps & smb2::CAP_LEASING == 0 {
                return CachingGrant::fixed(LEVEL_NONE);
            }
            let v2 = l.v2.filter(|_| dialect >= 0x0300);
            let allowed = if shut_out {
                0
            } else if is_directory {
                if v2.is_some() && caps & smb2::CAP_DIRECTORY_LEASING != 0 {
                    op.directory_lease_states & (LEASE_R | LEASE_H)
                } else {
                    0
                }
            } else {
                op.file_lease_states
            };
            if allowed == 0 && !shut_out {
                return CachingGrant::fixed(LEVEL_NONE);
            }
            // A lease is held even when nothing of the request can be granted: later requests
            // with its key upgrade it.
            let asked = valid_state(l.state & allowed);
            let (parent, epoch) = v2.unwrap_or((None, 0));
            let entry = self.leases.entry(l.key).or_insert_with(|| Lease {
                file: file.to_owned(),
                state: 0,
                breaking_to: None,
                read_break_due: false,
                epoch,
                version2: v2.is_some(),
                session_id,
                tree_id,
            });
            if entry.breaking_to.is_none() {
                let mut state = next_lease_state(entry.state, asked, others);
                if locked {
                    state &= entry.state | LEASE_H;
                }
                if state != entry.state {
                    entry.state = state;
                    entry.epoch = entry.epoch.wrapping_add(1);
                }
            }
            let mut lflags = if entry.breaking_to.is_some() {
                LEASE_FLAG_BREAKING
            } else {
                0
            };
            let mut ctx = Vec::with_capacity(52);
            ctx.put_slice(&l.key);
            ctx.put_u32(entry.state);
            if entry.version2 {
                if parent.is_some() {
                    lflags |= LEASE_FLAG_PARENT_SET;
                }
                ctx.put_u32(lflags);
                ctx.put_u64(0);
                ctx.put_slice(&parent.unwrap_or([0u8; 16]));
                ctx.put_u16(entry.epoch);
                ctx.put_u16(0);
            } else {
                ctx.put_u32(lflags);
                ctx.put_u64(0);
            }
            let handle_caching = entry.state & LEASE_H != 0;
            return CachingGrant {
                response_level: LEVEL_LEASE,
                oplock: LEVEL_NONE,
                lease_key: Some(l.key),
                lease_context: Some(ctx),
                handle_caching,
            };
        }
        if is_directory || rank(requested) == 0 || shut_out {
            return CachingGrant::fixed(LEVEL_NONE);
        }
        let mut level = if rank(requested) <= rank(op.max_level) {
            requested
        } else {
            op.max_level
        };
        if others {
            // Exclusive and batch oplocks need the only open of the file.
            level = if rank(level) >= 1 && rank(op.max_level) >= 1 {
                LEVEL_II
            } else {
                LEVEL_NONE
            };
        }
        if locked && level == LEVEL_II {
            level = LEVEL_NONE;
        }
        CachingGrant {
            response_level: level,
            oplock: level,
            lease_key: None,
            lease_context: None,
            handle_caching: level == LEVEL_BATCH,
        }
    }

    /// Answers a `CREATE` that waits with the interim `STATUS_PENDING` and keeps it.
    pub(crate) fn park(
        &mut self,
        req: &Request<'_>,
        file: String,
        lease_key: Option<[u8; 16]>,
        others: Vec<Delivery>,
    ) -> Reply {
        let (async_id, deadline, looks) = match self.resuming.take() {
            Some(again) => again,
            None => {
                let ack = self.persona.files.oplocks.map_or(0, |o| o.ack_timeout_ms);
                // The holder gives up on its own acknowledgement first.
                let wait =
                    u64::from(ack).saturating_add(u64::from(self.persona.limits.break_delivery_ms));
                self.counters.async_id = self.counters.async_id.wrapping_add(1);
                (self.counters.async_id, later(Instant::now(), wait), 0)
            }
        };
        self.parked.push(ParkedCreate {
            hdr: req.hdr.clone(),
            msg: req.msg.to_vec(),
            session_id: req.session_id,
            tree_id: req.tree_id,
            encrypted: self.encrypt_for.is_some(),
            async_id,
            file,
            lease_key,
            others,
            deadline,
            looks,
        });
        let mut r = Reply::with_status(nt::PENDING, self.pending_body());
        r.async_id = Some(async_id);
        r.no_sign = true;
        r
    }

    /// Whether a `CREATE` of this request may be answered later.
    pub(crate) fn may_park(&self, req: &Request<'_>) -> bool {
        self.may_wait && req.msg.len() <= MAX_PARKED_BYTES
    }

    /// Runs again the waiting `CREATE`s that have nothing left to wait for.
    pub(crate) async fn resume_parked(&mut self, now: Instant) {
        if self.parked.is_empty() {
            return;
        }
        for mut p in std::mem::take(&mut self.parked) {
            let expired = p.deadline <= now;
            let gone = !self
                .sessions
                .get(&p.session_id)
                .is_some_and(|s| s.trees.contains_key(&p.tree_id));
            let ready = p.looks < MAX_LOOKS
                && !p.others.iter_mut().any(Delivery::pending)
                && !self.breaking_besides(&p.file, p.lease_key);
            if !(expired || gone || ready) {
                self.parked.push(p);
                continue;
            }
            if expired && let Some(scope) = &self.scope {
                scope.give_up_on(&mut p.others);
            }
            let req = Request {
                hdr: p.hdr.clone(),
                msg: &p.msg,
                session_id: p.session_id,
                tree_id: p.tree_id,
                chain_file: None,
            };
            if gone {
                self.abandon_create(&p, self.persona.status.network_name_deleted);
                continue;
            }
            self.resuming = Some((p.async_id, p.deadline, p.looks.saturating_add(1)));
            self.may_wait = !expired;
            self.encrypt_for = p.encrypted.then_some(p.session_id);
            let reply = self.create(&req).await;
            self.may_wait = false;
            self.resuming = None;
            self.encrypt_for = None;
            if reply.status != nt::PENDING {
                self.complete_create(&p, reply);
            }
        }
    }

    /// Ends the waiting `CREATE`s that `which` picks with `status`.
    pub(crate) fn abandon_creates(&mut self, which: impl Fn(&ParkedCreate) -> bool, status: u32) {
        let (over, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.parked)
            .into_iter()
            .partition(which);
        self.parked = waiting;
        for p in over {
            self.abandon_create(&p, status);
        }
    }

    /// Ends a `CREATE` that waited with `status`, and reports it like any other refused open.
    pub(crate) fn abandon_create(&mut self, p: &ParkedCreate, status: u32) {
        let share = self
            .sessions
            .get(&p.session_id)
            .and_then(|s| s.trees.get(&p.tree_id))
            .map(|t| t.share_name.clone());
        if let Some(c) = msg::parse_create(&p.msg, 16) {
            let name = from_utf16le(&c.name);
            let path = parse_create_name(&name).map_or(name, |path| path.to_string());
            self.counters.open = self.counters.open.wrapping_add(1);
            self.emit(SmbEvent::FileOpen {
                open: OpenId(self.counters.open),
                session_id: p.session_id,
                share: share.unwrap_or_default(),
                path,
                desired_access: c.desired_access,
                disposition: c.disposition,
                options: c.options,
                directory: false,
                action: None,
                status,
            });
        }
        // Protected as its request was, not as the request that ends it.
        let encrypt_for =
            std::mem::replace(&mut self.encrypt_for, p.encrypted.then_some(p.session_id));
        self.complete_create(p, Reply::err(status));
        self.encrypt_for = encrypt_for;
    }

    /// Queues the final asynchronous response of a `CREATE` that waited.
    pub(crate) fn complete_create(&mut self, p: &ParkedCreate, reply: Reply) {
        let h = Header {
            status: reply.status,
            credits: 0,
            flags: flags::SERVER_TO_REDIR | flags::ASYNC,
            next_command: 0,
            async_id: p.async_id,
            tree_id: p.tree_id,
            session_id: p.session_id,
            signature: [0; 16],
            ..p.hdr.clone()
        };
        let mut m = Vec::with_capacity(smb2::HEADER_LEN + reply.body.len());
        h.encode(&mut m);
        m.extend_from_slice(&reply.body);
        let seal = self.seal_for_open(p.session_id, p.tree_id, p.encrypted);
        let sign = self.response_key(p.session_id, p.hdr.flags & flags::SIGNED != 0);
        let m = self.finish_out_of_band(m, seal, sign);
        self.async_out.push(m);
    }

    /// Whether an open holds write caching of its file.
    fn caches_writes(&self, o: &Open) -> bool {
        match o.lease_key {
            Some(k) => self
                .leases
                .get(&k)
                .is_some_and(|l| l.state & LEASE_W != 0 && l.breaking_to.is_none()),
            None => rank(o.oplock) >= 2 && o.oplock_breaking_to.is_none(),
        }
    }

    /// Whether an open may close its handle when told to (a batch oplock or a lease with
    /// handle caching).
    fn caches_handle(&self, o: &Open) -> bool {
        match o.lease_key {
            Some(k) => self.leases.get(&k).is_some_and(|l| l.state & LEASE_H != 0),
            None => rank(o.oplock) >= 3,
        }
    }

    /// An open of `file` as other opens see it. One that only reads attributes and caches
    /// nothing is a "stat open": caching is not shared with it.
    fn holding(&self, file: &str, o: &Open) -> Holding {
        let lease = o.lease_key.and_then(|key| self.lease_id(key));
        let breaking = match o.lease_key {
            Some(k) => self.leases.get(&k).is_some_and(|l| l.breaking_to.is_some()),
            None => o.oplock_breaking_to.is_some(),
        };
        Holding {
            file: file.to_owned(),
            lease,
            stat: lease.is_none() && o.oplock == LEVEL_NONE && is_stat_open(o.granted),
            exclusive: self.caches_writes(o),
            handle: self.caches_handle(o),
            breaking,
            sharing: Sharing {
                access: o.granted,
                share: o.share,
            },
        }
    }

    /// The refusal of a deletion or rename of `file` (an [`Open::file_key`]) that names no
    /// open, when an open does not share it (share modes).
    pub(crate) fn pinned(&self, file: &str) -> Option<u32> {
        let status = self.persona.status.sharing_violation?;
        let wanted = Sharing {
            access: super::file::access::DELETE,
            share: 0x7,
        };
        let here = self.opens.values().any(|o| {
            let held = Sharing {
                access: o.granted,
                share: o.share,
            };
            o.file_key().as_deref() == Some(file) && held.clashes(wanted)
        });
        (here || self.scope.as_ref().is_some_and(|s| s.pins(file))).then_some(status)
    }

    /// Whether a break of `file` outside lease `key` is still to be acknowledged.
    fn breaking_besides(&self, file: &str, key: Option<[u8; 16]>) -> bool {
        self.opens
            .values()
            .any(|o| o.oplock_breaking_to.is_some() && o.file_key().as_deref() == Some(file))
            || self
                .leases
                .iter()
                .any(|(k, l)| Some(*k) != key && l.file == file && l.breaking_to.is_some())
    }

    /// Breaks the handle caching of the opens of `file` outside lease `key` that do not share
    /// what `sharing` asks: batch oplocks, and leases down to read caching.
    fn break_handles(
        &mut self,
        file: &str,
        key: Option<[u8; 16]>,
        sharing: Sharing,
        max_level: u8,
    ) {
        let to_oplock = if rank(max_level) >= 1 {
            LEVEL_II
        } else {
            LEVEL_NONE
        };
        let mut holders = Vec::new();
        let mut keys = Vec::new();
        for (v, o) in &self.opens {
            let held = Sharing {
                access: o.granted,
                share: o.share,
            };
            if o.file_key().as_deref() != Some(file) || !held.clashes(sharing) {
                continue;
            }
            match o.lease_key {
                Some(k) if Some(k) != key && !keys.contains(&k) => keys.push(k),
                None if rank(o.oplock) >= 3 && o.oplock_breaking_to.is_none() => {
                    holders.push(Holder::Oplock {
                        volatile: *v,
                        to: to_oplock,
                    });
                }
                _ => {}
            }
        }
        for k in keys {
            if let Some(l) = self.leases.get(&k)
                && l.breaking_to.is_none()
                && l.state & LEASE_H != 0
            {
                holders.push(Holder::Lease {
                    key: k,
                    to: valid_state(l.state & !(LEASE_H | LEASE_W)),
                });
            }
        }
        for h in holders {
            self.send_break(h);
        }
    }

    /// Breaks every oplock and lease of `file` outside lease `key` to nothing: its content was
    /// replaced.
    fn break_all(&mut self, file: &str, key: Option<[u8; 16]>) {
        let mut holders = Vec::new();
        for (v, o) in &self.opens {
            if o.oplock_breaking_to.is_none()
                && rank(o.oplock) >= 1
                && o.file_key().as_deref() == Some(file)
            {
                holders.push(Holder::Oplock {
                    volatile: *v,
                    to: LEVEL_NONE,
                });
            }
        }
        for (k, l) in &self.leases {
            if Some(*k) != key && l.file == file && l.breaking_to.is_none() && l.state != 0 {
                holders.push(Holder::Lease { key: *k, to: 0 });
            }
        }
        for h in holders {
            self.send_break(h);
        }
    }

    /// Breaks the write caching of `file` held outside lease `key`: exclusive and batch oplocks
    /// to Level II (or none when the persona grants no Level II), leases to their state without
    /// write caching.
    fn break_writers(&mut self, file: &str, key: Option<[u8; 16]>, max_level: u8) {
        let to_oplock = if rank(max_level) >= 1 {
            LEVEL_II
        } else {
            LEVEL_NONE
        };
        let mut holders = Vec::new();
        for (v, o) in &self.opens {
            if o.oplock_breaking_to.is_none()
                && rank(o.oplock) >= 2
                && o.file_key().as_deref() == Some(file)
            {
                holders.push(Holder::Oplock {
                    volatile: *v,
                    to: to_oplock,
                });
            }
        }
        for (k, l) in &self.leases {
            if Some(*k) != key
                && l.file == file
                && l.breaking_to.is_none()
                && l.state & LEASE_W != 0
            {
                holders.push(Holder::Lease {
                    key: *k,
                    to: valid_state(l.state & !LEASE_W),
                });
            }
        }
        for h in holders {
            self.send_break(h);
        }
    }

    /// After a write through open `volatile`: breaks the Level II oplocks and the other read
    /// leases of the file to none (MS-FSA 2.1.5.4: writes break read caching).
    pub(crate) fn break_readers(&mut self, volatile: u64) {
        let Some(op) = self.persona.files.oplocks else {
            return;
        };
        if !op.send_breaks {
            return;
        }
        let Some((file, key)) = self
            .opens
            .get(&volatile)
            .and_then(|o| o.file_key().map(|f| (f, o.lease_key)))
        else {
            return;
        };
        self.break_readers_of(&file, key);
        if let Some(scope) = &self.scope {
            let lease = key.and_then(|key| self.lease_id(key));
            let told = scope.publish(&file, || Conflict::Written {
                file: file.clone(),
                lease,
            });
            self.delivering.extend(told);
        }
    }

    /// Breaks the read caching of `file`: every Level II oplock, the writer's own included
    /// (it is a shared read cache), and the read leases outside lease `key`.
    fn break_readers_of(&mut self, file: &str, key: Option<[u8; 16]>) {
        // Holders of an unacknowledged break keep their read cache for now; note that it is
        // stale.
        for o in self.opens.values_mut() {
            if o.oplock_breaking_to == Some(LEVEL_II) && o.file_key().as_deref() == Some(file) {
                o.read_break_due = true;
            }
        }
        for (k, l) in &mut self.leases {
            if Some(*k) != key && l.file == file && l.breaking_to.is_some_and(|s| s & LEASE_R != 0)
            {
                l.read_break_due = true;
            }
        }
        let mut holders = Vec::new();
        for (v, o) in &self.opens {
            if o.oplock == LEVEL_II
                && o.oplock_breaking_to.is_none()
                && o.file_key().as_deref() == Some(file)
            {
                holders.push(Holder::Oplock {
                    volatile: *v,
                    to: LEVEL_NONE,
                });
            }
        }
        for (k, l) in &self.leases {
            if Some(*k) != key
                && l.file == file
                && l.breaking_to.is_none()
                && l.state & LEASE_R != 0
                && l.state & LEASE_W == 0
            {
                holders.push(Holder::Lease { key: *k, to: 0 });
            }
        }
        for h in holders {
            self.send_break(h);
        }
    }

    /// A lease of this connection as other connections know it.
    fn lease_id(&self, key: [u8; 16]) -> Option<LeaseId> {
        self.neg.as_ref().map(|n| LeaseId {
            client: n.client_guid,
            key,
        })
    }

    /// Breaks what an open or a write on another connection of the scope conflicts with. The
    /// other connection hears of it through `done`, once [`Conn::release_waiters`] drops it.
    pub(crate) fn apply_conflict(&mut self, conflict: Conflict, done: Done) -> FrameOutcome {
        if let Some(scope) = &self.scope {
            scope.alive();
        }
        let mut awaited = None;
        if let Some(op) = self.persona.files.oplocks
            && op.send_breaks
        {
            let guid = self.neg.as_ref().map(|n| n.client_guid);
            // A lease of the same client with the same key is the same lease.
            let own = |l: Option<LeaseId>| l.filter(|l| Some(l.client) == guid).map(|l| l.key);
            match conflict {
                Conflict::Opened {
                    file,
                    lease,
                    truncated,
                    asks,
                    waits,
                } => {
                    if truncated {
                        self.break_all(&file, own(lease));
                    } else {
                        if let Some(sharing) = asks {
                            self.break_handles(&file, own(lease), sharing, op.max_level);
                        }
                        self.break_writers(&file, own(lease), op.max_level);
                    }
                    awaited = waits.then_some(file);
                }
                Conflict::Written { file, lease } => {
                    self.break_readers_of(&file, own(lease));
                }
            }
        }
        self.waiters.push((awaited, done));
        self.sync_scope();
        FrameOutcome {
            frames: self.async_out.drain(..).map(|m| (0u8, m)).collect(),
            close: None,
        }
    }

    /// Answers the other connections that have nothing more to wait for here. Called once
    /// the breaks are written and the scope knows what is held.
    pub(crate) fn release_waiters(&mut self) {
        let mut waiters = std::mem::take(&mut self.waiters);
        waiters.retain(|(file, _)| {
            file.as_deref()
                .is_some_and(|f| self.breaking_besides(f, None))
        });
        self.waiters = waiters;
        let mut deadlines = std::mem::take(&mut self.break_deadlines);
        deadlines.retain(|(b, _)| self.is_breaking(*b));
        self.break_deadlines = deadlines;
    }

    fn is_breaking(&self, b: Broken) -> bool {
        match b {
            Broken::Open(v) => self
                .opens
                .get(&v)
                .is_some_and(|o| o.oplock_breaking_to.is_some()),
            Broken::Lease(k) => self.leases.get(&k).is_some_and(|l| l.breaking_to.is_some()),
        }
    }

    /// Takes the caching away from the breaks that were not acknowledged in time (MS-SMB2
    /// 3.3.6.1, 3.3.6.5).
    pub(crate) fn expire_breaks(&mut self, now: Instant) {
        let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.break_deadlines)
            .into_iter()
            .partition(|(_, at)| *at <= now);
        self.break_deadlines = keep;
        for (b, _) in due {
            match b {
                Broken::Open(v) => {
                    if let Some(o) = self.opens.get_mut(&v)
                        && o.oplock_breaking_to.take().is_some()
                    {
                        o.oplock = LEVEL_NONE;
                        o.read_break_due = false;
                        self.scope_dirty = true;
                    }
                }
                Broken::Lease(k) => {
                    if let Some(l) = self.leases.get_mut(&k)
                        && l.breaking_to.take().is_some()
                    {
                        l.state = 0;
                        l.read_break_due = false;
                        self.scope_dirty = true;
                    }
                }
            }
        }
    }

    /// Tells the scope what this connection holds now.
    pub(crate) fn sync_scope(&mut self) {
        let Some(scope) = &self.scope else {
            return;
        };
        if !std::mem::take(&mut self.scope_dirty) {
            return;
        }
        let holdings = self
            .opens
            .values()
            .filter_map(|o| Some(self.holding(&o.file_key()?, o)))
            .collect();
        scope.update(holdings);
    }

    /// A break that follows from the request being answered goes after its response.
    fn send_break_after_reply(&mut self, h: Holder) {
        let queued = self.async_out.len();
        self.send_break(h);
        let added = self.async_out.split_off(queued);
        self.late_out.extend(added);
    }

    /// Queues one break notification (sent before the current frame's responses). A break that
    /// gives up only read caching needs no acknowledgement and takes effect at once.
    fn send_break(&mut self, h: Holder) {
        // What is cached changes, now or when the client acknowledges.
        self.scope_dirty = true;
        let mut unacknowledged = None;
        let (session_id, tree_id, body) = match h {
            Holder::Oplock { volatile, to } => {
                let Some(o) = self.opens.get_mut(&volatile) else {
                    return;
                };
                if o.oplock == LEVEL_II {
                    o.oplock = to;
                } else {
                    o.oplock_breaking_to = Some(to);
                    unacknowledged = Some(Broken::Open(volatile));
                }
                let mut b = Vec::with_capacity(24);
                b.put_u16(24);
                b.put_u8(to);
                b.put_u8(0);
                b.put_u32(0);
                o.file_id.put(&mut b);
                (o.session_id, o.tree_id, b)
            }
            Holder::Lease { key, to } => {
                let Some(l) = self.leases.get_mut(&key) else {
                    return;
                };
                let current = l.state;
                let ack = current & (LEASE_W | LEASE_H) != 0;
                if l.version2 {
                    l.epoch = l.epoch.wrapping_add(1);
                }
                if ack {
                    l.breaking_to = Some(to);
                    unacknowledged = Some(Broken::Lease(key));
                } else {
                    l.state = to;
                }
                let mut b = Vec::with_capacity(44);
                b.put_u16(44);
                b.put_u16(if l.version2 { l.epoch } else { 0 });
                b.put_u32(if ack { BREAK_ACK_REQUIRED } else { 0 });
                b.put_slice(&key);
                b.put_u32(current);
                b.put_u32(to);
                b.put_u32(0);
                b.put_u32(0);
                b.put_u32(0);
                (l.session_id, l.tree_id, b)
            }
        };
        let ack = self.persona.files.oplocks.map_or(0, |o| o.ack_timeout_ms);
        if let Some(b) = unacknowledged
            && ack > 0
        {
            self.break_deadlines.retain(|(held, _)| *held != b);
            self.break_deadlines
                .push((b, later(Instant::now(), ack.into())));
        }
        // MS-SMB2 3.3.4.6 / 3.3.4.7: unsolicited, MessageId all ones, no session or tree, not
        // signed; encrypted with the open's session keys when that session requires it.
        let hdr = Header {
            credit_charge: 0,
            status: 0,
            command: cmd::OPLOCK_BREAK,
            credits: 0,
            flags: flags::SERVER_TO_REDIR,
            next_command: 0,
            message_id: u64::MAX,
            async_id: 0,
            process_id: 0,
            tree_id: 0,
            session_id: 0,
            signature: [0; 16],
        };
        let mut m = Vec::with_capacity(smb2::HEADER_LEN + body.len());
        hdr.encode(&mut m);
        m.extend_from_slice(&body);
        let seal = self.seal_for_open(session_id, tree_id, false);
        let m = self.finish_out_of_band(m, seal, None);
        self.async_out.push(m);
    }

    /// Forgets the lease of a closed open once no open carries its key any more.
    pub(crate) fn release_lease(&mut self, closed: &Open) {
        let Some(key) = closed.lease_key else {
            return;
        };
        if !self.opens.values().any(|o| o.lease_key == Some(key)) {
            self.leases.remove(&key);
        }
    }

    /// `SMB2 OPLOCK_BREAK` from the client: an oplock or lease break acknowledgement.
    pub(crate) fn break_ack(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        if self.persona.files.oplocks.is_none() {
            return Reply::err(st.invalid_oplock_protocol);
        }
        let body = req.msg.get(smb2::HEADER_LEN..).unwrap_or(&[]);
        let mut r = Reader::new(body);
        match r.u16() {
            Some(24) => {
                let parsed = (|| {
                    let level = r.u8()?;
                    r.skip(5)?;
                    Some((level, FileId::read(&mut r)?))
                })();
                let Some((level, id)) = parsed else {
                    return Reply::err(st.invalid_parameter);
                };
                let Some(v) = self.open_for(req, id) else {
                    return Reply::err(st.file_closed);
                };
                let Some(o) = self.opens.get_mut(&v) else {
                    return Reply::err(st.file_closed);
                };
                let Some(to) = o.oplock_breaking_to.take() else {
                    return Reply::err(st.invalid_oplock_protocol);
                };
                if !matches!(level, LEVEL_NONE | LEVEL_II) || rank(level) > rank(to) {
                    // The break is over all the same, with nothing left (MS-SMB2 3.3.5.22.1):
                    // whoever waits for it must hear so.
                    o.oplock = LEVEL_NONE;
                    o.read_break_due = false;
                    self.scope_dirty = true;
                    self.anomaly(
                        AnomalyKind::MalformedRequest,
                        Some(cmd::OPLOCK_BREAK),
                        format!("oplock break acknowledged at level {level:#04x} above {to:#04x}"),
                        &[],
                    );
                    return Reply::err(st.invalid_oplock_protocol);
                }
                o.oplock = level;
                let file_id = o.file_id;
                self.scope_dirty = true;
                if std::mem::take(&mut o.read_break_due) && level == LEVEL_II {
                    self.send_break_after_reply(Holder::Oplock {
                        volatile: v,
                        to: LEVEL_NONE,
                    });
                }
                let mut b = Vec::with_capacity(24);
                b.put_u16(24);
                b.put_u8(level);
                b.put_u8(0);
                b.put_u32(0);
                file_id.put(&mut b);
                Reply::ok(b)
            }
            Some(36) => {
                let parsed = (|| {
                    r.skip(6)?;
                    let key = r.array::<16>()?;
                    let state = r.u32()?;
                    Some((key, state))
                })();
                let Some((key, state)) = parsed else {
                    return Reply::err(st.invalid_parameter);
                };
                let Some(l) = self.leases.get_mut(&key) else {
                    return Reply::err(st.object_name_not_found);
                };
                let Some(to) = l.breaking_to else {
                    return Reply::err(st.lease_not_breaking.unwrap_or(st.invalid_oplock_protocol));
                };
                if state & !to != 0 {
                    return Reply::err(st.request_not_accepted);
                }
                l.state = state;
                l.breaking_to = None;
                self.scope_dirty = true;
                if std::mem::take(&mut l.read_break_due) && state & LEASE_R != 0 {
                    self.send_break_after_reply(Holder::Lease { key, to: 0 });
                }
                let mut b = Vec::with_capacity(36);
                b.put_u16(36);
                b.put_u16(0);
                b.put_u32(0);
                b.put_slice(&key);
                b.put_u32(state);
                b.put_u64(0);
                Reply::ok(b)
            }
            _ => {
                self.anomaly(
                    AnomalyKind::MalformedRequest,
                    Some(cmd::OPLOCK_BREAK),
                    "undecodable break acknowledgement",
                    req.msg,
                );
                Reply::err(st.invalid_parameter)
            }
        }
    }

    /// Checks the durable-handle contexts of a `CREATE` before anything is opened: version 1
    /// and version 2 contexts, or a version 2 request and reconnect, are invalid together
    /// (MS-SMB2 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12), and a reconnect finds nothing to
    /// reconnect to.
    pub(crate) fn durable_precheck(&self, contexts: &[(Vec<u8>, Vec<u8>)]) -> Result<(), u32> {
        let st = self.persona.status;
        let Some(d) = self.persona.files.durable else {
            return Ok(());
        };
        let has = |n: &[u8]| contexts.iter().any(|(c, _)| c.as_slice() == n);
        let v1 = has(b"DHnQ") || has(b"DHnC");
        let v2 = has(b"DH2Q") || has(b"DH2C");
        if (v1 && v2) || (has(b"DH2Q") && has(b"DH2C")) {
            return Err(st.invalid_parameter);
        }
        if has(b"DHnC") || has(b"DH2C") {
            return Err(d.reconnect_status.unwrap_or(st.object_name_not_found));
        }
        Ok(())
    }

    /// The answer to a durable-handle request context `name` (`DHnQ` or `DH2Q`), if granted.
    pub(crate) fn durable_answer(
        &self,
        name: &[u8],
        data: &[u8],
        grant: &CachingGrant,
    ) -> Option<Vec<u8>> {
        let d = self.persona.files.durable?;
        if !grant.handle_caching {
            return None;
        }
        let dialect = self.neg.as_ref().map_or(0, |n| n.dialect);
        match name {
            b"DHnQ" if d.v1 => Some(vec![0u8; 8]),
            b"DH2Q" if d.v2 && dialect >= 0x0300 => {
                let asked = crate::wire::le_u32(data, 0)?;
                let timeout = if asked == 0 {
                    d.default_timeout_ms
                } else {
                    asked.min(d.max_timeout_ms)
                };
                let mut b = Vec::with_capacity(8);
                b.put_u32(timeout);
                b.put_u32(0);
                Some(b)
            }
            _ => None,
        }
    }
}
