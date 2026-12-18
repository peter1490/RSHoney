//! Oplocks, leases and durable handles (MS-SMB2 3.3.5.9, 3.3.4.6, 3.3.4.7, 3.3.5.22).
//!
//! Conflicts are tracked between the opens of one connection: an engine instance sees no
//! other connection's opens.

use super::{Conn, Lease, Open, Reply, Request};
use crate::events::AnomalyKind;
use crate::smb2::{self, FileId, Header, cmd, flags};
use crate::wire::{Put, Reader};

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
    /// Decides the oplock or lease of a new open of `file` (an [`Open::file_key`]) and breaks
    /// the caching of the file's other opens that cannot coexist with it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grant_caching(
        &mut self,
        file: &str,
        is_directory: bool,
        requested: u8,
        contexts: &[(Vec<u8>, Vec<u8>)],
        session_id: u64,
        tree_id: u32,
    ) -> Result<CachingGrant, u32> {
        let p = self.persona.clone();
        let Some(op) = p.files.oplocks else {
            return Ok(CachingGrant::fixed(p.files.oplock_level));
        };
        let Some(neg) = self.neg.as_ref() else {
            return Ok(CachingGrant::fixed(LEVEL_NONE));
        };
        let (dialect, caps) = (neg.dialect, neg.entry.capabilities);
        let lease = if requested == LEVEL_LEASE {
            find_context(contexts, b"RqLs").and_then(parse_lease)
        } else {
            None
        };
        let own_key = lease.map(|l| l.key);
        if let Some(l) = &lease
            && self.leases.get(&l.key).is_some_and(|e| e.file != file)
        {
            // MS-SMB2 3.3.5.9.8: a lease key names one file.
            return Err(p.status.invalid_parameter);
        }
        let others = self.other_opens(file, own_key);
        if others && op.send_breaks {
            self.break_writers(file, own_key, op.max_level);
        }
        if requested == LEVEL_LEASE {
            let Some(l) = lease else {
                return Ok(CachingGrant::fixed(LEVEL_NONE));
            };
            if dialect < 0x0210 || caps & smb2::CAP_LEASING == 0 {
                return Ok(CachingGrant::fixed(LEVEL_NONE));
            }
            let v2 = l.v2.filter(|_| dialect >= 0x0300);
            let allowed = if is_directory {
                if v2.is_some() && caps & smb2::CAP_DIRECTORY_LEASING != 0 {
                    op.directory_lease_states & (LEASE_R | LEASE_H)
                } else {
                    0
                }
            } else {
                op.file_lease_states
            };
            let mut want = valid_state(l.state & allowed);
            if others {
                // Write caching is never shared.
                want = valid_state(want & !LEASE_W);
            }
            if want == 0 && !self.leases.contains_key(&l.key) {
                return Ok(CachingGrant::fixed(LEVEL_NONE));
            }
            let (parent, epoch) = v2.unwrap_or((None, 0));
            let entry = self.leases.entry(l.key).or_insert_with(|| Lease {
                file: file.to_owned(),
                state: 0,
                breaking_to: None,
                epoch,
                version2: v2.is_some(),
                session_id,
                tree_id,
            });
            if entry.breaking_to.is_none() {
                let state = valid_state(entry.state | want);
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
            return Ok(CachingGrant {
                response_level: LEVEL_LEASE,
                oplock: LEVEL_NONE,
                lease_key: Some(l.key),
                lease_context: Some(ctx),
                handle_caching,
            });
        }
        if is_directory || rank(requested) == 0 {
            return Ok(CachingGrant::fixed(LEVEL_NONE));
        }
        let mut level = if rank(requested) <= rank(op.max_level) {
            requested
        } else {
            op.max_level
        };
        if others {
            // Exclusive and batch oplocks need the only open of the file.
            level = if rank(op.max_level) >= 1 {
                LEVEL_II
            } else {
                LEVEL_NONE
            };
        }
        Ok(CachingGrant {
            response_level: level,
            oplock: level,
            lease_key: None,
            lease_context: None,
            handle_caching: level == LEVEL_BATCH,
        })
    }

    /// Whether `file` has an open that does not belong to lease `key`.
    fn other_opens(&self, file: &str, key: Option<[u8; 16]>) -> bool {
        self.opens
            .values()
            .any(|o| (key.is_none() || o.lease_key != key) && o.file_key().as_deref() == Some(file))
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

    /// After a write through open `volatile`: breaks the Level II oplocks and read leases of
    /// the file's other opens to none (MS-FSA 2.1.5.4: writes break read caching).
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
        let mut holders = Vec::new();
        for (v, o) in &self.opens {
            if *v != volatile
                && o.oplock == LEVEL_II
                && o.oplock_breaking_to.is_none()
                && o.file_key().as_deref() == Some(file.as_str())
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

    /// Queues one break notification (sent before the current frame's responses). A break that
    /// gives up only read caching needs no acknowledgement and takes effect at once.
    fn send_break(&mut self, h: Holder) {
        let (session_id, tree_id, body) = match h {
            Holder::Oplock { volatile, to } => {
                let Some(o) = self.opens.get_mut(&volatile) else {
                    return;
                };
                if o.oplock == LEVEL_II {
                    o.oplock = to;
                } else {
                    o.oplock_breaking_to = Some(to);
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
                if rank(level) > rank(to) {
                    o.oplock = LEVEL_NONE;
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

    /// Checks the durable-handle contexts of a `CREATE` before anything is opened: a reconnect
    /// finds nothing to reconnect to, and v1 and v2 requests together are invalid.
    pub(crate) fn durable_precheck(&self, contexts: &[(Vec<u8>, Vec<u8>)]) -> Result<(), u32> {
        let st = self.persona.status;
        let Some(d) = self.persona.files.durable else {
            return Ok(());
        };
        let has = |n: &[u8]| contexts.iter().any(|(c, _)| c.as_slice() == n);
        if has(b"DHnC") || has(b"DH2C") {
            return Err(d.reconnect_status.unwrap_or(st.object_name_not_found));
        }
        if has(b"DHnQ") && has(b"DH2Q") {
            return Err(st.invalid_parameter);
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
