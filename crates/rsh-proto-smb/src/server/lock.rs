//! `LOCK` (MS-SMB2 3.3.5.14): byte-range locks over the table of [`crate::locks`], and the
//! requests that wait for one.

use super::file::access;
use super::{Conn, Reply, Request, Target, nt};
use crate::events::{LockRange, SmbEvent};
use crate::locks::{Blocked, Range, Refused};
use crate::persona::{ByteRangeLockPersona, StatusTable};
use crate::smb2::{self, Header, cmd, flags, msg};

/// `SMB2_LOCKFLAG_*`.
const LOCK_SHARED: u32 = 0x01;
const LOCK_EXCLUSIVE: u32 = 0x02;
const LOCK_UNLOCK: u32 = 0x04;
const LOCK_FAIL_IMMEDIATELY: u32 = 0x10;

/// A `LOCK` answered `STATUS_PENDING`.
pub(crate) struct PendingLock {
    pub(crate) message_id: u64,
    pub(crate) async_id: u64,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) volatile: u64,
    /// [`super::Open::file_key`] of the open's file when it started to wait.
    file: String,
    range: Range,
    /// The request came encrypted, or signed: so is its completion.
    encrypted: bool,
    signed: bool,
    /// Generation of the file's locks at the last try.
    seen: u64,
    /// What is reported when it ends.
    report: Option<SmbEvent>,
}

/// Whether the range of a lock fits in 64 bits of file positions.
fn fits(offset: u64, length: u64) -> bool {
    length == 0 || offset.checked_add(length - 1).is_some()
}

/// What is wrong with the parameters of a request for locks (not unlocks), if anything: one
/// kind per element, a lock that may wait alone in its request, ranges within 64 bits.
pub(crate) fn check_locks(
    st: &StatusTable,
    locks: &[msg::LockElement],
    range: u32,
) -> Result<(), u32> {
    let Some(first) = locks.first() else {
        return Err(st.invalid_parameter);
    };
    let unlocks = first.2 & LOCK_UNLOCK != 0;
    for (offset, length, flags) in locks {
        let allowed = if unlocks {
            *flags == LOCK_UNLOCK
        } else {
            let kind = flags & !LOCK_FAIL_IMMEDIATELY;
            (kind == LOCK_SHARED || kind == LOCK_EXCLUSIVE)
                && (locks.len() == 1 || flags & LOCK_FAIL_IMMEDIATELY != 0)
        };
        if !allowed {
            return Err(st.invalid_parameter);
        }
        if !fits(*offset, *length) {
            return Err(range);
        }
    }
    Ok(())
}

impl Conn {
    pub(crate) fn lock(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some((id, locks)) = msg::parse_lock(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, id) else {
            return Reply::err(st.file_closed);
        };
        // One event a request, when it ends.
        let report = self.lock_report(req.session_id, v, &locks);
        let reply = self.lock_open(req, v, &locks);
        match (reply.status == nt::PENDING, self.pending_locks.last_mut()) {
            (true, Some(waiting)) => waiting.report = report,
            _ => self.report_lock(report, reply.status),
        }
        reply
    }

    /// The event of a `LOCK` on a file, without its status.
    pub(super) fn lock_report(
        &self,
        session_id: u64,
        volatile: u64,
        locks: &[msg::LockElement],
    ) -> Option<SmbEvent> {
        let o = self.opens.get(&volatile)?;
        let Target::File { path, handle, .. } = &o.target else {
            return None;
        };
        let shown = self.persona.limits.max_event_bytes as usize / size_of::<LockRange>();
        Some(SmbEvent::Lock {
            open: handle.id,
            session_id,
            share: o.share_name.clone(),
            path: path.to_string(),
            elements: u32::try_from(locks.len()).unwrap_or(u32::MAX),
            ranges: locks
                .iter()
                .take(shown)
                .map(|&(offset, length, flags)| LockRange {
                    offset,
                    length,
                    flags,
                })
                .collect(),
            status: nt::SUCCESS,
        })
    }

    pub(super) fn report_lock(&mut self, report: Option<SmbEvent>, status: u32) {
        let Some(mut event) = report else {
            return;
        };
        if let SmbEvent::Lock { status: s, .. } = &mut event {
            *s = status;
        }
        self.emit(event);
    }

    /// The connection ends: the requests that still wait are reported, not answered.
    pub(crate) fn abandon_locks(&mut self, status: u32) {
        for p in std::mem::take(&mut self.pending_locks) {
            self.report_lock(p.report, status);
            self.locks.stop_waiting(p.volatile, &p.file);
        }
    }

    fn lock_open(&mut self, req: &Request<'_>, v: u64, locks: &[msg::LockElement]) -> Reply {
        let st = self.persona.status;
        let Some(persona) = self.persona.files.byte_range_locks else {
            // Every lock granted, none kept.
            if let Some(range) = st.invalid_lock_range
                && let Err(status) = check_locks(&st, locks, range)
            {
                return Reply::err(status);
            }
            return Reply::ok(smb2::empty4_body());
        };
        // `validate` requires it with the section.
        let bad_range = st.invalid_lock_range.unwrap_or(st.invalid_parameter);
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let Target::File { meta, .. } = &o.target else {
            return Reply::err(persona.bad_access);
        };
        if meta.is_directory {
            return Reply::err(st.invalid_device_request);
        }
        let Some(file) = o.file_key() else {
            return Reply::err(persona.bad_access);
        };
        let granted = o.granted;
        let Some(first) = locks.first() else {
            return Reply::err(st.invalid_parameter);
        };
        if first.2 & LOCK_UNLOCK != 0 {
            return self.unlock(&file, v, locks, persona, bad_range);
        }
        if let Err(status) = check_locks(&st, locks, bad_range) {
            return Reply::err(status);
        }
        let mut ranges = Vec::with_capacity(locks.len());
        for (offset, length, flags) in locks {
            let exclusive = flags & LOCK_EXCLUSIVE != 0;
            let needs = if exclusive {
                persona.exclusive_access
            } else {
                persona.shared_access
            };
            if granted & (needs & !access::MAXIMUM_ALLOWED) == 0 {
                return Reply::err(persona.bad_access);
            }
            ranges.push(Range {
                offset: *offset,
                length: *length,
                exclusive,
            });
        }
        let waits = locks.len() == 1 && first.2 & LOCK_FAIL_IMMEDIATELY == 0;
        let limit = self.persona.limits.max_byte_range_locks as usize;
        // A request that cannot be answered later is answered as if it could not wait.
        let waits = waits && self.may_wait;
        let queue_full = self.pending_locks.len() >= self.persona.limits.max_pending_locks as usize;
        let taken = match ranges.first() {
            Some(range) if waits && !queue_full => {
                match self.locks.lock_or_wait(&file, v, &ranges, limit) {
                    Ok(()) => Ok(()),
                    Err(Blocked::Full) => Err(st.insufficient_resources),
                    Err(Blocked::Waiting(seen)) => {
                        return self.wait_for_lock(req, v, file, *range, seen);
                    }
                }
            }
            _ => self
                .locks
                .lock(&file, v, &ranges, limit)
                .map_err(|r| match r {
                    Refused::Full => st.insufficient_resources,
                    // It would wait, and no more requests may.
                    Refused::Conflict if waits => st.insufficient_resources,
                    Refused::Conflict => st.lock_not_granted,
                }),
        };
        match taken {
            Ok(()) => {
                // Others must stop reading from their caches without asking (MS-FSA
                // 2.1.5.7); own leases stay.
                self.break_readers(v);
                Reply::ok(smb2::empty4_body())
            }
            Err(status) => Reply::err(status),
        }
    }

    /// Releases the ranges in order and stops at the first that is not held, or whose element
    /// is not an unlock; those before it stay released.
    fn unlock(
        &mut self,
        file: &str,
        volatile: u64,
        locks: &[msg::LockElement],
        persona: ByteRangeLockPersona,
        bad_range: u32,
    ) -> Reply {
        let st = self.persona.status;
        for (offset, length, flags) in locks {
            if *flags != LOCK_UNLOCK {
                return Reply::err(st.invalid_parameter);
            }
            if !fits(*offset, *length) {
                return Reply::err(bad_range);
            }
            if !self.locks.unlock(file, volatile, *offset, *length) {
                return Reply::err(persona.not_locked);
            }
        }
        Reply::ok(smb2::empty4_body())
    }

    fn wait_for_lock(
        &mut self,
        req: &Request<'_>,
        volatile: u64,
        file: String,
        range: Range,
        seen: u64,
    ) -> Reply {
        self.counters.async_id = self.counters.async_id.wrapping_add(1);
        let async_id = self.counters.async_id;
        self.pending_locks.push(PendingLock {
            message_id: req.hdr.message_id,
            async_id,
            session_id: req.session_id,
            tree_id: req.tree_id,
            volatile,
            file,
            range,
            encrypted: self.encrypt_for.is_some(),
            signed: req.signed(),
            seen,
            report: None,
        });
        let mut r = Reply::with_status(nt::PENDING, self.pending_body());
        r.async_id = Some(async_id);
        r.no_sign = true;
        r
    }

    /// Whether a lock forbids reading (`write` false) or writing `length` bytes at `offset`
    /// through open `volatile`; then the persona's status for it.
    pub(crate) fn lock_refuses(
        &self,
        volatile: u64,
        offset: u64,
        length: usize,
        write: bool,
    ) -> Option<u32> {
        let persona = self.persona.files.byte_range_locks?;
        let file = self.opens.get(&volatile)?.file_key()?;
        self.locks
            .forbids(
                &file,
                volatile,
                offset,
                u64::try_from(length).unwrap_or(u64::MAX),
                write,
            )
            .then_some(persona.conflict)
    }

    /// Tries again the waiting locks of files whose locks changed.
    pub(crate) fn resume_locks(&mut self) {
        let mut i = 0;
        while let Some(p) = self.pending_locks.get(i) {
            if self.locks.generation(p.volatile, &p.file) == p.seen {
                i += 1;
                continue;
            }
            let (file, volatile, range) = (p.file.clone(), p.volatile, p.range);
            let limit = self.persona.limits.max_byte_range_locks as usize;
            let status = match self.locks.lock_or_wait(&file, volatile, &[range], limit) {
                Ok(()) => {
                    self.break_readers(volatile);
                    nt::SUCCESS
                }
                Err(Blocked::Full) => self.persona.status.insufficient_resources,
                Err(Blocked::Waiting(seen)) => {
                    if let Some(p) = self.pending_locks.get_mut(i) {
                        p.seen = seen;
                    }
                    i += 1;
                    continue;
                }
            };
            let p = self.pending_locks.remove(i);
            self.complete_lock(&p, status);
        }
    }

    /// Ends the waiting locks that `which` picks with `status`.
    pub(crate) fn end_locks(&mut self, which: impl Fn(&PendingLock) -> bool, status: u32) {
        let (over, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_locks)
            .into_iter()
            .partition(which);
        self.pending_locks = waiting;
        for p in over {
            self.complete_lock(&p, status);
        }
    }

    /// The open `volatile` goes: what waits on it is told, what it holds is released.
    pub(crate) fn release_locks(&mut self, volatile: u64) {
        if let Some(persona) = self.persona.files.byte_range_locks {
            self.end_locks(|p| p.volatile == volatile, persona.not_locked);
        }
        self.locks.release_open(volatile);
    }

    /// Queues the final asynchronous response of a waiting lock.
    fn complete_lock(&mut self, p: &PendingLock, status: u32) {
        self.report_lock(p.report.clone(), status);
        if !self.pending_locks.iter().any(|q| q.volatile == p.volatile) {
            self.locks.stop_waiting(p.volatile, &p.file);
        }
        let h = Header {
            credit_charge: 0,
            status,
            command: cmd::LOCK,
            credits: 0,
            flags: flags::SERVER_TO_REDIR | flags::ASYNC,
            next_command: 0,
            message_id: p.message_id,
            async_id: p.async_id,
            process_id: 0,
            tree_id: p.tree_id,
            session_id: p.session_id,
            signature: [0; 16],
        };
        let mut m = Vec::new();
        h.encode(&mut m);
        if status == nt::SUCCESS {
            m.extend_from_slice(&smb2::empty4_body());
        } else {
            m.extend_from_slice(&smb2::error_body(&[]));
        }
        let seal = self.seal_for_open(p.session_id, p.tree_id, p.encrypted);
        let sign = self.response_key(p.session_id, p.signed);
        let m = self.finish_out_of_band(m, seal, sign);
        self.async_out.push(m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_end_within_64_bits() {
        assert!(fits(u64::MAX, 0));
        assert!(fits(u64::MAX, 1));
        assert!(fits(u64::MAX - 0xFF, 0x100));
        assert!(!fits(u64::MAX, 2));
    }
}
