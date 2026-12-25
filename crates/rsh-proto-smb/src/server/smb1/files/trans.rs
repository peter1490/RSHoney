//! The SMB1 transaction commands (`TRANSACTION`, `TRANSACTION2`, `NT_TRANSACT` and their
//! secondary requests, MS-CIFS 2.2.4.33, 2.2.4.34, 2.2.4.46, 2.2.4.47, 2.2.4.62, 2.2.4.63
//! and 3.3.5.2.5) and `LOCKING_ANDX` (MS-CIFS 2.2.4.32).
//!
//! A transaction whose parameters or data do not fit its primary message is collected from
//! the secondary requests, within `smb1.fallback.legacy.files.max_transaction_bytes`.

use super::{RESPONSE_OVERHEAD, SMB1_TRANSACTION, SMB1_TRANSACTION2, TreeRef, trans_response};
use crate::events::{AnomalyKind, SmbEvent};
use crate::persona::{Smb1FilesPersona, Smb1Legacy};
use crate::server::file::security_reply;
use crate::server::smb1::{error_reply, patch_andx_end, smb1_header};
use crate::server::{Conn, Target, nt};
use crate::smb2::msg::LockElement;
use crate::wire::{Put, Reader, le_u16, le_u32, sub};

pub(super) const SMB1_LOCKING_ANDX: u8 = 0x24;
pub(super) const SMB1_TRANSACTION_SECONDARY: u8 = 0x26;
pub(super) const SMB1_TRANSACTION2_SECONDARY: u8 = 0x33;
pub(super) const SMB1_NT_TRANSACT: u8 = 0xA0;
pub(super) const SMB1_NT_TRANSACT_SECONDARY: u8 = 0xA1;

const TRANS_TRANSACT_NMPIPE: u16 = 0x0026;

const NT_TRANSACT_IOCTL: u16 = 0x0002;
const NT_TRANSACT_SET_SECURITY_DESC: u16 = 0x0003;
const NT_TRANSACT_QUERY_SECURITY_DESC: u16 = 0x0006;

/// `TypeOfLock` bits of `LOCKING_ANDX`.
const OPLOCK_RELEASE: u8 = 0x02;
const LARGE_FILES: u8 = 0x10;
const SHARED_LOCK: u8 = 0x01;

/// Most transactions waiting for secondary requests, whatever `max_mpx_count` says.
const MAX_PENDING: usize = 64;

/// Words of an `NT_TRANSACT` response beyond those `RESPONSE_OVERHEAD` allows for.
const NT_EXTRA_WORDS: usize = 12;

/// Which transaction command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Trans,
    Trans2,
    Nt,
}

impl Kind {
    /// The command of the primary request and of every response.
    pub(super) fn command(self) -> u8 {
        match self {
            Kind::Trans => SMB1_TRANSACTION,
            Kind::Trans2 => SMB1_TRANSACTION2,
            Kind::Nt => SMB1_NT_TRANSACT,
        }
    }

    pub(super) fn of_primary(command: u8) -> Option<Self> {
        match command {
            SMB1_TRANSACTION => Some(Kind::Trans),
            SMB1_TRANSACTION2 => Some(Kind::Trans2),
            SMB1_NT_TRANSACT => Some(Kind::Nt),
            _ => None,
        }
    }

    pub(super) fn of_secondary(command: u8) -> Option<Self> {
        match command {
            SMB1_TRANSACTION_SECONDARY => Some(Kind::Trans),
            SMB1_TRANSACTION2_SECONDARY => Some(Kind::Trans2),
            SMB1_NT_TRANSACT_SECONDARY => Some(Kind::Nt),
            _ => None,
        }
    }
}

/// One transaction request: from its primary message, or reassembled.
#[derive(Debug)]
pub(super) struct TransReq<'a> {
    pub(super) setup: Vec<u16>,
    /// `Function` of an `NT_TRANSACT`.
    pub(super) function: u16,
    pub(super) max_data: usize,
    pub(super) params: &'a [u8],
    pub(super) data: &'a [u8],
    total_params: usize,
    total_data: usize,
}

impl TransReq<'_> {
    /// Parameters and data are all here (no secondary requests follow).
    fn complete(&self) -> bool {
        self.total_params <= self.params.len() && self.total_data <= self.data.len()
    }
}

/// `count` bytes at `offset` from the start of the message; nothing when `count` is 0.
fn block(p: &[u8], offset: usize, count: usize) -> Option<&[u8]> {
    if count == 0 {
        Some(&[])
    } else {
        sub(p, offset, count)
    }
}

/// The primary request of a transaction whose `WordCount` is at `at`.
pub(super) fn parse_primary(kind: Kind, p: &[u8], at: usize) -> Option<TransReq<'_>> {
    let mut r = Reader::new(p);
    r.skip(at)?;
    let wc = usize::from(r.u8()?);
    let (total_params, total_data, max_data, pc, po, dc, dof, setup_count, function);
    match kind {
        Kind::Trans | Kind::Trans2 => {
            total_params = usize::from(r.u16()?);
            total_data = usize::from(r.u16()?);
            let _max_param = r.u16()?;
            max_data = usize::from(r.u16()?);
            let _max_setup = r.u8()?;
            r.skip(1 + 2 + 4 + 2)?;
            pc = usize::from(r.u16()?);
            po = usize::from(r.u16()?);
            dc = usize::from(r.u16()?);
            dof = usize::from(r.u16()?);
            setup_count = usize::from(r.u8()?);
            r.skip(1)?;
            function = 0;
            if wc != 14 + setup_count {
                return None;
            }
        }
        Kind::Nt => {
            let _max_setup = r.u8()?;
            r.skip(2)?;
            total_params = usize::try_from(r.u32()?).ok()?;
            total_data = usize::try_from(r.u32()?).ok()?;
            let _max_param = r.u32()?;
            max_data = usize::try_from(r.u32()?).ok()?;
            pc = usize::try_from(r.u32()?).ok()?;
            po = usize::try_from(r.u32()?).ok()?;
            dc = usize::try_from(r.u32()?).ok()?;
            dof = usize::try_from(r.u32()?).ok()?;
            setup_count = usize::from(r.u8()?);
            function = r.u16()?;
            if wc != 19 + setup_count {
                return None;
            }
        }
    }
    let mut setup = Vec::with_capacity(setup_count);
    for _ in 0..setup_count {
        setup.push(r.u16()?);
    }
    let params = block(p, po, pc)?;
    let data = block(p, dof, dc)?;
    // A message never carries more than the transaction holds.
    if params.len() > total_params || data.len() > total_data {
        return None;
    }
    Some(TransReq {
        setup,
        function,
        max_data,
        params,
        data,
        total_params,
        total_data,
    })
}

/// What one secondary request adds.
struct Piece<'a> {
    total_params: usize,
    total_data: usize,
    params: &'a [u8],
    param_at: usize,
    data: &'a [u8],
    data_at: usize,
}

fn parse_secondary(kind: Kind, p: &[u8]) -> Option<Piece<'_>> {
    let mut r = Reader::new(p);
    r.skip(32)?;
    let wc = r.u8()?;
    let (total_params, total_data, pc, po, param_at, dc, dof, data_at);
    match kind {
        Kind::Trans | Kind::Trans2 => {
            // TRANSACTION2_SECONDARY carries a FID after the common words.
            if wc != if kind == Kind::Trans { 8 } else { 9 } {
                return None;
            }
            total_params = usize::from(r.u16()?);
            total_data = usize::from(r.u16()?);
            pc = usize::from(r.u16()?);
            po = usize::from(r.u16()?);
            param_at = usize::from(r.u16()?);
            dc = usize::from(r.u16()?);
            dof = usize::from(r.u16()?);
            data_at = usize::from(r.u16()?);
        }
        Kind::Nt => {
            if wc != 18 {
                return None;
            }
            r.skip(3)?;
            total_params = usize::try_from(r.u32()?).ok()?;
            total_data = usize::try_from(r.u32()?).ok()?;
            pc = usize::try_from(r.u32()?).ok()?;
            po = usize::try_from(r.u32()?).ok()?;
            param_at = usize::try_from(r.u32()?).ok()?;
            dc = usize::try_from(r.u32()?).ok()?;
            dof = usize::try_from(r.u32()?).ok()?;
            data_at = usize::try_from(r.u32()?).ok()?;
        }
    }
    Some(Piece {
        total_params,
        total_data,
        params: block(p, po, pc)?,
        param_at,
        data: block(p, dof, dc)?,
        data_at,
    })
}

/// What ties the messages of one transaction together: `PID`, `MID`, `TID` and `UID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Key {
    pid: u32,
    mid: u16,
    tid: u16,
    uid: u16,
}

impl Key {
    pub(super) fn of(p: &[u8]) -> Self {
        let field = |at| le_u16(p, at).unwrap_or(0);
        Key {
            pid: (u32::from(field(12)) << 16) | u32::from(field(26)),
            mid: field(30),
            tid: field(24),
            uid: field(28),
        }
    }
}

/// A transaction waiting for secondary requests.
#[derive(Debug)]
pub(in crate::server) struct Pending {
    kind: Kind,
    key: Key,
    /// Header of the primary request: the responses answer it.
    header: Vec<u8>,
    setup: Vec<u16>,
    function: u16,
    max_data: usize,
    /// As long as the primary request announced.
    params: Vec<u8>,
    data: Vec<u8>,
    /// Smallest totals announced so far, and the bytes received.
    total_params: usize,
    total_data: usize,
    got_params: usize,
    got_data: usize,
    /// Sequence number of the responses, when the session signs.
    number: Option<u32>,
}

impl Pending {
    pub(super) fn tid(&self) -> u16 {
        self.key.tid
    }

    /// Adds `piece`; `false` when it does not fit what was announced.
    fn add(&mut self, piece: &Piece<'_>) -> bool {
        self.total_params = self.total_params.min(piece.total_params);
        self.total_data = self.total_data.min(piece.total_data);
        let fits = fill(&mut self.params, piece.param_at, piece.params)
            && fill(&mut self.data, piece.data_at, piece.data);
        if fits {
            self.got_params = self.got_params.saturating_add(piece.params.len());
            self.got_data = self.got_data.saturating_add(piece.data.len());
        }
        fits
    }

    fn complete(&self) -> bool {
        self.got_params >= self.total_params && self.got_data >= self.total_data
    }
}

fn fill(buffer: &mut [u8], at: usize, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    match at
        .checked_add(bytes.len())
        .and_then(|end| buffer.get_mut(at..end))
    {
        Some(slot) => {
            slot.copy_from_slice(bytes);
            true
        }
        None => false,
    }
}

/// An `NT_TRANSACT` response with no setup words (MS-CIFS 2.2.4.62.2).
fn nt_response(
    p: &[u8],
    status: u32,
    l: &Smb1Legacy,
    f: &Smb1FilesPersona,
    params: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let uid = le_u16(p, 28).unwrap_or(0);
    let align = usize::from(f.transaction_alignment.max(1));
    let pc = u32::try_from(params.len()).unwrap_or(0);
    let dc = u32::try_from(data.len()).unwrap_or(0);
    let mut m = smb1_header(p, SMB1_NT_TRANSACT, status, l.flags, l.flags2, uid);
    m.put_u8(18);
    m.put_slice(&[0; 3]);
    m.put_u32(pc);
    m.put_u32(dc);
    m.put_u32(pc);
    let po_pos = m.len();
    m.put_u32(0);
    m.put_u32(0);
    m.put_u32(dc);
    let do_pos = m.len();
    m.put_u32(0);
    m.put_u32(0);
    m.put_u8(0);
    let bc_pos = m.len();
    m.put_u16(0);
    let start = m.len();
    m.pad_to(align);
    let po = u32::try_from(m.len()).unwrap_or(0);
    m.put_slice(params);
    m.pad_to(align);
    let dof = u32::try_from(m.len()).unwrap_or(0);
    m.put_slice(data);
    crate::wire::patch(&mut m, po_pos, &po.to_le_bytes());
    crate::wire::patch(&mut m, do_pos, &dof.to_le_bytes());
    let bc = u16::try_from(m.len().saturating_sub(start)).unwrap_or(u16::MAX);
    crate::wire::patch(&mut m, bc_pos, &bc.to_le_bytes());
    m
}

impl Conn {
    /// A transaction's primary request at `at`: served when whole, else kept for its
    /// secondary requests and answered with the interim response.
    pub(super) async fn legacy_primary(
        &mut self,
        kind: Kind,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let command = kind.command();
        let Some(tr) = parse_primary(kind, p, at) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                format!("SMB1 transaction {command:#04x}"),
                p,
            );
            return error_reply(p, command, st.invalid_parameter, l);
        };
        // The request's place in the list replaces an abandoned transaction of its key.
        let key = Key::of(p);
        if let Some(s) = self.smb1_legacy.as_mut() {
            s.pending.retain(|x| x.key != key);
        }
        if tr.complete() {
            return self.serve_transaction(kind, p, &tr, l, f, t).await;
        }
        // Only a whole message can ask for secondary requests.
        if f.max_transaction_bytes == 0 || at != 32 {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                format!("transaction {command:#04x} split over secondary requests"),
                p,
            );
            return error_reply(p, command, f.unsupported_transaction_status, l);
        }
        let limit = usize::from(l.max_mpx_count).clamp(1, MAX_PENDING);
        let wanted = tr.total_params.saturating_add(tr.total_data);
        let fits = self.smb1_legacy.as_ref().is_some_and(|s| {
            let held = s.pending.iter().fold(0usize, |n, x| {
                n.saturating_add(x.params.len())
                    .saturating_add(x.data.len())
            });
            s.pending.len() < limit
                && held.saturating_add(wanted) <= f.max_transaction_bytes as usize
        });
        if !fits {
            self.anomaly(
                AnomalyKind::LimitReached,
                None,
                format!("transaction {command:#04x} of {wanted} bytes"),
                p,
            );
            return error_reply(p, command, st.insufficient_resources, l);
        }
        let mut params = tr.params.to_vec();
        params.resize(tr.total_params, 0);
        let mut data = tr.data.to_vec();
        data.resize(tr.total_data, 0);
        if let Some(s) = self.smb1_legacy.as_mut() {
            let number = s.replying;
            s.pending.push(Pending {
                kind,
                key,
                header: p.get(..32).unwrap_or_default().to_vec(),
                setup: tr.setup,
                function: tr.function,
                max_data: tr.max_data,
                got_params: tr.params.len(),
                got_data: tr.data.len(),
                total_params: tr.total_params,
                total_data: tr.total_data,
                params,
                data,
                number,
            });
        }
        // The interim response: no words and no bytes.
        error_reply(p, command, nt::SUCCESS, l)
    }

    /// The response number of the transaction that the secondary request `p` continues.
    pub(in crate::server) fn legacy_pending_number(&self, p: &[u8], command: u8) -> Option<u32> {
        Kind::of_secondary(command)?;
        let key = Key::of(p);
        self.smb1_legacy
            .as_ref()?
            .pending
            .iter()
            .find(|x| x.key == key)?
            .number
    }

    /// A secondary request: no response until the transaction is whole (an empty message),
    /// then the transaction's own.
    pub(super) async fn legacy_secondary(
        &mut self,
        kind: Kind,
        p: &[u8],
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let key = Key::of(p);
        let found = self
            .smb1_legacy
            .as_ref()
            .and_then(|s| s.pending.iter().position(|x| x.key == key));
        let Some(index) = found else {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                "secondary request without a transaction",
                p,
            );
            return error_reply(p, kind.command(), st.invalid_parameter, l);
        };
        let piece = parse_secondary(kind, p);
        let Some(s) = self.smb1_legacy.as_mut() else {
            return Vec::new();
        };
        let Some(pending) = s.pending.get_mut(index) else {
            return Vec::new();
        };
        let primary = pending.kind;
        // A secondary of another transaction command (the MS17-010 exploits send one) or
        // one that does not fit ends the transaction.
        let why = match &piece {
            _ if primary != kind => Some(format!(
                "secondary request {:#04x} continues a transaction {:#04x}",
                p.get(4).copied().unwrap_or(0),
                primary.command()
            )),
            None => Some("undecodable secondary request".to_owned()),
            Some(piece) if !pending.add(piece) => {
                Some("secondary request past the announced totals".to_owned())
            }
            Some(_) => None,
        };
        if let Some(why) = why {
            s.pending.remove(index);
            self.anomaly(AnomalyKind::MalformedRequest, None, why, p);
            return error_reply(p, primary.command(), st.invalid_parameter, l);
        }
        if !pending.complete() {
            return Vec::new();
        }
        let done = s.pending.remove(index);
        let tr = TransReq {
            setup: done.setup,
            function: done.function,
            max_data: done.max_data,
            params: done.params.get(..done.total_params).unwrap_or(&done.params),
            data: done.data.get(..done.total_data).unwrap_or(&done.data),
            total_params: done.total_params,
            total_data: done.total_data,
        };
        match self.legacy_tree_ref(&done.header, l) {
            Ok(t) => {
                self.serve_transaction(done.kind, &done.header, &tr, l, f, &t)
                    .await
            }
            Err(status) => error_reply(&done.header, done.kind.command(), status, l),
        }
    }

    /// A whole transaction; `p` supplies the header the response answers.
    async fn serve_transaction(
        &mut self,
        kind: Kind,
        p: &[u8],
        tr: &TransReq<'_>,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        match kind {
            Kind::Trans => self.legacy_trans(p, tr, l, f, t).await,
            Kind::Trans2 => self.legacy_trans2(p, tr, l, f, t).await,
            Kind::Nt => self.legacy_nt_transact(p, tr, l, f, t),
        }
    }

    /// `TRANSACTION` with `TRANS_TRANSACT_NMPIPE` (MS-CIFS 2.2.5.6, 3.3.5.57.7): the data is
    /// written to the pipe and the reply read back, up to `MaxDataCount`.
    async fn legacy_trans(
        &mut self,
        p: &[u8],
        tr: &TransReq<'_>,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let err = |status: u32| error_reply(p, SMB1_TRANSACTION, status, l);
        let sub = tr.setup.first().copied().unwrap_or(0);
        if sub != TRANS_TRANSACT_NMPIPE || tr.setup.len() != 2 {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                format!("TRANSACTION subcommand {sub:#06x} not served"),
                p,
            );
            return err(f.unsupported_transaction_status);
        }
        let fid = tr.setup.get(1).copied().unwrap_or(0);
        let Some(v) = self.legacy_fid(fid, t) else {
            return err(f.bad_fid_status);
        };
        if !matches!(
            self.opens.get(&v).map(|o| &o.target),
            Some(Target::Pipe { .. })
        ) {
            return err(st.invalid_parameter);
        }
        self.pipe_write(v, tr.data).await;
        let budget = (l.max_buffer_size as usize)
            .saturating_sub(RESPONSE_OVERHEAD)
            .min(tr.max_data);
        let (status, data) = match self.pipe_read(v, budget) {
            Some((d, true)) => (nt::BUFFER_OVERFLOW, d),
            Some((d, false)) => (nt::SUCCESS, d),
            None => (nt::SUCCESS, Vec::new()),
        };
        trans_response(p, SMB1_TRANSACTION, status, l, f, &[], &data)
    }

    /// `NT_TRANSACT` subcommands (MS-CIFS 2.2.7).
    fn legacy_nt_transact(
        &mut self,
        p: &[u8],
        tr: &TransReq<'_>,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let err = |status: u32| error_reply(p, SMB1_NT_TRANSACT, status, l);
        match tr.function {
            // Parameters: FID, reserved, SecurityInformation.
            NT_TRANSACT_QUERY_SECURITY_DESC | NT_TRANSACT_SET_SECURITY_DESC => {
                let (Some(fid), Some(wanted)) = (le_u16(tr.params, 0), le_u32(tr.params, 4)) else {
                    self.anomaly(
                        AnomalyKind::MalformedRequest,
                        None,
                        "NT_TRANSACT security parameters",
                        p,
                    );
                    return err(st.invalid_parameter);
                };
                let Some(v) = self.legacy_fid(fid, t) else {
                    return err(f.bad_fid_status);
                };
                let Some(o) = self.opens.get(&v) else {
                    return err(f.bad_fid_status);
                };
                let (granted, share_index) = (o.granted, o.share_index);
                // The descriptor the object has: what a client set, else its default one.
                let (path, open, own) = match &o.target {
                    Target::File {
                        path, meta, handle, ..
                    } => (
                        path.to_string(),
                        Some(handle.id),
                        Some(self.descriptor_of(&t.share, share_index, path, meta)),
                    ),
                    Target::Pipe { name, .. } => (name.clone(), None, None),
                };
                let (session_id, share) = (u64::from(t.uid), t.share.clone());
                if tr.function == NT_TRANSACT_SET_SECURITY_DESC {
                    self.emit(SmbEvent::FileModify {
                        open,
                        session_id,
                        share,
                        path,
                        operation: "set_security".into(),
                        target: None,
                        offset: None,
                        length: None,
                        accepted: false,
                        status: st.access_denied,
                    });
                    return err(st.access_denied);
                }
                let full = own
                    .or_else(|| {
                        self.share_at(share_index)
                            .map(|s| s.security_descriptor.0.clone())
                    })
                    .unwrap_or_default();
                let room = tr.max_data.min(
                    (l.max_buffer_size as usize)
                        .saturating_sub(RESPONSE_OVERHEAD)
                        .saturating_sub(NT_EXTRA_WORDS),
                );
                let found = security_reply(&st, full, wanted, granted);
                let status = match &found {
                    Ok(sd) if sd.len() > room => st.buffer_too_small,
                    Ok(_) => nt::SUCCESS,
                    Err(status) => *status,
                };
                self.emit(SmbEvent::QueryInfo {
                    session_id,
                    share,
                    path,
                    info_type: 3,
                    info_class: 0,
                    status,
                });
                match found {
                    // LengthNeeded answers both the query that fits and the one that does
                    // not.
                    Ok(sd) => {
                        let needed = u32::try_from(sd.len()).unwrap_or(u32::MAX).to_le_bytes();
                        let data: &[u8] = if sd.len() > room { &[] } else { &sd };
                        nt_response(p, status, l, f, &needed, data)
                    }
                    Err(status) => err(status),
                }
            }
            // Setup: FunctionCode, FID, IsFctl, IsFlags.
            NT_TRANSACT_IOCTL => {
                let (Some(low), Some(high), Some(fid)) = (
                    tr.setup.first().copied(),
                    tr.setup.get(1).copied(),
                    tr.setup.get(2).copied(),
                ) else {
                    self.anomaly(
                        AnomalyKind::MalformedRequest,
                        None,
                        "NT_TRANSACT ioctl setup",
                        p,
                    );
                    return err(st.invalid_parameter);
                };
                let code = (u32::from(high) << 16) | u32::from(low);
                let status = if self.legacy_fid(fid, t).is_none() {
                    f.bad_fid_status
                } else {
                    self.persona
                        .ioctl
                        .statuses
                        .iter()
                        .find(|s| s.ctl_code == code)
                        .map_or(self.persona.ioctl.default_status, |s| s.status)
                };
                self.emit(SmbEvent::Ioctl {
                    session_id: u64::from(t.uid),
                    ctl_code: code,
                    path: None,
                    status,
                });
                err(status)
            }
            other => {
                self.anomaly(
                    AnomalyKind::UnexpectedSmb1,
                    None,
                    format!("NT_TRANSACT function {other:#06x} not served"),
                    p,
                );
                err(f.unsupported_transaction_status)
            }
        }
    }

    /// `LOCKING_ANDX`: every lock is granted and none is kept (as SMB2 `LOCK`). An oplock
    /// release alone gets no response.
    pub(super) fn legacy_locking(
        &mut self,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let err = |status: u32| error_reply(p, SMB1_LOCKING_ANDX, status, l);
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(at)?;
            if r.u8()? != 8 {
                return None;
            }
            r.skip(4)?;
            let fid = r.u16()?;
            let kind = r.u8()?;
            r.skip(1 + 4)?;
            let unlocks = usize::from(r.u16()?);
            let locks = usize::from(r.u16()?);
            let bytes = usize::from(r.u16()?);
            let each = if kind & LARGE_FILES != 0 { 20 } else { 10 };
            let ranges = unlocks.checked_add(locks)?.checked_mul(each)?;
            let rest = r.rest();
            (ranges <= bytes && ranges <= rest.len()).then_some((fid, kind, unlocks, locks, rest))
        })();
        let Some((fid, kind, unlocks, locks, data)) = parsed else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 LOCKING_ANDX", p);
            return err(st.invalid_parameter);
        };
        if self.legacy_fid(fid, t).is_none() {
            return err(f.bad_fid_status);
        }
        if kind & OPLOCK_RELEASE != 0 && unlocks == 0 && locks == 0 {
            return Vec::new();
        }
        // Nothing is kept, but what was asked is evidence.
        if let Some(v) = self.legacy_fid(fid, t) {
            let wanted = locking_ranges(data, kind, unlocks, locks);
            let report = self.lock_report(u64::from(t.uid), v, &wanted);
            self.report_lock(report, nt::SUCCESS);
        }
        let uid = le_u16(p, 28).unwrap_or(0);
        let mut m = smb1_header(p, SMB1_LOCKING_ANDX, 0, l.flags, l.flags2, uid);
        m.put_u8(2);
        m.put_u8(0xFF);
        m.put_u8(0);
        let andx_pos = m.len();
        m.put_u16(0);
        m.put_u16(0);
        if !f.lock_andx_offset_zero {
            patch_andx_end(&mut m, andx_pos, l);
        }
        m
    }
}

/// The ranges of a `LOCKING_ANDX` (MS-CIFS 2.2.4.32.1), unlocks first, with the flags of an
/// SMB2 `LOCK` element.
fn locking_ranges(data: &[u8], kind: u8, unlocks: usize, locks: usize) -> Vec<LockElement> {
    let mut r = Reader::new(data);
    let taken = if kind & SHARED_LOCK != 0 { 1 } else { 2 };
    let mut out = Vec::new();
    for i in 0..unlocks.saturating_add(locks) {
        let range = (|| {
            r.skip(2)?;
            if kind & LARGE_FILES != 0 {
                r.skip(2)?;
                let mut wide = || Some((u64::from(r.u32()?) << 32) | u64::from(r.u32()?));
                Some((wide()?, wide()?))
            } else {
                Some((u64::from(r.u32()?), u64::from(r.u32()?)))
            }
        })();
        let Some((offset, length)) = range else {
            break;
        };
        out.push((offset, length, if i < unlocks { 4 } else { taken }));
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn kinds() -> impl Strategy<Value = Kind> {
        prop_oneof![Just(Kind::Trans), Just(Kind::Trans2), Just(Kind::Nt)]
    }

    /// A message with a chosen `WordCount` and arbitrary words and bytes after a header.
    fn message() -> impl Strategy<Value = Vec<u8>> {
        (
            prop_oneof![
                Just(8u8),
                Just(9),
                Just(14),
                Just(16),
                Just(18),
                Just(19),
                any::<u8>()
            ],
            proptest::collection::vec(
                prop_oneof![Just(0u8), Just(1), Just(64), any::<u8>()],
                0..96,
            ),
        )
            .prop_map(|(words, rest)| {
                let mut m = vec![0u8; 32];
                m.push(words);
                m.extend_from_slice(&rest);
                m
            })
    }

    proptest! {
        #[test]
        fn transaction_parsers_never_panic(kind in kinds(), p in message(), at in 0usize..160) {
            if let Some(t) = parse_primary(kind, &p, at) {
                prop_assert!(t.params.len() <= t.total_params);
                prop_assert!(t.data.len() <= t.total_data);
            }
            let _ = parse_secondary(kind, &p);
        }

        #[test]
        fn pieces_stay_inside_the_announced_totals(
            total in 0usize..64,
            pieces in proptest::collection::vec((0usize..80, 0usize..80), 0..8),
        ) {
            let mut buffer = vec![0u8; total];
            for (at, len) in pieces {
                let bytes = vec![7u8; len];
                let fits = len == 0 || at + len <= total;
                prop_assert_eq!(fill(&mut buffer, at, &bytes), fits);
                prop_assert_eq!(buffer.len(), total);
            }
        }
    }
}
