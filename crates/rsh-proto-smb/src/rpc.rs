//! Minimal connection-oriented DCE/RPC over named pipes (C706, MS-RPCE), with the `srvsvc`
//! and `wkssvc` operations clients use to enumerate shares and identify the server.

use std::collections::VecDeque;
use std::sync::Arc;

use uuid::Uuid;

use crate::events::{SessionPrincipal, SmbEvent};
use crate::host::{Role, ServiceStart, SmbHost, Upload};
use crate::persona::{PipePersona, PipeService, RpcCall, RpcInterface, SharePersona, SmbPersona};
use crate::wire::{Put, Reader, from_utf16le_z, le_u16, utf16_len, utf16le_z};

#[cfg(test)]
mod admin_tests;
mod directory;
mod svcctl;
mod winreg;

/// NDR transfer syntax 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.
const NDR32: [u8; 16] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
];
/// First eight bytes of the bind-time feature negotiation syntax 6cb71c2c-9812-4540-….
const BTFN_PREFIX: [u8; 8] = [0x2c, 0x1c, 0xb7, 0x6c, 0x12, 0x98, 0x40, 0x45];

mod ptype {
    pub(super) const REQUEST: u8 = 0;
    pub(super) const RESPONSE: u8 = 2;
    pub(super) const FAULT: u8 = 3;
    pub(super) const BIND: u8 = 11;
    pub(super) const BIND_ACK: u8 = 12;
    pub(super) const BIND_NAK: u8 = 13;
    pub(super) const ALTER_CONTEXT: u8 = 14;
    pub(super) const ALTER_CONTEXT_RESP: u8 = 15;
    pub(super) const AUTH3: u8 = 16;
    pub(super) const CO_CANCEL: u8 = 18;
    pub(super) const ORPHANED: u8 = 19;
}

const PFC_FIRST: u8 = 0x01;
const PFC_LAST: u8 = 0x02;
const PFC_OBJECT_UUID: u8 = 0x80;

/// Something the pipe wants reported.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum RpcNote {
    Bind {
        interfaces: Vec<String>,
        accepted: bool,
    },
    Call {
        interface: String,
        opnum: u16,
        operation: Option<&'static str>,
        detail: String,
        result: u32,
    },
    Malformed(String),
    /// Something done to the services or the registry.
    Event(Box<SmbEvent>),
}

/// What the `svcctl` and `winreg` services work with.
pub(crate) struct HostCtx {
    pub(crate) session_id: u64,
    pub(crate) role: Role,
    pub(crate) principal: SessionPrincipal,
    /// The session's application key, which encrypts passwords.
    pub(crate) app_key: Option<[u8; 16]>,
    pub(crate) host: Arc<dyn SmbHost>,
    /// Files clients wrote, for linking them to command lines.
    pub(crate) uploads: Vec<Upload>,
}

/// What the pipe needs to know about the caller.
pub(crate) struct RpcCaller<'a> {
    pub(crate) persona: &'a SmbPersona,
    /// Allocates an association group id.
    pub(crate) assoc_group: &'a mut dyn FnMut() -> u32,
    /// Fills a buffer with random bytes (fresh context handles).
    pub(crate) random: &'a mut dyn FnMut(&mut [u8]),
    /// The caller's home share, listed by `NetrShareEnum`.
    pub(crate) home: Option<SharePersona>,
    /// Trees connected on the caller's connection, per share name (`current_uses`).
    pub(crate) share_uses: Vec<(String, u32)>,
    /// Kind of the session the pipe was opened on.
    pub(crate) kind: crate::events::SessionKind,
    /// User name that session authenticated with.
    pub(crate) user: Option<String>,
    /// Present on `svcctl` and `winreg` pipes.
    pub(crate) host: Option<HostCtx>,
}

impl RpcCaller<'_> {
    fn uses_of(&self, share: &str) -> u32 {
        self.share_uses
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(share))
            .map(|(_, c)| *c)
            .sum()
    }

    fn uses_total(&self) -> u32 {
        self.share_uses.iter().map(|(_, c)| *c).sum()
    }

    /// An NDR writer for a response to a request that carried `request_ptrs` non-NULL
    /// pointers.
    fn ndr_out(&self, request_ptrs: u32) -> NdrOut {
        ndr_out(self.persona, request_ptrs)
    }
}

/// [`RpcCaller::ndr_out`] with the persona alone.
fn ndr_out(persona: &SmbPersona, request_ptrs: u32) -> NdrOut {
    let rp = &persona.rpc;
    let base = if rp.referents_follow_request {
        rp.referent_base
            .wrapping_add(rp.referent_step.wrapping_mul(request_ptrs))
    } else {
        rp.referent_base
    };
    NdrOut::new(base, rp.referent_step)
}

/// Most context handles a transcript pipe remembers; the oldest are forgotten first.
const MAX_HANDLES: usize = 1024;
/// Size of an RPC context handle.
const HANDLE_LEN: usize = 20;

#[derive(Clone, Debug)]
struct Context {
    id: u16,
    iface: RpcInterface,
}

#[derive(Clone, Debug, Default)]
struct Pending {
    call_id: u32,
    ctx_id: u16,
    opnum: u16,
    stub: Vec<u8>,
}

/// One open named pipe running DCE/RPC.
#[derive(Debug)]
pub(crate) struct RpcPipe {
    pub(crate) pipe_index: usize,
    contexts: Vec<Context>,
    max_xmit: u16,
    assoc_group: u32,
    input: Vec<u8>,
    pending: Option<Pending>,
    /// Pipe messages waiting to be read, front first.
    output: VecDeque<Vec<u8>>,
    output_bytes: usize,
    /// Transcript pipes: handles handed out, with the recorded handle each stands for.
    handles: VecDeque<([u8; HANDLE_LEN], [u8; HANDLE_LEN])>,
    /// `lsarpc` and `samr` pipes: handles handed out, with what each stands for.
    dir_handles: VecDeque<([u8; HANDLE_LEN], directory::DirHandle)>,
    /// `svcctl` and `winreg` pipes: handles handed out.
    svc_handles: VecDeque<([u8; HANDLE_LEN], svcctl::SvcHandle)>,
    reg_handles: VecDeque<([u8; HANDLE_LEN], winreg::RegHandle)>,
    /// A service start that waits for the handler.
    start: Option<PendingStart>,
}

#[derive(Debug)]
struct PendingStart {
    call_id: u32,
    ctx_id: u16,
    interface: String,
    opnum: u16,
    start: Box<ServiceStart>,
}

fn iface_string(uuid: &Uuid, major: u16, minor: u16) -> String {
    format!("{uuid} v{major}.{minor}")
}

fn uuid_from_le(b: [u8; 16]) -> Uuid {
    Uuid::from_bytes_le(b)
}

/// PDU header.
fn header(out: &mut Vec<u8>, ptype: u8, flags: u8, call_id: u32) {
    out.put_u8(5);
    out.put_u8(0);
    out.put_u8(ptype);
    out.put_u8(flags);
    out.put_slice(&[0x10, 0, 0, 0]);
    out.put_u16(0);
    out.put_u16(0);
    out.put_u32(call_id);
}

fn set_frag_len(pdu: &mut [u8]) {
    let len = u16::try_from(pdu.len()).unwrap_or(u16::MAX);
    if let Some(dst) = pdu.get_mut(8..10) {
        dst.copy_from_slice(&len.to_le_bytes());
    }
}

impl RpcPipe {
    pub(crate) fn new(pipe_index: usize) -> Self {
        Self {
            pipe_index,
            contexts: Vec::new(),
            max_xmit: 4280,
            assoc_group: 0,
            input: Vec::new(),
            pending: None,
            output: VecDeque::new(),
            output_bytes: 0,
            handles: VecDeque::new(),
            dir_handles: VecDeque::new(),
            svc_handles: VecDeque::new(),
            reg_handles: VecDeque::new(),
            start: None,
        }
    }

    /// Reads up to `max` bytes of the front message. The flag is true when the message has
    /// more bytes than were returned (`STATUS_BUFFER_OVERFLOW`).
    pub(crate) fn read(&mut self, max: usize) -> Option<(Vec<u8>, bool)> {
        let front = self.output.front_mut()?;
        if front.len() <= max {
            let m = self.output.pop_front().unwrap_or_default();
            self.output_bytes = self.output_bytes.saturating_sub(m.len());
            Some((m, false))
        } else {
            let rest = front.split_off(max);
            let head = std::mem::replace(front, rest);
            self.output_bytes = self.output_bytes.saturating_sub(head.len());
            Some((head, true))
        }
    }

    /// Bytes waiting to be read, over every message.
    pub(crate) fn pending_bytes(&self) -> usize {
        self.output_bytes
    }

    fn push_out(&mut self, pdu: Vec<u8>, limit: usize) {
        if self.output_bytes.saturating_add(pdu.len()) > limit {
            return;
        }
        self.output_bytes += pdu.len();
        self.output.push_back(pdu);
    }

    /// Feeds bytes written by the client; returns notes to report. Excess input beyond
    /// `limits.max_pipe_buffer` is discarded with a note.
    pub(crate) fn write(
        &mut self,
        pipe: &PipePersona,
        data: &[u8],
        caller: &mut RpcCaller<'_>,
    ) -> Vec<RpcNote> {
        let limit = caller.persona.limits.max_pipe_buffer as usize;
        let mut notes = Vec::new();
        if self.input.len().saturating_add(data.len()) > limit {
            self.input.clear();
            notes.push(RpcNote::Malformed("pipe input over limit".into()));
            return notes;
        }
        self.input.extend_from_slice(data);
        // A call that waits for the handler is answered before the ones behind it.
        while self.start.is_none() && self.input.len() >= 16 {
            let frag_len = usize::from(le_u16(&self.input, 8).unwrap_or(0));
            if frag_len < 16 {
                self.input.clear();
                notes.push(RpcNote::Malformed("fragment length below header".into()));
                break;
            }
            if self.input.len() < frag_len {
                break;
            }
            let pdu: Vec<u8> = self.input.drain(..frag_len).collect();
            self.handle_pdu(pipe, &pdu, caller, &mut notes);
        }
        notes
    }

    fn handle_pdu(
        &mut self,
        pipe: &PipePersona,
        pdu: &[u8],
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) {
        let mut r = Reader::new(pdu);
        let (Some(vers), Some(minor), Some(pt), Some(flags), Some(drep)) =
            (r.u8(), r.u8(), r.u8(), r.u8(), r.array::<4>())
        else {
            notes.push(RpcNote::Malformed("short header".into()));
            return;
        };
        let (Some(_frag), Some(auth_len), Some(call_id)) = (r.u16(), r.u16(), r.u32()) else {
            notes.push(RpcNote::Malformed("short header".into()));
            return;
        };
        if vers != 5 || minor > 1 {
            notes.push(RpcNote::Malformed(format!("version {vers}.{minor}")));
            return;
        }
        if drep[0] & 0x10 == 0 {
            notes.push(RpcNote::Malformed("big-endian data representation".into()));
            return;
        }
        let limit = caller.persona.limits.max_pipe_buffer as usize;
        match pt {
            ptype::BIND | ptype::ALTER_CONTEXT => {
                let out = self.bind(pipe, pt, &mut r, call_id, caller, notes);
                self.push_out(out, limit);
            }
            ptype::REQUEST => {
                self.request(pipe, flags, auth_len, &mut r, call_id, caller, notes);
            }
            ptype::AUTH3 | ptype::CO_CANCEL | ptype::ORPHANED => {}
            other => notes.push(RpcNote::Malformed(format!("unexpected PDU type {other}"))),
        }
    }

    fn bind(
        &mut self,
        pipe: &PipePersona,
        pt: u8,
        r: &mut Reader<'_>,
        call_id: u32,
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) -> Vec<u8> {
        let rp = &caller.persona.rpc;
        let parsed = (|| {
            let max_xmit = r.u16()?;
            let max_recv = r.u16()?;
            let assoc = r.u32()?;
            let n = r.u8()?;
            r.skip(3)?;
            let mut ctxs = Vec::new();
            for _ in 0..n {
                let id = r.u16()?;
                let n_ts = r.u8()?;
                r.skip(1)?;
                let abs = r.array::<16>()?;
                let major = r.u16()?;
                let minor = r.u16()?;
                let mut ts = Vec::new();
                for _ in 0..n_ts {
                    let t = r.array::<16>()?;
                    let v = r.u32()?;
                    ts.push((t, v));
                }
                ctxs.push((id, abs, major, minor, ts));
            }
            Some((max_xmit, max_recv, assoc, ctxs))
        })();
        let Some((max_xmit, max_recv, assoc, ctxs)) = parsed else {
            notes.push(RpcNote::Malformed("undecodable bind".into()));
            let mut out = Vec::new();
            header(&mut out, ptype::BIND_NAK, PFC_FIRST | PFC_LAST, call_id);
            out.put_u16(rp.bind_nak_reason);
            out.put_u8(0);
            out.pad_to(4);
            set_frag_len(&mut out);
            return out;
        };
        let xmit = max_xmit.min(rp.max_xmit_frag);
        let recv = max_recv.min(rp.max_recv_frag);
        self.max_xmit = xmit.max(64);
        if self.assoc_group == 0 {
            self.assoc_group = if assoc != 0 {
                assoc
            } else {
                (caller.assoc_group)()
            };
        }
        let mut results = Vec::new();
        let mut names = Vec::new();
        let mut any_accepted = false;
        for (id, abs, major, minor, ts) in &ctxs {
            let uuid = uuid_from_le(*abs);
            names.push(iface_string(&uuid, *major, *minor));
            let iface = pipe
                .interfaces
                .iter()
                .find(|i| i.uuid == uuid && i.version_major == *major);
            let btfn = ts.iter().find(|(t, _)| t[..8] == BTFN_PREFIX);
            if let (Some(_), Some(flags)) = (btfn, rp.bind_time_features) {
                results.push((3u16, flags, [0u8; 16], 0u32));
                continue;
            }
            match iface {
                None => results.push((2, rp.reject_reason_abstract_syntax, [0u8; 16], 0)),
                Some(i) => {
                    if ts.iter().any(|(t, v)| *t == NDR32 && *v == 2) {
                        any_accepted = true;
                        self.contexts.retain(|c| c.id != *id);
                        self.contexts.push(Context {
                            id: *id,
                            iface: i.clone(),
                        });
                        results.push((0, 0, NDR32, 2));
                    } else {
                        results.push((2, rp.reject_reason_transfer_syntax, [0u8; 16], 0));
                    }
                }
            }
        }
        notes.push(RpcNote::Bind {
            interfaces: names,
            accepted: any_accepted,
        });
        let mut out = Vec::new();
        let resp_type = if pt == ptype::BIND {
            ptype::BIND_ACK
        } else {
            ptype::ALTER_CONTEXT_RESP
        };
        header(&mut out, resp_type, PFC_FIRST | PFC_LAST, call_id);
        out.put_u16(xmit);
        out.put_u16(recv);
        out.put_u32(self.assoc_group);
        if pt == ptype::BIND {
            let addr = rp.secondary_address.replace("{pipe}", &pipe.name);
            let mut a = addr.into_bytes();
            a.push(0);
            out.put_u16(u16::try_from(a.len()).unwrap_or(0));
            out.put_slice(&a);
        } else {
            out.put_u16(0);
        }
        out.pad_to(4);
        out.put_u8(u8::try_from(results.len()).unwrap_or(0));
        out.put_slice(&[0, 0, 0]);
        for (result, reason, ts, ver) in results {
            out.put_u16(result);
            out.put_u16(reason);
            out.put_slice(&ts);
            out.put_u32(ver);
        }
        set_frag_len(&mut out);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
        &mut self,
        pipe: &PipePersona,
        flags: u8,
        auth_len: u16,
        r: &mut Reader<'_>,
        call_id: u32,
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) {
        let limit = caller.persona.limits.max_pipe_buffer as usize;
        let parsed = (|| {
            let _alloc_hint = r.u32()?;
            let ctx_id = r.u16()?;
            let opnum = r.u16()?;
            if flags & PFC_OBJECT_UUID != 0 {
                r.skip(16)?;
            }
            let mut stub = r.rest();
            if auth_len > 0 {
                // Strip the verifier and the 8-byte security trailer.
                let strip = usize::from(auth_len).checked_add(8)?;
                stub = stub.get(..stub.len().checked_sub(strip)?)?;
            }
            Some((ctx_id, opnum, stub))
        })();
        let Some((ctx_id, opnum, stub)) = parsed else {
            notes.push(RpcNote::Malformed("undecodable request".into()));
            return;
        };
        if flags & PFC_FIRST != 0 {
            self.pending = Some(Pending {
                call_id,
                ctx_id,
                opnum,
                stub: Vec::new(),
            });
        }
        let Some(p) = self.pending.as_mut() else {
            notes.push(RpcNote::Malformed(
                "continuation without first fragment".into(),
            ));
            return;
        };
        if p.call_id != call_id || p.stub.len().saturating_add(stub.len()) > limit {
            self.pending = None;
            notes.push(RpcNote::Malformed(
                "fragment out of sequence or too large".into(),
            ));
            return;
        }
        p.stub.extend_from_slice(stub);
        if flags & PFC_LAST == 0 {
            return;
        }
        let Some(p) = self.pending.take() else {
            return;
        };
        let rp = &caller.persona.rpc;
        let Some(ctx) = self.contexts.iter().find(|c| c.id == p.ctx_id).cloned() else {
            notes.push(RpcNote::Call {
                interface: String::new(),
                opnum: p.opnum,
                operation: None,
                detail: format!("unknown context {}", p.ctx_id),
                result: rp.fault_unknown_context,
            });
            let f = fault(call_id, p.ctx_id, rp.fault_unknown_context, rp.fault_flags);
            self.push_out(f, limit);
            return;
        };
        let iface = iface_string(
            &ctx.iface.uuid,
            ctx.iface.version_major,
            ctx.iface.version_minor,
        );
        let outcome = match pipe.service {
            PipeService::Srvsvc => srvsvc(p.opnum, &p.stub, caller),
            PipeService::Wkssvc => wkssvc(p.opnum, &p.stub, caller),
            PipeService::Generic => Outcome::Fault {
                status: rp.fault_unimplemented,
                operation: None,
            },
            PipeService::Svcctl => self.svcctl(p.opnum, &p.stub, caller, notes),
            PipeService::Winreg => self.winreg(p.opnum, &p.stub, caller, notes),
            PipeService::Lsarpc => self.directory(false, p.opnum, &p.stub, caller),
            PipeService::Samr => self.directory(true, p.opnum, &p.stub, caller),
            PipeService::Transcript => {
                let index = pipe
                    .interfaces
                    .iter()
                    .position(|i| *i == ctx.iface)
                    .unwrap_or(0);
                self.transcript(pipe, index, p.opnum, &p.stub, caller)
            }
        };
        match outcome {
            Outcome::Start(start) => {
                self.start = Some(PendingStart {
                    call_id,
                    ctx_id: p.ctx_id,
                    interface: iface,
                    opnum: p.opnum,
                    start,
                });
            }
            Outcome::Reply {
                stub,
                operation,
                detail,
                werror,
            } => {
                notes.push(RpcNote::Call {
                    interface: iface,
                    opnum: p.opnum,
                    operation: Some(operation),
                    detail,
                    result: werror,
                });
                for pdu in response_pdus(call_id, p.ctx_id, &stub, self.max_xmit) {
                    self.push_out(pdu, limit);
                }
            }
            Outcome::Fault { status, operation } => {
                notes.push(RpcNote::Call {
                    interface: iface,
                    opnum: p.opnum,
                    operation,
                    detail: String::new(),
                    result: status,
                });
                let f = fault(call_id, p.ctx_id, status, rp.fault_flags);
                self.push_out(f, limit);
            }
        }
    }
}

impl RpcPipe {
    /// The service start the handler is to be asked about.
    pub(crate) fn pending_start(&self) -> Option<&ServiceStart> {
        self.start.as_ref().map(|s| &*s.start)
    }

    /// Answers the waiting service start: `answer` is the handler's, `None` leaves it to the
    /// persona.
    pub(crate) fn finish_start(
        &mut self,
        answer: Option<u32>,
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) {
        let Some(p) = self.start.take() else {
            return;
        };
        let (stub, status) = svcctl::finish_start(&p.start, answer, caller, notes);
        notes.push(RpcNote::Call {
            interface: p.interface,
            opnum: p.opnum,
            operation: Some("RStartServiceW"),
            detail: format!("service={}", p.start.name),
            result: status,
        });
        let limit = caller.persona.limits.max_pipe_buffer as usize;
        for pdu in response_pdus(p.call_id, p.ctx_id, &stub, self.max_xmit) {
            self.push_out(pdu, limit);
        }
    }

    /// The recorded handle a request handle stands for (itself when it was not handed out).
    fn recorded_handle(&self, h: &[u8]) -> Vec<u8> {
        self.handles
            .iter()
            .find(|(fresh, _)| fresh[..] == *h)
            .map_or_else(|| h.to_vec(), |(_, rec)| rec.to_vec())
    }

    /// The request with every handle at `offsets` replaced by the recorded one it stands for.
    fn translated(&self, stub: &[u8], offsets: &[usize]) -> Option<Vec<u8>> {
        let mut out = stub.to_vec();
        for &o in offsets {
            let end = o.checked_add(HANDLE_LEN)?;
            let rec = self.recorded_handle(stub.get(o..end)?);
            out.get_mut(o..end)?.copy_from_slice(&rec);
        }
        Some(out)
    }

    /// Answers a call from the pipe's recorded transcript.
    fn transcript(
        &mut self,
        pipe: &PipePersona,
        interface: usize,
        opnum: u16,
        stub: &[u8],
        caller: &mut RpcCaller<'_>,
    ) -> Outcome {
        let rp = &caller.persona.rpc;
        let calls: &[RpcCall] = match &pipe.transcript_of {
            Some(name) => caller
                .persona
                .pipe(name)
                .map_or(&[][..], |(_, p)| &p.transcript[..]),
            None => &pipe.transcript,
        };
        let same_op: Vec<&RpcCall> = calls
            .iter()
            .filter(|c| c.opnum == opnum && c.interface == interface)
            .collect();
        if same_op.is_empty() {
            return Outcome::Fault {
                status: rp.fault_op_range,
                operation: None,
            };
        }
        let exact = same_op.iter().find(|c| {
            self.translated(stub, &c.request_handles)
                .is_some_and(|t| t == c.request.0)
        });
        let by_handle = || {
            same_op.iter().find(|c| {
                !c.request_handles.is_empty()
                    && c.request_handles.iter().all(|&o| {
                        let (Some(got), Some(rec)) = (
                            stub.get(o..o.saturating_add(HANDLE_LEN)),
                            c.request.0.get(o..o.saturating_add(HANDLE_LEN)),
                        ) else {
                            return false;
                        };
                        self.recorded_handle(got) == rec
                    })
            })
        };
        let chosen = exact
            .or_else(by_handle)
            .or_else(|| same_op.iter().find(|c| c.default));
        let Some(call) = chosen.copied() else {
            return Outcome::Fault {
                status: rp.fault_unimplemented,
                operation: None,
            };
        };
        if let Some(status) = call.fault {
            return Outcome::Fault {
                status,
                operation: Some("recorded"),
            };
        }
        let mut out = call.response.0.clone();
        for &o in &call.response_handles {
            let Some(rec) = out.get(o..o.saturating_add(HANDLE_LEN)) else {
                continue;
            };
            let mut recorded = [0u8; HANDLE_LEN];
            recorded.copy_from_slice(rec);
            if recorded.iter().all(|b| *b == 0) {
                continue;
            }
            let mut fresh = recorded;
            (caller.random)(&mut fresh[4..]);
            if let Some(dst) = out.get_mut(o..o.saturating_add(HANDLE_LEN)) {
                dst.copy_from_slice(&fresh);
            }
            if self.handles.len() >= MAX_HANDLES {
                self.handles.pop_front();
            }
            self.handles.push_back((fresh, recorded));
        }
        let werror = out
            .len()
            .checked_sub(4)
            .and_then(|i| out.get(i..))
            .and_then(|t| t.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        Outcome::Reply {
            stub: out,
            operation: "recorded",
            detail: format!("stub {} bytes", stub.len()),
            werror,
        }
    }
}

fn fault(call_id: u32, ctx_id: u16, status: u32, flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    header(&mut out, ptype::FAULT, flags, call_id);
    out.put_u32(0);
    out.put_u16(ctx_id);
    out.put_u8(0);
    out.put_u8(0);
    out.put_u32(status);
    out.put_u32(0);
    set_frag_len(&mut out);
    out
}

/// Response PDUs carrying `stub`, fragmented to `max_xmit`.
fn response_pdus(call_id: u32, ctx_id: u16, stub: &[u8], max_xmit: u16) -> Vec<Vec<u8>> {
    let room = (usize::from(max_xmit).saturating_sub(24) / 8 * 8).max(8);
    let chunks: Vec<&[u8]> = if stub.is_empty() {
        vec![&[][..]]
    } else {
        stub.chunks(room).collect()
    };
    let n = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut f = 0;
            if i == 0 {
                f |= PFC_FIRST;
            }
            if i + 1 == n {
                f |= PFC_LAST;
            }
            let mut out = Vec::with_capacity(24 + chunk.len());
            header(&mut out, ptype::RESPONSE, f, call_id);
            out.put_u32(u32::try_from(stub.len()).unwrap_or(0));
            out.put_u16(ctx_id);
            out.put_u8(0);
            out.put_u8(0);
            out.put_slice(chunk);
            set_frag_len(&mut out);
            out
        })
        .collect()
}

enum Outcome {
    /// `RStartServiceW`, answered once the handler has been asked.
    Start(Box<ServiceStart>),
    Reply {
        stub: Vec<u8>,
        operation: &'static str,
        detail: String,
        werror: u32,
    },
    Fault {
        status: u32,
        operation: Option<&'static str>,
    },
}

// ---------------------------------------------------------------------------------------------
// NDR helpers
// ---------------------------------------------------------------------------------------------

struct NdrIn<'a> {
    r: Reader<'a>,
    /// Non-NULL pointers read so far.
    ptrs: u32,
}

impl<'a> NdrIn<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self {
            r: Reader::new(b),
            ptrs: 0,
        }
    }
    /// A unique or full pointer's referent id (counted when non-NULL).
    fn ptr(&mut self) -> Option<u32> {
        let v = self.u32()?;
        if v != 0 {
            self.ptrs = self.ptrs.saturating_add(1);
        }
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        self.r.align(4)?;
        self.r.u32()
    }
    /// Conformant varying UTF-16 string (the pointee of a string pointer).
    fn wstr(&mut self) -> Option<String> {
        self.wstr_up_to(4096)
    }
    /// The same, of at most `limit` characters.
    fn wstr_up_to(&mut self, limit: u32) -> Option<String> {
        let max = self.u32()?;
        let offset = self.u32()?;
        let actual = self.u32()?;
        if offset != 0 || actual > max || actual > limit {
            return None;
        }
        let bytes = self.r.take(usize::try_from(actual).ok()?.checked_mul(2)?)?;
        Some(from_utf16le_z(bytes))
    }
    /// `[unique, string] wchar_t*`.
    fn unique_wstr(&mut self) -> Option<Option<String>> {
        if self.ptr()? == 0 {
            Some(None)
        } else {
            self.wstr().map(Some)
        }
    }
}

struct NdrOut {
    b: Vec<u8>,
    next_ref: u32,
    step: u32,
}

impl NdrOut {
    fn new(base: u32, step: u32) -> Self {
        Self {
            b: Vec::new(),
            next_ref: base,
            step: step.max(1),
        }
    }
    fn u32(&mut self, v: u32) {
        self.b.pad_to(4);
        self.b.put_u32(v);
    }
    fn ptr(&mut self) {
        let r = self.next_ref;
        self.next_ref = self.next_ref.wrapping_add(self.step);
        self.u32(r);
    }
    fn wstr(&mut self, s: &str) {
        let n = u32::try_from(utf16_len(s) + 1).unwrap_or(0);
        self.u32(n);
        self.u32(0);
        self.u32(n);
        self.b.put_slice(&utf16le_z(s));
    }
}

/// Levels in `rpc.admin_levels` are refused to every session: honey accounts are not
/// administrators of the decoy.
fn admin_denied(caller: &RpcCaller<'_>, level: u32) -> bool {
    caller.persona.rpc.admin_levels.contains(&level)
}

// ---------------------------------------------------------------------------------------------
// srvsvc
// ---------------------------------------------------------------------------------------------

fn srvsvc(opnum: u16, stub: &[u8], caller: &RpcCaller<'_>) -> Outcome {
    let rp = &caller.persona.rpc;
    let bad = |operation| Outcome::Fault {
        status: rp.fault_bad_stub,
        operation: Some(operation),
    };
    match opnum {
        15 => {
            let mut n = NdrIn::new(stub);
            let parsed = (|| {
                let server = n.unique_wstr()?;
                let level = n.u32()?;
                let _switch = n.u32()?;
                let container = n.ptr()?;
                if container != 0 {
                    let _entries = n.u32()?;
                    let _buf = n.ptr()?;
                }
                let _pref_max = n.u32()?;
                let resume = n.ptr()?;
                let resume_value = if resume != 0 { Some(n.u32()?) } else { None };
                Some((server, level, resume_value))
            })();
            let Some((server, level, resume)) = parsed else {
                return bad("NetrShareEnum");
            };
            let (stub, werror) = share_enum(caller, level, resume.is_some(), n.ptrs);
            Outcome::Reply {
                stub,
                operation: "NetrShareEnum",
                detail: format!("server={} level={level}", server.unwrap_or_default()),
                werror,
            }
        }
        16 => {
            let mut n = NdrIn::new(stub);
            let parsed = (|| {
                let server = n.unique_wstr()?;
                let share = n.wstr()?;
                let level = n.u32()?;
                Some((server, share, level))
            })();
            let Some((server, share, level)) = parsed else {
                return bad("NetrShareGetInfo");
            };
            let (stub, werror) = share_get_info(caller, &share, level, n.ptrs);
            Outcome::Reply {
                stub,
                operation: "NetrShareGetInfo",
                detail: format!(
                    "server={} share={share} level={level}",
                    server.unwrap_or_default()
                ),
                werror,
            }
        }
        21 => {
            let mut n = NdrIn::new(stub);
            let parsed = (|| Some((n.unique_wstr()?, n.u32()?)))();
            let Some((server, level)) = parsed else {
                return bad("NetrServerGetInfo");
            };
            let (stub, werror) = server_get_info(caller, level, n.ptrs);
            Outcome::Reply {
                stub,
                operation: "NetrServerGetInfo",
                detail: format!("server={} level={level}", server.unwrap_or_default()),
                werror,
            }
        }
        0..=53 => Outcome::Fault {
            status: rp.fault_unimplemented,
            operation: None,
        },
        _ => Outcome::Fault {
            status: rp.fault_op_range,
            operation: None,
        },
    }
}

fn share_enum(
    caller: &RpcCaller<'_>,
    level: u32,
    has_resume: bool,
    request_ptrs: u32,
) -> (Vec<u8>, u32) {
    let p = caller.persona;
    let rp = &p.rpc;
    let mut o = caller.ndr_out(request_ptrs);
    let werror = if admin_denied(caller, level) {
        rp.werr_access_denied
    } else if level == 0 || level == 1 || (level == 2 && rp.share_level_2) {
        0
    } else {
        rp.werr_invalid_level
    };
    let mut shares: Vec<&SharePersona> = p.shares.iter().filter(|s| s.listed).collect();
    if let (Some(h), Some(hp)) = (&caller.home, &p.homes) {
        shares.insert(hp.list_position.min(shares.len()), h);
    }
    o.u32(level);
    o.u32(level);
    let total = if werror == 0 {
        let count = u32::try_from(shares.len()).unwrap_or(0);
        o.ptr();
        o.u32(count);
        o.ptr();
        o.u32(count);
        for s in &shares {
            o.ptr();
            if level >= 1 {
                o.u32(s.srvsvc_type);
                o.ptr();
            }
            if level == 2 {
                o.u32(0);
                o.u32(u32::MAX);
                o.u32(caller.uses_of(&s.name));
                o.ptr();
                o.ptr();
            }
        }
        for s in &shares {
            o.wstr(&s.name);
            if level >= 1 {
                o.wstr(&s.remark);
            }
            if level == 2 {
                o.wstr(&s.path);
                o.wstr("");
            }
        }
        count
    } else {
        o.u32(0);
        0
    };
    o.u32(total);
    if has_resume {
        o.ptr();
        o.u32(0);
    } else {
        o.u32(0);
    }
    o.u32(werror);
    (o.b, werror)
}

fn share_get_info(
    caller: &RpcCaller<'_>,
    name: &str,
    level: u32,
    request_ptrs: u32,
) -> (Vec<u8>, u32) {
    let p = caller.persona;
    let rp = &p.rpc;
    let mut o = caller.ndr_out(request_ptrs);
    let home = caller
        .home
        .as_ref()
        .filter(|h| h.name.eq_ignore_ascii_case(name));
    let share = p.share(name).map(|(_, s)| s).or(home);
    let werror = match share {
        None => rp.werr_net_name_not_found,
        Some(_) if admin_denied(caller, level) => rp.werr_access_denied,
        Some(_) if matches!(level, 0 | 1 | 1005) => 0,
        Some(_) if matches!(level, 2 | 502) && rp.share_level_2 => 0,
        Some(_) => rp.werr_invalid_level,
    };
    o.u32(level);
    match share {
        Some(s) if werror == 0 => {
            o.ptr();
            match level {
                0 => {
                    o.ptr();
                    o.wstr(&s.name);
                }
                1 => {
                    o.ptr();
                    o.u32(s.srvsvc_type);
                    o.ptr();
                    o.wstr(&s.name);
                    o.wstr(&s.remark);
                }
                2 | 502 => {
                    let uses = if rp.get_info_uses_all_trees {
                        caller.uses_total()
                    } else {
                        caller.uses_of(&s.name)
                    };
                    let sd = &s.share_security_descriptor.0;
                    o.ptr();
                    o.u32(s.srvsvc_type);
                    o.ptr();
                    o.u32(0);
                    o.u32(u32::MAX);
                    o.u32(uses);
                    o.ptr();
                    o.ptr();
                    if level == 502 {
                        let sd_len = u32::try_from(sd.len()).unwrap_or(0);
                        o.u32(sd_len);
                        if sd.is_empty() {
                            o.u32(0);
                        } else {
                            o.ptr();
                        }
                    }
                    o.wstr(&s.name);
                    o.wstr(&s.remark);
                    o.wstr(&s.path);
                    o.wstr("");
                    if level == 502 && !sd.is_empty() {
                        o.u32(u32::try_from(sd.len()).unwrap_or(0));
                        o.b.put_slice(sd);
                    }
                }
                _ => o.u32(s.shi1005_flags),
            }
        }
        _ => o.u32(0),
    }
    o.u32(werror);
    (o.b, werror)
}

fn server_get_info(caller: &RpcCaller<'_>, level: u32, request_ptrs: u32) -> (Vec<u8>, u32) {
    let p = caller.persona;
    let id = &p.identity;
    let rp = &p.rpc;
    let mut o = caller.ndr_out(request_ptrs);
    let werror = if admin_denied(caller, level) {
        rp.werr_access_denied
    } else if level == 100 || level == 101 {
        0
    } else {
        rp.werr_invalid_level
    };
    o.u32(level);
    if werror == 0 {
        o.ptr();
        o.u32(id.platform_id);
        o.ptr();
        if level == 101 {
            o.u32(id.version_major);
            o.u32(id.version_minor);
            o.u32(id.server_type);
            o.ptr();
        }
        o.wstr(&id.netbios_name);
        if level == 101 {
            o.wstr(&id.server_comment);
        }
    } else {
        o.u32(0);
    }
    o.u32(werror);
    (o.b, werror)
}

// ---------------------------------------------------------------------------------------------
// wkssvc
// ---------------------------------------------------------------------------------------------

fn wkssvc(opnum: u16, stub: &[u8], caller: &RpcCaller<'_>) -> Outcome {
    let p = caller.persona;
    let rp = &p.rpc;
    match opnum {
        0 => {
            let mut n = NdrIn::new(stub);
            let parsed = (|| Some((n.unique_wstr()?, n.u32()?)))();
            let Some((server, level)) = parsed else {
                return Outcome::Fault {
                    status: rp.fault_bad_stub,
                    operation: Some("NetrWkstaGetInfo"),
                };
            };
            let werror = if admin_denied(caller, level) {
                rp.werr_access_denied
            } else if level == 100 {
                0
            } else {
                rp.werr_invalid_level
            };
            let mut o = caller.ndr_out(n.ptrs);
            o.u32(level);
            if werror == 0 {
                o.ptr();
                o.u32(p.identity.platform_id);
                o.ptr();
                o.ptr();
                o.u32(p.identity.version_major);
                o.u32(p.identity.version_minor);
                o.wstr(&p.identity.netbios_name);
                o.wstr(&p.identity.domain);
            } else {
                o.u32(0);
            }
            o.u32(werror);
            Outcome::Reply {
                stub: o.b,
                operation: "NetrWkstaGetInfo",
                detail: format!("server={} level={level}", server.unwrap_or_default()),
                werror,
            }
        }
        1..=30 => Outcome::Fault {
            status: rp.fault_unimplemented,
            operation: None,
        },
        _ => Outcome::Fault {
            status: rp.fault_op_range,
            operation: None,
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A bind PDU for `iface` with NDR32 (context 0) and NDR64 (context 1).
    pub(crate) fn bind_pdu(iface: &RpcInterface, call_id: u32) -> Vec<u8> {
        let mut b = Vec::new();
        header(&mut b, ptype::BIND, PFC_FIRST | PFC_LAST, call_id);
        b.put_u16(4280);
        b.put_u16(4280);
        b.put_u32(0);
        b.put_u8(2);
        b.put_slice(&[0, 0, 0]);
        for (id, ts, ver) in [
            (0u16, NDR32, 2u32),
            (
                1,
                Uuid::parse_str("71710533-beba-4937-8319-b5dbef9ccc36")
                    .map(|u| u.to_bytes_le())
                    .unwrap_or_default(),
                1,
            ),
        ] {
            b.put_u16(id);
            b.put_u8(1);
            b.put_u8(0);
            b.put_slice(&iface.uuid.to_bytes_le());
            b.put_u16(iface.version_major);
            b.put_u16(iface.version_minor);
            b.put_slice(&ts);
            b.put_u32(ver);
        }
        set_frag_len(&mut b);
        b
    }

    /// A request PDU.
    pub(crate) fn request_pdu(call_id: u32, opnum: u16, stub: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        header(&mut b, ptype::REQUEST, PFC_FIRST | PFC_LAST, call_id);
        b.put_u32(u32::try_from(stub.len()).unwrap_or(0));
        b.put_u16(0);
        b.put_u16(opnum);
        b.put_slice(stub);
        set_frag_len(&mut b);
        b
    }

    /// `NetrShareEnum` stub for `\\server`, level 1, with a resume handle.
    pub(crate) fn share_enum_stub(server: &str, level: u32) -> Vec<u8> {
        let mut o = NdrOut::new(0x0002_0000, 4);
        o.ptr();
        o.wstr(server);
        o.u32(level);
        o.u32(level);
        o.ptr();
        o.u32(0);
        o.u32(0);
        o.u32(0xFFFF_FFFF);
        o.ptr();
        o.u32(0);
        o.b
    }

    /// Decodes a level-1 `NetrShareEnum` response stub into (name, type, remark) and WERROR.
    /// (name, type, remark).
    pub(crate) type ShareRow = (String, u32, String);

    pub(crate) fn decode_share_enum_1(stub: &[u8]) -> Option<(Vec<ShareRow>, u32)> {
        let mut n = NdrIn::new(stub);
        let level = n.u32()?;
        let _switch = n.u32()?;
        if level != 1 || n.u32()? == 0 {
            return None;
        }
        let count = n.u32()?;
        let _ptr = n.u32()?;
        let max = n.u32()?;
        if max != count {
            return None;
        }
        let mut types = Vec::new();
        for _ in 0..count {
            n.u32()?;
            types.push(n.u32()?);
            n.u32()?;
        }
        let mut out = Vec::new();
        for t in types {
            let name = n.wstr()?;
            let remark = n.wstr()?;
            out.push((name, t, remark));
        }
        let _total = n.u32()?;
        if n.u32()? != 0 {
            n.u32()?;
        }
        let werror = n.u32()?;
        Some((out, werror))
    }

    /// Stub data of the response PDUs in `bytes` (concatenated pipe output).
    pub(crate) fn response_stub(bytes: &[u8]) -> Option<Vec<u8>> {
        let mut stub = Vec::new();
        let mut pos = 0;
        while pos < bytes.len() {
            let pdu = bytes.get(pos..)?;
            if pdu.get(2) != Some(&ptype::RESPONSE) {
                return None;
            }
            let len = usize::from(le_u16(pdu, 8)?);
            stub.extend_from_slice(pdu.get(24..len)?);
            pos += len;
        }
        Some(stub)
    }

    fn fixture() -> SmbPersona {
        serde_yaml_ng::from_str(include_str!(
            "../tests/fixtures/illustrative-windows-file-server.yaml"
        ))
        .unwrap_or_else(|e| panic!("{e}"))
    }

    fn drain(pipe: &mut RpcPipe) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some((m, _)) = pipe.read(usize::MAX) {
            out.extend_from_slice(&m);
        }
        out
    }

    #[test]
    fn bind_then_share_enum_known_answer() {
        let persona = fixture();
        let index = persona
            .pipes
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case("srvsvc"))
            .unwrap_or_else(|| panic!("srvsvc"));
        let pipe_p = persona.pipes[index].clone();
        let mut next = 0x1000u32;
        let mut alloc = || {
            next += 1;
            next
        };
        let mut rnd = |b: &mut [u8]| b.fill(7);
        let mut caller = RpcCaller {
            persona: &persona,
            assoc_group: &mut alloc,
            random: &mut rnd,
            home: None,
            share_uses: Vec::new(),
            kind: crate::events::SessionKind::Authenticated,
            user: None,
            host: None,
        };
        let mut pipe = RpcPipe::new(index);
        let notes = pipe.write(&pipe_p, &bind_pdu(&pipe_p.interfaces[0], 1), &mut caller);
        assert!(matches!(&notes[..], [RpcNote::Bind { accepted: true, .. }]));
        let ack = drain(&mut pipe);
        assert_eq!(ack[2], ptype::BIND_ACK);
        // Two results: NDR32 accepted, NDR64 refused with the persona reason.
        let sec = usize::from(le_u16(&ack, 24).unwrap_or(0));
        let res = (26 + sec).div_ceil(4) * 4;
        assert_eq!(ack[res], 2);
        assert_eq!(le_u16(&ack, res + 4), Some(0));
        assert_eq!(le_u16(&ack, res + 28), Some(2));
        assert_eq!(
            le_u16(&ack, res + 30),
            Some(persona.rpc.reject_reason_transfer_syntax)
        );

        // Request split across two client fragments.
        let stub = share_enum_stub("\\\\FS-STORE-012", 1);
        let whole = request_pdu(2, 15, &stub);
        let (a, b) = stub.split_at(stub.len() / 2);
        let mut f1 = request_pdu(2, 15, a);
        f1[3] = PFC_FIRST;
        let mut f2 = request_pdu(2, 15, b);
        f2[3] = PFC_LAST;
        let n1 = pipe.write(&pipe_p, &f1, &mut caller);
        assert!(n1.is_empty());
        let n2 = pipe.write(&pipe_p, &f2, &mut caller);
        assert!(matches!(
            &n2[..],
            [RpcNote::Call {
                opnum: 15,
                result: 0,
                ..
            }]
        ));
        let one = drain(&mut pipe);
        let _ = pipe.write(&pipe_p, &whole, &mut caller);
        let two = drain(&mut pipe);
        assert_eq!(response_stub(&one), response_stub(&two));
        let (shares, werror) = response_stub(&one)
            .as_deref()
            .and_then(decode_share_enum_1)
            .unwrap_or_else(|| panic!("decode"));
        assert_eq!(werror, 0);
        let listed: Vec<&str> = persona
            .shares
            .iter()
            .filter(|s| s.listed)
            .map(|s| s.name.as_str())
            .collect();
        let got: Vec<&str> = shares.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(got, listed);

        // Unknown opnum: fault with the persona status.
        let _ = pipe.write(&pipe_p, &request_pdu(3, 200, &[]), &mut caller);
        let fault = drain(&mut pipe);
        assert_eq!(fault[2], ptype::FAULT);
        assert_eq!(
            u32::from_le_bytes([fault[24], fault[25], fault[26], fault[27]]),
            persona.rpc.fault_op_range
        );
    }

    #[test]
    fn hostile_pipe_input_is_bounded() {
        let persona = fixture();
        let pipe_p = persona.pipes[0].clone();
        let mut alloc = || 1u32;
        let mut rnd = |b: &mut [u8]| b.fill(7);
        let mut caller = RpcCaller {
            persona: &persona,
            assoc_group: &mut alloc,
            random: &mut rnd,
            home: None,
            share_uses: Vec::new(),
            kind: crate::events::SessionKind::Authenticated,
            user: None,
            host: None,
        };
        let mut pipe = RpcPipe::new(0);
        let notes = pipe.write(
            &pipe_p,
            &[5, 0, 11, 3, 0x10, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0],
            &mut caller,
        );
        assert!(matches!(&notes[..], [RpcNote::Malformed(_)]));
        let big = vec![0u8; persona.limits.max_pipe_buffer as usize + 1];
        let notes = pipe.write(&pipe_p, &big, &mut caller);
        assert!(matches!(&notes[..], [RpcNote::Malformed(_)]));
    }

    #[test]
    fn ndr_string_layout() {
        let mut o = NdrOut::new(0x20000, 4);
        o.wstr("IPC$");
        assert_eq!(
            o.b,
            vec![
                5, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, b'I', 0, b'P', 0, b'C', 0, b'$', 0, 0, 0
            ]
        );
        let mut i = NdrIn::new(&o.b);
        assert_eq!(i.wstr().as_deref(), Some("IPC$"));
    }

    #[test]
    fn fragmentation_splits_on_eight_byte_boundaries() {
        let stub = vec![7u8; 1000];
        let pdus = response_pdus(1, 0, &stub, 300);
        assert!(pdus.len() > 1);
        let mut total = 0;
        for (i, p) in pdus.iter().enumerate() {
            assert!(p.len() <= 300);
            assert_eq!(usize::from(le_u16(p, 8).unwrap_or(0)), p.len());
            let f = p[3];
            assert_eq!(f & PFC_FIRST != 0, i == 0);
            assert_eq!(f & PFC_LAST != 0, i + 1 == pdus.len());
            total += p.len() - 24;
        }
        assert_eq!(total, 1000);
        let joined: Vec<u8> = pdus.concat();
        assert_eq!(response_stub(&joined), Some(stub));
    }

    /// `NetrShareGetInfo(public, 502)` as rpcclient sent it to the samba-4.22.11 reference, and
    /// the reference's answer byte for byte (relay log ref-tools 0020): referent ids continue
    /// after the request's one pointer, `current_uses` 1 with only IPC$ connected, Samba's
    /// default share ACL.
    #[test]
    fn share_get_info_502_matches_the_reference() {
        let persona: SmbPersona = serde_yaml_ng::from_str(include_str!(
            "../tests/fixtures/captured-samba-4.22.11/persona.yaml"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let request = hex::decode(
            "000002001f000000000000001f00000066007300300031002e006e006f00720074006800770069006e00\
             64002d00740072006100640069006e0067002e006500780061006d0070006c0065000000000007000000\
             00000000070000007000750062006c006900630000000000f6010000",
        )
        .unwrap_or_default();
        let reference = hex::decode(
            "f60100000400020008000200000000000c00020000000000ffffffff01000000100002001400020030000000\
             180002000700000000000000070000007000750062006c0069006300000000001100000000000000110000\
             005000750062006c0069006300200064006f00630075006d0065006e00740073000000000014000000000000\
             001400000043003a005c007300720076005c00730061006d00620061005c007000750062006c00690063000\
             0000100000000000000010000000000000030000000010004800000000000000000000000001400000002001c\
             000100000000001400ff011f0001010000000000010000000000000000",
        )
        .unwrap_or_default();
        let mut alloc = || 1u32;
        let mut rnd = |b: &mut [u8]| b.fill(7);
        let caller = RpcCaller {
            persona: &persona,
            assoc_group: &mut alloc,
            random: &mut rnd,
            home: None,
            share_uses: vec![("IPC$".into(), 1)],
            kind: crate::events::SessionKind::Anonymous,
            user: None,
            host: None,
        };
        match srvsvc(16, &request, &caller) {
            Outcome::Reply { stub, werror, .. } => {
                assert_eq!(werror, 0);
                assert_eq!(hex::encode(stub), hex::encode(reference));
            }
            Outcome::Fault { status, .. } => panic!("fault {status:#x}"),
            Outcome::Start(_) => panic!("a share query starts no program"),
        }
    }
}
