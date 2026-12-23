//! `svcctl`, the service control manager (MS-SCMR), answered from `rpc.services` over an
//! [`SmbHost`](crate::SmbHost). Services are records: nothing is started, stopped or run.

use rsh_base::{CapturedCredential, CapturedSecret};

use super::{HANDLE_LEN, HostCtx, NdrIn, NdrOut, Outcome, RpcCaller, RpcNote, RpcPipe, ndr_out};
use crate::crypto::decrypt_secret;
use crate::events::SmbEvent;
use crate::host::{
    self, MAX_TEXT, SERVICE_RUNNING, SERVICE_STOPPED, Service, ServiceStart, Upload, grant,
};
use crate::persona::{ServiceControlPersona, SmbPersona};
use crate::wire::{Put, from_utf16le};

/// What a context handle stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SvcHandle {
    Manager { granted: u32 },
    Service { name: String, granted: u32 },
}

/// Generic rights of the manager and of a service (MS-SCMR 3.1.4).
const MANAGER_GENERIC: [u32; 4] = [0x0002_0014, 0x0002_0022, 0x0002_0009, 0x000F_003F];
const SERVICE_GENERIC: [u32; 4] = [0x0002_008D, 0x0002_0002, 0x0002_0170, 0x000F_01FF];

const MANAGER_CONNECT: u32 = 0x0001;
const MANAGER_CREATE: u32 = 0x0002;
const MANAGER_ENUMERATE: u32 = 0x0004;
const QUERY_CONFIG: u32 = 0x0001;
const CHANGE_CONFIG: u32 = 0x0002;
const QUERY_STATUS: u32 = 0x0004;
const ENUMERATE_DEPENDENTS: u32 = 0x0008;
const START: u32 = 0x0010;
const STOP: u32 = 0x0020;
const PAUSE_CONTINUE: u32 = 0x0040;
const INTERROGATE: u32 = 0x0080;
const USER_CONTROL: u32 = 0x0100;
const DELETE: u32 = 0x0001_0000;

const NO_CHANGE: u32 = u32::MAX;
const DISABLED: u32 = 4;
/// `SERVICE_ACCEPT_STOP` and `SERVICE_ACCEPT_PAUSE_CONTINUE`.
const ACCEPT_STOP: u32 = 1;
const ACCEPT_PAUSE: u32 = 2;

/// Longest output buffer a caller may ask for (MS-SCMR 2.2.9).
const MAX_BUFFER: u32 = 256 * 1024;
/// Longest service name (MS-SCMR 3.1.4.12).
const MAX_NAME: usize = 256;
/// Most arguments of a start, and dependencies of a service, kept.
const MAX_LIST: usize = 1024;

impl NdrIn<'_> {
    /// `[string] wchar_t*` of at most `MAX_TEXT` characters.
    pub(super) fn text(&mut self) -> Option<String> {
        self.wstr_up_to(u32::try_from(MAX_TEXT).ok()?)
    }

    /// `[unique, string] wchar_t*`.
    pub(super) fn optional_text(&mut self) -> Option<Option<String>> {
        if self.ptr()? == 0 {
            Some(None)
        } else {
            self.text().map(Some)
        }
    }

    /// A conformant byte array of at most `limit` bytes.
    pub(super) fn bytes(&mut self, limit: usize) -> Option<Vec<u8>> {
        let n = usize::try_from(self.u32()?).ok()?;
        if n > limit {
            return None;
        }
        self.r.take(n).map(<[u8]>::to_vec)
    }

    /// `[unique, size_is] BYTE*`.
    fn optional_bytes(&mut self) -> Option<Option<Vec<u8>>> {
        if self.ptr()? == 0 {
            Some(None)
        } else {
            self.bytes(2 * MAX_TEXT).map(Some)
        }
    }

    /// `[unique] DWORD*`.
    pub(super) fn optional_u32(&mut self) -> Option<Option<u32>> {
        if self.ptr()? == 0 {
            Some(None)
        } else {
            self.u32().map(Some)
        }
    }
}

impl NdrOut {
    /// A `[unique] DWORD*` output, present when the request's was.
    pub(super) fn optional_u32(&mut self, v: Option<u32>) {
        match v {
            Some(v) => {
                self.ptr();
                self.u32(v);
            }
            None => self.u32(0),
        }
    }

    /// An output buffer `[size_is(size)] BYTE*` holding `data`, zeros after it.
    pub(super) fn buffer(&mut self, size: u32, data: &[u8]) {
        self.u32(size);
        let size = usize::try_from(size).unwrap_or(0);
        let held = data.get(..data.len().min(size)).unwrap_or(&[]);
        self.b.put_slice(held);
        self.b.resize(self.b.len() + (size - held.len()), 0);
    }
}

fn align4(n: usize) -> usize {
    n.div_ceil(4) * 4
}

/// UTF-16LE with its terminator.
fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn le32(out: &mut Vec<u8>, v: u32) {
    out.put_u32(v);
}

/// `SERVICE_STATUS`.
fn status_fields(s: &Service) -> [u32; 7] {
    let (kind, state) = (s.service_type, s.state);
    [kind, state, s.controls_accepted, s.exit_code, 0, 0, 0]
}

/// `SERVICE_STATUS_PROCESS`.
fn process_fields(s: &Service) -> [u32; 9] {
    [
        s.service_type,
        s.state,
        s.controls_accepted,
        s.exit_code,
        0,
        0,
        0,
        s.pid,
        0,
    ]
}

/// The buffer of an enumeration: the entries, then their names, which the entries give as
/// offsets into the buffer.
fn enumeration(services: &[Service], process: bool) -> Vec<u8> {
    let entry = if process { 44 } else { 36 };
    let mut head = Vec::new();
    let mut names = Vec::new();
    let start = services.len() * entry;
    let offset = |names: &Vec<u8>| u32::try_from(start + names.len()).unwrap_or(0);
    for s in services {
        le32(&mut head, offset(&names));
        names.put_slice(&wide(&s.name));
        le32(&mut head, offset(&names));
        names.put_slice(&wide(&s.display_name));
        if process {
            for v in process_fields(s) {
                le32(&mut head, v);
            }
        } else {
            for v in status_fields(s) {
                le32(&mut head, v);
            }
        }
    }
    head.extend(names);
    head
}

/// One call being answered.
struct Call<'a> {
    p: &'a ServiceControlPersona,
    persona: &'a SmbPersona,
    ctx: &'a HostCtx,
    notes: &'a mut Vec<RpcNote>,
}

impl Call<'_> {
    fn event(&mut self, event: SmbEvent) {
        self.notes.push(RpcNote::Event(Box::new(event)));
    }

    fn out(&self, request: &NdrIn<'_>) -> NdrOut {
        ndr_out(self.persona, request.ptrs)
    }

    fn service(&self, name: &str) -> Option<Service> {
        self.ctx.host.service(name)
    }

    fn linked(&self, command: &str) -> Vec<Upload> {
        host::linked(
            command,
            &self.p.path_variables,
            &self.persona.shares,
            &self.ctx.uploads,
        )
    }

    fn control_event(
        &mut self,
        operation: &str,
        name: &str,
        control: Option<u32>,
        service: Option<&Service>,
        status: u32,
    ) {
        let command = service.map_or_else(String::new, |s| s.binary_path.clone());
        let uploaded = self.linked(&command);
        self.event(SmbEvent::ServiceControl {
            session_id: self.ctx.session_id,
            operation: operation.to_owned(),
            name: name.to_owned(),
            control,
            command_line: command,
            arguments: Vec::new(),
            uploaded,
            status,
        });
    }

    fn config_event(&mut self, operation: &str, s: &Service, status: u32) {
        let uploaded = self.linked(&s.binary_path);
        self.event(SmbEvent::ServiceConfig {
            session_id: self.ctx.session_id,
            operation: operation.to_owned(),
            name: s.name.clone(),
            display_name: s.display_name.clone(),
            service_type: s.service_type,
            start_type: s.start_type,
            account: s.account.clone(),
            command_line: s.binary_path.clone(),
            uploaded,
            status,
        });
    }

    /// Records the password given with `service`, in clear when the session key opens it.
    fn credential(&mut self, service: &str, account: &str, secret: Option<&[u8]>) {
        let Some(secret) = secret.filter(|s| !s.is_empty()) else {
            return;
        };
        let clear = self
            .ctx
            .app_key
            .and_then(|k| decrypt_secret(secret, &k))
            .map(|bytes| {
                let mut bytes = bytes;
                while bytes.ends_with(&[0, 0]) {
                    bytes.truncate(bytes.len() - 2);
                }
                bytes
            });
        let secret = match clear {
            Some(bytes) => {
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .filter_map(|c| c.try_into().ok().map(u16::from_le_bytes))
                    .collect();
                match String::from_utf16(&units) {
                    Ok(password) if bytes.len().is_multiple_of(2) => {
                        CapturedSecret::Plaintext { password }
                    }
                    _ => CapturedSecret::PlaintextBytes { password: bytes },
                }
            }
            None => CapturedSecret::Hash {
                scheme: "ms-scmr-encrypted".to_owned(),
                value: hex::encode(secret),
            },
        };
        let (domain, username) = match account.split_once('\\') {
            Some((d, u)) => (Some(d.to_owned()), u.to_owned()),
            None => match account.split_once('@') {
                Some((u, d)) => (Some(d.to_owned()), u.to_owned()),
                None => (None, account.to_owned()),
            },
        };
        self.event(SmbEvent::ServiceCredential {
            session_id: self.ctx.session_id,
            service: service.to_owned(),
            credential: CapturedCredential {
                mechanism: "service-account".to_owned(),
                username: (!username.is_empty()).then_some(username),
                domain,
                workstation: None,
                secret,
            },
        });
    }
}

fn reply(o: NdrOut, operation: &'static str, detail: String, status: u32) -> Outcome {
    Outcome::Reply {
        stub: o.b,
        operation,
        detail,
        werror: status,
    }
}

/// The parameters of `RCreateServiceW` and `RChangeServiceConfigW` that both carry.
#[derive(Default)]
struct Config {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path: Option<String>,
    group: Option<String>,
    tag: Option<u32>,
    dependencies: Option<Vec<u8>>,
    account: Option<String>,
    password: Option<Vec<u8>>,
}

fn dependency_names(list: Option<&[u8]>) -> Vec<String> {
    let Some(list) = list else {
        return Vec::new();
    };
    from_utf16le(list)
        .split('\0')
        .filter(|s| !s.is_empty())
        .take(MAX_LIST)
        .map(str::to_owned)
        .collect()
}

/// `argc` and `argv` of `RStartServiceW`.
fn arguments(n: &mut NdrIn<'_>) -> Option<Vec<String>> {
    let argc = usize::try_from(n.u32()?).ok()?;
    if n.ptr()? == 0 {
        return Some(Vec::new());
    }
    let count = usize::try_from(n.u32()?).ok()?;
    if argc > MAX_LIST || count != argc {
        return None;
    }
    let mut pointers = Vec::with_capacity(count);
    for _ in 0..count {
        pointers.push(n.ptr()?);
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for p in pointers {
        if p == 0 {
            continue;
        }
        let s = n.text()?;
        total = total.saturating_add(s.len());
        if total > MAX_TEXT {
            return None;
        }
        out.push(s);
    }
    Some(out)
}

/// Applies a start that passed its checks: the handler's `answer`, or the persona's.
pub(super) fn finish_start(
    start: &ServiceStart,
    answer: Option<u32>,
    caller: &RpcCaller<'_>,
    notes: &mut Vec<RpcNote>,
) -> (Vec<u8>, u32) {
    let mut o = caller.ndr_out(0);
    let (Some(p), Some(ctx)) = (&caller.persona.rpc.services, &caller.host) else {
        let status = caller.persona.status.access_denied;
        o.u32(status);
        return (o.b, status);
    };
    let service = ctx.host.service(&start.name);
    let status = match &service {
        None => p.codes.marked_for_delete,
        Some(s) => {
            answer
                .or(s.start_status)
                .unwrap_or(if s.foreign { p.start.foreign_status } else { 0 })
        }
    };
    let status = match service {
        Some(mut s) if status == 0 => {
            s.state = SERVICE_RUNNING;
            s.exit_code = 0;
            s.controls_accepted = p.start.running_controls;
            match ctx.host.put_service(s) {
                Ok(()) => 0,
                Err(_) => p.codes.no_room,
            }
        }
        _ => status,
    };
    notes.push(RpcNote::Event(Box::new(SmbEvent::ServiceControl {
        session_id: ctx.session_id,
        operation: "start".to_owned(),
        name: start.name.clone(),
        control: None,
        command_line: start.command_line.clone(),
        arguments: start.arguments.clone(),
        uploaded: start.uploaded.clone(),
        status,
    })));
    o.u32(status);
    (o.b, status)
}

impl RpcPipe {
    pub(super) fn svc_new_handle(
        &mut self,
        h: SvcHandle,
        p: &ServiceControlPersona,
        random: &mut dyn FnMut(&mut [u8]),
    ) -> [u8; HANDLE_LEN] {
        let mut b = [0u8; HANDLE_LEN];
        random(&mut b[4..]);
        b[..4].copy_from_slice(&p.handle_attributes.to_le_bytes());
        let max = usize::try_from(p.max_handles).unwrap_or(usize::MAX).max(1);
        while self.svc_handles.len() >= max {
            self.svc_handles.pop_front();
        }
        self.svc_handles.push_back((b, h));
        b
    }

    fn svc_handle(&self, b: &[u8; HANDLE_LEN]) -> Option<SvcHandle> {
        self.svc_handles
            .iter()
            .find(|(k, _)| k == b)
            .map(|(_, h)| h.clone())
    }

    /// Answers a call on a `svcctl` pipe.
    pub(super) fn svcctl(
        &mut self,
        opnum: u16,
        stub: &[u8],
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) -> Outcome {
        let persona = caller.persona;
        let rp = &persona.rpc;
        let fault = |status, operation| Outcome::Fault { status, operation };
        let (Some(p), true) = (rp.services.as_ref(), caller.host.is_some()) else {
            return fault(rp.fault_unimplemented, None);
        };
        if opnum > p.max_opnum {
            return fault(rp.fault_op_range, None);
        }
        if let Some(status) = p.faults.get(&opnum) {
            return fault(*status, None);
        }
        let mut n = NdrIn::new(stub);
        let answer = match opnum {
            0 => self.close_service_handle(p, &mut n, caller),
            15 => self.open_manager(p, &mut n, caller),
            16 => self.open_service(p, &mut n, caller),
            1 | 2 | 6 | 11 | 12 | 13 | 14 | 17 | 19 | 20 | 21 | 39 | 40 | 42 | 45 => {
                self.on_handle(p, opnum, &mut n, caller, notes)
            }
            _ => return fault(rp.fault_unimplemented, None),
        };
        answer.unwrap_or_else(|| fault(rp.fault_bad_stub, Some(operation_name(opnum))))
    }

    /// The answer to a handle that was never given out or is closed.
    fn bad_handle(
        &self,
        p: &ServiceControlPersona,
        operation: &'static str,
        zeros: usize,
    ) -> Outcome {
        match p.bad_handle_fault {
            Some(status) => Outcome::Fault {
                status,
                operation: Some(operation),
            },
            None => {
                let mut o = NdrOut::new(0, 1);
                o.b.resize(zeros, 0);
                o.u32(p.codes.invalid_handle);
                reply(
                    o,
                    operation,
                    "invalid handle".into(),
                    p.codes.invalid_handle,
                )
            }
        }
    }

    fn close_service_handle(
        &mut self,
        p: &ServiceControlPersona,
        n: &mut NdrIn<'_>,
        caller: &RpcCaller<'_>,
    ) -> Option<Outcome> {
        let h = n.handle()?;
        let Some(i) = self.svc_handles.iter().position(|(k, _)| *k == h) else {
            return Some(self.bad_handle(p, "RCloseServiceHandle", HANDLE_LEN));
        };
        self.svc_handles.remove(i);
        let mut o = caller.ndr_out(0);
        o.handle(&[0; HANDLE_LEN]);
        o.u32(0);
        Some(reply(o, "RCloseServiceHandle", String::new(), 0))
    }

    fn open_manager(
        &mut self,
        p: &ServiceControlPersona,
        n: &mut NdrIn<'_>,
        caller: &mut RpcCaller<'_>,
    ) -> Option<Outcome> {
        let machine = n.optional_text()?;
        let database = n.optional_text()?;
        let access = n.u32()?;
        let role = caller.host.as_ref()?.role;
        let known = database.as_ref().is_none_or(|d| {
            p.databases.is_empty() || p.databases.iter().any(|k| k.eq_ignore_ascii_case(d))
        });
        let granted = grant(access, p.manager_access.of(role), MANAGER_GENERIC);
        let mut o = caller.ndr_out(n.ptrs);
        let status = match granted {
            _ if !known => {
                o.handle(&[0; HANDLE_LEN]);
                p.codes.no_such_database
            }
            None => {
                o.handle(&[0; HANDLE_LEN]);
                p.codes.access_denied
            }
            Some(granted) => {
                // Connecting is part of every open (MS-SCMR 3.1.4.15).
                let handle = SvcHandle::Manager {
                    granted: granted | MANAGER_CONNECT,
                };
                let h = self.svc_new_handle(handle, p, caller.random);
                o.handle(&h);
                0
            }
        };
        o.u32(status);
        let detail = format!(
            "machine={} database={} access={access:#x}",
            machine.unwrap_or_default(),
            database.unwrap_or_default()
        );
        Some(reply(o, "ROpenSCManagerW", detail, status))
    }

    fn open_service(
        &mut self,
        p: &ServiceControlPersona,
        n: &mut NdrIn<'_>,
        caller: &mut RpcCaller<'_>,
    ) -> Option<Outcome> {
        let manager = n.handle()?;
        let name = n.text()?;
        let access = n.u32()?;
        let ctx = caller.host.as_ref()?;
        let (role, service) = (ctx.role, ctx.host.service(&name));
        let mut o = caller.ndr_out(n.ptrs);
        let status = match (self.svc_handle(&manager), service) {
            (None, _) => return Some(self.bad_handle(p, "ROpenServiceW", HANDLE_LEN)),
            (Some(SvcHandle::Service { .. }), _) => p.codes.invalid_handle,
            (Some(_), None) => p.codes.no_such_service,
            (Some(_), Some(s)) => match grant(access, p.service_access.of(role), SERVICE_GENERIC) {
                None => p.codes.access_denied,
                Some(granted) => {
                    let handle = SvcHandle::Service {
                        name: s.name,
                        granted,
                    };
                    let h = self.svc_new_handle(handle, p, caller.random);
                    o.handle(&h);
                    0
                }
            },
        };
        if status != 0 {
            o.handle(&[0; HANDLE_LEN]);
        }
        o.u32(status);
        let detail = format!("service={name} access={access:#x}");
        Some(reply(o, "ROpenServiceW", detail, status))
    }

    /// The calls made on a handle. `None`: an undecodable stub.
    fn on_handle(
        &mut self,
        p: &ServiceControlPersona,
        opnum: u16,
        n: &mut NdrIn<'_>,
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) -> Option<Outcome> {
        let handle = n.handle()?;
        let held = self.svc_handle(&handle);
        let ctx = caller.host.as_ref()?;
        let mut call = Call {
            p,
            persona: caller.persona,
            ctx,
            notes,
        };
        // What the manager calls need, and what the service calls find behind their handle.
        let manager = match &held {
            Some(SvcHandle::Manager { granted }) => Some(*granted),
            _ => None,
        };
        let (name, granted) = match &held {
            Some(SvcHandle::Service { name, granted }) => (name.clone(), *granted),
            _ => (String::new(), 0),
        };
        let is_service = matches!(held, Some(SvcHandle::Service { .. }));
        let service = is_service.then(|| call.service(&name)).flatten();
        // The status of a service handle that lacks `right`, or whose service is gone.
        let check = |right: u32| -> u32 {
            if !is_service {
                p.codes.invalid_handle
            } else if granted & right != right {
                p.codes.access_denied
            } else if service.is_none() {
                p.codes.marked_for_delete
            } else {
                0
            }
        };
        let check_manager = |right: u32| -> u32 {
            match manager {
                None => p.codes.invalid_handle,
                Some(g) if g & right != right => p.codes.access_denied,
                Some(_) => 0,
            }
        };
        let operation = operation_name(opnum);
        // The answer's outputs when the handle is unknown, in bytes before the status.
        let zeros = match opnum {
            1 | 6 => 28,
            _ => 0,
        };
        if held.is_none() {
            return Some(self.bad_handle(p, operation, zeros));
        }
        let answer = match opnum {
            1 => {
                let control = n.u32()?;
                let mut status = match control {
                    1 => check(STOP),
                    2 | 3 | 6..=10 => check(PAUSE_CONTINUE),
                    4 => check(INTERROGATE),
                    128..=255 => check(USER_CONTROL),
                    _ => p.codes.invalid_parameter,
                };
                let mut now = service.clone().unwrap_or_default();
                if status == 0 {
                    match control {
                        1 if now.state == SERVICE_STOPPED => status = p.codes.stop_inactive,
                        128..=255 => {
                            status = match now.state {
                                SERVICE_STOPPED if p.codes.stop_inactive != 0 => {
                                    p.codes.stop_inactive
                                }
                                _ => p.codes.user_control,
                            };
                        }
                        1 if now.controls_accepted & ACCEPT_STOP == 0 => {
                            status = p.codes.invalid_control;
                        }
                        1 => {
                            now.state = SERVICE_STOPPED;
                            now.controls_accepted = 0;
                            if call.ctx.host.put_service(now.clone()).is_err() {
                                status = p.codes.no_room;
                            }
                        }
                        2 | 3 if now.controls_accepted & ACCEPT_PAUSE == 0 => {
                            status = p.codes.invalid_control;
                        }
                        // `SERVICE_PAUSED` and `SERVICE_RUNNING`.
                        2 | 3 => {
                            now.state = if control == 2 { 7 } else { SERVICE_RUNNING };
                            if call.ctx.host.put_service(now.clone()).is_err() {
                                status = p.codes.no_room;
                            }
                        }
                        _ => {}
                    }
                }
                if control != 4 {
                    let operation = if control == 1 { "stop" } else { "control" };
                    call.control_event(operation, &name, Some(control), service.as_ref(), status);
                }
                let mut o = call.out(n);
                let fields = if status == 0 {
                    status_fields(&now)
                } else {
                    [0; 7]
                };
                for v in fields {
                    o.u32(v);
                }
                o.u32(status);
                let detail = format!("service={name} control={control}");
                reply(o, operation, detail, status)
            }
            2 => {
                let mut status = check(DELETE);
                if status == 0 && !call.ctx.host.remove_service(&name) {
                    status = p.codes.marked_for_delete;
                }
                call.control_event("delete", &name, None, service.as_ref(), status);
                let mut o = call.out(n);
                o.u32(status);
                reply(o, operation, format!("service={name}"), status)
            }
            6 => {
                let status = check(QUERY_STATUS);
                let fields = match &service {
                    Some(s) if status == 0 => status_fields(s),
                    _ => [0; 7],
                };
                let mut o = call.out(n);
                for v in fields {
                    o.u32(v);
                }
                o.u32(status);
                reply(o, operation, format!("service={name}"), status)
            }
            40 => {
                let level = n.u16()?;
                let size = n.u32()?;
                if size > MAX_BUFFER {
                    return None;
                }
                let mut status = check(QUERY_STATUS);
                if status == 0 && level != 0 {
                    status = p.codes.invalid_level;
                }
                let mut data = Vec::new();
                let mut needed = 0;
                if status == 0
                    && let Some(s) = &service
                {
                    for v in process_fields(s) {
                        le32(&mut data, v);
                    }
                    needed = 36;
                    if size < needed {
                        status = p.codes.insufficient_buffer;
                        data.clear();
                    } else if p.echo_buffer_size {
                        needed = size;
                    }
                }
                let mut o = call.out(n);
                o.buffer(size, &data);
                o.u32(needed);
                o.u32(status);
                reply(o, operation, format!("service={name}"), status)
            }
            17 => {
                let size = n.u32()?;
                let mut status = check(QUERY_CONFIG);
                let s = service.clone().unwrap_or_default();
                // The strings in the order they follow the structure, `None` for NULL.
                let strings = [
                    Some(s.binary_path.as_str()),
                    (!s.load_order_group.is_empty()).then_some(s.load_order_group.as_str()),
                    None,
                    Some(s.account.as_str()),
                    Some(s.display_name.as_str()),
                ];
                let dependencies: String = s.dependencies.iter().map(|d| format!("{d}/")).collect();
                let strings = {
                    let mut strings = strings;
                    strings[2] = (!dependencies.is_empty()).then_some(dependencies.as_str());
                    strings
                };
                let mut needed = 36usize;
                for v in strings.iter().flatten() {
                    needed = align4(needed) + 12 + wide(v).len();
                }
                let mut needed = u32::try_from(align4(needed)).unwrap_or(u32::MAX);
                if status == 0 && size < needed {
                    status = p.codes.insufficient_buffer;
                }
                if status != 0 && status != p.codes.insufficient_buffer {
                    needed = 0;
                }
                let mut o = call.out(n);
                if status == 0 {
                    o.u32(s.config_type.unwrap_or(s.service_type));
                    o.u32(s.start_type);
                    o.u32(s.error_control);
                    for (i, v) in strings.iter().enumerate() {
                        // The tag stands between the group and the dependencies.
                        if i == 2 {
                            o.u32(0);
                        }
                        match v {
                            Some(_) => o.ptr(),
                            None => o.u32(0),
                        }
                    }
                    for v in strings.iter().flatten() {
                        o.wstr(v);
                    }
                    if p.echo_buffer_size {
                        needed = size;
                    }
                } else {
                    for _ in 0..9 {
                        o.u32(0);
                    }
                }
                o.u32(needed);
                o.u32(status);
                reply(o, operation, format!("service={name}"), status)
            }
            39 => {
                let level = n.u32()?;
                let size = n.u32()?;
                if size > MAX_BUFFER {
                    return None;
                }
                let mut status = check(QUERY_CONFIG);
                let mut data = Vec::new();
                if status == 0 {
                    match level {
                        1 => {
                            let text = service.as_ref().map_or("", |s| s.description.as_str());
                            le32(&mut data, if text.is_empty() { 0 } else { 4 });
                            if !text.is_empty() {
                                data.extend(wide(text));
                                data.resize(align4(data.len()), 0);
                            }
                        }
                        // No failure actions.
                        2 => data.resize(20, 0),
                        _ => status = p.codes.invalid_level,
                    }
                }
                let mut needed = u32::try_from(data.len()).unwrap_or(u32::MAX);
                if status == 0 && size < needed {
                    status = p.codes.insufficient_buffer;
                    data.clear();
                } else if status == 0 && p.echo_buffer_size {
                    needed = size;
                }
                let mut o = call.out(n);
                o.buffer(size, &data);
                o.u32(needed);
                o.u32(status);
                let detail = format!("service={name} level={level}");
                reply(o, operation, detail, status)
            }
            14 | 42 => {
                let extended = opnum == 42;
                let level = if extended { n.u16()? } else { 0 };
                let kinds = n.u32()?;
                let states = n.u32()?;
                let size = n.u32()?;
                let resume = n.optional_u32()?;
                let group = if extended { n.optional_text()? } else { None };
                if size > MAX_BUFFER {
                    return None;
                }
                let mut status = check_manager(MANAGER_ENUMERATE);
                if status == 0 && level != 0 {
                    status = p.codes.invalid_level;
                } else if status == 0 && !(1..=3).contains(&states) {
                    status = p.codes.invalid_parameter;
                }
                let mut listed = Vec::new();
                if status == 0 {
                    listed = call.ctx.host.services();
                    if !p.enum_ignores_filters {
                        listed.retain(|s| {
                            let active = s.state != SERVICE_STOPPED;
                            s.service_type & kinds != 0
                                && states & if active { 1 } else { 2 } != 0
                                && group.as_deref().is_none_or(|g| {
                                    g.is_empty() || s.load_order_group.eq_ignore_ascii_case(g)
                                })
                        });
                    }
                    let from = usize::try_from(resume.unwrap_or(0)).unwrap_or(usize::MAX);
                    listed = listed.split_off(from.min(listed.len()));
                }
                let mut data = enumeration(&listed, extended);
                let mut needed = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let mut returned = u32::try_from(listed.len()).unwrap_or(0);
                // All of them or none, as Samba answers.
                if status == 0 && size < needed {
                    status = p.codes.more_data;
                    data.clear();
                    returned = 0;
                } else if status == 0 && p.echo_buffer_size {
                    needed = size;
                }
                if status != 0 && status != p.codes.more_data {
                    data.clear();
                    needed = 0;
                    returned = 0;
                }
                let mut o = call.out(n);
                o.buffer(size, &data);
                o.u32(needed);
                o.u32(returned);
                o.optional_u32(resume.map(|_| 0));
                o.u32(status);
                let detail = format!("type={kinds:#x} state={states} size={size}");
                reply(o, operation, detail, status)
            }
            13 => {
                let states = n.u32()?;
                let size = n.u32()?;
                if size > MAX_BUFFER {
                    return None;
                }
                let mut status = check(ENUMERATE_DEPENDENTS);
                let mut listed = Vec::new();
                if status == 0 {
                    listed = call.ctx.host.services();
                    listed.retain(|s| s.dependencies.iter().any(|d| d.eq_ignore_ascii_case(&name)));
                    listed.reverse();
                }
                let mut data = enumeration(&listed, false);
                let needed = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let mut returned = u32::try_from(listed.len()).unwrap_or(0);
                if status == 0 && size < needed {
                    status = p.codes.more_data;
                    data.clear();
                    returned = 0;
                }
                let mut o = call.out(n);
                o.buffer(size, &data);
                o.u32(needed);
                o.u32(returned);
                o.u32(status);
                let detail = format!("service={name} state={states}");
                reply(o, operation, detail, status)
            }
            19 => {
                let args = arguments(n)?;
                let mut status = check(START);
                if status == 0
                    && let Some(s) = &service
                {
                    if s.start_type == DISABLED {
                        status = p.codes.disabled;
                    } else if s.state == SERVICE_RUNNING {
                        status = p.codes.already_running;
                    } else {
                        return Some(Outcome::Start(Box::new(ServiceStart {
                            session_id: call.ctx.session_id,
                            principal: call.ctx.principal.clone(),
                            name: s.name.clone(),
                            command_line: s.binary_path.clone(),
                            account: s.account.clone(),
                            arguments: args,
                            uploaded: call.linked(&s.binary_path),
                        })));
                    }
                }
                call.control_event("start", &name, None, service.as_ref(), status);
                let mut o = call.out(n);
                o.u32(status);
                reply(o, operation, format!("service={name}"), status)
            }
            20 | 21 => {
                // The name asked about, and the client's room in characters.
                let asked = n.text()?;
                let room = n.u32()?;
                let by_display = opnum == 21;
                let mut status = check_manager(MANAGER_CONNECT);
                let found = (status == 0)
                    .then(|| {
                        call.ctx.host.services().into_iter().find(|s| {
                            if by_display {
                                s.display_name.eq_ignore_ascii_case(&asked)
                            } else {
                                s.name.eq_ignore_ascii_case(&asked)
                            }
                        })
                    })
                    .flatten();
                if status == 0 && found.is_none() {
                    status = p.codes.no_such_service;
                }
                let mut answer = found
                    .map(|s| if by_display { s.name } else { s.display_name })
                    .unwrap_or_default();
                let length = u32::try_from(answer.encode_utf16().count()).unwrap_or(u32::MAX);
                if status == 0 && room <= length {
                    status = p.codes.insufficient_buffer;
                    answer.clear();
                }
                let mut o = call.out(n);
                o.wstr(&answer);
                o.u32(length);
                o.u32(status);
                reply(o, operation, format!("name={asked}"), status)
            }
            12 | 45 => {
                let (status, tag, made) = call.create(n, check_manager(MANAGER_CREATE))?;
                let mut o = call.out(n);
                o.optional_u32(tag);
                let handle = match made {
                    Some((name, access)) if status == 0 => {
                        let granted = grant(access, p.service_access.of(ctx.role), SERVICE_GENERIC)
                            .unwrap_or(p.service_access.of(ctx.role));
                        let handle = SvcHandle::Service { name, granted };
                        self.svc_new_handle(handle, p, caller.random)
                    }
                    _ => [0; HANDLE_LEN],
                };
                o.handle(&handle);
                o.u32(status);
                reply(o, operation, String::new(), status)
            }
            11 => {
                let allowed = check(CHANGE_CONFIG);
                let (status, tag) = call.change(n, &name, service, allowed)?;
                let mut o = call.out(n);
                o.optional_u32(tag);
                o.u32(status);
                reply(o, operation, format!("service={name}"), status)
            }
            _ => return None,
        };
        Some(answer)
    }
}

/// The status of a creation, the tag asked for, and the name and access of the new service.
type Created = (u32, Option<u32>, Option<(String, u32)>);

impl Call<'_> {
    /// `RCreateServiceW` after its handle.
    fn create(&mut self, n: &mut NdrIn<'_>, denied: u32) -> Option<Created> {
        let p = self.p;
        let name = n.text()?;
        let display = n.optional_text()?;
        let access = n.u32()?;
        let mut c = Config {
            service_type: n.u32()?,
            start_type: n.u32()?,
            error_control: n.u32()?,
            binary_path: Some(n.text()?),
            group: n.optional_text()?,
            tag: n.optional_u32()?,
            dependencies: n.optional_bytes()?,
            ..Config::default()
        };
        let _dependencies_size = n.u32()?;
        c.account = n.optional_text()?;
        c.password = n.optional_bytes()?;
        let _password_size = n.u32()?;

        let display_name = display.unwrap_or_else(|| name.clone());
        let service = Service {
            name: name.clone(),
            display_name: display_name.clone(),
            service_type: c.service_type,
            start_type: c.start_type,
            error_control: c.error_control,
            binary_path: c.binary_path.unwrap_or_default(),
            account: c
                .account
                .filter(|a| !a.is_empty())
                .unwrap_or_else(|| p.default_account.clone()),
            state: SERVICE_STOPPED,
            load_order_group: c.group.unwrap_or_default(),
            dependencies: dependency_names(c.dependencies.as_deref()),
            foreign: true,
            ..Service::default()
        };
        let mut status = denied;
        if status == 0 {
            let existing = self.ctx.host.services();
            let taken = |n: &str| {
                let n = n.to_uppercase();
                existing
                    .iter()
                    .any(|s| s.name.to_uppercase() == n || s.display_name.to_uppercase() == n)
            };
            if name.is_empty() || name.chars().count() > MAX_NAME || name.contains(['/', '\\']) {
                status = p.codes.invalid_name;
            } else if service.binary_path.is_empty()
                || service.start_type > DISABLED
                || service.error_control > 3
                || !matches!(service.service_type, 1 | 2 | 0x10 | 0x20 | 0x110 | 0x120)
            {
                status = p.codes.invalid_parameter;
            } else if self.service(&name).is_some() {
                status = p.codes.service_exists;
            } else if taken(&display_name) {
                status = p.codes.duplicate_name;
            } else if self.ctx.host.put_service(service.clone()).is_err() {
                status = p.codes.no_room;
            }
        }
        self.config_event("create", &service, status);
        self.credential(&service.name, &service.account, c.password.as_deref());
        Some((status, c.tag.map(|_| 0), Some((service.name, access))))
    }

    /// `RChangeServiceConfigW` after its handle: the status and the tag asked for.
    fn change(
        &mut self,
        n: &mut NdrIn<'_>,
        name: &str,
        service: Option<Service>,
        mut status: u32,
    ) -> Option<(u32, Option<u32>)> {
        let p = self.p;
        let mut c = Config {
            service_type: n.u32()?,
            start_type: n.u32()?,
            error_control: n.u32()?,
            binary_path: n.optional_text()?,
            group: n.optional_text()?,
            tag: n.optional_u32()?,
            dependencies: n.optional_bytes()?,
            ..Config::default()
        };
        let _dependencies_size = n.u32()?;
        c.account = n.optional_text()?;
        c.password = n.optional_bytes()?;
        let _password_size = n.u32()?;
        let display = n.optional_text()?;

        let mut s = service.unwrap_or_else(|| Service {
            name: name.to_owned(),
            ..Service::default()
        });
        let keep = |new: u32, old: u32| if new == NO_CHANGE { old } else { new };
        s.service_type = keep(c.service_type, s.service_type);
        if c.service_type != NO_CHANGE {
            s.config_type = None;
        }
        s.start_type = keep(c.start_type, s.start_type);
        s.error_control = keep(c.error_control, s.error_control);
        if let Some(path) = c.binary_path.filter(|x| !x.is_empty()) {
            s.foreign = true;
            s.start_status = None;
            s.binary_path = path;
        }
        if let Some(group) = c.group {
            s.load_order_group = group;
        }
        if let Some(d) = &c.dependencies {
            s.dependencies = dependency_names(Some(d));
        }
        if let Some(account) = c.account.filter(|a| !a.is_empty()) {
            s.account = account;
        }
        if let Some(display) = display.filter(|d| !d.is_empty()) {
            s.display_name = display;
        }
        if status == 0 && (s.start_type > DISABLED || s.error_control > 3) {
            status = p.codes.invalid_parameter;
        }
        if status == 0 && self.ctx.host.put_service(s.clone()).is_err() {
            status = p.codes.no_room;
        }
        self.config_event("change", &s, status);
        self.credential(&s.name, &s.account, c.password.as_deref());
        Some((status, c.tag.map(|_| 0)))
    }
}

fn operation_name(opnum: u16) -> &'static str {
    match opnum {
        0 => "RCloseServiceHandle",
        1 => "RControlService",
        2 => "RDeleteService",
        6 => "RQueryServiceStatus",
        11 => "RChangeServiceConfigW",
        12 => "RCreateServiceW",
        13 => "REnumDependentServicesW",
        14 => "REnumServicesStatusW",
        15 => "ROpenSCManagerW",
        16 => "ROpenServiceW",
        17 => "RQueryServiceConfigW",
        19 => "RStartServiceW",
        20 => "RGetServiceDisplayNameW",
        21 => "RGetServiceKeyNameW",
        39 => "RQueryServiceConfig2W",
        40 => "RQueryServiceStatusEx",
        42 => "REnumServicesStatusExW",
        45 => "RCreateServiceWOW64W",
        _ => "",
    }
}
