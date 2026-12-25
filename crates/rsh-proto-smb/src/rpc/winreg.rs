//! `winreg`, the remote registry (MS-RRP), answered from `rpc.registry` over an
//! [`SmbHost`](crate::SmbHost). The layouts of the answers follow Samba 4.22.11.

use super::{HANDLE_LEN, HostCtx, NdrIn, NdrOut, Outcome, RpcCaller, RpcNote, RpcPipe, ndr_out};
use crate::events::SmbEvent;
use crate::host::{KeyInfo, MAX_TEXT, RegValue, Role, grant};
use crate::persona::{RegistryPersona, SmbPersona};
use crate::wire::Put;

/// What a context handle stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RegHandle {
    pub(super) path: String,
    pub(super) granted: u32,
}

/// Generic rights of a key (MS-RRP 2.2.3).
const KEY_GENERIC: [u32; 4] = [0x0002_0019, 0x0002_0006, 0x0002_0019, 0x000F_003F];
/// `KEY_WOW64_64KEY` and `KEY_WOW64_32KEY`: the view asked for, not a right.
const VIEW: u32 = 0x0300;

const QUERY_VALUE: u32 = 0x0001;
const SET_VALUE: u32 = 0x0002;
const CREATE_SUB_KEY: u32 = 0x0004;
const ENUMERATE_SUB_KEYS: u32 = 0x0008;
const DELETE: u32 = 0x0001_0000;

/// `REG_CREATED_NEW_KEY` and `REG_OPENED_EXISTING_KEY`.
const CREATED: u32 = 1;
const OPENED: u32 = 2;

/// Longest data buffer a call may bring or ask for.
const MAX_DATA: u32 = 1024 * 1024;

/// An `RPC_UNICODE_STRING` as a request carried it: what it says and its room in bytes.
#[derive(Debug, Default)]
struct Text {
    value: String,
    room: u16,
    /// Whether any character, a terminator included, was sent.
    sent: bool,
}

impl NdrIn<'_> {
    /// The 8 inline bytes of an `RPC_UNICODE_STRING`: room, and whether it has a buffer.
    fn text_head(&mut self) -> Option<(u16, bool)> {
        self.r.align(4)?;
        let _length = self.r.u16()?;
        let room = self.r.u16()?;
        Some((room, self.ptr()? != 0))
    }

    /// The buffer of an `RPC_UNICODE_STRING`, without its terminator.
    fn text_body(&mut self, present: bool) -> Option<String> {
        self.text_counted(present).map(|(s, _)| s)
    }

    /// [`NdrIn::text_body`] with the number of characters sent, a terminator included.
    fn text_counted(&mut self, present: bool) -> Option<(String, usize)> {
        if !present {
            return Some((String::new(), 0));
        }
        let _max = self.u32()?;
        let offset = self.u32()?;
        let actual = usize::try_from(self.u32()?).ok()?;
        if offset != 0 || actual > MAX_TEXT {
            return None;
        }
        let mut s = crate::wire::from_utf16le(self.r.take(actual.checked_mul(2)?)?);
        if s.ends_with('\0') {
            s.pop();
        }
        Some((s, actual))
    }

    /// An `RPC_UNICODE_STRING` parameter.
    fn unicode(&mut self) -> Option<Text> {
        let (room, present) = self.text_head()?;
        let (value, characters) = self.text_counted(present)?;
        Some(Text {
            value,
            room,
            sent: characters > 0,
        })
    }

    /// `[unique, size_is, length_is] BYTE*`: the bytes it holds.
    fn varying_bytes(&mut self) -> Option<Option<Vec<u8>>> {
        if self.ptr()? == 0 {
            return Some(None);
        }
        let max = self.u32()?;
        let offset = self.u32()?;
        let actual = self.u32()?;
        if offset != 0 || actual > max || actual > MAX_DATA {
            return None;
        }
        self.r
            .take(usize::try_from(actual).ok()?)
            .map(|b| Some(b.to_vec()))
    }

    /// `[unique] PRPC_SECURITY_ATTRIBUTES`, read past.
    fn security_attributes(&mut self) -> Option<()> {
        if self.ptr()? == 0 {
            return Some(());
        }
        let _length = self.u32()?;
        let descriptor = self.ptr()?;
        let _in = self.u32()?;
        let _out = self.u32()?;
        let _inherit = self.r.u8()?;
        if descriptor != 0 {
            let _max = self.u32()?;
            let offset = self.u32()?;
            let actual = self.u32()?;
            if offset != 0 || actual > MAX_DATA {
                return None;
            }
            self.r.skip(usize::try_from(actual).ok()?)?;
        }
        Some(())
    }
}

impl NdrOut {
    /// An `RPC_UNICODE_STRING` and its buffer: `text` with its terminator (`None`: nothing),
    /// in a buffer of `room` bytes.
    fn unicode(&mut self, text: Option<&str>, room: u16, buffer: bool) {
        let units: Vec<u16> = text
            .map(|t| t.encode_utf16().chain([0]).collect())
            .unwrap_or_default();
        let bytes = u16::try_from(units.len() * 2).unwrap_or(u16::MAX);
        self.b.pad_to(4);
        self.b.put_u16(bytes);
        self.b.put_u16(room);
        if !buffer {
            self.u32(0);
            return;
        }
        self.ptr();
        self.u32(u32::from(room / 2));
        self.u32(0);
        self.u32(u32::try_from(units.len()).unwrap_or(0));
        for u in units {
            self.b.put_u16(u);
        }
    }

    /// An `RPC_UNICODE_STRING` as it was sent.
    fn echo_unicode(&mut self, text: &Text) {
        let value = (text.sent).then_some(text.value.as_str());
        match value {
            Some(v) => self.unicode(Some(v), text.room, true),
            None => {
                self.b.pad_to(4);
                self.b.put_u16(0);
                self.b.put_u16(text.room);
                self.ptr();
                self.u32(u32::from(text.room / 2));
                self.u32(0);
                self.u32(0);
            }
        }
    }

    /// `[unique] BYTE*` with `size_is` and `length_is`.
    fn varying(&mut self, data: Option<(u32, &[u8])>) {
        let Some((max, data)) = data else {
            self.u32(0);
            return;
        };
        self.ptr();
        self.u32(max);
        self.u32(0);
        self.u32(u32::try_from(data.len()).unwrap_or(0));
        self.b.put_slice(data);
    }
}

/// The `lpType`, `lpData`, `lpcbData` and `lpcbLen` of a request.
#[derive(Default)]
struct DataIn {
    kind: Option<u32>,
    data: Option<Vec<u8>>,
    size: Option<u32>,
    length: Option<u32>,
}

fn data_in(n: &mut NdrIn<'_>) -> Option<DataIn> {
    Some(DataIn {
        kind: n.optional_u32()?,
        data: n.varying_bytes()?,
        size: n.optional_u32()?,
        length: n.optional_u32()?,
    })
}

/// Writes the answer's four data parameters for `value` and returns the status.
fn data_out(o: &mut NdrOut, p: &RegistryPersona, ask: &DataIn, value: &RegValue) -> u32 {
    let needed = u32::try_from(value.data.len()).unwrap_or(u32::MAX);
    let room = ask.size.unwrap_or(0);
    let mut status = 0;
    o.optional_u32(ask.kind.map(|_| value.kind));
    let given = match &ask.data {
        None => {
            o.varying(None);
            0
        }
        Some(_) if needed <= room => {
            o.varying(Some((needed, &value.data)));
            needed
        }
        // Too small: the client's own bytes come back.
        Some(sent) => {
            status = p.codes.more_data;
            let kept = sent.get(..sent.len().min(value.data.len())).unwrap_or(&[]);
            o.varying(Some((needed, kept)));
            u32::try_from(kept.len()).unwrap_or(0)
        }
    };
    o.optional_u32(ask.size.map(|_| needed));
    o.optional_u32(ask.length.map(|_| given));
    status
}

/// The answer's data parameters of a call that found nothing: the request's, echoed or empty.
fn nothing_out(o: &mut NdrOut, ask: &DataIn, echo: bool) {
    o.optional_u32(ask.kind.map(|_| 0));
    let data = ask.data.as_deref().filter(|_| echo).unwrap_or(&[]);
    let length = u32::try_from(data.len()).unwrap_or(0);
    o.varying(ask.data.as_ref().map(|_| (length, data)));
    o.optional_u32(ask.size.map(|_| length));
    o.optional_u32(ask.length.map(|_| length));
}

fn reply(o: NdrOut, operation: &'static str, detail: String, status: u32) -> Outcome {
    Outcome::Reply {
        stub: o.b,
        operation,
        detail,
        werror: status,
    }
}

/// The path of `sub` under `parent`.
fn join(parent: &str, sub: &str) -> String {
    let sub = sub.trim_matches('\\');
    if sub.is_empty() {
        parent.to_owned()
    } else {
        format!("{parent}\\{sub}")
    }
}

/// The root a predefined-key opnum opens.
fn root_of(opnum: u16) -> Option<(&'static str, &'static str)> {
    Some(match opnum {
        0 => ("HKCR", "OpenClassesRoot"),
        1 => ("HKCU", "OpenCurrentUser"),
        2 => ("HKLM", "OpenLocalMachine"),
        3 => ("HKPD", "OpenPerformanceData"),
        4 => ("HKU", "OpenUsers"),
        27 => ("HKCC", "OpenCurrentConfig"),
        32 => ("HKPT", "OpenPerformanceText"),
        33 => ("HKPN", "OpenPerformanceNlsText"),
        _ => return None,
    })
}

/// One call being answered.
struct Call<'a> {
    p: &'a RegistryPersona,
    persona: &'a SmbPersona,
    ctx: &'a HostCtx,
    notes: &'a mut Vec<RpcNote>,
}

impl Call<'_> {
    fn out(&self, request: &NdrIn<'_>) -> NdrOut {
        ndr_out(self.persona, request.ptrs)
    }

    /// What the caller may be granted on a key.
    fn allowed(&self, key: &KeyInfo) -> u32 {
        match (self.ctx.role, key.user_access) {
            (Role::Administrator, _) => self.p.access.administrator,
            (_, Some(mask)) => mask,
            (role, None) => self.p.access.of(role),
        }
    }

    /// The rights to grant on `path`, or the status that refuses it.
    fn open(&self, path: &str, access: u32) -> Result<u32, u32> {
        let key = self.ctx.host.key(path).ok_or(self.p.codes.file_not_found)?;
        let allowed = self.allowed(&key);
        grant(access & !VIEW, allowed, KEY_GENERIC)
            .filter(|_| allowed != 0)
            .ok_or(self.p.codes.access_denied)
    }

    /// The key behind `handle` if it was opened with `right`.
    fn key(&self, handle: &RegHandle, right: u32) -> Result<KeyInfo, u32> {
        if handle.granted & right != right {
            return Err(self.p.codes.access_denied);
        }
        self.ctx
            .host
            .key(&handle.path)
            .ok_or(self.p.codes.file_not_found)
    }

    fn change(
        &mut self,
        operation: &str,
        key: &str,
        value: Option<(&str, Option<u32>, &[u8])>,
        status: u32,
    ) {
        let max = self.persona.limits.max_event_bytes as usize;
        let data = value.map_or(&[][..], |(_, _, d)| d);
        self.notes
            .push(RpcNote::Event(Box::new(SmbEvent::RegistryChange {
                session_id: self.ctx.session_id,
                operation: operation.to_owned(),
                key: key.to_owned(),
                value: value.map(|(name, _, _)| name.to_owned()),
                value_type: value.and_then(|(_, kind, _)| kind),
                data: data.get(..data.len().min(max)).unwrap_or(&[]).to_vec(),
                data_length: u32::try_from(data.len()).unwrap_or(u32::MAX),
                status,
            })));
    }
}

impl RpcPipe {
    pub(super) fn reg_new_handle(
        &mut self,
        h: RegHandle,
        p: &RegistryPersona,
        random: &mut dyn FnMut(&mut [u8]),
    ) -> [u8; HANDLE_LEN] {
        let mut b = [0u8; HANDLE_LEN];
        random(&mut b[4..]);
        b[..4].copy_from_slice(&p.handle_attributes.to_le_bytes());
        let max = usize::try_from(p.max_handles).unwrap_or(usize::MAX).max(1);
        while self.reg_handles.len() >= max {
            self.reg_handles.pop_front();
        }
        self.reg_handles.push_back((b, h));
        b
    }

    /// Answers a call on a `winreg` pipe.
    pub(super) fn winreg(
        &mut self,
        opnum: u16,
        stub: &[u8],
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) -> Outcome {
        let persona = caller.persona;
        let rp = &persona.rpc;
        let fault = |status, operation| Outcome::Fault { status, operation };
        let (Some(p), true) = (rp.registry.as_ref(), caller.host.is_some()) else {
            return fault(rp.fault_unimplemented, None);
        };
        if opnum > p.max_opnum {
            return fault(rp.fault_op_range, None);
        }
        if let Some(status) = p.faults.get(&opnum) {
            return fault(*status, None);
        }
        let mut n = NdrIn::new(stub);
        let answer = if let Some((root, operation)) = root_of(opnum) {
            self.open_root(p, root, operation, &mut n, caller)
        } else {
            match opnum {
                5 | 6 | 7 | 8 | 9 | 10 | 11 | 15 | 16 | 17 | 20 | 22 | 26 | 31 | 35 => {
                    self.on_key(p, opnum, &mut n, caller, notes)
                }
                _ => return fault(rp.fault_unimplemented, None),
            }
        };
        answer.unwrap_or_else(|| fault(rp.fault_bad_stub, None))
    }

    fn open_root(
        &mut self,
        p: &RegistryPersona,
        root: &str,
        operation: &'static str,
        n: &mut NdrIn<'_>,
        caller: &mut RpcCaller<'_>,
    ) -> Option<Outcome> {
        // `ServerName` is a pointer to one character.
        if n.ptr()? != 0 {
            n.u16()?;
        }
        let access = n.u32()?;
        let ctx = caller.host.as_ref()?;
        let mut o = ndr_out(caller.persona, n.ptrs);
        let call = Call {
            p,
            persona: caller.persona,
            ctx,
            notes: &mut Vec::new(),
        };
        let listed = p.roots.iter().any(|r| r.eq_ignore_ascii_case(root));
        let opened = if listed {
            call.open(root, access)
        } else {
            Err(p.codes.file_not_found)
        };
        let status = match opened {
            Ok(granted) => {
                let handle = RegHandle {
                    path: root.to_owned(),
                    granted,
                };
                let h = self.reg_new_handle(handle, p, caller.random);
                o.handle(&h);
                0
            }
            Err(status) => {
                o.handle(&[0; HANDLE_LEN]);
                status
            }
        };
        o.u32(status);
        Some(reply(o, operation, format!("access={access:#x}"), status))
    }

    /// The calls made on a key handle. `None`: an undecodable stub.
    fn on_key(
        &mut self,
        p: &RegistryPersona,
        opnum: u16,
        n: &mut NdrIn<'_>,
        caller: &mut RpcCaller<'_>,
        notes: &mut Vec<RpcNote>,
    ) -> Option<Outcome> {
        let raw = n.handle()?;
        let ctx = caller.host.as_ref()?;
        let mut call = Call {
            p,
            persona: caller.persona,
            ctx,
            notes,
        };
        let Some(at) = self.reg_handles.iter().position(|(k, _)| *k == raw) else {
            return Some(match p.bad_handle_fault {
                Some(status) => Outcome::Fault {
                    status,
                    operation: None,
                },
                None => {
                    let mut o = NdrOut::new(0, 1);
                    o.u32(p.codes.invalid_handle);
                    reply(
                        o,
                        "BaseReg",
                        "invalid handle".into(),
                        p.codes.invalid_handle,
                    )
                }
            });
        };
        let handle = self.reg_handles.get(at)?.1.clone();
        let outcome = match opnum {
            5 => {
                self.reg_handles.remove(at);
                let mut o = call.out(n);
                o.handle(&[0; HANDLE_LEN]);
                o.u32(0);
                reply(o, "BaseRegCloseKey", handle.path, 0)
            }
            11 => {
                let mut o = call.out(n);
                o.u32(0);
                reply(o, "BaseRegFlushKey", handle.path, 0)
            }
            26 => {
                let mut o = call.out(n);
                o.u32(p.version);
                o.u32(0);
                reply(o, "BaseRegGetVersion", handle.path, 0)
            }
            15 => {
                let sub = n.unicode()?;
                let _options = n.u32()?;
                let access = n.u32()?;
                let path = join(&handle.path, &sub.value);
                let opened = call.open(&path, access);
                let mut o = call.out(n);
                let status = match opened {
                    Ok(granted) => {
                        let h = RegHandle {
                            path: path.clone(),
                            granted,
                        };
                        o.handle(&self.reg_new_handle(h, p, caller.random));
                        0
                    }
                    Err(status) => {
                        o.handle(&[0; HANDLE_LEN]);
                        status
                    }
                };
                o.u32(status);
                let detail = format!("key={path} access={access:#x}");
                reply(o, "BaseRegOpenKey", detail, status)
            }
            6 => {
                let (room_of_name, name_present) = n.text_head()?;
                let _ = room_of_name;
                let sub = n.text_body(name_present)?;
                let (_, class_present) = n.text_head()?;
                let class = n.text_body(class_present)?;
                let _options = n.u32()?;
                let access = n.u32()?;
                n.security_attributes()?;
                let disposition = n.optional_u32()?;
                let path = join(&handle.path, &sub);
                let (status, existed) = call.create(&handle, &path, &class);
                let mut o = call.out(n);
                if status == 0 {
                    let granted = call.open(&path, access).unwrap_or(0);
                    let h = RegHandle {
                        path: path.clone(),
                        granted,
                    };
                    o.handle(&self.reg_new_handle(h, p, caller.random));
                } else {
                    o.handle(&[0; HANDLE_LEN]);
                }
                o.optional_u32(disposition.map(|sent| {
                    if status != 0 {
                        sent
                    } else if existed {
                        OPENED
                    } else {
                        CREATED
                    }
                }));
                o.u32(status);
                reply(o, "BaseRegCreateKey", format!("key={path}"), status)
            }
            7 | 35 => {
                let sub = n.unicode()?;
                let path = join(&handle.path, &sub.value);
                let status = call.delete(&handle, &path);
                call.change("delete_key", &path, None, status);
                let mut o = call.out(n);
                o.u32(status);
                reply(o, "BaseRegDeleteKey", format!("key={path}"), status)
            }
            8 => {
                let name = n.unicode()?.value;
                let status = match call.key(&handle, SET_VALUE) {
                    Err(status) => status,
                    Ok(_) if call.ctx.host.delete_value(&handle.path, &name) => 0,
                    Ok(_) => p.codes.file_not_found,
                };
                call.change(
                    "delete_value",
                    &handle.path,
                    Some((&name, None, &[])),
                    status,
                );
                let mut o = call.out(n);
                o.u32(status);
                reply(o, "BaseRegDeleteValue", format!("value={name}"), status)
            }
            22 => {
                let name = n.unicode()?.value;
                let kind = n.u32()?;
                let data = n.bytes(MAX_DATA as usize)?;
                let _size = n.u32()?;
                let status = match call.key(&handle, SET_VALUE) {
                    Err(status) => status,
                    Ok(_) => {
                        let value = RegValue {
                            name: name.clone(),
                            kind,
                            data: data.clone(),
                        };
                        match call.ctx.host.set_value(&handle.path, value) {
                            Ok(()) => 0,
                            Err(_) => p.codes.no_room,
                        }
                    }
                };
                let set = (name.as_str(), Some(kind), data.as_slice());
                call.change("set_value", &handle.path, Some(set), status);
                let mut o = call.out(n);
                o.u32(status);
                reply(o, "BaseRegSetValue", format!("value={name}"), status)
            }
            17 => {
                let name = n.unicode()?.value;
                let ask = data_in(n)?;
                let found = call.key(&handle, QUERY_VALUE).and_then(|k| {
                    let name = name.to_uppercase();
                    k.values
                        .into_iter()
                        .find(|v| v.name.to_uppercase() == name)
                        .ok_or(p.codes.file_not_found)
                });
                let mut o = call.out(n);
                let status = match found {
                    Ok(v) => data_out(&mut o, p, &ask, &v),
                    Err(status) => {
                        nothing_out(&mut o, &ask, false);
                        status
                    }
                };
                o.u32(status);
                let detail = format!("key={} value={name}", handle.path);
                reply(o, "BaseRegQueryValue", detail, status)
            }
            10 => {
                let index = usize::try_from(n.u32()?).ok()?;
                let name = n.unicode()?;
                let ask = data_in(n)?;
                let found = call
                    .key(&handle, QUERY_VALUE)
                    .and_then(|k| k.values.into_iter().nth(index).ok_or(p.codes.no_more_items));
                let mut o = call.out(n);
                let status = match found {
                    Ok(v) => {
                        o.unicode(Some(&v.name), name.room, true);
                        data_out(&mut o, p, &ask, &v)
                    }
                    Err(status) => {
                        o.unicode(Some(""), name.room, true);
                        nothing_out(&mut o, &ask, true);
                        status
                    }
                };
                o.u32(status);
                let detail = format!("key={} index={index}", handle.path);
                reply(o, "BaseRegEnumValue", detail, status)
            }
            9 => {
                let index = usize::try_from(n.u32()?).ok()?;
                let name = n.unicode()?;
                let class = if n.ptr()? == 0 {
                    None
                } else {
                    Some(n.unicode()?)
                };
                let time = if n.ptr()? == 0 {
                    None
                } else {
                    Some((n.u32()?, n.u32()?))
                };
                if class.is_none() {
                    // smbd wants a class buffer: without one the arguments come back as
                    // they were sent, with `ERROR_INVALID_PARAMETER`.
                    let mut o = call.out(n);
                    o.echo_unicode(&name);
                    o.u32(0);
                    match time {
                        Some((low, high)) => {
                            o.ptr();
                            o.u32(low);
                            o.u32(high);
                        }
                        None => o.u32(0),
                    }
                    let status = p.codes.invalid_parameter;
                    o.u32(status);
                    let detail = format!("key={} index={index}", handle.path);
                    return Some(reply(o, "BaseRegEnumKey", detail, status));
                }
                let found = call.key(&handle, ENUMERATE_SUB_KEYS).and_then(|k| {
                    k.subkeys
                        .into_iter()
                        .nth(index)
                        .ok_or(p.codes.no_more_items)
                });
                let mut status = 0;
                let (found, class_name) = match found {
                    Ok(sub) => {
                        let child = call.ctx.host.key(&join(&handle.path, &sub));
                        let room = (sub.encode_utf16().count() + 1) * 2;
                        if room > usize::from(name.room) {
                            status = p.codes.more_data;
                            (None, String::new())
                        } else {
                            (Some(sub), child.map(|c| c.class).unwrap_or_default())
                        }
                    }
                    Err(s) => {
                        status = s;
                        (None, String::new())
                    }
                };
                let mut o = call.out(n);
                o.unicode(found.as_deref(), name.room, true);
                match &class {
                    Some(c) => {
                        o.ptr();
                        let text = (!class_name.is_empty()).then_some(class_name.as_str());
                        o.unicode(text, c.room, true);
                    }
                    None => o.u32(0),
                }
                match time {
                    Some(_) => {
                        o.ptr();
                        o.u32(0);
                        o.u32(0);
                    }
                    None => o.u32(0),
                }
                o.u32(status);
                let detail = format!("key={} index={index}", handle.path);
                reply(o, "BaseRegEnumKey", detail, status)
            }
            16 => {
                let asked = n.unicode()?;
                let info = call.key(&handle, QUERY_VALUE);
                let mut status = 0;
                let key = info.unwrap_or_else(|s| {
                    status = s;
                    KeyInfo::default()
                });
                let classes = key
                    .subkeys
                    .iter()
                    .filter_map(|s| call.ctx.host.key(&join(&handle.path, s)))
                    .map(|k| k.class)
                    .filter(|c| !c.is_empty())
                    .map(|c| p.max_subkey_length.of(&c))
                    .max();
                let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
                let mut o = call.out(n);
                if key.class.is_empty() {
                    o.unicode(None, 0, false);
                } else {
                    let units = (key.class.encode_utf16().count() + 1) * 2;
                    let needed = u16::try_from(units).unwrap_or(u16::MAX);
                    o.unicode(Some(&key.class), asked.room.max(needed), true);
                }
                o.u32(count(key.subkeys.len()));
                let longest = key.subkeys.iter().map(|s| p.max_subkey_length.of(s)).max();
                o.u32(longest.unwrap_or(0));
                o.u32(classes.unwrap_or(0));
                o.u32(count(key.values.len()));
                let names = key
                    .values
                    .iter()
                    .map(|v| p.max_value_name_length.of(&v.name));
                o.u32(names.max().unwrap_or(0));
                o.u32(
                    key.values
                        .iter()
                        .map(|v| count(v.data.len()))
                        .max()
                        .unwrap_or(0),
                );
                o.u32(p.security_descriptor_length);
                o.u32(0);
                o.u32(0);
                o.u32(status);
                reply(o, "BaseRegQueryInfoKey", handle.path, status)
            }
            20 | 31 => {
                let target = n.unicode()?.value;
                // Saving takes the backup privilege, which administrators hold.
                let status = if ctx.role == Role::Administrator {
                    p.save_status
                } else {
                    p.codes.access_denied
                };
                call.notes
                    .push(RpcNote::Event(Box::new(SmbEvent::RegistrySave {
                        session_id: ctx.session_id,
                        key: handle.path.clone(),
                        target: target.clone(),
                        status,
                    })));
                let mut o = call.out(n);
                o.u32(status);
                let detail = format!("key={} file={target}", handle.path);
                reply(o, "BaseRegSaveKey", detail, status)
            }
            _ => return None,
        };
        Some(outcome)
    }
}

impl Call<'_> {
    /// `BaseRegCreateKey` under `parent`: the status, and whether the key was there.
    fn create(&mut self, parent: &RegHandle, path: &str, class: &str) -> (u32, bool) {
        let p = self.p;
        if let Err(status) = self.key(parent, 0) {
            return (status, false);
        }
        if self.ctx.host.key(path).is_some() {
            return (0, true);
        }
        let mut status = 0;
        if parent.granted & CREATE_SUB_KEY == 0 {
            status = p.codes.access_denied;
        } else {
            // Every key missing on the way is made.
            let below = path.get(parent.path.len()..).unwrap_or("");
            let mut at = parent.path.clone();
            for part in below.split('\\').filter(|s| !s.is_empty()) {
                at = join(&at, part);
                let class = if at.len() == path.len() { class } else { "" };
                if self.ctx.host.create_key(&at, class).is_err() {
                    status = p.codes.no_room;
                    break;
                }
            }
        }
        self.change("create_key", path, None, status);
        (status, false)
    }

    /// `BaseRegDeleteKey`.
    fn delete(&mut self, parent: &RegHandle, path: &str) -> u32 {
        let p = self.p;
        if let Err(status) = self.key(parent, 0) {
            return status;
        }
        let Some(key) = self.ctx.host.key(path) else {
            return p.codes.file_not_found;
        };
        if !key.subkeys.is_empty()
            || self.allowed(&key) & DELETE == 0
            || path.len() == parent.path.len()
        {
            p.codes.access_denied
        } else if self.ctx.host.delete_key(path) {
            0
        } else {
            p.codes.file_not_found
        }
    }
}
