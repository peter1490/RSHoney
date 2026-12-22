//! The machine behind the service-control (`svcctl`, MS-SCMR) and remote-registry (`winreg`,
//! MS-RRP) pipes: its persona sections, the overlay that clients change ([`SmbHost`], with
//! [`MemHost`] in memory), and the link between files a client uploaded and the command lines
//! that name them.
//!
//! Nothing here runs, writes or connects to anything: services and keys are records.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::events::SessionPrincipal;
use crate::persona::{HexBytes, SharePersona};

/// Longest command line, key path or name the engine takes, in characters.
pub const MAX_TEXT: usize = 32_767;
/// Most components a registry path may have.
pub const MAX_KEY_DEPTH: usize = 512;
/// Most uploaded files linked to one command line.
const MAX_LINKS: usize = 8;

/// `SERVICE_STOPPED` and `SERVICE_RUNNING` (MS-SCMR 2.2.47).
pub const SERVICE_STOPPED: u32 = 1;
pub const SERVICE_RUNNING: u32 = 4;

/// Who a caller is to the service database and the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// An account named in `rpc.administrators`.
    Administrator,
    /// Any other account the server accepted.
    User,
    /// Anonymous and guest sessions.
    Anonymous,
}

/// Access rights the three kinds of caller may be granted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessMasks {
    pub administrator: u32,
    pub user: u32,
    pub anonymous: u32,
}

impl AccessMasks {
    /// What `role` may be granted.
    pub fn of(&self, role: Role) -> u32 {
        match role {
            Role::Administrator => self.administrator,
            Role::User => self.user,
            Role::Anonymous => self.anonymous,
        }
    }
}

/// `MAXIMUM_ALLOWED` and the four generic rights (MS-DTYP 2.4.3).
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC: [u32; 4] = [0x8000_0000, 0x4000_0000, 0x2000_0000, 0x1000_0000];

/// The rights granted for `requested` to a caller who may have `allowed`, or `None` when it
/// asks for more. `generic` is what the object maps generic read, write, execute and all to.
pub(crate) fn grant(requested: u32, allowed: u32, generic: [u32; 4]) -> Option<u32> {
    let mut wanted = requested & !MAXIMUM_ALLOWED;
    for (bit, rights) in GENERIC.into_iter().zip(generic) {
        if wanted & bit != 0 {
            wanted = (wanted & !bit) | rights;
        }
    }
    if wanted & !allowed != 0 {
        None
    } else if requested & MAXIMUM_ALLOWED != 0 {
        Some(allowed)
    } else {
        Some(wanted)
    }
}

/// Win32 error codes the service database answers with: what a reference answers in each case.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceCodes {
    pub access_denied: u32,
    /// A handle of the wrong kind (and an unknown one without `bad_handle_fault`).
    pub invalid_handle: u32,
    pub invalid_parameter: u32,
    pub insufficient_buffer: u32,
    pub more_data: u32,
    pub invalid_level: u32,
    /// A service name that is empty, too long or has a slash.
    pub invalid_name: u32,
    pub no_such_service: u32,
    pub service_exists: u32,
    pub duplicate_name: u32,
    pub marked_for_delete: u32,
    pub already_running: u32,
    /// `STOP` sent to a service that is not running; 0 answers success.
    pub stop_inactive: u32,
    /// A pause, continue or parameter control the service does not accept.
    pub invalid_control: u32,
    /// A user-defined control (128 to 255) sent to a running service.
    pub user_control: u32,
    /// A start of a disabled service.
    pub disabled: u32,
    pub no_such_database: u32,
    /// The handler did not answer a start in time.
    pub request_timeout: u32,
    /// The overlay is full.
    pub no_room: u32,
}

/// How starting a service answers.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStartPersona {
    /// Status of the start of a service a client created or reconfigured, unless the handler
    /// answers: what the reference says of a program that does not report as a service.
    pub foreign_status: u32,
    /// Controls a service accepts once it runs (`SERVICE_ACCEPT_*`).
    pub running_controls: u32,
    /// How long the handler has to answer before `codes.request_timeout`, milliseconds.
    pub handler_wait_ms: u64,
}

/// One service of the database.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    /// `SERVICE_*` type bits, as its status reports them.
    pub service_type: u32,
    /// The type its configuration reports, where that differs.
    #[serde(default)]
    pub config_type: Option<u32>,
    /// `dwWin32ExitCode` of its status.
    #[serde(default)]
    pub exit_code: u32,
    pub start_type: u32,
    #[serde(default)]
    pub error_control: u32,
    /// The whole command line.
    pub binary_path: String,
    /// The account it runs as.
    #[serde(default)]
    pub account: String,
    /// `SERVICE_STOPPED` (1) … `SERVICE_PAUSED` (7).
    pub state: u32,
    #[serde(default)]
    pub controls_accepted: u32,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub load_order_group: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Status answered to a start, instead of the rules of `start`.
    #[serde(default)]
    pub start_status: Option<u32>,
    /// A client created or reconfigured it: starting it would run a program of the client's.
    #[serde(default)]
    pub foreign: bool,
}

/// The service control manager (`rpc.services`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceControlPersona {
    /// Highest operation number: above it `rpc.fault_op_range`, a call this engine does not
    /// serve `rpc.fault_unimplemented`.
    pub max_opnum: u16,
    /// Operation numbers the reference faults although it has them, with the fault.
    #[serde(default)]
    pub faults: BTreeMap<u16, u32>,
    /// `context_handle_attributes` of the handles handed out.
    #[serde(default)]
    pub handle_attributes: u32,
    /// Fault for a handle that was never handed out or is closed; absent:
    /// `codes.invalid_handle` in an ordinary answer.
    #[serde(default)]
    pub bad_handle_fault: Option<u32>,
    /// Handles one pipe keeps; the oldest are forgotten first.
    pub max_handles: u32,
    pub codes: ServiceCodes,
    /// Rights on the service control manager (`SC_MANAGER_*`).
    pub manager_access: AccessMasks,
    /// Rights on a service (`SERVICE_*`).
    pub service_access: AccessMasks,
    /// Database names `ROpenSCManagerW` accepts besides none; empty: any.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Account of a service created without one.
    pub default_account: String,
    /// `pcbBytesNeeded` of a call that succeeded is the size of the client's buffer (Samba), not
    /// the size of what it holds.
    #[serde(default)]
    pub echo_buffer_size: bool,
    /// Enumerations list every service whatever type and state were asked for (Samba).
    #[serde(default)]
    pub enum_ignores_filters: bool,
    /// Variables replaced in a command line when looking for the file it names, such as
    /// `%systemroot%`.
    #[serde(default)]
    pub path_variables: BTreeMap<String, String>,
    pub start: ServiceStartPersona,
    #[serde(default)]
    pub services: Vec<Service>,
}

/// Win32 error codes the registry answers with.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryCodes {
    pub access_denied: u32,
    pub invalid_handle: u32,
    pub invalid_parameter: u32,
    pub file_not_found: u32,
    pub more_data: u32,
    pub no_more_items: u32,
    /// The overlay is full.
    pub no_room: u32,
}

/// One value of the persona's registry: its data in the form that reads best.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegValuePersona {
    #[serde(default)]
    pub name: String,
    /// `REG_*` type.
    #[serde(rename = "type")]
    pub kind: u32,
    /// A string, stored as UTF-16 with its terminator.
    #[serde(default)]
    pub text: Option<String>,
    /// A `REG_MULTI_SZ`.
    #[serde(default)]
    pub strings: Option<Vec<String>>,
    #[serde(default)]
    pub dword: Option<u32>,
    #[serde(default)]
    pub binary: Option<HexBytes>,
}

impl RegValuePersona {
    /// The value as the registry holds it.
    pub fn value(&self) -> RegValue {
        let data = if let Some(s) = &self.text {
            wide(s).collect()
        } else if let Some(list) = &self.strings {
            list.iter()
                .flat_map(|s| wide(s))
                .chain([0, 0])
                .collect::<Vec<u8>>()
        } else if let Some(v) = self.dword {
            v.to_le_bytes().to_vec()
        } else {
            self.binary.as_ref().map_or_else(Vec::new, |b| b.0.clone())
        };
        RegValue {
            name: self.name.clone(),
            kind: self.kind,
            data,
        }
    }
}

/// A string as UTF-16LE with its terminator.
fn wide(s: &str) -> impl Iterator<Item = u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes)
}

/// One key of the persona's registry; the keys above it exist with it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegKeyPersona {
    /// `HKLM\SOFTWARE\…`, starting with one of `roots`.
    pub path: String,
    #[serde(default)]
    pub class: String,
    #[serde(default)]
    pub values: Vec<RegValuePersona>,
    /// Rights of those who are not administrators, instead of `access`; 0 denies the key.
    #[serde(default)]
    pub user_access: Option<u32>,
}

/// How `BaseRegQueryInfoKey` counts a name in `lpcbMaxSubKeyLen` and `lpcbMaxValueNameLen`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameLength {
    /// Units for each UTF-16 character: 2 to count bytes, 1 to count characters.
    pub unit: u32,
    /// Whether the terminator is counted.
    pub terminator: bool,
}

impl NameLength {
    /// The length reported for `name`.
    pub(crate) fn of(self, name: &str) -> u32 {
        let chars = name.encode_utf16().count() + usize::from(self.terminator);
        u32::try_from(chars)
            .unwrap_or(u32::MAX)
            .saturating_mul(self.unit)
    }
}

/// The remote registry (`rpc.registry`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryPersona {
    pub max_opnum: u16,
    #[serde(default)]
    pub faults: BTreeMap<u16, u32>,
    #[serde(default)]
    pub handle_attributes: u32,
    #[serde(default)]
    pub bad_handle_fault: Option<u32>,
    pub max_handles: u32,
    /// `BaseRegGetVersion`.
    pub version: u32,
    /// `lpcbMaxSubKeyLen` of `BaseRegQueryInfoKey`, and the longest class.
    pub max_subkey_length: NameLength,
    /// `lpcbMaxValueNameLen` of `BaseRegQueryInfoKey`.
    pub max_value_name_length: NameLength,
    /// `lpcbSecurityDescriptor` of `BaseRegQueryInfoKey`.
    #[serde(default)]
    pub security_descriptor_length: u32,
    pub codes: RegistryCodes,
    /// Predefined keys that open (`HKCR`, `HKCU`, `HKLM`, `HKPD`, `HKU`, `HKCC`, `HKPT`,
    /// `HKPN`); others answer `codes.file_not_found`.
    pub roots: Vec<String>,
    /// Rights on a key (`KEY_*`).
    pub access: AccessMasks,
    /// Status of `BaseRegSaveKey` by an administrator. 0 reports the file as written; nothing
    /// is written either way.
    pub save_status: u32,
    /// Subkeys are enumerated sorted by name without case, instead of in the order they were
    /// listed here or created.
    #[serde(default)]
    pub sorted_subkeys: bool,
    #[serde(default)]
    pub keys: Vec<RegKeyPersona>,
}

/// Bounds of what clients may add to the overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HostLimits {
    /// Services, those of the persona included.
    pub max_services: u32,
    /// Registry keys, those of the persona included.
    pub max_keys: u32,
    /// Registry values, those of the persona included.
    pub max_values: u32,
    /// Bytes of one value.
    pub max_value_bytes: u32,
    /// Bytes of all values, names and command lines that clients added.
    pub max_added_bytes: u32,
    /// Uploaded files remembered for linking; the oldest are forgotten first.
    pub max_uploads: u32,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_services: 256,
            max_keys: 4096,
            max_values: 8192,
            max_value_bytes: 64 * 1024,
            max_added_bytes: 1024 * 1024,
            max_uploads: 256,
        }
    }
}

/// One registry value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegValue {
    pub name: String,
    /// `REG_*` type.
    pub kind: u32,
    pub data: Vec<u8>,
}

/// One registry key, as [`SmbHost::key`] describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyInfo {
    pub class: String,
    /// Names of the keys directly below, in order.
    pub subkeys: Vec<String>,
    pub values: Vec<RegValue>,
    pub user_access: Option<u32>,
}

/// A file a client wrote to a share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub share: String,
    /// Path on the share, components joined by `\`.
    pub path: String,
    /// The highest offset written.
    pub size: u64,
}

/// A service a client asked to start, for [`crate::SmbHandler::start_service`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStart {
    pub session_id: u64,
    pub principal: SessionPrincipal,
    pub name: String,
    pub command_line: String,
    pub account: String,
    pub arguments: Vec<String>,
    /// Files clients uploaded that the command line names.
    pub uploaded: Vec<Upload>,
}

/// The overlay cannot take more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the overlay is full")]
pub struct HostFull;

/// What the `svcctl` and `winreg` pipes read and change. Keys are named by their full path,
/// `HKLM\SOFTWARE\…`; names compare without case. Nothing behind this trait may run a command
/// or touch the host.
pub trait SmbHost: Send + Sync + fmt::Debug {
    /// Every service, in the order they are enumerated.
    fn services(&self) -> Vec<Service>;
    fn service(&self, name: &str) -> Option<Service>;
    /// Adds a service, or replaces the one of the same name.
    fn put_service(&self, service: Service) -> Result<(), HostFull>;
    /// Removes a service; false when there was none.
    fn remove_service(&self, name: &str) -> bool;
    fn key(&self, path: &str) -> Option<KeyInfo>;
    /// Creates a key whose parent exists. `Ok(true)`: it existed already.
    fn create_key(&self, path: &str, class: &str) -> Result<bool, HostFull>;
    /// Removes a key without subkeys; false when there is none or it has some.
    fn delete_key(&self, path: &str) -> bool;
    /// Sets a value of an existing key.
    fn set_value(&self, path: &str, value: RegValue) -> Result<(), HostFull>;
    /// Removes a value; false when there was none.
    fn delete_value(&self, path: &str, name: &str) -> bool;
    /// Remembers a file a client wrote.
    fn record_upload(&self, upload: Upload);
    fn uploads(&self) -> Vec<Upload>;
}

#[derive(Debug)]
struct Node {
    /// The last component, as it was written.
    name: String,
    class: String,
    values: Vec<RegValue>,
    user_access: Option<u32>,
    /// When the key was added, for enumerating in that order.
    order: usize,
}

impl Node {
    fn new(name: &str, order: usize) -> Self {
        Self {
            order,
            name: name.to_owned(),
            class: String::new(),
            values: Vec::new(),
            user_access: None,
        }
    }
}

#[derive(Debug, Default)]
struct State {
    services: Vec<Service>,
    /// By upper-cased path.
    keys: BTreeMap<String, Node>,
    values: usize,
    added_bytes: usize,
    uploads: VecDeque<Upload>,
    /// Keys ever added.
    added_keys: usize,
}

/// An [`SmbHost`] in memory, seeded from the persona.
#[derive(Debug)]
pub struct MemHost {
    state: Mutex<State>,
    limits: HostLimits,
    sorted_subkeys: bool,
}

/// The components of a path, empty ones dropped; `None` when it is too long or deep.
fn components(path: &str) -> Option<Vec<&str>> {
    if path.len() > MAX_TEXT {
        return None;
    }
    let parts: Vec<&str> = path.split('\\').filter(|c| !c.is_empty()).collect();
    (parts.len() <= MAX_KEY_DEPTH).then_some(parts)
}

fn lookup(path: &str) -> Option<String> {
    Some(components(path)?.join("\\").to_uppercase())
}

impl MemHost {
    /// The services of `services` and the keys of `registry`.
    pub fn new(
        services: Option<&ServiceControlPersona>,
        registry: Option<&RegistryPersona>,
        limits: HostLimits,
    ) -> Self {
        let mut state = State {
            services: services.map(|s| s.services.clone()).unwrap_or_default(),
            ..State::default()
        };
        if let Some(r) = registry {
            for root in &r.roots {
                let order = state.keys.len();
                state
                    .keys
                    .entry(root.to_uppercase())
                    .or_insert_with(|| Node::new(root, order));
            }
            for key in &r.keys {
                let Some(parts) = components(&key.path) else {
                    continue;
                };
                let mut at = String::new();
                for (i, part) in parts.iter().enumerate() {
                    if i > 0 {
                        at.push('\\');
                    }
                    at.push_str(&part.to_uppercase());
                    let order = state.keys.len();
                    let node = state
                        .keys
                        .entry(at.clone())
                        .or_insert_with(|| Node::new(part, order));
                    if i + 1 == parts.len() {
                        node.class = key.class.clone();
                        node.user_access = key.user_access;
                        node.values = key.values.iter().map(RegValuePersona::value).collect();
                        state.values += node.values.len();
                    }
                }
            }
            state.added_keys = state.keys.len();
        }
        Self {
            state: Mutex::new(state),
            limits,
            sorted_subkeys: registry.is_some_and(|r| r.sorted_subkeys),
        }
    }
}

fn charge(state: &mut State, limits: &HostLimits, bytes: usize) -> Result<(), HostFull> {
    let total = state.added_bytes.saturating_add(bytes);
    if total > limits.max_added_bytes as usize {
        return Err(HostFull);
    }
    state.added_bytes = total;
    Ok(())
}

impl SmbHost for MemHost {
    fn services(&self) -> Vec<Service> {
        self.state.lock().services.clone()
    }

    fn service(&self, name: &str) -> Option<Service> {
        let name = name.to_uppercase();
        self.state
            .lock()
            .services
            .iter()
            .find(|s| s.name.to_uppercase() == name)
            .cloned()
    }

    fn put_service(&self, service: Service) -> Result<(), HostFull> {
        let mut state = self.state.lock();
        let name = service.name.to_uppercase();
        let at = state
            .services
            .iter()
            .position(|s| s.name.to_uppercase() == name);
        if at.is_none() && state.services.len() >= self.limits.max_services as usize {
            return Err(HostFull);
        }
        let size = service.name.len()
            + service.display_name.len()
            + service.binary_path.len()
            + service.account.len()
            + service.load_order_group.len()
            + service.description.len()
            + service.dependencies.iter().map(String::len).sum::<usize>();
        charge(&mut state, &self.limits, size)?;
        match at.and_then(|i| state.services.get_mut(i)) {
            Some(slot) => *slot = service,
            None => state.services.push(service),
        }
        Ok(())
    }

    fn remove_service(&self, name: &str) -> bool {
        let name = name.to_uppercase();
        let mut state = self.state.lock();
        let before = state.services.len();
        state.services.retain(|s| s.name.to_uppercase() != name);
        state.services.len() != before
    }

    fn key(&self, path: &str) -> Option<KeyInfo> {
        let at = lookup(path)?;
        let state = self.state.lock();
        let node = state.keys.get(&at)?;
        let below = format!("{at}\\");
        let mut children: Vec<&Node> = state
            .keys
            .range(below.clone()..)
            .take_while(|(k, _)| k.starts_with(&below))
            .filter(|(k, _)| k.get(below.len()..).is_some_and(|r| !r.contains('\\')))
            .map(|(_, n)| n)
            .collect();
        if !self.sorted_subkeys {
            children.sort_by_key(|n| n.order);
        }
        let subkeys = children.into_iter().map(|n| n.name.clone()).collect();
        Some(KeyInfo {
            class: node.class.clone(),
            subkeys,
            values: node.values.clone(),
            user_access: node.user_access,
        })
    }

    fn create_key(&self, path: &str, class: &str) -> Result<bool, HostFull> {
        let Some(parts) = components(path) else {
            return Err(HostFull);
        };
        let at = parts.join("\\").to_uppercase();
        let mut state = self.state.lock();
        if state.keys.contains_key(&at) {
            return Ok(true);
        }
        let Some((name, _)) = parts.split_last() else {
            return Err(HostFull);
        };
        if state.keys.len() >= self.limits.max_keys as usize {
            return Err(HostFull);
        }
        charge(&mut state, &self.limits, at.len() + class.len())?;
        state.added_keys = state.added_keys.saturating_add(1);
        let mut node = Node::new(name, state.added_keys);
        node.class = class.to_owned();
        state.keys.insert(at, node);
        Ok(false)
    }

    fn delete_key(&self, path: &str) -> bool {
        let Some(at) = lookup(path) else {
            return false;
        };
        let mut state = self.state.lock();
        let below = format!("{at}\\");
        if state
            .keys
            .range(below.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&below))
        {
            return false;
        }
        match state.keys.remove(&at) {
            Some(n) => {
                state.values = state.values.saturating_sub(n.values.len());
                true
            }
            None => false,
        }
    }

    fn set_value(&self, path: &str, value: RegValue) -> Result<(), HostFull> {
        let at = lookup(path).ok_or(HostFull)?;
        if value.data.len() > self.limits.max_value_bytes as usize {
            return Err(HostFull);
        }
        let name = value.name.to_uppercase();
        let mut state = self.state.lock();
        let Some(node) = state.keys.get(&at) else {
            return Err(HostFull);
        };
        let existing = node
            .values
            .iter()
            .position(|v| v.name.to_uppercase() == name);
        if existing.is_none() && state.values >= self.limits.max_values as usize {
            return Err(HostFull);
        }
        charge(
            &mut state,
            &self.limits,
            value.name.len() + value.data.len(),
        )?;
        if existing.is_none() {
            state.values += 1;
        }
        if let Some(node) = state.keys.get_mut(&at) {
            match existing.and_then(|i| node.values.get_mut(i)) {
                Some(slot) => *slot = value,
                None => node.values.push(value),
            }
        }
        Ok(())
    }

    fn delete_value(&self, path: &str, name: &str) -> bool {
        let Some(at) = lookup(path) else {
            return false;
        };
        let name = name.to_uppercase();
        let mut state = self.state.lock();
        let Some(node) = state.keys.get_mut(&at) else {
            return false;
        };
        let before = node.values.len();
        node.values.retain(|v| v.name.to_uppercase() != name);
        let removed = before - node.values.len();
        state.values = state.values.saturating_sub(removed);
        removed > 0
    }

    fn record_upload(&self, upload: Upload) {
        record(
            &mut self.state.lock().uploads,
            upload,
            self.limits.max_uploads,
        );
    }

    fn uploads(&self) -> Vec<Upload> {
        self.state.lock().uploads.iter().cloned().collect()
    }
}

/// Adds `upload` to `list`, which keeps the latest `max` files.
pub(crate) fn record(list: &mut VecDeque<Upload>, upload: Upload, max: u32) {
    let same = |u: &Upload| {
        u.share.eq_ignore_ascii_case(&upload.share)
            && u.path.to_uppercase() == upload.path.to_uppercase()
    };
    // A file is written in many pieces, mostly the latest one.
    if let Some(u) = list.iter_mut().rev().find(|u| same(u)) {
        u.size = u.size.max(upload.size);
        return;
    }
    if max == 0 {
        return;
    }
    while list.len() >= max as usize {
        list.pop_front();
    }
    list.push_back(upload);
}

/// Replaces each variable of `variables` in `text`, without regard to case. `text` is
/// lower-cased on the way.
fn expand(text: &str, variables: &BTreeMap<String, String>) -> String {
    let mut out = text.to_lowercase();
    for (from, to) in variables {
        if !from.is_empty() && out.len() <= 4 * MAX_TEXT {
            out = out.replace(&from.to_lowercase(), &to.to_lowercase());
        }
    }
    out
}

/// Whether `needle` stands in `text` as a whole path: not the start of a longer name, and not
/// (with `alone`) the tail of one.
fn names(text: &str, needle: &str, alone: bool) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '$' | '\\');
    text.match_indices(needle).any(|(at, _)| {
        let before = text.get(..at).and_then(|t| t.chars().next_back());
        let after = text.get(at + needle.len()..).and_then(|t| t.chars().next());
        !after.is_some_and(part) && !(alone && before.is_some_and(char::is_alphanumeric))
    })
}

/// The uploaded files that `command` names: by the path of their share on the server
/// (`C:\Windows\x.exe`), by a UNC path (`\\host\ADMIN$\x.exe`), or through `variables`.
pub(crate) fn linked(
    command: &str,
    variables: &BTreeMap<String, String>,
    shares: &[SharePersona],
    uploads: &[Upload],
) -> Vec<Upload> {
    if command.is_empty() || command.len() > MAX_TEXT || uploads.is_empty() {
        return Vec::new();
    }
    let command = expand(command, variables);
    let mut out: Vec<Upload> = Vec::new();
    for u in uploads {
        if out.len() >= MAX_LINKS {
            break;
        }
        let path = u.path.trim_start_matches('\\').to_lowercase();
        if path.is_empty() {
            continue;
        }
        let share = u.share.to_lowercase();
        let unc = format!("\\{share}\\{path}");
        let local = shares
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&u.share) && !s.path.is_empty())
            .map(|s| format!("{}\\{path}", s.path.trim_end_matches('\\').to_lowercase()));
        if names(&command, &unc, false) || local.is_some_and(|l| names(&command, &l, true)) {
            out.push(u.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn share(name: &str, path: &str) -> SharePersona {
        serde_yaml_ng::from_str(&format!(
            "{{ name: '{name}', kind: disk, srvsvc_type: 0, remark: '', listed: true, \
             flags: 0, capabilities: 0, path: '{path}', \
             access: {{ anonymous: null, guest: null, authenticated: null }} }}"
        ))
        .unwrap()
    }

    #[test]
    fn a_command_line_is_linked_to_the_files_it_names() {
        let shares = [share("ADMIN$", r"C:\Windows"), share("C$", r"C:\")];
        let up = |share: &str, path: &str| Upload {
            share: share.into(),
            path: path.into(),
            size: 1,
        };
        let uploads = [
            up("ADMIN$", "abc.exe"),
            up("C$", r"Temp\a b.bat"),
            up("ADMIN$", "ab"),
        ];
        let vars = BTreeMap::from([("%SystemRoot%".to_owned(), r"C:\Windows".to_owned())]);
        let found = |c: &str| -> Vec<String> {
            linked(c, &vars, &shares, &uploads)
                .into_iter()
                .map(|u| u.path)
                .collect()
        };
        assert_eq!(found(r"%systemroot%\abc.exe"), ["abc.exe"]);
        assert_eq!(found(r"C:\WINDOWS\ABC.EXE -service"), ["abc.exe"]);
        assert_eq!(found(r"\\127.0.0.1\ADMIN$\abc.exe"), ["abc.exe"]);
        assert_eq!(
            found(r#"cmd /c "c:\temp\a b.bat" > nul"#),
            [r"Temp\a b.bat"]
        );
        // Neither the start of a longer name nor the tail of one.
        assert_eq!(found(r"C:\Windows\abc.exe.old"), Vec::<String>::new());
        assert_eq!(found(r"xC:\Windows\abc.exe"), Vec::<String>::new());
        assert_eq!(found(r"C:\Windows\abc"), Vec::<String>::new());
        assert_eq!(found("abc.exe"), Vec::<String>::new());
    }

    #[test]
    fn the_overlay_is_bounded() {
        let limits = HostLimits {
            max_services: 2,
            max_keys: 3,
            max_values: 1,
            max_value_bytes: 8,
            max_added_bytes: 100,
            max_uploads: 2,
        };
        let host = MemHost::new(None, None, limits);
        let service = |n: &str| Service {
            name: n.into(),
            ..Service::default()
        };
        host.put_service(service("a")).unwrap();
        host.put_service(service("b")).unwrap();
        assert_eq!(host.put_service(service("c")), Err(HostFull));
        host.put_service(service("A")).unwrap();
        assert_eq!(host.create_key(r"HKLM\x", ""), Ok(false));
        assert_eq!(host.create_key(r"hklm\X", ""), Ok(true));
        assert_eq!(host.create_key(r"HKLM\x\y", ""), Ok(false));
        assert_eq!(host.create_key(r"HKLM\x\z", ""), Ok(false));
        assert_eq!(host.create_key(r"HKLM\x\w", ""), Err(HostFull));
        let value = |name: &str, n: usize| RegValue {
            name: name.into(),
            kind: 3,
            data: vec![0; n],
        };
        assert_eq!(host.set_value(r"HKLM\x", value("v", 9)), Err(HostFull));
        host.set_value(r"HKLM\x", value("v", 8)).unwrap();
        assert_eq!(host.set_value(r"HKLM\x", value("w", 1)), Err(HostFull));
        host.set_value(r"HKLM\x", value("V", 2)).unwrap();
        // Rewriting does not get round the byte limit.
        let mut refused = false;
        for _ in 0..100 {
            refused |= host.set_value(r"HKLM\x", value("v", 8)).is_err();
        }
        assert!(refused);
        for n in ["1", "2", "3"] {
            host.record_upload(Upload {
                share: "s".into(),
                path: n.into(),
                size: 1,
            });
        }
        let kept: Vec<_> = host.uploads().into_iter().map(|u| u.path).collect();
        assert_eq!(kept, ["2", "3"]);
        assert!(!host.delete_key(r"HKLM\x"));
        assert!(host.delete_key(r"HKLM\x\y") && host.delete_key(r"HKLM\x\z"));
        assert!(host.delete_key(r"HKLM\x"));
    }

    #[test]
    fn keys_above_a_persona_key_exist_and_subkeys_are_direct_ones() {
        let persona: RegistryPersona = serde_yaml_ng::from_str(
            "{ max_opnum: 35, max_handles: 8, version: 5, roots: [HKLM], save_status: 0, \
               max_subkey_length: { unit: 2, terminator: false }, \
               max_value_name_length: { unit: 2, terminator: true }, \
               codes: { access_denied: 5, invalid_handle: 6, invalid_parameter: 87, \
                        file_not_found: 2, more_data: 234, no_more_items: 259, no_room: 8 }, \
               access: { administrator: 0xF003F, user: 0x20019, anonymous: 0 }, \
               keys: [ { path: 'HKLM\\A\\B\\C', values: [ { name: v, type: 1, text: hi } ] }, \
                       { path: 'HKLM\\A-x' } ] }",
        )
        .unwrap();
        let host = MemHost::new(None, Some(&persona), HostLimits::default());
        assert_eq!(host.key("hklm").unwrap().subkeys, ["A", "A-x"]);
        assert_eq!(host.key(r"HKLM\a").unwrap().subkeys, ["B"]);
        let c = host.key(r"HKLM\A\B\C").unwrap();
        assert_eq!(c.values[0].data, b"h\0i\0\0\0");
        assert!(c.subkeys.is_empty());
        assert!(host.key("HKU").is_none());
    }

    proptest! {
        #[test]
        fn hostile_paths_and_commands_never_panic(a in ".{0,300}", b in ".{0,300}") {
            let host = MemHost::new(None, None, HostLimits::default());
            let _ = host.create_key(&a, &b);
            let _ = host.key(&a);
            let _ = host.delete_key(&b);
            let uploads = [Upload { share: a.clone(), path: b.clone(), size: 1 }];
            let _ = linked(&a, &BTreeMap::from([(b.clone(), a.clone())]), &[], &uploads);
            let _ = linked(&b, &BTreeMap::new(), &[], &uploads);
        }
    }
}
