//! QEMU/KVM virtual machines for Windows and vendor images.
//!
//! * [`QmpClient`]: a QEMU Machine Protocol client over any stream: greeting and capability
//!   negotiation, command execution with id matching, asynchronous events buffered (bounded),
//!   status, stop/continue, `snapshot-load`/`snapshot-save` jobs, HMP `loadvm` fallback, and a
//!   [`revert`](QmpClient::revert) helper (stop, load snapshot, continue).
//! * [`QemuDriver`] (Unix): one QEMU process per twin, started paused, restored either from
//!   an incoming migration file (memory snapshot) over a throw-away disk overlay, or from an
//!   internal snapshot of a per-slot disk image; destroyed by `quit` and kill.
//!
//! Message shapes follow the QMP specification; they are tested against a mock QMP endpoint,
//! not against a real QEMU, in this repository.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rsh_base::BoxedIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::firecracker::is_mac;
use crate::error::TwinError;
use crate::id::{TwinId, is_label, is_safe_abs_path};
use crate::spec::{NetworkAttachment, TwinSpec};

const MAX_LINE: usize = 1 << 20;
const MAX_EVENTS: usize = 256;

/// Errors of the QMP client.
#[derive(Debug, thiserror::Error)]
pub enum QmpError {
    #[error("qmp i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("qmp timed out")]
    Timeout,
    #[error("qmp connection closed")]
    Closed,
    #[error("malformed qmp message: {0}")]
    Malformed(String),
    #[error("qmp error {class}: {desc}")]
    Command { class: String, desc: String },
    #[error("qmp job {job} failed: {error}")]
    Job { job: String, error: String },
    #[error("invalid argument: {0}")]
    Argument(String),
}

impl From<QmpError> for TwinError {
    fn from(e: QmpError) -> Self {
        TwinError::driver("qemu", "qmp", e.to_string())
    }
}

/// The server greeting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QmpGreeting {
    /// `major.minor.micro`.
    pub version: String,
    pub capabilities: Vec<String>,
}

/// `query-status` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmStatus {
    /// `running`, `paused`, `inmigrate`, `postmigrate`, `prelaunch`, `shutdown`…
    pub status: String,
    pub running: bool,
}

/// A QMP session.
pub struct QmpClient {
    io: BoxedIo,
    buf: Vec<u8>,
    next_id: u64,
    events: VecDeque<Value>,
    greeting: QmpGreeting,
    timeout: Duration,
}

impl std::fmt::Debug for QmpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QmpClient")
            .field("greeting", &self.greeting)
            .field("buffered_events", &self.events.len())
            .finish()
    }
}

fn check_tag(what: &str, s: &str) -> Result<(), QmpError> {
    if is_label(s, 64) {
        Ok(())
    } else {
        Err(QmpError::Argument(format!("invalid {what} {s:?}")))
    }
}

impl QmpClient {
    /// Reads the greeting and negotiates capabilities. Every later call is bounded by
    /// `timeout`.
    pub async fn connect(io: BoxedIo, timeout: Duration) -> Result<Self, QmpError> {
        let mut c = Self {
            io,
            buf: Vec::new(),
            next_id: 1,
            events: VecDeque::new(),
            greeting: QmpGreeting {
                version: String::new(),
                capabilities: Vec::new(),
            },
            timeout,
        };
        let greeting = c.read_message().await?;
        let qmp = greeting
            .get("QMP")
            .ok_or_else(|| QmpError::Malformed("no greeting".into()))?;
        let v = qmp.get("version").and_then(|v| v.get("qemu"));
        let part = |k: &str| {
            v.and_then(|v| v.get(k))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        c.greeting = QmpGreeting {
            version: format!("{}.{}.{}", part("major"), part("minor"), part("micro")),
            capabilities: qmp
                .get("capabilities")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
        };
        c.execute("qmp_capabilities", None).await?;
        Ok(c)
    }

    /// The server greeting.
    pub fn greeting(&self) -> &QmpGreeting {
        &self.greeting
    }

    /// Asynchronous events received so far (drained).
    pub fn take_events(&mut self) -> Vec<Value> {
        self.events.drain(..).collect()
    }

    async fn read_line(&mut self) -> Result<Vec<u8>, QmpError> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE {
                return Err(QmpError::Malformed("line too long".into()));
            }
            let n = self.io.read(&mut chunk).await?;
            if n == 0 {
                return Err(QmpError::Closed);
            }
            self.buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        }
    }

    async fn read_message(&mut self) -> Result<Value, QmpError> {
        let timeout = self.timeout;
        let fut = async {
            loop {
                let line = self.read_line().await?;
                let trimmed = line.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                let v: Value = serde_json::from_slice(trimmed)
                    .map_err(|e| QmpError::Malformed(format!("json: {e}")))?;
                if !v.is_object() {
                    return Err(QmpError::Malformed("not an object".into()));
                }
                return Ok(v);
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(QmpError::Timeout),
        }
    }

    /// Executes `command` and returns its `return` value.
    pub async fn execute(
        &mut self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<Value, QmpError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let mut msg = json!({ "execute": command, "id": id });
        if let (Some(args), Some(obj)) = (arguments, msg.as_object_mut()) {
            obj.insert("arguments".into(), args);
        }
        let mut line = serde_json::to_vec(&msg).map_err(|e| QmpError::Malformed(e.to_string()))?;
        line.push(b'\n');
        let timeout = self.timeout;
        let write = async {
            self.io.write_all(&line).await?;
            self.io.flush().await
        };
        match tokio::time::timeout(timeout, write).await {
            Ok(r) => r?,
            Err(_) => return Err(QmpError::Timeout),
        }
        loop {
            let v = self.read_message().await?;
            if v.get("event").is_some() {
                if self.events.len() >= MAX_EVENTS {
                    self.events.pop_front();
                }
                self.events.push_back(v);
                continue;
            }
            // A response for an earlier, abandoned command: skip it.
            if let Some(rid) = v.get("id")
                && rid.as_u64() != Some(id)
            {
                continue;
            }
            if let Some(r) = v.get("return") {
                return Ok(r.clone());
            }
            if let Some(e) = v.get("error") {
                let s = |k: &str| {
                    e.get(k)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                return Err(QmpError::Command {
                    class: s("class"),
                    desc: s("desc"),
                });
            }
            return Err(QmpError::Malformed(
                "neither return, error nor event".into(),
            ));
        }
    }

    /// `query-status`.
    pub async fn query_status(&mut self) -> Result<VmStatus, QmpError> {
        let r = self.execute("query-status", None).await?;
        serde_json::from_value(r).map_err(|e| QmpError::Malformed(format!("status: {e}")))
    }

    /// `stop` (pause the guest).
    pub async fn stop(&mut self) -> Result<(), QmpError> {
        self.execute("stop", None).await.map(|_| ())
    }

    /// `cont` (resume the guest).
    pub async fn cont(&mut self) -> Result<(), QmpError> {
        self.execute("cont", None).await.map(|_| ())
    }

    /// `system_reset`.
    pub async fn system_reset(&mut self) -> Result<(), QmpError> {
        self.execute("system_reset", None).await.map(|_| ())
    }

    /// `quit`: QEMU exits after answering; a closed connection counts as success.
    pub async fn quit(&mut self) -> Result<(), QmpError> {
        match self.execute("quit", None).await {
            Ok(_) | Err(QmpError::Closed) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `query-migrate` status (`completed`, `active`, `failed`…), empty when none.
    pub async fn migration_status(&mut self) -> Result<String, QmpError> {
        let r = self.execute("query-migrate", None).await?;
        Ok(r.get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    async fn wait_job(
        &mut self,
        job_id: &str,
        poll: Duration,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let jobs = self.execute("query-jobs", None).await?;
            let job = jobs
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|j| j.get("id").and_then(Value::as_str) == Some(job_id))
                })
                .cloned();
            match job {
                Some(j) => {
                    let status = j.get("status").and_then(Value::as_str).unwrap_or_default();
                    if status == "concluded" || status == "null" {
                        let error = j.get("error").and_then(Value::as_str).map(str::to_owned);
                        let _ = self
                            .execute("job-dismiss", Some(json!({ "id": job_id })))
                            .await;
                        return match error {
                            Some(error) => Err(QmpError::Job {
                                job: job_id.to_owned(),
                                error,
                            }),
                            None => Ok(()),
                        };
                    }
                }
                None => {
                    return Err(QmpError::Job {
                        job: job_id.to_owned(),
                        error: "job disappeared".into(),
                    });
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(QmpError::Timeout);
            }
            tokio::time::sleep(poll).await;
        }
    }

    /// `snapshot-load` job: restores RAM from `vmstate` and every disk in `devices` to the
    /// internal snapshot `tag`, then waits for the job to conclude.
    pub async fn snapshot_load(
        &mut self,
        job_id: &str,
        tag: &str,
        vmstate: &str,
        devices: &[String],
        poll: Duration,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        self.snapshot_job(
            "snapshot-load",
            job_id,
            tag,
            vmstate,
            devices,
            poll,
            timeout,
        )
        .await
    }

    /// `snapshot-save` job (used to build golden snapshots).
    pub async fn snapshot_save(
        &mut self,
        job_id: &str,
        tag: &str,
        vmstate: &str,
        devices: &[String],
        poll: Duration,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        self.snapshot_job(
            "snapshot-save",
            job_id,
            tag,
            vmstate,
            devices,
            poll,
            timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn snapshot_job(
        &mut self,
        command: &str,
        job_id: &str,
        tag: &str,
        vmstate: &str,
        devices: &[String],
        poll: Duration,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        check_tag("job id", job_id)?;
        check_tag("tag", tag)?;
        check_tag("node", vmstate)?;
        for d in devices {
            check_tag("node", d)?;
        }
        self.execute(
            command,
            Some(json!({
                "job-id": job_id,
                "tag": tag,
                "vmstate": vmstate,
                "devices": devices,
            })),
        )
        .await?;
        self.wait_job(job_id, poll, timeout).await
    }

    /// HMP `loadvm` through `human-monitor-command` (older QEMU without `snapshot-load`).
    /// HMP reports failure as non-empty text.
    pub async fn loadvm_hmp(&mut self, tag: &str) -> Result<(), QmpError> {
        check_tag("tag", tag)?;
        let r = self
            .execute(
                "human-monitor-command",
                Some(json!({ "command-line": format!("loadvm {tag}") })),
            )
            .await?;
        match r.as_str().map(str::trim) {
            Some("") | None => Ok(()),
            Some(text) => Err(QmpError::Command {
                class: "HMP".into(),
                desc: text.chars().take(512).collect(),
            }),
        }
    }

    /// Reverts a running VM to `tag`: stop, load the snapshot, continue.
    pub async fn revert(
        &mut self,
        tag: &str,
        vmstate: &str,
        devices: &[String],
        poll: Duration,
        timeout: Duration,
    ) -> Result<(), QmpError> {
        self.stop().await?;
        self.snapshot_load("rsh-revert", tag, vmstate, devices, poll, timeout)
            .await?;
        self.cont().await
    }
}

// ---------------------------------------------------------------------------------------------
// Descriptor and argument builder
// ---------------------------------------------------------------------------------------------

/// Hardware acceleration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QemuAccel {
    Kvm,
    Hvf,
    Tcg,
}

impl QemuAccel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Hvf => "hvf",
            Self::Tcg => "tcg",
        }
    }
}

/// Disk image format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFormat {
    #[default]
    Qcow2,
    Raw,
}

impl DiskFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Raw => "raw",
        }
    }
}

fn d_vmstate() -> String {
    "disk0".to_owned()
}

/// How a QEMU twin is restored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "restore", rename_all = "snake_case", deny_unknown_fields)]
pub enum QemuRestore {
    /// Boot from `disk`; writes go to a throw-away overlay (`snapshot=on`).
    Cold { disk: PathBuf },
    /// Restore RAM and device state from a migration file saved from a VM running on `disk`
    /// (QEMU 8.2+ `file:` migration). Disk writes go to a throw-away overlay.
    Incoming { disk: PathBuf, state_file: PathBuf },
    /// One writable image per slot, each holding the internal snapshot `tag`; every twin on a
    /// slot starts with `snapshot-load` (revert of RAM and disk).
    InternalSnapshot {
        slots: Vec<PathBuf>,
        tag: String,
        #[serde(default = "d_vmstate")]
        vmstate_node: String,
    },
}

fn d_machine() -> String {
    "q35".to_owned()
}
fn d_nic() -> String {
    "virtio-net-pci".to_owned()
}

/// QEMU-specific part of a twin descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QemuSpec {
    #[serde(default = "d_machine")]
    pub machine: String,
    pub accel: QemuAccel,
    #[serde(default)]
    pub cpu_model: Option<String>,
    #[serde(default)]
    pub disk_format: DiskFormat,
    /// Guest NIC model (`virtio-net-pci`, `e1000e`…), persona data.
    #[serde(default = "d_nic")]
    pub nic_model: String,
    /// Guest MAC address, persona data.
    #[serde(default)]
    pub mac: Option<String>,
    pub restore: QemuRestore,
}

fn path_ok(p: &Path) -> bool {
    p.to_str().is_some_and(is_safe_abs_path)
}

impl QemuSpec {
    /// Validates every value that reaches the command line.
    pub fn validate(&self) -> Result<(), TwinError> {
        if !is_label(&self.machine, 32) || !is_label(&self.nic_model, 32) {
            return Err(TwinError::config("invalid machine or nic_model"));
        }
        if let Some(cpu) = &self.cpu_model {
            let ok = !cpu.is_empty()
                && cpu.len() <= 64
                && cpu
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !ok {
                return Err(TwinError::config("invalid cpu_model"));
            }
        }
        if let Some(mac) = &self.mac
            && !is_mac(mac)
        {
            return Err(TwinError::config("invalid mac"));
        }
        match &self.restore {
            QemuRestore::Cold { disk } => {
                if !path_ok(disk) {
                    return Err(TwinError::config("invalid disk path"));
                }
            }
            QemuRestore::Incoming { disk, state_file } => {
                if !path_ok(disk) || !path_ok(state_file) {
                    return Err(TwinError::config("invalid disk or state path"));
                }
            }
            QemuRestore::InternalSnapshot {
                slots,
                tag,
                vmstate_node,
            } => {
                if slots.is_empty() || slots.len() > 256 || !slots.iter().all(|p| path_ok(p)) {
                    return Err(TwinError::config("1..=256 valid slot images required"));
                }
                if !is_label(tag, 64) || !is_label(vmstate_node, 32) {
                    return Err(TwinError::config("invalid snapshot tag or node"));
                }
                if self.disk_format != DiskFormat::Qcow2 {
                    return Err(TwinError::config("internal snapshots need qcow2"));
                }
            }
        }
        Ok(())
    }
}

/// How QEMU twins are attached to the network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum QemuNetworkMode {
    /// Pre-provisioned tap devices on the isolated twin bridge (production). The guest's
    /// addresses come from its image or the fake internet's DHCP; services are reached at
    /// `network.twin_address`.
    Tap { devices: Vec<String> },
    /// User-mode networking with `restrict=on` (no egress at all); services are published on
    /// `bind` with `hostfwd`. Gateway and resolver addresses come from the attachment.
    /// Development only.
    UserRestricted { bind: IpAddr },
}

fn d_qemu() -> PathBuf {
    PathBuf::from("/usr/bin/qemu-system-x86_64")
}
fn d_qmp_timeout() -> u64 {
    10_000
}
fn d_poll() -> u64 {
    100
}
fn d_job_timeout() -> u64 {
    300_000
}

/// QEMU driver configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QemuDriverConfig {
    #[serde(default = "d_qemu")]
    pub qemu_binary: PathBuf,
    /// Directory holding one sub-directory (QMP socket) per twin.
    pub runtime_dir: PathBuf,
    pub network: QemuNetworkMode,
    #[serde(default = "d_qmp_timeout")]
    pub qmp_timeout_ms: u64,
    #[serde(default = "d_poll")]
    pub job_poll_ms: u64,
    /// Bound on snapshot loads and incoming migrations.
    #[serde(default = "d_job_timeout")]
    pub restore_timeout_ms: u64,
    #[serde(default = "d_hold_ms")]
    pub health_hold_ms: u64,
}

fn d_hold_ms() -> u64 {
    300
}

impl QemuDriverConfig {
    /// Validates paths and devices.
    pub fn validate(&self) -> Result<(), TwinError> {
        if !path_ok(&self.qemu_binary) || !path_ok(&self.runtime_dir) {
            return Err(TwinError::config("qemu paths must be safe absolute paths"));
        }
        if let QemuNetworkMode::Tap { devices } = &self.network
            && (devices.is_empty() || devices.iter().any(|d| !is_label(d, 15)))
        {
            return Err(TwinError::config("tap devices: at least one valid name"));
        }
        if [
            self.qmp_timeout_ms,
            self.job_poll_ms,
            self.restore_timeout_ms,
            self.health_hold_ms,
        ]
        .contains(&0)
        {
            return Err(TwinError::config("timeouts must be positive"));
        }
        Ok(())
    }
}

/// Per-twin resources chosen by the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QemuNetPlan {
    Tap {
        ifname: String,
    },
    User {
        bind: IpAddr,
        forwards: Vec<(u16, u16)>,
    },
}

/// Builds the QEMU command line. Pure; every value is typed or validated.
pub fn qemu_args(
    id: &TwinId,
    spec: &TwinSpec,
    q: &QemuSpec,
    qmp_socket: &Path,
    slot_disk: Option<&Path>,
    net: &QemuNetPlan,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut push = |s: String| a.push(OsString::from(s));
    push("-name".into());
    push(format!("rsh-twin-{id}"));
    push("-machine".into());
    push(format!("{},accel={}", q.machine, q.accel.as_str()));
    if let Some(cpu) = &q.cpu_model {
        push("-cpu".into());
        push(cpu.clone());
    }
    let vcpus = spec.limits.cpu_millis.div_ceil(1000).clamp(1, 64);
    push("-smp".into());
    push(vcpus.to_string());
    push("-m".into());
    push(format!("{}M", spec.limits.memory_mib));
    for s in [
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-serial",
        "null",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-S",
    ] {
        push(s.into());
    }
    push("-qmp".into());
    push(format!("unix:{},server=on,wait=off", qmp_socket.display()));
    let fmt = q.disk_format.as_str();
    match &q.restore {
        QemuRestore::Cold { disk } | QemuRestore::Incoming { disk, .. } => {
            push("-drive".into());
            push(format!(
                "file={},if=virtio,format={fmt},snapshot=on",
                disk.display()
            ));
        }
        QemuRestore::InternalSnapshot { vmstate_node, .. } => {
            let disk = slot_disk
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            push("-blockdev".into());
            push(format!(
                "driver=file,filename={disk},node-name={vmstate_node}-file"
            ));
            push("-blockdev".into());
            push(format!(
                "driver={fmt},file={vmstate_node}-file,node-name={vmstate_node}"
            ));
            push("-device".into());
            push(format!("virtio-blk-pci,drive={vmstate_node}"));
        }
    }
    if let QemuRestore::Incoming { state_file, .. } = &q.restore {
        push("-incoming".into());
        push(format!("file:{}", state_file.display()));
    }
    match net {
        QemuNetPlan::Tap { ifname } => {
            push("-netdev".into());
            push(format!(
                "tap,id=net0,ifname={ifname},script=no,downscript=no"
            ));
        }
        QemuNetPlan::User { bind, forwards } => {
            push("-netdev".into());
            push(user_netdev(&spec.network, *bind, forwards));
        }
    }
    push("-device".into());
    let mut nic = format!("{},netdev=net0", q.nic_model);
    if let Some(mac) = &q.mac {
        nic.push_str(&format!(",mac={mac}"));
    }
    push(nic);
    a
}

fn user_netdev(n: &NetworkAttachment, bind: IpAddr, forwards: &[(u16, u16)]) -> String {
    let mut s = "user,id=net0,restrict=on".to_owned();
    if let Some(subnet) = n.subnet {
        s.push_str(&format!(",net={subnet}"));
    }
    if let Some(gw) = n.gateway {
        s.push_str(&format!(",host={gw}"));
    }
    if let Some(IpAddr::V4(dns)) = n.dns_servers.first() {
        s.push_str(&format!(",dns={dns}"));
    }
    if let Some(ip) = n.twin_address {
        s.push_str(&format!(",dhcpstart={ip}"));
    }
    let bind = match bind {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    };
    for (host, guest) in forwards {
        s.push_str(&format!(",hostfwd=tcp:{bind}:{host}-:{guest}"));
    }
    s
}

#[cfg(unix)]
pub use driver::QemuDriver;

#[cfg(unix)]
mod driver {
    //! The QEMU driver.

    use std::collections::{BTreeSet, HashMap};
    use std::sync::Arc;

    use rsh_base::BoxFuture;
    use tokio::sync::Mutex as AsyncMutex;

    use super::*;
    use crate::driver::vmm::{
        ControlConnector, ProcessLauncher, SharedLauncher, UnixSocketConnector, VmmProcess,
        probe_service, remove_runtime_dir, wait_for_control,
    };
    use crate::driver::{
        DriverCapabilities, EnforcedLimits, ServiceEndpoint, TwinDriver, TwinHealth,
    };
    use crate::spec::BackendSpec;

    const DRIVER: &str = "qemu";

    struct QemuTwin {
        process: Box<dyn VmmProcess>,
        qmp: QmpClient,
        dir: PathBuf,
        tap: Option<String>,
        slot: Option<PathBuf>,
        endpoints: Vec<ServiceEndpoint>,
    }

    /// One QEMU process per twin.
    pub struct QemuDriver {
        config: QemuDriverConfig,
        launcher: SharedLauncher,
        free_taps: parking_lot::Mutex<BTreeSet<String>>,
        busy_slots: parking_lot::Mutex<BTreeSet<PathBuf>>,
        twins: AsyncMutex<HashMap<TwinId, Arc<AsyncMutex<QemuTwin>>>>,
    }

    impl std::fmt::Debug for QemuDriver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("QemuDriver")
                .field("config", &self.config)
                .finish()
        }
    }

    impl QemuDriver {
        /// A driver spawning real QEMU processes.
        pub fn new(config: QemuDriverConfig) -> Result<Self, TwinError> {
            Self::with_launcher(config, Arc::new(ProcessLauncher))
        }

        /// A driver with a custom process launcher (tests).
        pub fn with_launcher(
            config: QemuDriverConfig,
            launcher: SharedLauncher,
        ) -> Result<Self, TwinError> {
            config.validate()?;
            let free_taps = match &config.network {
                QemuNetworkMode::Tap { devices } => devices.iter().cloned().collect(),
                QemuNetworkMode::UserRestricted { .. } => BTreeSet::new(),
            };
            Ok(Self {
                config,
                launcher,
                free_taps: parking_lot::Mutex::new(free_taps),
                busy_slots: parking_lot::Mutex::new(BTreeSet::new()),
                twins: AsyncMutex::new(HashMap::new()),
            })
        }

        fn ms(&self, ms: u64) -> Duration {
            Duration::from_millis(ms)
        }

        async fn twin(&self, id: &TwinId) -> Result<Arc<AsyncMutex<QemuTwin>>, TwinError> {
            self.twins
                .lock()
                .await
                .get(id)
                .cloned()
                .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))
        }

        fn release_resources(&self, tap: Option<String>, slot: Option<PathBuf>) {
            if let Some(tap) = tap {
                self.free_taps.lock().insert(tap);
            }
            if let Some(slot) = slot {
                self.busy_slots.lock().remove(&slot);
            }
        }

        fn plan_network(
            &self,
            spec: &TwinSpec,
        ) -> Result<(QemuNetPlan, Vec<ServiceEndpoint>), TwinError> {
            match &self.config.network {
                QemuNetworkMode::Tap { .. } => {
                    let ip = spec.network.twin_address.ok_or_else(|| {
                        TwinError::config("tap networking needs network.twin_address")
                    })?;
                    let tap = {
                        let mut free = self.free_taps.lock();
                        let tap = free.iter().next().cloned().ok_or_else(|| {
                            TwinError::driver(DRIVER, "prepare", "no free tap device")
                        })?;
                        free.remove(&tap);
                        tap
                    };
                    let endpoints = spec
                        .services
                        .iter()
                        .map(|s| ServiceEndpoint {
                            name: s.name.clone(),
                            addr: SocketAddr::new(ip.into(), s.port),
                        })
                        .collect();
                    Ok((QemuNetPlan::Tap { ifname: tap }, endpoints))
                }
                QemuNetworkMode::UserRestricted { bind } => {
                    let mut forwards = Vec::new();
                    let mut endpoints = Vec::new();
                    for s in &spec.services {
                        // Pick a free port; QEMU binds it right after (small race, dev only).
                        let l = std::net::TcpListener::bind(SocketAddr::new(*bind, 0))?;
                        let port = l.local_addr()?.port();
                        drop(l);
                        forwards.push((port, s.port));
                        endpoints.push(ServiceEndpoint {
                            name: s.name.clone(),
                            addr: SocketAddr::new(*bind, port),
                        });
                    }
                    Ok((
                        QemuNetPlan::User {
                            bind: *bind,
                            forwards,
                        },
                        endpoints,
                    ))
                }
            }
        }

        async fn restore(&self, qmp: &mut QmpClient, q: &QemuSpec) -> Result<(), TwinError> {
            let poll = self.ms(self.config.job_poll_ms);
            let timeout = self.ms(self.config.restore_timeout_ms);
            match &q.restore {
                QemuRestore::Cold { .. } => Ok(()),
                QemuRestore::Incoming { .. } => {
                    let deadline = tokio::time::Instant::now() + timeout;
                    loop {
                        match qmp.migration_status().await?.as_str() {
                            "completed" => return Ok(()),
                            "failed" | "cancelled" => {
                                return Err(TwinError::driver(
                                    DRIVER,
                                    "restore",
                                    "incoming migration failed",
                                ));
                            }
                            _ => {}
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Err(TwinError::Timeout {
                                op: "incoming migration",
                                after: timeout,
                            });
                        }
                        tokio::time::sleep(poll).await;
                    }
                }
                QemuRestore::InternalSnapshot {
                    tag, vmstate_node, ..
                } => {
                    qmp.snapshot_load(
                        "rsh-restore",
                        tag,
                        vmstate_node,
                        std::slice::from_ref(vmstate_node),
                        poll,
                        timeout,
                    )
                    .await?;
                    Ok(())
                }
            }
        }
    }

    impl TwinDriver for QemuDriver {
        fn name(&self) -> &'static str {
            DRIVER
        }

        fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
            let snapshot = matches!(
                &spec.backend,
                BackendSpec::Qemu(QemuSpec {
                    restore: QemuRestore::Incoming { .. } | QemuRestore::InternalSnapshot { .. },
                    ..
                })
            );
            DriverCapabilities {
                pause: true,
                snapshot_restore: snapshot,
                default_route: matches!(
                    self.config.network,
                    QemuNetworkMode::UserRestricted { .. }
                ),
                dns: matches!(self.config.network, QemuNetworkMode::UserRestricted { .. }),
                enforced: EnforcedLimits {
                    cpu: false,
                    memory: true,
                    disk: false,
                    bandwidth: false,
                    pids: false,
                },
            }
        }

        fn prepare<'a>(
            &'a self,
            id: &'a TwinId,
            spec: &'a TwinSpec,
        ) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let BackendSpec::Qemu(q) = &spec.backend else {
                    return Err(TwinError::Unsupported {
                        driver: DRIVER,
                        what: format!("{} descriptors", spec.backend.driver_name()),
                    });
                };
                spec.validate()?;
                let slot = match &q.restore {
                    QemuRestore::InternalSnapshot { slots, .. } => {
                        let mut busy = self.busy_slots.lock();
                        let free = slots
                            .iter()
                            .find(|s| !busy.contains(*s))
                            .cloned()
                            .ok_or_else(|| {
                                TwinError::driver(DRIVER, "prepare", "no free disk slot")
                            })?;
                        busy.insert(free.clone());
                        Some(free)
                    }
                    _ => None,
                };
                let (plan, endpoints) = match self.plan_network(spec) {
                    Ok(p) => p,
                    Err(e) => {
                        self.release_resources(None, slot);
                        return Err(e);
                    }
                };
                let tap = match &plan {
                    QemuNetPlan::Tap { ifname } => Some(ifname.clone()),
                    QemuNetPlan::User { .. } => None,
                };
                let dir = self.config.runtime_dir.join(id.as_str());
                let socket = dir.join("qmp.sock");
                let args = qemu_args(id, spec, q, &socket, slot.as_deref(), &plan);
                let launched = std::fs::create_dir_all(&dir)
                    .and_then(|()| self.launcher.launch(&self.config.qemu_binary, &args));
                let mut process = match launched {
                    Ok(p) => p,
                    Err(e) => {
                        self.release_resources(tap, slot);
                        let _ = remove_runtime_dir(&self.config.runtime_dir, &dir);
                        return Err(TwinError::driver(DRIVER, "launch", e.to_string()));
                    }
                };
                let connector = UnixSocketConnector::new(&socket);
                let timeout = self.ms(self.config.qmp_timeout_ms);
                let connected = async {
                    wait_for_control(&connector, timeout)
                        .await
                        .map_err(|e| TwinError::driver(DRIVER, "prepare", e))?;
                    let io = connector.connect().await?;
                    let mut qmp = QmpClient::connect(io, timeout).await?;
                    self.restore(&mut qmp, q).await?;
                    Ok::<_, TwinError>(qmp)
                }
                .await;
                match connected {
                    Ok(qmp) => {
                        let twin = QemuTwin {
                            process,
                            qmp,
                            dir,
                            tap,
                            slot,
                            endpoints,
                        };
                        self.twins
                            .lock()
                            .await
                            .insert(id.clone(), Arc::new(AsyncMutex::new(twin)));
                        Ok(())
                    }
                    Err(e) => {
                        process.kill().await;
                        self.release_resources(tap, slot);
                        let _ = remove_runtime_dir(&self.config.runtime_dir, &dir);
                        Err(e)
                    }
                }
            })
        }

        fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twin = self.twin(id).await?;
                let mut t = twin.lock().await;
                t.qmp.cont().await?;
                Ok(())
            })
        }

        fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
            Box::pin(async move {
                let twin = self.twin(id).await?;
                let endpoints = {
                    let mut t = twin.lock().await;
                    if !t.process.is_running() {
                        return Ok(TwinHealth::Unhealthy {
                            reason: "qemu process exited".into(),
                        });
                    }
                    let status = t.qmp.query_status().await?;
                    if !status.running {
                        return Ok(TwinHealth::Unhealthy {
                            reason: format!("vm status {}", status.status),
                        });
                    }
                    t.endpoints.clone()
                };
                let hold = self.ms(self.config.health_hold_ms);
                for ep in endpoints {
                    if let Err(reason) = probe_service(ep.addr, hold).await {
                        return Ok(TwinHealth::Unhealthy {
                            reason: format!("service {}: {reason}", ep.name),
                        });
                    }
                }
                Ok(TwinHealth::Healthy)
            })
        }

        fn endpoints<'a>(
            &'a self,
            id: &'a TwinId,
        ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
            Box::pin(async move {
                let twin = self.twin(id).await?;
                let t = twin.lock().await;
                Ok(t.endpoints.clone())
            })
        }

        fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twin = self.twin(id).await?;
                let mut t = twin.lock().await;
                t.qmp.stop().await.map_err(Into::into)
            })
        }

        fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twin = self.twin(id).await?;
                let mut t = twin.lock().await;
                t.qmp.cont().await.map_err(Into::into)
            })
        }

        fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twin = self.twins.lock().await.remove(id);
                let Some(twin) = twin else {
                    let dir = self.config.runtime_dir.join(id.as_str());
                    remove_runtime_dir(&self.config.runtime_dir, &dir)?;
                    return Ok(());
                };
                let mut t = twin.lock().await;
                let _ =
                    tokio::time::timeout(self.ms(self.config.qmp_timeout_ms), t.qmp.quit()).await;
                t.process.kill().await;
                let running = t.process.is_running();
                let (tap, slot) = (t.tap.take(), t.slot.take());
                self.release_resources(tap, slot);
                remove_runtime_dir(&self.config.runtime_dir, &t.dir)?;
                if running {
                    return Err(TwinError::driver(
                        DRIVER,
                        "destroy",
                        "process still running",
                    ));
                }
                Ok(())
            })
        }

        fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
            Box::pin(async move {
                let ids: Vec<TwinId> = self.twins.lock().await.keys().cloned().collect();
                let n = ids.len();
                for id in ids {
                    self.destroy(&id).await?;
                }
                Ok(n)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::TwinKind;
    use crate::spec::{BackendSpec, ResourceLimits, ServicePort};

    fn spec(restore: QemuRestore) -> TwinSpec {
        TwinSpec {
            kind: TwinKind::new("iis10").expect("kind"),
            services: vec![ServicePort {
                name: "http".into(),
                port: 80,
            }],
            limits: ResourceLimits {
                cpu_millis: 2000,
                memory_mib: 4096,
                disk_mib: 1024,
                bandwidth_kbit: 8000,
                max_pids: 1,
            },
            network: NetworkAttachment {
                subnet: Some("10.0.2.0/24".parse().expect("cidr")),
                twin_address: Some(Ipv4Addr::new(10, 0, 2, 15)),
                gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
                dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 2, 3))],
            },
            backend: BackendSpec::Qemu(QemuSpec {
                machine: "q35".into(),
                accel: QemuAccel::Kvm,
                cpu_model: Some("host".into()),
                disk_format: DiskFormat::Qcow2,
                nic_model: "e1000e".into(),
                mac: Some("52:54:00:12:34:56".into()),
                restore,
            }),
        }
    }

    fn args_of(s: &TwinSpec, slot: Option<&Path>, net: &QemuNetPlan) -> String {
        let BackendSpec::Qemu(q) = &s.backend else {
            panic!("qemu spec")
        };
        let id = TwinId::parse("twn00112233445566aa").expect("id");
        qemu_args(&id, s, q, Path::new("/run/rsh/twn/qmp.sock"), slot, net)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn incoming_restore_args() {
        let s = spec(QemuRestore::Incoming {
            disk: "/srv/img/iis.qcow2".into(),
            state_file: "/srv/img/iis.state".into(),
        });
        let a = args_of(
            &s,
            None,
            &QemuNetPlan::Tap {
                ifname: "rshtap0".into(),
            },
        );
        for needle in [
            "-machine q35,accel=kvm",
            "-smp 2",
            "-m 4096M",
            "-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-S",
            "-qmp unix:/run/rsh/twn/qmp.sock,server=on,wait=off",
            "-drive file=/srv/img/iis.qcow2,if=virtio,format=qcow2,snapshot=on",
            "-incoming file:/srv/img/iis.state",
            "-netdev tap,id=net0,ifname=rshtap0,script=no,downscript=no",
            "-device e1000e,netdev=net0,mac=52:54:00:12:34:56",
        ] {
            assert!(a.contains(needle), "missing {needle} in {a}");
        }
    }

    #[test]
    fn internal_snapshot_and_user_net_args() {
        let s = spec(QemuRestore::InternalSnapshot {
            slots: vec!["/srv/slots/a.qcow2".into()],
            tag: "clean".into(),
            vmstate_node: "disk0".into(),
        });
        let a = args_of(
            &s,
            Some(Path::new("/srv/slots/a.qcow2")),
            &QemuNetPlan::User {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                forwards: vec![(40080, 80)],
            },
        );
        assert!(
            a.contains("-blockdev driver=file,filename=/srv/slots/a.qcow2,node-name=disk0-file")
        );
        assert!(a.contains("-blockdev driver=qcow2,file=disk0-file,node-name=disk0"));
        assert!(a.contains(
            "user,id=net0,restrict=on,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,hostfwd=tcp:127.0.0.1:40080-:80"
        ));
        assert!(!a.contains("snapshot=on"));
    }

    #[test]
    fn spec_validation() {
        let ok = spec(QemuRestore::Cold {
            disk: "/srv/a.qcow2".into(),
        });
        assert!(ok.validate().is_ok());
        let bad = spec(QemuRestore::Cold {
            disk: "/srv/a.qcow2,file.driver=ssh".into(),
        });
        assert!(bad.validate().is_err());
        let bad = spec(QemuRestore::InternalSnapshot {
            slots: vec!["/srv/a.qcow2".into()],
            tag: "x;quit".into(),
            vmstate_node: "disk0".into(),
        });
        assert!(bad.validate().is_err());
    }
}
