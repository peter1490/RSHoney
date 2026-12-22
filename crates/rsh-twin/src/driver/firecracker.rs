//! Firecracker micro-VMs for Linux twins.
//!
//! * [`FirecrackerApi`]: a small HTTP/1.1 client for the Firecracker API socket (machine
//!   configuration, boot source, drives, network interfaces with rate limiters, instance
//!   start, pause/resume, snapshot create and load). Portable; tested against a mock server.
//! * `FirecrackerDriver` (Linux only): spawns one `firecracker` process per twin, restores it
//!   from a memory snapshot (or cold-boots it), attaches it to a pre-provisioned tap device on
//!   the isolated twin bridge, and kills it on destroy.
//!
//! The guest's addresses, gateway and resolver are set at boot through the kernel `ip=`
//! argument built from [`NetworkAttachment`]; a snapshot carries the network it was taken
//! with, and the driver refuses a snapshot whose recorded network differs from the configured
//! one (fail closed).
//!
//! API request and response shapes follow the published Firecracker API (v1.x); they have
//! not been exercised against a real Firecracker binary in this repository.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::vmm::ControlConnector;
use crate::error::TwinError;
use crate::id::{is_label, is_safe_abs_path};
use crate::spec::NetworkAttachment;

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 1 << 20;

fn d_iface() -> String {
    "eth0".to_owned()
}

/// Where a Firecracker twin comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum FirecrackerSource {
    /// Restore a full snapshot (fast; the normal per-session path).
    Snapshot {
        /// VM state file.
        snapshot_path: PathBuf,
        /// Guest memory file.
        mem_path: PathBuf,
        /// The network attachment the snapshot was taken with. Must equal the kind's
        /// configured attachment.
        baked_network: NetworkAttachment,
    },
    /// Cold-boot a kernel and root filesystem (used to build snapshots, or when none exists).
    Boot {
        kernel_path: PathBuf,
        rootfs_path: PathBuf,
        /// Kernel arguments without `ip=` (the driver appends it).
        base_boot_args: String,
    },
}

/// Firecracker-specific part of a twin descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerSpec {
    pub source: FirecrackerSource,
    /// Interface identifier inside the VM configuration.
    #[serde(default = "d_iface")]
    pub iface_id: String,
    /// Guest MAC address (`aa:bb:cc:dd:ee:ff`), persona data.
    #[serde(default)]
    pub guest_mac: Option<String>,
    /// Attach a writable scratch drive with this identifier: a sparse file of exactly
    /// `limits.disk_mib` MiB created per twin and destroyed with it (the guest's only writable
    /// disk). With a snapshot source the snapshot must have been taken with the same drive
    /// at the jail path `/scratch.img`, so this needs the jailer.
    #[serde(default)]
    pub scratch_drive_id: Option<String>,
    /// Extra files linked into the jail (jailer only) at `/<jail_name>`, such as the root
    /// filesystem a snapshot refers to.
    #[serde(default)]
    pub jail_files: Vec<JailFile>,
}

/// A host file made visible inside the jail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailFile {
    /// Absolute host path.
    pub host_path: PathBuf,
    /// File name inside the jail root (`[a-z0-9._-]`).
    pub jail_name: String,
}

/// File names the driver itself uses inside a jail.
const RESERVED_JAIL_NAMES: [&str; 6] =
    ["kernel", "rootfs", "snapshot", "mem", "scratch.img", "run"];

pub(crate) fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn path_ok(p: &std::path::Path) -> bool {
    p.to_str().is_some_and(is_safe_abs_path)
}

impl FirecrackerSpec {
    /// Validates paths, arguments and the network attachment.
    pub fn validate(&self, network: &NetworkAttachment) -> Result<(), TwinError> {
        if !is_label(&self.iface_id, 16) {
            return Err(TwinError::config("invalid iface_id"));
        }
        if let Some(mac) = &self.guest_mac
            && !is_mac(mac)
        {
            return Err(TwinError::config(format!("invalid MAC {mac:?}")));
        }
        if network.twin_address.is_none() {
            return Err(TwinError::config(
                "firecracker twins need network.subnet and network.twin_address",
            ));
        }
        if let Some(d) = &self.scratch_drive_id
            && (!is_label(d, 32) || d == "rootfs")
        {
            return Err(TwinError::config("invalid scratch_drive_id"));
        }
        if self.jail_files.len() > 16 {
            return Err(TwinError::config("at most 16 jail_files"));
        }
        for f in &self.jail_files {
            if !path_ok(&f.host_path)
                || !is_label(&f.jail_name, 64)
                || RESERVED_JAIL_NAMES.contains(&f.jail_name.as_str())
            {
                return Err(TwinError::config(format!(
                    "invalid jail file {:?} (names {RESERVED_JAIL_NAMES:?} are reserved)",
                    f.jail_name
                )));
            }
        }
        match &self.source {
            FirecrackerSource::Snapshot {
                snapshot_path,
                mem_path,
                baked_network,
            } => {
                if !path_ok(snapshot_path) || !path_ok(mem_path) {
                    return Err(TwinError::config("invalid snapshot path"));
                }
                if baked_network != network {
                    return Err(TwinError::config(
                        "snapshot was taken with a different network attachment",
                    ));
                }
            }
            FirecrackerSource::Boot {
                kernel_path,
                rootfs_path,
                base_boot_args,
            } => {
                if !path_ok(kernel_path) || !path_ok(rootfs_path) {
                    return Err(TwinError::config("invalid kernel or rootfs path"));
                }
                let ok = base_boot_args.len() <= 1024
                    && base_boot_args.bytes().all(|b| (0x20..0x7f).contains(&b))
                    && !base_boot_args.split(' ').any(|a| a.starts_with("ip="));
                if !ok {
                    return Err(TwinError::config(
                        "base_boot_args must be printable ASCII without ip=",
                    ));
                }
                if network.dns_servers.iter().any(IpAddr::is_ipv6) {
                    return Err(TwinError::config("kernel ip= supports IPv4 resolvers only"));
                }
            }
        }
        Ok(())
    }
}

/// Kernel `ip=` argument for `network` (device `eth0`, no autoconfiguration).
/// Format: `ip=<client>::<gateway>:<netmask>::eth0:off[:<dns0>[:<dns1>]]`.
pub fn kernel_ip_arg(network: &NetworkAttachment) -> Option<String> {
    let client = network.twin_address?;
    let subnet = network.subnet?;
    let gw = network.gateway.map(|g| g.to_string()).unwrap_or_default();
    let mut s = format!("ip={client}::{gw}:{}::eth0:off", subnet.netmask());
    for dns in network.dns_servers.iter().take(2) {
        if let IpAddr::V4(v4) = dns {
            s.push(':');
            s.push_str(&v4.to_string());
        }
    }
    Some(s)
}

// ---------------------------------------------------------------------------------------------
// API types
// ---------------------------------------------------------------------------------------------

/// `PUT /machine-config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineConfig {
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub smt: bool,
    pub track_dirty_pages: bool,
}

/// `PUT /boot-source`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSource {
    pub kernel_image_path: String,
    pub boot_args: String,
}

/// A token bucket of a rate limiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBucket {
    /// Tokens (bytes or operations) per refill.
    pub size: u64,
    /// Refill period in milliseconds.
    pub refill_time: u64,
}

/// A rate limiter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimiter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<TokenBucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ops: Option<TokenBucket>,
}

impl RateLimiter {
    /// A bandwidth limit of `bytes_per_sec`.
    pub fn bandwidth(bytes_per_sec: u64) -> Self {
        Self {
            bandwidth: Some(TokenBucket {
                size: bytes_per_sec,
                refill_time: 1000,
            }),
            ops: None,
        }
    }
}

/// `PUT /drives/{drive_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limiter: Option<RateLimiter>,
}

/// `PUT /network-interfaces/{iface_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub iface_id: String,
    pub host_dev_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limiter: Option<RateLimiter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limiter: Option<RateLimiter>,
}

/// `PATCH /network-interfaces/{iface_id}` (rate limiters after a restore).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterfaceUpdate {
    pub iface_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limiter: Option<RateLimiter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limiter: Option<RateLimiter>,
}

/// Memory backend of a snapshot load.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemBackend {
    /// `File` or `Uffd`.
    pub backend_type: String,
    pub backend_path: String,
}

/// Points a restored interface at another host device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkOverride {
    pub iface_id: String,
    pub host_dev_name: String,
}

/// `PUT /snapshot/load`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotLoad {
    pub snapshot_path: String,
    pub mem_backend: MemBackend,
    pub enable_diff_snapshots: bool,
    pub resume_vm: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub network_overrides: Vec<NetworkOverride>,
}

/// `PUT /snapshot/create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCreate {
    /// `Full` or `Diff`.
    pub snapshot_type: String,
    pub snapshot_path: String,
    pub mem_file_path: String,
}

/// `GET /`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceInfo {
    pub id: String,
    /// `Not started`, `Running` or `Paused`.
    pub state: String,
    pub vmm_version: String,
    #[serde(default)]
    pub app_name: String,
}

/// Errors of the API client.
#[derive(Debug, thiserror::Error)]
pub enum FirecrackerError {
    #[error("api socket i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("api call timed out")]
    Timeout,
    #[error("malformed api response: {0}")]
    Malformed(String),
    #[error("api error {status}: {fault}")]
    Api { status: u16, fault: String },
}

impl From<FirecrackerError> for TwinError {
    fn from(e: FirecrackerError) -> Self {
        TwinError::driver("firecracker", "api", e.to_string())
    }
}

/// A parsed HTTP response.
#[derive(Debug)]
struct Response {
    status: u16,
    body: Vec<u8>,
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parses the status line and `Content-Length` of a response head.
fn parse_head(head: &[u8]) -> Result<(u16, Option<usize>), FirecrackerError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| FirecrackerError::Malformed("non-UTF-8 head".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(FirecrackerError::Malformed(format!(
            "status line {status_line:?}"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or_else(|| FirecrackerError::Malformed(format!("status line {status_line:?}")))?;
    let mut length = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let n: usize = value
                    .trim()
                    .parse()
                    .map_err(|_| FirecrackerError::Malformed("bad content-length".into()))?;
                if n > MAX_BODY {
                    return Err(FirecrackerError::Malformed("body too large".into()));
                }
                length = Some(n);
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err(FirecrackerError::Malformed(
                    "transfer-encoding not supported".into(),
                ));
            }
        }
    }
    Ok((status, length))
}

/// Client for one Firecracker API socket.
#[derive(Clone)]
pub struct FirecrackerApi {
    connector: Arc<dyn ControlConnector>,
    timeout: Duration,
}

impl std::fmt::Debug for FirecrackerApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirecrackerApi")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl FirecrackerApi {
    /// A client; each call opens a fresh connection and is bounded by `timeout`.
    pub fn new(connector: Arc<dyn ControlConnector>, timeout: Duration) -> Self {
        Self { connector, timeout }
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Response, FirecrackerError> {
        let fut = async {
            let mut io = self.connector.connect().await?;
            let mut req = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n"
            );
            if let Some(b) = &body {
                req.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    b.len()
                ));
            }
            req.push_str("Connection: close\r\n\r\n");
            let mut bytes = req.into_bytes();
            if let Some(b) = body {
                bytes.extend_from_slice(&b);
            }
            io.write_all(&bytes).await?;
            io.flush().await?;
            read_response(&mut io).await
        };
        match tokio::time::timeout(self.timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(FirecrackerError::Timeout),
        }
    }

    async fn call_json<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        value: &T,
    ) -> Result<(), FirecrackerError> {
        let body = serde_json::to_vec(value)
            .map_err(|e| FirecrackerError::Malformed(format!("encode: {e}")))?;
        let resp = self.call(method, path, Some(body)).await?;
        check(resp).map(|_| ())
    }

    /// `GET /`.
    pub async fn instance_info(&self) -> Result<InstanceInfo, FirecrackerError> {
        let resp = check(self.call("GET", "/", None).await?)?;
        serde_json::from_slice(&resp)
            .map_err(|e| FirecrackerError::Malformed(format!("instance info: {e}")))
    }

    /// `PUT /machine-config`.
    pub async fn put_machine_config(&self, c: &MachineConfig) -> Result<(), FirecrackerError> {
        self.call_json("PUT", "/machine-config", c).await
    }

    /// `PUT /boot-source`.
    pub async fn put_boot_source(&self, b: &BootSource) -> Result<(), FirecrackerError> {
        self.call_json("PUT", "/boot-source", b).await
    }

    /// `PUT /drives/{id}`.
    pub async fn put_drive(&self, d: &Drive) -> Result<(), FirecrackerError> {
        if !is_label(&d.drive_id, 32) {
            return Err(FirecrackerError::Malformed("invalid drive id".into()));
        }
        self.call_json("PUT", &format!("/drives/{}", d.drive_id), d)
            .await
    }

    /// `PUT /network-interfaces/{id}`.
    pub async fn put_network_interface(
        &self,
        n: &NetworkInterface,
    ) -> Result<(), FirecrackerError> {
        if !is_label(&n.iface_id, 16) {
            return Err(FirecrackerError::Malformed("invalid iface id".into()));
        }
        self.call_json("PUT", &format!("/network-interfaces/{}", n.iface_id), n)
            .await
    }

    /// `PATCH /network-interfaces/{id}`.
    pub async fn patch_network_interface(
        &self,
        n: &NetworkInterfaceUpdate,
    ) -> Result<(), FirecrackerError> {
        if !is_label(&n.iface_id, 16) {
            return Err(FirecrackerError::Malformed("invalid iface id".into()));
        }
        self.call_json("PATCH", &format!("/network-interfaces/{}", n.iface_id), n)
            .await
    }

    /// `PUT /actions` with `InstanceStart`.
    pub async fn start_instance(&self) -> Result<(), FirecrackerError> {
        self.call_json(
            "PUT",
            "/actions",
            &serde_json::json!({ "action_type": "InstanceStart" }),
        )
        .await
    }

    /// `PATCH /vm` to `Paused`.
    pub async fn pause(&self) -> Result<(), FirecrackerError> {
        self.call_json("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))
            .await
    }

    /// `PATCH /vm` to `Resumed`.
    pub async fn resume(&self) -> Result<(), FirecrackerError> {
        self.call_json("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))
            .await
    }

    /// `PUT /snapshot/load`.
    pub async fn load_snapshot(&self, s: &SnapshotLoad) -> Result<(), FirecrackerError> {
        self.call_json("PUT", "/snapshot/load", s).await
    }

    /// `PUT /snapshot/create` (the VM must be paused).
    pub async fn create_snapshot(&self, s: &SnapshotCreate) -> Result<(), FirecrackerError> {
        self.call_json("PUT", "/snapshot/create", s).await
    }
}

fn check(resp: Response) -> Result<Vec<u8>, FirecrackerError> {
    if (200..300).contains(&resp.status) {
        return Ok(resp.body);
    }
    let fault = serde_json::from_slice::<serde_json::Value>(&resp.body)
        .ok()
        .and_then(|v| {
            v.get("fault_message")
                .and_then(|m| m.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            String::from_utf8_lossy(&resp.body)
                .chars()
                .take(512)
                .collect()
        });
    Err(FirecrackerError::Api {
        status: resp.status,
        fault,
    })
}

async fn read_response<R: tokio::io::AsyncRead + Unpin>(
    io: &mut R,
) -> Result<Response, FirecrackerError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = find_head_end(&buf) {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err(FirecrackerError::Malformed(
                "response head too large".into(),
            ));
        }
        let n = io.read(&mut chunk).await?;
        if n == 0 {
            return Err(FirecrackerError::Malformed(
                "connection closed early".into(),
            ));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
    };
    let head = buf.get(..head_end).unwrap_or(&[]);
    let (status, length) = parse_head(head)?;
    let mut body: Vec<u8> = buf
        .get(head_end.saturating_add(4)..)
        .unwrap_or(&[])
        .to_vec();
    let no_body = status == 204 || status == 304 || (100..200).contains(&status);
    match length {
        _ if no_body => body.clear(),
        Some(n) => {
            while body.len() < n {
                let r = io.read(&mut chunk).await?;
                if r == 0 {
                    return Err(FirecrackerError::Malformed("body truncated".into()));
                }
                body.extend_from_slice(chunk.get(..r).unwrap_or(&[]));
            }
            body.truncate(n);
        }
        None => loop {
            let r = io.read(&mut chunk).await?;
            if r == 0 {
                break;
            }
            body.extend_from_slice(chunk.get(..r).unwrap_or(&[]));
            if body.len() > MAX_BODY {
                return Err(FirecrackerError::Malformed("body too large".into()));
            }
        },
    }
    Ok(Response { status, body })
}

fn d_fc_binary() -> PathBuf {
    PathBuf::from("/usr/bin/firecracker")
}
fn d_api_timeout() -> u64 {
    10_000
}
fn d_hold() -> u64 {
    300
}

fn d_jailer_binary() -> PathBuf {
    PathBuf::from("/usr/bin/jailer")
}
fn d_chroot_base() -> PathBuf {
    PathBuf::from("/srv/jailer")
}
fn d_cgroup_root() -> PathBuf {
    PathBuf::from("/sys/fs/cgroup")
}
fn d_cgroup_version() -> u8 {
    2
}
fn d_overhead() -> u32 {
    64
}
fn d_period() -> u32 {
    100_000
}
fn d_nofile() -> u32 {
    1024
}

/// The Firecracker jailer: chroot, unprivileged uid/gid, cgroups (CPU quota, memory, pids)
/// and resource limits (largest file, open files) around each VMM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailerConfig {
    /// Absolute path of the `jailer` binary.
    #[serde(default = "d_jailer_binary")]
    pub jailer_binary: PathBuf,
    /// Jails are created at `<chroot_base_dir>/<firecracker file name>/<twin id>/root`. Use a
    /// directory of its own per driver instance: `sweep()` removes every jail under it.
    #[serde(default = "d_chroot_base")]
    pub chroot_base_dir: PathBuf,
    /// Unprivileged user the VMM runs as (not 0).
    pub uid: u32,
    /// Unprivileged group the VMM runs as (not 0).
    pub gid: u32,
    /// cgroup version (1 or 2).
    #[serde(default = "d_cgroup_version")]
    pub cgroup_version: u8,
    /// cgroup mount point, for removing per-twin cgroups.
    #[serde(default = "d_cgroup_root")]
    pub cgroup_root: PathBuf,
    /// Parent cgroup of the per-twin cgroups (the jailer's default is the firecracker file
    /// name).
    #[serde(default)]
    pub parent_cgroup: Option<String>,
    /// Network namespace to join (`/var/run/netns/<name>`), where the tap devices live.
    #[serde(default)]
    pub netns: Option<PathBuf>,
    /// Memory the VMM may use above the guest's memory, in MiB.
    #[serde(default = "d_overhead")]
    pub memory_overhead_mib: u32,
    /// CPU quota period in microseconds; the quota is `cpu_millis * period / 1000`.
    #[serde(default = "d_period")]
    pub cpu_period_us: u32,
    /// Open-file limit of the VMM.
    #[serde(default = "d_nofile")]
    pub max_open_files: u32,
}

impl JailerConfig {
    /// Validates paths and numbers.
    pub fn validate(&self) -> Result<(), TwinError> {
        if !path_ok(&self.jailer_binary)
            || !path_ok(&self.chroot_base_dir)
            || !path_ok(&self.cgroup_root)
            || self.netns.as_ref().is_some_and(|p| !path_ok(p))
        {
            return Err(TwinError::config(
                "jailer paths must be safe absolute paths",
            ));
        }
        if self.uid == 0 || self.gid == 0 {
            return Err(TwinError::config("the jailer uid and gid must not be 0"));
        }
        if !matches!(self.cgroup_version, 1 | 2) {
            return Err(TwinError::config("cgroup_version must be 1 or 2"));
        }
        if let Some(p) = &self.parent_cgroup
            && !is_label(p, 64)
        {
            return Err(TwinError::config("invalid parent_cgroup"));
        }
        if !(1_000..=1_000_000).contains(&self.cpu_period_us)
            || self.max_open_files < 64
            || self.memory_overhead_mib == 0
        {
            return Err(TwinError::config(
                "cpu_period_us must be 1000..=1000000, max_open_files >= 64, memory_overhead_mib > 0",
            ));
        }
        Ok(())
    }

    /// Jailer arguments for one twin, up to and including the `--` separator.
    pub fn args(
        &self,
        id: &str,
        firecracker_binary: &std::path::Path,
        limits: &crate::spec::ResourceLimits,
    ) -> Vec<std::ffi::OsString> {
        use std::ffi::OsString;
        let mut a: Vec<OsString> = vec![
            "--id".into(),
            id.into(),
            "--exec-file".into(),
            firecracker_binary.as_os_str().to_owned(),
            "--uid".into(),
            self.uid.to_string().into(),
            "--gid".into(),
            self.gid.to_string().into(),
            "--chroot-base-dir".into(),
            self.chroot_base_dir.as_os_str().to_owned(),
            "--cgroup-version".into(),
            self.cgroup_version.to_string().into(),
        ];
        if let Some(p) = &self.parent_cgroup {
            a.push("--parent-cgroup".into());
            a.push(p.into());
        }
        if let Some(ns) = &self.netns {
            a.push("--netns".into());
            a.push(ns.as_os_str().to_owned());
        }
        let period = u64::from(self.cpu_period_us);
        let quota = (u64::from(limits.cpu_millis) * period / 1000).max(1000);
        let memory = (u64::from(limits.memory_mib) + u64::from(self.memory_overhead_mib))
            .saturating_mul(1024 * 1024);
        let cgroups: Vec<String> = if self.cgroup_version == 2 {
            vec![
                format!("cpu.max={quota} {period}"),
                format!("memory.max={memory}"),
                format!("memory.swap.max=0"),
                format!("pids.max={}", limits.max_pids.max(16)),
            ]
        } else {
            vec![
                format!("cpu.cfs_period_us={period}"),
                format!("cpu.cfs_quota_us={quota}"),
                format!("memory.limit_in_bytes={memory}"),
                format!("pids.max={}", limits.max_pids.max(16)),
            ]
        };
        for c in cgroups {
            a.push("--cgroup".into());
            a.push(c.into());
        }
        // Largest file the VMM may write: the scratch drive plus room for a snapshot of the
        // guest memory.
        let fsize = (u64::from(limits.disk_mib) + u64::from(limits.memory_mib) + 64)
            .saturating_mul(1024 * 1024);
        a.push("--resource-limit".into());
        a.push(format!("fsize={fsize}").into());
        a.push("--resource-limit".into());
        a.push(format!("no-file={}", self.max_open_files).into());
        a.push("--".into());
        a
    }

    /// The jail directory of a twin (`<base>/<exec name>/<id>`), parent of `root`.
    pub fn jail_dir(&self, firecracker_binary: &std::path::Path, id: &str) -> PathBuf {
        let exec = firecracker_binary
            .file_name()
            .map(std::ffi::OsStr::to_owned)
            .unwrap_or_else(|| "firecracker".into());
        self.chroot_base_dir.join(exec).join(id)
    }

    /// The directory holding the per-twin cgroups.
    pub fn cgroup_parent_dir(&self, firecracker_binary: &std::path::Path) -> Vec<PathBuf> {
        let parent = self.parent_cgroup.clone().unwrap_or_else(|| {
            firecracker_binary
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("firecracker")
                .to_owned()
        });
        if self.cgroup_version == 2 {
            vec![self.cgroup_root.join(parent)]
        } else {
            ["cpu", "memory", "pids"]
                .iter()
                .map(|c| self.cgroup_root.join(c).join(&parent))
                .collect()
        }
    }
}

/// Configuration of the Firecracker driver (parsed on every platform, used on Linux).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerDriverConfig {
    /// Absolute path of the `firecracker` binary.
    #[serde(default = "d_fc_binary")]
    pub firecracker_binary: PathBuf,
    /// Directory holding one sub-directory (API socket) per twin.
    pub runtime_dir: PathBuf,
    /// Pre-provisioned tap devices on the isolated twin bridge, one per concurrent twin.
    pub tap_devices: Vec<String>,
    /// Bound on each API call and on the socket appearing.
    #[serde(default = "d_api_timeout")]
    pub api_timeout_ms: u64,
    /// Health check: how long a fresh service connection must stay open.
    #[serde(default = "d_hold")]
    pub health_hold_ms: u64,
    /// Run each VMM under the jailer. `None`: the VMM runs as the driver's user with no
    /// cgroup (no CPU quota).
    #[serde(default)]
    pub jailer: Option<JailerConfig>,
}

impl FirecrackerDriverConfig {
    /// Validates paths and device names.
    pub fn validate(&self) -> Result<(), TwinError> {
        if !path_ok(&self.firecracker_binary) || !path_ok(&self.runtime_dir) {
            return Err(TwinError::config(
                "firecracker paths must be safe absolute paths",
            ));
        }
        if self.tap_devices.is_empty() || self.tap_devices.iter().any(|t| !is_label(t, 15)) {
            return Err(TwinError::config(
                "tap_devices: at least one name of up to 15 characters",
            ));
        }
        if self.api_timeout_ms == 0 || self.health_hold_ms == 0 {
            return Err(TwinError::config("timeouts must be positive"));
        }
        if let Some(j) = &self.jailer {
            j.validate()?;
            let name_ok = self
                .firecracker_binary
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains("firecracker"));
            if !name_ok {
                return Err(TwinError::config(
                    "with the jailer, the firecracker binary's file name must contain \"firecracker\"",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::FirecrackerDriver;

#[cfg(target_os = "linux")]
mod linux {
    //! The Linux-only driver.

    use std::collections::{BTreeSet, HashMap};
    use std::ffi::OsString;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use rsh_base::BoxFuture;
    use tokio::sync::Mutex as AsyncMutex;

    use super::*;
    use crate::driver::vmm::{
        ProcessLauncher, SharedLauncher, UnixSocketConnector, VmmProcess, probe_service,
        remove_runtime_dir, wait_for_control,
    };
    use crate::driver::{
        DriverCapabilities, EnforcedLimits, ServiceEndpoint, TwinDriver, TwinHealth,
    };
    use crate::id::TwinId;
    use crate::spec::{BackendSpec, TwinSpec};

    const DRIVER: &str = "firecracker";

    /// A twin on record. It stays on record, its tap device reserved, until its process is
    /// confirmed gone and its files are removed: a failed or cancelled attempt to destroy it
    /// can be repeated, and can never be mistaken for a success.
    struct FcTwin {
        process: Box<dyn VmmProcess>,
        api: FirecrackerApi,
        dir: PathBuf,
        /// The jail directory (parent of the chroot), with the jailer.
        jail: Option<PathBuf>,
        /// Taken when the tap goes back to the free set.
        tap: Option<String>,
        snapshot: bool,
        endpoints: Vec<ServiceEndpoint>,
    }

    /// Paths as the VMM sees them (inside the jail, or host paths without the jailer).
    struct VmPaths {
        kernel: String,
        rootfs: String,
        snapshot: String,
        mem: String,
        scratch: Option<String>,
    }

    fn path_str(p: &std::path::Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// Makes `src` visible at `dst` inside a jail: a hard link (the file keeps its owner and
    /// mode, so it must be readable by the jail's uid or gid), else a copy owned by the jail.
    fn link_into_jail(
        src: &std::path::Path,
        dst: &std::path::Path,
        uid: u32,
        gid: u32,
    ) -> std::io::Result<()> {
        match std::fs::hard_link(src, dst) {
            Ok(()) => Ok(()),
            Err(_) => {
                std::fs::copy(src, dst)?;
                std::os::unix::fs::chown(dst, Some(uid), Some(gid))
            }
        }
    }

    /// A sparse file of `mib` MiB.
    fn create_scratch(path: &std::path::Path, mib: u32) -> std::io::Result<()> {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.set_len(u64::from(mib).saturating_mul(1024 * 1024))
    }

    /// One `firecracker` process per twin.
    pub struct FirecrackerDriver {
        config: FirecrackerDriverConfig,
        launcher: SharedLauncher,
        free_taps: parking_lot::Mutex<BTreeSet<String>>,
        /// Never locked across an `await`.
        twins: parking_lot::Mutex<HashMap<TwinId, Arc<AsyncMutex<FcTwin>>>>,
    }

    impl std::fmt::Debug for FirecrackerDriver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FirecrackerDriver")
                .field("config", &self.config)
                .finish()
        }
    }

    impl FirecrackerDriver {
        /// A driver spawning real processes.
        pub fn new(config: FirecrackerDriverConfig) -> Result<Self, TwinError> {
            Self::with_launcher(config, Arc::new(ProcessLauncher))
        }

        /// A driver with a custom process launcher (tests).
        pub fn with_launcher(
            config: FirecrackerDriverConfig,
            launcher: SharedLauncher,
        ) -> Result<Self, TwinError> {
            config.validate()?;
            let free_taps = config.tap_devices.iter().cloned().collect();
            Ok(Self {
                config,
                launcher,
                free_taps: parking_lot::Mutex::new(free_taps),
                twins: parking_lot::Mutex::new(HashMap::new()),
            })
        }

        fn timeout(&self) -> Duration {
            Duration::from_millis(self.config.api_timeout_ms)
        }

        fn twin(&self, id: &TwinId) -> Result<Arc<AsyncMutex<FcTwin>>, TwinError> {
            self.twins
                .lock()
                .get(id)
                .cloned()
                .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))
        }

        /// The twin's API, without holding the twin while it is used.
        async fn api(&self, id: &TwinId) -> Result<(FirecrackerApi, bool), TwinError> {
            let twin = self.twin(id)?;
            let t = twin.lock().await;
            Ok((t.api.clone(), t.snapshot))
        }

        /// Lays out the jail (or the runtime directory) of a twin and returns the paths the VMM
        /// will use.
        fn stage_files(
            &self,
            id: &TwinId,
            spec: &TwinSpec,
            fc: &FirecrackerSpec,
            dir: &std::path::Path,
        ) -> Result<(VmPaths, Option<PathBuf>, PathBuf), TwinError> {
            let io = |e: std::io::Error| TwinError::driver(DRIVER, "prepare", e.to_string());
            std::fs::create_dir_all(dir).map_err(io)?;
            let Some(j) = &self.config.jailer else {
                if !fc.jail_files.is_empty() {
                    return Err(TwinError::config("jail_files need the jailer"));
                }
                let (kernel, rootfs, snapshot, mem) = match &fc.source {
                    FirecrackerSource::Boot {
                        kernel_path,
                        rootfs_path,
                        ..
                    } => (
                        path_str(kernel_path),
                        path_str(rootfs_path),
                        String::new(),
                        String::new(),
                    ),
                    FirecrackerSource::Snapshot {
                        snapshot_path,
                        mem_path,
                        ..
                    } => {
                        if fc.scratch_drive_id.is_some() {
                            return Err(TwinError::config(
                                "a scratch drive with a snapshot source needs the jailer",
                            ));
                        }
                        (
                            String::new(),
                            String::new(),
                            path_str(snapshot_path),
                            path_str(mem_path),
                        )
                    }
                };
                let scratch = match &fc.scratch_drive_id {
                    Some(_) => {
                        let p = dir.join("scratch.img");
                        create_scratch(&p, spec.limits.disk_mib).map_err(io)?;
                        Some(path_str(&p))
                    }
                    None => None,
                };
                let paths = VmPaths {
                    kernel,
                    rootfs,
                    snapshot,
                    mem,
                    scratch,
                };
                return Ok((paths, None, dir.join("api.sock")));
            };
            let jail = j.jail_dir(&self.config.firecracker_binary, id.as_str());
            let root = jail.join("root");
            std::fs::create_dir_all(root.join("run")).map_err(io)?;
            std::os::unix::fs::chown(root.join("run"), Some(j.uid), Some(j.gid)).map_err(io)?;
            let link = |src: &std::path::Path, name: &str| -> Result<String, TwinError> {
                link_into_jail(src, &root.join(name), j.uid, j.gid).map_err(io)?;
                Ok(format!("/{name}"))
            };
            let (kernel, rootfs, snapshot, mem) = match &fc.source {
                FirecrackerSource::Boot {
                    kernel_path,
                    rootfs_path,
                    ..
                } => (
                    link(kernel_path, "kernel")?,
                    link(rootfs_path, "rootfs")?,
                    String::new(),
                    String::new(),
                ),
                FirecrackerSource::Snapshot {
                    snapshot_path,
                    mem_path,
                    ..
                } => (
                    String::new(),
                    String::new(),
                    link(snapshot_path, "snapshot")?,
                    link(mem_path, "mem")?,
                ),
            };
            for f in &fc.jail_files {
                link(&f.host_path, &f.jail_name)?;
            }
            let scratch = match &fc.scratch_drive_id {
                Some(_) => {
                    let p = root.join("scratch.img");
                    create_scratch(&p, spec.limits.disk_mib).map_err(io)?;
                    std::os::unix::fs::chown(&p, Some(j.uid), Some(j.gid)).map_err(io)?;
                    Some("/scratch.img".to_owned())
                }
                None => None,
            };
            let paths = VmPaths {
                kernel,
                rootfs,
                snapshot,
                mem,
                scratch,
            };
            Ok((
                paths,
                Some(jail),
                root.join("run").join("firecracker.socket"),
            ))
        }

        async fn configure(
            &self,
            api: &FirecrackerApi,
            spec: &TwinSpec,
            fc: &FirecrackerSpec,
            tap: &str,
            paths: &VmPaths,
        ) -> Result<bool, TwinError> {
            let bw = RateLimiter::bandwidth(spec.limits.bandwidth_bytes_per_sec());
            match &fc.source {
                FirecrackerSource::Snapshot { .. } => {
                    api.load_snapshot(&SnapshotLoad {
                        snapshot_path: paths.snapshot.clone(),
                        mem_backend: MemBackend {
                            backend_type: "File".into(),
                            backend_path: paths.mem.clone(),
                        },
                        enable_diff_snapshots: false,
                        resume_vm: false,
                        network_overrides: vec![NetworkOverride {
                            iface_id: fc.iface_id.clone(),
                            host_dev_name: tap.to_owned(),
                        }],
                    })
                    .await?;
                    api.patch_network_interface(&NetworkInterfaceUpdate {
                        iface_id: fc.iface_id.clone(),
                        rx_rate_limiter: Some(bw),
                        tx_rate_limiter: Some(bw),
                    })
                    .await?;
                    Ok(true)
                }
                FirecrackerSource::Boot { base_boot_args, .. } => {
                    let vcpus = spec.limits.cpu_millis.div_ceil(1000).clamp(1, 32);
                    api.put_machine_config(&MachineConfig {
                        vcpu_count: u8::try_from(vcpus).unwrap_or(1),
                        mem_size_mib: spec.limits.memory_mib,
                        smt: false,
                        track_dirty_pages: false,
                    })
                    .await?;
                    let ip = kernel_ip_arg(&spec.network).ok_or_else(|| {
                        TwinError::config("firecracker twins need subnet and twin_address")
                    })?;
                    api.put_boot_source(&BootSource {
                        kernel_image_path: paths.kernel.clone(),
                        boot_args: format!("{base_boot_args} {ip}").trim().to_owned(),
                    })
                    .await?;
                    api.put_drive(&Drive {
                        drive_id: "rootfs".into(),
                        path_on_host: paths.rootfs.clone(),
                        is_root_device: true,
                        is_read_only: true,
                        rate_limiter: None,
                    })
                    .await?;
                    if let (Some(drive_id), Some(path)) = (&fc.scratch_drive_id, &paths.scratch) {
                        api.put_drive(&Drive {
                            drive_id: drive_id.clone(),
                            path_on_host: path.clone(),
                            is_root_device: false,
                            is_read_only: false,
                            rate_limiter: None,
                        })
                        .await?;
                    }
                    api.put_network_interface(&NetworkInterface {
                        iface_id: fc.iface_id.clone(),
                        host_dev_name: tap.to_owned(),
                        guest_mac: fc.guest_mac.clone(),
                        rx_rate_limiter: Some(bw),
                        tx_rate_limiter: Some(bw),
                    })
                    .await?;
                    Ok(false)
                }
            }
        }

        /// Ends a twin on record. The record and the tap reservation go only once the
        /// process is gone and its files are removed.
        async fn release(
            &self,
            id: &TwinId,
            twin: Arc<AsyncMutex<FcTwin>>,
        ) -> Result<(), TwinError> {
            let mut t = twin.lock().await;
            t.process.kill().await;
            if t.process.is_running() {
                return Err(TwinError::driver(
                    DRIVER,
                    "destroy",
                    "process still running",
                ));
            }
            remove_runtime_dir(&self.config.runtime_dir, &t.dir)?;
            if let Some(jail) = &t.jail {
                self.remove_jail(id, jail)?;
            }
            if let Some(tap) = t.tap.take() {
                self.free_taps.lock().insert(tap);
                // Not reached by a second caller, which finds the tap already taken.
                self.twins.lock().remove(id);
            }
            Ok(())
        }

        /// Processes of this driver instance (by runtime directory or chroot base), tracked or
        /// left by an earlier run.
        fn processes(&self) -> Vec<crate::driver::vmm::leftovers::Leftover> {
            use crate::driver::vmm::leftovers;
            let fc = &self.config.firecracker_binary;
            let runtime = &self.config.runtime_dir;
            let jailer = &self.config.jailer;
            let mut programs: Vec<&std::ffi::OsStr> = Vec::new();
            if let Some(n) = fc.file_name() {
                programs.push(n);
            }
            if let Some(n) = jailer.as_ref().and_then(|j| j.jailer_binary.file_name()) {
                programs.push(n);
            }
            let owned = |pid: i32, twin: &TwinId, args: &[&std::ffi::OsStr]| -> bool {
                let sock = runtime.join(twin.as_str()).join("api.sock");
                let flag = |name: &str, value: &std::path::Path| {
                    args.windows(2).any(|w| {
                        matches!(w, [k, v] if *k == std::ffi::OsStr::new(name) && std::path::Path::new(v) == value)
                    })
                };
                if flag("--api-sock", &sock) {
                    return true;
                }
                if let Some(j) = jailer {
                    let jail = j.jail_dir(fc, twin.as_str());
                    if leftovers::process_root(pid).is_some_and(|r| r.starts_with(&jail)) {
                        return true;
                    }
                    if flag("--chroot-base-dir", &j.chroot_base_dir) {
                        return true;
                    }
                }
                false
            };
            let id_of = |v: &str| TwinId::parse(v).ok();
            leftovers::find(&programs, "--id", &id_of, &owned)
        }

        /// Twin directories of this driver instance: runtime directories, jails, cgroups.
        fn directories(&self) -> Result<Vec<(TwinId, PathBuf, PathBuf)>, TwinError> {
            use crate::driver::vmm::runtime_dirs;
            let io = |e: std::io::Error| TwinError::driver(DRIVER, "list", e.to_string());
            let mut roots = vec![self.config.runtime_dir.clone()];
            if let Some(j) = &self.config.jailer {
                let fc = &self.config.firecracker_binary;
                if let Some(jails) = j.jail_dir(fc, "x").parent() {
                    roots.push(jails.to_owned());
                }
                roots.extend(j.cgroup_parent_dir(fc));
            }
            let mut out = Vec::new();
            for root in roots {
                for (id, dir) in runtime_dirs(&root).map_err(io)? {
                    out.push((id, root.clone(), dir));
                }
            }
            Ok(out)
        }

        /// Ends what an earlier run left of one twin that is not on record.
        async fn release_untracked(&self, id: &TwinId) -> Result<(), TwinError> {
            let mut victims = self.processes();
            victims.retain(|v| v.twin == *id);
            crate::driver::vmm::leftovers::kill(&victims, Duration::from_secs(10))
                .await
                .map_err(|alive| {
                    TwinError::driver(
                        DRIVER,
                        "destroy",
                        format!("processes still alive: {alive:?}"),
                    )
                })?;
            let dir = self.config.runtime_dir.join(id.as_str());
            remove_runtime_dir(&self.config.runtime_dir, &dir)?;
            if let Some(j) = &self.config.jailer {
                let jail = j.jail_dir(&self.config.firecracker_binary, id.as_str());
                self.remove_jail(id, &jail)?;
            }
            Ok(())
        }

        /// Removes a twin's jail directory and cgroups.
        fn remove_jail(&self, id: &TwinId, jail: &std::path::Path) -> Result<(), TwinError> {
            let Some(j) = &self.config.jailer else {
                return Ok(());
            };
            let fc = &self.config.firecracker_binary;
            let expected = j.jail_dir(fc, id.as_str());
            if jail != expected {
                return Err(TwinError::driver(
                    DRIVER,
                    "destroy",
                    "foreign jail directory",
                ));
            }
            if let Some(parent) = expected.parent() {
                remove_runtime_dir(parent, &expected)?;
            }
            for parent in j.cgroup_parent_dir(fc) {
                match std::fs::remove_dir(parent.join(id.as_str())) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(TwinError::driver(
                            DRIVER,
                            "destroy",
                            format!("cgroup of {id}: {e}"),
                        ));
                    }
                }
            }
            Ok(())
        }

        /// Kills VMM processes and removes runtime directories, jails and cgroups left by an
        /// earlier run of a driver with the same runtime directory or chroot base. Twins on
        /// record are left to [`release`](Self::release).
        async fn sweep_leftovers(&self) -> Result<usize, TwinError> {
            let tracked: BTreeSet<TwinId> = self.twins.lock().keys().cloned().collect();
            let mut victims = self.processes();
            victims.retain(|v| !tracked.contains(&v.twin));
            let mut n = crate::driver::vmm::leftovers::kill(&victims, Duration::from_secs(10))
                .await
                .map_err(|alive| {
                    TwinError::driver(DRIVER, "sweep", format!("processes still alive: {alive:?}"))
                })?;
            let cgroups: Vec<PathBuf> = match &self.config.jailer {
                Some(j) => j.cgroup_parent_dir(&self.config.firecracker_binary),
                None => Vec::new(),
            };
            for (id, root, dir) in self.directories()? {
                if tracked.contains(&id) {
                    continue;
                }
                if cgroups.contains(&root) {
                    // A cgroup is removed, never walked.
                    std::fs::remove_dir(&dir).map_err(|e| {
                        TwinError::driver(DRIVER, "sweep", format!("cgroup of {id}: {e}"))
                    })?;
                } else {
                    remove_runtime_dir(&root, &dir)?;
                }
                n += 1;
            }
            Ok(n)
        }
    }

    impl TwinDriver for FirecrackerDriver {
        fn name(&self) -> &'static str {
            DRIVER
        }

        fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
            let snapshot = matches!(
                &spec.backend,
                BackendSpec::Firecracker(FirecrackerSpec {
                    source: FirecrackerSource::Snapshot { .. },
                    ..
                })
            );
            DriverCapabilities {
                pause: true,
                snapshot_restore: snapshot,
                default_route: true,
                dns: true,
                enforced: EnforcedLimits {
                    // A cgroup CPU quota with the jailer; otherwise only the vCPU count.
                    cpu: self.config.jailer.is_some(),
                    memory: true,
                    // Root filesystem attached read-only; the only writable disk is the
                    // fixed-size scratch drive.
                    disk: true,
                    bandwidth: true,
                    pids: self.config.jailer.is_some(),
                },
            }
        }

        fn prepare<'a>(
            &'a self,
            id: &'a TwinId,
            spec: &'a TwinSpec,
        ) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let BackendSpec::Firecracker(fc) = &spec.backend else {
                    return Err(TwinError::Unsupported {
                        driver: DRIVER,
                        what: format!("{} descriptors", spec.backend.driver_name()),
                    });
                };
                spec.validate()?;
                let ip = spec
                    .network
                    .twin_address
                    .ok_or_else(|| TwinError::config("firecracker twins need twin_address"))?;
                if self.twins.lock().contains_key(id) {
                    return Err(TwinError::driver(
                        DRIVER,
                        "prepare",
                        "a twin of this id is on record",
                    ));
                }
                let tap = {
                    let mut free = self.free_taps.lock();
                    let tap = free.iter().next().cloned().ok_or_else(|| {
                        TwinError::driver(DRIVER, "prepare", "no free tap device")
                    })?;
                    free.remove(&tap);
                    tap
                };
                let dir = self.config.runtime_dir.join(id.as_str());
                let staged = self.stage_files(id, spec, fc, &dir);
                let (paths, jail, socket) = match staged {
                    Ok(s) => s,
                    Err(e) => {
                        self.free_taps.lock().insert(tap);
                        let _ = remove_runtime_dir(&self.config.runtime_dir, &dir);
                        if self.config.jailer.is_some() {
                            let jail =
                                self.config.jailer.as_ref().map(|j| {
                                    j.jail_dir(&self.config.firecracker_binary, id.as_str())
                                });
                            if let Some(jail) = jail {
                                let _ = self.remove_jail(id, &jail);
                            }
                        }
                        return Err(e);
                    }
                };
                let launched = match &self.config.jailer {
                    None => {
                        let args: Vec<OsString> = vec![
                            "--api-sock".into(),
                            socket.clone().into_os_string(),
                            "--id".into(),
                            id.as_str().into(),
                        ];
                        self.launcher.launch(&self.config.firecracker_binary, &args)
                    }
                    Some(j) => {
                        let mut args =
                            j.args(id.as_str(), &self.config.firecracker_binary, &spec.limits);
                        args.push("--api-sock".into());
                        args.push("/run/firecracker.socket".into());
                        self.launcher.launch(&j.jailer_binary, &args)
                    }
                };
                let process = match launched {
                    Ok(p) => p,
                    Err(e) => {
                        self.free_taps.lock().insert(tap);
                        let _ = remove_runtime_dir(&self.config.runtime_dir, &dir);
                        if let Some(jail) = &jail {
                            let _ = self.remove_jail(id, jail);
                        }
                        return Err(TwinError::driver(DRIVER, "launch", e.to_string()));
                    }
                };
                let connector = Arc::new(UnixSocketConnector::new(&socket));
                let api = FirecrackerApi::new(connector.clone(), self.timeout());
                // On record from here on, without an `await` since the launch: whatever
                // happens to this call, `destroy` finds the process.
                let twin = Arc::new(AsyncMutex::new(FcTwin {
                    process,
                    api: api.clone(),
                    dir,
                    jail,
                    tap: Some(tap.clone()),
                    snapshot: false,
                    endpoints: Vec::new(),
                }));
                self.twins.lock().insert(id.clone(), twin.clone());
                let configured = async {
                    wait_for_control(connector.as_ref(), self.timeout())
                        .await
                        .map_err(|e| TwinError::driver(DRIVER, "prepare", e))?;
                    self.configure(&api, spec, fc, &tap, &paths).await
                }
                .await;
                match configured {
                    Ok(snapshot) => {
                        let mut t = twin.lock().await;
                        t.snapshot = snapshot;
                        t.endpoints = spec
                            .services
                            .iter()
                            .map(|s| ServiceEndpoint {
                                name: s.name.clone(),
                                addr: SocketAddr::new(ip.into(), s.port),
                            })
                            .collect();
                        // Destroyed while it was being configured.
                        if t.tap.is_none() {
                            return Err(TwinError::UnknownTwin(id.to_string()));
                        }
                        Ok(())
                    }
                    Err(e) => {
                        // A process that will not die stays on record, and the pool's own
                        // `destroy` reports it.
                        let _ = self.release(id, twin).await;
                        Err(e)
                    }
                }
            })
        }

        fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let (api, snapshot) = self.api(id).await?;
                if snapshot {
                    api.resume().await?;
                } else {
                    api.start_instance().await?;
                }
                Ok(())
            })
        }

        fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
            Box::pin(async move {
                let twin = self.twin(id)?;
                let (api, endpoints, running) = {
                    let mut t = twin.lock().await;
                    (t.api.clone(), t.endpoints.clone(), t.process.is_running())
                };
                if !running {
                    return Ok(TwinHealth::Unhealthy {
                        reason: "firecracker process exited".into(),
                    });
                }
                let info = api.instance_info().await?;
                if info.state != "Running" {
                    return Ok(TwinHealth::Unhealthy {
                        reason: format!("vm state {}", info.state),
                    });
                }
                let hold = Duration::from_millis(self.config.health_hold_ms);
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
                let twin = self.twin(id)?;
                let t = twin.lock().await;
                Ok(t.endpoints.clone())
            })
        }

        fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let (api, _) = self.api(id).await?;
                api.pause().await.map_err(Into::into)
            })
        }

        fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let (api, _) = self.api(id).await?;
                api.resume().await.map_err(Into::into)
            })
        }

        fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twin = self.twins.lock().get(id).cloned();
                match twin {
                    Some(t) => self.release(id, t).await,
                    None => self.release_untracked(id).await,
                }
            })
        }

        fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
            Box::pin(async move {
                let all: Vec<(TwinId, Arc<AsyncMutex<FcTwin>>)> = self
                    .twins
                    .lock()
                    .iter()
                    .map(|(id, t)| (id.clone(), t.clone()))
                    .collect();
                let n = all.len();
                let mut failed = 0usize;
                for (id, t) in all {
                    if self.release(&id, t).await.is_err() {
                        failed += 1;
                    }
                }
                let leftovers = self.sweep_leftovers().await;
                if failed > 0 {
                    return Err(TwinError::driver(
                        DRIVER,
                        "sweep",
                        format!("{failed} twin(s) not released"),
                    ));
                }
                Ok(n.saturating_add(leftovers?))
            })
        }

        fn owned_twins(&self) -> BoxFuture<'_, Result<Option<Vec<TwinId>>, TwinError>> {
            Box::pin(async move {
                let mut ids: BTreeSet<TwinId> = self.twins.lock().keys().cloned().collect();
                ids.extend(self.directories()?.into_iter().map(|(id, _, _)| id));
                ids.extend(self.processes().into_iter().map(|v| v.twin));
                Ok(Some(ids.into_iter().collect()))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn kernel_ip_argument() {
        let n = NetworkAttachment {
            subnet: Some("10.77.0.0/24".parse().expect("cidr")),
            twin_address: Some(Ipv4Addr::new(10, 77, 0, 10)),
            gateway: Some(Ipv4Addr::new(10, 77, 0, 1)),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 77, 0, 53))],
        };
        assert_eq!(
            kernel_ip_arg(&n).as_deref(),
            Some("ip=10.77.0.10::10.77.0.1:255.255.255.0::eth0:off:10.77.0.53")
        );
        let no_gw = NetworkAttachment {
            gateway: None,
            dns_servers: vec![],
            ..n
        };
        assert_eq!(
            kernel_ip_arg(&no_gw).as_deref(),
            Some("ip=10.77.0.10:::255.255.255.0::eth0:off")
        );
        assert_eq!(kernel_ip_arg(&NetworkAttachment::default()), None);
    }

    #[test]
    fn snapshot_network_must_match() {
        let n = NetworkAttachment {
            subnet: Some("10.77.0.0/24".parse().expect("cidr")),
            twin_address: Some(Ipv4Addr::new(10, 77, 0, 10)),
            gateway: Some(Ipv4Addr::new(10, 77, 0, 1)),
            dns_servers: vec![],
        };
        let mut baked = n.clone();
        let spec = |baked: NetworkAttachment| FirecrackerSpec {
            source: FirecrackerSource::Snapshot {
                snapshot_path: "/srv/snap/vm.state".into(),
                mem_path: "/srv/snap/vm.mem".into(),
                baked_network: baked,
            },
            iface_id: "eth0".into(),
            guest_mac: Some("06:00:ac:10:00:02".into()),
            scratch_drive_id: None,
            jail_files: Vec::new(),
        };
        assert!(spec(baked.clone()).validate(&n).is_ok());
        baked.gateway = Some(Ipv4Addr::new(10, 77, 0, 254));
        assert!(spec(baked).validate(&n).is_err());
    }

    #[test]
    fn boot_args_are_restricted() {
        let n = NetworkAttachment {
            subnet: Some("10.77.0.0/24".parse().expect("cidr")),
            twin_address: Some(Ipv4Addr::new(10, 77, 0, 10)),
            ..Default::default()
        };
        let spec = |args: &str| FirecrackerSpec {
            source: FirecrackerSource::Boot {
                kernel_path: "/srv/vmlinux".into(),
                rootfs_path: "/srv/rootfs.ext4".into(),
                base_boot_args: args.into(),
            },
            iface_id: "eth0".into(),
            guest_mac: None,
            scratch_drive_id: None,
            jail_files: Vec::new(),
        };
        assert!(spec("console=ttyS0 reboot=k panic=1").validate(&n).is_ok());
        assert!(spec("ip=1.2.3.4").validate(&n).is_err());
        assert!(spec("a\nb").validate(&n).is_err());
    }

    #[test]
    fn response_head_parsing() {
        assert_eq!(
            parse_head(b"HTTP/1.1 204 No Content\r\nServer: Firecracker API").ok(),
            Some((204, None))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12").ok(),
            Some((400, Some(12)))
        );
        assert!(parse_head(b"SSH-2.0-x").is_err());
        assert!(parse_head(b"HTTP/1.1 99999 x").is_err());
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999").is_err());
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked").is_err());
    }
}
