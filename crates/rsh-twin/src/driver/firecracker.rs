//! Firecracker micro-VMs for Linux twins.
//!
//! * [`FirecrackerApi`]: a small HTTP/1.1 client for the Firecracker API socket (machine
//!   configuration, boot source, drives, network interfaces with rate limiters, instance
//!   start, pause/resume, snapshot create and load). Portable; tested against a mock server.
//! * `FirecrackerDriver` (Linux only): spawns one `firecracker` process per twin, cold-boots
//!   it (or restores it from a memory snapshot), attaches it to a network slot (a namespace of
//!   its own) or to a pre-provisioned tap device, and kills it on destroy.
//!
//! A cold-booted guest gets its address, gateway and resolver from the kernel `ip=` argument
//! built from [`NetworkAttachment`], or configures itself ([`NetworkSetup::Guest`]). A
//! snapshot carries the network it was taken with, and the driver refuses a snapshot whose
//! recorded network differs from the configured one (fail closed).
//!
//! Booting with a private copy of a Debian 13 disk, under the jailer, has been run against
//! Firecracker 1.19.0 on arm64 (`tests/firecracker_real.rs`). Snapshot loading, pause and
//! resume follow the published API and have not been run against a real Firecracker here.

use std::net::{IpAddr, Ipv4Addr};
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
    /// Cold-boot a kernel and root filesystem.
    Boot {
        /// Uncompressed kernel image.
        kernel_path: PathBuf,
        /// Initial RAM disk, for a kernel whose disk drivers are modules (Debian's own).
        #[serde(default)]
        initrd_path: Option<PathBuf>,
        /// The image of the root disk (the first virtio disk, `/dev/vda` in Linux).
        rootfs_path: PathBuf,
        /// How the guest gets that image.
        #[serde(default)]
        rootfs: DiskMode,
        /// Who configures the guest's network.
        #[serde(default)]
        network_setup: NetworkSetup,
        /// Kernel arguments, without `ip=`. When they name a `root=`, the root disk is not
        /// declared as the root device, which would have Firecracker append its own `root=`
        /// after it.
        base_boot_args: String,
    },
}

/// How a twin gets a disk image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskMode {
    /// The image itself, shared between twins and attached read-only.
    #[default]
    ReadOnly,
    /// A writable copy of the twin's own, destroyed with it. Its size counts against
    /// `limits.disk_mib`. The image itself is only read.
    PrivateCopy,
}

/// Who configures a cold-booted guest's network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSetup {
    /// The driver appends the kernel `ip=` argument built from the kind's `network`.
    #[default]
    KernelArgument,
    /// The image configures itself; nothing about the network is given to the kernel.
    Guest,
}

/// Firecracker-specific part of a twin descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerSpec {
    pub source: FirecrackerSource,
    /// Interface identifier inside the VM configuration.
    #[serde(default = "d_iface")]
    pub iface_id: String,
    /// Guest MAC address (`aa:bb:cc:dd:ee:ff`), persona data. Without one a cold-booted
    /// guest gets a locally administered address of its own.
    #[serde(default)]
    pub guest_mac: Option<String>,
    /// Attach a writable scratch drive with this identifier: a sparse file of exactly
    /// `limits.disk_mib` MiB created per twin and destroyed with it (the guest's only writable
    /// disk). With a snapshot source the snapshot must have been taken with the same drive
    /// at the jail path `/scratch.img`, so this needs the jailer.
    #[serde(default)]
    pub scratch_drive_id: Option<String>,
    /// Extra files placed in the jail (jailer only) at `/<jail_name>`, such as the root
    /// filesystem a snapshot refers to.
    #[serde(default)]
    pub jail_files: Vec<JailFile>,
}

impl FirecrackerSpec {
    /// What gives a disk of this kind its size, when `limits.disk_mib` does not.
    pub(crate) fn fixed_disk(&self) -> Option<&'static str> {
        match &self.source {
            FirecrackerSource::Boot {
                rootfs: DiskMode::PrivateCopy,
                ..
            } => Some("its root disk is a private copy, as large as its image"),
            FirecrackerSource::Snapshot { .. }
                if self
                    .jail_files
                    .iter()
                    .any(|f| f.mode == DiskMode::PrivateCopy) =>
            {
                Some("its snapshot's disks are private copies, as large as their images")
            }
            FirecrackerSource::Snapshot { .. } if self.scratch_drive_id.is_some() => {
                Some("its scratch drive has the size its snapshot was taken with")
            }
            _ => None,
        }
    }
}

/// A host file made visible inside the jail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailFile {
    /// Absolute host path.
    pub host_path: PathBuf,
    /// File name inside the jail root (`[a-z0-9._-]`).
    pub jail_name: String,
    /// `private_copy` for a disk the snapshot refers to and the guest writes (snapshot
    /// sources only).
    #[serde(default)]
    pub mode: DiskMode,
}

/// Names the driver and the jailer use inside a jail.
const RESERVED_JAIL_NAMES: [&str; 7] = [
    "snapshot",
    "mem",
    "scratch.img",
    "run",
    "dev",
    "sys",
    "firecracker",
];

/// Names a cold boot uses besides. A snapshot may refer to its root disk by one of them.
const BOOT_JAIL_NAMES: [&str; 3] = ["kernel", "initrd", "rootfs"];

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
        if let Some(d) = &self.scratch_drive_id
            && (!is_label(d, 32) || d == "rootfs")
        {
            return Err(TwinError::config("invalid scratch_drive_id"));
        }
        if self.jail_files.len() > 16 {
            return Err(TwinError::config("at most 16 jail_files"));
        }
        let boot = matches!(self.source, FirecrackerSource::Boot { .. });
        for (i, f) in self.jail_files.iter().enumerate() {
            let name = f.jail_name.as_str();
            if !path_ok(&f.host_path)
                || !is_label(name, 64)
                || RESERVED_JAIL_NAMES.contains(&name)
                || (boot && BOOT_JAIL_NAMES.contains(&name))
                || self.jail_files.iter().take(i).any(|g| g.jail_name == name)
            {
                return Err(TwinError::config(format!(
                    "invalid jail file {name:?} (names are used once; {RESERVED_JAIL_NAMES:?} \
                     are reserved, and {BOOT_JAIL_NAMES:?} for a cold boot)"
                )));
            }
        }
        let private_jail_file = self
            .jail_files
            .iter()
            .any(|f| f.mode == DiskMode::PrivateCopy);
        let private_disk = match &self.source {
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
                private_jail_file
            }
            FirecrackerSource::Boot {
                kernel_path,
                initrd_path,
                rootfs_path,
                rootfs,
                network_setup,
                base_boot_args,
            } => {
                if !path_ok(kernel_path)
                    || !path_ok(rootfs_path)
                    || initrd_path.as_deref().is_some_and(|p| !path_ok(p))
                {
                    return Err(TwinError::config("invalid kernel, initrd or rootfs path"));
                }
                let ok = base_boot_args.len() <= 1024
                    && base_boot_args.bytes().all(|b| (0x20..0x7f).contains(&b))
                    && !base_boot_args.split(' ').any(|a| a.starts_with("ip="));
                if !ok {
                    return Err(TwinError::config(
                        "base_boot_args must be printable ASCII without ip=",
                    ));
                }
                if *network_setup == NetworkSetup::KernelArgument {
                    if network.twin_address.is_none() {
                        return Err(TwinError::config(
                            "network_setup: kernel_argument needs network.subnet and \
                             network.twin_address",
                        ));
                    }
                    if network.dns_servers.iter().any(IpAddr::is_ipv6) {
                        return Err(TwinError::config("kernel ip= supports IPv4 resolvers only"));
                    }
                }
                if private_jail_file {
                    return Err(TwinError::config(
                        "private_copy jail files are for the disks a snapshot refers to; a \
                         cold boot takes rootfs: private_copy",
                    ));
                }
                *rootfs == DiskMode::PrivateCopy
            }
        };
        if private_disk && self.scratch_drive_id.is_some() {
            return Err(TwinError::config(
                "a private copy is the guest's writable disk and takes limits.disk_mib: no \
                 scratch_drive_id with it",
            ));
        }
        Ok(())
    }
}

/// Whether the kernel arguments choose the root file system themselves.
#[cfg(any(target_os = "linux", test))]
fn names_root(base_boot_args: &str) -> bool {
    base_boot_args
        .split(' ')
        .take_while(|a| *a != "--")
        .any(|a| a.starts_with("root="))
}

/// The kernel command line: the kind's arguments with `ip=` among the kernel's own (before a
/// `--`, after which everything goes to init).
#[cfg(any(target_os = "linux", test))]
fn kernel_command_line(base_boot_args: &str, ip: Option<&str>) -> String {
    let line = match (ip, base_boot_args.split_once(" -- ")) {
        (None, _) => base_boot_args.to_owned(),
        (Some(ip), Some((kernel, init))) => format!("{kernel} {ip} -- {init}"),
        (Some(ip), None) => format!("{base_boot_args} {ip}"),
    };
    line.trim().to_owned()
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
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
fn d_disk_reserve() -> u64 {
    2048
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
    /// Unprivileged user the VMM runs as (not 0), unless its slot names another.
    pub uid: u32,
    /// Unprivileged group the VMM runs as (not 0), unless its slot names another.
    pub gid: u32,
    /// cgroup version (1 or 2).
    #[serde(default = "d_cgroup_version")]
    pub cgroup_version: u8,
    /// cgroup mount point, for removing per-twin cgroups.
    #[serde(default = "d_cgroup_root")]
    pub cgroup_root: PathBuf,
    /// Parent cgroup of the per-twin cgroups. The driver takes the cgroups under it for its
    /// own, so it is one per driver instance. Default: a name made from `chroot_base_dir`.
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
        if !usable_id(self.uid) || !usable_id(self.gid) {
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

/// Neither root nor the value that `chown` reads as "leave it".
fn usable_id(id: u32) -> bool {
    id != 0 && id != u32::MAX
}

/// A network namespace made for one twin at a time, with its tap device (owned by the
/// uid and gid of the slot's VMM) and the address the host reaches its guest at. Slots are
/// set up outside the driver: the namespace forwards the services' ports from `address` to
/// the guest and has the guest's traffic leave with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSlot {
    /// The namespace, such as `/run/netns/twin0`.
    pub netns: PathBuf,
    /// Name of the tap device inside the namespace.
    pub tap: String,
    /// The slot's address as the host sees it.
    pub address: Ipv4Addr,
    /// The user of the slot's VMM, jail and disks, in place of the jailer's: with a user per
    /// slot, one compromised VMM can neither signal another nor open its files. No two slots
    /// share a user that one of them names.
    #[serde(default)]
    pub uid: Option<u32>,
    /// The group of the slot's VMM, in place of the jailer's. Slots may share it.
    #[serde(default)]
    pub gid: Option<u32>,
}

/// Configuration of the Firecracker driver (parsed on every platform, used on Linux).
/// Exactly one of `slots` and `tap_devices` is given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerDriverConfig {
    /// Absolute path of the `firecracker` binary.
    #[serde(default = "d_fc_binary")]
    pub firecracker_binary: PathBuf,
    /// Directory holding one sub-directory (API socket) per twin. One driver instance holds
    /// it, and the jailer's `chroot_base_dir`, for as long as it lives.
    pub runtime_dir: PathBuf,
    /// Pre-provisioned tap devices on one isolated twin bridge, one per concurrent twin.
    /// Twins on one bridge must differ in address, so this serves one twin per address.
    #[serde(default)]
    pub tap_devices: Vec<String>,
    /// Network slots, one per concurrent twin: every twin may have the same address inside.
    /// Needs the jailer, which enters the namespace.
    #[serde(default)]
    pub slots: Vec<NetworkSlot>,
    /// Start Firecracker with `--enable-pci`: virtio devices on a PCI bus, as in an ordinary
    /// cloud VM, and a faster boot than over MMIO.
    #[serde(default)]
    pub enable_pci: bool,
    /// Free space left on the file system of the per-twin disks, in MiB. A twin is refused
    /// when its disk and what the disks of the other live twins may still take do not fit
    /// above it.
    #[serde(default = "d_disk_reserve")]
    pub disk_reserve_mib: u64,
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

/// Longest path a Unix socket address holds.
const MAX_SOCKET_PATH: usize = 107;

/// A twin identifier's length, for the socket paths made from one.
const TWIN_ID_LEN: usize = 19;

impl FirecrackerDriverConfig {
    /// Validates paths, device names and slots.
    pub fn validate(&self) -> Result<(), TwinError> {
        if !path_ok(&self.firecracker_binary) || !path_ok(&self.runtime_dir) {
            return Err(TwinError::config(
                "firecracker paths must be safe absolute paths",
            ));
        }
        if self.tap_devices.is_empty() == self.slots.is_empty() {
            return Err(TwinError::config(
                "exactly one of slots and tap_devices is needed",
            ));
        }
        if self.tap_devices.iter().any(|t| !is_label(t, 15)) {
            return Err(TwinError::config(
                "tap_devices: names of up to 15 characters",
            ));
        }
        self.validate_slots()?;
        if self.api_timeout_ms == 0 || self.health_hold_ms == 0 {
            return Err(TwinError::config("timeouts must be positive"));
        }
        let exec = self
            .firecracker_binary
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        // The socket of a twin is `<dir>/<id>/api.sock`, or inside its jail.
        let mut socket = self.runtime_dir.as_os_str().len() + TWIN_ID_LEN + "//api.sock".len();
        if let Some(j) = &self.jailer {
            j.validate()?;
            if !exec.contains("firecracker") {
                return Err(TwinError::config(
                    "with the jailer, the firecracker binary's file name must contain \"firecracker\"",
                ));
            }
            socket = j.chroot_base_dir.as_os_str().len()
                + exec.len()
                + TWIN_ID_LEN
                + "///root/run/firecracker.socket".len();
        }
        if socket > MAX_SOCKET_PATH {
            return Err(TwinError::config(format!(
                "the API socket's path would take {socket} bytes of {MAX_SOCKET_PATH}: shorten \
                 the runtime_dir or the jailer's chroot_base_dir"
            )));
        }
        Ok(())
    }

    fn validate_slots(&self) -> Result<(), TwinError> {
        if self.slots.is_empty() {
            return Ok(());
        }
        let jailer = match &self.jailer {
            None => {
                return Err(TwinError::config(
                    "slots need the jailer, which enters the namespace",
                ));
            }
            Some(j) if j.netns.is_some() => {
                return Err(TwinError::config(
                    "jailer.netns and slots exclude each other: each slot names its namespace",
                ));
            }
            Some(j) => j,
        };
        if self.slots.len() > 1024 {
            return Err(TwinError::config("at most 1024 slots"));
        }
        for (i, s) in self.slots.iter().enumerate() {
            let a = s.address;
            if !path_ok(&s.netns)
                || !is_label(&s.tap, 15)
                || a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_broadcast()
                || s.uid.is_some_and(|id| !usable_id(id))
                || s.gid.is_some_and(|id| !usable_id(id))
            {
                return Err(TwinError::config(format!("invalid slot {i}")));
            }
            if self.slots.iter().take(i).any(|o| {
                (o.uid.is_some() || s.uid.is_some())
                    && o.uid.unwrap_or(jailer.uid) == s.uid.unwrap_or(jailer.uid)
            }) {
                return Err(TwinError::config(format!(
                    "slot {i}: its uid is another slot's"
                )));
            }
            if self
                .slots
                .iter()
                .take(i)
                .any(|o| o.netns == s.netns || o.address == a)
            {
                return Err(TwinError::config(format!(
                    "slot {i}: its namespace or address is another slot's"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::FirecrackerDriver;

#[cfg(target_os = "linux")]
mod linux;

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
                initrd_path: None,
                rootfs_path: "/srv/rootfs.ext4".into(),
                rootfs: DiskMode::ReadOnly,
                network_setup: NetworkSetup::KernelArgument,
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

    /// The driver configuration and kind of a slotted Debian twin, as operators write them.
    const DRIVER_YAML: &str = "
firecracker_binary: /usr/local/bin/firecracker
runtime_dir: /run/rsh-twin
enable_pci: true
slots:
  - { netns: /run/netns/rshtw0, tap: tap0, address: 10.99.0.2 }
  - { netns: /run/netns/rshtw1, tap: tap0, address: 10.99.1.2 }
jailer: { chroot_base_dir: /srv/rsh-jail, uid: 65010, gid: 65010 }
";
    const SOURCE_YAML: &str = "
source:
  from: boot
  kernel_path: /var/lib/rsh-twin/debian/vmlinuz
  initrd_path: /var/lib/rsh-twin/debian/initrd.img
  rootfs_path: /var/lib/rsh-twin/debian/disk.img
  rootfs: private_copy
  network_setup: guest
  base_boot_args: \"root=/dev/vda1 ro console=tty0 console=ttyS0,115200\"
";

    fn driver_config() -> FirecrackerDriverConfig {
        serde_yaml_ng::from_str(DRIVER_YAML).expect("driver")
    }

    #[test]
    fn a_slotted_driver_and_a_self_configured_kind_are_read() {
        let c = driver_config();
        c.validate().expect("valid");
        assert!(c.enable_pci);
        assert!(c.tap_devices.is_empty());
        assert_eq!(c.disk_reserve_mib, 2048);
        assert_eq!(c.slots[1].address, Ipv4Addr::new(10, 99, 1, 2));
        let spec: FirecrackerSpec = serde_yaml_ng::from_str(SOURCE_YAML).expect("kind");
        // The image configures itself: the kind needs no network.
        spec.validate(&NetworkAttachment::default()).expect("valid");
        let FirecrackerSource::Boot {
            rootfs,
            network_setup,
            initrd_path,
            ..
        } = &spec.source
        else {
            panic!("a boot source");
        };
        assert_eq!(*rootfs, DiskMode::PrivateCopy);
        assert_eq!(*network_setup, NetworkSetup::Guest);
        assert!(initrd_path.is_some());
        // Left out, the image is shared and read-only and the driver writes `ip=`.
        let plain: FirecrackerSpec = serde_yaml_ng::from_str(
            "source: { from: boot, kernel_path: /k, rootfs_path: /r, base_boot_args: '' }",
        )
        .expect("kind");
        let FirecrackerSource::Boot {
            rootfs,
            network_setup,
            initrd_path,
            ..
        } = &plain.source
        else {
            panic!("a boot source");
        };
        assert_eq!(
            (*rootfs, *network_setup, initrd_path),
            (DiskMode::ReadOnly, NetworkSetup::KernelArgument, &None)
        );
        assert!(plain.validate(&NetworkAttachment::default()).is_err());
    }

    #[test]
    fn slots_and_taps_exclude_each_other_and_slots_need_the_jailer() {
        let refused = |change: &dyn Fn(&mut FirecrackerDriverConfig), why: &str| {
            let mut c = driver_config();
            change(&mut c);
            let e = c.validate().expect_err(why).to_string();
            assert!(e.contains(why), "{why}: {e}");
        };
        refused(&|c| c.slots.clear(), "exactly one");
        refused(&|c| c.tap_devices = vec!["tap0".into()], "exactly one");
        refused(&|c| c.jailer = None, "need the jailer");
        refused(
            &|c| {
                if let Some(j) = &mut c.jailer {
                    j.netns = Some("/run/netns/other".into());
                }
            },
            "exclude each other",
        );
        refused(&|c| c.slots[1].netns = c.slots[0].netns.clone(), "slot 1");
        refused(&|c| c.slots[1].address = c.slots[0].address, "slot 1");
        refused(&|c| c.slots[0].address = Ipv4Addr::UNSPECIFIED, "slot 0");
        refused(&|c| c.slots[0].tap = "a".repeat(16), "slot 0");
        refused(&|c| c.slots[0].netns = "relative".into(), "slot 0");
        refused(
            &|c| {
                if let Some(j) = &mut c.jailer {
                    j.chroot_base_dir = format!("/{}", "d".repeat(80)).into();
                }
            },
            "socket",
        );
    }

    #[test]
    fn a_user_a_slot_names_is_that_slots_alone() {
        let with = |first: Option<u32>, second: Option<u32>| {
            let mut c = driver_config();
            c.slots[0].uid = first;
            c.slots[1].uid = second;
            c.validate().map_err(|e| e.to_string())
        };
        let jailer = driver_config().jailer.expect("jailer").uid;
        // Unnamed slots share the jailer's user; named ones differ from every other.
        with(None, None).expect("both the jailer's");
        with(Some(70000), Some(70001)).expect("one each");
        with(Some(70000), None).expect("one named");
        for (first, second) in [
            (Some(70000), Some(70000)),
            (Some(jailer), None),
            (None, Some(jailer)),
        ] {
            let e = with(first, second).expect_err("shared");
            assert!(e.contains("slot 1: its uid"), "{first:?} {second:?}: {e}");
        }
        for id in [0, u32::MAX] {
            assert!(with(Some(id), None).is_err(), "uid {id}");
            let mut c = driver_config();
            c.slots[0].gid = Some(id);
            assert!(c.validate().is_err(), "gid {id}");
        }
        // The group may be everyone's: it owns the images.
        let mut c = driver_config();
        for s in &mut c.slots {
            s.gid = Some(70000);
        }
        c.validate().expect("one group");
        let slot: NetworkSlot = serde_yaml_ng::from_str(
            "{ netns: /run/netns/rshtw3, tap: tap0, address: 10.99.3.2, uid: 65013 }",
        )
        .expect("as twin-net.sh prints it");
        assert_eq!((slot.uid, slot.gid), (Some(65013), None));
    }

    #[test]
    fn writable_disks_and_jail_names_are_restricted() {
        let n = NetworkAttachment::default();
        let kind = |yaml: &str| serde_yaml_ng::from_str::<FirecrackerSpec>(yaml).expect("yaml");
        let boot = "source: { from: boot, kernel_path: /k, rootfs_path: /r, network_setup: guest, \
                    rootfs: private_copy, base_boot_args: '' }";
        kind(boot).validate(&n).expect("private root");
        let both = format!("{boot}\nscratch_drive_id: scratch");
        let e = kind(&both).validate(&n).expect_err("two writable disks");
        assert!(e.to_string().contains("scratch"), "{e}");
        for (jail_files, ok) in [
            ("[{ host_path: /a, jail_name: extra }]", true),
            ("[{ host_path: /a, jail_name: rootfs }]", false),
            ("[{ host_path: /a, jail_name: dev }]", false),
            (
                "[{ host_path: /a, jail_name: x }, { host_path: /b, jail_name: x }]",
                false,
            ),
            (
                "[{ host_path: /a, jail_name: extra, mode: private_copy }]",
                false,
            ),
        ] {
            let spec = kind(&format!("{boot}\njail_files: {jail_files}"));
            assert_eq!(spec.validate(&n).is_ok(), ok, "{jail_files}");
        }
        // A snapshot's disk: a private copy under the name the snapshot knows it by.
        let snapshot = "source: { from: snapshot, snapshot_path: /s, mem_path: /m, \
                        baked_network: {} }\n\
                        jail_files: [{ host_path: /a, jail_name: rootfs, mode: private_copy }]";
        kind(snapshot).validate(&n).expect("snapshot disk");
        assert!(
            kind(&format!("{snapshot}\nscratch_drive_id: scratch"))
                .validate(&n)
                .is_err()
        );
    }

    #[test]
    fn the_kernel_command_line_and_the_root_device() {
        assert!(names_root("console=ttyS0 root=/dev/vda1 ro"));
        assert!(!names_root("console=ttyS0 rootfstype=ext4"));
        assert!(!names_root("console=ttyS0 -- root=/x"));
        assert_eq!(kernel_command_line("a b ", None), "a b");
        assert_eq!(kernel_command_line("a", Some("ip=1")), "a ip=1");
        assert_eq!(kernel_command_line("a -- b", Some("ip=1")), "a ip=1 -- b");
        assert_eq!(kernel_command_line("", Some("ip=1")), "ip=1");
    }

    #[test]
    fn the_jail_lets_the_vmm_write_the_whole_disk() {
        let j: JailerConfig =
            serde_yaml_ng::from_str("{ uid: 65010, gid: 65010 }").expect("jailer");
        let limits = crate::spec::ResourceLimits {
            cpu_millis: 2000,
            memory_mib: 1024,
            disk_mib: 8192,
            bandwidth_kbit: 1000,
            max_pids: 64,
        };
        let args = j.args(
            "twn0123456789abcdef",
            "/usr/bin/firecracker".as_ref(),
            &limits,
        );
        let fsize: u64 = args
            .iter()
            .filter_map(|a| a.to_str())
            .find_map(|a| a.strip_prefix("fsize="))
            .and_then(|v| v.parse().ok())
            .expect("fsize");
        assert!(fsize >= 8192 * 1024 * 1024);
        for cgroup in [
            "cpu.max=200000 100000",
            "memory.max=1140850688",
            "pids.max=64",
        ] {
            assert!(args.iter().any(|a| a == cgroup), "{cgroup}: {args:?}");
        }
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
