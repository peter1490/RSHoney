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
}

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

    struct FcTwin {
        process: Box<dyn VmmProcess>,
        api: FirecrackerApi,
        dir: PathBuf,
        tap: String,
        snapshot: bool,
        endpoints: Vec<ServiceEndpoint>,
    }

    /// One `firecracker` process per twin.
    pub struct FirecrackerDriver {
        config: FirecrackerDriverConfig,
        launcher: SharedLauncher,
        free_taps: parking_lot::Mutex<BTreeSet<String>>,
        twins: AsyncMutex<HashMap<TwinId, FcTwin>>,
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
                twins: AsyncMutex::new(HashMap::new()),
            })
        }

        fn timeout(&self) -> Duration {
            Duration::from_millis(self.config.api_timeout_ms)
        }

        async fn configure(
            &self,
            api: &FirecrackerApi,
            spec: &TwinSpec,
            fc: &FirecrackerSpec,
            tap: &str,
        ) -> Result<bool, TwinError> {
            let bw = RateLimiter::bandwidth(spec.limits.bandwidth_bytes_per_sec());
            match &fc.source {
                FirecrackerSource::Snapshot {
                    snapshot_path,
                    mem_path,
                    ..
                } => {
                    api.load_snapshot(&SnapshotLoad {
                        snapshot_path: snapshot_path.to_string_lossy().into_owned(),
                        mem_backend: MemBackend {
                            backend_type: "File".into(),
                            backend_path: mem_path.to_string_lossy().into_owned(),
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
                FirecrackerSource::Boot {
                    kernel_path,
                    rootfs_path,
                    base_boot_args,
                } => {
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
                        kernel_image_path: kernel_path.to_string_lossy().into_owned(),
                        boot_args: format!("{base_boot_args} {ip}").trim().to_owned(),
                    })
                    .await?;
                    api.put_drive(&Drive {
                        drive_id: "rootfs".into(),
                        path_on_host: rootfs_path.to_string_lossy().into_owned(),
                        is_root_device: true,
                        is_read_only: true,
                        rate_limiter: None,
                    })
                    .await?;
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

        async fn release(&self, twin: FcTwin) -> Result<(), TwinError> {
            let FcTwin {
                mut process,
                dir,
                tap,
                ..
            } = twin;
            process.kill().await;
            let running = process.is_running();
            self.free_taps.lock().insert(tap);
            remove_runtime_dir(&self.config.runtime_dir, &dir)?;
            if running {
                return Err(TwinError::driver(
                    DRIVER,
                    "destroy",
                    "process still running",
                ));
            }
            Ok(())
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
                    // vCPU count, not a fractional quota (that needs the jailer's cgroups).
                    cpu: false,
                    memory: true,
                    // Root filesystem attached read-only.
                    disk: true,
                    bandwidth: true,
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
                let BackendSpec::Firecracker(fc) = &spec.backend else {
                    return Err(TwinError::Unsupported {
                        driver: DRIVER,
                        what: format!("{} descriptors", spec.backend.driver_name()),
                    });
                };
                spec.validate()?;
                let tap = {
                    let mut free = self.free_taps.lock();
                    let tap = free.iter().next().cloned().ok_or_else(|| {
                        TwinError::driver(DRIVER, "prepare", "no free tap device")
                    })?;
                    free.remove(&tap);
                    tap
                };
                let dir = self.config.runtime_dir.join(id.as_str());
                let socket = dir.join("api.sock");
                let launched = async {
                    std::fs::create_dir_all(&dir)?;
                    let args: Vec<OsString> = vec![
                        "--api-sock".into(),
                        socket.clone().into_os_string(),
                        "--id".into(),
                        id.as_str().into(),
                    ];
                    let process = self
                        .launcher
                        .launch(&self.config.firecracker_binary, &args)?;
                    Ok::<_, std::io::Error>(process)
                }
                .await;
                let process = match launched {
                    Ok(p) => p,
                    Err(e) => {
                        self.free_taps.lock().insert(tap);
                        let _ = remove_runtime_dir(&self.config.runtime_dir, &dir);
                        return Err(TwinError::driver(DRIVER, "launch", e.to_string()));
                    }
                };
                let connector = Arc::new(UnixSocketConnector::new(&socket));
                let api = FirecrackerApi::new(connector.clone(), self.timeout());
                let mut twin = FcTwin {
                    process,
                    api: api.clone(),
                    dir,
                    tap: tap.clone(),
                    snapshot: false,
                    endpoints: Vec::new(),
                };
                let configured = async {
                    wait_for_control(connector.as_ref(), self.timeout())
                        .await
                        .map_err(|e| TwinError::driver(DRIVER, "prepare", e))?;
                    self.configure(&api, spec, fc, &tap).await
                }
                .await;
                match configured {
                    Ok(snapshot) => {
                        twin.snapshot = snapshot;
                        let ip = spec.network.twin_address.ok_or_else(|| {
                            TwinError::config("firecracker twins need twin_address")
                        })?;
                        twin.endpoints = spec
                            .services
                            .iter()
                            .map(|s| ServiceEndpoint {
                                name: s.name.clone(),
                                addr: SocketAddr::new(ip.into(), s.port),
                            })
                            .collect();
                        self.twins.lock().await.insert(id.clone(), twin);
                        Ok(())
                    }
                    Err(e) => {
                        let _ = self.release(twin).await;
                        Err(e)
                    }
                }
            })
        }

        fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twins = self.twins.lock().await;
                let t = twins
                    .get(id)
                    .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))?;
                if t.snapshot {
                    t.api.resume().await?;
                } else {
                    t.api.start_instance().await?;
                }
                Ok(())
            })
        }

        fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
            Box::pin(async move {
                let (api, endpoints, running) = {
                    let mut twins = self.twins.lock().await;
                    let t = twins
                        .get_mut(id)
                        .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))?;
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
                let twins = self.twins.lock().await;
                twins
                    .get(id)
                    .map(|t| t.endpoints.clone())
                    .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))
            })
        }

        fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let api = {
                    let twins = self.twins.lock().await;
                    twins
                        .get(id)
                        .map(|t| t.api.clone())
                        .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))?
                };
                api.pause().await.map_err(Into::into)
            })
        }

        fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let api = {
                    let twins = self.twins.lock().await;
                    twins
                        .get(id)
                        .map(|t| t.api.clone())
                        .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))?
                };
                api.resume().await.map_err(Into::into)
            })
        }

        fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            Box::pin(async move {
                let twin = self.twins.lock().await.remove(id);
                match twin {
                    Some(t) => self.release(t).await,
                    None => {
                        let dir = self.config.runtime_dir.join(id.as_str());
                        remove_runtime_dir(&self.config.runtime_dir, &dir)?;
                        Ok(())
                    }
                }
            })
        }

        fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
            Box::pin(async move {
                let all: Vec<FcTwin> = self.twins.lock().await.drain().map(|(_, t)| t).collect();
                let n = all.len();
                let mut failed = 0usize;
                for t in all {
                    if self.release(t).await.is_err() {
                        failed += 1;
                    }
                }
                if failed > 0 {
                    return Err(TwinError::driver(
                        DRIVER,
                        "sweep",
                        format!("{failed} twin(s) not released"),
                    ));
                }
                Ok(n)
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
