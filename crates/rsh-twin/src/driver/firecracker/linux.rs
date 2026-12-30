//! The Linux-only driver.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions, Permissions};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, fchown, lchown};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rsh_base::BoxFuture;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use super::*;
use crate::driver::disk::{self, Copied, Ledger};
use crate::driver::vmm::{
    ControlConnector, ProcessLauncher, SharedLauncher, UnixSocketConnector, VmmProcess, leftovers,
    probe_service, remove_runtime_dir, runtime_dirs, wait_for_control,
};
use crate::driver::{
    DriverCapabilities, EnforcedLimits, ServiceEndpoint, TwinDriver, TwinHealth,
    TwinNetworkIdentity,
};
use crate::id::TwinId;
use crate::spec::{BackendSpec, TwinSpec};

const DRIVER: &str = "firecracker";
const MIB: u64 = 1024 * 1024;

/// What a twin's network interface is attached to.
#[derive(Clone, Debug)]
enum Link {
    Tap(String),
    Slot(NetworkSlot),
}

impl Link {
    fn tap(&self) -> &str {
        match self {
            Self::Tap(t) => t,
            Self::Slot(s) => &s.tap,
        }
    }
}

/// Which links are free, and the addresses held by the twins on tap devices.
#[derive(Debug, Default)]
struct Reserved {
    free: BTreeSet<usize>,
    addresses: HashMap<usize, Ipv4Addr>,
}

/// A twin on record. It stays on record, its link reserved, until its process is confirmed
/// gone and its files are removed: a failed or cancelled attempt to destroy it can be
/// repeated, and can never be mistaken for a success.
struct FcTwin {
    process: Option<Box<dyn VmmProcess>>,
    api: FirecrackerApi,
    /// Taken when the link goes back to the free set.
    link: Option<usize>,
    snapshot: bool,
    endpoints: Vec<ServiceEndpoint>,
}

#[derive(Clone)]
struct Record {
    state: Arc<AsyncMutex<FcTwin>>,
    /// Set by `destroy`: files still being made are abandoned.
    doomed: Arc<AtomicBool>,
    identity: Option<TwinNetworkIdentity>,
}

/// Paths as the VMM sees them (inside the jail, or host paths without the jailer).
#[derive(Debug, Default)]
struct VmPaths {
    kernel: String,
    initrd: Option<String>,
    rootfs: String,
    snapshot: String,
    mem: String,
    scratch: Option<String>,
    /// The host paths of the disks in the jail that the VMM writes: all it keeps there.
    disks: Vec<PathBuf>,
}

/// The jail of one twin, as its files are made.
struct Jail {
    root: PathBuf,
    uid: u32,
    gid: u32,
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn failed(op: &'static str, what: impl std::fmt::Display) -> TwinError {
    TwinError::driver(DRIVER, op, what.to_string())
}

/// The files of one twin, made off the async runtime.
struct Stage {
    id: TwinId,
    spec: FirecrackerSpec,
    disk_mib: u32,
    /// The runtime directory.
    dir: PathBuf,
    jail: Option<Jail>,
    /// Bytes to keep free on the disks' file system.
    reserve: u64,
    ledger: Arc<Ledger>,
    /// Files are still made for a driver that was dropped: no other takes its place meanwhile.
    _held: Arc<Vec<File>>,
}

impl Stage {
    fn io(path: &Path) -> impl FnOnce(std::io::Error) -> TwinError + '_ {
        move |e| failed("prepare", format!("{}: {e}", path.display()))
    }

    /// A copy of the image `src` at `dst`; the space it may take is claimed first. A disk
    /// the guest writes may grow to the image's length, any other file holds what the
    /// source holds.
    fn copy(
        &self,
        src: &Path,
        dst: &Path,
        owner: Option<(u32, u32)>,
        guest_writes: bool,
        doomed: &AtomicBool,
    ) -> Result<(), TwinError> {
        let (file, meta) = disk::open_image(src).map_err(Self::io(src))?;
        let size = if guest_writes {
            meta.len()
        } else {
            meta.blocks().saturating_mul(512).min(meta.len())
        };
        self.ledger
            .claim(&self.id, dst, size, guest_writes, self.reserve)
            .map_err(|e| failed("prepare", e))?;
        let how = disk::private_copy(&file, dst, owner, doomed).map_err(Self::io(dst))?;
        if how == Copied::Sparse {
            self.ledger.own_blocks(&self.id, dst);
        }
        Ok(())
    }

    /// A file the VMM only reads: the host path, or its name in the jail. It is linked
    /// there when the jail's user can read it and can neither write it nor, as its owner,
    /// come to; otherwise the jail gets a copy, so that nothing inside can ever change the
    /// original.
    fn fixed(&self, src: &Path, name: &str, doomed: &AtomicBool) -> Result<String, TwinError> {
        let Some(jail) = &self.jail else {
            return Ok(path_str(src));
        };
        // A link to a symbolic link would dangle inside the jail.
        let src = src.canonicalize().map_err(Self::io(src))?;
        let meta = std::fs::metadata(&src).map_err(Self::io(&src))?;
        let mode = meta.mode();
        let granted = |owner: u32, group: u32, other: u32| {
            mode & other != 0
                || (meta.uid() == jail.uid && mode & owner != 0)
                || (meta.gid() == jail.gid && mode & group != 0)
        };
        let dst = jail.root.join(name);
        let link_safe =
            meta.uid() != jail.uid && granted(0o400, 0o040, 0o004) && !granted(0o200, 0o020, 0o002);
        if !(link_safe && std::fs::hard_link(&src, &dst).is_ok()) {
            self.copy(&src, &dst, Some((jail.uid, jail.gid)), false, doomed)?;
        }
        Ok(format!("/{name}"))
    }

    /// A disk the guest writes: a private copy, in the jail or the runtime directory.
    /// `total` counts the twin's writable disks against `limits.disk_mib`.
    fn writable(
        &self,
        src: &Path,
        name: &str,
        total: &mut u64,
        doomed: &AtomicBool,
    ) -> Result<String, TwinError> {
        let size = std::fs::metadata(src).map_err(Self::io(src))?.len();
        *total = total.saturating_add(size);
        if *total > u64::from(self.disk_mib).saturating_mul(MIB) {
            return Err(TwinError::config(format!(
                "disk {} makes {} MiB of writable disk, over limits.disk_mib = {}",
                src.display(),
                total.div_ceil(MIB),
                self.disk_mib
            )));
        }
        match &self.jail {
            None => {
                let dst = self.dir.join(name);
                self.copy(src, &dst, None, true, doomed)?;
                Ok(path_str(&dst))
            }
            Some(jail) => {
                let dst = jail.root.join(name);
                self.copy(src, &dst, Some((jail.uid, jail.gid)), true, doomed)?;
                Ok(format!("/{name}"))
            }
        }
    }

    fn disk_in_jail(&self, name: &str, disks: &mut Vec<PathBuf>) {
        if let Some(jail) = &self.jail {
            disks.push(jail.root.join(name));
        }
    }

    /// An empty sparse disk of `limits.disk_mib`.
    fn scratch(&self) -> Result<String, TwinError> {
        let path = match &self.jail {
            None => self.dir.join("scratch.img"),
            Some(jail) => jail.root.join("scratch.img"),
        };
        let size = u64::from(self.disk_mib).saturating_mul(MIB);
        self.ledger
            .claim(&self.id, &path, size, false, self.reserve)
            .map_err(|e| failed("prepare", e))?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(Self::io(&path))?;
        file.set_len(size).map_err(Self::io(&path))?;
        Ok(match &self.jail {
            None => path_str(&path),
            Some(jail) => {
                fchown(&file, Some(jail.uid), Some(jail.gid)).map_err(Self::io(&path))?;
                "/scratch.img".to_owned()
            }
        })
    }

    /// Lays out the runtime directory and the jail, and returns the paths the VMM will use.
    fn run(&self, doomed: &AtomicBool) -> Result<VmPaths, TwinError> {
        std::fs::create_dir_all(&self.dir).map_err(Self::io(&self.dir))?;
        match &self.jail {
            None if !self.spec.jail_files.is_empty() => {
                return Err(TwinError::config("jail_files need the jailer"));
            }
            None => {}
            Some(jail) => {
                let run = jail.root.join("run");
                std::fs::create_dir_all(&run).map_err(Self::io(&run))?;
                chown(&run, Some(jail.uid), Some(jail.gid)).map_err(Self::io(&run))?;
            }
        }
        let mut paths = VmPaths::default();
        let mut writable = 0u64;
        match &self.spec.source {
            FirecrackerSource::Boot {
                kernel_path,
                initrd_path,
                rootfs_path,
                rootfs,
                ..
            } => {
                paths.kernel = self.fixed(kernel_path, "kernel", doomed)?;
                if let Some(initrd) = initrd_path {
                    paths.initrd = Some(self.fixed(initrd, "initrd", doomed)?);
                }
                paths.rootfs = match rootfs {
                    DiskMode::ReadOnly => self.fixed(rootfs_path, "rootfs", doomed)?,
                    DiskMode::PrivateCopy => {
                        self.disk_in_jail("rootfs", &mut paths.disks);
                        self.writable(rootfs_path, "rootfs", &mut writable, doomed)?
                    }
                };
            }
            FirecrackerSource::Snapshot {
                snapshot_path,
                mem_path,
                ..
            } => {
                if self.jail.is_none() && self.spec.scratch_drive_id.is_some() {
                    return Err(TwinError::config(
                        "a scratch drive with a snapshot source needs the jailer",
                    ));
                }
                paths.snapshot = self.fixed(snapshot_path, "snapshot", doomed)?;
                paths.mem = self.fixed(mem_path, "mem", doomed)?;
            }
        }
        for f in &self.spec.jail_files {
            match f.mode {
                DiskMode::ReadOnly => self.fixed(&f.host_path, &f.jail_name, doomed)?,
                DiskMode::PrivateCopy => {
                    self.disk_in_jail(&f.jail_name, &mut paths.disks);
                    self.writable(&f.host_path, &f.jail_name, &mut writable, doomed)?
                }
            };
        }
        if self.spec.scratch_drive_id.is_some() {
            self.disk_in_jail("scratch.img", &mut paths.disks);
            paths.scratch = Some(self.scratch()?);
        }
        Ok(paths)
    }
}

/// A locally administered unicast address for a guest whose kind names none: its own per
/// twin, and telling nothing.
fn local_mac(id: &TwinId) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    id.as_str().hash(&mut h);
    let [_, _, _, a, b, c, d, e] = h.finish().to_be_bytes();
    format!("02:{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}")
}

const LOCK_FILE: &str = ".lock";

/// Locks the runtime directory and the chroot base for the life of one driver: a second
/// instance would take the first one's twins for leftovers, and remove them while they run.
fn hold_directories(config: &FirecrackerDriverConfig) -> Result<Vec<File>, TwinError> {
    let mut held = Vec::new();
    let mut seen = Vec::new();
    let base = config.jailer.as_ref().map(|j| &j.chroot_base_dir);
    for dir in std::iter::once(&config.runtime_dir).chain(base) {
        let fail = |e: std::io::Error| TwinError::config(format!("{}: {e}", dir.display()));
        std::fs::create_dir_all(dir).map_err(fail)?;
        let meta = std::fs::metadata(dir).map_err(fail)?;
        // The two may be one directory, which is locked once.
        if seen.contains(&(meta.dev(), meta.ino())) {
            continue;
        }
        seen.push((meta.dev(), meta.ino()));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))
            .map_err(fail)?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(
            |e| {
                if e == rustix::io::Errno::WOULDBLOCK {
                    TwinError::config(format!(
                        "{} is held by another Firecracker driver: each instance needs its own \
                         runtime_dir and jailer chroot_base_dir",
                        dir.display()
                    ))
                } else {
                    fail(e.into())
                }
            },
        )?;
        held.push(file);
    }
    Ok(held)
}

/// The parent cgroup of an instance that names none: one per chroot base, so that the sweep
/// finds its own cgroups and no other instance's. FNV-1a, the same from one build to the next.
fn parent_cgroup_of(chroot_base: &Path) -> String {
    let hash = chroot_base
        .as_os_str()
        .as_bytes()
        .iter()
        .fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    format!("fc-{hash:016x}")
}

/// The user and group of a twin's VMM, jail and disks.
fn user_of(jailer: &JailerConfig, link: &Link) -> (u32, u32) {
    match link {
        Link::Slot(s) => (s.uid.unwrap_or(jailer.uid), s.gid.unwrap_or(jailer.gid)),
        Link::Tap(_) => (jailer.uid, jailer.gid),
    }
}

/// Takes from the jail's user all of its jail but the twin's `disks`. The jailer gives it the
/// jail's root, where a compromised VMM could make any number of files, none of them counted
/// by the ledger. Run once the VMM is configured, before the guest runs.
fn close_jail(dir: &Path, gid: u32, disks: &[PathBuf]) -> std::io::Result<()> {
    // Root's, where the jailer can be used at all.
    let owner = rustix::process::geteuid().as_raw();
    let group = rustix::process::getegid().as_raw();
    lchown(dir, Some(owner), Some(group))?;
    std::fs::set_permissions(dir, Permissions::from_mode(0o755))?;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            close_jail(&path, gid, disks)?;
        } else if meta.is_file() && meta.nlink() == 1 && !disks.contains(&path) {
            // A file with another name is an original, linked here because the jail's user
            // cannot write it: it is left as it is.
            lchown(&path, Some(owner), Some(gid))?;
            let mode = (meta.mode() & 0o777 | 0o040) & !0o022;
            std::fs::set_permissions(&path, Permissions::from_mode(mode))?;
        }
        // Device nodes and the API socket stay the jail user's: Firecracker opens /dev/kvm
        // only when the guest starts, and none of them holds data.
    }
    Ok(())
}

/// Removes a cgroup, waiting a moment for a process that is still on its way out of it.
async fn remove_cgroup(dir: &Path) -> std::io::Result<()> {
    let mut tries = 0u32;
    loop {
        match std::fs::remove_dir(dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy && tries < 200 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// One `firecracker` process per twin.
pub struct FirecrackerDriver {
    config: FirecrackerDriverConfig,
    launcher: SharedLauncher,
    links: Vec<Link>,
    reserved: parking_lot::Mutex<Reserved>,
    ledger: Arc<Ledger>,
    /// Never locked across an `await`.
    twins: parking_lot::Mutex<HashMap<TwinId, Record>>,
    /// The locks on the runtime directory and the chroot base.
    held: Arc<Vec<File>>,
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

    /// A driver with a custom process launcher (tests). Creates the runtime directory and the
    /// chroot base and holds them: a second driver of either is refused.
    pub fn with_launcher(
        mut config: FirecrackerDriverConfig,
        launcher: SharedLauncher,
    ) -> Result<Self, TwinError> {
        config.validate()?;
        let held = hold_directories(&config)?;
        if let Some(j) = &mut config.jailer
            && j.parent_cgroup.is_none()
        {
            let base = j
                .chroot_base_dir
                .canonicalize()
                .map_err(|e| TwinError::config(format!("{}: {e}", j.chroot_base_dir.display())))?;
            j.parent_cgroup = Some(parent_cgroup_of(&base));
        }
        Ok(Self::assemble(config, launcher, held))
    }

    /// A driver to check a configuration against, never to run twins with: its settings are
    /// validated, and no directory is created or held, so that a check works for any user and
    /// beside the driver that is running.
    pub fn for_check(config: FirecrackerDriverConfig) -> Result<Self, TwinError> {
        config.validate()?;
        Ok(Self::assemble(
            config,
            Arc::new(ProcessLauncher),
            Vec::new(),
        ))
    }

    fn assemble(
        config: FirecrackerDriverConfig,
        launcher: SharedLauncher,
        held: Vec<File>,
    ) -> Self {
        let links: Vec<Link> = if config.slots.is_empty() {
            let taps: BTreeSet<&String> = config.tap_devices.iter().collect();
            taps.into_iter().map(|t| Link::Tap(t.clone())).collect()
        } else {
            config.slots.iter().cloned().map(Link::Slot).collect()
        };
        let reserved = Reserved {
            free: (0..links.len()).collect(),
            addresses: HashMap::new(),
        };
        Self {
            config,
            launcher,
            links,
            reserved: parking_lot::Mutex::new(reserved),
            ledger: Arc::new(Ledger::default()),
            twins: parking_lot::Mutex::new(HashMap::new()),
            held: Arc::new(held),
        }
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.api_timeout_ms)
    }

    fn record(&self, id: &TwinId) -> Result<Record, TwinError> {
        self.twins
            .lock()
            .get(id)
            .cloned()
            .ok_or_else(|| TwinError::UnknownTwin(id.to_string()))
    }

    /// The twin's API, without holding the twin while it is used.
    async fn api(&self, id: &TwinId) -> Result<(FirecrackerApi, bool), TwinError> {
        let twin = self.record(id)?.state;
        let t = twin.lock().await;
        Ok((t.api.clone(), t.snapshot))
    }

    /// Takes a link for a twin of `spec`, with the address the twin will be reached at.
    fn reserve(&self, spec: &TwinSpec) -> Result<(usize, Link, Ipv4Addr), TwinError> {
        let mut r = self.reserved.lock();
        let none_free = || {
            failed(
                "prepare",
                if self.config.slots.is_empty() {
                    "no free tap device"
                } else {
                    "no free network slot"
                },
            )
        };
        let i = r.free.iter().next().copied().ok_or_else(none_free)?;
        let link = self.links.get(i).cloned().ok_or_else(none_free)?;
        let address = match &link {
            Link::Slot(s) => s.address,
            Link::Tap(_) => {
                let address = spec.network.twin_address.ok_or_else(|| {
                    TwinError::config(
                        "firecracker twins on tap devices need network.subnet and \
                         network.twin_address",
                    )
                })?;
                // Two twins with one address on one bridge would answer for each other.
                if r.addresses.values().any(|a| *a == address) {
                    return Err(failed(
                        "prepare",
                        format!(
                            "{address} is a live twin's address already: every twin of a kind \
                             has the same address inside, and two on one bridge would let an \
                             intruder reach another's machine. Configure `slots` (a network \
                             namespace per twin) to run several at once"
                        ),
                    ));
                }
                r.addresses.insert(i, address);
                address
            }
        };
        r.free.remove(&i);
        Ok((i, link, address))
    }

    fn unreserve(&self, i: usize) {
        let mut r = self.reserved.lock();
        r.addresses.remove(&i);
        r.free.insert(i);
    }

    fn launch(
        &self,
        id: &TwinId,
        spec: &TwinSpec,
        link: &Link,
        socket: &Path,
    ) -> Result<Box<dyn VmmProcess>, TwinError> {
        let mut args: Vec<OsString>;
        let program;
        match &self.config.jailer {
            None => {
                args = vec![
                    "--api-sock".into(),
                    socket.as_os_str().to_owned(),
                    "--id".into(),
                    id.as_str().into(),
                ];
                program = &self.config.firecracker_binary;
            }
            Some(j) => {
                let mut jailer = j.clone();
                (jailer.uid, jailer.gid) = user_of(j, link);
                if let Link::Slot(s) = link {
                    jailer.netns = Some(s.netns.clone());
                }
                args = jailer.args(id.as_str(), &self.config.firecracker_binary, &spec.limits);
                args.push("--api-sock".into());
                args.push("/run/firecracker.socket".into());
                program = &j.jailer_binary;
            }
        }
        if self.config.enable_pci {
            args.push("--enable-pci".into());
        }
        // Stdin, stdout and stderr are null: what the guest writes to its serial console is
        // dropped by the host, and can neither fill a file nor stop the VMM.
        self.launcher
            .launch(program, &args)
            .map_err(|e| failed("launch", e))
    }

    /// Waits for the API socket of a freshly launched VMM, giving up when it ends.
    async fn wait_ready(
        &self,
        connector: &UnixSocketConnector,
        twin: &AsyncMutex<FcTwin>,
    ) -> Result<(), TwinError> {
        let deadline = tokio::time::Instant::now() + self.timeout();
        loop {
            let io = tokio::time::timeout_at(deadline, connector.connect()).await;
            if matches!(io, Ok(Ok(_))) {
                return Ok(());
            }
            if let Some(p) = twin.lock().await.process.as_mut()
                && !p.is_running()
            {
                return Err(failed(
                    "prepare",
                    "the VMM ended before its API socket was ready: check the namespace, the \
                     jail's paths and the binaries",
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                // Says what the last attempt said.
                return wait_for_control(connector, Duration::ZERO)
                    .await
                    .map_err(|e| failed("prepare", e));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn configure(
        &self,
        api: &FirecrackerApi,
        id: &TwinId,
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
            FirecrackerSource::Boot {
                base_boot_args,
                rootfs,
                network_setup,
                ..
            } => {
                let vcpus = spec.limits.cpu_millis.div_ceil(1000).clamp(1, 32);
                api.put_machine_config(&MachineConfig {
                    vcpu_count: u8::try_from(vcpus).unwrap_or(1),
                    mem_size_mib: spec.limits.memory_mib,
                    smt: false,
                    track_dirty_pages: false,
                })
                .await?;
                let ip = match network_setup {
                    NetworkSetup::Guest => None,
                    NetworkSetup::KernelArgument => {
                        Some(kernel_ip_arg(&spec.network).ok_or_else(|| {
                            TwinError::config("kernel_argument needs subnet and twin_address")
                        })?)
                    }
                };
                api.put_boot_source(&BootSource {
                    kernel_image_path: paths.kernel.clone(),
                    initrd_path: paths.initrd.clone(),
                    boot_args: kernel_command_line(base_boot_args, ip.as_deref()),
                })
                .await?;
                api.put_drive(&Drive {
                    drive_id: "rootfs".into(),
                    path_on_host: paths.rootfs.clone(),
                    is_root_device: !names_root(base_boot_args),
                    is_read_only: *rootfs == DiskMode::ReadOnly,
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
                    guest_mac: Some(fc.guest_mac.clone().unwrap_or_else(|| local_mac(id))),
                    rx_rate_limiter: Some(bw),
                    tx_rate_limiter: Some(bw),
                })
                .await?;
                Ok(false)
            }
        }
    }

    /// Ends a twin on record.
    async fn release(&self, id: &TwinId, record: Record) -> Result<(), TwinError> {
        record.doomed.store(true, Ordering::SeqCst);
        let twin = record.state.lock_owned().await;
        self.release_held(id, twin).await
    }

    /// Ends a held twin. The record and the link reservation go only once the process is
    /// gone and its files are removed.
    async fn release_held(
        &self,
        id: &TwinId,
        mut t: OwnedMutexGuard<FcTwin>,
    ) -> Result<(), TwinError> {
        if let Some(process) = t.process.as_mut() {
            process.kill().await;
            if process.is_running() {
                return Err(failed("destroy", "process still running"));
            }
        }
        // The twin stays held while its files go, also if this call is dropped meanwhile.
        let remove = self.file_remover(id);
        let (mut t, removed) = tokio::task::spawn_blocking(move || {
            let removed = remove();
            (t, removed)
        })
        .await
        .map_err(|e| failed("destroy", e))?;
        removed?;
        self.remove_cgroups(id).await?;
        self.ledger.release(id);
        if let Some(link) = t.link.take() {
            // Not reached by a second caller, which finds the link already taken.
            self.twins.lock().remove(id);
            self.unreserve(link);
        }
        Ok(())
    }

    /// Removes a twin's runtime directory and jail.
    fn file_remover(&self, id: &TwinId) -> impl FnOnce() -> Result<(), TwinError> + 'static {
        let runtime = self.config.runtime_dir.clone();
        let dir = runtime.join(id.as_str());
        let jail = self
            .config
            .jailer
            .as_ref()
            .map(|j| j.jail_dir(&self.config.firecracker_binary, id.as_str()));
        move || {
            remove_runtime_dir(&runtime, &dir)?;
            if let Some(jail) = jail
                && let Some(parent) = jail.parent()
            {
                remove_runtime_dir(parent, &jail)?;
            }
            Ok(())
        }
    }

    /// Removes a twin's cgroups.
    async fn remove_cgroups(&self, id: &TwinId) -> Result<(), TwinError> {
        let Some(j) = &self.config.jailer else {
            return Ok(());
        };
        for parent in j.cgroup_parent_dir(&self.config.firecracker_binary) {
            remove_cgroup(&parent.join(id.as_str()))
                .await
                .map_err(|e| failed("destroy", format!("cgroup of {id}: {e}")))?;
        }
        Ok(())
    }

    /// Processes of this driver instance (by runtime directory, chroot base or jail), tracked
    /// or left by an earlier run.
    fn processes(&self) -> Vec<leftovers::Leftover> {
        let fc = &self.config.firecracker_binary;
        let runtime = &self.config.runtime_dir;
        let jailer = &self.config.jailer;
        let mut programs: Vec<&OsStr> = Vec::new();
        if let Some(n) = fc.file_name() {
            programs.push(n);
        }
        if let Some(n) = jailer.as_ref().and_then(|j| j.jailer_binary.file_name()) {
            programs.push(n);
        }
        let owned = |pid: i32, twin: &TwinId, args: &[&OsStr]| -> bool {
            let sock = runtime.join(twin.as_str()).join("api.sock");
            let flag = |name: &str, value: &Path| {
                args.windows(2)
                    .any(|w| matches!(w, [k, v] if *k == OsStr::new(name) && Path::new(v) == value))
            };
            if flag("--api-sock", &sock) {
                return true;
            }
            // The jailer before it has become the VMM, and the VMM, whose root is its jail.
            jailer.as_ref().is_some_and(|j| {
                flag("--chroot-base-dir", &j.chroot_base_dir)
                    || leftovers::has_root(pid, &j.jail_dir(fc, twin.as_str()).join("root"))
            })
        };
        let id_of = |v: &str| TwinId::parse(v).ok();
        leftovers::find(&programs, "--id", &id_of, &owned)
    }

    /// Twin directories of this driver instance: runtime directories, jails, cgroups.
    fn directories(&self) -> Result<Vec<(TwinId, PathBuf, PathBuf)>, TwinError> {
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
            for (id, dir) in runtime_dirs(&root).map_err(|e| failed("list", e))? {
                out.push((id, root.clone(), dir));
            }
        }
        Ok(out)
    }

    /// Ends what an earlier run left of one twin that is not on record.
    async fn release_untracked(&self, id: &TwinId) -> Result<(), TwinError> {
        let mut victims = self.processes();
        victims.retain(|v| v.twin == *id);
        leftovers::kill(&victims, Duration::from_secs(10))
            .await
            .map_err(|alive| failed("destroy", format!("processes still alive: {alive:?}")))?;
        let remove = self.file_remover(id);
        tokio::task::spawn_blocking(remove)
            .await
            .map_err(|e| failed("destroy", e))??;
        self.remove_cgroups(id).await
    }

    /// Kills VMM processes and removes runtime directories, jails and cgroups left by an
    /// earlier run of a driver with the same runtime directory or chroot base. Twins on
    /// record are left to [`release`](Self::release).
    async fn sweep_leftovers(&self) -> Result<usize, TwinError> {
        let mut victims = self.processes();
        let directories = self.directories()?;
        // Read after the listing: a twin is on record before it has any object.
        let tracked: BTreeSet<TwinId> = self.twins.lock().keys().cloned().collect();
        victims.retain(|v| !tracked.contains(&v.twin));
        let mut n = leftovers::kill(&victims, Duration::from_secs(10))
            .await
            .map_err(|alive| failed("sweep", format!("processes still alive: {alive:?}")))?;
        let cgroups: Vec<PathBuf> = match &self.config.jailer {
            Some(j) => j.cgroup_parent_dir(&self.config.firecracker_binary),
            None => Vec::new(),
        };
        let (groups, files): (Vec<_>, Vec<_>) = directories
            .into_iter()
            .filter(|(id, _, _)| !tracked.contains(id))
            .partition(|(_, root, _)| cgroups.contains(root));
        n += files.len() + groups.len();
        // Jails and their disks are large: they go off the runtime.
        tokio::task::spawn_blocking(move || {
            files
                .iter()
                .try_for_each(|(_, root, dir)| remove_runtime_dir(root, dir))
        })
        .await
        .map_err(|e| failed("sweep", e))??;
        for (id, _, dir) in groups {
            // A cgroup is removed, never walked.
            remove_cgroup(&dir)
                .await
                .map_err(|e| failed("sweep", format!("cgroup of {id}: {e}")))?;
        }
        Ok(n)
    }
}

impl TwinDriver for FirecrackerDriver {
    fn name(&self) -> &'static str {
        DRIVER
    }

    fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
        // A guest that configures itself has what the kind says its image has.
        let (snapshot, route, dns) = match &spec.backend {
            BackendSpec::Firecracker(fc) => match &fc.source {
                FirecrackerSource::Snapshot { .. } => (true, true, true),
                FirecrackerSource::Boot { network_setup, .. } => match network_setup {
                    NetworkSetup::KernelArgument => (false, true, true),
                    NetworkSetup::Guest => (
                        false,
                        spec.network.gateway.is_some(),
                        !spec.network.dns_servers.is_empty(),
                    ),
                },
            },
            _ => (false, false, false),
        };
        DriverCapabilities {
            pause: true,
            snapshot_restore: snapshot,
            default_route: route,
            dns,
            enforced: EnforcedLimits {
                // A cgroup CPU quota with the jailer; otherwise only the vCPU count.
                cpu: self.config.jailer.is_some(),
                memory: true,
                // Every writable disk has a fixed size within the limit: a private copy or
                // the scratch drive. Anything else is attached read-only.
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
            if self.twins.lock().contains_key(id) {
                return Err(failed("prepare", "a twin of this id is on record"));
            }
            let (index, link, address) = self.reserve(spec)?;
            if let Link::Slot(s) = &link
                && !s.netns.exists()
            {
                self.unreserve(index);
                return Err(failed(
                    "prepare",
                    format!(
                        "the slot's namespace {} does not exist: are the slots set up?",
                        s.netns.display()
                    ),
                ));
            }
            let dir = self.config.runtime_dir.join(id.as_str());
            let jail = self.config.jailer.as_ref().map(|j| {
                let (uid, gid) = user_of(j, &link);
                Jail {
                    root: j
                        .jail_dir(&self.config.firecracker_binary, id.as_str())
                        .join("root"),
                    uid,
                    gid,
                }
            });
            let closing = jail.as_ref().map(|j| (j.root.clone(), j.gid));
            let socket = match &jail {
                Some(jail) => jail.root.join("run").join("firecracker.socket"),
                None => dir.join("api.sock"),
            };
            let connector = UnixSocketConnector::new(&socket);
            let api = FirecrackerApi::new(Arc::new(connector.clone()), self.timeout());
            let identity = match &link {
                Link::Slot(s) => Some(TwinNetworkIdentity {
                    twin_address: Some(IpAddr::V4(s.address)),
                    gateway_address: None,
                    gateway_tag: None,
                    source_addresses: vec![IpAddr::V4(s.address)],
                }),
                Link::Tap(_) => None,
            };
            let state = Arc::new(AsyncMutex::new(FcTwin {
                process: None,
                api: api.clone(),
                link: Some(index),
                snapshot: false,
                endpoints: Vec::new(),
            }));
            let record = Record {
                state: state.clone(),
                doomed: Arc::new(AtomicBool::new(false)),
                identity,
            };
            // Held from before the twin is on record until its process is in it: a
            // `destroy` meanwhile waits, then finds everything there is.
            let held = state.clone().try_lock_owned();
            let Ok(held) = held else {
                self.unreserve(index);
                return Err(failed("prepare", "the new twin is held"));
            };
            {
                let mut twins = self.twins.lock();
                if twins.contains_key(id) {
                    drop(twins);
                    self.unreserve(index);
                    return Err(failed("prepare", "a twin of this id is on record"));
                }
                twins.insert(id.clone(), record.clone());
            }
            let stage = Stage {
                id: id.clone(),
                spec: fc.clone(),
                disk_mib: spec.limits.disk_mib,
                dir,
                jail,
                reserve: self.config.disk_reserve_mib.saturating_mul(MIB),
                ledger: self.ledger.clone(),
                _held: self.held.clone(),
            };
            let doomed = record.doomed.clone();
            // Copies are made off the runtime; the twin goes with them, so it stays held
            // until they end even if this call is dropped.
            let (mut held, staged) = tokio::task::spawn_blocking(move || {
                let staged = stage.run(&doomed);
                (held, staged)
            })
            .await
            .map_err(|e| failed("prepare", e))?;
            if record.doomed.load(Ordering::SeqCst) {
                return Err(TwinError::UnknownTwin(id.to_string()));
            }
            let launched =
                staged.and_then(|paths| Ok((self.launch(id, spec, &link, &socket)?, paths)));
            let paths = match launched {
                Ok((process, paths)) => {
                    held.process = Some(process);
                    drop(held);
                    paths
                }
                Err(e) => {
                    let _ = self.release_held(id, held).await;
                    return Err(e);
                }
            };
            let configured = async {
                self.wait_ready(&connector, &state).await?;
                let snapshot = self
                    .configure(&api, id, spec, fc, link.tap(), &paths)
                    .await?;
                if let Some((root, gid)) = closing {
                    let t = state.clone().lock_owned().await;
                    if t.link.is_none() {
                        return Err(TwinError::UnknownTwin(id.to_string()));
                    }
                    let disks = paths.disks;
                    let (_t, closed) = tokio::task::spawn_blocking(move || {
                        let closed = close_jail(&root, gid, &disks);
                        (t, closed)
                    })
                    .await
                    .map_err(|e| failed("prepare", e))?;
                    closed.map_err(|e| failed("prepare", format!("closing the jail: {e}")))?;
                }
                Ok(snapshot)
            }
            .await;
            match configured {
                Ok(snapshot) => {
                    let mut t = state.lock().await;
                    // Destroyed while it was being configured.
                    if t.link.is_none() {
                        return Err(TwinError::UnknownTwin(id.to_string()));
                    }
                    t.snapshot = snapshot;
                    t.endpoints = spec
                        .services
                        .iter()
                        .map(|s| ServiceEndpoint {
                            name: s.name.clone(),
                            addr: SocketAddr::new(address.into(), s.port),
                        })
                        .collect();
                    Ok(())
                }
                Err(e) => {
                    // A process that will not die stays on record, and the pool's own
                    // `destroy` reports it.
                    let _ = self.release(id, record).await;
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
            let twin = self.record(id)?.state;
            let (api, endpoints, running) = {
                let mut t = twin.lock().await;
                let running = t.process.as_mut().is_some_and(|p| p.is_running());
                (t.api.clone(), t.endpoints.clone(), running)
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
            let twin = self.record(id)?.state;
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
            let record = self.twins.lock().get(id).cloned();
            match record {
                Some(record) => self.release(id, record).await,
                None => self.release_untracked(id).await,
            }
        })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        Box::pin(async move {
            let all: Vec<(TwinId, Record)> = self
                .twins
                .lock()
                .iter()
                .map(|(id, r)| (id.clone(), r.clone()))
                .collect();
            let n = all.len();
            let mut still = 0usize;
            for (id, record) in all {
                if self.release(&id, record).await.is_err() {
                    still += 1;
                }
            }
            let swept = self.sweep_leftovers().await;
            if still > 0 {
                return Err(failed("sweep", format!("{still} twin(s) not released")));
            }
            Ok(n.saturating_add(swept?))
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

    /// Resolves when the VMM of a twin on record ends by itself: a guest that reboots or
    /// powers off ends its Firecracker.
    fn watch<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, String> {
        Box::pin(async move {
            loop {
                let Ok(record) = self.record(id) else {
                    return std::future::pending().await;
                };
                // A held twin is being made or destroyed: looked at again in a moment.
                if let Ok(mut t) = record.state.try_lock()
                    && !record.doomed.load(Ordering::SeqCst)
                    && let Some(p) = t.process.as_mut()
                    && !p.is_running()
                {
                    return "the VMM process ended".to_owned();
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
    }

    fn network_identity<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Option<TwinNetworkIdentity>> {
        Box::pin(async move { self.twins.lock().get(id).and_then(|r| r.identity.clone()) })
    }
}
