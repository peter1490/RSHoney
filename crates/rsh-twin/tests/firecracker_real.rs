//! The Firecracker driver against a real Firecracker, under the jailer, with a real
//! distribution, through the pool.
//!
//! Needs root, `/dev/kvm`, `firecracker` and `jailer`, the tools `ip`, `nft`, `sysctl`,
//! `ssh`, `sshpass`, `sha256sum` and `python3`, and `RSH_TWIN_FC_DIR`: a directory with
//! `vmlinuz`, `initrd` (or `initrd.img`) and `disk.img`, an image that runs sshd on port 22
//! and has an account that may sudo with its password. Skips when any of them is missing.
//!
//! It makes two network slots of its own (`fc1t0`, `fc1t1`, addresses in 10.97.0.0/16) and
//! removes them. Settings, all optional: `RSH_TWIN_FC_BIN` (`/usr/local/bin`),
//! `RSH_TWIN_FC_WORK` (the directory in which the test makes and removes `fc1t/` for jails
//! and runtime files, `/var/tmp`),
//! `RSH_TWIN_FC_USER` / `RSH_TWIN_FC_PASSWORD` (`admin` / `correct-horse`),
//! `RSH_TWIN_FC_NETWORK` (`kernel_argument` or `guest`), `RSH_TWIN_FC_GUEST` /
//! `RSH_TWIN_FC_GATEWAY` (the address inside the image, `10.77.0.2` / `10.77.0.1`, /24),
//! `RSH_TWIN_FC_BOOT_ARGS`.
#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_base::{BoxFuture, SystemEnv};
use rsh_twin::driver::firecracker::{
    DiskMode, FirecrackerDriver, FirecrackerDriverConfig, FirecrackerSource, FirecrackerSpec,
    JailerConfig, NetworkSetup, NetworkSlot,
};
use rsh_twin::driver::vmm::{VmmLauncher, VmmProcess};
use rsh_twin::{
    BackendSpec, ContainmentProbe, DestroyReason, DriverTimeouts, KindConfig, NetworkAttachment,
    PoolConfig, RecordingObserver, ResourceLimits, ServicePort, StaticProbe, TwinDriver, TwinId,
    TwinKind, TwinPool, TwinSpec,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

const PREFIX: &str = "fc1t";
const CGROUP: &str = "fc1test";
const TABLE: &str = "fc1test";
const UID: u32 = 65011;
const MIB: u64 = 1024 * 1024;
const MEMORY_MIB: u32 = 768;

struct Setup {
    firecracker: PathBuf,
    jailer: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
    disk: PathBuf,
    work: PathBuf,
    user: String,
    password: String,
    network_setup: NetworkSetup,
    guest: Ipv4Addr,
    gateway: Ipv4Addr,
    boot_args: String,
}

fn var(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|d| d.join(tool).is_file()))
}

/// Everything the test needs, or why it cannot run here.
fn setup() -> Result<Setup, String> {
    let dir = std::env::var_os("RSH_TWIN_FC_DIR")
        .map(PathBuf::from)
        .ok_or("RSH_TWIN_FC_DIR is not set")?;
    if !rustix::process::geteuid().is_root() {
        return Err("needs root".into());
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|e| format!("/dev/kvm: {e}"))?;
    let bin = PathBuf::from(var("RSH_TWIN_FC_BIN", "/usr/local/bin"));
    let file = |p: PathBuf| {
        if p.is_file() {
            Ok(p)
        } else {
            Err(format!("{} is missing", p.display()))
        }
    };
    let initrd = [dir.join("initrd"), dir.join("initrd.img")]
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("no initrd in {}", dir.display()))?;
    for tool in [
        "ip",
        "nft",
        "sysctl",
        "ssh",
        "sshpass",
        "sha256sum",
        "python3",
    ] {
        if !on_path(tool) {
            return Err(format!("{tool} is not on PATH"));
        }
    }
    let network_setup = match var("RSH_TWIN_FC_NETWORK", "kernel_argument").as_str() {
        "kernel_argument" => NetworkSetup::KernelArgument,
        "guest" => NetworkSetup::Guest,
        other => return Err(format!("RSH_TWIN_FC_NETWORK={other}")),
    };
    let address = |name: &str, default: &str| {
        var(name, default)
            .parse::<Ipv4Addr>()
            .map_err(|e| format!("{name}: {e}"))
    };
    Ok(Setup {
        firecracker: file(bin.join("firecracker"))?,
        jailer: file(bin.join("jailer"))?,
        kernel: file(dir.join("vmlinuz"))?,
        initrd,
        disk: file(dir.join("disk.img"))?,
        // The test removes this directory, so it is always one of its own.
        work: PathBuf::from(var("RSH_TWIN_FC_WORK", "/var/tmp")).join(PREFIX),
        user: var("RSH_TWIN_FC_USER", "admin"),
        password: var("RSH_TWIN_FC_PASSWORD", "correct-horse"),
        network_setup,
        guest: address("RSH_TWIN_FC_GUEST", "10.77.0.2")?,
        gateway: address("RSH_TWIN_FC_GATEWAY", "10.77.0.1")?,
        boot_args: var(
            "RSH_TWIN_FC_BOOT_ARGS",
            "root=/dev/vda1 ro console=tty0 console=ttyS0,115200 net.ifnames=0",
        ),
    })
}

fn run(line: &str) {
    let mut words = line.split_whitespace();
    let program = words.next().expect("a command");
    let status = Command::new(program)
        .args(words)
        .status()
        .unwrap_or_else(|e| panic!("{line}: {e}"));
    assert!(status.success(), "{line}: {status}");
}

fn quietly(line: &str) {
    let mut words = line.split_whitespace();
    if let Some(program) = words.next() {
        let _ = Command::new(program)
            .args(words)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// `nft -f -` in the host's namespace or in `netns`.
fn nft(netns: Option<&str>, rules: &str) {
    let mut command = match netns {
        Some(ns) => {
            let mut c = Command::new("ip");
            c.args(["netns", "exec", ns, "nft", "-f", "-"]);
            c
        }
        None => {
            let mut c = Command::new("nft");
            c.args(["-f", "-"]);
            c
        }
    };
    let mut child = command.stdin(Stdio::piped()).spawn().expect("nft");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(rules.as_bytes())
        .expect("rules");
    assert!(child.wait().expect("nft").success(), "nft rules:\n{rules}");
}

fn slot_address(i: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 97, i, 2)
}

/// The user of slot `i`, numbered as the slot script of a farm numbers them. It replaces
/// the jailer's, `UID`; the group, which is also `UID`, is every slot's.
fn slot_uid(i: u8) -> u32 {
    UID + 1 + u32::from(i)
}

/// The two slots, as the slot script of a farm makes them: each twin's namespace holds its
/// tap, forwards port 22 to the guest and hides the guest behind its own address. Removed
/// when dropped, with any VM of the test still running.
struct Slots {
    work: PathBuf,
}

impl Slots {
    fn tear_down(work: &Path) {
        // Every VMM of the test, however it was left.
        let _ = std::fs::write(format!("/sys/fs/cgroup/{CGROUP}/cgroup.kill"), "1");
        for i in 0..2 {
            quietly(&format!("ip netns del {PREFIX}{i}"));
            quietly(&format!("ip link del {PREFIX}{i}"));
        }
        quietly(&format!("nft delete table inet {TABLE}"));
        std::thread::sleep(Duration::from_millis(200));
        if let Ok(entries) = std::fs::read_dir(format!("/sys/fs/cgroup/{CGROUP}")) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    let _ = std::fs::remove_dir(e.path());
                }
            }
        }
        let _ = std::fs::remove_dir(format!("/sys/fs/cgroup/{CGROUP}"));
        let _ = std::fs::remove_dir_all(work);
    }

    fn up(s: &Setup) -> Self {
        Self::tear_down(&s.work);
        for i in 0..2u8 {
            let ns = format!("{PREFIX}{i}");
            run(&format!("ip netns add {ns}"));
            run(&format!("ip -n {ns} link set lo up"));
            run(&format!(
                "ip -n {ns} tuntap add tap0 mode tap user {} group {UID}",
                slot_uid(i)
            ));
            run(&format!("ip -n {ns} addr add {}/24 dev tap0", s.gateway));
            run(&format!("ip -n {ns} link set tap0 up"));
            run(&format!(
                "ip link add {ns} type veth peer name up0 netns {ns}"
            ));
            run(&format!("ip addr add 10.97.{i}.1/30 dev {ns}"));
            run(&format!("ip link set {ns} up"));
            run(&format!("ip -n {ns} addr add 10.97.{i}.2/30 dev up0"));
            run(&format!("ip -n {ns} link set up0 up"));
            run(&format!("ip -n {ns} route add default via 10.97.{i}.1"));
            run(&format!(
                "ip netns exec {ns} sysctl -qw net.ipv4.ip_forward=1"
            ));
            let guest = s.guest;
            nft(
                Some(&ns),
                &format!(
                    "table ip slot {{
                       chain pre {{
                         type nat hook prerouting priority dstnat;
                         iifname \"up0\" tcp dport 22 dnat to {guest}
                       }}
                       chain post {{
                         type nat hook postrouting priority srcnat;
                         oifname {{ \"tap0\", \"up0\" }} masquerade
                       }}
                       chain input {{
                         type filter hook input priority filter;
                         iifname \"tap0\" drop
                       }}
                       chain forward {{
                         type filter hook forward priority filter; policy drop;
                         ct state established,related accept
                         iifname \"up0\" ip daddr {guest} tcp dport 22 accept
                         iifname \"tap0\" accept
                       }}
                     }}
"
                ),
            );
        }
        // What leaves a slot reaches nothing here: a farm redirects it to the fake internet.
        nft(
            None,
            &format!(
                "table inet {TABLE} {{
                   chain input {{
                     type filter hook input priority filter;
                     iifname \"{PREFIX}*\" ct state established,related accept
                     iifname \"{PREFIX}*\" drop
                   }}
                   chain forward {{
                     type filter hook forward priority filter;
                     iifname \"{PREFIX}*\" drop
                   }}
                 }}
"
            ),
        );
        Self {
            work: s.work.clone(),
        }
    }
}

impl Drop for Slots {
    fn drop(&mut self) {
        Self::tear_down(&self.work);
    }
}

fn driver_config(s: &Setup) -> FirecrackerDriverConfig {
    let slots = (0..2u8)
        .map(|i| NetworkSlot {
            netns: format!("/run/netns/{PREFIX}{i}").into(),
            tap: "tap0".into(),
            address: slot_address(i),
            uid: Some(slot_uid(i)),
            gid: None,
        })
        .collect();
    let mut jailer: JailerConfig =
        serde_json::from_value(serde_json::json!({ "uid": UID, "gid": UID })).expect("jailer");
    jailer.jailer_binary = s.jailer.clone();
    jailer.chroot_base_dir = s.work.join("jail");
    jailer.parent_cgroup = Some(CGROUP.into());
    FirecrackerDriverConfig {
        firecracker_binary: s.firecracker.clone(),
        runtime_dir: s.work.join("run"),
        tap_devices: Vec::new(),
        slots,
        enable_pci: true,
        disk_reserve_mib: 2048,
        api_timeout_ms: 10_000,
        health_hold_ms: 300,
        jailer: Some(jailer),
    }
}

fn twin_spec(s: &Setup) -> TwinSpec {
    let disk_mib = std::fs::metadata(&s.disk)
        .expect("disk")
        .len()
        .div_ceil(MIB);
    let network = match s.network_setup {
        NetworkSetup::Guest => NetworkAttachment::default(),
        NetworkSetup::KernelArgument => {
            let [a, b, c, _] = s.guest.octets();
            NetworkAttachment {
                subnet: Some(format!("{a}.{b}.{c}.0/24").parse().expect("cidr")),
                twin_address: Some(s.guest),
                gateway: Some(s.gateway),
                dns_servers: Vec::new(),
            }
        }
    };
    TwinSpec {
        kind: TwinKind::new("debian").expect("kind"),
        services: vec![ServicePort {
            name: "ssh".into(),
            port: 22,
        }],
        limits: ResourceLimits {
            cpu_millis: 2000,
            memory_mib: MEMORY_MIB,
            disk_mib: u32::try_from(disk_mib).expect("disk size"),
            bandwidth_kbit: 100_000,
            max_pids: 64,
        },
        network,
        backend: BackendSpec::Firecracker(FirecrackerSpec {
            source: FirecrackerSource::Boot {
                kernel_path: s.kernel.clone(),
                initrd_path: Some(s.initrd.clone()),
                rootfs_path: s.disk.clone(),
                rootfs: DiskMode::PrivateCopy,
                network_setup: s.network_setup,
                base_boot_args: s.boot_args.clone(),
            },
            iface_id: "eth0".into(),
            guest_mac: None,
            scratch_drive_id: None,
            jail_files: Vec::new(),
        }),
    }
}

fn pool(driver: Arc<dyn TwinDriver>, spec: TwinSpec, events: Arc<RecordingObserver>) -> TwinPool {
    TwinPool::new(
        PoolConfig {
            kinds: vec![KindConfig {
                spec,
                warm: 2,
                max_twins: 2,
                session_time_limit_ms: 600_000,
                session_idle_limit_ms: 600_000,
                max_warm_age_ms: None,
                on_demand: false,
            }],
            max_total_twins: 2,
            probe_max_age_ms: 600_000,
            probe_timeout_ms: 1_000,
            allow_without_probes: false,
            destroy_attempts: 2,
            timeouts: DriverTimeouts {
                ready_ms: 90_000,
                ..DriverTimeouts::default()
            },
            quotas: Default::default(),
            replenish_parallelism: 2,
            state_file: None,
        },
        driver,
        Arc::new(SystemEnv::default()),
        events,
        vec![Arc::new(StaticProbe::healthy("containment")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool")
}

fn digest(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .expect("digest")
        .to_owned()
}

async fn banner(addr: SocketAddr) -> String {
    let mut s = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("connect in time")
        .unwrap_or_else(|e| panic!("{addr}: {e}"));
    let mut b = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b))
        .await
        .expect("banner in time")
        .expect("banner");
    String::from_utf8_lossy(&b).into_owned()
}

/// Runs `script` in the guest at `ip` over SSH. A system that is still booting refuses
/// ordinary accounts, so the login is tried for a while.
async fn guest(s: &Setup, ip: IpAddr, script: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let out = tokio::time::timeout(
            Duration::from_secs(90),
            tokio::process::Command::new("sshpass")
                .arg("-e")
                .env("SSHPASS", &s.password)
                .args([
                    "ssh",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "LogLevel=ERROR",
                    "-o",
                    "ConnectTimeout=10",
                ])
                .arg(format!("{}@{ip}", s.user))
                .arg(script)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("ssh in time")
        .expect("ssh");
        // 255: ssh itself failed; 5: sshpass had the password refused.
        if matches!(out.status.code(), Some(255 | 5)) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        assert!(
            out.status.success(),
            "{script}: {} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        return String::from_utf8_lossy(&out.stdout).into_owned();
    }
}

/// The VMM of a twin, found as `ps` would show it.
fn vmm_of(id: &TwinId) -> Option<u32> {
    std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .find(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == id.as_str().as_bytes()))
        })
}

fn read(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .trim()
        .to_owned()
}

/// What the host enforces on a twin's VMM, read back from the kernel.
fn check_confinement(id: &TwinId, netns: &str, uid: u32) {
    let pid = vmm_of(id).expect("a VMM");
    for fd in 0..3 {
        let to = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).expect("fd");
        // The guest's serial console goes to fd 1.
        assert_eq!(to, Path::new("/dev/null"), "fd {fd}");
    }
    let status = read(format!("/proc/{pid}/status"));
    assert!(status.contains(&format!("Uid:\t{uid}\t{uid}")), "{status}");
    assert!(status.contains(&format!("Gid:\t{UID}\t{UID}")), "{status}");
    let namespace = std::fs::metadata(format!("/proc/{pid}/ns/net")).expect("ns");
    let slot = std::fs::metadata(format!("/run/netns/{netns}")).expect("netns");
    assert_eq!(namespace.ino(), slot.ino(), "the VMM is in {netns}");
    assert_eq!(
        read(format!("/proc/{pid}/cgroup")),
        format!("0::/{CGROUP}/{id}")
    );
    let cgroup = PathBuf::from(format!("/sys/fs/cgroup/{CGROUP}/{id}"));
    assert_eq!(read(cgroup.join("cpu.max")), "200000 100000");
    let memory = (u64::from(MEMORY_MIB) + 64) * MIB;
    assert_eq!(read(cgroup.join("memory.max")), memory.to_string());
    assert_eq!(read(cgroup.join("memory.swap.max")), "0");
    assert_eq!(read(cgroup.join("pids.max")), "64");
}

/// Whether `script` succeeds as the user of slot `slot`, with no other right: what a VMM of
/// that slot could do if a guest took it over.
fn as_slot_user(slot: u8, script: &str) -> bool {
    Command::new("sh")
        .args(["-c", script])
        .uid(slot_uid(slot))
        .gid(UID)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("sh")
        .success()
}

fn jail_of(s: &Setup, id: &TwinId) -> PathBuf {
    s.work
        .join("jail/firecracker")
        .join(id.as_str())
        .join("root")
}

/// The jail is root's around a running VMM: it writes its private disk and nothing else, so
/// it cannot fill the host's disk with files of its own.
fn check_jail(s: &Setup, id: &TwinId, slot: u8) {
    let jail = jail_of(s, id);
    let disk = jail.join("rootfs");
    // Both show that the slot's user reaches into the jail: the refusals below mean something.
    assert!(as_slot_user(slot, &format!(": >> '{}'", disk.display())));
    assert_eq!(
        std::fs::metadata(&disk).expect("disk").uid(),
        slot_uid(slot)
    );
    let mut dirs = vec![jail];
    while let Some(dir) = dirs.pop() {
        let meta = std::fs::symlink_metadata(&dir).expect("directory");
        assert_eq!(
            (meta.uid(), meta.mode() & 0o7777),
            (0, 0o755),
            "{}",
            dir.display()
        );
        assert!(
            !as_slot_user(slot, &format!(": > '{}/new'", dir.display())),
            "a new file in {}",
            dir.display()
        );
        for entry in std::fs::read_dir(&dir).expect("jail") {
            let path = entry.expect("entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("entry");
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() && path != disk {
                assert_eq!(meta.uid(), 0, "{}", path.display());
                assert!(
                    !as_slot_user(slot, &format!(": >> '{}'", path.display())),
                    "writable: {}",
                    path.display()
                );
            }
        }
    }
}

/// The user of one twin's VMM can neither signal the other's nor open its disk.
fn check_apart(s: &Setup, twins: [(&TwinId, u8); 2]) {
    let [a, b] = twins;
    for ((mine, slot), (theirs, _)) in [(a, b), (b, a)] {
        let signal = |id| format!("kill -0 {}", vmm_of(id).expect("a VMM"));
        let open = |id| format!("head -c1 '{}'", jail_of(s, id).join("rootfs").display());
        assert!(as_slot_user(slot, &signal(mine)), "its own VMM");
        assert!(!as_slot_user(slot, &signal(theirs)), "the other VMM");
        assert!(as_slot_user(slot, &open(mine)), "its own disk");
        assert!(!as_slot_user(slot, &open(theirs)), "the other disk");
    }
}

/// Bytes of `path` in the page cache, as `mincore` tells it.
fn resident(path: &Path) -> u64 {
    const SCRIPT: &str = "
import ctypes, mmap, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_int] * 3 + [ctypes.c_long]
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
fd = os.open(sys.argv[1], os.O_RDONLY)
size = os.fstat(fd).st_size
at = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
assert at != ctypes.c_void_p(-1).value, ctypes.get_errno()
vector = ctypes.create_string_buffer((size + mmap.PAGESIZE - 1) // mmap.PAGESIZE)
assert libc.mincore(at, size, vector) == 0, ctypes.get_errno()
print(sum(b & 1 for b in vector.raw) * mmap.PAGESIZE)
";
    let out = Command::new("python3")
        .args(["-I", "-c", SCRIPT])
        .arg(path)
        .output()
        .expect("python3");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("bytes")
}

/// Whether a private copy of an image in `from`, made in `to`, can share its blocks, which
/// reads nothing of it.
fn shares_blocks(from: &Path, to: &Path) -> bool {
    std::fs::create_dir_all(to).expect("work directory");
    let probe = to.join("probe");
    let shared = Command::new("cp")
        .arg("--reflink=always")
        .arg(from)
        .arg(&probe)
        .stderr(Stdio::null())
        .status()
        .expect("cp")
        .success();
    let _ = std::fs::remove_file(probe);
    shared
}

/// Who owns a file and who may write it.
fn ownership(path: &Path) -> (u32, u32, u32) {
    let meta = std::fs::metadata(path).expect("an original");
    (meta.uid(), meta.gid(), meta.mode())
}

/// Nothing of a destroyed twin is left on the host.
fn assert_gone(s: &Setup, id: &TwinId) {
    assert_eq!(vmm_of(id), None, "process of {id}");
    assert!(
        !s.work.join("jail/firecracker").join(id.as_str()).exists(),
        "jail"
    );
    assert!(
        !s.work.join("run").join(id.as_str()).exists(),
        "runtime dir"
    );
    assert!(
        !Path::new(&format!("/sys/fs/cgroup/{CGROUP}/{id}")).exists(),
        "cgroup"
    );
}

/// A service inside a slot's namespace, so that "the guest cannot reach it" means something.
struct NamespaceListener(Child);

impl NamespaceListener {
    fn new(netns: &str) -> Self {
        let code = "import socket,time\n\
                    s=socket.socket()\n\
                    s.bind(('0.0.0.0',7))\n\
                    s.listen()\n\
                    time.sleep(600)";
        let child = Command::new("ip")
            .args(["netns", "exec", netns, "python3", "-I", "-c", code])
            .spawn()
            .expect("listener");
        let probe = "import socket,time\n\
                     for _ in range(100):\n\
                     \x20try: socket.create_connection(('127.0.0.1',7),1); break\n\
                     \x20except OSError: time.sleep(0.05)\n\
                     else: raise SystemExit(1)";
        let status = Command::new("ip")
            .args(["netns", "exec", netns, "python3", "-I", "-c", probe])
            .status()
            .expect("probe");
        assert!(status.success(), "the listener in {netns} is up");
        Self(child)
    }
}

impl Drop for NamespaceListener {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts VMMs that outlive the driver that started them, as the VMMs of a killed farm do.
struct Detached;

struct DetachedProcess(Child);

impl VmmProcess for DetachedProcess {
    fn is_running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.0.kill();
            let _ = self.0.wait();
        })
    }
}

impl VmmLauncher for Detached {
    fn launch(&self, program: &Path, args: &[OsString]) -> std::io::Result<Box<dyn VmmProcess>> {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Box::new(DetachedProcess(child)))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn debian_twins_on_real_firecracker() {
    let s = match setup() {
        Ok(s) => s,
        Err(why) => {
            eprintln!("skipped: {why}");
            return;
        }
    };
    let started = Instant::now();
    let step = |what: &str| eprintln!("[{:5.1} s] {what}", started.elapsed().as_secs_f32());
    let slots = Slots::up(&s);
    let original = digest(&s.disk);
    let written = std::fs::metadata(&s.disk).expect("disk").mtime_nsec();
    let images = [&s.kernel, &s.initrd, &s.disk];
    let owners = images.map(|p| ownership(p));
    let cached = resident(&s.disk);
    assert!(cached > 64 * MIB, "the digest read the image: {cached}");
    step("slots made, image digested");

    let driver = Arc::new(FirecrackerDriver::new(driver_config(&s)).expect("driver"));
    let spec = twin_spec(&s);
    let events = Arc::new(RecordingObserver::default());
    let pool = pool(driver.clone(), spec.clone(), events.clone());
    let report = pool.maintain().await;
    assert_eq!(report.created, 2, "{report:?} {:#?}", events.events());
    step("two warm twins");
    // The image was read to make the copies, and none of it may stay in the page cache: a
    // full cache leaves no huge pages for guest memory, and the guests then boot slowly.
    if !shares_blocks(&s.kernel, &s.work) {
        let left = resident(&s.disk);
        assert!(
            left < 16 * MIB,
            "{left} bytes of the image in the page cache"
        );
        step("the copies left nothing of the image in the page cache");
    }

    let kind = spec.kind.clone();
    let a = pool.acquire(&kind, "a").await.expect("a");
    let b = pool.acquire(&kind, "b").await.expect("b");
    let address = |e: Option<SocketAddr>| e.expect("ssh endpoint");
    let (at_a, at_b) = (address(a.endpoint("ssh")), address(b.endpoint("ssh")));
    assert_ne!(at_a, at_b);
    let mut both = [at_a.ip(), at_b.ip()];
    both.sort();
    assert_eq!(
        both,
        [IpAddr::V4(slot_address(0)), IpAddr::V4(slot_address(1))]
    );
    let slot_of = |at: SocketAddr| {
        let IpAddr::V4(v4) = at.ip() else {
            panic!("IPv4");
        };
        v4.octets()[2]
    };
    for (lease, at) in [(&a, at_a), (&b, at_b)] {
        assert_eq!(banner(at).await, "SSH-2.0-", "{at}");
        let identity = driver
            .network_identity(lease.twin_id())
            .await
            .expect("identity");
        assert_eq!(identity.twin_address, Some(at.ip()));
        assert_eq!(identity.source_addresses, [at.ip()]);
        let slot = slot_of(at);
        check_confinement(lease.twin_id(), &format!("{PREFIX}{slot}"), slot_uid(slot));
        check_jail(&s, lease.twin_id(), slot);
    }
    check_apart(
        &s,
        [(a.twin_id(), slot_of(at_a)), (b.twin_id(), slot_of(at_b))],
    );
    step("banners on their own addresses, limits in force, each jail its own user's");

    let sudo = format!("echo '{}' | sudo -S -p ''", s.password);
    let said = guest(
        &s,
        at_a.ip(),
        &format!(
            "printf twin-a > marker && {sudo} sh -c 'printf twin-a > /etc/marker' && \
             cat marker /etc/marker && echo && \
             cat /proc/cmdline /sys/class/net/e*/address /sys/block/vda/serial && hostname"
        ),
    )
    .await;
    assert!(said.starts_with("twin-atwin-a"), "{said}");
    // Nothing the guest is given names the platform.
    for word in ["rsh", "honey", "twin", CGROUP, PREFIX] {
        let seen = said.to_lowercase().replace("twin-atwin-a", "");
        assert!(!seen.contains(word), "{word} in {seen}");
    }
    assert!(!said.contains("virtio_mmio"), "{said}");
    let absent = "test ! -e marker && test ! -e /etc/marker && echo absent";
    assert_eq!(guest(&s, at_b.ip(), absent).await.trim(), "absent");
    step("what one writes, the other does not have");

    // A guest that fills its memory and writes to its disk stays within its cgroup.
    guest(
        &s,
        at_a.ip(),
        "dd if=/dev/zero of=/dev/shm/fill bs=1M count=300 status=none; \
         dd if=/dev/zero of=/var/tmp/fill bs=1M count=300 status=none && sync && rm /dev/shm/fill",
    )
    .await;
    let events = read(format!(
        "/sys/fs/cgroup/{CGROUP}/{}/memory.events",
        a.twin_id()
    ));
    assert!(events.lines().any(|l| l == "oom_kill 0"), "{events}");
    step("memory and disk filled");

    // The host listens on every address; the other slot's guest runs sshd; a service listens
    // in the twin's own namespace.
    let listener = TcpListener::bind("0.0.0.0:0").await.expect("listen");
    let port = listener.local_addr().expect("addr").port();
    let IpAddr::V4(v4) = at_a.ip() else {
        panic!("IPv4");
    };
    let own = v4.octets()[2];
    let netns = format!("{PREFIX}{own}");
    let _inside = NamespaceListener::new(&netns);
    let host_end = SocketAddr::new(Ipv4Addr::new(10, 97, own, 1).into(), port);
    drop(
        TcpStream::connect(host_end)
            .await
            .expect("the host's listener"),
    );
    let mut targets = vec![
        (at_b.ip(), 22),
        (host_end.ip(), port),
        (at_a.ip(), 7),
        (IpAddr::V4(s.gateway), 7),
    ];
    // The address of the host towards the world, if it has one.
    let out = std::net::UdpSocket::bind("0.0.0.0:0").expect("udp");
    if out.connect("192.0.2.1:9").is_ok() {
        targets.push((out.local_addr().expect("addr").ip(), port));
    }
    let probe = "p() { timeout 3 bash -c \"exec 3<>/dev/tcp/$1/$2\" 2>/dev/null \
                 && echo REACHED $1:$2 || echo no $1:$2; }; p 127.0.0.1 22 & ";
    let script = targets.iter().fold(probe.to_owned(), |script, (ip, port)| {
        format!("{script} p {ip} {port} & ")
    });
    let said = guest(&s, at_a.ip(), &format!("{script} wait")).await;
    assert!(
        said.contains("REACHED 127.0.0.1:22"),
        "the probe works: {said}"
    );
    assert_eq!(said.matches("REACHED").count(), 1, "{said}");
    assert_eq!(said.matches("no ").count(), targets.len(), "{said}");
    step("the guest reaches nothing of the host, its namespace or the other slot");

    // The session ends: its twin and everything of it goes, and another takes its place.
    let gone = a.twin_id().clone();
    pool.end_session("a", DestroyReason::SessionEnded).await;
    assert_gone(&s, &gone);
    assert!(driver.network_identity(&gone).await.is_none());
    let report = pool.maintain().await;
    assert_eq!(report.created, 1, "{report:?}");
    let c = pool.acquire(&kind, "c").await.expect("c");
    let at_c = address(c.endpoint("ssh"));
    assert_eq!(at_c, at_a, "the freed slot");
    assert_eq!(guest(&s, at_c.ip(), absent).await.trim(), "absent");
    step("a later twin starts clean");

    let last = [b.twin_id().clone(), c.twin_id().clone()];
    pool.shutdown().await;
    for id in &last {
        assert_gone(&s, id);
    }
    assert_eq!(
        driver
            .owned_twins()
            .await
            .expect("list")
            .expect("supported"),
        Vec::<TwinId>::new()
    );
    assert_eq!(digest(&s.disk), original, "the image is untouched");
    assert_eq!(
        std::fs::metadata(&s.disk).expect("disk").mtime_nsec(),
        written
    );
    assert_eq!(images.map(|p| ownership(p)), owners, "the images' owners");
    step("pool shut down, image unchanged");

    // A farm that is killed leaves its VMMs running; the next driver ends them. One driver
    // at a time holds the directories, so this one goes first.
    drop(pool);
    let released = Instant::now() + Duration::from_secs(10);
    while Arc::strong_count(&driver) > 1 {
        assert!(Instant::now() < released, "the pool lets the driver go");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(driver);
    let killed =
        FirecrackerDriver::with_launcher(driver_config(&s), Arc::new(Detached)).expect("driver");
    let env = SystemEnv::default();
    let left = [TwinId::generate(&env), TwinId::generate(&env)];
    for id in &left {
        killed.prepare(id, &spec).await.expect("prepare");
        killed.start(id).await.expect("start");
    }
    drop(killed);
    for id in &left {
        assert!(vmm_of(id).is_some(), "left running");
    }
    let next = FirecrackerDriver::new(driver_config(&s)).expect("driver");
    let mut owned = next.owned_twins().await.expect("list").expect("supported");
    owned.sort();
    let mut expected = left.to_vec();
    expected.sort();
    assert_eq!(owned, expected);
    // One by one, as the pool's orphan sweep does, and then all at once.
    next.destroy(&left[0]).await.expect("destroy an orphan");
    assert_gone(&s, &left[0]);
    assert!(vmm_of(&left[1]).is_some());
    assert!(next.sweep().await.expect("sweep") >= 1);
    assert_gone(&s, &left[1]);
    assert_eq!(digest(&s.disk), original);
    step("leftovers swept");
    drop(slots);
}
