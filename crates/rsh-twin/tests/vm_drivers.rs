//! The life cycle of the VM drivers, with a fake launcher that serves the control sockets and
//! with real stand-in processes for what an earlier run left behind. The point of every test:
//! a VM whose process may still be alive is never reported destroyed, never forgotten, and its
//! tap device is never given to another twin.
#![cfg(target_os = "linux")]

mod common;

use std::ffi::OsString;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::kind;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, TestEnv};
use rsh_twin::driver::firecracker::{
    DiskMode, FirecrackerDriver, FirecrackerDriverConfig, FirecrackerSource, FirecrackerSpec,
    JailFile, JailerConfig, NetworkSetup, NetworkSlot,
};
use rsh_twin::driver::qemu::{
    DiskFormat, QemuAccel, QemuDriver, QemuDriverConfig, QemuNetworkMode, QemuRestore, QemuSpec,
};
use rsh_twin::driver::vmm::{VmmLauncher, VmmProcess};
use rsh_twin::{
    BackendSpec, ContainmentProbe, DriverTimeouts, KindConfig, NetworkAttachment, PoolConfig,
    RecordingObserver, ResourceLimits, ServicePort, StaticProbe, TwinDriver, TwinId, TwinPool,
    TwinSpec,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

// ---------------------------------------------------------------------------------------------
// A launcher whose processes can refuse to die
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Flags {
    alive: Arc<AtomicBool>,
    stubborn: Arc<AtomicBool>,
}

#[derive(Clone, Default)]
struct Control {
    procs: Arc<Mutex<Vec<Flags>>>,
    /// New processes never open their control socket.
    silent: Arc<AtomicBool>,
    /// New processes ignore `kill`.
    stubborn: Arc<AtomicBool>,
    /// The arguments of every launch.
    launches: Arc<Mutex<Vec<Vec<String>>>>,
    /// Every Firecracker API call: the request line and the body.
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl Control {
    fn proc(&self, i: usize) -> Flags {
        self.procs.lock()[i].clone()
    }

    fn alive(&self, i: usize) -> bool {
        self.proc(i).alive.load(Ordering::SeqCst)
    }
}

struct FakeProcess {
    flags: Flags,
    server: Option<tokio::task::JoinHandle<()>>,
}

impl VmmProcess for FakeProcess {
    fn is_running(&mut self) -> bool {
        self.flags.alive.load(Ordering::SeqCst)
    }
    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if !self.flags.stubborn.load(Ordering::SeqCst) {
                if let Some(t) = self.server.take() {
                    t.abort();
                }
                self.flags.alive.store(false, Ordering::SeqCst);
            }
        })
    }
}

async fn serve_qmp(s: UnixStream) {
    let (r, mut w) = s.into_split();
    let mut lines = BufReader::new(r).lines();
    if w.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
        .await
        .is_err()
    {
        return;
    }
    while let Ok(Some(line)) = lines.next_line().await {
        let reply: &[u8] = if line.contains("query-status") {
            b"{\"return\":{\"status\":\"running\",\"running\":true}}\n"
        } else {
            b"{\"return\":{}}\n"
        };
        if w.write_all(reply).await.is_err() {
            return;
        }
    }
}

async fn serve_firecracker(mut s: UnixStream, requests: Arc<Mutex<Vec<(String, String)>>>) {
    let mut buf = Vec::new();
    loop {
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let mut chunk = [0u8; 1024];
            match s.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        let body: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < head_end + body {
            let mut chunk = [0u8; 1024];
            match s.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        }
        let line = String::from_utf8_lossy(&buf[..head_end])
            .lines()
            .next()
            .unwrap_or_default()
            .trim_end_matches(" HTTP/1.1")
            .to_owned();
        let sent = String::from_utf8_lossy(&buf[head_end..head_end + body]).into_owned();
        requests.lock().push((line, sent));
        let reply: &[u8] = if head.starts_with("get ") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n{\"state\":\"Running\"}"
        } else {
            b"HTTP/1.1 204 No Content\r\n\r\n"
        };
        if s.write_all(reply).await.is_err() {
            return;
        }
        buf.drain(..head_end + body);
    }
}

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

impl VmmLauncher for Control {
    fn launch(&self, _program: &Path, args: &[OsString]) -> std::io::Result<Box<dyn VmmProcess>> {
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let qmp = args.iter().find_map(|a| {
            a.strip_prefix("unix:")
                .and_then(|r| r.strip_suffix(",server=on,wait=off"))
                .map(PathBuf::from)
        });
        self.launches.lock().push(args.clone());
        let is_qmp = qmp.is_some();
        let socket = match qmp {
            Some(p) => p,
            None => match arg_after(&args, "--chroot-base-dir") {
                // The jailer: the socket is inside the jail.
                Some(base) => Path::new(&base)
                    .join("firecracker")
                    .join(arg_after(&args, "--id").unwrap_or_default())
                    .join("root/run/firecracker.socket"),
                None => PathBuf::from(arg_after(&args, "--api-sock").unwrap_or_default()),
            },
        };
        let flags = Flags {
            alive: Arc::new(AtomicBool::new(true)),
            stubborn: Arc::new(AtomicBool::new(self.stubborn.load(Ordering::SeqCst))),
        };
        let server = if self.silent.load(Ordering::SeqCst) {
            None
        } else {
            let listener = UnixListener::bind(socket)?;
            let requests = self.requests.clone();
            Some(tokio::spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    if is_qmp {
                        tokio::spawn(serve_qmp(s));
                    } else {
                        tokio::spawn(serve_firecracker(s, requests.clone()));
                    }
                }
            }))
        };
        self.procs.lock().push(flags.clone());
        Ok(Box::new(FakeProcess { flags, server }))
    }
}

// ---------------------------------------------------------------------------------------------
// Drivers and descriptors
// ---------------------------------------------------------------------------------------------

fn network() -> NetworkAttachment {
    NetworkAttachment {
        subnet: Some("10.77.0.0/24".parse().expect("cidr")),
        twin_address: Some(std::net::Ipv4Addr::new(10, 77, 0, 10)),
        gateway: Some(std::net::Ipv4Addr::new(10, 77, 0, 1)),
        dns_servers: vec!["10.77.0.1".parse().expect("ip")],
    }
}

fn twin_spec(backend: BackendSpec) -> TwinSpec {
    TwinSpec {
        kind: kind("vm"),
        services: vec![ServicePort {
            name: "http".into(),
            // Nothing answers at the twin's address, which the tests rely on: not a web port,
            // which a host with a transparent proxy answers for any address.
            port: 8080,
        }],
        limits: ResourceLimits {
            cpu_millis: 1000,
            memory_mib: 256,
            disk_mib: 16,
            bandwidth_kbit: 8000,
            max_pids: 64,
        },
        network: network(),
        backend,
    }
}

fn qemu_spec() -> TwinSpec {
    twin_spec(BackendSpec::Qemu(QemuSpec {
        machine: "q35".into(),
        accel: QemuAccel::Kvm,
        cpu_model: None,
        disk_format: DiskFormat::Qcow2,
        nic_model: "e1000e".into(),
        mac: None,
        restore: QemuRestore::Cold {
            disk: "/srv/images/a.qcow2".into(),
        },
    }))
}

fn fc_spec(dir: &Path) -> TwinSpec {
    let file = |name: &str| {
        let p = dir.join(name);
        std::fs::write(&p, name).expect("image");
        p
    };
    twin_spec(BackendSpec::Firecracker(FirecrackerSpec {
        source: FirecrackerSource::Boot {
            kernel_path: file("vmlinux"),
            initrd_path: None,
            rootfs_path: file("rootfs.ext4"),
            rootfs: DiskMode::ReadOnly,
            network_setup: NetworkSetup::KernelArgument,
            base_boot_args: "console=ttyS0".into(),
        },
        iface_id: "eth0".into(),
        guest_mac: None,
        scratch_drive_id: Some("scratch".into()),
        jail_files: Vec::new(),
    }))
}

/// `spec` for a twin at 10.77.0.`last`.
fn readdressed(spec: &TwinSpec, last: u8) -> TwinSpec {
    let mut other = spec.clone();
    other.network.twin_address = Some(std::net::Ipv4Addr::new(10, 77, 0, last));
    other
}

fn taps(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("tap{i}")).collect()
}

fn qemu_driver(runtime: &Path, n_taps: usize, control: &Control) -> Arc<QemuDriver> {
    Arc::new(
        QemuDriver::with_launcher(
            QemuDriverConfig {
                qemu_binary: "/usr/bin/qemu-system-x86_64".into(),
                runtime_dir: runtime.to_owned(),
                network: QemuNetworkMode::Tap {
                    devices: taps(n_taps),
                },
                qmp_timeout_ms: 400,
                job_poll_ms: 5,
                restore_timeout_ms: 2_000,
                health_hold_ms: 100,
                qemu_img_binary: "/usr/bin/qemu-img".into(),
                bounded_overlays: false,
                tc_binary: None,
            },
            Arc::new(control.clone()),
        )
        .expect("driver"),
    )
}

fn fc_driver(
    runtime: &Path,
    n_taps: usize,
    jailer: Option<JailerConfig>,
    control: &Control,
) -> Arc<FirecrackerDriver> {
    Arc::new(
        FirecrackerDriver::with_launcher(
            FirecrackerDriverConfig {
                firecracker_binary: "/usr/bin/firecracker".into(),
                runtime_dir: runtime.to_owned(),
                tap_devices: taps(n_taps),
                slots: Vec::new(),
                enable_pci: false,
                disk_reserve_mib: 0,
                api_timeout_ms: 400,
                health_hold_ms: 100,
                jailer,
            },
            Arc::new(control.clone()),
        )
        .expect("driver"),
    )
}

/// The jailer as the current (unprivileged) user, so that `chown` into the jail succeeds.
fn jailer(base: &Path) -> Option<JailerConfig> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(base).expect("metadata");
    if meta.uid() == 0 || meta.gid() == 0 {
        return None;
    }
    let mut j: JailerConfig = serde_json::from_value(serde_json::json!({
        "uid": meta.uid(),
        "gid": meta.gid(),
    }))
    .expect("jailer config");
    j.chroot_base_dir = base.join("jails");
    j.cgroup_root = base.join("cgroup");
    Some(j)
}

fn twin_id() -> TwinId {
    TwinId::generate(&TestEnv::default())
}

fn second_id() -> TwinId {
    TwinId::parse("twn0123456789abcdef").expect("id")
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().canonicalize().expect("canonical");
    (dir, path)
}

async fn prepare_elapses(driver: &dyn TwinDriver, id: &TwinId, spec: &TwinSpec) {
    let cancelled = tokio::time::timeout(Duration::from_millis(80), driver.prepare(id, spec)).await;
    assert!(cancelled.is_err(), "prepare returned: {cancelled:?}");
}

// ---------------------------------------------------------------------------------------------
// The same contract for both drivers
// ---------------------------------------------------------------------------------------------

/// A VM that does not die: every destroy fails and its tap stays reserved.
async fn unkillable_stays_on_record(driver: &dyn TwinDriver, control: &Control, spec: &TwinSpec) {
    let (a, b) = (twin_id(), second_id());
    driver.prepare(&a, spec).await.expect("prepare");
    control.proc(0).stubborn.store(true, Ordering::SeqCst);
    for attempt in 0..3 {
        let r = driver.destroy(&a).await;
        assert!(r.is_err(), "attempt {attempt}: {r:?}");
    }
    assert!(control.alive(0));
    let e = driver.prepare(&b, spec).await.expect_err("no tap");
    assert!(e.to_string().contains("no free tap"), "{e}");
    assert!(driver.endpoints(&a).await.is_ok(), "still on record");
    let owned = driver
        .owned_twins()
        .await
        .expect("list")
        .expect("supported");
    assert!(owned.contains(&a), "{owned:?}");

    control.proc(0).stubborn.store(false, Ordering::SeqCst);
    driver.destroy(&a).await.expect("destroy");
    assert!(!control.alive(0));
    assert!(driver.endpoints(&a).await.is_err());
    driver.destroy(&a).await.expect("destroy twice");
    driver.prepare(&b, spec).await.expect("the tap is free");
    driver.destroy(&b).await.expect("destroy");
}

/// A preparation dropped half-way leaves a VM that `destroy` still finds.
async fn cancelled_prepare_is_destroyable(
    driver: &dyn TwinDriver,
    control: &Control,
    spec: &TwinSpec,
) {
    let (a, b) = (twin_id(), second_id());
    control.silent.store(true, Ordering::SeqCst);
    prepare_elapses(driver, &a, spec).await;
    let owned = driver
        .owned_twins()
        .await
        .expect("list")
        .expect("supported");
    assert!(owned.contains(&a), "{owned:?}");
    assert!(control.alive(0));
    driver.destroy(&a).await.expect("destroy");
    assert!(!control.alive(0));
    let owned = driver
        .owned_twins()
        .await
        .expect("list")
        .expect("supported");
    assert!(owned.is_empty(), "{owned:?}");
    control.silent.store(false, Ordering::SeqCst);
    driver.prepare(&b, spec).await.expect("the tap is free");
    driver.destroy(&b).await.expect("destroy");
}

/// A failed preparation whose process will not die is not forgotten.
async fn failed_prepare_keeps_an_unkillable_vm(
    driver: &dyn TwinDriver,
    control: &Control,
    spec: &TwinSpec,
) {
    let (a, b) = (twin_id(), second_id());
    control.silent.store(true, Ordering::SeqCst);
    control.stubborn.store(true, Ordering::SeqCst);
    driver
        .prepare(&a, spec)
        .await
        .expect_err("no control socket");
    assert!(control.alive(0));
    let r = driver.destroy(&a).await;
    assert!(r.is_err(), "{r:?}");
    control.silent.store(false, Ordering::SeqCst);
    control.stubborn.store(false, Ordering::SeqCst);
    let e = driver.prepare(&b, spec).await.expect_err("no tap");
    assert!(e.to_string().contains("no free tap"), "{e}");
    control.proc(0).stubborn.store(false, Ordering::SeqCst);
    driver.destroy(&a).await.expect("destroy");
    driver.prepare(&b, spec).await.expect("the tap is free");
    driver.destroy(&b).await.expect("destroy");
}

/// One VM that will not die does not stop the sweep from ending the others.
async fn sweep_goes_on(
    driver: &dyn TwinDriver,
    control: &Control,
    spec: &TwinSpec,
    other: &TwinSpec,
) {
    let (a, b) = (twin_id(), second_id());
    driver.prepare(&a, spec).await.expect("prepare");
    driver.prepare(&b, other).await.expect("prepare");
    // Whichever is swept first, one of the two refuses.
    for stubborn in 0..2 {
        control
            .proc(stubborn)
            .stubborn
            .store(true, Ordering::SeqCst);
        assert!(driver.sweep().await.is_err());
        assert!(control.alive(stubborn));
        assert!(!control.alive(1 - stubborn), "the other one is gone");
        control
            .proc(stubborn)
            .stubborn
            .store(false, Ordering::SeqCst);
        driver.sweep().await.expect("sweep");
        assert!(!control.alive(stubborn));
        if stubborn == 0 {
            control.procs.lock().clear();
            driver.prepare(&a, spec).await.expect("prepare");
            driver.prepare(&b, other).await.expect("prepare");
        }
    }
}

#[tokio::test]
async fn qemu_unkillable_vm_stays_on_record() {
    let (_d, runtime) = root();
    let control = Control::default();
    let driver = qemu_driver(&runtime, 1, &control);
    unkillable_stays_on_record(driver.as_ref(), &control, &qemu_spec()).await;
    assert_eq!(std::fs::read_dir(&runtime).expect("dir").count(), 0);
}

#[tokio::test]
async fn qemu_cancelled_prepare_is_destroyable() {
    let (_d, runtime) = root();
    let control = Control::default();
    let driver = qemu_driver(&runtime, 1, &control);
    cancelled_prepare_is_destroyable(driver.as_ref(), &control, &qemu_spec()).await;
}

#[tokio::test]
async fn qemu_failed_prepare_keeps_an_unkillable_vm() {
    let (_d, runtime) = root();
    let control = Control::default();
    let driver = qemu_driver(&runtime, 1, &control);
    failed_prepare_keeps_an_unkillable_vm(driver.as_ref(), &control, &qemu_spec()).await;
}

#[tokio::test]
async fn qemu_sweep_goes_on_past_an_unkillable_vm() {
    let (_d, runtime) = root();
    let control = Control::default();
    let driver = qemu_driver(&runtime, 2, &control);
    sweep_goes_on(driver.as_ref(), &control, &qemu_spec(), &qemu_spec()).await;
}

#[tokio::test]
async fn firecracker_unkillable_vm_stays_on_record() {
    let (_d, dir) = root();
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 1, None, &control);
    unkillable_stays_on_record(driver.as_ref(), &control, &fc_spec(&dir)).await;
}

#[tokio::test]
async fn firecracker_cancelled_prepare_is_destroyable() {
    let (_d, dir) = root();
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 1, None, &control);
    cancelled_prepare_is_destroyable(driver.as_ref(), &control, &fc_spec(&dir)).await;
}

#[tokio::test]
async fn firecracker_failed_prepare_keeps_an_unkillable_vm() {
    let (_d, dir) = root();
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 1, None, &control);
    failed_prepare_keeps_an_unkillable_vm(driver.as_ref(), &control, &fc_spec(&dir)).await;
}

#[tokio::test]
async fn firecracker_sweep_goes_on_past_an_unkillable_vm() {
    let (_d, dir) = root();
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 2, None, &control);
    // Two twins at once on one bridge need two addresses.
    let spec = fc_spec(&dir);
    let other = readdressed(&spec, 11);
    sweep_goes_on(driver.as_ref(), &control, &spec, &other).await;
}

#[tokio::test]
async fn jailed_firecracker_life_cycle() {
    let (_d, dir) = root();
    let Some(mut j) = jailer(&dir) else {
        eprintln!("skipped: the jailer needs a uid and gid other than 0");
        return;
    };
    // Named: what the driver names by itself is not for a test to guess.
    j.parent_cgroup = Some("firecracker".into());
    let jails = j.chroot_base_dir.join("firecracker");
    let cgroups = j.cgroup_root.join("firecracker");
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 1, Some(j), &control);
    let spec = fc_spec(&dir);
    let a = twin_id();
    driver.prepare(&a, &spec).await.expect("prepare");
    driver.start(&a).await.expect("start");
    let jail = jails.join(a.as_str()).join("root");
    for f in ["kernel", "rootfs", "scratch.img"] {
        assert!(jail.join(f).exists(), "{f} in the jail");
    }
    // The jailer makes the twin's cgroup; an unkillable VM keeps both it and the jail.
    std::fs::create_dir_all(cgroups.join(a.as_str())).expect("cgroup");
    control.proc(0).stubborn.store(true, Ordering::SeqCst);
    assert!(driver.destroy(&a).await.is_err());
    assert!(jail.exists() && cgroups.join(a.as_str()).exists());
    control.proc(0).stubborn.store(false, Ordering::SeqCst);
    driver.destroy(&a).await.expect("destroy");
    assert!(!jails.join(a.as_str()).exists());
    assert!(!cgroups.join(a.as_str()).exists());

    // What an earlier run left is listed and swept: a jail, a cgroup, a runtime directory.
    let b = second_id();
    std::fs::create_dir_all(jails.join(b.as_str()).join("root")).expect("jail");
    std::fs::create_dir_all(cgroups.join(b.as_str())).expect("cgroup");
    let owned = driver
        .owned_twins()
        .await
        .expect("list")
        .expect("supported");
    assert_eq!(owned, std::slice::from_ref(&b));
    driver.destroy(&b).await.expect("destroy an orphan");
    assert!(!jails.join(b.as_str()).exists());
    assert!(!cgroups.join(b.as_str()).exists());

    std::fs::create_dir_all(jails.join(b.as_str()).join("root")).expect("jail");
    std::fs::create_dir_all(cgroups.join(b.as_str())).expect("cgroup");
    assert_eq!(driver.sweep().await.expect("sweep"), 2);
    assert!(!jails.join(b.as_str()).exists());
    assert!(!cgroups.join(b.as_str()).exists());
}

// ---------------------------------------------------------------------------------------------
// What an earlier run left behind: real processes
// ---------------------------------------------------------------------------------------------

/// A process that looks to `/proc` like a VMM: `program` as its name, `args` as arguments.
/// It lives until its input is closed or it is killed.
struct Stand(Child);

impl Stand {
    fn new(program: &str, args: &[String]) -> Self {
        let child = Command::new("/bin/sh")
            .arg0(program)
            .args(["-c", "read x", "sh"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh");
        let mut stand = Self(child);
        stand.await_command_line(program, args);
        stand
    }

    /// `spawn` returns before the kernel has the new program's arguments in place: until then
    /// `/proc/<pid>/cmdline`, where the drivers look, reads empty. What an earlier run left
    /// behind has had them for long, so a stand-in is used only once it has its own.
    fn await_command_line(&mut self, program: &str, args: &[String]) {
        let expected: Vec<u8> = [program, "-c", "read x", "sh"]
            .into_iter()
            .chain(args.iter().map(String::as_str))
            .flat_map(|a| a.bytes().chain([0]))
            .collect();
        let path = format!("/proc/{}/cmdline", self.0.id());
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::fs::read(&path).ok().as_deref() != Some(expected.as_slice()) {
            assert!(self.running(), "the stand-in ended");
            assert!(Instant::now() < deadline, "the stand-in has no arguments");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn qemu(runtime: &Path, id: &TwinId) -> Self {
        let sock = runtime.join(id.as_str()).join("qmp.sock");
        Self::new(
            "qemu-system-x86_64",
            &[
                "-name".into(),
                format!("rsh-twin-{id}"),
                "-qmp".into(),
                format!("unix:{},server=on,wait=off", sock.display()),
            ],
        )
    }

    fn firecracker(runtime: &Path, id: &TwinId) -> Self {
        let sock = runtime.join(id.as_str()).join("api.sock");
        Self::new(
            "firecracker",
            &[
                "--api-sock".into(),
                sock.display().to_string(),
                "--id".into(),
                id.to_string(),
            ],
        )
    }

    fn running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }

    fn assert_killed(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(status)) = self.0.try_wait() {
                assert_eq!(status.signal(), Some(9), "{status}");
                return;
            }
            assert!(Instant::now() < deadline, "still running");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn leftovers_of_an_earlier_run(
    driver: &dyn TwinDriver,
    runtime: &Path,
    other_runtime: &Path,
    stand: fn(&Path, &TwinId) -> Stand,
) {
    let (a, b) = (twin_id(), second_id());
    std::fs::create_dir_all(runtime.join(a.as_str())).expect("dir");
    let mut left = stand(runtime, &a);
    // Another driver instance's VM, with another runtime directory: not ours.
    let mut foreign = stand(other_runtime, &b);

    let owned = driver
        .owned_twins()
        .await
        .expect("list")
        .expect("supported");
    assert_eq!(owned, std::slice::from_ref(&a));
    driver.destroy(&a).await.expect("destroy an orphan");
    left.assert_killed();
    assert!(!runtime.join(a.as_str()).exists());
    assert!(foreign.running());

    // Destroying by id never reaches into another instance either.
    driver.destroy(&b).await.expect("nothing of ours");
    assert!(foreign.running());

    // Without its directory the process is still found.
    let mut left = stand(runtime, &a);
    assert!(driver.sweep().await.expect("sweep") >= 1);
    left.assert_killed();
    assert!(foreign.running());
}

#[tokio::test]
async fn qemu_processes_of_an_earlier_run_are_found_and_killed() {
    let (_d, dir) = root();
    let runtime = dir.join("mine");
    std::fs::create_dir_all(&runtime).expect("dir");
    let driver = qemu_driver(&runtime, 1, &Control::default());
    leftovers_of_an_earlier_run(driver.as_ref(), &runtime, &dir.join("theirs"), Stand::qemu).await;
}

#[tokio::test]
async fn firecracker_processes_of_an_earlier_run_are_found_and_killed() {
    let (_d, dir) = root();
    let runtime = dir.join("mine");
    std::fs::create_dir_all(&runtime).expect("dir");
    let driver = fc_driver(&runtime, 1, None, &Control::default());
    leftovers_of_an_earlier_run(
        driver.as_ref(),
        &runtime,
        &dir.join("theirs"),
        Stand::firecracker,
    )
    .await;
}

fn pool(driver: Arc<dyn TwinDriver>, spec: TwinSpec) -> TwinPool {
    TwinPool::new(
        PoolConfig {
            kinds: vec![KindConfig {
                spec,
                warm: 0,
                max_twins: 1,
                session_time_limit_ms: 600_000,
                session_idle_limit_ms: 120_000,
                max_warm_age_ms: None,
                on_demand: false,
            }],
            max_total_twins: 1,
            probe_max_age_ms: 30_000,
            probe_timeout_ms: 1_000,
            allow_without_probes: false,
            destroy_attempts: 2,
            timeouts: DriverTimeouts::default(),
            quotas: Default::default(),
            replenish_parallelism: 1,
            state_file: None,
        },
        driver,
        Arc::new(TestEnv::default()),
        Arc::new(RecordingObserver::default()),
        vec![Arc::new(StaticProbe::healthy("c")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool")
}

/// The pool ends the VMs of an earlier run of its driver before it creates any.
#[tokio::test]
async fn the_pool_ends_vms_of_an_earlier_run() {
    let (_d, dir) = root();
    for firecracker in [false, true] {
        let runtime = dir.join(if firecracker { "fc" } else { "qemu" });
        std::fs::create_dir_all(&runtime).expect("dir");
        let id = twin_id();
        let (driver, spec, mut left): (Arc<dyn TwinDriver>, _, _) = if firecracker {
            (
                fc_driver(&runtime, 1, None, &Control::default()),
                fc_spec(&dir),
                Stand::firecracker(&runtime, &id),
            )
        } else {
            (
                qemu_driver(&runtime, 1, &Control::default()),
                qemu_spec(),
                Stand::qemu(&runtime, &id),
            )
        };
        let pool = pool(driver, spec);
        let report = pool.maintain().await;
        assert_eq!(report.orphans_destroyed, 1);
        left.assert_killed();
        pool.shutdown().await;
    }
}

// ---------------------------------------------------------------------------------------------
// Firecracker: slots, private disks and the boot configuration
// ---------------------------------------------------------------------------------------------

/// The configuration of a jailed driver over `n` slots whose namespaces are stand-in files.
fn slot_config(dir: &Path, n: u8) -> Option<FirecrackerDriverConfig> {
    let Some(j) = jailer(dir) else {
        eprintln!("skipped: the jailer needs a uid and gid other than 0");
        return None;
    };
    let slots = (0..n)
        .map(|i| {
            let netns = dir.join(format!("netns{i}"));
            std::fs::write(&netns, []).expect("netns stand-in");
            NetworkSlot {
                netns,
                tap: "tap0".into(),
                address: std::net::Ipv4Addr::new(10, 98, i, 2),
                uid: None,
                gid: None,
            }
        })
        .collect();
    Some(FirecrackerDriverConfig {
        firecracker_binary: "/usr/bin/firecracker".into(),
        runtime_dir: dir.join("run"),
        tap_devices: Vec::new(),
        slots,
        enable_pci: true,
        disk_reserve_mib: 0,
        api_timeout_ms: 400,
        health_hold_ms: 100,
        jailer: Some(j),
    })
}

fn slot_driver(
    dir: &Path,
    n: u8,
    control: &Control,
    change: impl FnOnce(&mut FirecrackerDriverConfig),
) -> Option<Arc<FirecrackerDriver>> {
    let mut config = slot_config(dir, n)?;
    change(&mut config);
    Some(Arc::new(
        FirecrackerDriver::with_launcher(config, Arc::new(control.clone())).expect("driver"),
    ))
}

/// A Debian-like kind: an initrd, a private root disk of 8 MiB named by `root=`, and a guest
/// that configures itself.
fn debian_spec(dir: &Path) -> TwinSpec {
    let mut spec = fc_spec(dir);
    let initrd = dir.join("initrd");
    std::fs::write(&initrd, "initrd").expect("initrd");
    let disk = dir.join("disk.img");
    let file = std::fs::File::create(&disk).expect("disk");
    file.set_len(8 << 20).expect("size");
    std::os::unix::fs::FileExt::write_all_at(&file, b"superblock", 1 << 20).expect("data");
    let BackendSpec::Firecracker(fc) = &mut spec.backend else {
        panic!("firecracker");
    };
    fc.scratch_drive_id = None;
    fc.source = FirecrackerSource::Boot {
        kernel_path: dir.join("vmlinux"),
        initrd_path: Some(initrd),
        rootfs_path: disk,
        rootfs: DiskMode::PrivateCopy,
        network_setup: NetworkSetup::Guest,
        base_boot_args: "root=/dev/vda1 ro console=ttyS0".into(),
    };
    spec.network = NetworkAttachment::default();
    spec
}

fn body(control: &Control, line: &str) -> Vec<serde_json::Value> {
    control
        .requests
        .lock()
        .iter()
        .filter(|(l, _)| l == line)
        .map(|(_, b)| serde_json::from_str(b).expect("json"))
        .collect()
}

#[tokio::test]
async fn two_twins_of_one_address_do_not_share_a_bridge() {
    let (_d, dir) = root();
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 2, None, &control);
    let spec = fc_spec(&dir);
    let (a, b) = (twin_id(), second_id());
    driver.prepare(&a, &spec).await.expect("prepare");
    let e = driver.prepare(&b, &spec).await.expect_err("same address");
    assert!(e.to_string().contains("10.77.0.10"), "{e}");
    assert!(e.to_string().contains("`slots`"), "{e}");
    assert_eq!(control.procs.lock().len(), 1, "nothing was launched");
    // Another address fits, and the address is free again with its twin gone.
    driver
        .prepare(&b, &readdressed(&spec, 11))
        .await
        .expect("another address");
    driver.destroy(&a).await.expect("destroy");
    driver.destroy(&b).await.expect("destroy");
    driver.prepare(&a, &spec).await.expect("free again");
    driver.destroy(&a).await.expect("destroy");
}

#[tokio::test]
async fn every_slot_serves_one_twin_at_a_time() {
    let (_d, dir) = root();
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 2, &control, |_| {}) else {
        return;
    };
    let spec = debian_spec(&dir);
    let (a, b) = (twin_id(), second_id());
    let c = TwinId::parse("twnfedcba9876543210").expect("id");
    driver.prepare(&a, &spec).await.expect("first");
    driver.prepare(&b, &spec).await.expect("second");
    let e = driver.prepare(&c, &spec).await.expect_err("two slots");
    assert!(e.to_string().contains("no free network slot"), "{e}");

    for (i, id) in [&a, &b].into_iter().enumerate() {
        let address = std::net::Ipv4Addr::new(10, 98, u8::try_from(i).expect("i"), 2);
        let endpoints = driver.endpoints(id).await.expect("endpoints");
        assert_eq!(endpoints[0].addr, (address, 8080).into());
        let identity = driver.network_identity(id).await.expect("identity");
        assert_eq!(identity.twin_address, Some(address.into()));
        assert_eq!(identity.source_addresses, [std::net::IpAddr::from(address)]);
        // The jailer enters the slot's namespace; the VMM is told to use PCI.
        let args = control.launches.lock()[i].clone();
        let netns = dir.join(format!("netns{i}")).display().to_string();
        assert_eq!(arg_after(&args, "--netns"), Some(netns));
        let separator = args.iter().position(|a| a == "--").expect("--");
        assert!(args[separator..].iter().any(|a| a == "--enable-pci"));
    }

    // The slot of a VM that will not die stays taken.
    control.proc(0).stubborn.store(true, Ordering::SeqCst);
    assert!(driver.destroy(&a).await.is_err());
    assert!(driver.prepare(&c, &spec).await.is_err());
    control.proc(0).stubborn.store(false, Ordering::SeqCst);
    driver.destroy(&a).await.expect("destroy");
    assert!(driver.network_identity(&a).await.is_none());
    driver.prepare(&c, &spec).await.expect("the slot is free");
    let endpoints = driver.endpoints(&c).await.expect("endpoints");
    assert_eq!(endpoints[0].addr.ip().to_string(), "10.98.0.2");

    // A slot that was never set up is refused before anything runs.
    driver.destroy(&c).await.expect("destroy");
    std::fs::remove_file(dir.join("netns0")).expect("remove");
    let e = driver.prepare(&a, &spec).await.expect_err("no namespace");
    assert!(e.to_string().contains("does not exist"), "{e}");
    driver.sweep().await.expect("sweep");
    assert!(!control.alive(1));
}

#[tokio::test]
async fn a_private_root_disk_is_the_twins_own() {
    use std::os::unix::fs::MetadataExt;
    let (_d, dir) = root();
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 2, &control, |_| {}) else {
        return;
    };
    let spec = debian_spec(&dir);
    let original = std::fs::read(dir.join("disk.img")).expect("disk");
    let (a, b) = (twin_id(), second_id());
    driver.prepare(&a, &spec).await.expect("prepare");
    driver.prepare(&b, &spec).await.expect("prepare");
    let jail = |id: &TwinId| dir.join("jails/firecracker").join(id.as_str()).join("root");
    let copy = jail(&a).join("rootfs");
    let meta = std::fs::metadata(&copy).expect("copy");
    assert_eq!((meta.len(), meta.mode() & 0o777), (8 << 20, 0o600));
    assert_ne!(
        meta.ino(),
        std::fs::metadata(dir.join("disk.img")).expect("disk").ino()
    );
    assert!(std::fs::read(&copy).expect("copy") == original);
    std::fs::write(&copy, b"scribbled").expect("write");
    assert!(std::fs::read(dir.join("disk.img")).expect("disk") == original);
    assert!(std::fs::read(jail(&b).join("rootfs")).expect("copy") == original);
    for f in ["kernel", "initrd"] {
        assert!(jail(&a).join(f).exists(), "{f}");
    }

    // What Firecracker is told.
    let drive = &body(&control, "PUT /drives/rootfs")[0];
    assert_eq!(drive["path_on_host"], "/rootfs");
    assert_eq!(
        drive["is_root_device"], false,
        "base_boot_args name the root"
    );
    assert_eq!(drive["is_read_only"], false);
    let boot = &body(&control, "PUT /boot-source")[0];
    assert_eq!(boot["initrd_path"], "/initrd");
    // The guest configures itself, and nothing else is added.
    assert_eq!(boot["boot_args"], "root=/dev/vda1 ro console=ttyS0");
    let macs: Vec<String> = body(&control, "PUT /network-interfaces/eth0")
        .iter()
        .map(|n| n["guest_mac"].as_str().expect("mac").to_owned())
        .collect();
    assert!(
        macs.iter().all(|m| m.starts_with("02:") && m.len() == 17),
        "{macs:?}"
    );
    assert_ne!(macs[0], macs[1]);
    assert!(body(&control, "PUT /mmds/config").is_empty());
    assert!(body(&control, "PUT /vsock").is_empty());

    driver.destroy(&a).await.expect("destroy");
    driver.destroy(&b).await.expect("destroy");
    assert!(!jail(&a).exists() && !jail(&b).exists());
}

#[tokio::test]
async fn a_disk_over_the_limit_or_without_room_is_refused() {
    let (_d, dir) = root();
    let control = Control::default();
    let spec = debian_spec(&dir);
    let left = || {
        std::fs::read_dir(dir.join("jails/firecracker"))
            .map(|d| d.count())
            .unwrap_or(0)
    };

    // 8 MiB of disk, 4 MiB allowed.
    let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
        return;
    };
    let mut small = spec.clone();
    small.limits.disk_mib = 4;
    let e = driver
        .prepare(&twin_id(), &small)
        .await
        .expect_err("too big");
    assert!(e.to_string().contains("disk_mib = 4"), "{e}");
    assert_eq!(left(), 0);
    driver
        .prepare(&twin_id(), &spec)
        .await
        .expect("the slot is free");
    driver.sweep().await.expect("sweep");

    // A reserve no disk has.
    drop(driver);
    let driver = slot_driver(&dir, 1, &control, |c| c.disk_reserve_mib = 1 << 40).expect("driver");
    let launched = control.procs.lock().len();
    for _ in 0..2 {
        let e = driver
            .prepare(&twin_id(), &spec)
            .await
            .expect_err("no room");
        assert!(e.to_string().contains("not enough free space"), "{e}");
    }
    assert_eq!(control.procs.lock().len(), launched, "nothing was launched");
    assert_eq!(left(), 0);
}

/// A pipe in place of an image: its copy waits until a writer opens it, which `Drop` does at
/// the latest, so that a failed test does not wait for ever.
struct Pipe(PathBuf);

impl Pipe {
    fn new(path: PathBuf) -> Self {
        let _ = std::fs::remove_file(&path);
        let status = Command::new("mkfifo").arg(&path).status().expect("mkfifo");
        assert!(status.success());
        Self(path)
    }

    /// Lets whoever waits to read it go on.
    fn release(&self) -> std::io::Result<std::fs::File> {
        std::os::unix::fs::OpenOptionsExt::custom_flags(
            std::fs::OpenOptions::new().write(true),
            i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).expect("flag"),
        )
        .open(&self.0)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

async fn appears(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(Instant::now() < deadline, "{} never came", path.display());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn jail_of(dir: &Path, id: &TwinId) -> PathBuf {
    dir.join("jails/firecracker").join(id.as_str()).join("root")
}

fn preparing(
    driver: &Arc<FirecrackerDriver>,
    id: &TwinId,
    spec: &TwinSpec,
) -> tokio::task::JoinHandle<Result<(), rsh_twin::TwinError>> {
    let (driver, id, spec) = (driver.clone(), id.clone(), spec.clone());
    tokio::spawn(async move { driver.prepare(&id, &spec).await })
}

fn destroying(
    driver: &Arc<FirecrackerDriver>,
    id: &TwinId,
) -> tokio::task::JoinHandle<Result<(), rsh_twin::TwinError>> {
    let (driver, id) = (driver.clone(), id.clone());
    tokio::spawn(async move { driver.destroy(&id).await })
}

/// The twin stays held while its files are made, also when its preparation is dropped: a
/// `destroy` that did not wait would remove a jail that is then filled again.
#[tokio::test]
async fn a_preparation_dropped_while_the_disk_is_copied_leaves_nothing() {
    let (_d, dir) = root();
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
        return;
    };
    let spec = debian_spec(&dir);
    let disk = Pipe::new(dir.join("disk.img"));
    let id = twin_id();
    let prepare = preparing(&driver, &id, &spec);
    // The initrd is made just before the disk.
    appears(&jail_of(&dir, &id).join("initrd")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    prepare.abort();
    assert!(prepare.await.is_err_and(|e| e.is_cancelled()));

    let destroy = destroying(&driver, &id);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !destroy.is_finished(),
        "destroyed while its files were being made"
    );
    let _writer = disk.release().expect("the copy waits for the pipe");
    destroy.await.expect("task").expect("destroy");
    assert!(!dir.join("jails/firecracker").join(id.as_str()).exists());
    assert!(!dir.join("run").join(id.as_str()).exists());
    assert!(control.procs.lock().is_empty(), "nothing was launched");
    let spec = debian_spec_with_new_disk(&dir);
    driver
        .prepare(&second_id(), &spec)
        .await
        .expect("the slot is free");
    driver.sweep().await.expect("sweep");
}

fn debian_spec_with_new_disk(dir: &Path) -> TwinSpec {
    std::fs::remove_file(dir.join("disk.img")).expect("pipe");
    debian_spec(dir)
}

/// A runtime whose one blocking thread the test can hold, to see what waits for it.
fn one_blocking_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("runtime")
}

/// Occupies the blocking thread, in its turn, until the returned sender is dropped.
fn hold_the_blocking_thread() -> std::sync::mpsc::Sender<()> {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = wait.recv();
    });
    release
}

/// `destroy` does not wait for the whole copy of a disk that it is about to remove.
#[test]
fn a_destroy_abandons_the_copy_under_way() {
    let (_d, dir) = root();
    let control = Control::default();
    one_blocking_thread().block_on(async {
        let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
            return;
        };
        let spec = debian_spec(&dir);
        let id = twin_id();
        // In the pool's queue: this hold, the making of the files, the second hold.
        let first = hold_the_blocking_thread();
        let prepare = preparing(&driver, &id, &spec);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let second = hold_the_blocking_thread();
        let destroy = destroying(&driver, &id);
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(first);
        tokio::time::timeout(Duration::from_secs(10), prepare)
            .await
            .expect("prepare ends")
            .expect("task")
            .expect_err("destroyed");
        // The removal waits behind the second hold: the jail is as the copy left it.
        let copy = jail_of(&dir, &id).join("rootfs");
        assert!(!copy.exists(), "the disk was copied after destroy");
        drop(second);
        destroy.await.expect("task").expect("destroy");
        assert!(!jail_of(&dir, &id).exists());
    });
}

#[test]
fn a_sweep_removes_jails_off_the_runtime() {
    let (_d, dir) = root();
    let control = Control::default();
    one_blocking_thread().block_on(async {
        let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
            return;
        };
        let orphan = jail_of(&dir, &second_id());
        std::fs::create_dir_all(&orphan).expect("jail");
        std::fs::write(orphan.join("rootfs"), "left behind").expect("disk");
        let hold = hold_the_blocking_thread();
        let mut sweep = driver.sweep();
        let early = tokio::time::timeout(Duration::from_millis(300), &mut sweep).await;
        assert!(early.is_err(), "removed on the runtime: {early:?}");
        assert!(orphan.exists());
        drop(hold);
        sweep.await.expect("sweep");
        assert!(!orphan.exists());
    });
}

#[tokio::test]
async fn a_sweep_leaves_the_files_and_processes_of_a_twin_it_could_not_end() {
    let (_d, dir) = root();
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
        return;
    };
    let id = twin_id();
    driver
        .prepare(&id, &debian_spec(&dir))
        .await
        .expect("prepare");
    control.proc(0).stubborn.store(true, Ordering::SeqCst);
    // A process that the sweep would take for this twin's, were the twin not on record.
    let base = dir.join("jails").display().to_string();
    let mut process = Stand::new(
        "firecracker",
        &[
            "--id".into(),
            id.to_string(),
            "--chroot-base-dir".into(),
            base,
        ],
    );
    assert!(driver.sweep().await.is_err());
    assert!(jail_of(&dir, &id).join("rootfs").exists(), "its disk");
    assert!(dir.join("run").join(id.as_str()).exists(), "its directory");
    assert!(process.running(), "its process");
    control.proc(0).stubborn.store(false, Ordering::SeqCst);
    driver.sweep().await.expect("sweep");
    process.assert_killed();
    assert!(!jail_of(&dir, &id).exists());
}

// The two tests that set the reserve from the free space do not run at once.
static FREE_SPACE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_mib(dir: &Path) -> u64 {
    let v = rustix::fs::statvfs(dir).expect("statvfs");
    (v.f_bavail * v.f_frsize) >> 20
}

/// `debian_spec` with a root disk of `mib` MiB, the first `data` of them written.
fn large_disk_spec(dir: &Path, mib: u32, data: u32) -> TwinSpec {
    let mut spec = debian_spec(dir);
    let mut disk = std::fs::File::create(dir.join("disk.img")).expect("disk");
    for _ in 0..data {
        std::io::Write::write_all(&mut disk, &vec![7u8; 1 << 20]).expect("data");
    }
    disk.set_len(u64::from(mib) << 20).expect("size");
    disk.sync_all().expect("sync");
    spec.limits.disk_mib = mib;
    spec
}

#[tokio::test]
async fn the_space_of_a_twin_that_is_gone_is_free_again() {
    let _alone = FREE_SPACE.lock().await;
    let (_d, dir) = root();
    let control = Control::default();
    // A hole: the disk may come to hold 1 GiB and takes nothing yet.
    let spec = large_disk_spec(&dir, 1024, 0);
    let free = free_mib(&dir);
    if free < 2048 {
        eprintln!("skipped: {free} MiB free");
        return;
    }
    // Room for one such disk, not for two.
    let Some(driver) = slot_driver(&dir, 2, &control, |c| c.disk_reserve_mib = free - 1536) else {
        return;
    };
    let (a, b) = (twin_id(), second_id());
    driver.prepare(&a, &spec).await.expect("one fits");
    let e = driver.prepare(&b, &spec).await.expect_err("not two");
    assert!(e.to_string().contains("not enough free space"), "{e}");
    driver.destroy(&a).await.expect("destroy");
    driver.prepare(&b, &spec).await.expect("free again");
    driver.sweep().await.expect("sweep");
}

/// A copy that has its own blocks takes no more than it holds already.
#[tokio::test]
async fn a_full_copy_is_not_counted_as_one_that_may_grow_again() {
    let _alone = FREE_SPACE.lock().await;
    let (_d, dir) = root();
    let control = Control::default();
    let spec = large_disk_spec(&dir, 128, 128);
    let free = free_mib(&dir);
    if free < 1024 {
        eprintln!("skipped: {free} MiB free");
        return;
    }
    // After the first copy, a second fits by 64 MiB; it would not if the first still counted.
    let Some(driver) = slot_driver(&dir, 2, &control, |c| c.disk_reserve_mib = free - 320) else {
        return;
    };
    driver.prepare(&twin_id(), &spec).await.expect("first");
    driver.prepare(&second_id(), &spec).await.expect("second");
    driver.sweep().await.expect("sweep");
}

#[tokio::test]
async fn the_writable_disks_of_a_twin_share_one_limit() {
    let (_d, dir) = root();
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
        return;
    };
    let file = |name: &str, len: u64| {
        let path = dir.join(name);
        std::fs::File::create(&path)
            .expect("file")
            .set_len(len)
            .expect("size");
        path
    };
    let private = |name: &str| JailFile {
        host_path: file(name, 8 << 20),
        jail_name: name.to_owned(),
        mode: DiskMode::PrivateCopy,
    };
    let mut spec = twin_spec(BackendSpec::Firecracker(FirecrackerSpec {
        source: FirecrackerSource::Snapshot {
            snapshot_path: file("state", 16),
            mem_path: file("memory", 16),
            baked_network: network(),
        },
        iface_id: "eth0".into(),
        guest_mac: None,
        scratch_drive_id: None,
        jail_files: vec![private("one.img"), private("two.img")],
    }));
    // Each fits in 12 MiB, the two do not.
    spec.limits.disk_mib = 12;
    let e = driver
        .prepare(&twin_id(), &spec)
        .await
        .expect_err("16 MiB of disks");
    assert!(e.to_string().contains("disk_mib = 12"), "{e}");
    spec.limits.disk_mib = 16;
    let id = twin_id();
    driver.prepare(&id, &spec).await.expect("they fit");
    for name in ["one.img", "two.img"] {
        assert!(jail_of(&dir, &id).join(name).exists(), "{name}");
    }
    driver.destroy(&id).await.expect("destroy");
}

#[tokio::test]
async fn a_twin_whose_files_or_cgroup_stay_keeps_its_slot() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, dir) = root();
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: permissions do not stop root");
        return;
    }
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 1, &control, |c| {
        if let Some(j) = &mut c.jailer {
            j.parent_cgroup = Some("own".into());
        }
    }) else {
        return;
    };
    let spec = debian_spec(&dir);
    let (a, b) = (twin_id(), second_id());
    let taken = |e: rsh_twin::TwinError| {
        assert!(e.to_string().contains("no free network slot"), "{e}");
    };

    // The jail cannot be removed from a directory that cannot be written.
    driver.prepare(&a, &spec).await.expect("prepare");
    let jails = dir.join("jails/firecracker");
    let mode = |m| std::fs::set_permissions(&jails, std::fs::Permissions::from_mode(m));
    mode(0o500).expect("read only");
    let destroyed = driver.destroy(&a).await;
    let second = driver.prepare(&b, &spec).await;
    mode(0o755).expect("writable");
    assert!(destroyed.is_err(), "the jail is still there");
    taken(second.expect_err("the slot is not free"));
    driver.destroy(&a).await.expect("destroy");

    // A cgroup that is not empty cannot be removed either.
    driver.prepare(&b, &spec).await.expect("the slot is free");
    let cgroup = dir.join("cgroup/own").join(b.as_str());
    std::fs::create_dir_all(&cgroup).expect("cgroup");
    std::fs::write(cgroup.join("busy"), "").expect("file");
    assert!(driver.destroy(&b).await.is_err());
    taken(driver.prepare(&a, &spec).await.expect_err("not free"));
    std::fs::remove_file(cgroup.join("busy")).expect("remove");
    driver.destroy(&b).await.expect("destroy");
    driver.prepare(&a, &spec).await.expect("the slot is free");
    driver.destroy(&a).await.expect("destroy");
}

#[tokio::test]
async fn one_driver_holds_its_directories() {
    let (_d, dir) = root();
    let control = Control::default();
    let Some(config) = slot_config(&dir, 1) else {
        return;
    };
    let new = |config: &FirecrackerDriverConfig| {
        FirecrackerDriver::with_launcher(config.clone(), Arc::new(control.clone()))
    };
    let first = new(&config).expect("first");
    // The same directories, either of them alone.
    let mut own_runtime = config.clone();
    own_runtime.runtime_dir = dir.join("run2");
    let mut own_jails = config.clone();
    if let Some(j) = &mut own_jails.jailer {
        j.chroot_base_dir = dir.join("jails2");
    }
    for c in [&config, &own_runtime, &own_jails] {
        let e = new(c).expect_err("held").to_string();
        assert!(e.contains("held by another Firecracker driver"), "{e}");
    }
    drop(first);
    new(&config).expect("free once the first is gone");
    // One directory for both is one driver's, not two holders of it.
    let mut one = config.clone();
    if let Some(j) = &mut one.jailer {
        j.chroot_base_dir = one.runtime_dir.clone();
    }
    new(&one).expect("one directory");
}

#[tokio::test]
async fn each_instance_has_cgroups_of_its_own() {
    let (_d, dir) = root();
    let (one, two) = (dir.join("one"), dir.join("two"));
    std::fs::create_dir_all(&one).expect("dir");
    std::fs::create_dir_all(&two).expect("dir");
    let cgroup_root = dir.join("cgroup");
    let control = Control::default();
    let shared_root = |c: &mut FirecrackerDriverConfig| {
        if let Some(j) = &mut c.jailer {
            j.cgroup_root = cgroup_root.clone();
        }
    };
    let (Some(a), Some(b)) = (
        slot_driver(&one, 1, &control, shared_root),
        slot_driver(&two, 1, &control, shared_root),
    ) else {
        return;
    };
    let (id_a, id_b) = (twin_id(), second_id());
    a.prepare(&id_a, &debian_spec(&one)).await.expect("prepare");
    b.prepare(&id_b, &debian_spec(&two)).await.expect("prepare");
    let parent = |i: usize| arg_after(&control.launches.lock()[i], "--parent-cgroup");
    let (of_a, of_b) = (parent(0).expect("named"), parent(1).expect("named"));
    assert_ne!(of_a, of_b);
    // What the jailer makes for the first instance's twin is no orphan of the second's.
    let cgroup = cgroup_root.join(of_a).join(id_a.as_str());
    std::fs::create_dir_all(&cgroup).expect("cgroup");
    let owned = b.owned_twins().await.expect("list").expect("supported");
    assert_eq!(owned, std::slice::from_ref(&id_b));
    b.sweep().await.expect("sweep");
    assert!(cgroup.exists());
    a.sweep().await.expect("sweep");
    assert!(!cgroup.exists());
}

#[tokio::test]
async fn the_jail_gets_a_copy_of_what_its_user_owns() {
    use std::os::unix::fs::MetadataExt;
    let (_d, dir) = root();
    let Some(j) = jailer(&dir) else {
        eprintln!("skipped: the jailer needs a uid and gid other than 0");
        return;
    };
    // The jail's user is this test's, which owns the images and could write them.
    let driver = fc_driver(&dir.join("run"), 1, Some(j), &Control::default());
    let id = twin_id();
    driver.prepare(&id, &fc_spec(&dir)).await.expect("prepare");
    let ino = |p: PathBuf| std::fs::metadata(p).expect("file").ino();
    for (inside, outside) in [("kernel", "vmlinux"), ("rootfs", "rootfs.ext4")] {
        assert_ne!(
            ino(jail_of(&dir, &id).join(inside)),
            ino(dir.join(outside)),
            "{inside} is the original itself"
        );
    }
    driver.destroy(&id).await.expect("destroy");
}

/// Needs root, to make files of several owners.
#[tokio::test]
async fn an_image_is_linked_only_when_the_jail_cannot_write_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: files of several owners need root");
        return;
    }
    const JAIL: u32 = 65010;
    let (_d, dir) = root();
    let mut j: JailerConfig =
        serde_json::from_value(serde_json::json!({ "uid": JAIL, "gid": JAIL })).expect("jailer");
    j.chroot_base_dir = dir.join("jails");
    j.cgroup_root = dir.join("cgroup");
    let driver = fc_driver(&dir.join("run"), 1, Some(j), &Control::default());
    // (owner, group, mode, linked)
    for (owner, group, mode, linked) in [
        (0, 0, 0o644, true),
        (0, JAIL, 0o640, true),
        (0, 0, 0o666, false),
        (0, JAIL, 0o660, false),
        (JAIL, 0, 0o444, false),
        (0, 0, 0o600, false),
    ] {
        let spec = fc_spec(&dir);
        let image = dir.join("vmlinux");
        chown(&image, Some(owner), Some(group)).expect("chown");
        std::fs::set_permissions(&image, std::fs::Permissions::from_mode(mode)).expect("mode");
        let id = twin_id();
        driver.prepare(&id, &spec).await.expect("prepare");
        let jailed = std::fs::metadata(jail_of(&dir, &id).join("kernel")).expect("kernel");
        let original = std::fs::metadata(&image).expect("image");
        assert_eq!(
            jailed.ino() == original.ino(),
            linked,
            "{owner}:{group} {mode:o}"
        );
        // Closing the jail leaves the original as it was.
        assert_eq!(
            (original.uid(), original.gid(), original.mode() & 0o777),
            (owner, group, mode)
        );
        driver.destroy(&id).await.expect("destroy");
        std::fs::remove_file(image).expect("remove");
    }
}

#[tokio::test]
async fn a_slot_with_a_user_of_its_own_runs_as_it() {
    let (_d, dir) = root();
    let control = Control::default();
    let mut me = (0, 0);
    // The jailer's user is another. Without root only the test's own can be given files, so
    // the slot names that one.
    let Some(driver) = slot_driver(&dir, 1, &control, |c| {
        if let Some(j) = &mut c.jailer {
            me = (j.uid, j.gid);
            j.uid += 1;
            j.gid += 1;
        }
        c.slots[0].uid = Some(me.0);
        c.slots[0].gid = Some(me.1);
    }) else {
        return;
    };
    let id = twin_id();
    driver
        .prepare(&id, &debian_spec(&dir))
        .await
        .expect("prepare");
    let args = control.launches.lock()[0].clone();
    assert_eq!(arg_after(&args, "--uid"), Some(me.0.to_string()));
    assert_eq!(arg_after(&args, "--gid"), Some(me.1.to_string()));
    driver.destroy(&id).await.expect("destroy");
}

#[tokio::test]
async fn a_guest_that_configures_itself_has_the_kinds_route() {
    let (_d, dir) = root();
    let driver = fc_driver(&dir.join("run"), 1, None, &Control::default());
    let mut spec = debian_spec(&dir);
    let bare = driver.capabilities(&spec);
    assert!(!bare.default_route && !bare.dns);
    spec.network = network();
    let routed = driver.capabilities(&spec);
    assert!(routed.default_route && routed.dns, "{routed:?}");
}

#[tokio::test]
async fn a_vm_that_ends_by_itself_is_noticed() {
    let (_d, dir) = root();
    let control = Control::default();
    let driver = fc_driver(&dir.join("run"), 1, None, &control);
    let id = twin_id();
    driver.prepare(&id, &fc_spec(&dir)).await.expect("prepare");
    driver.start(&id).await.expect("start");
    let early = tokio::time::timeout(Duration::from_millis(600), driver.watch(&id)).await;
    assert!(early.is_err(), "{early:?}");
    control.proc(0).alive.store(false, Ordering::SeqCst);
    let why = tokio::time::timeout(Duration::from_secs(5), driver.watch(&id))
        .await
        .expect("noticed");
    assert!(why.contains("ended"), "{why}");
    driver.destroy(&id).await.expect("destroy");
}

// ---------------------------------------------------------------------------------------------
// Bounded overlays
// ---------------------------------------------------------------------------------------------

/// The fake VMM backed by a real process, so that there is a pid to put a limit on.
#[derive(Default)]
struct Backed {
    control: Control,
    pids: Mutex<Vec<u32>>,
}

struct BackedProcess {
    fake: Box<dyn VmmProcess>,
    child: Child,
}

impl VmmProcess for BackedProcess {
    fn is_running(&mut self) -> bool {
        self.fake.is_running()
    }
    fn kill(&mut self) -> BoxFuture<'_, ()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.fake.kill()
    }
    fn pid(&self) -> Option<u32> {
        Some(self.child.id())
    }
}

impl VmmLauncher for Backed {
    fn launch(&self, program: &Path, args: &[OsString]) -> std::io::Result<Box<dyn VmmProcess>> {
        let fake = self.control.launch(program, args)?;
        let child = Command::new("/bin/sleep").arg("600").spawn()?;
        self.pids.lock().push(child.id());
        Ok(Box::new(BackedProcess { fake, child }))
    }
}

fn overlay_driver(runtime: &Path, qemu_img: &str, launcher: Arc<dyn VmmLauncher>) -> QemuDriver {
    QemuDriver::with_launcher(
        QemuDriverConfig {
            qemu_binary: "/usr/bin/qemu-system-x86_64".into(),
            runtime_dir: runtime.to_owned(),
            network: QemuNetworkMode::Tap { devices: taps(1) },
            qmp_timeout_ms: 400,
            job_poll_ms: 5,
            restore_timeout_ms: 2_000,
            health_hold_ms: 100,
            qemu_img_binary: qemu_img.into(),
            bounded_overlays: true,
            tc_binary: None,
        },
        launcher,
    )
    .expect("driver")
}

async fn unhealthy_because(driver: &dyn TwinDriver, id: &TwinId) -> String {
    match driver.health(id).await.expect("health") {
        rsh_twin::driver::TwinHealth::Unhealthy { reason } => reason,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_overlay_bound_is_set_on_the_process_and_checked_by_health() {
    let (_d, runtime) = root();
    let launcher = Arc::new(Backed::default());
    let driver = overlay_driver(&runtime, "/bin/true", launcher.clone());
    let spec = qemu_spec();
    let id = twin_id();
    driver.prepare(&id, &spec).await.expect("prepare");
    let bound = rsh_twin::driver::qemu::overlay_bound_bytes(spec.limits.disk_mib);
    assert_eq!(bound, 20 * 1024 * 1024);
    let pid = launcher.pids.lock()[0];
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("limits");
    let fsize: Vec<&str> = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max file size"))
        .expect("line")
        .split_whitespace()
        .collect();
    assert_eq!(fsize[..2], [bound.to_string(), bound.to_string()]);

    let overlay = runtime.join(id.as_str()).join("overlay.qcow2");
    // No overlay: the disk is not what it seems.
    assert!(unhealthy_because(&driver, &id).await.contains("overlay"));
    let file = std::fs::File::create(&overlay).expect("overlay");
    file.set_len(bound).expect("size");
    let at_bound = unhealthy_because(&driver, &id).await;
    assert!(at_bound.starts_with("service "), "{at_bound}");
    file.set_len(bound + 1).expect("size");
    assert!(
        unhealthy_because(&driver, &id)
            .await
            .contains("over its bound")
    );
    driver.destroy(&id).await.expect("destroy");
    assert!(!overlay.exists());
}

#[tokio::test]
async fn a_twin_whose_disk_cannot_be_bounded_does_not_run() {
    let (_d, runtime) = root();
    let spec = qemu_spec();

    // `qemu-img` fails: nothing is launched.
    let launcher = Arc::new(Backed::default());
    let driver = overlay_driver(&runtime, "/bin/false", launcher.clone());
    let e = driver
        .prepare(&twin_id(), &spec)
        .await
        .expect_err("no overlay");
    assert!(e.to_string().contains("qemu-img"), "{e}");
    assert!(launcher.pids.lock().is_empty());
    assert_eq!(std::fs::read_dir(&runtime).expect("dir").count(), 0);

    // The process has no pid to limit: it is killed, and the tap is free again.
    let control = Control::default();
    let driver = overlay_driver(&runtime, "/bin/true", Arc::new(control.clone()));
    for attempt in 0..2 {
        let e = driver.prepare(&twin_id(), &spec).await.expect_err("no pid");
        assert!(e.to_string().contains("cannot bound"), "{e}");
        assert!(!control.alive(attempt));
    }
    assert_eq!(std::fs::read_dir(&runtime).expect("dir").count(), 0);
}
