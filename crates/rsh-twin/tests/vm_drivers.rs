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
    JailerConfig, NetworkSetup, NetworkSlot,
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
    let Some(j) = jailer(&dir) else {
        eprintln!("skipped: the jailer needs a uid and gid other than 0");
        return;
    };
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

/// A jailed driver over `n` slots whose namespaces are stand-in files.
fn slot_driver(
    dir: &Path,
    n: u8,
    control: &Control,
    change: impl FnOnce(&mut FirecrackerDriverConfig),
) -> Option<Arc<FirecrackerDriver>> {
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
            }
        })
        .collect();
    let mut config = FirecrackerDriverConfig {
        firecracker_binary: "/usr/bin/firecracker".into(),
        runtime_dir: dir.join("run"),
        tap_devices: Vec::new(),
        slots,
        enable_pci: true,
        disk_reserve_mib: 0,
        api_timeout_ms: 400,
        health_hold_ms: 100,
        jailer: Some(j),
    };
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

#[tokio::test]
async fn a_preparation_dropped_while_the_disk_is_copied_leaves_nothing() {
    let (_d, dir) = root();
    let control = Control::default();
    let Some(driver) = slot_driver(&dir, 1, &control, |_| {}) else {
        return;
    };
    let spec = debian_spec(&dir);
    // Data enough for the copy to outlast the caller's patience.
    std::fs::write(dir.join("disk.img"), vec![7u8; 8 << 20]).expect("disk");
    let id = twin_id();
    let _ = tokio::time::timeout(Duration::from_millis(1), driver.prepare(&id, &spec)).await;
    driver.destroy(&id).await.expect("destroy");
    assert!(!dir.join("jails/firecracker").join(id.as_str()).exists());
    assert!(!dir.join("run").join(id.as_str()).exists());
    assert!(
        control
            .procs
            .lock()
            .iter()
            .all(|p| !p.alive.load(Ordering::SeqCst))
    );
    driver
        .prepare(&second_id(), &spec)
        .await
        .expect("the slot is free");
    driver.sweep().await.expect("sweep");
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
