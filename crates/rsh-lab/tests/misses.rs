//! The learning loop: an export of misses becomes probes, and they are only ever sent to a
//! reference started for the run with no network at all. Docker is stood in for by the
//! answers it would give; `isolation_docker.rs` asks the real one.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::ShiftEnv;
use rsh_base::Env;
use rsh_lab::LabError;
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::rig::{RigConfig, RunIds, run_probe};
use rsh_lab::capture::store::Capture;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::load_set;
use rsh_lab::isolation::{Connecting, Docker, Plan, RELAY_IMAGE, Reaper, RigStream, Route};
use rsh_lab::misses;
use rsh_lab::target::{TargetDef, load_target};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn store(objects: &Path, bytes: &[u8]) -> String {
    let name = sha(bytes);
    std::fs::write(objects.join(&name), bytes).unwrap();
    name
}

fn miss(id: &str, protocol: &str, sha: Option<&str>, count: u64) -> Value {
    json!({
        "id": id,
        "profile": "illustrative-web@1",
        "reason": "no_route",
        "count": count,
        "status": "open",
        "request": {"protocol": protocol, "excerpt": "…", "request_sha256": sha},
    })
}

/// Bytes that would be a corpus placeholder or an escape if anything read them as text.
const HOSTILE: &[u8] = b"GET /{{fact:host}}/\\x41 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n";

#[test]
fn records_are_deduplicated_bounded_and_left_out_with_a_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let objects = tmp.path();
    let a = store(objects, HOSTILE);
    let b = store(objects, b"GET /b HTTP/1.1\r\n\r\n");
    let big = store(objects, &vec![b'a'; 70 * 1024]);
    let wrong = sha(b"something else");
    std::fs::write(objects.join(&wrong), b"not those bytes").unwrap();
    let document = json!({"items": [
        miss("m1", "http", Some(&a), 2),
        miss("m2", "HTTP", Some(&b), 7),
        miss("m3", "http", Some(&a), 1),
        miss("m4", "ssh", Some(&a), 100),
        miss("m5", "http", None, 1),
        miss("m6", "http", Some("../../../etc/passwd"), 1),
        miss("m7", "http", Some(&sha(b"never stored")), 1),
        miss("m8", "http", Some(&big), 1),
        miss("m9", "http", Some(&wrong), 1),
        {"not": "a miss"},
    ]});
    let text = serde_json::to_vec(&document).unwrap();
    let (records, unreadable) = misses::parse_misses(&text).unwrap();
    assert_eq!((records.len(), unreadable), (9, 1));
    let (probes, report) = misses::select(&records, objects, 10);
    assert_eq!(probes.len(), 2);
    // The most seen first.
    assert_eq!(
        (probes[0].sha256.as_str(), probes[0].count),
        (b.as_str(), 7)
    );
    assert_eq!(
        (probes[1].sha256.as_str(), probes[1].count),
        (a.as_str(), 3)
    );
    assert_eq!(probes[1].misses, ["m1", "m3"]);
    assert_eq!(report.duplicates, 1);
    assert_eq!(
        report.skipped,
        BTreeMap::from([
            ("not an HTTP request".to_owned(), 1),
            ("raw request not kept".to_owned(), 1),
            ("request_sha256 is not a SHA-256".to_owned(), 1),
            ("raw request not found".to_owned(), 1),
            ("raw request too large".to_owned(), 1),
            ("raw request does not match its SHA-256".to_owned(), 1),
        ])
    );
    let (probes, report) = misses::select(&records, objects, 1);
    assert_eq!(probes.len(), 1);
    assert_eq!(report.skipped["over the probe limit"], 5);

    // The generated set holds the bytes as they are: nothing is expanded.
    let (probes, _) = misses::select(&records, objects, 10);
    let dir = misses::write_probe_set(&tmp.path().join("corpus"), "misses", &probes).unwrap();
    let set = load_set(&dir).unwrap();
    assert_eq!(set.probes.len(), 2);
    let sent: Vec<&[u8]> = set
        .probes
        .iter()
        .flat_map(|p| &p.steps)
        .filter_map(|s| match s {
            rsh_lab::corpus::Step::SendBytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .collect();
    assert!(sent.contains(&HOSTILE));
    assert!(misses::write_probe_set(tmp.path(), "../out", &probes).is_err());

    // The same records, one per line and as a bare array.
    let items = document["items"].as_array().unwrap();
    let lines: Vec<u8> = items
        .iter()
        .flat_map(|v| {
            let mut l = serde_json::to_vec(v).unwrap();
            l.push(b'\n');
            l
        })
        .collect();
    assert_eq!(misses::parse_misses(&lines).unwrap().0.len(), 9);
    let array = serde_json::to_vec(items).unwrap();
    assert_eq!(misses::parse_misses(&array).unwrap().0.len(), 9);
    assert!(misses::parse_misses(b"{\"total\": 3}").is_err());
    assert!(misses::parse_misses(b"not json").is_err());
}

/// Docker as it would answer for a run: three containers, whose descriptions a test changes.
struct Mock {
    local: bool,
    definition: Value,
    /// Identifier (`id-netns`, `id-ref`, `id-relay`) → `docker inspect`.
    containers: Mutex<BTreeMap<String, Value>>,
    runs: Mutex<Vec<Vec<String>>>,
    removed: Arc<Mutex<Vec<String>>>,
    /// Where a connection "inside the namespace" really goes.
    reference: u16,
}

const IMAGE: &str = "illustrative/web@sha256:11";
const IMAGE_ID: &str = "sha256:aaaa";
const SERVER: &str = "10.231.250.10";

struct Removed(Arc<Mutex<Vec<String>>>, Vec<String>);

impl Reaper for Removed {}

impl Drop for Removed {
    fn drop(&mut self) {
        self.0.lock().unwrap().extend(self.1.iter().cloned());
    }
}

impl Docker for Mock {
    fn is_local(&self) -> Result<(), LabError> {
        self.local
            .then_some(())
            .ok_or_else(|| LabError::Invalid("refusing to send attacker requests: remote".into()))
    }

    fn definition(&self, _: &Path) -> Result<Value, LabError> {
        Ok(self.definition.clone())
    }

    fn image(&self, image: &str) -> Result<Value, LabError> {
        assert_eq!(image, IMAGE);
        Ok(json!({"Id": IMAGE_ID}))
    }

    fn run(&self, args: &[String]) -> Result<String, LabError> {
        self.runs.lock().unwrap().push(args.to_vec());
        let at = args.iter().position(|a| a == "--name").unwrap();
        let role = args[at + 1].rsplit('-').next().unwrap().to_owned();
        Ok(format!("id-{role}"))
    }

    fn exec(&self, _: &str, _: &[String]) -> Result<bool, LabError> {
        Ok(true)
    }

    fn container(&self, name: &str) -> Result<Value, LabError> {
        self.containers
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| LabError::Invalid(format!("no container {name}")))
    }

    fn containers(&self, _: &[String]) -> Result<Vec<String>, LabError> {
        Ok(Vec::new())
    }

    fn reaper(&self, names: &[String]) -> Result<Box<dyn Reaper>, LabError> {
        Ok(Box::new(Removed(self.removed.clone(), names.to_vec())))
    }

    fn connect<'a>(&'a self, relay: &'a str, from: Ipv4Addr, to: SocketAddrV4) -> Connecting<'a> {
        assert_eq!(relay, "id-relay");
        assert_eq!(to, SocketAddrV4::new(SERVER.parse().unwrap(), 80));
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect(("127.0.0.1", self.reference)).await?;
            let s: Box<dyn RigStream> = Box::new(s);
            Ok((s, SocketAddr::from((from, 40000))))
        })
    }
}

fn merge(into: &mut Value, from: Value) {
    match (into, from) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k).or_insert(Value::Null), v);
            }
        }
        (a, b) => *a = b,
    }
}

/// `tmp/lab/refs/web/{compose.yaml,a/target.yaml,site/}`: what a plan is read from.
struct LabDir {
    _tmp: tempfile::TempDir,
    target: PathBuf,
    site: PathBuf,
    root: PathBuf,
}

impl LabDir {
    fn new(port: u16) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = root.join("lab/refs/web");
        let site = dir.join("site");
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(dir.join("compose.yaml"), "services: {}\n").unwrap();
        let target = dir.join("a/target.yaml");
        std::fs::write(
            &target,
            format!(
                "ref: illustrative\nvariant: A\nhost: www.example.test\n\
                 product:\n  deployment: {{ service: web, internal_http: \"web:80\" }}\n\
                 services:\n  http: {{ host: \"127.0.0.1\", port: {port} }}\n\
                 facts:\n  addresses: {{ server: \"{SERVER}\", client_seen_by_server: \
                 \"10.231.250.2\" }}\n"
            ),
        )
        .unwrap();
        Self {
            _tmp: tmp,
            target,
            site,
            root,
        }
    }

    fn definition(&self) -> Value {
        json!({"services": {"web": {
            "image": IMAGE, "restart": "no", "cap_drop": ["NET_RAW"], "mem_limit": "67108864",
            "command": null, "entrypoint": null, "hostname": "web01",
            "environment": {"GREETING": "a$$b"},
            "volumes": [{"type": "bind", "source": self.site, "target": "/srv",
                         "read_only": true, "bind": {}}],
            "networks": {"lab": {"aliases": ["www.example.test"]}},
            "healthcheck": {"test": ["CMD", "true"]},
        }}})
    }

    fn inspect(&self, id: &str) -> Value {
        let netns = id == "id-netns";
        let reference = id == "id-ref";
        json!({
            "Id": id,
            "Image": if reference { IMAGE_ID } else { "sha256:bbbb" },
            "State": {"Running": true, "StartedAt": "2026-12-22T10:00:00Z"},
            "Config": {"Image": if reference { IMAGE } else { RELAY_IMAGE },
                       "Env": ["HTTP_PROXY=", "PATH=/bin"]},
            "HostConfig": {
                "Privileged": false,
                "NetworkMode": if netns { "none" } else { "container:id-netns" },
                "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "",
                "CgroupnsMode": "private",
                "CapAdd": if netns { json!(["CAP_NET_ADMIN"]) } else { Value::Null },
                "CapDrop": if reference { json!(["CAP_NET_RAW"]) } else { json!(["ALL"]) },
                "SecurityOpt": ["no-new-privileges"],
                "ReadonlyRootfs": !reference,
                "Memory": 67108864u64,
                "Ulimits": [{"Name": "core", "Soft": 1, "Hard": 1}],
                "Devices": [], "DeviceRequests": null, "DeviceCgroupRules": null,
                "ExtraHosts": if netns { json!([format!("web:{SERVER}")]) } else { Value::Null },
                "Links": null, "VolumesFrom": null, "Sysctls": null, "GroupAdd": null,
                "PortBindings": {},
            },
            "Mounts": if reference {
                json!([{"Type": "bind", "Source": self.site, "Destination": "/srv", "RW": false}])
            } else {
                json!([])
            },
            "NetworkSettings": {
                "Networks": if netns { json!({"none": {}}) } else { json!({}) },
                "Ports": {},
            },
        })
    }

    fn mock(&self, reference: u16) -> Mock {
        Mock {
            local: true,
            definition: self.definition(),
            containers: Mutex::new(
                ["id-netns", "id-ref", "id-relay"]
                    .iter()
                    .map(|id| ((*id).to_owned(), self.inspect(id)))
                    .collect(),
            ),
            runs: Mutex::default(),
            removed: Arc::default(),
            reference,
        }
    }

    fn def(&self) -> TargetDef {
        load_target(&self.target).unwrap()
    }

    fn plan(&self, mock: &Mock) -> Result<Plan, LabError> {
        Plan::from_lab(
            mock,
            &self.target,
            &self.def(),
            &BTreeSet::from(["http".to_owned()]),
        )
    }

    fn start(&self, mock: Arc<Mock>) -> Result<Route, LabError> {
        let plan = self.plan(&mock)?;
        Route::start(mock, plan, ShiftEnv::new().as_ref())
    }
}

fn refusal(e: LabError, why: &str) {
    let e = e.to_string();
    assert!(
        e.contains("refusing to send attacker requests"),
        "{why}: {e}"
    );
    assert!(e.contains(why), "{why}: {e}");
}

#[test]
fn a_run_starts_three_containers_without_network_and_removes_them() {
    let lab = LabDir::new(1);
    let mock = Arc::new(lab.mock(1));
    let route = lab.start(mock.clone()).unwrap();
    assert!(route.covers("http"));
    assert!(!route.covers("https"));
    assert_eq!(
        route.address("http").unwrap().to_string(),
        format!("{SERVER}:80")
    );
    route.check().unwrap();
    let runs = mock.runs.lock().unwrap().clone();
    assert_eq!(runs.len(), 3);
    let has = |run: &[String], words: &[&str]| {
        run.windows(words.len())
            .any(|w| w.iter().zip(words).all(|(a, b)| a == b))
    };
    let checkout = format!("rshlab.checkout={}", lab.root.display());
    for run in &runs {
        assert!(has(run, &["--pull", "never"]), "{run:?}");
        assert!(has(run, &["--ulimit", "core=1:1"]), "{run:?}");
        assert!(
            has(run, &["--security-opt", "no-new-privileges"]),
            "{run:?}"
        );
        assert!(has(run, &["--label", &checkout]), "{run:?}");
        assert!(has(run, &["-e", "HTTP_PROXY="]), "{run:?}");
        assert!(
            !run.iter().any(|a| a == "-p" || a == "--publish"),
            "{run:?}"
        );
    }
    let (netns, reference, relay) = (&runs[0], &runs[1], &runs[2]);
    assert!(has(netns, &["--network", "none"]));
    assert!(has(netns, &["--dns", "192.0.2.1"]));
    assert!(has(
        netns,
        &["--add-host", &format!("www.example.test:{SERVER}")]
    ));
    for sharer in [reference, relay] {
        assert!(has(sharer, &["--network", "container:id-netns"]));
    }
    assert!(has(reference, &["--cap-drop", "NET_RAW"]));
    assert!(has(reference, &["-e", "GREETING=a$b"]));
    let mount = format!(
        "type=bind,source={},target=/srv,readonly",
        lab.site.display()
    );
    assert!(has(reference, &["--mount", &mount]));
    assert!(has(relay, &["--cap-drop", "ALL"]));
    assert!(has(relay, &["--user", "65534:65534"]));
    assert!(has(relay, &["--read-only"]));
    assert!(mock.removed.lock().unwrap().is_empty());
    drop(route);
    assert_eq!(mock.removed.lock().unwrap().len(), 3);
}

/// Every way a container of the run could be other than what it must be: which containers it
/// applies to, the change, and what the refusal says.
fn forbidden() -> Vec<(&'static [&'static str], Value, &'static str)> {
    const ALL: &[&str] = &["id-netns", "id-ref", "id-relay"];
    const SHARERS: &[&str] = &["id-ref", "id-relay"];
    const OWN: &[&str] = &["id-netns", "id-relay"];
    let host = |k: &str, v: Value| json!({"HostConfig": {k: v}});
    let mut out: Vec<(&'static [&'static str], Value, &'static str)> = vec![
        (ALL, json!({"State": {"Running": false}}), "is not running"),
        (ALL, host("Privileged", json!(true)), "is privileged"),
        (
            &["id-netns"],
            host("NetworkMode", json!("bridge")),
            "has a network",
        ),
        (
            &["id-netns"],
            host("NetworkMode", json!("host")),
            "has a network",
        ),
        (
            &["id-netns"],
            json!({"NetworkSettings": {"Networks": {"edge": {}}}}),
            "has a network",
        ),
        (
            SHARERS,
            host("NetworkMode", json!("bridge")),
            "not in the namespace",
        ),
        (
            SHARERS,
            host("NetworkMode", json!("container:other")),
            "not in the namespace",
        ),
        (
            SHARERS,
            json!({"NetworkSettings": {"Networks": {"edge": {}}}}),
            "not in the namespace",
        ),
        (
            ALL,
            host("Devices", json!([{"PathOnHost": "/dev/kmsg"}])),
            "Devices",
        ),
        (
            ALL,
            host("DeviceRequests", json!([{"Driver": "x"}])),
            "DeviceRequests",
        ),
        (
            ALL,
            host("DeviceCgroupRules", json!(["c 1:1 rwm"])),
            "DeviceCgroupRules",
        ),
        (ALL, host("Links", json!(["/other:web"])), "Links"),
        (ALL, host("VolumesFrom", json!(["other"])), "VolumesFrom"),
        (
            ALL,
            host("Sysctls", json!({"net.ipv4.ip_forward": "1"})),
            "Sysctls",
        ),
        (ALL, host("GroupAdd", json!(["docker"])), "GroupAdd"),
        (
            ALL,
            host("PortBindings", json!({"80/tcp": [{}]})),
            "PortBindings",
        ),
        (
            ALL,
            json!({"NetworkSettings": {"Ports": {"80/tcp": [{"HostPort": "80"}]}}}),
            "publishes a port",
        ),
        (
            ALL,
            host("ExtraHosts", json!(["web:192.0.2.1"])),
            "ExtraHosts",
        ),
        (ALL, host("SecurityOpt", json!([])), "security options"),
        (
            ALL,
            host("SecurityOpt", json!(["seccomp=unconfined"])),
            "security options",
        ),
        (
            ALL,
            host(
                "SecurityOpt",
                json!(["no-new-privileges", "systempaths=unconfined"]),
            ),
            "security options",
        ),
        (
            ALL,
            host("CapAdd", json!(["SYS_ADMIN"])),
            "added capabilities",
        ),
        (
            ALL,
            host("CapAdd", json!(["CAP_NET_ADMIN", "NET_RAW"])),
            "added capabilities",
        ),
        (ALL, host("CapDrop", json!(["CHOWN"])), "keeps capabilities"),
        (ALL, host("Ulimits", json!([])), "core dump"),
        (
            ALL,
            host("Ulimits", json!([{"Name": "core", "Soft": 0, "Hard": -1}])),
            "core dump",
        ),
        (ALL, host("Memory", json!(0)), "no memory limit"),
        (
            OWN,
            host("ReadonlyRootfs", json!(false)),
            "write its file system",
        ),
        (
            ALL,
            json!({"Config": {"Env": ["https_proxy=http://10.0.0.1:3128"]}}),
            "proxy",
        ),
        (
            ALL,
            json!({"Config": {"Image": "nginx:latest"}}),
            "does not run",
        ),
        (&["id-ref"], json!({"Image": "sha256:cccc"}), "does not run"),
    ];
    for shared in [
        "PidMode",
        "IpcMode",
        "UTSMode",
        "UsernsMode",
        "CgroupnsMode",
    ] {
        for mode in ["host", "container:x"] {
            out.push((ALL, host(shared, json!(mode)), "shares a namespace"));
        }
    }
    // The socket, a directory that holds it, a volume that may stand for either, a file of
    // this machine.
    for mount in [
        json!({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/s", "RW": false}),
        json!({"Type": "bind", "Source": "/var/run", "Destination": "/s", "RW": false}),
        json!({"Type": "bind", "Source": "/", "Destination": "/host", "RW": false}),
        json!({"Type": "volume", "Name": "host", "Destination": "/v"}),
        json!({"Type": "npipe", "Source": "pipe"}),
        json!({"Source": "/var/run/docker.sock"}),
    ] {
        out.push((ALL, json!({"Mounts": [mount]}), "not a read-only file"));
    }
    out
}

#[test]
fn a_container_that_is_not_what_it_must_be_is_refused_at_the_start_and_before_each_request() {
    let lab = LabDir::new(1);
    for (roles, patch, why) in forbidden() {
        for id in roles {
            // At the start: nothing is returned, and what was made is removed.
            let mock = lab.mock(1);
            merge(
                mock.containers.lock().unwrap().get_mut(*id).unwrap(),
                patch.clone(),
            );
            let mock = Arc::new(mock);
            let removed = mock.removed.clone();
            let e = match lab.start(mock) {
                Ok(_) => panic!("{id}: {patch} accepted"),
                Err(e) => e,
            };
            // A reference that does not run is noticed while it is waited for.
            if why != "is not running" || *id != "id-ref" {
                refusal(e, why);
            }
            assert_eq!(removed.lock().unwrap().len(), 3, "{id}: {patch}");
            // Later: the same change ends the run.
            let mock = Arc::new(lab.mock(1));
            let route = lab.start(mock.clone()).unwrap();
            route.check().unwrap();
            merge(
                mock.containers.lock().unwrap().get_mut(*id).unwrap(),
                patch.clone(),
            );
            refusal(route.check().unwrap_err(), why);
        }
    }
    // A writable or a different file of the lab.
    for mount in [
        json!({"Type": "bind", "Source": lab.site, "Destination": "/srv", "RW": true}),
        json!({"Type": "bind", "Source": lab.site, "Destination": "/etc", "RW": false}),
        json!({"Type": "bind", "Source": lab.root, "Destination": "/srv", "RW": false}),
    ] {
        let mock = lab.mock(1);
        mock.containers.lock().unwrap().get_mut("id-ref").unwrap()["Mounts"] = json!([mount]);
        refusal(
            lab.start(Arc::new(mock)).unwrap_err(),
            "not a read-only file",
        );
    }
    // An anonymous volume of the image and memory are fine.
    let mock = lab.mock(1);
    mock.containers.lock().unwrap().get_mut("id-ref").unwrap()["Mounts"] =
        json!([{"Type": "volume", "Name": "a".repeat(64)}, {"Type": "tmpfs"}]);
    lab.start(Arc::new(mock)).unwrap();
}

#[test]
fn a_container_replaced_restarted_or_gone_ends_the_run() {
    let lab = LabDir::new(1);
    for id in ["id-netns", "id-ref", "id-relay"] {
        for patch in [
            json!({"Id": "another"}),
            json!({"State": {"StartedAt": "2026-12-22T10:00:01Z"}}),
        ] {
            let mock = Arc::new(lab.mock(1));
            let route = lab.start(mock.clone()).unwrap();
            merge(mock.containers.lock().unwrap().get_mut(id).unwrap(), patch);
            refusal(route.check().unwrap_err(), "not the one that was verified");
        }
        let mock = Arc::new(lab.mock(1));
        let route = lab.start(mock.clone()).unwrap();
        mock.containers.lock().unwrap().remove(id);
        refusal(route.check().unwrap_err(), "is gone");
    }
}

#[test]
fn a_definition_that_asks_for_more_than_files_of_the_lab_is_not_started() {
    let lab = LabDir::new(1);
    let web = |patch: Value| {
        let mut mock = lab.mock(1);
        merge(&mut mock.definition, json!({"services": {"web": patch}}));
        mock
    };
    lab.plan(&web(json!({}))).unwrap();
    for (key, value) in [
        ("cap_add", json!(["NET_ADMIN"])),
        ("privileged", json!(true)),
        ("devices", json!(["/dev/kmsg"])),
        ("network_mode", json!("host")),
        ("pid", json!("host")),
        ("ipc", json!("host")),
        ("userns_mode", json!("host")),
        ("security_opt", json!(["seccomp=unconfined"])),
        ("sysctls", json!({"net.ipv4.ip_forward": "1"})),
        ("extra_hosts", json!({"web": "192.0.2.1"})),
        ("ports", json!([{"published": "80", "target": 80}])),
        ("volumes_from", json!(["other"])),
        ("group_add", json!(["docker"])),
        ("depends_on", json!({"db": {}})),
        ("links", json!(["other"])),
        ("external_links", json!(["other"])),
        ("dns", json!(["8.8.8.8"])),
        ("runtime", json!("x")),
    ] {
        refusal(lab.plan(&web(json!({key: value}))).unwrap_err(), key);
    }
    refusal(
        lab.plan(&web(json!({"environment": {"HTTP_PROXY": "http://x:1"}})))
            .unwrap_err(),
        "proxy",
    );
    refusal(
        lab.plan(&web(json!({"mem_limit": "0"}))).unwrap_err(),
        "memory limit",
    );
    refusal(
        lab.plan(&web(json!({"mem_limit": null}))).unwrap_err(),
        "memory limit",
    );
    let outside = lab.root.join("secret");
    std::fs::write(&outside, b"x").unwrap();
    let inside = |p: &Path| json!({"type": "bind", "source": p, "target": "/t", "read_only": true});
    for (volume, why) in [
        (inside(Path::new("/var/run")), "is not a file of the lab"),
        (inside(&outside), "is not a file of the lab"),
        (
            inside(&lab.root.join("lab/refs")),
            "is not a file of the lab",
        ),
        (inside(&lab.root.join("lab/out/certs")), "does not exist"),
        (
            json!({"type": "bind", "source": lab.site, "target": "/t", "read_only": false}),
            "not a read-only file",
        ),
        (
            json!({"type": "volume", "source": "data", "target": "/t"}),
            "not a read-only file",
        ),
    ] {
        refusal(
            lab.plan(&web(json!({"volumes": [volume]}))).unwrap_err(),
            why,
        );
    }
    // A link out of the lab is followed before it is judged.
    std::os::unix::fs::symlink(&outside, lab.site.join("link")).unwrap();
    refusal(
        lab.plan(&web(json!({"volumes": [inside(&lab.site.join("link"))]})))
            .unwrap_err(),
        "is not a file of the lab",
    );
    let mut remote = lab.mock(1);
    remote.local = false;
    refusal(lab.plan(&remote).unwrap_err(), "remote");
    // What the target says is held to the compose file.
    let text = std::fs::read_to_string(&lab.target).unwrap();
    for (from, to, why) in [
        ("web:80", "db:80", "not on the service"),
        (
            "internal_http",
            "internal_other",
            "no deployment.internal_http",
        ),
        ("service: web", "service: db", "not on the service"),
    ] {
        std::fs::write(&lab.target, text.replace(from, to)).unwrap();
        refusal(lab.plan(&lab.mock(1)).unwrap_err(), why);
    }
}

/// Counts the connections made to it and answers each with a fixed response.
async fn server(hits: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_probes_go_through_the_route_or_nowhere() {
    let tmp = tempfile::tempdir().unwrap();
    let objects = tmp.path().join("objects");
    std::fs::create_dir_all(&objects).unwrap();
    let name = store(&objects, b"GET /x HTTP/1.1\r\n\r\n");
    let text = serde_json::to_vec(&json!([miss("m1", "http", Some(&name), 1)])).unwrap();
    let (records, _) = misses::parse_misses(&text).unwrap();
    let (probes, _) = misses::select(&records, &objects, 10);
    let set = load_set(&misses::write_probe_set(tmp.path(), "misses", &probes).unwrap()).unwrap();

    // `trap` is where the target definition points; `reference` is behind the route.
    let trapped = Arc::new(AtomicUsize::new(0));
    let trap = server(trapped.clone()).await;
    let hits = Arc::new(AtomicUsize::new(0));
    let reference = server(hits.clone()).await;
    let lab = LabDir::new(trap);
    let target = lab.def();
    let env: Arc<dyn Env> = ShiftEnv::new();
    let mut opts = CaptureOptions::new(Condition {
        kind: ConditionKind::State,
        label: "misses".into(),
        note: None,
    });
    opts.reps = 1;
    // As `capture` and `diff` run it: nothing is sent.
    let dir = capture(&set, &target, &opts, env.clone(), &tmp.path().join("plain"))
        .await
        .unwrap();
    let got = Capture::load(&dir).unwrap();
    assert!(got.runs.is_empty());
    assert!(got.manifest.skipped[0].reason.starts_with("untrusted"));
    // Nor by the rig asked directly.
    let ids = RunIds {
        capture_id: "c".into(),
        seq: 0,
        rep: 0,
    };
    let raw = run_probe(
        &set.probes[0],
        "misses",
        &target,
        &RigConfig::default(),
        env.clone(),
        &ids,
    )
    .await;
    assert!(raw.tx.is_empty());
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // With a route: to the reference behind it, not to the target's address.
    let mock = Arc::new(lab.mock(reference));
    opts.isolated = Some(lab.start(mock.clone()).unwrap());
    let dir = capture(
        &set,
        &target,
        &opts,
        env.clone(),
        &tmp.path().join("routed"),
    )
    .await
    .unwrap();
    let got = Capture::load(&dir).unwrap();
    assert_eq!(got.runs.len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    let at = &got.runs[0].target;
    assert_eq!(at.addr.as_deref(), Some(format!("{SERVER}:80").as_str()));
    // Replaced between the start and the send: the capture stops, nothing is sent.
    merge(
        mock.containers.lock().unwrap().get_mut("id-ref").unwrap(),
        json!({"Id": "another"}),
    );
    let e = capture(&set, &target, &opts, env, &tmp.path().join("replaced"))
        .await
        .unwrap_err();
    refusal(e, "not the one that was verified");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
}

#[test]
fn an_export_is_read_element_by_element() {
    // More elements than are ever held: refused while reading, however small each is.
    let many = |sep: &str, open: &str, close: &str| {
        let mut d = String::from(open);
        for i in 0..=misses::MAX_RECORDS {
            if i > 0 {
                d.push_str(sep);
            }
            d.push('1');
        }
        d.push_str(close);
        d
    };
    for d in [
        many(",", "[", "]"),
        many(",", "{\"items\":[", "]}"),
        many("\n", "", ""),
    ] {
        let e = misses::parse_misses(d.as_bytes()).unwrap_err().to_string();
        assert!(e.contains("more than"), "{e}");
    }
    // A document that stops being JSON after the limit was passed is refused for its size:
    // it was never read as a whole.
    let mut cut = many(",", "[", "");
    cut.push_str(",{{{{");
    let e = misses::parse_misses(cut.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(e.contains("more than"), "{e}");
    let page = json!({"total": 1, "items": [miss("m", "http", None, 1)], "next": [[[]]]});
    let (records, bad) = misses::parse_misses(&serde_json::to_vec(&page).unwrap()).unwrap();
    assert_eq!((records.len(), bad), (1, 0));
    let one = serde_json::to_vec(&miss("m", "http", None, 1)).unwrap();
    assert_eq!(misses::parse_misses(&one).unwrap().0.len(), 1);
    assert!(misses::parse_misses(b"{\"items\": 3}").is_ok_and(|(r, b)| r.is_empty() && b == 1));
}

proptest::proptest! {
    #[test]
    fn any_export_is_read_without_a_panic(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048),
        sha in "\\PC{0,80}",
        protocol in "\\PC{0,16}",
        count in proptest::num::u64::ANY,
    ) {
        let _ = misses::parse_misses(&bytes);
        let dir = tempfile::tempdir().unwrap();
        let item = miss("m", &protocol, Some(&sha), count);
        let text = serde_json::to_vec(&json!({"items": [item.clone(), item]})).unwrap();
        let (records, _) = misses::parse_misses(&text).unwrap();
        let (probes, report) = misses::select(&records, dir.path(), 10);
        proptest::prop_assert!(probes.is_empty());
        proptest::prop_assert_eq!(report.records, 2);
    }
}

#[test]
fn what_runs_must_be_what_the_target_declares() {
    use rsh_lab::reference::{RunningImage, confirm};
    let lab = LabDir::new(1);
    let mut target = lab.def();
    let digest = format!("sha256:{}", "1".repeat(64));
    target.product = Some(json!({"name": "illustrative", "version": "1.2.3",
        "version_env": "WEB_VERSION", "image": format!("web:1@{digest} (official)")}));
    let running = RunningImage {
        name: format!("web:1@{digest}"),
        id: digest.clone(),
        repo_digests: Vec::new(),
        version: Some("1.2.3".into()),
    };
    confirm(&target, &running).unwrap();
    // Docker may know the digest only among the registry ones.
    let by_registry = RunningImage {
        id: "sha256:other".into(),
        repo_digests: vec![format!("web@{digest}")],
        ..running.clone()
    };
    confirm(&target, &by_registry).unwrap();
    for (what, other) in [
        (
            "another image",
            RunningImage {
                id: "sha256:other".into(),
                ..running.clone()
            },
        ),
        (
            "another version",
            RunningImage {
                version: Some("1.2.4".into()),
                ..running.clone()
            },
        ),
        (
            "no version",
            RunningImage {
                version: None,
                ..running.clone()
            },
        ),
    ] {
        let e = confirm(&target, &other).unwrap_err().to_string();
        assert!(e.contains("not what the target declares"), "{what}: {e}");
    }
    // A local build is known by the name it was built as.
    target.product = Some(json!({"image": "rshlab/web:1 (local build)"}));
    let local = RunningImage {
        name: "rshlab/web:1".into(),
        ..running.clone()
    };
    confirm(&target, &local).unwrap();
    assert!(confirm(&target, &running).is_err());
    target.product = None;
    assert!(confirm(&target, &local).is_err());
}
