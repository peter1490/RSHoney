//! Administration clients against the `svcctl` and `winreg` pipes: Samba's `net rpc service` and
//! `net rpc registry`, and Impacket's `services.py`, `reg.py`, `smbexec.py`, `psexec.py` and
//! `secretsdump.py`, in a container with no network. The decoy (`examples/admin_decoy.rs`,
//! built with the tests) is copied into that container and listens on its loopback:
//!
//! * with the captured Samba persona, where the same `net rpc` script also runs against the
//!   image's `smbd` and both outputs must be equal;
//! * with the illustrative Windows persona, where the Impacket clients create, start, change and
//!   delete services and write the registry, and the events are checked.
//!
//! Skips when Docker, the image (`tests/docker/admin/Dockerfile`, `rsh-proto-smb-admin:1`) or
//! the example binary is missing. `RSH_SMB_ADMIN_LOG=DIR` keeps the clients' output and the
//! decoys' events there.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Value;

const IMAGE: &str = "rsh-proto-smb-admin:1";
const DIR: &str = "/opt/decoy";

fn manifest(path: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(path)
        .display()
        .to_string()
}

/// The decoy binary, beside the test binary's directory.
fn decoy_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let path = exe.parent()?.parent()?.join("examples/admin_decoy");
    path.is_file().then_some(path)
}

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => {
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), text)
        }
        Err(e) => (false, e.to_string()),
    }
}

struct Container(String);

impl Container {
    fn exec(&self, script: &str) -> String {
        let (ok, text) = docker(&["exec", &self.0, "sh", "-c", script]);
        assert!(ok, "{script}: {text}");
        text
    }

    fn copy(&self, from: &str, to: &str) {
        let target = format!("{}:{DIR}/{to}", self.0);
        let (ok, text) = docker(&["cp", from, &target]);
        assert!(ok, "docker cp {from}: {text}");
    }

    /// Starts a decoy on `address`, its events going to `name`.jsonl.
    fn decoy(&self, name: &str, address: &str, options: &str) {
        let script = format!(
            "cd {DIR} && ./admin_decoy --listen {address}:445 --ntlm ntlm.yaml {options} \
             > {name}.jsonl 2> {name}.err"
        );
        let (ok, text) = docker(&["exec", "-d", &self.0, "sh", "-c", &script]);
        assert!(ok, "{text}");
        for _ in 0..100 {
            let (_, text) = docker(&["exec", &self.0, "cat", &format!("{DIR}/{name}.err")]);
            if text.contains("listening") {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!(
            "decoy {name} did not start: {}",
            self.exec(&format!("cat {DIR}/{name}.err"))
        );
    }

    fn events(&self, name: &str) -> Vec<Value> {
        self.exec(&format!("cat {DIR}/{name}.jsonl"))
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.0]);
    }
}

fn keep(name: &str, text: &str) {
    if let Ok(dir) = std::env::var("RSH_SMB_ADMIN_LOG") {
        let _ = std::fs::write(Path::new(&dir).join(name), text);
    }
}

fn start() -> Option<Container> {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: the decoy binary of this host does not run in the container");
        return None;
    }
    let (ok, _) = docker(&["image", "inspect", IMAGE]);
    if !ok {
        eprintln!(
            "skipping: docker or image {IMAGE} unavailable (docker build -t {IMAGE} \
             crates/rsh-proto-smb/tests/docker/admin)"
        );
        return None;
    }
    let Some(binary) = decoy_binary() else {
        eprintln!("skipping: examples/admin_decoy is not built (cargo build --examples)");
        return None;
    };
    let name = format!("rsh-proto-smb-admin-{}", std::process::id());
    let (ok, text) = docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "--network",
        "none",
        "--memory",
        "768m",
        "--ulimit",
        "core=1:1",
        IMAGE,
        "sleep",
        "900",
    ]);
    assert!(ok, "docker run: {text}");
    let c = Container(name);
    c.exec(&format!("mkdir {DIR}"));
    c.copy(&binary.display().to_string(), "admin_decoy");
    for (from, to) in [
        (
            "tests/fixtures/captured-samba-4.22.11/persona.yaml",
            "samba.yaml",
        ),
        (
            "tests/fixtures/captured-samba-4.22.11/ntlm.yaml",
            "ntlm.yaml",
        ),
        (
            "tests/fixtures/illustrative-windows-file-server.yaml",
            "windows.yaml",
        ),
        (
            "tests/fixtures/illustrative-admin-overlay.yaml",
            "admin.yaml",
        ),
        (
            "tests/fixtures/illustrative-directory-overlay.yaml",
            "directory.yaml",
        ),
        ("tests/docker/admin/reference.yaml", "reference.yaml"),
        ("tests/docker/admin/smbd.sh", "smbd.sh"),
        ("tests/docker/admin/net_rpc.sh", "net_rpc.sh"),
        ("tests/docker/admin/impacket.sh", "impacket.sh"),
    ] {
        c.copy(&manifest(from), to);
    }
    Some(c)
}

/// What differs between two runs of a client that says nothing about the server: the lines a
/// Samba tool prints about its own memory.
fn comparable(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.starts_with("Freed frame "))
        .collect()
}

fn net_rpc(c: &Container) {
    c.exec(&format!("sh {DIR}/smbd.sh"));
    c.decoy(
        "samba",
        "127.0.0.2",
        "--persona samba.yaml --overlay directory.yaml --overlay reference.yaml \
         --account 'root:Summer2026!' --account 'honey:Winter2026!'",
    );
    let reference = c.exec(&format!("sh {DIR}/net_rpc.sh 127.0.0.1"));
    let decoy = c.exec(&format!("sh {DIR}/net_rpc.sh 127.0.0.2"));
    keep("net_smbd.txt", &reference);
    keep("net_decoy.txt", &decoy);
    let (a, b) = (comparable(&reference), comparable(&decoy));
    let commands = a.iter().filter(|l| l.starts_with("--- ")).count();
    assert!(commands > 60, "the script ran {commands} commands");
    let mut differences = Vec::new();
    let mut command = "";
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied(), b.get(i).copied());
        if let Some(l) = x.filter(|l| l.starts_with("--- ")) {
            command = l;
        }
        if x != y {
            differences.push(format!("{command}: smbd {x:?}, decoy {y:?}"));
        }
    }
    assert!(
        differences.is_empty(),
        "{} lines differ, first:\n{}",
        differences.len(),
        differences[..differences.len().min(12)].join("\n")
    );
    let events = c.events("samba");
    let has = |f: &dyn Fn(&Value) -> bool| events.iter().any(f);
    assert!(has(&|e| e["event"] == "registry_change"
        && e["operation"] == "set_value"
        && e["value"] == "v1"
        && e["status"] == 0));
    assert!(has(
        &|e| e["event"] == "registry_save" && e["target"] == "c:\\t.hiv"
    ));
    assert!(has(
        &|e| e["event"] == "service_control" && e["name"] == "Spooler"
    ));
}

/// The output of each block of `impacket.sh`, by name.
fn block<'a>(text: &'a str, name: &str) -> &'a str {
    let start = format!("--- {name}\n");
    let end = format!("=== {name} exit ");
    text.split_once(&start)
        .and_then(|(_, rest)| rest.split_once(&end))
        .map_or("", |(body, _)| body)
}

fn impacket(c: &Container) {
    c.decoy(
        "windows",
        "127.0.0.3",
        "--persona windows.yaml --overlay admin.yaml --account 'Administrator:Summer2026!' \
         --account 'honey:Winter2026!'",
    );
    let out = c.exec(&format!("sh {DIR}/impacket.sh 127.0.0.3"));
    let events = c.events("windows");
    keep("impacket.txt", &out);
    keep(
        "impacket.jsonl",
        &events.iter().map(|e| format!("{e}\n")).collect::<String>(),
    );
    let said = |name: &str, what: &str| {
        let body = block(&out, name);
        assert!(body.contains(what), "{name} does not say {what:?}:\n{body}");
    };
    said("list", "RemoteRegistry");
    said("status", "STOPPED");
    said("config", "spoolsv.exe");
    said("new-config", "cmd.exe /c whoami");
    said("start", "ERROR_SERVICE_REQUEST_TIMEOUT");
    said("user-create", "rpc_s_access_denied");
    said("query", "17763");
    said("tree", "ProductOptions");
    said("added", "C:\\Windows\\Temp\\x.exe");

    let find = |what: &dyn Fn(&Value) -> bool| events.iter().find(|e| what(e));
    let created = |name: &str| {
        find(&|e| e["event"] == "service_config" && e["operation"] == "create" && e["name"] == name)
    };
    let service = created("rshsvc").expect("services.py create");
    assert_eq!(service["display_name"], "Rsh Service");
    assert_eq!(service["command_line"], "cmd.exe /c whoami");
    assert_eq!(service["account"], "LocalSystem");
    assert_eq!(service["status"], 0);
    // The ordinary user is refused where the manager is opened, and that is recorded.
    assert!(created("nope").is_none());
    assert!(
        find(&|e| e["event"] == "rpc_call"
            && e["operation"] == "ROpenSCManagerW"
            && e["result"] == 5)
        .is_some()
    );
    let control = |operation: &str| {
        find(&|e| {
            e["event"] == "service_control" && e["operation"] == operation && e["name"] == "rshsvc"
        })
    };
    assert_eq!(
        control("start").map(|e| &e["status"]),
        Some(&Value::from(1053))
    );
    assert!(control("delete").is_some_and(|e| e["status"] == 0));
    let credential = find(&|e| e["event"] == "service_credential").expect("change -password");
    let secret = &credential["credential"];
    assert_eq!(secret["username"], "svc");
    assert_eq!(secret["secret"]["password"], "Hunter2!", "{secret}");

    assert!(
        find(&|e| e["event"] == "registry_change"
            && e["value"] == "Updater"
            && e["operation"] == "set_value"
            && e["status"] == 0)
        .is_some()
    );
    assert!(
        find(&|e| e["event"] == "registry_save"
            && e["key"] == "HKLM\\SAM"
            && e["target"].as_str().is_some_and(|t| t.contains("SAM"))
            && e["status"] == 0)
        .is_some()
    );

    // smbexec creates a service whose command line writes a batch file and runs it.
    assert!(
        find(&|e| e["event"] == "service_config"
            && e["command_line"]
                .as_str()
                .is_some_and(|c| c.contains("__output")))
        .is_some(),
        "smbexec:\n{}",
        out.split_once("--- smbexec").map_or("", |(_, rest)| rest)
    );
    // psexec uploads its service binary and names it in the service it creates.
    let linked = find(&|e| {
        e["event"] == "service_config" && e["uploaded"].as_array().is_some_and(|u| !u.is_empty())
    });
    assert!(linked.is_some(), "psexec:\n{}", block(&out, "psexec"));
    // secretsdump reads the boot key from the Lsa classes and saves the two other hives.
    said("secretsdump", "Target system bootKey: 0x");
    for hive in ["HKLM\\SAM", "HKLM\\SECURITY"] {
        assert!(
            find(&|e| e["event"] == "registry_save"
                && e["key"] == hive
                && e["target"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("..\\Temp\\")))
            .is_some(),
            "secretsdump {hive}:\n{}",
            block(&out, "secretsdump")
        );
    }
}

#[test]
fn administration_clients_drive_the_service_and_registry_pipes() {
    let Some(c) = start() else {
        return;
    };
    net_rpc(&c);
    impacket(&c);
}
