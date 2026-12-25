//! `rsh-lab measure` must record what this run saw: its own tool runs, from a decoy the tools
//! could reach, and leave nothing behind when it is stopped. The lab scripts here are stand-ins
//! (UNVERIFIED — not captured from a reference system): they only have to behave like the
//! wrappers of `lab/tools` where the code under test depends on it.
#![cfg(unix)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rsh_lab::detectors::CheckStatus;
use rsh_lab::detectors_checks::Endpoint;
use rsh_lab::runner::gate::decoy::{self, Gateway};
use rsh_lab::runner::gate::verdicts::{self, ToolSides, ToolState};
use rsh_lab::runner::gate::wrappers::Wrappers;
use rsh_lab::runner::gate::{EVIDENCE_FILE, EVIDENCE_SCHEMA, Evidence, conclude};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A lab directory whose `tools/<name>.sh` is `body`.
fn lab(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let tools = dir.join("lab").join("tools");
    std::fs::create_dir_all(&tools).expect("tools");
    let script = tools.join(format!("{name}.sh"));
    std::fs::write(&script, format!("#!/usr/bin/env bash\nset -eu\n{body}\n")).expect("script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
    dir.join("lab")
}

/// What `tool_outdir` of `lab/tools/lib.sh` does, then the target's name in a file.
const NAMES_ITS_TARGET: &str = r#"d="$RSHLAB_TOOL_OUT/nmap/$1-${2:-a}/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$d"
printf '%s' "$1" > "$d/target""#;

#[tokio::test]
async fn a_second_measurement_in_one_work_directory_reads_its_own_tool_runs() {
    let dir = tempfile::tempdir().expect("dir");
    let wrappers = Wrappers {
        lab: lab(dir.path(), "nmap", NAMES_ITS_TARGET),
        work: dir.path().join("work"),
        docker: "docker".into(),
    };
    // As in `measure`, every run of the decoy has one role, and the candidate's name differs
    // between measurements. Which directory `read_dir` returns first is the file system's
    // choice, so many names are tried.
    let mut stale = Vec::new();
    for i in 0..24 {
        let target = format!("cand-gate-{i}");
        let run = wrappers
            .run("nmap", &target, None, "decoy-nmap")
            .await
            .expect("run");
        let read = std::fs::read_to_string(run.join("target")).expect("target");
        if read != target {
            stale.push((target, read));
        }
    }
    assert!(
        stale.is_empty(),
        "read another measurement's run: {stale:?}"
    );
    // The same target twice within the second of a run's stamp: two runs, not one.
    let first = wrappers
        .run("nmap", "cand-gate-0", None, "decoy-nmap")
        .await
        .expect("run");
    let second = wrappers
        .run("nmap", "cand-gate-0", None, "decoy-nmap")
        .await
        .expect("run");
    assert_ne!(first, second);
}

#[tokio::test]
async fn a_wrapper_that_wrote_no_run_of_this_target_is_not_given_another() {
    let dir = tempfile::tempdir().expect("dir");
    // Writes a run of somebody else, as a wrapper of another name would.
    let wrappers = Wrappers {
        lab: lab(
            dir.path(),
            "nmap",
            "mkdir -p \"$RSHLAB_TOOL_OUT/nmap/other-a/20260101T000000Z\"",
        ),
        work: dir.path().join("work"),
        docker: "docker".into(),
    };
    let e = wrappers
        .run("nmap", "cand-gate-1", None, "decoy-nmap")
        .await
        .expect_err("no run of this target");
    assert!(e.contains("wrote no run directory"), "{e}");
}

/// A server that answers every request with a status and a `Server` header.
async fn web(status: u16, server: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let _ = conn.read(&mut request).await;
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nServer: {server}\r\nContent-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                );
                let _ = conn.write_all(answer.as_bytes()).await;
            });
        }
    });
    addr
}

/// A port of the loopback nothing listens on.
async fn closed() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    listener.local_addr().expect("addr")
}

fn at(http: SocketAddr) -> Endpoint {
    Endpoint {
        http: Some(http),
        https: None,
        host: "www.illustrative.test".into(),
    }
}

#[tokio::test]
async fn a_decoy_is_reached_only_when_it_is_what_answers() {
    let direct = web(200, "illustrative/1").await;
    decoy::reachable(&at(direct), &at(direct))
        .await
        .expect("the same server");
    // The gateway forwards to a port nothing answers on.
    let e = decoy::reachable(&at(closed().await), &at(direct))
        .await
        .expect_err("nothing there");
    assert!(e.contains("does not answer through the gateway"), "{e}");
    // Something else answers there.
    let other = web(404, "other/2").await;
    let e = decoy::reachable(&at(other), &at(direct))
        .await
        .expect_err("another server");
    assert!(e.contains("is not the decoy"), "{e}");
    // A port the gateway lacks, and a decoy that is down.
    let none = Endpoint {
        http: None,
        ..at(direct)
    };
    assert!(decoy::reachable(&none, &at(direct)).await.is_err());
    let down = closed().await;
    assert!(decoy::reachable(&at(direct), &at(down)).await.is_err());
}

/// A run directory as `tool_outdir` makes it, and nothing in it: a tool that found nothing.
const FOUND_NOTHING: &str =
    r#"mkdir -p "$RSHLAB_TOOL_OUT/$(basename "$0" .sh)/$1-${2:-a}/20260101T000000Z""#;

fn sides() -> ToolSides {
    ToolSides {
        reference: "illustrative".into(),
        variant: "a".into(),
        candidate: "cand-gate-1".into(),
    }
}

#[tokio::test]
async fn a_tool_that_never_reached_the_decoy_gives_no_verdict() {
    let dir = tempfile::tempdir().expect("dir");
    let mut lab_dir = PathBuf::new();
    for tool in ["honeypot", "nmap", "whatweb", "nuclei"] {
        lab_dir = lab(dir.path(), tool, FOUND_NOTHING);
    }
    let wrappers = Wrappers {
        lab: lab_dir,
        work: dir.path().join("work"),
        docker: "docker".into(),
    };
    // The decoy saw no request: nothing found is not "clean".
    let check = verdicts::public_detectors(&wrappers, &sides(), &|| 7).await;
    assert_eq!(check.status(), CheckStatus::NotRun, "{check:#?}");
    assert!(
        check.not_run.iter().any(|l| l.contains("not reached")),
        "{check:#?}"
    );
    let report = verdicts::tool_verdicts(&wrappers, &sides(), &|| 7).await;
    assert_eq!(report.tools.len(), 3);
    for t in &report.tools {
        assert_eq!(t.state, ToolState::NotRun, "{t:?}");
        assert!(
            t.evidence.iter().any(|l| l.contains("not reached")),
            "{t:?}"
        );
    }
    // It did see some: nothing found is then a result.
    let requests = AtomicU64::new(0);
    let check = verdicts::public_detectors(&wrappers, &sides(), &|| {
        requests.fetch_add(1, Ordering::Relaxed)
    })
    .await;
    assert_eq!(check.status(), CheckStatus::Clean, "{check:#?}");
}

/// Writes a program and waits until it can be run: another test's child may still hold it
/// open for writing.
fn program(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, format!("#!/usr/bin/env bash\n{body}\n")).expect("program");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("mode");
    let start = Instant::now();
    while std::process::Command::new(path)
        .arg("probe")
        .output()
        .is_err()
    {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{path:?} does not run"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

async fn file_of(path: &Path) -> String {
    let start = Instant::now();
    loop {
        match std::fs::read_to_string(path) {
            Ok(text) if text.ends_with('\n') => return text.trim().to_owned(),
            _ => {
                assert!(start.elapsed() < Duration::from_secs(60), "no {path:?}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Gone, or dead and waiting to be collected.
#[cfg(target_os = "linux")]
async fn ended(pid: &str) -> bool {
    for _ in 0..500 {
        match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Err(_) => return true,
            Ok(s)
                if s.lines()
                    .any(|l| l.starts_with("State:") && l.contains('Z')) =>
            {
                return true;
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    false
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_abandoned_tool_run_ends_its_processes_and_removes_its_container() {
    let dir = tempfile::tempdir().expect("dir");
    let docker = dir.path().join("docker");
    let log = dir.path().join("docker.log");
    program(
        &docker,
        &format!(
            "[ \"$1\" = probe ] && exit 0\necho \"$@\" >> {}",
            log.display()
        ),
    );
    let wrappers = Wrappers {
        // The wrapper's script and a child of it, as `docker run` is one.
        lab: lab(
            dir.path(),
            "nmap",
            "sleep 60 &\necho \"$$ $!\" > \"$RSHLAB_TOOL_OUT/pids\"\nwait",
        ),
        work: dir.path().join("work"),
        docker: docker.display().to_string(),
    };
    let pids = dir.path().join("work/decoy-nmap/run-1/pids");
    let run = tokio::spawn(async move {
        wrappers
            .run("nmap", "cand-gate-1", None, "decoy-nmap")
            .await
    });
    let pids = file_of(&pids).await;
    let (script, child) = pids.split_once(' ').expect("two");
    assert!(!log.exists(), "removed while running");
    run.abort();
    let _ = run.await;
    assert!(ended(script).await, "the script goes on");
    assert!(ended(child).await, "its child goes on");
    assert_eq!(
        file_of(&log).await,
        format!("rm -f rshlab-tool-nmap-{script}")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_gateway_given_up_while_coming_up_is_taken_down() {
    let dir = tempfile::tempdir().expect("dir");
    let lab_dir = dir.path().join("lab");
    std::fs::create_dir_all(&lab_dir).expect("lab");
    let up = dir.path().join("up");
    let down = dir.path().join("down");
    std::fs::write(
        lab_dir.join("candidate.sh"),
        format!(
            "case $1 in\n  up) echo $$ > {}; sleep 60 ;;\n  down) echo \"$2\" > {} ;;\nesac\n",
            up.display(),
            down.display()
        ),
    )
    .expect("script");
    let from = lab_dir.clone();
    let coming = tokio::spawn(async move {
        let _ = Gateway::up(&from, "gate-9", "illustrative/a", &[("http", 80, 1)]).await;
    });
    let script = file_of(&up).await;
    assert!(!down.exists());
    coming.abort();
    let _ = coming.await;
    assert_eq!(file_of(&down).await, "gate-9");
    assert!(ended(&script).await, "`up` goes on");
}

/// `--require` asks about what is recorded in the bundle: with `--no-record` there is nothing
/// to ask about, and saying so beats ignoring it.
#[test]
fn requiring_a_check_of_a_measurement_that_records_nothing_is_refused() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsh-lab"))
        .args(["measure", "--bundle", "none", "--reference", "none"])
        .args(["--no-record", "--require", "tools"])
        .output()
        .expect("rsh-lab runs");
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("cannot be used with"), "{said}");
}

/// A gateway that will not come down loses nothing measured: the evidence is written first,
/// and the failure is a warning that names what is left.
#[cfg(unix)]
#[tokio::test]
async fn a_gateway_that_will_not_come_down_loses_no_evidence() {
    let dir = tempfile::tempdir().expect("dir");
    let lab_dir = dir.path().join("lab");
    std::fs::create_dir_all(&lab_dir).expect("lab");
    let downs = dir.path().join("downs");
    std::fs::write(
        lab_dir.join("candidate.sh"),
        format!(
            "case $1 in\n\
             up) out=\"$(dirname \"$0\")/out/candidates/$2\"; mkdir -p \"$out\"\n\
             printf 'ref: cand-%s\\nvariant: a\\nservices:\\n  http: {{ host: \"127.0.0.1\", \
             port: 1 }}\\n' \"$2\" > \"$out/target.yaml\" ;;\n\
             down) echo \"$2\" >> {}; echo 'network is in use' >&2; exit 1 ;;\n\
             esac\n",
            downs.display()
        ),
    )
    .expect("script");
    let gateway = Gateway::up(&lab_dir, "gate-7", "illustrative/a", &[("http", 80, 1)])
        .await
        .expect("up");
    let work = dir.path().join("work");
    let evidence = Evidence {
        schema: EVIDENCE_SCHEMA.into(),
        content_sha256: "00".into(),
        tools: None,
        detectors: None,
        timing: None,
    };
    let warning = conclude(Some(gateway), &work, &evidence)
        .await
        .expect("a gateway that stays is not an error")
        .expect("a warning");
    assert!(warning.contains("candidate gate-7"), "{warning}");
    assert!(warning.contains("network is in use"), "{warning}");
    assert!(
        warning.contains("lab/candidate.sh down gate-7"),
        "{warning}"
    );
    let written = std::fs::read(work.join(EVIDENCE_FILE)).expect("evidence");
    let written: Evidence = serde_json::from_slice(&written).expect("json");
    assert_eq!(written, evidence);
    // Asked to come down once, not again when the handle is dropped.
    let asked = std::fs::read_to_string(&downs).expect("downs");
    assert_eq!(asked.lines().collect::<Vec<_>>(), ["gate-7"]);
    assert_eq!(
        conclude(None, &work, &evidence).await.expect("no gateway"),
        None
    );
}

/// `lab/tools/wpscan.sh` of this checkout, with a stand-in `docker`: the exit code by which
/// WPScan 4.2.1 says that the target is vulnerable is a finished scan, the others are not.
#[cfg(unix)]
#[test]
fn a_wpscan_run_that_found_the_target_vulnerable_is_a_result() {
    let dir = tempfile::tempdir().expect("dir");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lab_dir = dir.path().join("lab");
    for file in [
        "lib.sh",
        "tools/lib.sh",
        "tools/wpscan.sh",
        "tools/tools.lock",
    ] {
        let to = lab_dir.join(file);
        std::fs::create_dir_all(to.parent().expect("parent")).expect("dirs");
        std::fs::copy(repo.join("lab").join(file), to).expect("copy");
    }
    let reference = lab_dir.join("refs").join("wordpress-illustrative");
    std::fs::create_dir_all(reference.join("a")).expect("ref");
    std::fs::write(reference.join("compose.yaml"), "services: {}\n").expect("compose");
    std::fs::write(
        reference.join("a").join("target.yaml"),
        "host: www.illustrative.test\nproduct:\n  deployment:\n    service: wp\n    \
         network: rshlab-illustrative_lab\n    internal_https: wp:443\n",
    )
    .expect("target");
    let db = lab_dir.join("out/cache/tools/wpscan-db");
    std::fs::create_dir_all(&db).expect("db");
    std::fs::write(db.join("metadata.json"), "{}").expect("metadata");
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    program(
        &bin.join("docker"),
        "case \"$1\" in\n\
         network) echo true ;;\n\
         ps) echo abc ;;\n\
         inspect) echo 10.231.0.2 ;;\n\
         run) for a in \"$@\"; do case \"$a\" in *:/out) out=\"${a%:/out}\" ;; esac; done\n\
         [ -z \"${FAKE_JSON:-}\" ] || echo '{}' > \"$out/wpscan.json\"\n\
         exit \"${FAKE_RC:-0}\" ;;\n\
         esac",
    );
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    for (rc, json, expected) in [
        (0, true, 0),
        (5, true, 0),
        // Said to be vulnerable, but nothing written: nothing to compare.
        (5, false, 5),
        // The scan did not finish.
        (4, true, 4),
    ] {
        let out = std::process::Command::new("bash")
            .arg(lab_dir.join("tools/wpscan.sh"))
            .args(["wordpress-illustrative", "a"])
            .env("PATH", &path)
            .env(
                "RSHLAB_TOOL_OUT",
                dir.path().join(format!("out-{rc}-{json}")),
            )
            .env("FAKE_RC", rc.to_string())
            .env("FAKE_JSON", if json { "1" } else { "" })
            .output()
            .expect("bash");
        assert_eq!(
            out.status.code(),
            Some(expected),
            "wpscan exit {rc}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
