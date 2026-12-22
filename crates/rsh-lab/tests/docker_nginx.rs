//! Docker tests with real nginx: (1) two `nginx:alpine` containers as reference and candidate;
//! capture, analyse, diff, curl tool parity; (2) compile a bundle from captures of a real nginx
//! container and gate the in-process replica against them. Both skip when Docker or the image
//! is not available locally (never pull). Containers and networks are prefixed `rsh-lab` and
//! removed afterwards.

mod common;

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::load_set;
use rsh_lab::differ::{DiffOptions, diff};
use rsh_lab::target::load_target;
use rsh_lab::tools::{DockerToolRunner, NormRule, Parser, ToolSpec, ToolTarget, compare_tools};

const IMAGE: &str = "nginx:alpine";

fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Removes the containers and the network on drop.
struct Stack {
    net: String,
    containers: Vec<String>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = Command::new("docker").args(["rm", "-f", c]).output();
        }
        let _ = Command::new("docker")
            .args(["network", "rm", &self.net])
            .output();
    }
}

fn start_nginx(stack: &mut Stack, role: &str, sfx: &str) -> Option<(String, u16)> {
    start_image(stack, role, sfx, IMAGE)
}

fn start_image(stack: &mut Stack, role: &str, sfx: &str, image: &str) -> Option<(String, u16)> {
    let name = format!("rsh-lab-nginx-{role}-{sfx}");
    docker(&[
        "run",
        "-d",
        "--rm",
        "--name",
        &name,
        "--network",
        &stack.net,
        "-p",
        "127.0.0.1::80",
        "--memory",
        "64m",
        "--ulimit",
        "core=1:1",
        image,
    ])?;
    stack.containers.push(name.clone());
    let port = docker(&["port", &name, "80/tcp"])?;
    let port: u16 = port.lines().next()?.rsplit(':').next()?.parse().ok()?;
    Some((name, port))
}

async fn wait_ready(port: u16) -> bool {
    for _ in 0..100 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = s.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await;
            let mut b = [0u8; 16];
            if matches!(s.read(&mut b).await, Ok(n) if n > 0) {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_reference_vs_nginx_candidate() {
    if docker(&["info", "--format", "{{.ServerVersion}}"]).is_none() {
        eprintln!("SKIP: docker not available");
        return;
    }
    if docker(&["image", "inspect", "--format", "{{.Id}}", IMAGE]).is_none() {
        eprintln!("SKIP: image {IMAGE} not present locally");
        return;
    }
    let sfx = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    );
    let mut stack = Stack {
        net: format!("rsh-lab-smoke-{sfx}"),
        containers: Vec::new(),
    };
    if docker(&["network", "create", &stack.net]).is_none() {
        eprintln!("SKIP: cannot create a docker network");
        return;
    }
    let (ref_name, ref_port) = start_nginx(&mut stack, "ref", &sfx).expect("start reference");
    let (cand_name, cand_port) = start_nginx(&mut stack, "cand", &sfx).expect("start candidate");
    assert!(
        wait_ready(ref_port).await && wait_ready(cand_port).await,
        "nginx not ready"
    );

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let set_dir = root.join("corpus/nginx-smoke");
    std::fs::create_dir_all(&set_dir).unwrap();
    std::fs::write(
        set_dir.join("probes.yaml"),
        r#"set: nginx-smoke
version: 1
defaults: { transport: tcp, service: http }
probes:
  - id: get-root
    tags: [baseline]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: get-missing
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /{{rand.alnum:12}} HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: bad-version
    tags: [malformed]
    steps:
      - send: 'GET / HTTP/9.9\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#,
    )
    .unwrap();
    for (dir, port, variant) in [("ref", ref_port, "A"), ("cand", cand_port, "B")] {
        let d = root.join("refs").join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("target.yaml"),
            format!("ref: nginx-{dir}\nvariant: {variant}\nhost: localhost\nservices:\n  http: \"127.0.0.1:{port}\"\n"),
        )
        .unwrap();
    }
    let set = load_set(&set_dir).unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut caps = Vec::new();
    for dir in ["ref", "cand"] {
        let t = load_target(&root.join("refs").join(dir)).unwrap();
        let mut opts = CaptureOptions::new(Condition {
            kind: ConditionKind::Immediate,
            label: dir.into(),
            note: None,
        });
        opts.reps = 5;
        caps.push(
            capture(&set, &t, &opts, env.clone(), &root.join("captures"))
                .await
                .unwrap(),
        );
    }
    let reference = Captures::load(&caps[..1]).unwrap();
    let an = analyze(&reference, &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    assert!(
        an.fields
            .iter()
            .any(|f| f.segment == "m0/h/date/0" && f.class.family() == "time-derived"),
        "{:#?}",
        an.fields
    );
    let candidate = Captures::load(&caps[1..]).unwrap();
    let options = DiffOptions {
        timing: common::timing_enabled(),
        ..DiffOptions::default()
    };
    if !options.timing {
        eprintln!("skip: nginx response times (RSH_LAB_TIMING is not set)");
    }
    let d = diff(&an, &candidate, &options);
    for p in &d.probes {
        assert!(p.passed, "{}: {:#?}", p.probe, p.findings);
    }

    // Tool parity with curl (the nginx image ships curl), inside the stack's network.
    let spec = ToolSpec {
        name: "curl-i".into(),
        description: None,
        image: IMAGE.into(),
        entrypoint: Some("curl".into()),
        args: vec![
            "-sS".into(),
            "-i".into(),
            "--max-time".into(),
            "10".into(),
            "{{url}}".into(),
        ],
        timeout_s: 60,
        parser: Parser::None,
        normalise: vec![NormRule::Replace {
            pattern: r"[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT".into(),
            with: "<imf-date>".into(),
        }],
        compare_stderr: true,
        compare_exit: true,
    };
    let target = |label: &str, host: &str| ToolTarget {
        label: label.into(),
        host: host.into(),
        port: 80,
        scheme: "http".into(),
        vhost: host.into(),
        facts: Vec::new(),
    };
    let runner = DockerToolRunner {
        network: Some(stack.net.clone()),
        ..DockerToolRunner::default()
    };
    let rep = compare_tools(
        &runner,
        &[&spec],
        &target("reference", &ref_name),
        &target("candidate", &cand_name),
        None,
    )
    .await;
    assert_eq!(rep.passed, 1, "{rep:#?}");
    let lines = &rep.tools[0].reference.as_ref().unwrap().normalised;
    assert!(
        lines.iter().any(|l| l.starts_with("HTTP/1.1 200")),
        "{lines:#?}"
    );
    assert!(lines.iter().any(|l| l == "Date: <imf-date>"), "{lines:#?}");
    drop(stack);
}

/// The lab's pinned nginx image (lab/refs/nginx-1.30.9), else `nginx:alpine`; local only.
const LAB_IMAGE: &str =
    "nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce";

const COMPILE_SET: &str = r#"set: nginx-compile
version: 1
defaults: { transport: tcp, service: http }
probes:
  - id: get-root
    tags: [baseline]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: get-random
    tags: ["class:random-path"]
    steps:
      - send: 'GET /{{rand.alnum:12}} HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-admin
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /admin/login.php HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-backup
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /backup.zip HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-git
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /.git/HEAD HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: keep-alive-two
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: idle, idle_ms: 200, timeout_ms: 5000 }
      - send: 'GET /nope HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: head-root
    steps:
      - send: 'HEAD / HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: host-port-invalid
    tags: [malformed]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}:abc\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: bad-version
    tags: [malformed]
    steps:
      - send: 'GET / HTTP/9.9\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: unknown-method
    tags: [malformed]
    steps:
      - send: 'BREW / HTTP/1.1\r\nHost: {{target.host}}\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_compiled_bundle_passes_the_gate() {
    use rsh_lab::compiler::build::{BuildOptions, build};
    use rsh_lab::compiler::{CompilerConfig, Source, compile, write_bundle};
    if docker(&["info", "--format", "{{.ServerVersion}}"]).is_none() {
        eprintln!("SKIP: docker not available");
        return;
    }
    let image = [LAB_IMAGE, IMAGE]
        .into_iter()
        .find(|i| docker(&["image", "inspect", "--format", "{{.Id}}", i]).is_some());
    let Some(image) = image else {
        eprintln!("SKIP: neither {LAB_IMAGE} nor {IMAGE} is present locally");
        return;
    };
    let sfx = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    );
    let mut stack = Stack {
        net: format!("rsh-lab-compile-{sfx}"),
        containers: Vec::new(),
    };
    if docker(&["network", "create", &stack.net]).is_none() {
        eprintln!("SKIP: cannot create a docker network");
        return;
    }
    let (_, port) = start_image(&mut stack, "cref", &sfx, image).expect("start reference");
    assert!(wait_ready(port).await, "nginx not ready");
    let tmp = tempfile::tempdir().unwrap();
    let root_buf = tmp.path().to_path_buf();
    let root = root_buf.as_path();
    // RSH_LAB_KEEP keeps the directory for inspection; otherwise it is removed at the end.
    let _tmp = if std::env::var_os("RSH_LAB_KEEP").is_some() {
        eprintln!("kept {}", root.display());
        let _ = tmp.keep();
        None
    } else {
        Some(tmp)
    };
    let set_dir = root.join("corpus/nginx-compile");
    std::fs::create_dir_all(&set_dir).unwrap();
    std::fs::write(set_dir.join("probes.yaml"), COMPILE_SET).unwrap();
    let tdir = root.join("refs/nginx");
    std::fs::create_dir_all(&tdir).unwrap();
    std::fs::write(
        tdir.join("target.yaml"),
        format!("ref: nginx-docker\nvariant: A\nhost: localhost\nproduct: {{ vendor: F5, name: nginx, version: \"{image}\", build: docker }}\nservices:\n  http: \"127.0.0.1:{port}\"\n"),
    )
    .unwrap();
    let set = load_set(&set_dir).unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let t = load_target(&tdir).unwrap();
    let mut opts = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "reference".into(),
        note: None,
    });
    opts.reps = 6;
    let dir = capture(&set, &t, &opts, env.clone(), &root.join("captures"))
        .await
        .unwrap();
    // The reference is no longer needed: the replica is gated against its captures.
    drop(stack);
    let caps = Captures::load(std::slice::from_ref(&dir)).unwrap();
    let an = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let apath = root.join("analysis.json");
    std::fs::write(&apath, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&apath, std::slice::from_ref(&dir)).unwrap();
    let c = compile(
        std::slice::from_ref(&src),
        &CompilerConfig::default(),
        env.clone(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let class = c.report.proposals.iter().find(|p| p.kind == "class");
    assert!(
        class.is_some_and(|p| p.accepted),
        "{:#?}",
        c.report.proposals
    );
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let mut bo = BuildOptions::new(vec![set_dir.clone()], root.join("replica"));
    bo.diff.timing_alpha = 0.001;
    bo.timing = common::timing_enabled();
    if !bo.timing {
        eprintln!("skip: the timing gate of the nginx bundle (RSH_LAB_TIMING is not set)");
    }
    let b = build(&out, std::slice::from_ref(&src), &bo, env)
        .await
        .unwrap();
    // Every probe byte-identical to nginx at its compiled tier, the timing family measured and
    // the verdicts following from it (its own verdict depends on the host's load).
    common::gate::assert_bytes_gate(&b);
}
