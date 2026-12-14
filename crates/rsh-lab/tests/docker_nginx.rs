//! Docker smoke test: two `nginx:alpine` containers as reference and candidate; capture,
//! analyse, diff, and curl tool parity. Skips when Docker or the image is not available
//! locally (never pulls).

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
        IMAGE,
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
    let d = diff(&an, &candidate, &DiffOptions::default());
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
