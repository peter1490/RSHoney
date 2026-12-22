//! The worker without Docker: what it does when the control plane cannot keep a result yet,
//! and when Docker fails while a reference starts.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::SystemEnv;
use rsh_lab::LabError;
use rsh_lab::isolation::{Connecting, Docker, Reaper};
use rsh_lab::runner::client::Token;
use rsh_lab::runner::refs::Reference;
use rsh_lab::runner::replay::{Request, replay};
use rsh_lab::runner::{Options, Worker};
use rsh_lab::target::load_target;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Every request a stand-in control plane got: path and body.
type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// Reads one HTTP request: its path and its JSON body.
async fn read_request(s: &mut tokio::net::TcpStream) -> Option<(String, Value)> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&bytes[..at]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if bytes.len() >= at + 4 + length {
                let path = head.split_whitespace().nth(1)?.to_owned();
                let body = serde_json::from_slice(&bytes[at + 4..]).unwrap_or(Value::Null);
                return Some((path, body));
            }
        }
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
}

/// One job that is refused without Docker, and a result route that cannot keep it at first:
/// slowly enough for the lease to need renewing.
async fn control_plane(seen: Seen) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let Some((path, body)) = read_request(&mut s).await else {
                    return;
                };
                let earlier = {
                    let mut seen = seen.lock().unwrap();
                    let earlier = seen.iter().filter(|(p, _)| *p == path).count();
                    seen.push((path.clone(), body));
                    earlier
                };
                let (status, answer) = if path.ends_with("/waiting") {
                    (200, json!({"kinds": ["miss_replay"]}))
                } else if path.ends_with("/claim") {
                    let spec = json!({"kind": "miss_replay", "miss": "m1", "profile": "web@1",
                        "protocol": "ssh", "request_sha256": "00"});
                    (
                        200,
                        json!({"job": {"id": "job_1", "spec": spec, "attempt": 1,
                            "lease": "the-lease"}}),
                    )
                } else if path.ends_with("/result") && earlier == 0 {
                    tokio::time::sleep(Duration::from_secs(11)).await;
                    (500, json!({"title": "not now"}))
                } else if path.ends_with("/result") {
                    (200, json!({"state": "failed"}))
                } else {
                    (200, json!({}))
                };
                let answer = answer.to_string();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    at
}

#[tokio::test]
async fn a_result_is_sent_again_under_its_lease_until_it_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    for d in ["lab/refs", "lab/corpus"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    for f in ["lab/up.sh", "lab/down.sh"] {
        std::fs::write(dir.path().join(f), "# test\n").unwrap();
    }
    let seen = Seen::default();
    let server = control_plane(seen.clone()).await;
    let mut options = Options::new(server, Token::new("rshl_test").unwrap(), dir.path());
    options.lease_seconds = 30;
    let worker = Worker::new(options, Arc::new(SystemEnv::new())).unwrap();
    let done = worker.run_once().await.unwrap().expect("a job");
    assert_eq!(done.state, "failed");

    let seen = seen.lock().unwrap();
    let sent = |end: &str| -> Vec<&Value> {
        seen.iter()
            .filter(|(p, _)| p.ends_with(end))
            .map(|(_, b)| b)
            .collect()
    };
    let results = sent("/result");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0]["report"]["kind"], "failed");
    // The lease was renewed while the result was on its way.
    assert!(!sent("/jobs/job_1/heartbeat").is_empty());
    // The probe sets go out under the job.
    let corpora = sent("/corpora");
    assert_eq!(corpora.len(), 1);
    assert_eq!(corpora[0]["job"], "job_1");
    assert_eq!(corpora[0]["lease"], "the-lease");
}

/// Docker that starts containers and then fails when asked about them, or is not local.
struct Broken {
    local: bool,
    definition: Value,
}

struct Nothing;

impl Reaper for Nothing {}

impl Docker for Broken {
    fn is_local(&self) -> Result<(), LabError> {
        self.local
            .then_some(())
            .ok_or_else(|| LabError::Invalid("refusing to send attacker requests: remote".into()))
    }

    fn definition(&self, _: &Path) -> Result<Value, LabError> {
        Ok(self.definition.clone())
    }

    fn image(&self, _: &str) -> Result<Value, LabError> {
        Ok(json!({"Id": "sha256:aaaa"}))
    }

    fn run(&self, _: &[String]) -> Result<String, LabError> {
        Ok("id".into())
    }

    fn exec(&self, _: &str, _: &[String]) -> Result<bool, LabError> {
        Err(LabError::Docker("docker exec: the daemon went away".into()))
    }

    fn container(&self, _: &str) -> Result<Value, LabError> {
        Err(LabError::Docker(
            "docker inspect: the daemon went away".into(),
        ))
    }

    fn containers(&self, _: &[String]) -> Result<Vec<String>, LabError> {
        Ok(Vec::new())
    }

    fn reaper(&self, _: &[String]) -> Result<Box<dyn Reaper>, LabError> {
        Ok(Box::new(Nothing))
    }

    fn connect<'a>(&'a self, _: &'a str, _: Ipv4Addr, _: SocketAddrV4) -> Connecting<'a> {
        Box::pin(async { Err(std::io::Error::other("never reached")) })
    }
}

#[tokio::test]
async fn a_docker_failure_is_worth_another_try_and_a_refusal_is_not() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(tmp.path())
        .unwrap()
        .join("lab/refs/web");
    std::fs::create_dir_all(dir.join("a")).unwrap();
    std::fs::write(dir.join("compose.yaml"), "services: {}\n").unwrap();
    let target_path = dir.join("a/target.yaml");
    std::fs::write(
        &target_path,
        "ref: illustrative\nvariant: A\nhost: www.example.test\n\
         product:\n  deployment: { service: web, internal_http: \"web:80\" }\n\
         services:\n  http: { host: \"127.0.0.1\", port: 1 }\n\
         facts:\n  addresses: { server: \"10.231.250.10\", client_seen_by_server: \
         \"10.231.250.2\" }\n",
    )
    .unwrap();
    let reference = Reference {
        name: "web".into(),
        target: load_target(&target_path).unwrap(),
        target_path,
        dir,
    };
    let definition = json!({"services": {"web": {
        "image": "illustrative/web@sha256:11", "restart": "no", "cap_drop": ["NET_RAW"],
        "mem_limit": "67108864", "command": null, "entrypoint": null,
        "networks": {"lab": {}},
    }}});
    let bytes = b"GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n".to_vec();
    let requests = [Request {
        protocol: "http".into(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        bytes,
    }];
    for (local, retryable) in [(true, true), (false, false)] {
        let docker = Arc::new(Broken {
            local,
            definition: definition.clone(),
        });
        let out = tempfile::tempdir().unwrap();
        let error = replay(
            docker,
            Arc::new(SystemEnv::new()),
            &reference,
            &requests,
            1,
            out.path(),
            &out.path().join("captures"),
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert_eq!(error.retryable, retryable, "{}", error.reason);
    }
}
