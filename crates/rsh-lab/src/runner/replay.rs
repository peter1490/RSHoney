//! Sending recorded requests to a reference.
//!
//! **An attacker wrote these requests.** They go the way `import-misses` sends them and no
//! other: to a reference started for the job with no network at all ([`crate::isolation`]).
//! One capture per request, so that a reference that stops answering is pinned on the request
//! that did it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use rsh_base::Env;

use super::JobError;
use super::refs::Reference;
use super::wire::{CorpusVersion, Provenance};
use crate::capture::model::{Condition, ConditionKind, OutcomeKind};
use crate::capture::store::Capture;
use crate::capture::{CaptureOptions, capture};
use crate::isolation::{Docker, Plan, Route};
use crate::misses::{MissRecord, MissRecordRequest, select, write_probe_set};

/// Name of the probe set the requests become.
const SET: &str = "misses";

/// A request to send.
#[derive(Clone, Debug)]
pub struct Request {
    /// `http` or `https`: the reference's service it goes to.
    pub protocol: String,
    /// SHA-256 of the bytes.
    pub sha256: String,
    /// The bytes, as the attacker sent them.
    pub bytes: Vec<u8>,
}

/// What the reference did with one request.
#[derive(Clone, Debug)]
pub struct Answer {
    /// What it sent, one per repetition.
    pub replies: Vec<Vec<u8>>,
    /// How the first exchange ended.
    pub outcome: OutcomeKind,
    /// The reference was no longer there after this request.
    pub stopped: bool,
}

/// What a replay did.
#[derive(Debug)]
pub struct Replayed {
    /// What it was measured against.
    pub provenance: Provenance,
    /// Request SHA-256 → answer.
    pub answers: BTreeMap<String, Answer>,
    /// Request SHA-256 → why it was not sent.
    pub unsent: BTreeMap<String, String>,
}

/// Whether the bytes begin with a request line. A request kept without its head (a body, a
/// fragment) is not one, and replaying it as if it were would measure nothing.
pub fn is_request(bytes: &[u8]) -> bool {
    let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.splitn(2, |b| *b == b' ');
    let (Some(method), Some(rest)) = (parts.next(), parts.next()) else {
        return false;
    };
    let token = !method.is_empty()
        && method.len() <= 32
        && method
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b));
    token && (crate::util::find(rest, b"HTTP/").is_some() || rest.starts_with(b"/"))
}

fn busy(e: impl std::fmt::Display) -> JobError {
    JobError::busy(e.to_string())
}

async fn still_there(route: &Route) -> Result<bool, JobError> {
    let route = route.clone();
    tokio::task::spawn_blocking(move || route.check().is_ok())
        .await
        .map_err(busy)
}

/// Sends each request `reps` times to `reference`, started for this and removed after.
/// `dir` is the job's own directory; the captures stay under `captures`.
pub async fn replay(
    docker: Arc<dyn Docker>,
    env: Arc<dyn Env>,
    reference: &Reference,
    requests: &[Request],
    reps: u32,
    dir: &Path,
    captures: &Path,
) -> Result<Replayed, JobError> {
    let objects = dir.join("objects");
    std::fs::create_dir_all(&objects).map_err(busy)?;
    let mut records = Vec::new();
    for r in requests {
        if r.sha256 != crate::util::sha256_hex(&r.bytes) {
            return Err(JobError::refused("a request does not match its SHA-256"));
        }
        std::fs::write(objects.join(&r.sha256), &r.bytes).map_err(busy)?;
        records.push(MissRecord {
            id: None,
            profile: None,
            count: 1,
            request: MissRecordRequest {
                protocol: r.protocol.clone(),
                request_sha256: Some(r.sha256.clone()),
            },
        });
    }
    let (probes, report) = select(&records, &objects, super::MAX_REQUESTS);
    let sent: BTreeSet<&str> = probes.iter().map(|p| p.sha256.as_str()).collect();
    let why = report
        .skipped
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let mut unsent: BTreeMap<String, String> = requests
        .iter()
        .filter(|r| !sent.contains(r.sha256.as_str()))
        .map(|r| (r.sha256.clone(), format!("not sent: {why}")))
        .collect();
    if probes.is_empty() {
        return Err(JobError::refused(format!(
            "none of the requests can be sent: {why}"
        )));
    }
    let set_dir = write_probe_set(&dir.join("corpus"), SET, &probes).map_err(busy)?;
    let set = crate::corpus::load_set(&set_dir).map_err(busy)?;
    let services: BTreeSet<String> = probes.iter().map(|p| p.service.clone()).collect();
    let route = {
        let docker = docker.clone();
        let env = env.clone();
        let target_path = reference.target_path.clone();
        let target = reference.target.clone();
        tokio::task::spawn_blocking(move || {
            let plan = Plan::from_lab(docker.as_ref(), &target_path, &target, &services)?;
            Route::start(docker, plan, env.as_ref())
        })
        .await
        .map_err(busy)?
        // A definition that may not take attacker requests stays refused; anything else
        // (Docker, memory) may work later.
        .map_err(|e| match e {
            crate::LabError::Invalid(why) => JobError::refused(why),
            other => busy(other),
        })?
    };
    let verified = route.verified();
    let mut answers = BTreeMap::new();
    let mut capture_ids = Vec::new();
    let mut stopped = false;
    for p in &probes {
        if stopped {
            unsent.insert(
                p.sha256.clone(),
                "not sent: the reference had stopped after an earlier request".into(),
            );
            continue;
        }
        let id = format!("miss-{}", p.sha256.get(..16).unwrap_or(&p.sha256));
        let mut opts = CaptureOptions::new(Condition {
            kind: ConditionKind::State,
            label: "lab-replay".into(),
            note: Some("recorded requests replayed for the control plane".into()),
        });
        opts.reps = reps;
        opts.probes = vec![id.clone()];
        opts.isolated = Some(route.clone());
        let out = match capture(&set, &reference.target, &opts, env.clone(), captures).await {
            Ok(out) => out,
            Err(e) if still_there(&route).await? => return Err(busy(e)),
            Err(_) => {
                answers.insert(
                    p.sha256.clone(),
                    Answer {
                        replies: Vec::new(),
                        outcome: OutcomeKind::IoError,
                        stopped: true,
                    },
                );
                stopped = true;
                continue;
            }
        };
        let cap = Capture::load(&out).map_err(busy)?;
        let mut runs: Vec<_> = cap.runs.iter().filter(|r| r.probe == id).collect();
        runs.sort_by_key(|r| r.rep);
        let Some(first) = runs.first() else {
            unsent.insert(p.sha256.clone(), "not sent: the lab skipped it".into());
            continue;
        };
        let outcome = first.outcome.kind;
        let replies = runs
            .iter()
            .map(|r| cap.blob(&r.rx))
            .collect::<Result<Vec<_>, _>>()
            .map_err(busy)?;
        capture_ids.push(cap.manifest.capture_id.clone());
        stopped = !still_there(&route).await?;
        answers.insert(
            p.sha256.clone(),
            Answer {
                replies,
                outcome,
                stopped,
            },
        );
    }
    if capture_ids.is_empty() {
        return Err(JobError::refused(
            "the reference stopped on the first request before anything was captured",
        ));
    }
    Ok(Replayed {
        provenance: Provenance {
            reference: reference.name.clone(),
            image: verified.image,
            image_digest: verified.image_id,
            capture_ids,
            corpora: vec![CorpusVersion {
                set: SET.to_owned(),
                version: set.version,
                sha256: Some(set.sha256.clone()),
            }],
        },
        answers,
        unsent,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_request_line_is_required() {
        for yes in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"get  /x?a=1 HTTP/9.9\n",
            b"POST /login HTTP/1.1\r\nContent-Length: 3\r\n\r\nab",
            b"GET /",
            b"\x21#$ * HTTP/1.0\r\n",
        ] {
            assert!(is_request(yes), "{yes:?}");
        }
        for no in [
            &b""[..],
            b"username=admin&password=x",
            b"{\"user\": \"a\"}",
            b"<?xml version=\"1.0\"?>",
            b"--boundary\r\nContent-Disposition: form-data\r\n",
            b"\x16\x03\x01\x02\x00\x01",
            b"hello world",
            b" GET / HTTP/1.1",
        ] {
            assert!(!is_request(no), "{no:?}");
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_judged(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = is_request(&bytes);
        }
    }
}
