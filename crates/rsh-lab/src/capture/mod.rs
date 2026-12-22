//! Capture rig: runs a probe set against a target N times under a labelled condition and stores
//! the result as a capture directory.

pub mod model;
pub mod rig;
pub mod store;
pub mod tls;
pub mod view;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;

use crate::capture::model::{
    BlobRef, CAPTURE_SCHEMA, ClientSetup, Condition, CorpusRef, Manifest, ProbeInfo, WireRecord,
};
use crate::capture::rig::{RawRun, RigConfig, RunIds, run_isolated, run_probe};
use crate::capture::store::CaptureWriter;
use crate::corpus::ProbeSet;
use crate::error::LabError;
use crate::target::TargetDef;

/// Options of one capture.
#[derive(Clone, Debug)]
pub struct CaptureOptions {
    /// Repetitions of every probe (round-robin: rep 0 of every probe, then rep 1…).
    pub reps: u32,
    /// Pause between two probe runs.
    pub interval_ms: u64,
    pub condition: Condition,
    /// Only these probe ids (all when empty).
    pub probes: Vec<String>,
    /// Only probes carrying one of these tags (all when empty).
    pub tags: Vec<String>,
    pub rig: RigConfig,
    /// Capture id; generated when `None`.
    pub capture_id: Option<String>,
    /// Gives a probe with `fresh_server` its fresh server in place of the target's restart
    /// command (which is then never run): for a server that runs in this process.
    pub fresh: Option<Arc<dyn FreshServer>>,
    /// A reference without network, started for this run. Probes tagged `untrusted`
    /// (attacker requests) are sent through it and in no other way.
    pub isolated: Option<crate::isolation::Route>,
    /// After the probes, scan each service that a probe reached over TLS from the first byte
    /// with JARM (ten handshakes each) and keep the result in [`JARM_FILE`].
    pub jarm: bool,
}

/// A server in this process that can start again from nothing.
pub trait FreshServer: std::fmt::Debug + Send + Sync {
    /// Drops all state the server built up since it started.
    fn reset(&self) -> Result<(), LabError>;
}

impl CaptureOptions {
    /// Defaults with the given condition.
    pub fn new(condition: Condition) -> Self {
        Self {
            reps: 5,
            interval_ms: 0,
            condition,
            probes: Vec::new(),
            tags: Vec::new(),
            rig: RigConfig::default(),
            capture_id: None,
            fresh: None,
            isolated: None,
            jarm: true,
        }
    }
}

/// The JARM results of a capture directory.
pub const JARM_FILE: &str = "jarm.json";
/// Schema of [`JarmFile`].
pub const JARM_SCHEMA: &str = "rsh-lab/jarm@1";

/// [`JARM_FILE`]: one JARM hash per service.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JarmFile {
    pub schema: String,
    pub services: std::collections::BTreeMap<String, String>,
}

/// Longest [`scan_jarm`] waits for a name to resolve.
const JARM_RESOLVE: Duration = Duration::from_secs(5);

/// JARM of every service of `probes` that is TLS from the first byte. A service that cannot be
/// reached is left out.
async fn scan_jarm(
    probes: &[&crate::corpus::Probe],
    target: &TargetDef,
    env: &dyn Env,
) -> JarmFile {
    let names: std::collections::BTreeSet<&str> = probes
        .iter()
        .filter(|p| !untrusted(p) && p.transport == crate::corpus::TransportKind::Tls)
        .map(|p| p.service.as_str())
        .collect();
    let mut services = std::collections::BTreeMap::new();
    for name in names {
        let Some(svc) = target.service(name) else {
            continue;
        };
        let lookup = tokio::net::lookup_host((svc.host.as_str(), svc.port));
        let addr = tokio::time::timeout(JARM_RESOLVE, lookup)
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|mut a| a.next());
        let Some(addr) = addr else {
            tracing::warn!(service = name, "JARM: the service address does not resolve");
            continue;
        };
        let scan = rsh_fingerprint::jarm::scan(
            &rsh_fingerprint::jarm::JarmTarget {
                addr,
                sni: target.sni_for(svc),
            },
            &rsh_fingerprint::jarm::JarmScanOptions::default(),
            env,
        )
        .await;
        services.insert(name.to_owned(), scan.fingerprint().value);
    }
    JarmFile {
        schema: JARM_SCHEMA.to_owned(),
        services,
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// `<ref>-<variant>-<label>-<UTC time>-<random>`.
pub fn new_capture_id(target: &TargetDef, cond: &Condition, env: &dyn Env) -> String {
    let secs = rsh_base::unix_seconds(env);
    let stamp = time::OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap_or(0))
        .ok()
        .map(|t| {
            format!(
                "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute(),
                t.second()
            )
        })
        .unwrap_or_else(|| "00000000T000000Z".into());
    let rnd: [u8; 2] = rsh_base::random_array(env);
    sanitize(&format!(
        "{}-{}-{}-{}-{}",
        target.ref_id,
        target.variant,
        cond.label,
        stamp,
        hex::encode(rnd)
    ))
}

pub(crate) fn rfc3339(env: &dyn Env) -> String {
    let secs = rsh_base::unix_seconds(env);
    time::OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap_or(0))
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Summary of a probe for the manifest.
pub fn probe_info(p: &crate::corpus::Probe) -> ProbeInfo {
    ProbeInfo {
        id: p.id.clone(),
        tags: p.tags.clone(),
        route_class: p.route_class(),
        transport: p.transport,
        service: p.service.clone(),
        recv_steps: p.recv_steps(),
    }
}

/// Stores the bytes of a raw run and writes its record.
pub fn store_run(w: &mut CaptureWriter, mut raw: RawRun) -> Result<(), LabError> {
    raw.run.tx = w.put_blob(&raw.tx)?;
    raw.run.rx = w.put_blob(&raw.rx)?;
    for (rec, certs) in raw.run.tls.iter_mut().zip(raw.certs.iter()) {
        let mut refs: Vec<BlobRef> = Vec::new();
        for c in certs {
            refs.push(w.put_blob(c)?);
        }
        rec.certs = refs;
    }
    if let Some((tx, rx, events)) = raw.wire.take() {
        raw.run.wire = Some(WireRecord {
            tx: w.put_blob(&tx)?,
            rx: w.put_blob(&rx)?,
            events,
        });
    }
    w.write_run(&raw.run)
}

/// Restarts the reference with the target's restart command (argv, no shell; lab
/// configuration, never network input), then waits until `service` accepts a TCP connection.
pub async fn restart_reference(
    r: &crate::target::RestartSpec,
    target: &TargetDef,
    service: &str,
) -> Result<(), LabError> {
    let (prog, args) = r
        .argv
        .split_first()
        .ok_or_else(|| LabError::Invalid("restart: empty argv".into()))?;
    let status = tokio::time::timeout(
        Duration::from_millis(r.timeout_ms),
        tokio::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .map_err(|_| {
        LabError::Invalid(format!(
            "restart: {prog} did not finish in {} ms",
            r.timeout_ms
        ))
    })?
    .map_err(|e| LabError::Invalid(format!("restart: {prog}: {e}")))?;
    if !status.success() {
        return Err(LabError::Invalid(format!(
            "restart: {prog} exited with {status}"
        )));
    }
    let svc = target
        .service(service)
        .ok_or_else(|| LabError::Invalid(format!("restart: no service {service:?}")))?;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(r.ready_ms);
    loop {
        let attempt = tokio::time::timeout(
            Duration::from_millis(1000),
            tokio::net::TcpStream::connect((svc.host.as_str(), svc.port)),
        )
        .await;
        if matches!(attempt, Ok(Ok(_))) {
            // The accepting socket can precede the server's readiness: settle briefly.
            tokio::time::sleep(Duration::from_millis(r.settle_ms)).await;
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(LabError::Invalid(format!(
                "restart: service {service} not accepting after {} ms",
                r.ready_ms
            )));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// What the reference of this capture runs, refused when it is not what the target declares.
/// `None` when it is not a lab stack, or Docker cannot be asked.
fn running_reference(
    target: &TargetDef,
    probes: &[&crate::corpus::Probe],
    opts: &CaptureOptions,
) -> Result<Option<crate::reference::RunningImage>, LabError> {
    use crate::reference::RunningImage;
    // Attacker requests go to a reference of their own, verified when it was started.
    if probes.iter().any(|p| untrusted(p)) {
        return Ok(opts.isolated.as_ref().map(|route| {
            let v = route.verified();
            RunningImage {
                name: v.image,
                id: v.image_id,
                repo_digests: Vec::new(),
                version: None,
            }
        }));
    }
    let lab_stack = target
        .product
        .as_ref()
        .is_some_and(|p| p.pointer("/deployment/compose").is_some());
    if !lab_stack || opts.fresh.is_some() {
        return Ok(None);
    }
    let docker = match crate::isolation::DockerCli::local() {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("what the reference runs is not confirmed: {e}");
            return Ok(None);
        }
    };
    let running = crate::reference::look_up(&docker, target)?;
    if let Some(running) = &running {
        crate::reference::confirm(target, running)?;
    }
    Ok(running)
}

/// Whether an attacker wrote what the probe sends.
pub(crate) fn untrusted(p: &crate::corpus::Probe) -> bool {
    p.tags.iter().any(|t| t == crate::misses::UNTRUSTED_TAG)
}

/// Runs `set` against `target` and writes `<out_root>/<capture_id>/`. Returns that directory.
pub async fn capture(
    set: &ProbeSet,
    target: &TargetDef,
    opts: &CaptureOptions,
    env: Arc<dyn Env>,
    out_root: &Path,
) -> Result<PathBuf, LabError> {
    if opts.reps == 0 {
        return Err(LabError::Invalid("reps must be at least 1".into()));
    }
    let selected: Vec<_> = set
        .probes
        .iter()
        .filter(|p| opts.probes.is_empty() || opts.probes.contains(&p.id))
        .filter(|p| opts.tags.is_empty() || p.tags.iter().any(|t| opts.tags.contains(t)))
        .collect();
    if selected.is_empty() {
        return Err(LabError::Invalid("no probe selected".into()));
    }
    let capture_id = opts
        .capture_id
        .clone()
        .unwrap_or_else(|| new_capture_id(target, &opts.condition, env.as_ref()));
    let manifest = Manifest {
        schema: CAPTURE_SCHEMA.to_owned(),
        capture_id: capture_id.clone(),
        created_at: rfc3339(env.as_ref()),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        condition: opts.condition.clone(),
        target: target.clone(),
        running: running_reference(target, &selected, opts)?,
        corpus: CorpusRef {
            set: set.set.clone(),
            version: set.version,
            sha256: set.sha256.clone(),
            held_out: set.held_out,
        },
        reps: opts.reps,
        interval_ms: opts.interval_ms,
        client: ClientSetup {
            bind: opts.rig.bind,
            tls: opts.rig.tls.clone(),
        },
        probes: Vec::new(),
        skipped: Vec::new(),
        runs: 0,
    };
    let mut runnable = Vec::new();
    // A server reset from this process is never also restarted by command.
    let restart = match opts.fresh {
        Some(_) => None,
        None => target.restart(),
    };
    let mut w = CaptureWriter::create(out_root, manifest)?;
    for p in selected {
        if untrusted(p) {
            // Attacker requests go to the reference started for them, never to the address
            // the target definition gives.
            match &opts.isolated {
                Some(route) if p.fresh_server => w.skip(
                    &p.id,
                    &format!("untrusted and needs a fresh server, which {route:?} cannot give"),
                ),
                Some(route) if route.covers(&p.service) => runnable.push(p),
                _ => w.skip(
                    &p.id,
                    "untrusted request: sent only by import-misses, to a reference without \
                     network",
                ),
            }
        } else if target.service(&p.service).is_none() {
            w.skip(
                &p.id,
                &format!("service {:?} not in target definition", p.service),
            );
        } else if p.fresh_server && restart.is_none() && opts.fresh.is_none() {
            w.skip(
                &p.id,
                "needs a fresh server (fresh_server: true) and the target defines no product.deployment.restart",
            );
        } else {
            runnable.push(p);
        }
    }
    let mut seq = 0u64;
    for rep in 0..opts.reps {
        for p in &runnable {
            let ids = RunIds {
                capture_id: capture_id.clone(),
                seq,
                rep,
            };
            if p.fresh_server {
                if let Some(server) = &opts.fresh {
                    server.reset()?;
                } else if let Some(r) = &restart {
                    restart_reference(r, target, &p.service).await?;
                }
            }
            let raw = match opts.isolated.clone().filter(|_| untrusted(p)) {
                Some(route) => {
                    // A second line behind the structure: look again before every request.
                    let again = route.clone();
                    tokio::task::spawn_blocking(move || again.check())
                        .await
                        .map_err(|e| LabError::Invalid(format!("isolation check: {e}")))??;
                    run_isolated(&route, p, &set.set, target, &opts.rig, env.clone(), &ids).await
                }
                None => run_probe(p, &set.set, target, &opts.rig, env.clone(), &ids).await,
            };
            tracing::debug!(probe = %p.id, rep, outcome = ?raw.run.outcome.kind, "probe run");
            store_run(&mut w, raw)?;
            seq += 1;
            if opts.interval_ms > 0 {
                tokio::time::sleep(Duration::from_millis(opts.interval_ms)).await;
            }
        }
    }
    w.set_probes(runnable.iter().map(|p| probe_info(p)).collect());
    if opts.jarm {
        let jarm = scan_jarm(&runnable, target, env.as_ref()).await;
        if !jarm.services.is_empty() {
            let path = w.dir().join(JARM_FILE);
            let text = serde_json::to_string_pretty(&jarm)?;
            std::fs::write(&path, text).map_err(|e| LabError::io(&path, e))?;
        }
    }
    w.finish()
}
