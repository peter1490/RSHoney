//! `rsh-lab measure`: the parts of the release gate (docs/03 §10) that `rsh-lab build` does not
//! measure — tool verdicts, honeypot detectors and response times — measured for a compiled
//! bundle against its running reference, recorded in `fidelity_gate.measured`, with the
//! evidence of each kept in the bundle's `.lab/measure.json`.
//!
//! The decoy is served from the bundle as `rsh-lab serve-bundle` serves it. Tools see it
//! through the lab's gateway (`lab/candidate.sh`), on a network of its own, as they see a
//! reference; on a Linux engine a [`LoopbackBridge`] carries the gateway's connections to the
//! decoy on the host's loopback. Response times are compared with the reference where its
//! captures were taken; the decoy takes the floor of its own path out of the captured times
//! ([`timed_sides`]).
//!
//! Nothing is judged about a decoy that was not reached: before the tools run, the decoy must
//! answer through the gateway as it answers on its own port ([`decoy::reachable`]), and each
//! tool run counts only when the decoy handled a request during it.
//!
//! Dropping the future of [`measure`] (an interrupt) ends the running tool, removes its
//! container and takes the gateway down.

pub mod decoy;
pub mod timing;
pub mod verdicts;
pub mod wrappers;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_profile::spec::DistributionSpec;
use rsh_profile::{
    Bundle, CheckRecord, CheckState, GateCheck, GateMeasurement, GateRecorded, LoadOptions,
    MeasuredReference, MeasuredTlsPersona, record_gate,
};
use serde::{Deserialize, Serialize};

use crate::compiler::SIDECAR_DIR;
use crate::compiler::build::{illustrative_persona, load_persona};
use crate::corpus::{Probe, load_set};
use crate::detectors::DetectorReport;
use crate::detectors_checks::{self, Endpoint, Pair, Subject};
use crate::error::LabError;
use crate::replica::{CALIBRATION_DELAY, Replica};
use crate::target::TargetDef;
use crate::tools::LoopbackBridge;

use decoy::{Gateway, Reference};
use timing::{TimingOptions, TimingReport, TimingVerdict};
use verdicts::{ToolReport, ToolSides, ToolState, ToolVerdict};
use wrappers::Wrappers;

/// Schema of [`Evidence`].
pub const EVIDENCE_SCHEMA: &str = "rsh-lab/measure@1";
/// The evidence file of a bundle, under `.lab/`.
pub const EVIDENCE_FILE: &str = "measure.json";
/// Calibration answers measured through the decoy's path, before the rounds and after them.
const CALIBRATIONS: usize = 64;

fn invalid(what: impl Into<String>) -> LabError {
    LabError::Invalid(what.into())
}

/// A part of the gate `measure` can measure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Component {
    Tools,
    Detectors,
    Timing,
}

impl Component {
    pub const ALL: [Component; 3] = [Component::Tools, Component::Detectors, Component::Timing];

    pub fn check(self) -> GateCheck {
        match self {
            Component::Tools => GateCheck::Tools,
            Component::Detectors => GateCheck::Detectors,
            Component::Timing => GateCheck::Timing,
        }
    }
}

/// What to measure, and against what.
#[derive(Clone, Debug)]
pub struct Options {
    /// The compiled bundle directory.
    pub bundle: PathBuf,
    /// The lab directory (`lab/`).
    pub lab: PathBuf,
    /// The probe sets (`lab/corpus`).
    pub corpora: PathBuf,
    /// The running reference, its variant, and the second installation used to tell what must
    /// differ between two decoys.
    pub reference: String,
    pub variant: String,
    pub second_variant: Option<String>,
    /// The TLS persona of the bundle's TLS surfaces.
    pub tls_persona: Option<PathBuf>,
    /// The persona facts; the bundle's illustrative persona without one.
    pub persona: Option<PathBuf>,
    pub components: Vec<Component>,
    /// Write the results into the bundle.
    pub record: bool,
    /// Where tool runs and logs are kept.
    pub work: PathBuf,
    pub timing: TimingOptions,
    /// Leave out the checks that wait for server timeouts.
    pub quick: bool,
    /// Longest wait of one of those.
    pub timeout_wait: Duration,
    /// Protected paths, for the authentication check.
    pub auth_paths: Vec<String>,
    pub docker: String,
}

/// A component's evidence and when it was taken.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Taken<T> {
    /// RFC 3339.
    pub at: String,
    /// The reference compared with, as `id/variant`.
    pub reference: String,
    pub report: T,
}

/// Why each component says what it says (`.lab/measure.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub schema: String,
    /// The content measured, as in `fidelity_gate.measured`.
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Taken<ToolReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detectors: Option<Taken<DetectorReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<Taken<TimingReport>>,
}

impl Evidence {
    fn new(content_sha256: &str) -> Self {
        Self {
            schema: EVIDENCE_SCHEMA.into(),
            content_sha256: content_sha256.into(),
            tools: None,
            detectors: None,
            timing: None,
        }
    }

    /// Only the parts that produced the records in `measured`. A later `build` replaces the
    /// records, and what stood behind the old ones explains nothing any more.
    pub fn behind(mut self, measured: Option<&GateMeasurement>) -> Self {
        let recorded = |check: GateCheck, of: CheckRecord| {
            measured.and_then(|m| m.checks.get(&check)) == Some(&of)
        };
        self.tools = self
            .tools
            .filter(|t| recorded(GateCheck::Tools, t.report.record()));
        self.detectors = self
            .detectors
            .filter(|t| recorded(GateCheck::Detectors, t.report.record()));
        self.timing = self
            .timing
            .filter(|t| recorded(GateCheck::Timing, t.report.record()));
        self
    }
}

/// The evidence kept in a bundle, if it is about this content.
pub fn load_evidence(bundle: &Path, content_sha256: &str) -> Option<Evidence> {
    let path = bundle.join(SIDECAR_DIR).join(EVIDENCE_FILE);
    let text = std::fs::read(path).ok()?;
    let e: Evidence = serde_json::from_slice(&text).ok()?;
    (e.schema == EVIDENCE_SCHEMA && e.content_sha256 == content_sha256).then_some(e)
}

/// What [`measure`] did.
#[derive(Debug)]
pub struct Outcome {
    /// The bundle's identifier.
    pub bundle: String,
    pub evidence: Evidence,
    /// The records of the components measured.
    pub records: Vec<(GateCheck, CheckRecord)>,
    /// What was written, when the results were recorded.
    pub recorded: Option<GateRecorded>,
    /// What the run could not clean up.
    pub warnings: Vec<String>,
}

fn rfc3339(env: &dyn Env) -> String {
    let now = time::OffsetDateTime::from(env.now());
    let now = now.replace_nanosecond(0).unwrap_or(now);
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// The port a service of the reference has on an installation.
fn internal_port(target: &TargetDef, service: &str) -> Option<u16> {
    target
        .product
        .as_ref()?
        .get("deployment")?
        .get(format!("internal_{service}"))?
        .as_str()?
        .rsplit(':')
        .next()?
        .parse()
        .ok()
}

fn endpoint(replica: &Replica, host: &str) -> Endpoint {
    Endpoint {
        http: Some(replica.addr()),
        https: replica.tls_addr(),
        host: host.to_owned(),
    }
}

/// Every file of a bundle directory but the hidden ones, bounded.
fn bundle_files(root: &Path) -> Result<Vec<(String, Vec<u8>)>, LabError> {
    const MAX_FILES: usize = 4096;
    const MAX_BYTES: u64 = 256 << 20;
    let mut out = Vec::new();
    let mut total = 0u64;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| LabError::io(&dir, e))? {
            let path = entry.map_err(|e| LabError::io(&dir, e))?.path();
            let hidden = path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'));
            let meta = std::fs::symlink_metadata(&path).map_err(|e| LabError::io(&path, e))?;
            if hidden {
                continue;
            }
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
                if out.len() >= MAX_FILES || total > MAX_BYTES {
                    return Err(invalid("the bundle is too large to scan"));
                }
                let name = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .into_owned();
                out.push((
                    name,
                    std::fs::read(&path).map_err(|e| LabError::io(&path, e))?,
                ));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// The probes of the sets the bundle was compiled from.
fn probes_of(bundle: &Bundle, corpora: &Path) -> Result<Vec<Probe>, LabError> {
    let mut out = Vec::new();
    for entry in &bundle.spec().source.corpus {
        let name = entry.split('@').next().unwrap_or_default();
        if name.is_empty()
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(invalid(format!("{entry:?} is not a probe set name")));
        }
        out.extend(load_set(&corpora.join(name))?.probes);
    }
    Ok(out)
}

/// A decoy of the second installation, with the reference of it.
struct Second {
    reference: Reference,
    replica: Replica,
}

async fn second_installation(
    opts: &Options,
    main: &Reference,
    persona: &serde_json::Value,
    tls: Option<&rsh_tls::TlsPersona>,
    at: &str,
    env: &Arc<dyn Env>,
) -> Result<(Second, Vec<String>), LabError> {
    let variant = opts
        .second_variant
        .as_deref()
        .ok_or_else(|| invalid("no second variant"))?;
    if variant == opts.variant {
        return Err(invalid("the second variant is the first"));
    }
    let reference = decoy::reference(&opts.lab, &opts.reference, variant, at)?;
    let (persona, unmapped) = decoy::persona_for(persona, &main.target, &reference.target);
    let chain = match tls {
        Some(_) => Some(decoy::chain_of(&reference.endpoint).await?),
        None => None,
    };
    let replica = decoy::serve(
        &opts.bundle,
        persona,
        tls.zip(chain.as_deref()),
        env.clone(),
    )
    .await?;
    Ok((Second { reference, replica }, unmapped))
}

/// The two targets a decoy is timed against and at: the reference and the decoy behind the
/// gateway. The reference stays where its captures were taken, with nothing added on its way:
/// the replica takes the floor of its whole path out of the captured times
/// ([`timing::path_floor`]), so a decoy as fast as the product shows the reference's times
/// there, and a hop added on the reference's side alone would count against the decoy.
pub fn timed_sides(reference: &TargetDef, gateway: &TargetDef) -> (TargetDef, TargetDef) {
    (reference.clone(), gateway.clone())
}

/// The median the bundle's latency class `name` pads to.
fn profile_median(bundle: &Bundle, name: &str) -> Option<u64> {
    match bundle.spec().latency.classes.get(name)? {
        DistributionSpec::FixedUs(us) => Some(*us),
        DistributionSpec::QuantilesUs(q) => q.get(q.len() / 2).copied(),
        _ => None,
    }
}

/// The floor of the decoy's path, from calibration answers of the replica.
async fn floor_of(gateway: &TargetDef, replica: &Replica, env: &Arc<dyn Env>) -> Option<Duration> {
    replica.set_calibrating(true);
    let floor = timing::path_floor(
        gateway,
        "http",
        CALIBRATION_DELAY,
        CALIBRATIONS,
        env.clone(),
    )
    .await;
    replica.set_calibrating(false);
    floor
}

async fn time_decoy(
    opts: &Options,
    bundle: &Bundle,
    reference: &TargetDef,
    gateway: &TargetDef,
    replica: &Replica,
    env: &Arc<dyn Env>,
) -> Result<TimingReport, LabError> {
    if cfg!(debug_assertions) {
        return Err(invalid(
            "this rsh-lab is built without optimisation, so the decoy's processing time is not \
             the one it would have: run a release build (cargo run --release)",
        ));
    }
    let probes = probes_of(bundle, &opts.corpora)?;
    let classes: Vec<(String, Vec<Probe>)> = timing::classes_of(&probes, &opts.timing)
        .into_iter()
        .map(|(c, v)| {
            let known = v
                .into_iter()
                .filter(|p| reference.service(&p.service).is_some())
                .filter(|p| gateway.service(&p.service).is_some())
                .collect::<Vec<_>>();
            (c, known)
        })
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let (reference, gateway) = timed_sides(reference, gateway);
    let floor = floor_of(&gateway, replica, env)
        .await
        .ok_or_else(|| invalid("no calibration answer through the decoy's path"))?;
    replica.set_floor(floor);
    tracing::info!(
        floor_us = floor.as_micros(),
        "replica floor through its path"
    );
    let rounds = timing::measure(&classes, &reference, &gateway, &opts.timing, env.clone()).await;
    let mut report = timing::judge(&rounds, &opts.timing);
    let after = floor_of(&gateway, replica, env).await;
    timing::check_floor(&mut report, floor, after);
    for c in &mut report.classes {
        c.profile_median_us = profile_median(bundle, &c.class);
    }
    Ok(report)
}

fn refused(opts: &TimingOptions, why: impl Into<String>) -> TimingReport {
    let mut t = timing::judge(&Default::default(), opts);
    t.verdict = TimingVerdict::Refused;
    t.reason = why.into();
    t
}

/// A measurement of one content uses one TLS persona of a name: what `build` compared with it
/// says nothing about a decoy that serves another.
fn same_tls_persona(
    old: Option<&GateMeasurement>,
    content_sha256: &str,
    tls: Option<&MeasuredTlsPersona>,
) -> Result<(), LabError> {
    let (Some(m), Some(tls)) = (old.filter(|m| m.content_sha256 == content_sha256), tls) else {
        return Ok(());
    };
    if m.tls_personas
        .iter()
        .any(|p| p.name == tls.name && p.sha256 != tls.sha256)
    {
        return Err(invalid(format!(
            "the measurement in the bundle used another TLS persona {}: build again with this \
             one, then measure (or --no-record to measure without recording)",
            tls.name
        )));
    }
    Ok(())
}

/// The gate records the components replace in `old` (when `old` is about this content), or a
/// new measurement of these components alone.
pub fn merge(
    old: Option<&GateMeasurement>,
    content_sha256: &str,
    at: &str,
    by: &str,
    records: &[(GateCheck, CheckRecord)],
    references: &[MeasuredReference],
    tls: Option<&MeasuredTlsPersona>,
) -> Result<GateMeasurement, LabError> {
    let old = old.filter(|m| m.content_sha256 == content_sha256);
    let mut m = match old {
        Some(m) => m.clone(),
        None => GateMeasurement {
            at: at.to_owned(),
            by: by.to_owned(),
            content_sha256: content_sha256.to_owned(),
            references: Vec::new(),
            tls_personas: Vec::new(),
            corpus: Vec::new(),
            held_out: Vec::new(),
            checks: Default::default(),
            not_measured: GateCheck::ALL
                .iter()
                .filter(|c| !records.iter().any(|(r, _)| r == *c))
                .map(|c| {
                    let measured_here = Component::ALL.iter().any(|k| k.check() == *c);
                    let command = if measured_here { "measure" } else { "build" };
                    format!("{c}: not measured (run `rsh-lab {command}`)")
                })
                .collect(),
        },
    };
    same_tls_persona(old, content_sha256, tls)?;
    if let Some(tls) = tls
        && !m.tls_personas.iter().any(|p| p.name == tls.name)
    {
        m.tls_personas.push(tls.clone());
    }
    for r in references {
        if !m
            .references
            .iter()
            .any(|x| x.id == r.id && x.variant == r.variant && x.image == r.image)
        {
            m.references.push(r.clone());
        }
    }
    for (check, record) in records {
        let prefix = format!("{check}:");
        m.not_measured.retain(|l| !l.starts_with(&prefix));
        if matches!(
            record.state,
            CheckState::NotMeasured | CheckState::Incomplete
        ) {
            m.not_measured.push(format!("{check}: {}", record.detail));
        }
        m.checks.insert(*check, record.clone());
    }
    Ok(m)
}

fn write_evidence(dir: &Path, evidence: &Evidence) -> Result<(), LabError> {
    std::fs::create_dir_all(dir).map_err(|e| LabError::io(dir, e))?;
    let path = dir.join(EVIDENCE_FILE);
    let text = serde_json::to_vec_pretty(evidence)?;
    std::fs::write(&path, text).map_err(|e| LabError::io(&path, e))
}

/// The provenance sidecar names the manifest of the bundle it is about.
fn update_provenance(bundle: &Path, digest: &str) -> Result<(), LabError> {
    let Ok(mut prov) = crate::compiler::load_provenance(bundle) else {
        return Ok(());
    };
    prov.bundle_digest = digest.to_owned();
    let path = bundle.join(SIDECAR_DIR).join("provenance.json");
    let text = serde_json::to_vec(&prov)?;
    std::fs::write(&path, text).map_err(|e| LabError::io(&path, e))
}

/// Measures the chosen components and records them.
pub async fn measure(opts: &Options, env: Arc<dyn Env>) -> Result<Outcome, LabError> {
    let bundle = Bundle::load_dir(&opts.bundle, &LoadOptions::default())
        .map_err(|e| invalid(e.to_string()))?;
    let content = bundle.content_sha256().to_owned();
    let at = rfc3339(env.as_ref());
    let has = |c: Component| opts.components.contains(&c);
    let main = decoy::reference(&opts.lab, &opts.reference, &opts.variant, &at)?;
    let name = format!("{}/{}", opts.reference, opts.variant);
    let tls = match (&opts.tls_persona, bundle.surfaces().iter().any(|s| s.tls)) {
        (Some(p), true) => Some(decoy::tls_persona(&bundle, p)?),
        (None, true) => {
            return Err(invalid(
                "the bundle serves TLS: give the persona its surfaces name with --tls-persona",
            ));
        }
        _ => None,
    };
    if opts.record {
        // Refused now rather than after minutes of measuring.
        same_tls_persona(
            bundle.spec().fidelity_gate.measured.as_ref(),
            &content,
            tls.as_ref().map(|t| &t.record),
        )?;
    }
    let persona = match &opts.persona {
        Some(p) => load_persona(p)?,
        None => illustrative_persona(&opts.bundle).unwrap_or_else(|_| serde_json::json!({})),
    };
    let chain = match tls {
        Some(_) => Some(decoy::chain_of(&main.endpoint).await?),
        None => None,
    };
    let tls_persona = tls.as_ref().map(|t| &t.persona);
    let replica = decoy::serve(
        &opts.bundle,
        persona.clone(),
        tls_persona.zip(chain.as_deref()),
        env.clone(),
    )
    .await?;

    let mut ports = vec![replica.addr().port()];
    ports.extend(replica.tls_addr().map(|a| a.port()));
    // Held while the gateway is used: it reaches the decoy on the loopback through this.
    let (_bridge, unbridged) = LoopbackBridge::open_reporting(&opts.docker, &ports).await;
    let mut services = Vec::new();
    for (service, host_port) in [
        ("http", Some(replica.addr().port())),
        ("https", replica.tls_addr().map(|a| a.port())),
    ] {
        if let (Some(internal), Some(port)) = (internal_port(&main.target, service), host_port) {
            services.push((service, internal, port));
        }
    }
    // The nuclei wrapper picks its WordPress templates by the name.
    let prefix = if opts.reference.starts_with("wordpress-") {
        "wordpress-gate"
    } else {
        "gate"
    };
    let gateway = Gateway::up(
        &opts.lab,
        &format!("{prefix}-{}", std::process::id()),
        &name,
        &services,
    )
    .await
    .map_err(|e| e.to_string());
    let wrappers = Wrappers {
        lab: opts.lab.clone(),
        work: opts.work.clone(),
        docker: opts.docker.clone(),
    };
    // The candidate's name in the lab, or why nothing can be pointed at the decoy.
    let candidate = match &gateway {
        Err(why) => Err(format!("no gateway: {why}")),
        Ok(g) => match through_gateway(g, &replica, &main.endpoint.host).await {
            Ok(()) => Ok(format!("cand-{}", g.name)),
            Err(why) if unbridged.is_empty() => Err(why),
            Err(why) => Err(format!("{why}; {}", unbridged.join("; "))),
        },
    };
    let sides = candidate.map(|candidate| ToolSides {
        reference: opts.reference.clone(),
        variant: opts.variant.clone(),
        candidate,
    });
    let seen = || {
        let (answers, misses) = replica.counts();
        answers.saturating_add(misses)
    };

    let mut evidence =
        load_evidence(&opts.bundle, &content).unwrap_or_else(|| Evidence::new(&content));
    let mut records = Vec::new();
    let mut references = vec![main.record.clone()];

    if has(Component::Tools) {
        let report = match &sides {
            Ok(sides) => verdicts::tool_verdicts(&wrappers, sides, &seen).await,
            Err(why) => ToolReport {
                tools: verdicts::tools_for(&opts.reference)
                    .iter()
                    .map(|t| ToolVerdict {
                        tool: (*t).to_owned(),
                        state: ToolState::NotRun,
                        evidence: vec![why.clone()],
                    })
                    .collect(),
            },
        };
        records.push((GateCheck::Tools, report.record()));
        evidence.tools = Some(Taken {
            at: at.clone(),
            reference: name.clone(),
            report,
        });
    }

    if has(Component::Detectors) {
        let public = match &sides {
            Ok(sides) => verdicts::public_detectors(&wrappers, sides, &seen).await,
            Err(why) => verdicts::public_detectors_skipped(why),
        };
        let second = second_installation(opts, &main, &persona, tls_persona, &at, &env).await;
        let product_ports = decoy::product_ports(&main.target);
        let subject = Subject {
            main: Pair {
                reference: main.endpoint.clone(),
                replica: endpoint(&replica, &main.endpoint.host),
            },
            second: second.as_ref().ok().map(|(s, _)| Pair {
                reference: s.reference.endpoint.clone(),
                replica: endpoint(&s.replica, &s.reference.endpoint.host),
            }),
            no_second: second
                .as_ref()
                .err()
                .map_or_else(String::new, |e| e.to_string()),
            product_version: bundle.spec().product.version.clone(),
            surface_ports: bundle
                .surfaces()
                .iter()
                .flat_map(|s| s.ports.clone())
                .collect(),
            product_ports,
            bundle_files: bundle_files(&opts.bundle)?,
            declares_credentials: !bundle.spec().credentials.is_empty(),
            auth_paths: opts.auth_paths.clone(),
            quick: opts.quick,
            timeout_wait: opts.timeout_wait,
            env: env.clone(),
        };
        let mut report = detectors_checks::run(&subject).await;
        if let Ok((s, unmapped)) = &second {
            references.push(s.reference.record.clone());
            if !unmapped.is_empty()
                && let Some(c) = report.checks.iter_mut().find(|c| c.check == "shared")
            {
                c.compared.push_str(&format!(
                    " (persona values not matched to the second installation's facts, so \
                     shared by both decoys: {})",
                    unmapped.join(", ")
                ));
            }
        }
        report.checks.insert(0, public);
        records.push((GateCheck::Detectors, report.record()));
        evidence.detectors = Some(Taken {
            at: at.clone(),
            reference: name.clone(),
            report,
        });
    }

    // Last, with nothing else of this run on the machine.
    if has(Component::Timing) {
        let report = match (&gateway, &sides) {
            (Ok(g), Ok(_)) => time_decoy(opts, &bundle, &main.target, &g.target, &replica, &env)
                .await
                .unwrap_or_else(|e| refused(&opts.timing, e.to_string())),
            (_, Err(why)) => refused(
                &opts.timing,
                format!("no path like the reference's to the decoy: {why}"),
            ),
            (Err(why), _) => refused(
                &opts.timing,
                format!("no path like the reference's to the decoy: {why}"),
            ),
        };
        records.push((GateCheck::Timing, report.record()));
        evidence.timing = Some(Taken {
            at: at.clone(),
            reference: name.clone(),
            report,
        });
    }

    let warnings = conclude(gateway.ok(), &opts.work, &evidence).await?;
    let recorded = if opts.record {
        let measurement = merge(
            bundle.spec().fidelity_gate.measured.as_ref(),
            &content,
            &at,
            concat!("rsh-lab ", env!("CARGO_PKG_VERSION")),
            &records,
            &references,
            tls.as_ref().map(|t| &t.record),
        )?;
        let recorded =
            record_gate(&opts.bundle, measurement).map_err(|e| invalid(e.to_string()))?;
        update_provenance(&opts.bundle, &recorded.digest)?;
        write_evidence(&opts.bundle.join(SIDECAR_DIR), &evidence)?;
        Some(recorded)
    } else {
        None
    };
    Ok(Outcome {
        bundle: bundle.id().to_owned(),
        evidence,
        records,
        recorded,
        warnings: warnings.into_iter().collect(),
    })
}

/// Keeps what was measured with the tool runs, then takes the gateway down: a gateway that
/// will not come down, like a record that is refused later, loses nothing measured. Returns
/// what is to be said about the gateway.
pub async fn conclude(
    gateway: Option<Gateway>,
    work: &Path,
    evidence: &Evidence,
) -> Result<Option<String>, LabError> {
    write_evidence(work, evidence)?;
    let Some(g) = gateway else {
        return Ok(None);
    };
    let name = g.name.clone();
    Ok(g.down().await.err().map(|e| {
        let warning = format!(
            "the gateway of candidate {name} could not be taken down ({e}): remove it with \
             lab/candidate.sh down {name}"
        );
        tracing::warn!("{warning}");
        warning
    }))
}

/// [`decoy::reachable`] through the gateway `g`, for the decoy `replica`.
async fn through_gateway(g: &Gateway, replica: &Replica, host: &str) -> Result<(), String> {
    let gateway = decoy::endpoint_of(&g.target).map_err(|e| e.to_string())?;
    decoy::reachable(&gateway, &endpoint(replica, host)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(state: CheckState, detail: &str) -> CheckRecord {
        CheckRecord {
            state,
            value: None,
            detail: detail.into(),
        }
    }

    fn reference(variant: &str) -> MeasuredReference {
        MeasuredReference {
            id: "illustrative".into(),
            variant: Some(variant.into()),
            version: None,
            image: None,
            captured: None,
        }
    }

    #[test]
    fn a_measurement_replaces_only_the_components_measured() {
        let first = merge(
            None,
            "aa",
            "2026-01-01T00:00:00Z",
            "rsh-lab test",
            &[(GateCheck::Timing, record(CheckState::NotMeasured, "noisy"))],
            &[reference("A")],
            None,
        )
        .expect("new");
        assert_eq!(first.checks.len(), 1);
        assert!(first.not_measured.iter().any(|l| l == "timing: noisy"));
        // What this run did not measure is listed with the command that does.
        for line in [
            "bytes: not measured (run `rsh-lab build`)",
            "tools: not measured (run `rsh-lab measure`)",
        ] {
            assert!(first.not_measured.iter().any(|l| l == line), "{line}");
        }

        let second = merge(
            Some(&first),
            "aa",
            "2026-02-02T00:00:00Z",
            "rsh-lab test",
            &[(GateCheck::Timing, record(CheckState::Passed, "same"))],
            &[reference("A"), reference("B")],
            None,
        )
        .expect("merge");
        assert_eq!(second.at, "2026-01-01T00:00:00Z");
        assert_eq!(second.references.len(), 2);
        assert!(!second.not_measured.iter().any(|l| l.starts_with("timing:")));
        assert_eq!(second.checks[&GateCheck::Timing].state, CheckState::Passed);

        // Over other content, nothing of the old measurement is kept.
        let other = merge(
            Some(&second),
            "bb",
            "2026-03-03T00:00:00Z",
            "rsh-lab test",
            &[(GateCheck::Tools, record(CheckState::Passed, "same"))],
            &[],
            None,
        )
        .expect("other");
        assert_eq!(
            (other.content_sha256.as_str(), other.checks.len()),
            ("bb", 1)
        );
    }

    #[test]
    fn another_tls_persona_is_refused() {
        let persona = |sha: &str| MeasuredTlsPersona {
            name: "p".into(),
            sha256: sha.into(),
        };
        let m = merge(None, "aa", "t", "by", &[], &[], Some(&persona("11"))).expect("new");
        assert!(merge(Some(&m), "aa", "t", "by", &[], &[], Some(&persona("22"))).is_err());
        assert!(merge(Some(&m), "aa", "t", "by", &[], &[], Some(&persona("11"))).is_ok());
    }

    #[test]
    fn evidence_is_shown_only_behind_the_record_it_produced() {
        let report = ToolReport {
            tools: vec![ToolVerdict {
                tool: "nmap".into(),
                state: ToolState::Same,
                evidence: Vec::new(),
            }],
        };
        let mut evidence = Evidence::new("aa");
        evidence.tools = Some(Taken {
            at: "t".into(),
            reference: "r/a".into(),
            report: report.clone(),
        });
        let of = |record: CheckRecord| {
            merge(
                None,
                "aa",
                "t",
                "by",
                &[(GateCheck::Tools, record)],
                &[],
                None,
            )
            .expect("new")
        };
        let kept = evidence.clone().behind(Some(&of(report.record())));
        assert!(kept.tools.is_some());
        // Another measurement replaced the record, or none is there.
        let replaced = of(record(CheckState::NotMeasured, "not run"));
        assert!(evidence.clone().behind(Some(&replaced)).tools.is_none());
        assert!(evidence.behind(None).tools.is_none());
    }

    #[test]
    fn evidence_of_other_content_is_not_loaded() {
        let dir = tempfile::tempdir().expect("dir");
        write_evidence(&dir.path().join(SIDECAR_DIR), &Evidence::new("aa")).expect("write");
        assert!(load_evidence(dir.path(), "aa").is_some());
        assert!(load_evidence(dir.path(), "bb").is_none());
    }
}
