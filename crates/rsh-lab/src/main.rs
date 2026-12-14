//! `rsh-lab` command line: capture, analyze, diff, tools, score, corpus lint.
//!
//! Exit codes: 0 success, 1 operational error, 2 usage error (clap), 3 a check failed
//! (unclassified variability, byte or timing differences, gate not passed, lint errors).
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rsh_base::SystemEnv;
use rsh_lab::analysis::model::{ANALYSIS_SCHEMA, Analysis, Explanations};
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind, TlsClientProfile};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::{Severity, lint_paths, load_set};
use rsh_lab::differ::{DIFF_SCHEMA, DiffOptions, DiffReport, diff};
use rsh_lab::report;
use rsh_lab::score::{GateConfig, GateVerdict, score};
use rsh_lab::target::load_target;
use rsh_lab::tools::{
    DockerToolRunner, ToolParityReport, ToolSpec, ToolTarget, ToolsConfig, compare_tools,
};

const FAILED: u8 = 3;

#[derive(Parser)]
#[command(
    name = "rsh-lab",
    version,
    about = "RSHoney Golden Lab: capture, analyse, diff, score"
)]
struct Cli {
    /// Log level filter (`RUST_LOG` syntax).
    #[arg(long, global = true, default_value = "warn")]
    log: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a probe set against a target N times and store a capture.
    Capture(CaptureArgs),
    /// Classify the variability of reference captures.
    Analyze(AnalyzeArgs),
    /// Compare a candidate with a reference analysis.
    Diff(DiffArgs),
    /// Run external tools against reference and candidate and compare their verdicts.
    Tools(ToolsArgs),
    /// Fidelity score and release gate from a diff (and tool-parity) report.
    Score(ScoreArgs),
    /// Corpus commands.
    Corpus {
        #[command(subcommand)]
        cmd: CorpusCmd,
    },
}

#[derive(Subcommand)]
enum CorpusCmd {
    /// Check probe sets for errors and warnings.
    Lint {
        /// Corpus root, set directories or files (default `lab/corpus`).
        paths: Vec<PathBuf>,
    },
}

#[derive(Args, Clone)]
struct RigArgs {
    /// Repetitions per probe.
    #[arg(long, default_value_t = 5)]
    reps: u32,
    /// Pause between probe runs (ms).
    #[arg(long, default_value_t = 0)]
    interval_ms: u64,
    /// Only these probes.
    #[arg(long = "probe")]
    probes: Vec<String>,
    /// Only probes with one of these tags.
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Source address to bind.
    #[arg(long)]
    bind: Option<std::net::IpAddr>,
    /// TLS versions offered (`1.2`, `1.3`).
    #[arg(long = "tls-version")]
    tls_versions: Vec<String>,
    /// ALPN protocols offered, in order.
    #[arg(long = "alpn")]
    alpn: Vec<String>,
    /// Connect timeout (ms).
    #[arg(long, default_value_t = 10_000)]
    connect_timeout_ms: u64,
    /// Capture root.
    #[arg(long, default_value = "lab/captures")]
    out: PathBuf,
}

#[derive(Args)]
struct CaptureArgs {
    /// Probe set (directory `lab/corpus/<set>` or a file).
    #[arg(long)]
    corpus: PathBuf,
    /// Target (`lab/refs/<ref>` or a target.yaml).
    #[arg(long)]
    target: PathBuf,
    /// immediate | time-shift | persona-variant | client-variant | state
    #[arg(long, default_value = "immediate")]
    condition: String,
    /// Condition label (default: the condition kind).
    #[arg(long)]
    label: Option<String>,
    /// Free-text note stored in the manifest.
    #[arg(long)]
    note: Option<String>,
    #[command(flatten)]
    rig: RigArgs,
}

#[derive(Args)]
struct AnalyzeArgs {
    /// Capture directories of the reference (all conditions and variants).
    #[arg(required = true)]
    captures: Vec<PathBuf>,
    /// Explanations file (YAML, `explanations:` list).
    #[arg(long)]
    explain: Option<PathBuf>,
    /// Window size for constant-length binary responses.
    #[arg(long, default_value_t = 16)]
    window: usize,
    /// Allowed clock difference when correlating dates (s).
    #[arg(long, default_value_t = 3.0)]
    time_tolerance_s: f64,
    /// JSON output (default stdout).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Markdown report.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct DiffArgs {
    /// Reference analysis JSON.
    #[arg(long)]
    analysis: PathBuf,
    /// Existing candidate capture directories.
    #[arg(long = "candidate-captures", num_args = 1..)]
    candidate_captures: Vec<PathBuf>,
    /// Or: capture the candidate now (target definition) ...
    #[arg(long, conflicts_with = "candidate_captures")]
    candidate: Option<PathBuf>,
    /// ... with this probe set (must be the analysed one).
    #[arg(long, requires = "candidate")]
    corpus: Option<PathBuf>,
    #[command(flatten)]
    rig: RigArgs,
    /// KS significance level.
    #[arg(long, default_value_t = 0.05)]
    alpha: f64,
    /// Minimum samples per side for a timing verdict.
    #[arg(long, default_value_t = 3)]
    timing_min_samples: usize,
    #[arg(long, default_value_t = 3.0)]
    time_tolerance_s: f64,
    /// JSON output (default stdout).
    #[arg(long = "json")]
    json: Option<PathBuf>,
    /// Markdown report.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct ToolsArgs {
    /// Tools file.
    #[arg(long, default_value = "crates/rsh-lab/tools/tools.yaml")]
    config: PathBuf,
    /// Only these tools (default all).
    #[arg(long = "tool")]
    tools: Vec<String>,
    /// Reference target definition.
    #[arg(long)]
    reference: PathBuf,
    /// Candidate target definition.
    #[arg(long)]
    candidate: PathBuf,
    /// Service name in both target definitions.
    #[arg(long, default_value = "http")]
    service: String,
    /// URL scheme.
    #[arg(long, default_value = "http")]
    scheme: String,
    /// Docker network for the tool containers.
    #[arg(long)]
    network: Option<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct ScoreArgs {
    /// Diff JSON.
    #[arg(long)]
    diff: PathBuf,
    /// Tool-parity JSON.
    #[arg(long)]
    tools: Option<PathBuf>,
    /// Gate configuration (YAML or JSON).
    #[arg(long)]
    gate: Option<PathBuf>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    report: Option<PathBuf>,
}

fn write_json<T: serde::Serialize>(v: &T, out: Option<&Path>) -> Result<()> {
    let s = serde_json::to_string_pretty(v)?;
    match out {
        Some(p) => {
            std::fs::write(p, s + "\n").with_context(|| format!("writing {}", p.display()))?
        }
        None => println!("{s}"),
    }
    Ok(())
}

fn write_report(md: String, out: Option<&Path>) -> Result<()> {
    if let Some(p) = out {
        std::fs::write(p, md).with_context(|| format!("writing {}", p.display()))?;
    }
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(p: &Path, schema: &str) -> Result<T> {
    let text = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", p.display()))?;
    let found = v.get("schema").and_then(|s| s.as_str()).unwrap_or("");
    if found != schema {
        bail!("{}: schema {found:?}, expected {schema:?}", p.display());
    }
    Ok(serde_json::from_value(v)?)
}

fn condition(kind: &str, label: Option<String>, note: Option<String>) -> Result<Condition> {
    let k: ConditionKind = serde_json::from_value(serde_json::Value::String(kind.into()))
        .with_context(|| format!("unknown condition {kind:?}"))?;
    Ok(Condition {
        kind: k,
        label: label.unwrap_or_else(|| kind.to_owned()),
        note,
    })
}

async fn run_capture(
    corpus: &Path,
    target: &Path,
    cond: Condition,
    rig: &RigArgs,
) -> Result<PathBuf> {
    let set = load_set(corpus)?;
    let target = load_target(target)?;
    let mut opts = CaptureOptions::new(cond);
    opts.reps = rig.reps;
    opts.interval_ms = rig.interval_ms;
    opts.probes = rig.probes.clone();
    opts.tags = rig.tags.clone();
    opts.rig.bind = rig.bind;
    opts.rig.connect_timeout_ms = rig.connect_timeout_ms;
    opts.rig.tls = TlsClientProfile {
        versions: rig.tls_versions.clone(),
        alpn: rig.alpn.clone(),
        ..TlsClientProfile::default()
    };
    std::fs::create_dir_all(&rig.out).with_context(|| format!("creating {}", rig.out.display()))?;
    let dir = capture(&set, &target, &opts, Arc::new(SystemEnv::new()), &rig.out).await?;
    Ok(dir)
}

async fn main_inner(cli: Cli) -> Result<u8> {
    match cli.cmd {
        Cmd::Capture(a) => {
            let cond = condition(&a.condition, a.label, a.note)?;
            let dir = run_capture(&a.corpus, &a.target, cond, &a.rig).await?;
            println!("{}", dir.display());
            Ok(0)
        }
        Cmd::Analyze(a) => {
            let caps = Captures::load(&a.captures)?;
            let mut opts = AnalyzeOptions {
                window: a.window,
                ..AnalyzeOptions::default()
            };
            opts.classify.time_tolerance_s = a.time_tolerance_s;
            if let Some(p) = &a.explain {
                let text = std::fs::read_to_string(p)
                    .with_context(|| format!("reading {}", p.display()))?;
                let e: Explanations = serde_yaml_ng::from_str(&text)
                    .with_context(|| format!("parsing {}", p.display()))?;
                opts.explanations = e.explanations;
            }
            let an = analyze(&caps, &opts)?;
            write_json(&an, a.out.as_deref())?;
            write_report(report::analysis_markdown(&an), a.report.as_deref())?;
            let v = &an.verdict;
            eprintln!(
                "analysis: {} — {} fields, {} unclassified, {} open issue(s)",
                if v.ok { "PASS" } else { "FAIL" },
                v.fields,
                v.unclassified,
                an.issues.iter().filter(|i| i.explained.is_none()).count()
            );
            Ok(if v.ok { 0 } else { FAILED })
        }
        Cmd::Diff(a) => {
            let an: Analysis = read_json(&a.analysis, ANALYSIS_SCHEMA)?;
            let dirs = if let Some(t) = &a.candidate {
                let corpus = a.corpus.as_ref().context("--candidate needs --corpus")?;
                let cond = condition("immediate", Some("candidate".into()), None)?;
                vec![run_capture(corpus, t, cond, &a.rig).await?]
            } else if a.candidate_captures.is_empty() {
                bail!("give --candidate-captures or --candidate with --corpus");
            } else {
                a.candidate_captures.clone()
            };
            let caps = Captures::load(&dirs)?;
            if let Some(m) = caps.meta.first()
                && (m.corpus.set != an.corpus.set || m.corpus.sha256 != an.corpus.sha256)
            {
                bail!(
                    "candidate captured with corpus {} ({}), analysis built from {} ({})",
                    m.corpus.set,
                    m.corpus.sha256,
                    an.corpus.set,
                    an.corpus.sha256
                );
            }
            let opts = DiffOptions {
                time_tolerance_s: a.time_tolerance_s,
                timing_alpha: a.alpha,
                timing_min_samples: a.timing_min_samples,
                ..DiffOptions::default()
            };
            let d = diff(&an, &caps, &opts);
            write_json(&d, a.json.as_deref())?;
            write_report(report::diff_markdown(&d), a.report.as_deref())?;
            eprintln!(
                "diff: byte parity {}/{}, timing {}",
                d.byte_parity.passed,
                d.byte_parity.total,
                match d.timing_passed {
                    Some(true) => "passed",
                    Some(false) => "FAILED",
                    None => "not measured",
                }
            );
            let ok = d.byte_parity.failed == 0 && d.timing_passed != Some(false);
            Ok(if ok { 0 } else { FAILED })
        }
        Cmd::Tools(a) => {
            let cfg = ToolsConfig::load(&a.config)?;
            let specs: Vec<&ToolSpec> = if a.tools.is_empty() {
                cfg.tools.iter().collect()
            } else {
                a.tools
                    .iter()
                    .map(|n| {
                        cfg.tool(n)
                            .with_context(|| format!("no tool {n:?} in {}", a.config.display()))
                    })
                    .collect::<Result<_>>()?
            };
            let r = ToolTarget::from_def(
                &load_target(&a.reference)?,
                &a.service,
                &a.scheme,
                "reference",
            )?;
            let c = ToolTarget::from_def(
                &load_target(&a.candidate)?,
                &a.service,
                &a.scheme,
                "candidate",
            )?;
            let runner = DockerToolRunner {
                network: a.network.clone(),
                ..DockerToolRunner::default()
            };
            let alias = if a.network.is_some() {
                None
            } else {
                Some(runner.loopback_alias.clone())
            };
            let rep = compare_tools(&runner, &specs, &r, &c, alias.as_deref()).await;
            write_json(&rep, a.out.as_deref())?;
            write_report(report::tools_markdown(&rep), a.report.as_deref())?;
            eprintln!("tools: {}/{} with the same verdict", rep.passed, rep.total);
            Ok(if rep.passed == rep.total { 0 } else { FAILED })
        }
        Cmd::Score(a) => {
            let d: DiffReport = read_json(&a.diff, DIFF_SCHEMA)?;
            let t: Option<ToolParityReport> = match &a.tools {
                Some(p) => Some(read_json(p, rsh_lab::tools::TOOLS_SCHEMA)?),
                None => None,
            };
            let gate: GateConfig = match &a.gate {
                Some(p) => {
                    let text = std::fs::read_to_string(p)
                        .with_context(|| format!("reading {}", p.display()))?;
                    serde_yaml_ng::from_str(&text)
                        .with_context(|| format!("parsing {}", p.display()))?
                }
                None => GateConfig::default(),
            };
            let s = score(&d, t.as_ref(), &gate);
            write_json(&s, a.out.as_deref())?;
            write_report(report::score_markdown(&s), a.report.as_deref())?;
            eprintln!("gate: {:?} (score {:.1})", s.verdict, s.score);
            Ok(if s.verdict == GateVerdict::Pass {
                0
            } else {
                FAILED
            })
        }
        Cmd::Corpus {
            cmd: CorpusCmd::Lint { paths },
        } => {
            let paths = if paths.is_empty() {
                vec![PathBuf::from("lab/corpus")]
            } else {
                paths
            };
            let diags = lint_paths(&paths);
            let mut errors = 0usize;
            for d in &diags {
                if d.severity == Severity::Error {
                    errors += 1;
                }
                let loc = match (&d.probe, d.step) {
                    (Some(p), Some(s)) => format!(" probe {p} step {s}"),
                    (Some(p), None) => format!(" probe {p}"),
                    _ => String::new(),
                };
                println!("{:?}: {}{}: {}", d.severity, d.file, loc, d.message);
            }
            eprintln!(
                "corpus lint: {errors} error(s), {} warning(s)",
                diags.len() - errors
            );
            Ok(if errors == 0 { 0 } else { FAILED })
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&cli.log)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    match main_inner(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("rsh-lab: {e:#}");
            ExitCode::from(1)
        }
    }
}
