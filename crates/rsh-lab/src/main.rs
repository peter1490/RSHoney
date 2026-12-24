//! `rsh-lab` command line: capture, analyze, diff, tools, score, corpus lint, and the profile
//! compiler (compile, build, explain, learn, drift, coverage).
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
use rsh_lab::compiler::build::{BuildOptions, load_persona};
use rsh_lab::compiler::learn::SourcesFile;
use rsh_lab::compiler::{
    CompileError, CompileReport, CompilerConfig, Source, compile, write_bundle,
};
use rsh_lab::corpus::{Severity, lint_paths, load_set};
use rsh_lab::differ::{DIFF_SCHEMA, DiffOptions, DiffReport, diff};
use rsh_lab::report;
use rsh_lab::score::{GateConfig, GateVerdict};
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
    /// Compare server fingerprints (rsh-fingerprint) and cross-service consistency of
    /// candidate captures with reference captures.
    Fingerprints(FingerprintsArgs),
    /// Observe the TLS behaviour of a server, compile it into an rsh-tls persona, serve the
    /// persona and list where it behaves differently.
    Tls(TlsArgs),
    /// Observe a server's TLS behaviour and list where it differs from an observation.
    TlsCompare(TlsCompareArgs),
    /// Turn the requests decoys could not answer (the platform's miss export) into probes
    /// and capture the answers of a lab reference started for them, with no network at all.
    ImportMisses(ImportMissesArgs),
    /// Compile analyses and their captures into an rsh-profile bundle.
    Compile(CompileArgs),
    /// Compile (optional), serve the bundle in-process over TCP, replay the corpus, gate.
    Build(BuildArgs),
    /// Serve a compiled bundle on 127.0.0.1 until interrupted (for external tools).
    ServeBundle(ServeBundleArgs),
    /// What the measurement recorded in a bundle amounts to, as a farm would judge it.
    Verdict(VerdictArgs),
    /// Measure what `build` does not against a running lab reference — tool verdicts,
    /// honeypot detectors, response times — and record it in the bundle.
    Measure(MeasureArgs),
    /// Where a byte of a compiled response comes from.
    Explain(ExplainArgs),
    /// Recompile a bundle with new captures; report routes added, changed, generalised.
    Learn(LearnArgs),
    /// Compare fresh captures of a reference with the captures a bundle was compiled from.
    Drift(DriftArgs),
    /// Print the corpus coverage report of a compiled bundle.
    Coverage(CoverageArgs),
    /// Take the control plane's lab jobs (replays, scores, drift checks) and do them here.
    /// Outbound only; the lab worker token is read from RSH_LAB_TOKEN or --token-file.
    Serve(ServeArgs),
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
    /// Compare response times too (the KS family). Off by default: the report then says
    /// timing was not measured.
    #[arg(long)]
    timing: bool,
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
    /// Fingerprint report (`rsh-lab fingerprints --json`).
    #[arg(long)]
    fingerprints: Option<PathBuf>,
    /// Consistency report (`rsh-lab fingerprints --consistency`).
    #[arg(long)]
    consistency: Option<PathBuf>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct FingerprintsArgs {
    /// Reference capture directories.
    #[arg(long, num_args = 1.., required = true)]
    reference: Vec<PathBuf>,
    /// Candidate capture directories.
    #[arg(long, num_args = 1.., required = true)]
    candidate: Vec<PathBuf>,
    /// Fingerprint report (JSON, `rsh-lab/fingerprints@1`).
    #[arg(long)]
    json: Option<PathBuf>,
    /// Consistency report (JSON, `rsh-lab/consistency@1`).
    #[arg(long)]
    consistency: Option<PathBuf>,
    /// Markdown report of both.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct SourceArgs {
    /// Analysis JSON (repeat for several corpora).
    #[arg(long = "analysis")]
    analyses: Vec<PathBuf>,
    /// Reference capture directories; each is matched to the analysis that lists its id.
    #[arg(long = "captures", num_args = 1..)]
    captures: Vec<PathBuf>,
    /// Compiler configuration (YAML).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Drop probes that cannot be compiled (reported) instead of failing.
    #[arg(long)]
    partial: bool,
}

#[derive(Args)]
struct CompileArgs {
    #[command(flatten)]
    src: SourceArgs,
    /// Bundle directory to write (replaced if it holds an earlier compiler output).
    #[arg(long)]
    out: PathBuf,
    /// Markdown compile report.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct BuildArgs {
    #[command(flatten)]
    src: SourceArgs,
    /// Bundle directory: compiled into when `--analysis` is given, else read (sources from
    /// its `.lab/sources.json`).
    #[arg(long)]
    bundle: PathBuf,
    /// Probe sets (directories or files; a corpus root works too).
    #[arg(long = "corpus", num_args = 1.., required = true)]
    corpora: Vec<PathBuf>,
    /// Repetitions per probe.
    #[arg(long, default_value_t = 5)]
    reps: u32,
    /// Persona facts (YAML/JSON); default: the bundle's illustrative persona.
    #[arg(long)]
    persona: Option<PathBuf>,
    /// Where replica captures go.
    #[arg(long, default_value = "lab/captures")]
    captures_out: PathBuf,
    /// Run the timing part of the gate (latency distributions). Off by default: timing is
    /// then recorded in the bundle as not measured and the release gate is not passed.
    #[arg(long)]
    timing: bool,
    /// Do not write the measurement into the bundle.
    #[arg(long)]
    no_record: bool,
    /// Capture directories of held-out probe sets (`held_out: true`), taken from the
    /// reference: replayed by the gate alone, as the `generalisation` check.
    #[arg(long = "held-out", num_args = 1..)]
    held_out: Vec<PathBuf>,
    /// TLS persona captured for the product (`profiles/tls/<product>/<version>/persona.yaml`):
    /// the replica serves the reference's TLS services with it, under a certificate shaped
    /// like the reference's, and the TLS fingerprints are compared. Without it, probes of TLS
    /// services are not replayed. It must be the persona the bundle's surfaces name
    /// (`surfaces[].tls_persona`); its name and digest are recorded with the measurement.
    #[arg(long = "tls-persona")]
    tls_persona: Option<PathBuf>,
    /// Exit 0 when these checks passed (bytes, tools, fingerprints, detectors, consistency,
    /// timing, generalisation) instead of requiring the whole gate. Not with --no-record.
    #[arg(long = "require", value_delimiter = ',', conflicts_with = "no_record")]
    require: Vec<rsh_profile::GateCheck>,
    /// KS significance level of the timing test.
    #[arg(long, default_value_t = 0.05)]
    timing_alpha: f64,
    /// One padding floor for every answer (default: per-class floors for classes with enough
    /// floor samples).
    #[arg(long)]
    global_floor: bool,
    /// Fewest floor samples a timing class needs for a floor of its own.
    #[arg(long, default_value_t = rsh_lab::compiler::build::DEFAULT_CLASS_FLOOR_MIN_SAMPLES)]
    class_floor_min_samples: usize,
    /// Build report (JSON, `rsh-lab/build@1`).
    #[arg(long = "json")]
    json: Option<PathBuf>,
    /// Build report (Markdown).
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct VerdictArgs {
    /// Compiled bundle directory.
    #[arg(long)]
    bundle: PathBuf,
    /// Checks required (default: every check, the release gate of docs/03 §10).
    #[arg(long = "require", value_delimiter = ',')]
    require: Vec<rsh_profile::GateCheck>,
    /// Markdown report with every check and its evidence.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct MeasureArgs {
    /// Compiled bundle directory.
    #[arg(long)]
    bundle: PathBuf,
    /// The running lab reference (`lab/up.sh <id>`), as `<id>[/<variant>]`.
    #[arg(long)]
    reference: String,
    /// The variant used as the second installation, to tell what must differ between two
    /// decoys.
    #[arg(long = "second-variant", default_value = "b")]
    second_variant: String,
    /// TLS persona of the bundle's TLS surfaces.
    #[arg(long = "tls-persona")]
    tls_persona: Option<PathBuf>,
    /// Persona facts (YAML/JSON); default: the bundle's illustrative persona.
    #[arg(long)]
    persona: Option<PathBuf>,
    /// Components to measure.
    #[arg(long, value_delimiter = ',', default_value = "tools,detectors,timing")]
    only: Vec<String>,
    /// The lab directory.
    #[arg(long, default_value = "lab")]
    lab: PathBuf,
    /// The probe sets.
    #[arg(long, default_value = "lab/corpus")]
    corpora: PathBuf,
    /// Measure only: change nothing in the bundle.
    #[arg(long = "no-record")]
    no_record: bool,
    /// Where tool runs and logs are kept (default: under `<lab>/out/measure`).
    #[arg(long)]
    work: Option<PathBuf>,
    /// Timing: samples per route class and arm.
    #[arg(long, default_value_t = 40)]
    samples: usize,
    /// Timing: the shift the test must be able to see, in µs. A pass that looked only for a
    /// larger one than the default is recorded as incomplete.
    #[arg(long = "shift-us", default_value_t = rsh_lab::runner::gate::timing::DEFAULT_SHIFT_US)]
    shift_us: u64,
    /// Detectors: leave out the checks that wait for server timeouts (they are then not run,
    /// and the record incomplete).
    #[arg(long)]
    quick: bool,
    /// Detectors: longest wait of a server-timeout check, in seconds.
    #[arg(long = "timeout-wait-s", default_value_t = 90)]
    timeout_wait_s: u64,
    /// A protected path of the product, for the authentication check (repeatable).
    #[arg(long = "auth-path")]
    auth_paths: Vec<String>,
    /// Exit 3 unless these gate checks passed in the bundle. Not with --no-record.
    #[arg(long = "require", value_delimiter = ',', conflicts_with = "no_record")]
    require: Vec<rsh_profile::GateCheck>,
    /// Markdown report of the bundle's gate with the evidence; with --no-record, of what was
    /// just measured.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct TlsArgs {
    /// Address of the TLS port (`ip:port`).
    #[arg(long)]
    addr: std::net::SocketAddr,
    /// Server name of the site.
    #[arg(long)]
    sni: String,
    /// Name of the persona.
    #[arg(long)]
    name: String,
    /// Directory for observation.json, persona.yaml, provenance.json and check.json.
    #[arg(long)]
    out: PathBuf,
    /// Another name, offered with a session made for --sni.
    #[arg(long, default_value = "unknown.invalid")]
    other_name: String,
    /// Longest wait (seconds) to learn whether TLS 1.3 ticket chains end (1.5 lifetimes).
    #[arg(long, default_value_t = 0)]
    lifetime_wait: u64,
    /// What to ask for before the handshake: smtp, ftp, ldap or postgres.
    #[arg(long, value_parser = parse_starttls)]
    starttls: Option<rsh_lab::tlsref::StartTls>,
}

fn parse_starttls(s: &str) -> Result<rsh_lab::tlsref::StartTls, String> {
    use rsh_lab::tlsref::StartTls;
    match s {
        "smtp" => Ok(StartTls::Smtp),
        "ftp" => Ok(StartTls::Ftp),
        "ldap" => Ok(StartTls::Ldap),
        "postgres" => Ok(StartTls::Postgres),
        _ => Err("expected smtp, ftp, ldap or postgres".into()),
    }
}

#[derive(Args)]
struct TlsCompareArgs {
    /// observation.json of the reference.
    #[arg(long)]
    reference: PathBuf,
    /// Address of the candidate's TLS port (`ip:port`).
    #[arg(long)]
    addr: std::net::SocketAddr,
    /// Another name, as for the reference.
    #[arg(long, default_value = "unknown.invalid")]
    other_name: String,
    /// Differences (JSON).
    #[arg(long)]
    json: Option<PathBuf>,
    /// What the candidate needs before the handshake, when the reference's observation says
    /// it needed something: smtp, ftp, ldap, postgres or none.
    #[arg(long)]
    starttls: Option<String>,
}

#[derive(Args)]
struct ImportMissesArgs {
    /// Export of the miss list (JSON page, array or JSON lines).
    #[arg(long)]
    misses: PathBuf,
    /// Directory holding the raw requests, one file per SHA-256.
    #[arg(long)]
    objects: PathBuf,
    /// Target definition of the lab reference (lab/refs/<ref>/<variant>/target.yaml). Its
    /// compose file is what gets started; a stack that is already running is never used.
    #[arg(long)]
    target: PathBuf,
    /// Output directory: corpus/, captures/ and import-report.json.
    #[arg(long)]
    out: PathBuf,
    /// Most distinct requests replayed (hard limit 5000).
    #[arg(long, default_value_t = rsh_lab::misses::DEFAULT_MAX_PROBES)]
    max_probes: usize,
    /// Repetitions of every probe.
    #[arg(long, default_value_t = 3)]
    reps: u32,
    /// Write the probes and the report; send nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct ServeArgs {
    /// Control plane (`https://…`, or `http://` to this machine).
    #[arg(long)]
    server: String,
    /// File holding the lab worker token (`rshl_…`); without it, RSH_LAB_TOKEN.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// The RSHoney checkout whose references and profiles the jobs are about.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Only these jobs (miss-replay, session-replay, score, drift).
    #[arg(long = "kind")]
    kinds: Vec<rsh_lab::runner::wire::JobKind>,
    /// What a job's `patched` or `unpatched` means: `patched=<reference>`, or
    /// `<profile>:patched=<reference>` for one profile.
    #[arg(long = "label")]
    labels: Vec<String>,
    /// Lease asked for (s), renewed while a job runs.
    #[arg(long, default_value_t = 600)]
    lease_seconds: u64,
    /// Wait between two claims when there is nothing to do (s).
    #[arg(long, default_value_t = 10)]
    poll_seconds: u64,
    /// Longest one job runs (s).
    #[arg(long, default_value_t = 3600)]
    job_timeout_seconds: u64,
    /// Repetitions of each replayed request.
    #[arg(long, default_value_t = 3)]
    reps: u32,
    /// Repetitions of each probe of a score or drift check (default: as the bundle's captures
    /// were taken; 2 at least).
    #[arg(long)]
    measure_reps: Option<u32>,
    /// Do at most one job and exit (3 if it failed).
    #[arg(long)]
    once: bool,
}

#[derive(Args)]
struct ExplainArgs {
    /// Compiled bundle directory.
    #[arg(long)]
    bundle: PathBuf,
    /// Route id (omit to list routes and their response sizes).
    #[arg(long)]
    route: Option<String>,
    /// Byte offsets in the route's exemplar response (all bytes span by span when omitted).
    #[arg(long = "offset")]
    offsets: Vec<usize>,
}

#[derive(Args)]
struct LearnArgs {
    /// Existing compiled bundle.
    #[arg(long)]
    bundle: PathBuf,
    /// New analyses (a corpus set already in the bundle is replaced).
    #[arg(long = "analysis", required = true)]
    analyses: Vec<PathBuf>,
    /// Capture directories of the new analyses.
    #[arg(long = "captures", num_args = 1.., required = true)]
    captures: Vec<PathBuf>,
    /// Configuration overriding the recorded one.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Output bundle (default: replace `--bundle`).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Also run the TCP build gate over the whole corpus with these probe sets.
    #[arg(long = "corpus", num_args = 1..)]
    corpora: Vec<PathBuf>,
    /// Where replica captures of the gate go.
    #[arg(long, default_value = "lab/captures")]
    captures_out: PathBuf,
    /// Learn report (JSON, `rsh-lab/learn@1`).
    #[arg(long = "json")]
    json: Option<PathBuf>,
    /// Learn report (Markdown).
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct ServeBundleArgs {
    /// Compiled bundle (sources from its `.lab/sources.json`).
    #[arg(long)]
    bundle: PathBuf,
    /// Persona facts (YAML/JSON); default: the bundle's illustrative persona.
    #[arg(long)]
    persona: Option<PathBuf>,
    /// TLS persona of the product: also serve TLS, on a second port. It must be the persona
    /// the bundle's surfaces name.
    #[arg(long = "tls-persona")]
    tls_persona: Option<PathBuf>,
}

#[derive(Args)]
struct DriftArgs {
    /// Compiled bundle (its `.lab/sources.json` names the original captures).
    #[arg(long)]
    bundle: PathBuf,
    /// Fresh capture directories of the reference.
    #[arg(long = "fresh", num_args = 1.., required = true)]
    fresh: Vec<PathBuf>,
    /// Compare response times too. Off by default.
    #[arg(long)]
    timing: bool,
    /// KS significance level of the timing comparison.
    #[arg(long, default_value_t = 0.05)]
    timing_alpha: f64,
    /// Drift report (JSON, `rsh-lab/drift@1`).
    #[arg(long = "json")]
    json: Option<PathBuf>,
    /// Drift report: JSON (the same as `--json`) when the path ends in `.json`, Markdown
    /// otherwise. It names the profile and both references, ready to be posted.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct CoverageArgs {
    /// Compiled bundle directory.
    #[arg(long)]
    bundle: PathBuf,
    /// Markdown output (default stdout).
    #[arg(long)]
    report: Option<PathBuf>,
}

/// Loads sources: each capture directory goes to the analysis that lists its capture id
/// (else the one with its corpus set).
fn load_sources(analyses: &[PathBuf], captures: &[PathBuf]) -> Result<Vec<Source>> {
    let mut ans: Vec<(PathBuf, Analysis)> = Vec::new();
    for p in analyses {
        ans.push((p.clone(), read_json(p, ANALYSIS_SCHEMA)?));
    }
    let mut groups: Vec<Vec<PathBuf>> = vec![Vec::new(); ans.len()];
    for d in captures {
        let c = Captures::load(std::slice::from_ref(d))?;
        let m = c
            .meta
            .first()
            .with_context(|| format!("{}: empty capture", d.display()))?;
        let i = ans
            .iter()
            .position(|(_, a)| a.captures.iter().any(|s| s.id == m.id))
            .or_else(|| ans.iter().position(|(_, a)| a.corpus.set == m.corpus.set))
            .with_context(|| {
                format!(
                    "{}: no analysis of corpus {} lists capture {}",
                    d.display(),
                    m.corpus.set,
                    m.id
                )
            })?;
        groups[i].push(d.clone());
    }
    let mut out = Vec::new();
    for ((p, _), dirs) in ans.iter().zip(groups) {
        if dirs.is_empty() {
            bail!(
                "{}: no capture directory given for this analysis",
                p.display()
            );
        }
        out.push(Source::load(p, &dirs)?);
    }
    Ok(out)
}

fn compiler_config(src: &SourceArgs) -> Result<CompilerConfig> {
    let mut cfg = match &src.config {
        Some(p) => {
            let text =
                std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
            CompilerConfig::from_yaml(&text).with_context(|| format!("parsing {}", p.display()))?
        }
        None => CompilerConfig::default(),
    };
    if src.partial {
        cfg.partial = true;
    }
    Ok(cfg)
}

/// Exit code of a compile error: 3 for evidence problems, 1 for operational ones.
fn compile_failure(e: &CompileError) -> u8 {
    match e {
        CompileError::Probes(_)
        | CompileError::SelfCheck(_)
        | CompileError::Provenance(_)
        | CompileError::Leftover(_) => FAILED,
        CompileError::Lab(_) | CompileError::Bundle(_) | CompileError::Invalid(_) => 1,
    }
}

/// Report of a compile that failed: what blocks it, and the runtime forms that would lift it.
fn compile_failure_markdown(e: &CompileError) -> String {
    let mut s = String::from("# Compile (failed)\n\n");
    match e {
        CompileError::Probes(errs) => {
            s.push_str(&format!(
                "{} probe(s) cannot be compiled (strict compile; `--partial` drops them):\n\n",
                errs.iter()
                    .map(|x| (x.set.as_str(), x.probe.as_str()))
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            ));
            for x in errs {
                s.push_str(&format!("- {x}\n"));
            }
            push_runtime_needs(&mut s, &rsh_lab::compiler::runtime_needs(errs));
        }
        other => s.push_str(&format!("{other}\n")),
    }
    s
}

fn push_runtime_needs(s: &mut String, needs: &[rsh_lab::compiler::RuntimeNeed]) {
    if needs.is_empty() {
        return;
    }
    s.push_str("\nRuntime forms the compile needed and rsh-profile or rsh-http do not offer:\n\n");
    for n in needs {
        s.push_str(&format!(
            "- {} ({} probe(s)): {}\n",
            n.form,
            n.probes.len(),
            n.probes.join(", ")
        ));
    }
}

fn compile_markdown(r: &CompileReport) -> String {
    let mut s = format!(
        "# Compile\n\nProfile `{}`, {} route(s), manifest {}.\n\n",
        r.profile,
        r.routes,
        r.digest.get(..12).unwrap_or("-")
    );
    let mut tiers: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for p in &r.probes {
        *tiers.entry(p.tier.as_str()).or_insert(0) += 1;
    }
    s.push_str(&format!(
        "Probes: {}.\n\n",
        tiers
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if !r.proposals.is_empty() {
        s.push_str(
            "| proposal | family | members | accepted | reason | exceptions |\n|---|---|---|---|---|---|\n",
        );
        for p in &r.proposals {
            let exceptions = if p.exceptions.is_empty() {
                String::new()
            } else {
                let shown: Vec<&str> = p.exceptions.iter().take(5).map(String::as_str).collect();
                let more = p.exceptions.len().saturating_sub(shown.len());
                format!(
                    "{}: {}{}",
                    p.exceptions.len(),
                    shown.join(", "),
                    if more > 0 {
                        format!(", +{more}")
                    } else {
                        String::new()
                    }
                )
            };
            s.push_str(&format!(
                "| {} | `{}` | {} | {} | {} | {} |\n",
                p.kind,
                p.family,
                p.members.len(),
                p.accepted,
                p.reason.replace('|', "\\|"),
                exceptions.replace('|', "\\|")
            ));
        }
        s.push('\n');
        let excluded: Vec<_> = r
            .proposals
            .iter()
            .filter(|p| !p.exclusions.is_empty())
            .collect();
        if !excluded.is_empty() {
            s.push_str(
                "Exceptions excluded from their rule (the rule refuses these request shapes):\n\n",
            );
            for p in excluded {
                for x in &p.exclusions {
                    s.push_str(&format!(
                        "- `{}`: {} (covers {}: {})\n",
                        p.family,
                        x.condition,
                        x.covers.len(),
                        x.covers
                            .iter()
                            .take(5)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            s.push('\n');
        }
    }
    for f in &r.flows {
        s.push_str(&format!("- flow ({}): {}\n", f.kind, f.detail));
    }
    for u in &r.unproven {
        s.push_str(&format!("- unproven: {u}\n"));
    }
    if !r.required_facts.is_empty() {
        s.push_str("\nRequired persona facts:\n");
        for f in &r.required_facts {
            s.push_str(&format!("- `{}`: {}\n", f.path, f.note));
        }
    }
    for e in &r.errors {
        s.push_str(&format!("- error: {e}\n"));
    }
    for w in &r.warnings {
        s.push_str(&format!("- warning: {w}\n"));
    }
    push_runtime_needs(&mut s, &r.runtime_needs);
    s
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

/// Evaluates the recorded measurement of a bundle for the required checks (all when none are
/// named): 0 when they passed, 3 otherwise.
fn bundle_verdict(
    bundle: &Path,
    require: &[rsh_profile::GateCheck],
    print: bool,
    markdown: Option<&Path>,
) -> Result<u8> {
    let loaded = rsh_profile::Bundle::load_dir(bundle, &rsh_profile::LoadOptions::default())
        .with_context(|| format!("loading {}", bundle.display()))?;
    let policy = if require.is_empty() {
        rsh_profile::GatePolicy::default()
    } else {
        rsh_profile::GatePolicy::requiring(require.iter().copied())
    };
    let report = loaded.gate_verdict(&policy);
    let evidence = rsh_lab::runner::gate::load_evidence(bundle, loaded.content_sha256())
        .map(|e| e.behind(loaded.spec().fidelity_gate.measured.as_ref()));
    if print {
        for c in &report.checks {
            println!(
                "{}{:<13} {}{}",
                if c.required { "* " } else { "  " },
                c.check.to_string(),
                c.state,
                if c.reason.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", c.reason)
                }
            );
            if let Some(e) = &evidence {
                for line in report::evidence_lines(c.check, e) {
                    println!("      {line}");
                }
            }
        }
    }
    let status = match &report.status {
        rsh_profile::GateStatus::Passed => "passed".to_owned(),
        rsh_profile::GateStatus::NotMeasured => "not measured".to_owned(),
        rsh_profile::GateStatus::Incomplete => "incomplete".to_owned(),
        rsh_profile::GateStatus::Failed(f) => format!("failed: {}", f.join("; ")),
    };
    eprintln!("verdict: {status}");
    write_report(
        report::verdict_markdown(loaded.id(), &report, &status, evidence.as_ref()),
        markdown,
    )?;
    Ok(if report.passed() { 0 } else { FAILED })
}

/// Runs `work` unless the process is asked to stop first. The work is then dropped, which ends
/// what it started (tool containers, gateways); ending by the signal would leave them behind.
async fn unless_stopped<T>(work: impl std::future::Future<Output = T>) -> Result<T> {
    let terminated = async {
        #[cfg(unix)]
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            term.recv().await;
            return;
        }
        std::future::pending::<()>().await;
    };
    let interrupted = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        out = work => Ok(out),
        () = interrupted => bail!("interrupted: what was running has been removed"),
        () = terminated => bail!("terminated: what was running has been removed"),
    }
}

/// Runs `measure` and says what each component came out as.
async fn measure(a: MeasureArgs) -> Result<u8> {
    use rsh_lab::runner::gate;
    let (reference, variant) = a
        .reference
        .split_once('/')
        .map_or((a.reference.as_str(), "a"), |(r, v)| (r, v));
    let components = a
        .only
        .iter()
        .map(|c| {
            gate::Component::ALL
                .into_iter()
                .find(|k| k.check().name() == c)
                .with_context(|| format!("unknown component {c:?} (tools, detectors, timing)"))
        })
        .collect::<Result<Vec<_>>>()?;
    let work = a.work.clone().unwrap_or_else(|| {
        a.lab.join("out").join("measure").join(format!(
            "{reference}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        ))
    });
    let options = gate::Options {
        bundle: a.bundle.clone(),
        lab: std::fs::canonicalize(&a.lab)
            .with_context(|| format!("lab directory {}", a.lab.display()))?,
        corpora: a.corpora.clone(),
        reference: reference.to_owned(),
        variant: variant.to_owned(),
        second_variant: Some(a.second_variant.clone()),
        tls_persona: a.tls_persona.clone(),
        persona: a.persona.clone(),
        components,
        record: !a.no_record,
        work,
        timing: gate::timing::TimingOptions {
            samples: a.samples,
            shift_us: a.shift_us,
            ..Default::default()
        },
        quick: a.quick,
        timeout_wait: std::time::Duration::from_secs(a.timeout_wait_s),
        auth_paths: a.auth_paths.clone(),
        docker: "docker".into(),
    };
    let out = unless_stopped(gate::measure(&options, Arc::new(SystemEnv::new()))).await??;
    for w in &out.warnings {
        eprintln!("measure: warning: {w}");
    }
    for (check, record) in &out.records {
        println!(
            "{:<10} {} — {}",
            check.to_string(),
            record.state,
            record.detail
        );
        for line in report::evidence_lines(*check, &out.evidence) {
            println!("      {line}");
        }
    }
    eprintln!("measure: tool runs and logs in {}", options.work.display());
    if let Some(r) = &out.recorded {
        eprintln!(
            "measure: recorded in the bundle (manifest {:.12})",
            r.digest
        );
        if r.signature_removed {
            eprintln!("measure: the previous signature no longer applies and was removed");
        }
        if a.report.is_some() || !a.require.is_empty() {
            let code = bundle_verdict(&a.bundle, &a.require, false, a.report.as_deref())?;
            if !a.require.is_empty() {
                return Ok(code);
            }
        }
    } else {
        write_report(
            report::measurement_markdown(&out.bundle, &out.records, &out.evidence),
            a.report.as_deref(),
        )?;
    }
    let passed = out
        .records
        .iter()
        .all(|(_, r)| r.state == rsh_profile::CheckState::Passed);
    Ok(if passed { 0 } else { FAILED })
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

async fn import_misses(a: ImportMissesArgs) -> Result<u8> {
    use rsh_lab::{isolation, misses};
    let mut document = Vec::new();
    std::fs::File::open(&a.misses)
        .and_then(|f| {
            std::io::Read::read_to_end(
                &mut std::io::Read::take(f, misses::MAX_DOCUMENT_BYTES + 1),
                &mut document,
            )
        })
        .with_context(|| format!("reading {}", a.misses.display()))?;
    let (records, unreadable) = misses::parse_misses(&document)?;
    let (probes, mut report) = misses::select(&records, &a.objects, a.max_probes);
    if unreadable > 0 {
        report
            .skipped
            .insert("not a miss record".to_owned(), unreadable);
    }
    std::fs::create_dir_all(&a.out).with_context(|| format!("creating {}", a.out.display()))?;
    let report_path = a.out.join("import-report.json");
    write_json(&serde_json::json!({"import": report}), Some(&report_path))?;
    println!(
        "{} record(s): {} probe(s), {} duplicate(s), {} left out",
        report.records + unreadable,
        report.probes,
        report.duplicates,
        report.skipped.values().sum::<usize>(),
    );
    if probes.is_empty() {
        return Ok(0);
    }
    let dir = misses::write_probe_set(&a.out.join("corpus"), "misses", &probes)?;
    if a.dry_run {
        println!("probes in {} (nothing was sent)", dir.display());
        return Ok(0);
    }
    let set = rsh_lab::corpus::load_set(&dir)?;
    let target = rsh_lab::target::load_target(&a.target)?;
    let services = probes.iter().map(|p| p.service.clone()).collect();
    // A reference of its own, with no network, for these requests and nothing else.
    let docker: Arc<dyn isolation::Docker> = Arc::new(isolation::DockerCli::local()?);
    let plan = isolation::Plan::from_lab(docker.as_ref(), &a.target, &target, &services)?;
    let route = tokio::task::spawn_blocking(move || {
        isolation::Route::start(docker, plan, &SystemEnv::new())
    })
    .await??;
    let isolated = route.verified();
    let mut opts = CaptureOptions::new(Condition {
        kind: ConditionKind::State,
        label: "misses".into(),
        note: Some("requests decoys could not answer".into()),
    });
    opts.reps = a.reps;
    opts.isolated = Some(route);
    let captured = capture(
        &set,
        &target,
        &opts,
        Arc::new(SystemEnv::new()),
        &a.out.join("captures"),
    )
    .await?;
    write_json(
        &serde_json::json!({
            "import": report,
            "verified": isolated,
            "capture": captured,
        }),
        Some(&report_path),
    )?;
    println!("captured in {}", captured.display());
    Ok(0)
}

async fn serve(a: ServeArgs) -> Result<u8> {
    use rsh_lab::runner::client::Token;
    use rsh_lab::runner::{Options, Worker};
    // Never a command-line value: every process of this machine could read it.
    let token = match &a.token_file {
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
        }
        None => std::env::var("RSH_LAB_TOKEN")
            .context("give the lab worker token in RSH_LAB_TOKEN or --token-file")?,
    };
    let mut options = Options::new(a.server, Token::new(&token)?, a.root);
    options.kinds = a.kinds;
    for label in &a.labels {
        let (name, reference) = label
            .split_once('=')
            .filter(|(n, r)| !n.is_empty() && !r.is_empty())
            .with_context(|| format!("--label {label:?}: expected <name>=<reference>"))?;
        // A reference named by a job is used as it is: only these two words are mapped.
        let word = name.rsplit_once(':').map_or(name, |(_, word)| word);
        anyhow::ensure!(
            matches!(word, "patched" | "unpatched"),
            "--label {label:?}: the name is `patched` or `unpatched`, or `<profile>:` then one"
        );
        options.labels.insert(name.to_owned(), reference.to_owned());
    }
    options.lease_seconds = a.lease_seconds;
    options.poll = std::time::Duration::from_secs(a.poll_seconds);
    options.job_timeout = std::time::Duration::from_secs(a.job_timeout_seconds);
    options.reps = a.reps;
    options.measure_reps = a.measure_reps;
    let worker = Worker::new(options, Arc::new(SystemEnv::new()))?;
    if a.once {
        return Ok(match worker.run_once().await? {
            None => {
                println!("no job");
                0
            }
            Some(done) => {
                println!("{} {}: {}", done.kind.as_str(), done.job, done.state);
                match done.failure {
                    None => 0,
                    Some(why) => {
                        eprintln!("rsh-lab: {why}");
                        FAILED
                    }
                }
            }
        });
    }
    let (stop, stopping) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let terminated = async {
            #[cfg(unix)]
            if let Ok(mut term) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                term.recv().await;
                return;
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            r = tokio::signal::ctrl_c() => {
                if r.is_err() {
                    std::future::pending::<()>().await;
                }
            }
            () = terminated => {}
        }
        // The job being done is given back, and what it started is removed.
        let _ = stop.send(true);
    });
    worker.serve(stopping).await?;
    Ok(0)
}

async fn tls_profile(a: TlsArgs) -> Result<u8> {
    use rsh_lab::tlsref::{ObserveOptions, compile, observe};
    let mut opts = ObserveOptions::new(a.sni);
    opts.other_name = a.other_name;
    opts.lifetime_wait = std::time::Duration::from_secs(a.lifetime_wait);
    if let Some(protocol) = a.starttls {
        opts = opts.with_protocol(protocol);
    }
    let env: Arc<dyn rsh_base::Env> = Arc::new(SystemEnv::new());
    std::fs::create_dir_all(&a.out).with_context(|| format!("creating {}", a.out.display()))?;
    let observation = observe(a.addr, &opts, env.clone()).await?;
    write_json(&observation, Some(&a.out.join("observation.json")))?;
    let compiled = compile::compile(&observation, &a.name)?;
    let persona = serde_yaml_ng::to_string(&compiled.persona)?;
    write_report(persona, Some(&a.out.join("persona.yaml")))?;
    write_json(
        &serde_json::json!({
            "provenance": compiled.provenance,
            "unknown": compiled.unknown,
            "warnings": compiled.warnings,
        }),
        Some(&a.out.join("provenance.json")),
    )?;
    let (_, differences) = compile::check(&compiled.persona, &observation, &opts, env).await?;
    write_json(&differences, Some(&a.out.join("check.json")))?;
    let other: Vec<&str> = differences
        .iter()
        .map(|d| d.field.as_str())
        .filter(|f| *f != "certificates")
        .collect();
    println!(
        "persona {}: {} unknown(s); served back, {} field(s) differ besides the certificate{}{}",
        a.name,
        compiled.unknown.len(),
        other.len(),
        if other.is_empty() { "" } else { ": " },
        other.join(", "),
    );
    Ok(if other.is_empty() { 0 } else { 3 })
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
                timing: a.timing,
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
                    None if !a.timing => "not measured (use --timing)",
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
            let f: Option<rsh_lab::fingerprints::FingerprintReport> = match &a.fingerprints {
                Some(p) => Some(read_json(p, rsh_lab::fingerprints::FINGERPRINTS_SCHEMA)?),
                None => None,
            };
            let c: Option<rsh_lab::fingerprints::ConsistencyReport> = match &a.consistency {
                Some(p) => Some(read_json(p, rsh_lab::fingerprints::CONSISTENCY_SCHEMA)?),
                None => None,
            };
            let s = rsh_lab::score::score_with(
                &d,
                t.as_ref(),
                rsh_lab::score::Measured {
                    fingerprints: f.as_ref(),
                    consistency: c.as_ref(),
                },
                &gate,
            );
            write_json(&s, a.out.as_deref())?;
            write_report(report::score_markdown(&s), a.report.as_deref())?;
            eprintln!("gate: {:?} (score {:.1})", s.verdict, s.score);
            Ok(if s.verdict == GateVerdict::Pass {
                0
            } else {
                FAILED
            })
        }
        Cmd::Fingerprints(a) => {
            use rsh_lab::fingerprints::{
                Observed, compare_consistency, compare_fingerprints, markdown,
            };
            let r = Observed::load(&a.reference)?;
            let c = Observed::load(&a.candidate)?;
            let f = compare_fingerprints(&r, &c);
            let k = compare_consistency(&r, &c);
            if let Some(p) = &a.json {
                write_json(&f, Some(p))?;
            }
            if let Some(p) = &a.consistency {
                write_json(&k, Some(p))?;
            }
            write_report(markdown(&f, &k), a.report.as_deref())?;
            eprintln!(
                "fingerprints: {}/{} equal; consistency: {}/{} relations kept",
                f.passed, f.checked, k.passed, k.checked
            );
            Ok(if f.passed == f.checked && k.passed == k.checked {
                0
            } else {
                FAILED
            })
        }
        Cmd::Compile(a) => {
            let sources = load_sources(&a.src.analyses, &a.src.captures)?;
            let cfg = compiler_config(&a.src)?;
            let env: Arc<dyn rsh_base::Env> = Arc::new(SystemEnv::new());
            match compile(&sources, &cfg, env).await {
                Ok(c) => {
                    write_bundle(&c, &a.out)?;
                    write_report(compile_markdown(&c.report), a.report.as_deref())?;
                    eprintln!(
                        "compile: {} route(s), {} probe(s) dropped, bundle {}",
                        c.report.routes,
                        c.report
                            .probes
                            .iter()
                            .filter(|p| p.tier == "failed")
                            .count(),
                        a.out.display()
                    );
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("rsh-lab: compile failed: {e}");
                    write_report(compile_failure_markdown(&e), a.report.as_deref())?;
                    Ok(compile_failure(&e))
                }
            }
        }
        Cmd::ServeBundle(a) => {
            let env: Arc<dyn rsh_base::Env> = Arc::new(SystemEnv::new());
            // The captures are only needed for the certificate of the TLS port.
            let sources = match a.tls_persona {
                Some(_) => SourcesFile::load(&a.bundle)?.sources()?,
                None => Vec::new(),
            };
            let persona = a.persona.as_deref().map(load_persona).transpose()?;
            let replica = rsh_lab::compiler::build::serve(
                &a.bundle,
                &sources,
                persona,
                a.tls_persona.as_deref(),
                env,
            )
            .await?;
            // A lab gateway reaches this replica at host.docker.internal; on a Linux engine
            // that takes a bridge to the loopback, held as long as the replica.
            let mut ports = vec![replica.addr().port()];
            ports.extend(replica.tls_addr().map(|a| a.port()));
            let _bridge = rsh_lab::tools::LoopbackBridge::open("docker", &ports).await;
            // One line, then nothing: scripts read the ports from it.
            let tls = replica
                .tls_addr()
                .map_or_else(String::new, |a| format!(" https={}", a.port()));
            println!("http={}{tls}", replica.addr().port());
            std::io::Write::flush(&mut std::io::stdout())?;
            tokio::signal::ctrl_c().await?;
            Ok(0)
        }
        Cmd::Build(a) => {
            let env: Arc<dyn rsh_base::Env> = Arc::new(SystemEnv::new());
            let sources = if a.src.analyses.is_empty() {
                SourcesFile::load(&a.bundle)?.sources()?
            } else {
                let sources = load_sources(&a.src.analyses, &a.src.captures)?;
                let cfg = compiler_config(&a.src)?;
                match compile(&sources, &cfg, env.clone()).await {
                    Ok(c) => write_bundle(&c, &a.bundle)?,
                    Err(e) => {
                        eprintln!("rsh-lab: compile failed: {e}");
                        return Ok(compile_failure(&e));
                    }
                }
                sources
            };
            let mut opts = BuildOptions::new(a.corpora.clone(), a.captures_out.clone());
            opts.reps = a.reps;
            opts.diff.timing_alpha = a.timing_alpha;
            opts.timing = a.timing;
            opts.record = !a.no_record;
            opts.held_out = a.held_out.clone();
            opts.tls_persona = a.tls_persona.clone();
            opts.class_floors = !a.global_floor;
            opts.class_floor_min_samples = a.class_floor_min_samples;
            if let Some(p) = &a.persona {
                opts.persona = Some(load_persona(p)?);
            }
            let out = match rsh_lab::compiler::build::build(&a.bundle, &sources, &opts, env).await {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("rsh-lab: build failed: {e}");
                    return Ok(compile_failure(&e));
                }
            };
            write_json(&out.report, a.json.as_deref())?;
            write_report(
                rsh_lab::compiler::build::markdown(&out.report),
                a.report.as_deref(),
            )?;
            eprintln!(
                "build: {:?} — {} probe(s), {} failed; not measured: {}",
                out.report.verdict,
                out.report.probes.len(),
                out.report
                    .probes
                    .iter()
                    .filter(|p| p.tier == "failed")
                    .count(),
                out.report.not_measured.join("; ")
            );
            if out.report.signature_removed {
                eprintln!("build: the previous signature no longer applies and was removed");
            }
            if !out.report.release_gate.is_empty() {
                eprintln!(
                    "build: release gate {}{}",
                    out.report.release_gate,
                    if out.report.release_reasons.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", out.report.release_reasons.join("; "))
                    }
                );
            }
            if a.require.is_empty() {
                return Ok(if out.report.passed() { 0 } else { FAILED });
            }
            bundle_verdict(&a.bundle, &a.require, false, None)
        }
        Cmd::Verdict(a) => bundle_verdict(&a.bundle, &a.require, true, a.report.as_deref()),
        Cmd::Measure(a) => measure(a).await,
        Cmd::Tls(a) => tls_profile(a).await,
        Cmd::ImportMisses(a) => import_misses(a).await,
        Cmd::Serve(a) => serve(a).await,
        Cmd::TlsCompare(a) => {
            use rsh_lab::tlsref::{OBSERVATION_SCHEMA, ObserveOptions, TlsObservation};
            let reference: TlsObservation = read_json(&a.reference, OBSERVATION_SCHEMA)?;
            let mut opts = ObserveOptions::new(reference.sni.clone());
            opts.other_name = a.other_name;
            let protocol = match a.starttls.as_deref() {
                None | Some("none") => reference.starttls,
                Some(s) => Some(parse_starttls(s).map_err(anyhow::Error::msg)?),
            };
            if let Some(protocol) = protocol {
                opts = opts.with_protocol(protocol);
            }
            if a.starttls.as_deref() == Some("none") {
                opts.starttls = None;
            }
            let env: Arc<dyn rsh_base::Env> = Arc::new(SystemEnv::new());
            let candidate = rsh_lab::tlsref::observe(a.addr, &opts, env).await?;
            let differences = rsh_lab::tlsref::compare(&reference, &candidate);
            write_json(&differences, a.json.as_deref())?;
            println!("{} field(s) differ", differences.len());
            Ok(if differences.is_empty() { 0 } else { 3 })
        }
        Cmd::Explain(a) => {
            let prov = rsh_lab::compiler::load_provenance(&a.bundle)?;
            let Some(route) = &a.route else {
                for r in &prov.routes {
                    let len: usize = r.wire.iter().map(|s| s.len).sum();
                    println!(
                        "{} ({}, {} bytes, {} member(s))",
                        r.route,
                        r.tier,
                        len,
                        r.members.len()
                    );
                }
                return Ok(0);
            };
            let rp = prov
                .routes
                .iter()
                .find(|r| &r.route == route)
                .with_context(|| format!("no route {route} in the provenance"))?;
            // The exemplar's bytes, when its capture is still on disk.
            let rx = SourcesFile::load(&a.bundle)
                .ok()
                .and_then(|f| f.sources.get(rp.exemplar.source).cloned())
                .and_then(|e| Captures::load(&e.captures).ok())
                .and_then(|c| {
                    c.runs
                        .into_iter()
                        .find(|r| r.run.run == rp.exemplar.run)
                        .map(|r| r.rx)
                });
            let offsets: Vec<usize> = if a.offsets.is_empty() {
                rp.wire.iter().map(|s| s.off).collect()
            } else {
                a.offsets.clone()
            };
            let mut bad = false;
            for off in offsets {
                match rsh_lab::compiler::provenance::explain(&prov, route, off, rx.as_deref()) {
                    Ok(t) => println!("{t}"),
                    Err(e) => {
                        eprintln!("rsh-lab: {e}");
                        bad = true;
                    }
                }
            }
            Ok(if bad { 1 } else { 0 })
        }
        Cmd::Learn(a) => {
            let env: Arc<dyn rsh_base::Env> = Arc::new(SystemEnv::new());
            let new = load_sources(&a.analyses, &a.captures)?;
            let cfg = match &a.config {
                Some(p) => Some(CompilerConfig::from_yaml(
                    &std::fs::read_to_string(p)
                        .with_context(|| format!("reading {}", p.display()))?,
                )?),
                None => None,
            };
            let (c, rep) =
                match rsh_lab::compiler::learn::learn(&a.bundle, new, cfg, env.clone()).await {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("rsh-lab: learn failed: {e}");
                        return Ok(compile_failure(&e));
                    }
                };
            let out = a.out.clone().unwrap_or_else(|| a.bundle.clone());
            write_bundle(&c, &out)?;
            write_json(&rep, a.json.as_deref())?;
            write_report(
                rsh_lab::compiler::learn::markdown(&rep),
                a.report.as_deref(),
            )?;
            eprintln!(
                "learn: {} added, {} generalised, {} changed, {} removed, {} unchanged",
                rep.added.len(),
                rep.generalised.len(),
                rep.changed.len(),
                rep.removed.len(),
                rep.unchanged
            );
            if a.corpora.is_empty() {
                return Ok(0);
            }
            let sources = SourcesFile::load(&out)?.sources()?;
            let opts = BuildOptions::new(a.corpora.clone(), a.captures_out.clone());
            let b = match rsh_lab::compiler::build::build(&out, &sources, &opts, env).await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("rsh-lab: build failed: {e}");
                    return Ok(compile_failure(&e));
                }
            };
            eprintln!(
                "build: {:?}, release gate {} (`rsh-lab verdict` judges single checks)",
                b.report.verdict, b.report.release_gate
            );
            Ok(if b.report.passed() { 0 } else { FAILED })
        }
        Cmd::Drift(a) => {
            let sources = SourcesFile::load(&a.bundle)?.sources()?;
            let opts = DiffOptions {
                timing_alpha: a.timing_alpha,
                timing: a.timing,
                ..DiffOptions::default()
            };
            let mut report = rsh_lab::compiler::drift::DriftReport::default();
            let mut groups: Vec<(String, Vec<PathBuf>)> = Vec::new();
            for d in &a.fresh {
                let c = Captures::load(std::slice::from_ref(d))?;
                let set = c
                    .meta
                    .first()
                    .map(|m| m.corpus.set.clone())
                    .unwrap_or_default();
                match groups.iter_mut().find(|(s, _)| *s == set) {
                    Some((_, v)) => v.push(d.clone()),
                    None => groups.push((set, vec![d.clone()])),
                }
            }
            let mut fresh_captures = Vec::new();
            for (set, dirs) in groups {
                let src = sources
                    .iter()
                    .find(|s| s.analysis.corpus.set == set)
                    .with_context(|| format!("the bundle was not compiled from corpus {set}"))?;
                let fresh = Captures::load(&dirs)?;
                report.merge(rsh_lab::compiler::drift::drift(src, &fresh, &opts));
                fresh_captures.push(fresh);
            }
            let loaded =
                rsh_profile::Bundle::load_dir(&a.bundle, &rsh_profile::LoadOptions::default())
                    .with_context(|| format!("loading {}", a.bundle.display()))?;
            let spec = loaded.spec();
            report.identify(
                rsh_lab::compiler::drift::DriftProfile {
                    id: spec.id.clone(),
                    vendor: spec.product.vendor.clone(),
                    product: spec.product.name.clone(),
                    version: spec.product.version.clone(),
                    build: spec.product.build.clone(),
                    content_sha256: loaded.content_sha256().to_owned(),
                },
                &sources.iter().map(|s| &s.captures).collect::<Vec<_>>(),
                &fresh_captures.iter().collect::<Vec<_>>(),
                a.timing,
                &SystemEnv::new(),
            );
            let as_json = |p: &PathBuf| p.extension().is_some_and(|e| e == "json");
            if let Some(p) = a.report.as_ref().filter(|p| as_json(p)) {
                write_json(&report, Some(p))?;
            }
            write_json(&report, a.json.as_deref())?;
            write_report(
                rsh_lab::compiler::drift::markdown(&report),
                a.report
                    .as_deref()
                    .filter(|_| !a.report.as_ref().is_some_and(as_json)),
            )?;
            eprintln!(
                "drift: {} probe(s) compared, {} unchanged, {}",
                report.compared,
                report.unchanged,
                report
                    .by_class
                    .iter()
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(if report.is_clean() { 0 } else { FAILED })
        }
        Cmd::Coverage(a) => {
            let p = a
                .bundle
                .join(rsh_lab::compiler::SIDECAR_DIR)
                .join("coverage.json");
            let text =
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            let c: rsh_lab::compiler::coverage::Coverage = serde_json::from_str(&text)?;
            let md = rsh_lab::compiler::coverage::markdown(&c);
            match &a.report {
                Some(p) => write_report(md, Some(p))?,
                None => print!("{md}"),
            }
            Ok(0)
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

#[cfg(all(test, unix))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::unless_stopped;

    struct OnDrop(Arc<AtomicBool>);

    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// The process is signalled once the handler is in place: work that is running is dropped,
    /// so that its guards run, and the process lives to say so.
    #[tokio::test]
    async fn work_is_dropped_when_the_process_is_asked_to_stop() {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = OnDrop(dropped.clone());
        let work = async move {
            let _guard = guard;
            // Running, so the handlers are installed: ask this process to stop.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let pid = std::process::id().to_string();
            let _ = tokio::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .await;
            std::future::pending::<()>().await;
        };
        let out = tokio::time::timeout(Duration::from_secs(20), unless_stopped(work)).await;
        let why = out.expect("the signal is handled").expect_err("stopped");
        assert!(why.to_string().starts_with("terminated"), "{why}");
        assert!(dropped.load(Ordering::SeqCst), "the work was not dropped");
    }
}
