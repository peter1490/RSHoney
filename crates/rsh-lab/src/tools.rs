//! Tool-verdict parity (docs/03 §10 "Tool verdicts"): run an external scanner in Docker against
//! the reference and the candidate, normalise both outputs, diff them.
//!
//! Tools are described by configuration ([`ToolSpec`], `tools/tools.yaml`). Images must be
//! pinned (a tag other than `latest`, or a digest). Arguments are passed as an argv, never
//! through a shell; target values are validated before substitution.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;

use crate::error::LabError;
use crate::target::TargetDef;
use crate::util::ByteString;

/// Schema identifier of [`ToolParityReport`].
pub const TOOLS_SCHEMA: &str = "rsh-lab/tools@1";
/// Default cap on captured output per stream.
pub const DEFAULT_MAX_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_DIFF_LINES: usize = 400;

/// How the tool's stdout is turned into comparable lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Parser {
    /// Lines of stdout.
    #[default]
    None,
    /// nmap `-oX -` output: one line per port with state, service, product, version,
    /// extra info, and one line per script output.
    NmapXml,
}

/// One normalisation rule, applied in order after target substitution.
///
/// YAML: `{ replace: '<regex>', with: '<text>' }` or `{ drop_lines: '<regex>' }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum NormRule {
    /// Regex replacement (`$1` refers to groups).
    Replace {
        #[serde(rename = "replace")]
        pattern: String,
        with: String,
    },
    /// Drop every line matching the regex.
    DropLines {
        #[serde(rename = "drop_lines")]
        pattern: String,
    },
}

/// A tool definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Pinned image (`repo:tag` with tag ≠ `latest`, or `repo@sha256:…`).
    pub image: String,
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// Arguments; `{{host}}` (address as reachable from the tool), `{{port}}`, `{{scheme}}`,
    /// `{{hostport}}`, `{{url}}` (`<scheme>://<hostport>/`) and `{{vhost}}` (the persona's
    /// host name, for `Host` headers) are substituted.
    pub args: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_s: u64,
    #[serde(default)]
    pub parser: Parser,
    #[serde(default)]
    pub normalise: Vec<NormRule>,
    /// Also compare stderr.
    #[serde(default)]
    pub compare_stderr: bool,
    /// Also compare the exit code (default true).
    #[serde(default = "yes")]
    pub compare_exit: bool,
}

fn default_timeout() -> u64 {
    120
}
fn yes() -> bool {
    true
}

/// A tools file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    pub tools: Vec<ToolSpec>,
}

impl ToolsConfig {
    /// Parses and validates a tools file.
    pub fn from_yaml(text: &str) -> Result<Self, LabError> {
        let cfg: ToolsConfig = serde_yaml_ng::from_str(text)?;
        for t in &cfg.tools {
            t.validate()?;
        }
        Ok(cfg)
    }

    /// Loads a tools file.
    pub fn load(path: &Path) -> Result<Self, LabError> {
        let text = std::fs::read_to_string(path).map_err(|e| LabError::io(path, e))?;
        Self::from_yaml(&text)
    }

    /// The tool called `name`.
    pub fn tool(&self, name: &str) -> Option<&ToolSpec> {
        self.tools.iter().find(|t| t.name == name)
    }
}

/// `true` when the image reference names a fixed version.
pub fn image_is_pinned(image: &str) -> bool {
    if image.contains("@sha256:") {
        return true;
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    match last.split_once(':') {
        Some((_, tag)) => !tag.is_empty() && tag != "latest",
        None => false,
    }
}

impl ToolSpec {
    /// Checks the image pin and the regexes.
    pub fn validate(&self) -> Result<(), LabError> {
        if !image_is_pinned(&self.image) {
            return Err(LabError::Tool(format!(
                "tool {}: image {:?} is not pinned (use repo:version or a digest)",
                self.name, self.image
            )));
        }
        if self.name.is_empty() || self.timeout_s == 0 {
            return Err(LabError::Tool("tool needs a name and a timeout".into()));
        }
        for r in &self.normalise {
            let p = match r {
                NormRule::Replace { pattern, .. } | NormRule::DropLines { pattern } => pattern,
            };
            Regex::new(p)
                .map_err(|e| LabError::Tool(format!("tool {}: bad regex {p:?}: {e}", self.name)))?;
        }
        Ok(())
    }
}

/// What a tool is pointed at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolTarget {
    /// `reference` or `candidate`, or a variant label.
    pub label: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    /// Host name for URLs and `Host` headers (defaults to `host`).
    pub vhost: String,
    /// Persona facts, replaced by `{{fact:<key>}}` in the output.
    #[serde(default)]
    pub facts: Vec<(String, String)>,
}

impl ToolTarget {
    /// Builds a target from a target definition and a service name.
    pub fn from_def(
        def: &TargetDef,
        service: &str,
        scheme: &str,
        label: &str,
    ) -> Result<Self, LabError> {
        let s = def.service(service).ok_or_else(|| {
            LabError::Target(format!("target {} has no service {service}", def.ref_id))
        })?;
        let host = s.host.clone();
        let vhost = def.host_for(s);
        let facts = def
            .facts
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.clone(), v.clone())))
            .collect();
        let t = ToolTarget {
            label: label.into(),
            host,
            port: s.port,
            scheme: scheme.into(),
            vhost,
            facts,
        };
        t.validate()?;
        Ok(t)
    }

    fn validate(&self) -> Result<(), LabError> {
        let ok = |s: &str| {
            !s.is_empty()
                && !s.starts_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
        };
        if ok(&self.host) && ok(&self.vhost) && ok(&self.scheme) {
            Ok(())
        } else {
            Err(LabError::Target(format!(
                "unsafe host, vhost or scheme for tool target {}",
                self.label
            )))
        }
    }

    fn hostport(&self, host: &str) -> String {
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Substitutes `{{…}}` in tool arguments. `host` is the address as seen from the tool.
pub fn expand_args(args: &[String], t: &ToolTarget, host: &str) -> Vec<String> {
    let vhost = if t.vhost == t.host { host } else { &t.vhost };
    args.iter()
        .map(|a| {
            a.replace("{{url}}", &format!("{}://{}/", t.scheme, t.hostport(host)))
                .replace("{{hostport}}", &t.hostport(host))
                .replace("{{host}}", host)
                .replace("{{vhost}}", vhost)
                .replace("{{port}}", &t.port.to_string())
                .replace("{{scheme}}", &t.scheme)
        })
        .collect()
}

/// Raw result of one tool execution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: ByteString,
    pub stderr: ByteString,
}

/// Runs a tool against a target.
pub trait ToolRunner: Sync {
    /// Executes `spec` against `target`.
    fn run(
        &self,
        spec: &ToolSpec,
        target: &ToolTarget,
    ) -> impl Future<Output = Result<ToolOutput, LabError>> + Send;
}

/// Runs tools with `docker run --rm`. Container names start with `rsh-lab-tool-`. A target on
/// the loopback of a Linux host is reached through a [`LoopbackBridge`] while the tool runs.
#[derive(Clone, Debug)]
pub struct DockerToolRunner {
    /// Docker CLI (default `docker`).
    pub docker: String,
    /// Network to attach the tool container to (`--network`).
    pub network: Option<String>,
    /// Name used for targets on the host's loopback (default `host.docker.internal`, mapped
    /// with `--add-host …:host-gateway`).
    pub loopback_alias: String,
    pub max_output: usize,
}

impl Default for DockerToolRunner {
    fn default() -> Self {
        Self {
            docker: "docker".into(),
            network: None,
            loopback_alias: "host.docker.internal".into(),
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }
}

/// Most connections one [`Relay`] copies at once; more wait in the listen queue.
const MAX_RELAYED: usize = 1024;

/// A TCP relay of this process: every connection to `listen` is copied to `to`, with
/// half-closes and resets passed on. The lab puts one where a path needs one more local hop.
#[derive(Debug)]
pub struct Relay {
    listen: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    /// Binds `listen` (port 0 for any) and relays to `to` until dropped.
    pub async fn start(listen: SocketAddr, to: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let listen = listener.local_addr()?;
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_RELAYED));
        let task = tokio::spawn(async move {
            // The connections die with the relay: dropping the set aborts them.
            let mut connections = tokio::task::JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    break;
                };
                match listener.accept().await {
                    Ok((client, _)) => {
                        connections.spawn(async move {
                            relay(client, to).await;
                            drop(permit);
                        });
                    }
                    Err(e) => {
                        tracing::warn!("relay: accept: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
        Ok(Self { listen, task })
    }

    /// The address connections go to.
    pub fn addr(&self) -> SocketAddr {
        self.listen
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn relay(mut client: TcpStream, to: SocketAddr) {
    // Without a server there is nothing to say: the client sees a reset, as for a closed port.
    let Ok(mut server) = TcpStream::connect(to).await else {
        let _ = client.set_zero_linger();
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);
    if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut server).await
        && e.kind() == std::io::ErrorKind::ConnectionReset
    {
        let _ = client.set_zero_linger();
        let _ = server.set_zero_linger();
    }
}

/// Lets containers reach services bound to the host's loopback.
///
/// On a Linux engine `host.docker.internal` (`--add-host …:host-gateway`) is the gateway
/// address of the `bridge` network, an interface of the host: a service listening on 127.0.0.1
/// does not answer there. A bridge listens on that address, on the same ports, and relays to
/// 127.0.0.1. Docker Desktop reaches the host's loopback itself and has no such interface, so
/// there is nothing to open there.
#[derive(Debug)]
pub struct LoopbackBridge {
    relays: Vec<Relay>,
}

impl LoopbackBridge {
    /// The gateway address of the engine's `bridge` network, if it says one.
    pub async fn gateway(docker: &str) -> Option<IpAddr> {
        let ask = Command::new(docker)
            .args([
                "network",
                "inspect",
                "bridge",
                "-f",
                "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output();
        // An engine that does not answer must not hold up what only may need it.
        let out = tokio::time::timeout(Duration::from_secs(10), ask)
            .await
            .ok()?
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .find_map(|a| a.parse::<IpAddr>().ok())
    }

    /// Opens the bridge for `ports` of 127.0.0.1 as the engine `docker` needs it. `None` when
    /// none is needed (Docker Desktop, no engine) or the port already answers on the gateway.
    pub async fn open(docker: &str, ports: &[u16]) -> Option<Self> {
        Self::open_reporting(docker, ports).await.0
    }

    /// [`LoopbackBridge::open`], with a line for each port that has no bridge. Whether that
    /// matters depends on the engine, so a caller that then finds a port unreachable has the
    /// reason here.
    pub async fn open_reporting(docker: &str, ports: &[u16]) -> (Option<Self>, Vec<String>) {
        match Self::gateway(docker).await {
            Some(gateway) => Self::bind(gateway, ports).await,
            None => (
                None,
                vec!["the engine named no gateway of its bridge network".to_owned()],
            ),
        }
    }

    /// Listens on `address` for each of `ports` and relays to 127.0.0.1. Ports that cannot
    /// be bound there are left out; `None` when none could.
    pub async fn on(address: IpAddr, ports: &[u16]) -> Option<Self> {
        Self::bind(address, ports).await.0
    }

    async fn bind(address: IpAddr, ports: &[u16]) -> (Option<Self>, Vec<String>) {
        let mut relays = Vec::new();
        let mut failed = Vec::new();
        for &port in ports {
            let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            match Relay::start(SocketAddr::new(address, port), to).await {
                Ok(r) => relays.push(r),
                // AddrNotAvailable: no such interface here. AddrInUse: a service already
                // listens there.
                Err(e) => {
                    tracing::debug!("no bridge on {address}:{port}: {e}");
                    failed.push(format!("no loopback bridge on {address}:{port}: {e}"));
                }
            }
        }
        ((!relays.is_empty()).then_some(Self { relays }), failed)
    }

    /// The ports relayed.
    pub fn ports(&self) -> Vec<u16> {
        self.relays.iter().map(|r| r.addr().port()).collect()
    }
}

fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost"
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

async fn read_capped<R: AsyncRead + Unpin>(mut r: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(out.len());
                out.extend_from_slice(buf.get(..n.min(room)).unwrap_or(&[]));
            }
        }
    }
    out
}

static NAME_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl DockerToolRunner {
    /// The full `docker` argv for `spec` against `target`, and the container name.
    pub fn command_line(&self, spec: &ToolSpec, target: &ToolTarget) -> (Vec<String>, String) {
        let n = NAME_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!(
            "rsh-lab-tool-{}-{}-{}",
            spec.name
                .bytes()
                .map(|b| if b.is_ascii_alphanumeric() {
                    char::from(b)
                } else {
                    '-'
                })
                .collect::<String>(),
            std::process::id(),
            n
        );
        let mut argv = vec![
            "run".to_owned(),
            "--rm".into(),
            "--name".into(),
            name.clone(),
        ];
        let mut host = target.host.clone();
        if let Some(net) = &self.network {
            argv.push("--network".into());
            argv.push(net.clone());
        } else if is_loopback(&target.host) {
            host = self.loopback_alias.clone();
            argv.push(format!("--add-host={}:host-gateway", self.loopback_alias));
        }
        if let Some(ep) = &spec.entrypoint {
            argv.push("--entrypoint".into());
            argv.push(ep.clone());
        }
        argv.push(spec.image.clone());
        argv.extend(expand_args(&spec.args, target, &host));
        (argv, name)
    }
}

impl ToolRunner for DockerToolRunner {
    async fn run(&self, spec: &ToolSpec, target: &ToolTarget) -> Result<ToolOutput, LabError> {
        spec.validate()?;
        target.validate()?;
        // Held until the tool is done.
        let _bridge = if self.network.is_none() && is_loopback(&target.host) {
            LoopbackBridge::open(&self.docker, &[target.port]).await
        } else {
            None
        };
        let (argv, name) = self.command_line(spec, target);
        tracing::info!(tool = %spec.name, target = %target.label, "running {} {}", self.docker, argv.join(" "));
        let start = Instant::now();
        let mut child = Command::new(&self.docker)
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| LabError::Tool(format!("cannot start {}: {e}", self.docker)))?;
        let out = child.stdout.take();
        let err = child.stderr.take();
        let cap = self.max_output;
        let out_task = tokio::spawn(async move {
            match out {
                Some(o) => read_capped(o, cap).await,
                None => Vec::new(),
            }
        });
        let err_task = tokio::spawn(async move {
            match err {
                Some(e) => read_capped(e, cap).await,
                None => Vec::new(),
            }
        });
        let waited = tokio::time::timeout(Duration::from_secs(spec.timeout_s), child.wait()).await;
        let (exit_code, timed_out) = match waited {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(e)) => return Err(LabError::Tool(format!("waiting for docker: {e}"))),
            Err(_) => {
                let _ = Command::new(&self.docker)
                    .args(["rm", "-f", &name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                let _ = child.kill().await;
                (None, true)
            }
        };
        let stdout = out_task.await.unwrap_or_default();
        let stderr = err_task.await.unwrap_or_default();
        Ok(ToolOutput {
            exit_code,
            timed_out,
            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            stdout: ByteString(stdout),
            stderr: ByteString(stderr),
        })
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#xa;", "\n")
        .replace("&#xd;", "")
        .replace("&#10;", "\n")
        .replace("&amp;", "&")
}

fn attrs(tag: &str) -> Vec<(String, String)> {
    static RE: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r#"([A-Za-z_:][-A-Za-z0-9_:.]*)="([^"]*)""#).ok());
    let Some(re) = RE.as_ref() else {
        return Vec::new();
    };
    re.captures_iter(tag)
        .filter_map(|c| {
            Some((
                c.get(1)?.as_str().to_owned(),
                xml_unescape(c.get(2)?.as_str()),
            ))
        })
        .collect()
}

/// Extracts the comparable verdict of an nmap XML report.
pub fn parse_nmap_xml(xml: &str) -> Vec<String> {
    static PORT: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(?s)<port\s([^>]*)>(.*?)</port>").ok());
    static TAG: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(?s)<(state|service|script)\s([^>]*?)/?>").ok());
    let (Some(port_re), Some(tag_re)) = (PORT.as_ref(), TAG.as_ref()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in port_re.captures_iter(xml) {
        let pa = attrs(c.get(1).map_or("", |m| m.as_str()));
        let get = |v: &[(String, String)], k: &str| {
            v.iter()
                .find(|(n, _)| n == k)
                .map(|(_, x)| x.clone())
                .unwrap_or_default()
        };
        let mut line = format!("port {}/{}", get(&pa, "portid"), get(&pa, "protocol"));
        let mut scripts = Vec::new();
        for t in tag_re.captures_iter(c.get(2).map_or("", |m| m.as_str())) {
            let kind = t.get(1).map_or("", |m| m.as_str());
            let a = attrs(t.get(2).map_or("", |m| m.as_str()));
            match kind {
                "state" => line.push_str(&format!(" state={}", get(&a, "state"))),
                "service" => {
                    for k in [
                        "name",
                        "product",
                        "version",
                        "extrainfo",
                        "ostype",
                        "devicetype",
                        "tunnel",
                        "method",
                    ] {
                        let v = get(&a, k);
                        if !v.is_empty() {
                            line.push_str(&format!(" {k}={v:?}"));
                        }
                    }
                }
                "script" => {
                    let out: String = get(&a, "output")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    scripts.push(format!("  script {}: {out}", get(&a, "id")));
                }
                _ => {}
            }
        }
        out.push(line);
        out.extend(scripts);
    }
    out
}

/// Normalises a tool output into comparable lines.
pub fn normalise(
    spec: &ToolSpec,
    out: &ToolOutput,
    target: &ToolTarget,
    as_seen_host: &str,
) -> Vec<String> {
    let stdout = String::from_utf8_lossy(&out.stdout.0).into_owned();
    let mut lines: Vec<String> = match spec.parser {
        Parser::None => stdout
            .lines()
            .map(|l| l.trim_end_matches('\r').to_owned())
            .collect(),
        Parser::NmapXml => parse_nmap_xml(&stdout),
    };
    if spec.compare_stderr {
        lines.extend(
            String::from_utf8_lossy(&out.stderr.0)
                .lines()
                .map(|l| format!("stderr: {}", l.trim_end_matches('\r'))),
        );
    }
    // Target substitution, longest first.
    let mut subs: Vec<(String, String)> = vec![
        (target.hostport(as_seen_host), "{{hostport}}".into()),
        (target.hostport(&target.host), "{{hostport}}".into()),
        (as_seen_host.to_owned(), "{{host}}".into()),
        (target.host.clone(), "{{host}}".into()),
        (target.vhost.clone(), "{{vhost}}".into()),
    ];
    for (k, v) in &target.facts {
        if v.len() >= 4 {
            subs.push((v.clone(), format!("{{{{fact:{k}}}}}")));
        }
    }
    subs.retain(|(from, _)| !from.is_empty());
    subs.sort_by_key(|s| std::cmp::Reverse(s.0.len()));
    let port_re = Regex::new(&format!(r"\b{}\b", target.port)).ok();
    let rules: Vec<(Regex, Option<String>)> = spec
        .normalise
        .iter()
        .filter_map(|r| match r {
            NormRule::Replace { pattern, with } => {
                Regex::new(pattern).ok().map(|re| (re, Some(with.clone())))
            }
            NormRule::DropLines { pattern } => Regex::new(pattern).ok().map(|re| (re, None)),
        })
        .collect();
    let mut out_lines = Vec::with_capacity(lines.len());
    'line: for mut l in lines.drain(..) {
        for (from, to) in &subs {
            l = l.replace(from.as_str(), to);
        }
        if let Some(re) = &port_re {
            l = re.replace_all(&l, "{{port}}").into_owned();
        }
        for (re, with) in &rules {
            match with {
                Some(w) => l = re.replace_all(&l, w.as_str()).into_owned(),
                None if re.is_match(&l) => continue 'line,
                None => {}
            }
        }
        out_lines.push(l);
    }
    if spec.compare_exit {
        out_lines.push(match (out.timed_out, out.exit_code) {
            (true, _) => "exit: timeout".into(),
            (false, Some(c)) => format!("exit: {c}"),
            (false, None) => "exit: signal".into(),
        });
    }
    out_lines
}

/// One side of a comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSide {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub normalised: Vec<String>,
}

/// Result for one tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolComparison {
    pub name: String,
    pub image: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<ToolSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<ToolSide>,
    /// Unified diff of the normalised outputs (bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The tool-parity document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolParityReport {
    pub schema: String,
    pub passed: usize,
    pub total: usize,
    pub tools: Vec<ToolComparison>,
}

/// Host name a tool sees for `target` when run by `runner`.
fn seen_host(runner_alias: Option<&str>, t: &ToolTarget) -> String {
    match runner_alias {
        Some(a) if is_loopback(&t.host) => a.to_owned(),
        _ => t.host.clone(),
    }
}

/// Unified diff of two line lists, bounded.
pub fn line_diff(a: &[String], b: &[String]) -> Vec<String> {
    let a = a.join("\n") + "\n";
    let b = b.join("\n") + "\n";
    let d = similar::TextDiff::from_lines(&a, &b);
    d.unified_diff()
        .context_radius(2)
        .header("reference", "candidate")
        .to_string()
        .lines()
        .take(MAX_DIFF_LINES)
        .map(str::to_owned)
        .collect()
}

/// Runs every tool against both targets and compares.
///
/// `loopback_alias` is the host name the runner substitutes for loopback targets (so that it
/// can be normalised away); pass `None` when the runner does not rewrite hosts.
pub async fn compare_tools<R: ToolRunner>(
    runner: &R,
    tools: &[&ToolSpec],
    reference: &ToolTarget,
    candidate: &ToolTarget,
    loopback_alias: Option<&str>,
) -> ToolParityReport {
    let mut out = Vec::new();
    for spec in tools {
        let r = runner.run(spec, reference).await;
        let c = runner.run(spec, candidate).await;
        let side = |o: &ToolOutput, t: &ToolTarget| ToolSide {
            label: t.label.clone(),
            exit_code: o.exit_code,
            timed_out: o.timed_out,
            duration_ms: o.duration_ms,
            normalised: normalise(spec, o, t, &seen_host(loopback_alias, t)),
        };
        let cmp = match (r, c) {
            (Ok(r), Ok(c)) => {
                let rs = side(&r, reference);
                let cs = side(&c, candidate);
                let passed = rs.normalised == cs.normalised && !r.timed_out;
                let diff = if passed {
                    Vec::new()
                } else {
                    line_diff(&rs.normalised, &cs.normalised)
                };
                ToolComparison {
                    name: spec.name.clone(),
                    image: spec.image.clone(),
                    passed,
                    reference: Some(rs),
                    candidate: Some(cs),
                    diff,
                    error: r
                        .timed_out
                        .then(|| "the tool timed out against the reference".into()),
                }
            }
            (r, c) => ToolComparison {
                name: spec.name.clone(),
                image: spec.image.clone(),
                passed: false,
                reference: r.as_ref().ok().map(|o| side(o, reference)),
                candidate: c.as_ref().ok().map(|o| side(o, candidate)),
                diff: Vec::new(),
                error: Some(
                    [r.err(), c.err()]
                        .into_iter()
                        .flatten()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                ),
            },
        };
        out.push(cmp);
    }
    ToolParityReport {
        schema: TOOLS_SCHEMA.into(),
        passed: out.iter().filter(|t| t.passed).count(),
        total: out.len(),
        tools: out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn spec(parser: Parser) -> ToolSpec {
        ToolSpec {
            name: "t".into(),
            description: None,
            image: "example/tool:1.2".into(),
            entrypoint: None,
            args: vec![
                "-sV".into(),
                "-p".into(),
                "{{port}}".into(),
                "{{host}}".into(),
                "{{url}}".into(),
            ],
            timeout_s: 5,
            parser,
            normalise: vec![
                NormRule::Replace {
                    pattern: r"\d+\.\d+ seconds".into(),
                    with: "<dur>".into(),
                },
                NormRule::DropLines {
                    pattern: "^# Nmap".into(),
                },
            ],
            compare_stderr: false,
            compare_exit: true,
        }
    }

    fn target(label: &str, host: &str, port: u16, hostname: &str) -> ToolTarget {
        ToolTarget {
            label: label.into(),
            host: host.into(),
            port,
            scheme: "http".into(),
            vhost: host.into(),
            facts: vec![("hostname".into(), hostname.into())],
        }
    }

    struct Fake(HashMap<String, ToolOutput>);
    impl ToolRunner for Fake {
        async fn run(&self, _: &ToolSpec, t: &ToolTarget) -> Result<ToolOutput, LabError> {
            self.0
                .get(&t.label)
                .cloned()
                .ok_or_else(|| LabError::Tool("no such target".into()))
        }
    }

    fn out(s: &str) -> ToolOutput {
        ToolOutput {
            exit_code: Some(0),
            stdout: ByteString(s.as_bytes().to_vec()),
            ..ToolOutput::default()
        }
    }

    #[test]
    fn pinning() {
        assert!(image_is_pinned("curlimages/curl:8.11.1"));
        assert!(image_is_pinned("localhost:5000/x:1"));
        assert!(image_is_pinned("x@sha256:abcd"));
        assert!(!image_is_pinned("curlimages/curl"));
        assert!(!image_is_pinned("curlimages/curl:latest"));
        assert!(!image_is_pinned("localhost:5000/x"));
        let mut s = spec(Parser::None);
        s.image = "x:latest".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn args_and_command_line() {
        let s = spec(Parser::None);
        let t = target("reference", "127.0.0.1", 8080, "web-a01");
        let r = DockerToolRunner::default();
        let (argv, name) = r.command_line(&s, &t);
        assert!(name.starts_with("rsh-lab-tool-t-"));
        assert!(argv.contains(&"--add-host=host.docker.internal:host-gateway".to_owned()));
        assert!(argv.contains(&"host.docker.internal".to_owned()));
        assert!(argv.contains(&"http://host.docker.internal:8080/".to_owned()));
        assert!(argv.contains(&"8080".to_owned()));
        let bad = target("x", "-oN/etc/passwd", 1, "h");
        assert!(bad.validate().is_err());
    }

    #[test]
    fn nmap_xml() {
        let xml = r#"<nmaprun><host><ports><port protocol="tcp" portid="8080"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.27.3" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.27.3</cpe></service><script id="http-server-header" output="nginx/1.27.3&#xa;"/></port></ports></host></nmaprun>"#;
        let lines = parse_nmap_xml(xml);
        assert_eq!(
            lines,
            vec![
                r#"port 8080/tcp state=open name="http" product="nginx" version="1.27.3" method="probed""#.to_owned(),
                "  script http-server-header: nginx/1.27.3".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn compare_normalises_targets_and_rules() {
        let s = spec(Parser::None);
        let mut m = HashMap::new();
        m.insert(
            "reference".to_owned(),
            out("# Nmap 7.95 scan\nHost 10.0.0.1:8080 web-a01 up, 0.52 seconds\nport 8080 open\n"),
        );
        m.insert(
            "candidate".to_owned(),
            out("# Nmap 7.95 scan\nHost 10.0.0.2:9090 web-c03 up, 0.11 seconds\nport 9090 open\n"),
        );
        let fake = Fake(m);
        let rt = target("reference", "10.0.0.1", 8080, "web-a01");
        let ct = target("candidate", "10.0.0.2", 9090, "web-c03");
        let rep = compare_tools(&fake, &[&s], &rt, &ct, None).await;
        assert_eq!(rep.passed, 1, "{rep:#?}");
        let n = &rep
            .tools
            .first()
            .unwrap()
            .reference
            .as_ref()
            .unwrap()
            .normalised;
        assert_eq!(
            n.first().unwrap(),
            "Host {{hostport}} {{fact:hostname}} up, <dur>"
        );
        // A different version is a parity failure with a diff.
        let mut m = HashMap::new();
        m.insert("reference".to_owned(), out("Server: nginx/1.27.3\n"));
        m.insert("candidate".to_owned(), out("Server: nginx/1.27.4\n"));
        let rep = compare_tools(&Fake(m), &[&s], &rt, &ct, None).await;
        assert_eq!(rep.passed, 0);
        let d = &rep.tools.first().unwrap().diff;
        assert!(d.iter().any(|l| l == "-Server: nginx/1.27.3"), "{d:#?}");
        assert!(d.iter().any(|l| l == "+Server: nginx/1.27.4"), "{d:#?}");
        // A runner error is a failure, not a panic.
        let rep = compare_tools(&Fake(HashMap::new()), &[&s], &rt, &ct, None).await;
        assert_eq!(rep.passed, 0);
        assert!(rep.tools.first().unwrap().error.is_some());
    }

    #[test]
    fn shipped_tools_file_is_valid() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/tools.yaml");
        let cfg = ToolsConfig::load(&p).unwrap();
        assert!(cfg.tool("curl-i").is_some());
        assert!(cfg.tool("nmap-sv").is_some());
    }
}
