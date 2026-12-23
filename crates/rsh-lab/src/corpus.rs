//! Probe corpus format v1: loader and linter. The format is specified in `lab/corpus/FORMAT.md`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::error::LabError;
use crate::escape::{decode_b64, decode_escapes, decode_hex_loose};
use crate::placeholder::{SendTemplate, TemplatePart};
use crate::util::{is_kebab, sha256_hex};

/// Largest corpus file accepted.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Most probes in one set.
pub const MAX_PROBES: usize = 20_000;
/// Most steps in one probe.
pub const MAX_STEPS: usize = 1_000;
/// Largest `recv.max_bytes`.
pub const MAX_RECV_BYTES: usize = 64 * 1024 * 1024;
/// Longest `timeout_ms`, `idle_ms`, `sleep_ms`, `linger_ms`.
pub const MAX_WAIT_MS: u64 = 600_000;
/// Largest literal payload of one send step.
pub const MAX_SEND_BYTES: usize = 16 * 1024 * 1024;

/// Transport of a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Tcp,
    Tls,
    Udp,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TransportKind::Tcp => "tcp",
            TransportKind::Tls => "tls",
            TransportKind::Udp => "udp",
        })
    }
}

/// End condition of a `recv` step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Until {
    Close,
    Idle,
    Bytes,
    Delimiter,
}

/// A `recv` step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecvSpec {
    pub until: Until,
    pub idle_ms: u64,
    pub max_bytes: usize,
    pub timeout_ms: u64,
    pub bytes: Option<usize>,
    pub delimiter: Option<Vec<u8>>,
    /// Variables extracted from the bytes this step received (format 2), in order.
    pub extract: Vec<Extract>,
}

impl Default for RecvSpec {
    fn default() -> Self {
        Self {
            until: Until::Idle,
            idle_ms: 1500,
            max_bytes: 1024 * 1024,
            timeout_ms: 10_000,
            bytes: None,
            delimiter: None,
            extract: Vec::new(),
        }
    }
}

/// Longest regular expression of an `extract` entry, in bytes.
pub const MAX_EXTRACT_REGEX: usize = 1024;
/// Size limit of a compiled `extract` regular expression.
pub const EXTRACT_REGEX_SIZE_LIMIT: usize = 1 << 20;

/// A variable extracted from a response (format 2): the first match of `regex` (Rust `regex`
/// syntax over bytes) in the bytes of the `recv` step; the value is capture group 1 when the
/// expression has one, else the whole match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extract {
    pub var: String,
    pub regex: String,
}

impl Extract {
    /// Compiles the expression (size-limited).
    pub fn compile(&self) -> Result<regex::bytes::Regex, String> {
        regex::bytes::RegexBuilder::new(&self.regex)
            .size_limit(EXTRACT_REGEX_SIZE_LIMIT)
            .build()
            .map_err(|e| e.to_string())
    }

    /// The extracted value in `data`, if the expression matches.
    pub fn apply(&self, re: &regex::bytes::Regex, data: &[u8]) -> Option<(usize, Vec<u8>)> {
        let caps = re.captures(data)?;
        let m = if re.captures_len() > 1 {
            caps.get(1)?
        } else {
            caps.get(0)?
        };
        Some((m.start(), m.as_bytes().to_vec()))
    }
}

/// How a `close` step ends the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloseMode {
    Fin,
    Rst,
}

/// A `close` step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseSpec {
    pub mode: CloseMode,
    pub linger_ms: u64,
}

/// One step of a probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// `send`: template with placeholders.
    Send(SendTemplate),
    /// `send_hex` / `send_b64`: raw bytes.
    SendBytes(Vec<u8>),
    Recv(RecvSpec),
    SleepMs(u64),
    StartTls {
        sni: Option<String>,
    },
    Close(CloseSpec),
    /// `shutdown` (format 2): half-close the sending side; later `recv` steps read the answer
    /// the server gives after the client's FIN.
    Shutdown,
}

impl Step {
    /// Short name of the step kind as written in the corpus.
    pub fn kind(&self) -> &'static str {
        match self {
            Step::Send(_) => "send",
            Step::SendBytes(_) => "send_bytes",
            Step::Recv(_) => "recv",
            Step::SleepMs(_) => "sleep_ms",
            Step::StartTls { .. } => "starttls",
            Step::Close(_) => "close",
            Step::Shutdown => "shutdown",
        }
    }
}

/// A probe with defaults applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub id: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub transport: TransportKind,
    pub service: String,
    pub steps: Vec<Step>,
    /// File the probe came from.
    pub file: PathBuf,
    /// The probe needs a freshly started server (format 2, `fresh_server: true`): the capture
    /// restarts the reference before each run (target `product.deployment.restart`) or skips it.
    pub fresh_server: bool,
}

/// Request headers no server decides a status, a body or the connection on: two requests that
/// differ only by them are the same request.
const UNDECIDING_HEADERS: [&str; 6] = [
    "accept",
    "accept-language",
    "cookie",
    "referer",
    "user-agent",
    "x-forwarded-for",
];

/// What a probe asks of a server: what it sends, without the differences no server reads.
/// Header names and the order of headers, the casing of `Host`, `Connection` and `Expect`,
/// the default port of `Host` and the headers of [`UNDECIDING_HEADERS`] are left out; `hosts`
/// are the host names of the targets, written out or as `{{target.host}}`. A held-out probe
/// whose essence a compiled probe has measures what the compiler remembers.
pub fn essence(probe: &Probe, hosts: &[String]) -> Vec<Vec<u8>> {
    use crate::placeholder::TemplatePart;
    probe
        .steps
        .iter()
        .filter_map(|s| match s {
            Step::Send(t) => {
                let mut bytes = Vec::new();
                for part in &t.parts {
                    match part {
                        TemplatePart::Lit(b) => bytes.extend_from_slice(b),
                        TemplatePart::Ph { expr, .. } => {
                            // A name ties occurrences together and changes nothing sent.
                            let expr = expr.split('#').next().unwrap_or(expr);
                            bytes.extend_from_slice(format!("{{{{{expr}}}}}").as_bytes());
                        }
                    }
                }
                Some(essence_of(&bytes, hosts))
            }
            Step::SendBytes(b) => Some(essence_of(b, hosts)),
            Step::StartTls { .. } => Some(b"starttls".to_vec()),
            Step::Shutdown => Some(b"shutdown".to_vec()),
            Step::Recv(_) | Step::SleepMs(_) | Step::Close(_) => None,
        })
        .collect()
}

/// [`essence`] of the bytes of one send: of an HTTP/1 request head and its body, else as they
/// are.
fn essence_of(bytes: &[u8], hosts: &[String]) -> Vec<u8> {
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return bytes.to_vec();
    };
    let (Some(head), Some(body)) = (bytes.get(..end), bytes.get(end + 4..)) else {
        return bytes.to_vec();
    };
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let Some(first) = lines.next().filter(|l| {
        l.rsplit(|&b| b == b' ')
            .next()
            .is_some_and(|v| v.starts_with(b"HTTP/"))
    }) else {
        return bytes.to_vec();
    };
    let mut headers: Vec<Vec<u8>> = lines
        .filter_map(|line| {
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return Some(line.to_vec());
            };
            let name = line.get(..colon)?.to_ascii_lowercase();
            if UNDECIDING_HEADERS.iter().any(|u| u.as_bytes() == name) {
                return None;
            }
            let mut value = line.get(colon + 1..)?.trim_ascii().to_vec();
            match name.as_slice() {
                b"connection" | b"expect" => value.make_ascii_lowercase(),
                b"host" => {
                    value.make_ascii_lowercase();
                    for port in [&b":80"[..], b":443"] {
                        if let Some(v) = value.strip_suffix(port) {
                            value = v.to_vec();
                        }
                    }
                    if value == b"{{target.host}}"
                        || hosts
                            .iter()
                            .any(|h| h.as_bytes().eq_ignore_ascii_case(&value))
                    {
                        value = b"{host}".to_vec();
                    }
                }
                _ => {}
            }
            Some([name, value].join(&b':'))
        })
        .collect();
    headers.sort();
    let mut out = first.to_vec();
    for h in headers {
        out.push(b'\n');
        out.extend(h);
    }
    out.extend_from_slice(b"\n\n");
    out.extend_from_slice(body);
    out
}

impl Probe {
    /// Route class for timing and class rules: the first `class:<x>` tag, else the probe id.
    pub fn route_class(&self) -> String {
        self.tags
            .iter()
            .find_map(|t| t.strip_prefix("class:"))
            .map(str::to_owned)
            .unwrap_or_else(|| self.id.clone())
    }

    /// Indices of the `recv` steps.
    pub fn recv_steps(&self) -> Vec<usize> {
        self.steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, Step::Recv(_)))
            .map(|(i, _)| i)
            .collect()
    }
}

/// One corpus file of a set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusFile {
    pub path: String,
    pub sha256: String,
}

/// A loaded probe set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSet {
    pub set: String,
    pub version: u32,
    /// Corpus format of the set's files (1 or 2).
    pub format: u32,
    pub description: Option<String>,
    /// The set is held out from the compiler: only the gate replays it (`held_out: true`).
    pub held_out: bool,
    pub probes: Vec<Probe>,
    pub files: Vec<CorpusFile>,
    /// SHA-256 over the file names and bytes of the set, in load order.
    pub sha256: String,
}

impl ProbeSet {
    /// `<set>@<version>`.
    pub fn label(&self) -> String {
        format!("{}@{}", self.set, self.version)
    }

    /// Finds a probe by id.
    pub fn probe(&self, id: &str) -> Option<&Probe> {
        self.probes.iter().find(|p| p.id == id)
    }
}

/// Severity of a lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

/// A lint finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub file: String,
    pub probe: Option<String>,
    pub step: Option<usize>,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        write!(f, "{sev}: {}", self.file)?;
        if let Some(p) = &self.probe {
            write!(f, " probe {p}")?;
        }
        if let Some(s) = self.step {
            write!(f, " step {s}")?;
        }
        write!(f, ": {}", self.message)
    }
}

struct Diags<'a> {
    file: &'a str,
    out: &'a mut Vec<Diagnostic>,
}

impl Diags<'_> {
    fn push(&mut self, sev: Severity, probe: Option<&str>, step: Option<usize>, msg: String) {
        self.out.push(Diagnostic {
            severity: sev,
            file: self.file.to_owned(),
            probe: probe.map(str::to_owned),
            step,
            message: msg,
        });
    }
    fn err(&mut self, probe: Option<&str>, step: Option<usize>, msg: impl Into<String>) {
        self.push(Severity::Error, probe, step, msg.into());
    }
    fn warn(&mut self, probe: Option<&str>, step: Option<usize>, msg: impl Into<String>) {
        self.push(Severity::Warning, probe, step, msg.into());
    }
}

/// Result of parsing one file.
/// Highest corpus format this loader reads.
pub const MAX_FORMAT: u32 = 2;

struct ParsedFile {
    set: String,
    version: u32,
    format: u32,
    held_out: bool,
    description: Option<String>,
    probes: Vec<Probe>,
}

fn str_field(map: &serde_yaml_ng::Mapping, key: &str) -> Option<Value> {
    map.get(Value::String(key.to_owned())).cloned()
}

fn parse_transport(v: &Value) -> Option<TransportKind> {
    match v.as_str()? {
        "tcp" => Some(TransportKind::Tcp),
        "tls" => Some(TransportKind::Tls),
        "udp" => Some(TransportKind::Udp),
        _ => None,
    }
}

fn parse_file(path: &Path, text: &str, d: &mut Diags<'_>) -> Option<ParsedFile> {
    let root: Value = match serde_yaml_ng::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            d.err(None, None, format!("YAML: {e}"));
            return None;
        }
    };
    let Some(map) = root.as_mapping() else {
        d.err(None, None, "top level must be a mapping");
        return None;
    };
    for (k, _) in map {
        let known = matches!(
            k.as_str(),
            Some("set" | "version" | "format" | "description" | "held_out" | "defaults" | "probes")
        );
        if !known {
            d.warn(None, None, format!("unknown top-level key {k:?} (ignored)"));
        }
    }
    let set = match str_field(map, "set").as_ref().and_then(Value::as_str) {
        Some(s) => s.to_owned(),
        None => {
            d.err(None, None, "`set` is required and must be a string");
            return None;
        }
    };
    if !is_kebab(&set) {
        d.err(None, None, format!("set name {set:?} is not kebab-case"));
    }
    if let Some(dir) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        && dir != set
        && dir != "corpus"
    {
        d.warn(
            None,
            None,
            format!("set {set:?} does not match its directory name {dir:?}"),
        );
    }
    let version = match str_field(map, "version").as_ref().and_then(Value::as_u64) {
        Some(v) if v >= 1 && v <= u64::from(u32::MAX) => u32::try_from(v).unwrap_or(1),
        _ => {
            d.err(
                None,
                None,
                "`version` is required and must be an integer >= 1",
            );
            1
        }
    };
    let format = match str_field(map, "format") {
        None => 1,
        Some(v) => match v.as_u64() {
            Some(f) if (1..=u64::from(MAX_FORMAT)).contains(&f) => u32::try_from(f).unwrap_or(1),
            _ => {
                d.err(
                    None,
                    None,
                    format!("`format` must be an integer 1..={MAX_FORMAT}"),
                );
                1
            }
        },
    };
    let description = str_field(map, "description")
        .as_ref()
        .and_then(Value::as_str)
        .map(str::to_owned);
    let held_out = match str_field(map, "held_out") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => {
            // A set that meant to be held out must never reach the compiler by mistake.
            d.err(None, None, "`held_out` must be true or false");
            true
        }
    };
    let mut def_transport = TransportKind::Tcp;
    let mut def_service: Option<String> = None;
    if let Some(defs) = str_field(map, "defaults") {
        match defs.as_mapping() {
            Some(dm) => {
                for (k, v) in dm {
                    match k.as_str() {
                        Some("transport") => match parse_transport(v) {
                            Some(t) => def_transport = t,
                            None => d.err(None, None, "defaults.transport must be tcp, tls or udp"),
                        },
                        Some("service") => match v.as_str() {
                            Some(s) => def_service = Some(s.to_owned()),
                            None => d.err(None, None, "defaults.service must be a string"),
                        },
                        _ => d.warn(None, None, format!("unknown key defaults.{k:?} (ignored)")),
                    }
                }
            }
            None if defs.is_null() => {}
            None => d.err(None, None, "`defaults` must be a mapping"),
        }
    }
    let probes_v = match str_field(map, "probes") {
        Some(Value::Sequence(s)) => s,
        _ => {
            d.err(None, None, "`probes` is required and must be a list");
            return None;
        }
    };
    if probes_v.is_empty() {
        d.err(None, None, "`probes` is empty");
    }
    if probes_v.len() > MAX_PROBES {
        d.err(None, None, format!("more than {MAX_PROBES} probes"));
        return None;
    }
    let mut probes = Vec::new();
    for (pi, pv) in probes_v.iter().enumerate() {
        if let Some(p) = parse_probe(
            path,
            pi,
            pv,
            def_transport,
            def_service.as_deref(),
            format,
            d,
        ) {
            probes.push(p);
        }
    }
    Some(ParsedFile {
        set,
        version,
        format,
        description,
        held_out,
        probes,
    })
}

fn parse_probe(
    path: &Path,
    index: usize,
    v: &Value,
    def_transport: TransportKind,
    def_service: Option<&str>,
    format: u32,
    d: &mut Diags<'_>,
) -> Option<Probe> {
    let Some(m) = v.as_mapping() else {
        d.err(None, None, format!("probes[{index}] must be a mapping"));
        return None;
    };
    let id = match str_field(m, "id").as_ref().and_then(Value::as_str) {
        Some(s) => s.to_owned(),
        None => {
            d.err(None, None, format!("probes[{index}] has no string `id`"));
            return None;
        }
    };
    let pid = Some(id.as_str());
    if !is_kebab(&id) {
        d.err(pid, None, "id is not kebab-case");
    }
    for (k, _) in m {
        let known = matches!(
            k.as_str(),
            Some(
                "id" | "description" | "tags" | "transport" | "service" | "steps" | "fresh_server"
            )
        );
        if !known {
            d.warn(pid, None, format!("unknown key {k:?} (ignored)"));
        }
    }
    let description = str_field(m, "description")
        .as_ref()
        .and_then(Value::as_str)
        .map(str::to_owned);
    let fresh_server = match str_field(m, "fresh_server") {
        None => false,
        Some(Value::Bool(b)) => {
            if format < 2 {
                d.err(pid, None, "fresh_server requires `format: 2`");
            }
            b
        }
        Some(_) => {
            d.err(pid, None, "fresh_server must be a boolean");
            false
        }
    };
    let mut tags = Vec::new();
    match str_field(m, "tags") {
        None | Some(Value::Null) => {}
        Some(Value::Sequence(seq)) => {
            for t in seq {
                match t.as_str() {
                    Some(s) if !s.is_empty() && !s.contains(char::is_whitespace) => {
                        tags.push(s.to_owned());
                    }
                    _ => d.err(pid, None, format!("tag {t:?} must be a non-empty word")),
                }
            }
        }
        Some(_) => d.err(pid, None, "`tags` must be a list"),
    }
    let class_tags = tags.iter().filter(|t| t.starts_with("class:")).count();
    if class_tags > 1 {
        d.warn(pid, None, "more than one class: tag; the first one is used");
    }
    let transport = match str_field(m, "transport") {
        None => def_transport,
        Some(t) => match parse_transport(&t) {
            Some(t) => t,
            None => {
                d.err(pid, None, "transport must be tcp, tls or udp");
                def_transport
            }
        },
    };
    let service = match str_field(m, "service") {
        Some(Value::String(s)) => Some(s),
        Some(_) => {
            d.err(pid, None, "service must be a string");
            None
        }
        None => def_service.map(str::to_owned),
    };
    let Some(service) = service else {
        d.err(
            pid,
            None,
            "no service: set defaults.service or the probe's service",
        );
        return None;
    };
    let steps_v = match str_field(m, "steps") {
        Some(Value::Sequence(s)) => s,
        _ => {
            d.err(pid, None, "`steps` is required and must be a list");
            return None;
        }
    };
    if steps_v.is_empty() {
        d.err(pid, None, "`steps` is empty");
    }
    if steps_v.len() > MAX_STEPS {
        d.err(pid, None, format!("more than {MAX_STEPS} steps"));
        return None;
    }
    let mut steps = Vec::new();
    let mut ok = true;
    for (si, sv) in steps_v.iter().enumerate() {
        match parse_step(sv, transport, format, pid, si, d) {
            Some(s) => steps.push(s),
            None => ok = false,
        }
    }
    if ok {
        check_steps(&steps, transport, pid, d);
        check_v2(&steps, format, pid, d);
    }
    let named_conflicts = conflicting_names(&steps);
    for n in named_conflicts {
        d.err(
            pid,
            None,
            format!("#{n} is used with different kinds or lengths in this probe"),
        );
    }
    ok.then(|| Probe {
        id,
        description,
        tags,
        transport,
        service,
        steps,
        file: path.to_path_buf(),
        fresh_server,
    })
}

/// Send steps whose bytes are needed when step `i` is sent: `i` itself and, for every
/// computed length in it, the later send steps up to the end of its region (transitively).
pub fn expansion_group(steps: &[Step], i: usize) -> Vec<usize> {
    let mut group = vec![i];
    let mut k = 0;
    while let Some(&si) = group.get(k) {
        k += 1;
        let Some(Step::Send(t)) = steps.get(si) else {
            continue;
        };
        for ph in t.placeholders() {
            let crate::placeholder::Placeholder::Len { region, .. } = ph else {
                continue;
            };
            let end = steps.iter().enumerate().position(|(_, s)| {
                matches!(s, Step::Send(t) if t.placeholders().any(|p| matches!(p, crate::placeholder::Placeholder::End(r) if r == region)))
            });
            if let Some(e) = end {
                for j in (si + 1)..=e {
                    if matches!(steps.get(j), Some(Step::Send(_))) && !group.contains(&j) {
                        group.push(j);
                    }
                }
            }
        }
    }
    group.sort_unstable();
    group
}

/// Format-2 checks: every format-2 feature needs `format: 2`; variables are extracted before
/// use (before the first step of the group that sends them); regions begin before they end,
/// once each, and are referenced only by lengths of this probe; decimal and hex lengths lie
/// outside every region; nothing is sent after `shutdown`.
fn check_v2(steps: &[Step], format: u32, pid: Option<&str>, d: &mut Diags<'_>) {
    use crate::placeholder::Placeholder;
    let mut extracted_at: BTreeMap<String, usize> = BTreeMap::new();
    for (i, s) in steps.iter().enumerate() {
        match s {
            Step::Recv(r) if !r.extract.is_empty() => {
                if format < 2 {
                    d.err(pid, Some(i), "recv.extract requires `format: 2`");
                }
                for x in &r.extract {
                    extracted_at.entry(x.var.clone()).or_insert(i);
                }
            }
            Step::Shutdown if format < 2 => d.err(pid, Some(i), "shutdown requires `format: 2`"),
            Step::Send(t) if t.min_format() > format => {
                d.err(pid, Some(i), "placeholder requires `format: 2`");
            }
            _ => {}
        }
    }
    // Regions.
    let mut begun: BTreeMap<String, usize> = BTreeMap::new();
    let mut ended: BTreeMap<String, usize> = BTreeMap::new();
    let mut open: Vec<String> = Vec::new();
    let mut lens: Vec<(usize, String)> = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let Step::Send(t) = s else { continue };
        for ph in t.placeholders() {
            match ph {
                Placeholder::Begin(r) => {
                    if begun.insert(r.clone(), i).is_some() {
                        d.err(pid, Some(i), format!("region {r} begins twice"));
                    }
                    open.push(r.clone());
                }
                Placeholder::End(r) => {
                    if !begun.contains_key(r) {
                        d.err(pid, Some(i), format!("region {r} ends before it begins"));
                    }
                    if ended.insert(r.clone(), i).is_some() {
                        d.err(pid, Some(i), format!("region {r} ends twice"));
                    }
                    open.retain(|o| o != r);
                }
                Placeholder::Len { region, enc } => {
                    if enc.width().is_none() && !open.is_empty() {
                        d.err(
                            pid,
                            Some(i),
                            format!(
                                "a decimal or hex length lies inside region {}: only fixed-width lengths may",
                                open.join(", ")
                            ),
                        );
                    }
                    lens.push((i, region.clone()));
                }
                Placeholder::Var(v) => match extracted_at.get(v) {
                    Some(&at) if at < i => {}
                    _ => d.err(
                        pid,
                        Some(i),
                        format!("variable {v} is not extracted by an earlier recv step"),
                    ),
                },
                _ => {}
            }
        }
    }
    for r in &open {
        d.err(pid, None, format!("region {r} is never ended"));
    }
    for (i, r) in &lens {
        if !begun.contains_key(r) || !ended.contains_key(r) {
            d.err(pid, Some(*i), format!("length of unknown region {r}"));
        }
    }
    // A step sent early (to close a region) may only use variables known at that time.
    for (i, s) in steps.iter().enumerate() {
        if !matches!(s, Step::Send(_)) {
            continue;
        }
        for j in expansion_group(steps, i) {
            if j == i {
                continue;
            }
            let Some(Step::Send(t)) = steps.get(j) else {
                continue;
            };
            for ph in t.placeholders() {
                if let Placeholder::Var(v) = ph
                    && extracted_at.get(v).is_none_or(|&at| at >= i)
                {
                    d.err(
                        pid,
                        Some(j),
                        format!(
                            "variable {v} is needed when step {i} computes a length, before it is extracted"
                        ),
                    );
                }
            }
        }
    }
}

fn conflicting_names(steps: &[Step]) -> Vec<String> {
    let mut seen: BTreeMap<String, (crate::placeholder::RandKind, usize)> = BTreeMap::new();
    let mut bad = Vec::new();
    for s in steps {
        if let Step::Send(t) = s {
            for (n, k, l) in t.named() {
                match seen.get(&n) {
                    Some(prev) if *prev != (k, l) => bad.push(n),
                    Some(_) => {}
                    None => {
                        seen.insert(n, (k, l));
                    }
                }
            }
        }
    }
    bad.sort();
    bad.dedup();
    bad
}

fn check_steps(steps: &[Step], transport: TransportKind, pid: Option<&str>, d: &mut Diags<'_>) {
    if !steps.iter().any(|s| matches!(s, Step::Recv(_))) {
        d.warn(pid, None, "no recv step: the response will not be analysed");
    }
    let mut closed = false;
    let mut half = false;
    let mut tls = transport == TransportKind::Tls;
    for (i, s) in steps.iter().enumerate() {
        if closed {
            d.err(pid, Some(i), "step after close");
        }
        if half
            && matches!(
                s,
                Step::Send(_) | Step::SendBytes(_) | Step::StartTls { .. }
            )
        {
            d.err(pid, Some(i), "nothing can be sent after shutdown");
        }
        match s {
            Step::Shutdown => {
                if transport == TransportKind::Udp {
                    d.err(pid, Some(i), "shutdown is not possible over udp");
                }
                if half {
                    d.err(pid, Some(i), "shutdown twice");
                }
                half = true;
            }
            Step::StartTls { .. } => {
                if transport == TransportKind::Udp {
                    d.err(pid, Some(i), "starttls is not possible over udp");
                }
                if tls {
                    d.err(pid, Some(i), "connection is already TLS");
                }
                tls = true;
            }
            Step::Close(c) => {
                if c.mode == CloseMode::Rst && transport == TransportKind::Udp {
                    d.err(pid, Some(i), "close mode rst is not possible over udp");
                }
                closed = true;
            }
            Step::Send(t) => {
                let lit: usize = t
                    .parts
                    .iter()
                    .map(|p| match p {
                        TemplatePart::Lit(b) => b.len(),
                        TemplatePart::Ph { .. } => 0,
                    })
                    .sum();
                if lit > MAX_SEND_BYTES {
                    d.err(pid, Some(i), "send payload too large");
                }
            }
            Step::SendBytes(b) if b.len() > MAX_SEND_BYTES => {
                d.err(pid, Some(i), "send payload too large");
            }
            _ => {}
        }
    }
}

fn parse_step(
    v: &Value,
    transport: TransportKind,
    format: u32,
    pid: Option<&str>,
    si: usize,
    d: &mut Diags<'_>,
) -> Option<Step> {
    let Some(m) = v.as_mapping() else {
        d.err(pid, Some(si), "a step must be a mapping with one key");
        return None;
    };
    if m.len() != 1 {
        d.err(pid, Some(si), "a step must have exactly one key");
        return None;
    }
    let (k, val) = m.iter().next()?;
    let Some(key) = k.as_str() else {
        d.err(pid, Some(si), "step key must be a string");
        return None;
    };
    match key {
        "send" => {
            let Some(s) = val.as_str() else {
                d.err(pid, Some(si), "send must be a string");
                return None;
            };
            if let Some(c) = s.chars().find(|c| ('\u{80}'..='\u{ff}').contains(c)) {
                d.warn(
                    pid,
                    Some(si),
                    format!(
                        "send contains U+{:04X}, sent as 2 UTF-8 bytes; for the byte 0x{:02X} use single quotes with \\x{:02x} or send_hex",
                        u32::from(c),
                        u32::from(c),
                        u32::from(c)
                    ),
                );
            }
            match SendTemplate::parse(s) {
                Ok(t) => Some(Step::Send(t)),
                Err(e) => {
                    d.err(pid, Some(si), format!("send: {e}"));
                    None
                }
            }
        }
        "send_hex" | "send_b64" => {
            let Some(s) = val.as_str() else {
                d.err(pid, Some(si), format!("{key} must be a string"));
                return None;
            };
            let r = if key == "send_hex" {
                decode_hex_loose(s)
            } else {
                decode_b64(s)
            };
            match r {
                Ok(b) => Some(Step::SendBytes(b)),
                Err(e) => {
                    d.err(pid, Some(si), format!("{key}: {e}"));
                    None
                }
            }
        }
        "recv" => parse_recv(val, transport, format, pid, si, d).map(Step::Recv),
        "shutdown" => match val {
            Value::Null => Some(Step::Shutdown),
            Value::Mapping(mm) if mm.is_empty() => Some(Step::Shutdown),
            _ => {
                d.err(pid, Some(si), "shutdown takes no options");
                None
            }
        },
        "sleep_ms" => match val.as_u64() {
            Some(ms) if ms <= MAX_WAIT_MS => Some(Step::SleepMs(ms)),
            _ => {
                d.err(
                    pid,
                    Some(si),
                    format!("sleep_ms must be an integer 0..={MAX_WAIT_MS}"),
                );
                None
            }
        },
        "starttls" => {
            let mut sni = None;
            match val {
                Value::Null => {}
                Value::Mapping(mm) => {
                    for (k, v) in mm {
                        match (k.as_str(), v.as_str()) {
                            (Some("sni"), Some(s)) => sni = Some(s.to_owned()),
                            _ => {
                                d.err(
                                    pid,
                                    Some(si),
                                    format!("starttls: unknown or invalid key {k:?}"),
                                );
                                return None;
                            }
                        }
                    }
                }
                _ => {
                    d.err(pid, Some(si), "starttls must be a mapping");
                    return None;
                }
            }
            Some(Step::StartTls { sni })
        }
        "close" => {
            let mut spec = CloseSpec {
                mode: CloseMode::Fin,
                linger_ms: 1000,
            };
            match val {
                Value::Null => {}
                Value::Mapping(mm) => {
                    for (k, v) in mm {
                        match (k.as_str(), v) {
                            (Some("mode"), Value::String(s)) if s == "fin" => {
                                spec.mode = CloseMode::Fin;
                            }
                            (Some("mode"), Value::String(s)) if s == "rst" => {
                                spec.mode = CloseMode::Rst;
                            }
                            (Some("linger_ms"), v)
                                if v.as_u64().is_some_and(|ms| ms <= MAX_WAIT_MS) =>
                            {
                                spec.linger_ms = v.as_u64().unwrap_or(1000);
                            }
                            _ => {
                                d.err(
                                    pid,
                                    Some(si),
                                    format!("close: unknown or invalid key {k:?}"),
                                );
                                return None;
                            }
                        }
                    }
                }
                _ => {
                    d.err(pid, Some(si), "close must be a mapping");
                    return None;
                }
            }
            Some(Step::Close(spec))
        }
        other => {
            d.err(pid, Some(si), format!("unknown step {other:?}"));
            None
        }
    }
}

fn parse_recv(
    v: &Value,
    transport: TransportKind,
    format: u32,
    pid: Option<&str>,
    si: usize,
    d: &mut Diags<'_>,
) -> Option<RecvSpec> {
    let mut spec = RecvSpec::default();
    let m = match v {
        Value::Null => return Some(spec),
        Value::Mapping(m) => m,
        _ => {
            d.err(pid, Some(si), "recv must be a mapping");
            return None;
        }
    };
    let mut ok = true;
    for (k, val) in m {
        let key = k.as_str().unwrap_or("");
        match key {
            "until" => match val.as_str() {
                Some("close") => spec.until = Until::Close,
                Some("idle") => spec.until = Until::Idle,
                Some("bytes") => spec.until = Until::Bytes,
                Some("delimiter") => spec.until = Until::Delimiter,
                _ => {
                    d.err(
                        pid,
                        Some(si),
                        "recv.until must be close, idle, bytes or delimiter",
                    );
                    ok = false;
                }
            },
            "idle_ms" | "timeout_ms" => match val.as_u64() {
                Some(ms) if ms > 0 && ms <= MAX_WAIT_MS => {
                    if key == "idle_ms" {
                        spec.idle_ms = ms;
                    } else {
                        spec.timeout_ms = ms;
                    }
                }
                _ => {
                    d.err(
                        pid,
                        Some(si),
                        format!("recv.{key} must be an integer 1..={MAX_WAIT_MS}"),
                    );
                    ok = false;
                }
            },
            "max_bytes" | "bytes" => match val.as_u64().and_then(|n| usize::try_from(n).ok()) {
                Some(n) if n > 0 && n <= MAX_RECV_BYTES => {
                    if key == "max_bytes" {
                        spec.max_bytes = n;
                    } else {
                        spec.bytes = Some(n);
                    }
                }
                _ => {
                    d.err(
                        pid,
                        Some(si),
                        format!("recv.{key} must be an integer 1..={MAX_RECV_BYTES}"),
                    );
                    ok = false;
                }
            },
            "delimiter" => match val.as_str().map(decode_escapes) {
                Some(Ok(b)) if !b.is_empty() => spec.delimiter = Some(b),
                Some(Err(e)) => {
                    d.err(pid, Some(si), format!("recv.delimiter: {e}"));
                    ok = false;
                }
                _ => {
                    d.err(pid, Some(si), "recv.delimiter must be a non-empty string");
                    ok = false;
                }
            },
            "extract" => {
                let _ = format;
                match val.as_mapping() {
                    Some(xm) => {
                        for (xk, xv) in xm {
                            let (Some(var), Some(re)) = (xk.as_str(), xv.as_str()) else {
                                d.err(
                                    pid,
                                    Some(si),
                                    "recv.extract maps variable names to regular expressions",
                                );
                                ok = false;
                                continue;
                            };
                            let name_ok = !var.is_empty()
                                && var
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                            let x = Extract {
                                var: var.to_owned(),
                                regex: re.to_owned(),
                            };
                            if !name_ok {
                                d.err(pid, Some(si), format!("bad variable name {var:?}"));
                                ok = false;
                            } else if re.len() > MAX_EXTRACT_REGEX {
                                d.err(
                                    pid,
                                    Some(si),
                                    format!("extract {var}: expression longer than {MAX_EXTRACT_REGEX} bytes"),
                                );
                                ok = false;
                            } else if let Err(e) = x.compile() {
                                d.err(pid, Some(si), format!("extract {var}: {e}"));
                                ok = false;
                            } else {
                                spec.extract.push(x);
                            }
                        }
                    }
                    None => {
                        d.err(pid, Some(si), "recv.extract must be a mapping");
                        ok = false;
                    }
                }
            }
            _ => {
                d.err(pid, Some(si), format!("recv: unknown key {k:?}"));
                ok = false;
            }
        }
    }
    if !ok {
        return None;
    }
    match spec.until {
        Until::Bytes if spec.bytes.is_none() => {
            d.err(pid, Some(si), "until: bytes requires `bytes`");
            return None;
        }
        Until::Delimiter if spec.delimiter.is_none() => {
            d.err(pid, Some(si), "until: delimiter requires `delimiter`");
            return None;
        }
        _ => {}
    }
    if spec.bytes.is_some() && spec.until != Until::Bytes {
        d.warn(pid, Some(si), "`bytes` is ignored unless until: bytes");
    }
    if spec.delimiter.is_some() && spec.until != Until::Delimiter {
        d.warn(
            pid,
            Some(si),
            "`delimiter` is ignored unless until: delimiter",
        );
    }
    if spec.until == Until::Idle && spec.idle_ms > spec.timeout_ms {
        d.warn(pid, Some(si), "idle_ms is larger than timeout_ms");
    }
    if spec.until == Until::Close && transport == TransportKind::Udp {
        d.warn(pid, Some(si), "until: close over udp behaves as idle");
    }
    if let Some(n) = spec.bytes
        && n > spec.max_bytes
    {
        d.warn(pid, Some(si), "`bytes` is larger than max_bytes");
    }
    Some(spec)
}

fn yaml_files(dir: &Path) -> Result<Vec<PathBuf>, LabError> {
    let mut files = Vec::new();
    let rd = std::fs::read_dir(dir).map_err(|e| LabError::io(dir, e))?;
    for entry in rd {
        let entry = entry.map_err(|e| LabError::io(dir, e))?;
        let p = entry.path();
        let ext = p.extension().and_then(|e| e.to_str());
        if p.is_file() && matches!(ext, Some("yaml" | "yml")) {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

fn read_capped(path: &Path) -> Result<Vec<u8>, LabError> {
    let meta = std::fs::metadata(path).map_err(|e| LabError::io(path, e))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(LabError::Invalid(format!(
            "{}: larger than {MAX_FILE_BYTES} bytes",
            path.display()
        )));
    }
    std::fs::read(path).map_err(|e| LabError::io(path, e))
}

/// Loads a set from a directory (all `*.yaml`/`*.yml` files) or a single file, returning the
/// set (when it could be built) and every diagnostic.
pub fn load_set_with_diagnostics(path: &Path) -> (Option<ProbeSet>, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let files = if path.is_dir() {
        match yaml_files(path) {
            Ok(f) => f,
            Err(e) => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    file: path.display().to_string(),
                    probe: None,
                    step: None,
                    message: e.to_string(),
                });
                return (None, diags);
            }
        }
    } else {
        vec![path.to_path_buf()]
    };
    if files.is_empty() {
        diags.push(Diagnostic {
            severity: Severity::Error,
            file: path.display().to_string(),
            probe: None,
            step: None,
            message: "no .yaml file".into(),
        });
        return (None, diags);
    }
    let mut hash_input = Vec::new();
    let mut set_name: Option<String> = None;
    let mut version: Option<u32> = None;
    let mut format: Option<u32> = None;
    let mut held_out: Option<bool> = None;
    let mut description = None;
    let mut probes: Vec<Probe> = Vec::new();
    let mut seen = HashSet::new();
    let mut cfiles = Vec::new();
    for f in &files {
        let fname = f.display().to_string();
        let bytes = match read_capped(f) {
            Ok(b) => b,
            Err(e) => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    file: fname,
                    probe: None,
                    step: None,
                    message: e.to_string(),
                });
                continue;
            }
        };
        let base = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
        hash_input.extend_from_slice(base.as_bytes());
        hash_input.push(0);
        hash_input.extend_from_slice(&bytes);
        hash_input.push(0);
        cfiles.push(CorpusFile {
            path: fname.clone(),
            sha256: sha256_hex(&bytes),
        });
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    file: fname,
                    probe: None,
                    step: None,
                    message: "not valid UTF-8".into(),
                });
                continue;
            }
        };
        let mut d = Diags {
            file: &fname,
            out: &mut diags,
        };
        let Some(pf) = parse_file(f, &text, &mut d) else {
            continue;
        };
        match &set_name {
            None => set_name = Some(pf.set.clone()),
            Some(s) if *s != pf.set => {
                d.err(
                    None,
                    None,
                    format!("declares set {:?}, expected {s:?}", pf.set),
                );
                continue;
            }
            Some(_) => {}
        }
        match version {
            None => version = Some(pf.version),
            Some(v) if v != pf.version => {
                d.err(
                    None,
                    None,
                    format!("version {} differs from {v}", pf.version),
                );
            }
            Some(_) => {}
        }
        match format {
            None => format = Some(pf.format),
            Some(f) if f != pf.format => {
                d.err(
                    None,
                    None,
                    format!(
                        "format {} differs from {f} in another file of the set",
                        pf.format
                    ),
                );
            }
            Some(_) => {}
        }
        match held_out {
            None => held_out = Some(pf.held_out),
            Some(h) if h != pf.held_out => {
                d.err(
                    None,
                    None,
                    "`held_out` differs from another file of the set",
                );
            }
            Some(_) => {}
        }
        if description.is_none() {
            description = pf.description;
        }
        for p in pf.probes {
            if !seen.insert(p.id.clone()) {
                d.err(Some(&p.id), None, "duplicate probe id in the set");
                continue;
            }
            probes.push(p);
        }
    }
    let has_error = diags.iter().any(|d| d.severity == Severity::Error);
    let set = match (set_name, has_error) {
        (Some(set), false) => Some(ProbeSet {
            set,
            version: version.unwrap_or(1),
            format: format.unwrap_or(1),
            description,
            held_out: held_out.unwrap_or(false),
            probes,
            files: cfiles,
            sha256: sha256_hex(&hash_input),
        }),
        _ => None,
    };
    (set, diags)
}

/// Loads a set; any error diagnostic is fatal.
pub fn load_set(path: &Path) -> Result<ProbeSet, LabError> {
    let (set, diags) = load_set_with_diagnostics(path);
    match set {
        Some(s) => Ok(s),
        None => Err(LabError::Corpus(
            diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )),
    }
}

/// Lints every set reachable from `paths`. A path may be a corpus root (its subdirectories are
/// sets), a set directory, or a single file.
pub fn lint_paths(paths: &[PathBuf]) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for p in paths {
        let targets: Vec<PathBuf> =
            if p.is_dir() && yaml_files(p).map(|f| f.is_empty()).unwrap_or(true) {
                match std::fs::read_dir(p) {
                    Ok(rd) => {
                        let mut v: Vec<PathBuf> = rd
                            .filter_map(Result::ok)
                            .map(|e| e.path())
                            .filter(|q| q.is_dir())
                            .collect();
                        v.sort();
                        v
                    }
                    Err(e) => {
                        out.push(Diagnostic {
                            severity: Severity::Error,
                            file: p.display().to_string(),
                            probe: None,
                            step: None,
                            message: e.to_string(),
                        });
                        continue;
                    }
                }
            } else {
                vec![p.clone()]
            };
        for t in targets {
            let (_, d) = load_set_with_diagnostics(&t);
            out.extend(d);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
set: http-core
version: 3
description: core
defaults: { transport: tcp, service: http }
probes:
  - id: get-root
    tags: [baseline, "class:root"]
    steps:
      - send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"
      - recv: { until: idle, idle_ms: 1500, max_bytes: 1048576, timeout_ms: 10000 }
      - sleep_ms: 200
      - close: { mode: fin }
  - id: bin
    service: https
    transport: tls
    steps:
      - send_hex: "16 03 01"
      - send_b64: "aGk="
      - recv: { until: bytes, bytes: 5 }
      - recv: { until: delimiter, delimiter: '\r\n\r\n' }
      - recv: {}
      - close: { mode: rst, linger_ms: 10 }
"#;

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn loads_good_set() {
        let tmp = tempfile::tempdir().unwrap();
        let setdir = tmp.path().join("http-core");
        std::fs::create_dir(&setdir).unwrap();
        write(&setdir, "a.yaml", GOOD);
        let (set, diags) = load_set_with_diagnostics(&setdir);
        assert!(diags.is_empty(), "{diags:?}");
        let set = set.unwrap();
        assert_eq!(set.label(), "http-core@3");
        assert_eq!(set.probes.len(), 2);
        let p = &set.probes[0];
        assert_eq!(p.service, "http");
        assert_eq!(p.route_class(), "root");
        assert_eq!(p.recv_steps(), vec![1]);
        let b = &set.probes[1];
        assert_eq!(b.transport, TransportKind::Tls);
        assert_eq!(b.steps[0], Step::SendBytes(vec![0x16, 3, 1]));
        assert_eq!(b.steps[1], Step::SendBytes(b"hi".to_vec()));
        assert!(
            matches!(&b.steps[3], Step::Recv(r) if r.delimiter.as_deref() == Some(&b"\r\n\r\n"[..]))
        );
        assert!(
            matches!(&b.steps[5], Step::Close(c) if c.mode == CloseMode::Rst && c.linger_ms == 10)
        );
        assert_eq!(b.route_class(), "bin");
    }

    #[test]
    fn merges_files_and_detects_duplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let setdir = tmp.path().join("http-core");
        std::fs::create_dir(&setdir).unwrap();
        write(&setdir, "a.yaml", GOOD);
        write(
            &setdir,
            "b.yaml",
            "set: http-core\nversion: 3\ndefaults: {service: http}\nprobes:\n  - id: other\n    steps: [ {send: \"x\"}, {recv: {}} ]\n  - id: get-root\n    steps: [ {send: \"x\"} ]\n",
        );
        let (set, diags) = load_set_with_diagnostics(&setdir);
        assert!(set.is_none());
        assert!(diags.iter().any(|d| d.message.contains("duplicate")));
    }

    #[test]
    fn reports_errors_and_warnings() {
        let tmp = tempfile::tempdir().unwrap();
        let setdir = tmp.path().join("x");
        std::fs::create_dir(&setdir).unwrap();
        write(
            &setdir,
            "bad.yaml",
            r#"
set: x
version: 1
extra: 1
probes:
  - id: Bad_Id
    service: http
    whatever: 2
    steps:
      - send: "\xe9 {{rand.alnum:0}}"
      - recv: { until: bytes }
      - nonsense: 1
  - id: no-service
    steps: [ {send: "a"} ]
  - id: udp-tls
    service: dns
    transport: udp
    steps:
      - starttls: {}
      - close: { mode: rst }
      - send: "late"
"#,
        );
        let diags = lint_paths(std::slice::from_ref(&setdir));
        let text: Vec<String> = diags.iter().map(ToString::to_string).collect();
        let joined = text.join("\n");
        assert!(joined.contains("unknown top-level key"), "{joined}");
        assert!(joined.contains("not kebab-case"), "{joined}");
        assert!(joined.contains("unknown key"), "{joined}");
        assert!(joined.contains("U+00E9"), "{joined}");
        assert!(joined.contains("bad length"), "{joined}");
        assert!(joined.contains("requires `bytes`"), "{joined}");
        assert!(joined.contains("unknown step"), "{joined}");
        assert!(joined.contains("no service"), "{joined}");
        assert!(
            joined.contains("starttls is not possible over udp"),
            "{joined}"
        );
        assert!(joined.contains("step after close"), "{joined}");
        assert!(joined.contains("no recv step"), "{joined}");
        assert!(load_set(&setdir).is_err());
    }

    #[test]
    fn lint_accepts_corpus_root() {
        let tmp = tempfile::tempdir().unwrap();
        let setdir = tmp.path().join("http-core");
        std::fs::create_dir(&setdir).unwrap();
        write(&setdir, "a.yaml", GOOD);
        let diags = lint_paths(&[tmp.path().to_path_buf()]);
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn hash_changes_with_content() {
        let tmp = tempfile::tempdir().unwrap();
        let f = write(tmp.path(), "a.yaml", GOOD);
        let a = load_set(&f).unwrap().sha256;
        write(
            tmp.path(),
            "a.yaml",
            &GOOD.replace("version: 3", "version: 4"),
        );
        let b = load_set(&f).unwrap().sha256;
        assert_ne!(a, b);
    }
}
