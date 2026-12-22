//! Server fingerprints and cross-protocol consistency of a candidate against a reference.
//!
//! **Fingerprints** are measured through `rsh-fingerprint` on the captured bytes, per probe:
//! JA3S over the server's TLS records (the ServerHello: version, cipher suite and extension
//! order as they were on the wire), the X.509 shape of every certificate presented (leaf
//! first), the negotiated TLS session (`version cipher alpn`), hasshServer over the SSH
//! server's opening bytes, the HTTP response header order of every HTTP response and the
//! HTTP/2 server fingerprint (settings, window update, frames) of an HTTP/2 answer, and the
//! JARM hash the capture scanned each TLS service with ([`crate::capture::JARM_FILE`]). When a
//! capture directory holds the packets of its connections ([`PACKETS_FILE`]), the TCP
//! fingerprint of every SYN-ACK whose SYN is there too is compared as well. A probe
//! passes a kind when every value the candidate showed was shown by the reference too; a kind
//! seen on one side only fails.
//!
//! **Consistency** compares relations between what different services of one host say about
//! the host: the `Server` header, the host of `Location` headers, the names of the TLS
//! certificate (subject CN and DNS SANs) and the SSH identification string, per service. Every
//! pair of sources that shares a value on the reference must share one on the candidate (a
//! decoy whose certificate does not name the host its redirects point to, or whose two ports
//! announce different products, fails), and a source with one value on the reference must
//! have one value on the candidate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rsh_fingerprint::tcp::syn_ack_fingerprint;
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use serde::{Deserialize, Serialize};

use crate::capture::model::ProbeRun;
use crate::capture::store::Capture;
use crate::capture::{JARM_FILE, JarmFile};
use crate::error::LabError;
use crate::pcap;
use crate::segment::Protocol;

/// Schema of [`FingerprintReport`].
pub const FINGERPRINTS_SCHEMA: &str = "rsh-lab/fingerprints@1";
/// Schema of [`ConsistencyReport`].
pub const CONSISTENCY_SCHEMA: &str = "rsh-lab/consistency@1";

/// Most bytes of one direction looked at per run.
const MAX_MATERIAL: usize = 1 << 20;

/// A classic pcap of the capture's connections, seen at the server, next to `runs.jsonl`.
/// Optional: the capture rig uses ordinary sockets and does not see packets.
pub const PACKETS_FILE: &str = "packets.pcap";

/// The probe name under which the TCP fingerprints are listed.
const TCP_PROBE: &str = "(tcp)";
/// The probe name under which the JARM hashes are listed.
const JARM_PROBE: &str = "(jarm)";

/// One fingerprint kind of one probe on both sides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintItem {
    pub probe: String,
    /// `ja3s`, `x509_shape[<n>]`, `tls_session`, `hassh_server`, `http_server_headers@<step>`.
    pub kind: String,
    /// Distinct values over the reference runs.
    pub reference: Vec<String>,
    /// Distinct values over the candidate runs.
    pub candidate: Vec<String>,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Fingerprint comparison.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FingerprintReport {
    pub schema: String,
    pub tool: String,
    /// Kind families measured (`ja3s`, `x509_shape`, …), sorted.
    pub kinds: Vec<String>,
    pub checked: usize,
    pub passed: usize,
    pub items: Vec<FingerprintItem>,
    /// Material that could not be parsed: `<probe>: <kind>: <error>` (reference and candidate).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parse_errors: Vec<String>,
}

/// A relation between two sources on the reference and whether the candidate keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relation {
    /// `shared` (the two sources share a value) or `single` (one source has one value).
    pub kind: String,
    pub sources: Vec<String>,
    pub passed: bool,
    pub detail: String,
}

/// Cross-protocol consistency comparison.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsistencyReport {
    pub schema: String,
    pub tool: String,
    /// Sources found on the reference, with their number of distinct values.
    pub sources: BTreeMap<String, usize>,
    pub checked: usize,
    pub passed: usize,
    pub relations: Vec<Relation>,
}

/// Values per `(probe, kind)` over a set of captures.
type Prints = BTreeMap<(String, String), BTreeSet<String>>;

/// Values per source over a set of captures.
type Sources = BTreeMap<String, BTreeSet<String>>;

/// What a set of capture directories shows.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    prints: Prints,
    sources: Sources,
    parse_errors: Vec<String>,
}

fn head_of(bytes: &[u8]) -> &[u8] {
    let end = crate::util::find(bytes, b"\r\n\r\n")
        .map(|i| i.saturating_add(4))
        .unwrap_or(bytes.len());
    bytes.get(..end).unwrap_or(bytes)
}

fn header_values<'a>(head: &'a [u8], name: &str) -> Vec<&'a [u8]> {
    head.split(|&b| b == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&b| b == b':')?;
            let (n, v) = line.split_at(colon);
            n.eq_ignore_ascii_case(name.as_bytes())
                .then(|| v.get(1..).unwrap_or(&[]).trim_ascii())
        })
        .collect()
}

/// Host of an absolute URL (`scheme://host[:port]/…`), lower-cased.
fn url_host(v: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(v).ok()?;
    let rest = s.split_once("://")?.1;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = if let Some(stripped) = auth.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        auth.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl Observed {
    /// Reads capture directories.
    pub fn load(dirs: &[PathBuf]) -> Result<Self, LabError> {
        let registry = Registry::default();
        let mut out = Observed::default();
        for d in dirs {
            let cap = Capture::load(d)?;
            for run in &cap.runs {
                out.add_run(&cap, run, &registry)?;
            }
            out.add_packets(&d.join(PACKETS_FILE))?;
            out.add_jarm(&d.join(JARM_FILE))?;
        }
        Ok(out)
    }

    /// The JARM hash of every service of a capture, when it was scanned.
    fn add_jarm(&mut self, path: &Path) -> Result<(), LabError> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(LabError::io(path, e)),
        };
        let file: JarmFile = serde_json::from_str(&text)
            .map_err(|e| LabError::Capture(format!("{}: {e}", path.display())))?;
        for (service, hash) in file.services {
            self.put(JARM_PROBE, format!("jarm:{service}"), hash);
        }
        Ok(())
    }

    /// Keeps what the probes of `ids` showed, and what is about the server rather than one
    /// probe (TCP, JARM). Cross-service sources are kept: they are not per probe.
    pub fn retain_probes(&mut self, ids: &BTreeSet<String>) {
        self.prints.retain(|(probe, _), _| {
            probe == TCP_PROBE || probe == JARM_PROBE || ids.contains(probe)
        });
    }

    /// The SYN-ACK fingerprints of a packet capture, when there is one.
    fn add_packets(&mut self, path: &Path) -> Result<(), LabError> {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(LabError::io(path, e)),
        };
        for h in pcap::read_handshakes(file, pcap::MAX_PCAP_BYTES)? {
            match syn_ack_fingerprint(&h.syn_ack, Some(&h.syn)) {
                Ok(f) => self.put(TCP_PROBE, f.kind.as_str().to_owned(), f.value),
                Err(e) => self.parse_errors.push(format!("{TCP_PROBE}: {e}")),
            }
        }
        Ok(())
    }

    fn put(&mut self, probe: &str, kind: String, value: String) {
        self.prints
            .entry((probe.to_owned(), kind))
            .or_default()
            .insert(value);
    }

    fn compute(&mut self, probe: &str, registry: &Registry, m: &Material, only: FingerprintKind) {
        for (k, r) in registry.compute_all(m) {
            if k != only {
                continue;
            }
            match r {
                Ok(f) => self.put(probe, k.as_str().to_owned(), f.value),
                Err(e) => self
                    .parse_errors
                    .push(format!("{probe}: {}: {e}", k.as_str())),
            }
        }
    }

    fn add_run(
        &mut self,
        cap: &Capture,
        run: &ProbeRun,
        registry: &Registry,
    ) -> Result<(), LabError> {
        let probe = run.probe.as_str();
        let service = run.target.service.as_str();
        let rx = cap.blob(&run.rx)?;
        let rx = rx.get(..rx.len().min(MAX_MATERIAL)).unwrap_or(&[]);
        // TLS: the server's records as they were on the wire, then what was negotiated.
        if let Some(w) = &run.wire {
            let wire = cap.blob(&w.rx)?;
            let wire = wire.get(..wire.len().min(MAX_MATERIAL)).unwrap_or(&[]);
            let m = Material::TlsServerHello {
                bytes: wire.to_vec(),
                flavor: Default::default(),
                transport: Default::default(),
            };
            self.compute(probe, registry, &m, FingerprintKind::Ja3s);
        }
        for t in &run.tls {
            self.put(
                probe,
                "tls_session".into(),
                format!(
                    "{} {} alpn={}",
                    t.version,
                    t.cipher_suite,
                    t.alpn.as_deref().unwrap_or("-")
                ),
            );
            for (i, c) in t.certs.iter().enumerate() {
                let der = cap.blob(c)?;
                match rsh_fingerprint::x509::parse_certificate(&der) {
                    Ok(pc) => {
                        let f = rsh_fingerprint::x509::x509_shape_fingerprint(&pc);
                        self.put(probe, format!("x509_shape[{i}]"), f.value);
                        if i == 0 {
                            let names = self
                                .sources
                                .entry(format!("{service}.tls.cert-names"))
                                .or_default();
                            for (oid, v) in &pc.values.subject {
                                if oid == "2.5.4.3" {
                                    names.insert(v.to_ascii_lowercase());
                                }
                            }
                            for san in &pc.values.subject_alt_names {
                                if let Some(dns) = san
                                    .strip_prefix("dns:")
                                    .or_else(|| san.strip_prefix("DNS:"))
                                {
                                    names.insert(dns.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                    Err(e) => self
                        .parse_errors
                        .push(format!("{probe}: x509_shape[{i}]: {e}")),
                }
            }
        }
        // HTTP/2: the server's settings, window update and first response.
        if crate::wire::detect(rx) == Some(Protocol::H2) {
            let m = Material::Http2ServerBytes { bytes: rx.to_vec() };
            self.compute(probe, registry, &m, FingerprintKind::Http2Server);
        }
        // SSH: the identification string and the KEXINIT.
        if rx.starts_with(b"SSH-") {
            let m = Material::SshServer { bytes: rx.to_vec() };
            self.compute(probe, registry, &m, FingerprintKind::HasshServer);
            if let Some(line) = rx.split(|&b| b == b'\n').next() {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                self.sources
                    .entry(format!("{service}.ssh.identification"))
                    .or_default()
                    .insert(lossy(line));
            }
        }
        // HTTP: every response of every recv step.
        for s in run.steps.iter().filter(|s| s.kind == "recv") {
            let Some([a, b]) = s.rx else { continue };
            let (a, b) = (
                usize::try_from(a).unwrap_or(usize::MAX),
                usize::try_from(b).unwrap_or(usize::MAX),
            );
            let Some(bytes) = rx.get(a.min(b)..b.min(rx.len())) else {
                continue;
            };
            if !bytes.starts_with(b"HTTP/") {
                continue;
            }
            let head = head_of(bytes);
            let m = Material::HttpResponse {
                bytes: head.to_vec(),
            };
            for (k, r) in registry.compute_all(&m) {
                if k != FingerprintKind::HttpServerHeaders {
                    continue;
                }
                match r {
                    Ok(f) => self.put(probe, format!("{}@{}", k.as_str(), s.index), f.value),
                    Err(e) => {
                        self.parse_errors
                            .push(format!("{probe}: {}@{}: {e}", k.as_str(), s.index))
                    }
                }
            }
            for v in header_values(head, "server") {
                self.sources
                    .entry(format!("{service}.http.server"))
                    .or_default()
                    .insert(lossy(v));
            }
            for v in header_values(head, "location") {
                if let Some(h) = url_host(v) {
                    self.sources
                        .entry(format!("{service}.http.location-host"))
                        .or_default()
                        .insert(h);
                }
            }
        }
        Ok(())
    }
}

fn family(kind: &str) -> &str {
    kind.split(['[', '@']).next().unwrap_or(kind)
}

/// Compares the fingerprints of a candidate with those of the reference.
pub fn compare_fingerprints(reference: &Observed, candidate: &Observed) -> FingerprintReport {
    let keys: BTreeSet<&(String, String)> = reference
        .prints
        .keys()
        .chain(candidate.prints.keys())
        .collect();
    let mut items = Vec::new();
    let mut kinds = BTreeSet::new();
    for key in keys {
        let empty = BTreeSet::new();
        let r = reference.prints.get(key).unwrap_or(&empty);
        let c = candidate.prints.get(key).unwrap_or(&empty);
        kinds.insert(family(&key.1).to_owned());
        let (passed, detail) = if r.is_empty() {
            (false, Some("shown by the candidate only".to_owned()))
        } else if c.is_empty() {
            (false, Some("not shown by the candidate".to_owned()))
        } else {
            let extra: Vec<&String> = c.difference(r).collect();
            if extra.is_empty() {
                (true, None)
            } else {
                (
                    false,
                    Some(format!(
                        "{} value(s) the reference never showed",
                        extra.len()
                    )),
                )
            }
        };
        items.push(FingerprintItem {
            probe: key.0.clone(),
            kind: key.1.clone(),
            reference: r.iter().cloned().collect(),
            candidate: c.iter().cloned().collect(),
            passed,
            detail,
        });
    }
    let passed = items.iter().filter(|i| i.passed).count();
    let mut parse_errors: Vec<String> = reference
        .parse_errors
        .iter()
        .map(|e| format!("reference: {e}"))
        .chain(
            candidate
                .parse_errors
                .iter()
                .map(|e| format!("candidate: {e}")),
        )
        .collect();
    parse_errors.sort();
    parse_errors.dedup();
    FingerprintReport {
        schema: FINGERPRINTS_SCHEMA.into(),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        kinds: kinds.into_iter().collect(),
        checked: items.len(),
        passed,
        items,
        parse_errors,
    }
}

/// Compares the cross-protocol relations of a candidate with those of the reference.
pub fn compare_consistency(reference: &Observed, candidate: &Observed) -> ConsistencyReport {
    let mut relations = Vec::new();
    let names: Vec<&String> = reference.sources.keys().collect();
    let empty = BTreeSet::new();
    for (i, a) in names.iter().enumerate() {
        let ra = reference.sources.get(*a).unwrap_or(&empty);
        let ca = candidate.sources.get(*a).unwrap_or(&empty);
        if ra.len() == 1 {
            relations.push(Relation {
                kind: "single".into(),
                sources: vec![(*a).clone()],
                passed: ca.len() == 1,
                detail: format!("one value on the reference, {} on the candidate", ca.len()),
            });
        }
        for b in names.iter().skip(i + 1) {
            let rb = reference.sources.get(*b).unwrap_or(&empty);
            if ra.is_disjoint(rb) {
                continue;
            }
            let cb = candidate.sources.get(*b).unwrap_or(&empty);
            let ok = !ca.is_disjoint(cb);
            relations.push(Relation {
                kind: "shared".into(),
                sources: vec![(*a).clone(), (*b).clone()],
                passed: ok,
                detail: if ok {
                    "share a value on both sides".into()
                } else if ca.is_empty() || cb.is_empty() {
                    "a source is missing on the candidate".into()
                } else {
                    "share a value on the reference, none on the candidate".into()
                },
            });
        }
    }
    let passed = relations.iter().filter(|r| r.passed).count();
    ConsistencyReport {
        schema: CONSISTENCY_SCHEMA.into(),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        sources: reference
            .sources
            .iter()
            .map(|(k, v)| (k.clone(), v.len()))
            .collect(),
        checked: relations.len(),
        passed,
        relations,
    }
}

/// Markdown summary of both reports.
pub fn markdown(f: &FingerprintReport, c: &ConsistencyReport) -> String {
    let mut s = String::from("# Fingerprints and consistency\n\n");
    s.push_str(&format!(
        "Fingerprints: {}/{} probe kinds equal ({}).\n\n",
        f.passed,
        f.checked,
        f.kinds.join(", ")
    ));
    let failed: Vec<&FingerprintItem> = f.items.iter().filter(|i| !i.passed).collect();
    if !failed.is_empty() {
        s.push_str("| probe | kind | reference | candidate | detail |\n|---|---|---|---|---|\n");
        for i in failed.iter().take(200) {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                i.probe,
                i.kind,
                i.reference.join(" "),
                i.candidate.join(" "),
                i.detail.as_deref().unwrap_or("")
            ));
        }
        s.push('\n');
    }
    for e in f.parse_errors.iter().take(50) {
        s.push_str(&format!("- parse error: {e}\n"));
    }
    s.push_str(&format!(
        "\nConsistency: {}/{} relations kept.\n\n",
        c.passed, c.checked
    ));
    for r in &c.relations {
        s.push_str(&format!(
            "- {} {} `{}`: {}\n",
            if r.passed { "kept" } else { "BROKEN" },
            r.kind,
            r.sources.join("` ~ `"),
            r.detail
        ));
    }
    s
}
