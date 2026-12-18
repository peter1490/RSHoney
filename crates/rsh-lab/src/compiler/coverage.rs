//! Coverage report: what the corpus exercised, which share of it compiled to exact or
//! generalised routes, and which families of docs/03 §5 the corpus is missing.

use std::collections::{BTreeMap, BTreeSet};

use rsh_http::ConnPolicy;
use serde::{Deserialize, Serialize};

use crate::compiler::request::{send_bounds, split_exchanges};
use crate::compiler::{FlowReport, ProbeReport, RouteMembers, Source};
use crate::segment::{SegmentOptions, segment};

/// Schema identifier.
pub const COVERAGE_SCHEMA: &str = "rsh-lab/coverage@1";

/// Request head larger than this counts as "oversized" (bytes).
pub const OVERSIZED_HEAD: usize = 8 * 1024;
/// A header line longer than this counts as "oversized" (bytes).
pub const OVERSIZED_LINE: usize = 4 * 1024;

const STANDARD_METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PATCH",
];

/// One family of docs/03 §5.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Family {
    pub family: String,
    pub probes: Vec<String>,
    /// How many of those probes compiled (not `failed`).
    pub compiled: usize,
}

/// The coverage document (`.lab/coverage.json`, also in `coverage.yaml`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    pub probes: usize,
    pub requests: usize,
    pub methods: BTreeMap<String, usize>,
    pub distinct_paths: usize,
    pub status_classes: BTreeMap<String, usize>,
    pub request_anomalies: BTreeMap<String, usize>,
    pub response_framing: BTreeMap<String, usize>,
    pub connection_outcomes: BTreeMap<String, usize>,
    pub stateful_flows: usize,
    pub families: Vec<Family>,
    /// Probes per tier (`exact`, `parametric`, `class`, `policy`, `failed`, `skipped`).
    pub tiers: BTreeMap<String, usize>,
    /// Share of compiled probes answered by exact routes and by generalised routes.
    pub exact_share: f64,
    pub generalised_share: f64,
    /// Families with no probe: work for the corpus owner.
    pub missing: Vec<String>,
}

fn add(m: &mut BTreeMap<String, usize>, k: impl Into<String>) {
    *m.entry(k.into()).or_insert(0) += 1;
}

/// Computes the coverage of `sources` given the per-probe outcome.
pub fn coverage(
    sources: &[Source],
    probes: &[ProbeReport],
    _routes: &[RouteMembers],
    flows: &[FlowReport],
) -> Coverage {
    let mut c = Coverage::default();
    let mut fam: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for f in [
        "invalid-method",
        "invalid-version",
        "oversized-header",
        "duplicate-header",
        "bad-framing",
        "pipelining",
        "missing-host",
        "absolute-uri",
        "slow-or-partial",
        "unknown-path-family",
        "unknown-method-family",
        "unknown-header-family",
    ] {
        fam.insert(f, BTreeSet::new());
    }
    let mut paths = BTreeSet::new();
    let policy = ConnPolicy::default();
    for s in sources {
        for pm in &s.analysis.probes {
            c.probes += 1;
            let label = format!("{}/{}", s.analysis.corpus.set, pm.probe);
            add(
                &mut c.connection_outcomes,
                format!("{:?} by {:?}", pm.outcome.kind, pm.outcome.by).to_lowercase(),
            );
            for rm in &pm.responses {
                for m in &rm.messages {
                    add(
                        &mut c.response_framing,
                        format!("{:?}", m.framing).to_lowercase(),
                    );
                }
            }
            let class = pm
                .tags
                .iter()
                .find_map(|t| t.strip_prefix("class:"))
                .unwrap_or("");
            if class.contains("path") || class.contains("notfound") || class.contains("not-found") {
                fam.entry("unknown-path-family")
                    .or_default()
                    .insert(label.clone());
            }
            if class.contains("method") {
                fam.entry("unknown-method-family")
                    .or_default()
                    .insert(label.clone());
            }
            if class.contains("header") {
                fam.entry("unknown-header-family")
                    .or_default()
                    .insert(label.clone());
            }
            let runs = s.captures.runs_of(&pm.probe);
            let Some(r0) = runs.first() else { continue };
            if r0.run.steps.iter().any(|st| st.kind == "sleep_ms") {
                fam.entry("slow-or-partial")
                    .or_default()
                    .insert(label.clone());
            }
            for rm in &pm.responses {
                let opts = SegmentOptions {
                    bodiless: crate::compiler::request::bodiless_in_step(r0, rm.step),
                    ..SegmentOptions::default()
                };
                let seg = segment(r0.step_rx(rm.step), &opts);
                for m in &seg.messages {
                    if let Some(st) = &m.status {
                        let line = r0.step_rx(rm.step).get(st.range.clone()).unwrap_or(&[]);
                        let code = line
                            .iter()
                            .position(|&b| b == b' ')
                            .and_then(|sp| line.get(sp + 1));
                        if let Some(d) = code.filter(|d| d.is_ascii_digit()) {
                            add(&mut c.status_classes, format!("{}xx", char::from(*d)));
                        }
                    }
                }
            }
            let (ex, tail) = split_exchanges(&r0.tx, &send_bounds(&r0.run), &policy);
            if tail.as_ref().is_some_and(|t| t.incomplete) {
                fam.entry("slow-or-partial")
                    .or_default()
                    .insert(label.clone());
            }
            if ex.len() > 1 {
                fam.entry("pipelining").or_default().insert(label.clone());
            }
            for e in &ex {
                c.requests += 1;
                let method = String::from_utf8_lossy(&e.view.method).into_owned();
                if !STANDARD_METHODS.contains(&method.as_str()) {
                    fam.entry("invalid-method")
                        .or_default()
                        .insert(label.clone());
                }
                // Escaped and bounded: method tokens come from hostile probes.
                add(
                    &mut c.methods,
                    crate::util::escape_bytes(&e.view.method, 32),
                );
                paths.insert(e.view.target.to_vec());
                for a in &e.view.anomalies {
                    add(&mut c.request_anomalies, a.clone());
                    let f = match a.as_str() {
                        "empty-method" | "invalid-method-byte" => Some("invalid-method"),
                        "bad-version"
                        | "unusual-version"
                        | "missing-version"
                        | "http09-simple-request" => Some("invalid-version"),
                        "missing-host" => Some("missing-host"),
                        "duplicate-host" | "duplicate-content-length" => Some("duplicate-header"),
                        "absolute-form-target" => Some("absolute-uri"),
                        x if x.contains("content-length")
                            || x.contains("transfer-encoding")
                            || x.contains("chunk") =>
                        {
                            Some("bad-framing")
                        }
                        _ => None,
                    };
                    if let Some(f) = f {
                        fam.entry(f).or_default().insert(label.clone());
                    }
                }
                let mut names = BTreeSet::new();
                for (n, v) in &e.view.headers {
                    if !names.insert(n.to_ascii_lowercase()) {
                        fam.entry("duplicate-header")
                            .or_default()
                            .insert(label.clone());
                    }
                    if n.len().saturating_add(v.len()).saturating_add(4) > OVERSIZED_LINE {
                        fam.entry("oversized-header")
                            .or_default()
                            .insert(label.clone());
                    }
                }
                if e.tx.len().saturating_sub(e.view.body.len()) > OVERSIZED_HEAD {
                    fam.entry("oversized-header")
                        .or_default()
                        .insert(label.clone());
                }
            }
        }
    }
    c.distinct_paths = paths.len();
    c.stateful_flows = flows.len();
    for p in probes {
        add(&mut c.tiers, p.tier.clone());
    }
    let compiled = probes
        .iter()
        .filter(|p| p.tier != "failed" && p.tier != "skipped")
        .count();
    if compiled > 0 {
        let exact = probes.iter().filter(|p| p.tier == "exact").count();
        let generalised = probes
            .iter()
            .filter(|p| p.tier == "class" || p.tier == "parametric")
            .count();
        c.exact_share = exact as f64 / compiled as f64;
        c.generalised_share = generalised as f64 / compiled as f64;
    }
    for (f, ps) in fam {
        if ps.is_empty() {
            c.missing.push(f.to_owned());
        }
        let compiled = ps
            .iter()
            .filter(|l| {
                probes.iter().any(|p| {
                    &format!("{}/{}", p.set, p.probe) == *l
                        && p.tier != "failed"
                        && p.tier != "skipped"
                })
            })
            .count();
        c.families.push(Family {
            family: f.to_owned(),
            probes: ps.into_iter().collect(),
            compiled,
        });
    }
    c
}

/// Markdown rendering.
pub fn markdown(c: &Coverage) -> String {
    let mut s = String::from("# Corpus coverage\n\n");
    s.push_str(&format!(
        "{} probes, {} requests, {} distinct targets. Compiled: {:.0} % exact, {:.0} % generalised.\n\n",
        c.probes,
        c.requests,
        c.distinct_paths,
        c.exact_share * 100.0,
        c.generalised_share * 100.0
    ));
    let map = |m: &BTreeMap<String, usize>| {
        m.iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    s.push_str(&format!("- methods: {}\n", map(&c.methods)));
    s.push_str(&format!("- status classes: {}\n", map(&c.status_classes)));
    s.push_str(&format!(
        "- request anomalies: {}\n",
        map(&c.request_anomalies)
    ));
    s.push_str(&format!(
        "- response framing: {}\n",
        map(&c.response_framing)
    ));
    s.push_str(&format!(
        "- connection outcomes: {}\n",
        map(&c.connection_outcomes)
    ));
    s.push_str(&format!("- tiers: {}\n", map(&c.tiers)));
    s.push_str(&format!("- stateful flows: {}\n\n", c.stateful_flows));
    s.push_str("| family (docs/03 §5) | probes | compiled |\n|---|---|---|\n");
    for f in &c.families {
        s.push_str(&format!(
            "| {} | {} | {} |\n",
            f.family,
            f.probes.len(),
            f.compiled
        ));
    }
    if !c.missing.is_empty() {
        s.push_str(&format!(
            "\nMissing families (work for the corpus owner): {}\n",
            c.missing.join(", ")
        ));
    }
    s
}
