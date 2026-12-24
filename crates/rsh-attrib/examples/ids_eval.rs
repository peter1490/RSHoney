//! Measures how often the vulnerability an IDS alert names is the one the request was sent
//! for.
//!
//! ```text
//! cargo run --release --example ids_eval -- <templates dir> <labelled.jsonl> <eve.json>…
//! ```
//!
//! `labelled.jsonl` holds requests labelled with the template that sent them
//! (`capture/nuclei_debug.py`), and each `eve.json` the records of a sensor that saw them. An
//! alert is joined to the request by method and target, read with [`IdsAlert`] and mapped with
//! the default [`IdsMapping`]. A template sends for the CVEs of its identifier and
//! classification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rsh_attrib::{IdsAlert, IdsMapping, Limits, TemplateConfig, TemplateIndexBuilder};
use serde_json::Value;

#[derive(Default)]
struct Tally {
    alerts: usize,
    correct: usize,
    rules: BTreeSet<u64>,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, labelled, eves @ ..] = args.as_slice() else {
        eprintln!("usage: ids_eval <templates dir> <labelled.jsonl> <eve.json>…");
        std::process::exit(2);
    };
    let limits = Limits {
        max_template_files: usize::MAX,
        ..Limits::default()
    };
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), limits);
    if let Err(e) = builder.add_dir(Path::new(dir)) {
        eprintln!("{dir}: {e}");
        std::process::exit(2);
    }
    let (index, _) = builder.build();
    let cves: BTreeMap<&str, Vec<&str>> = index
        .templates()
        .iter()
        .map(|t| {
            let v = t
                .vulns
                .iter()
                .map(String::as_str)
                .filter(|v| v.starts_with("CVE-"))
                .collect();
            (t.id.as_str(), v)
        })
        .collect();

    // (method, target) → CVEs of every template that sent it.
    let mut sent: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let text = std::fs::read_to_string(labelled).unwrap_or_default();
    for v in text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
    {
        let get = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default();
        let template = get("template");
        let e = sent
            .entry((get("method").to_owned(), get("target").to_owned()))
            .or_default();
        e.extend(
            cves.get(template)
                .into_iter()
                .flatten()
                .map(|c| (*c).to_owned()),
        );
        if template.starts_with("CVE-") {
            e.insert(template.to_owned());
        }
    }

    let mapping = IdsMapping::default();
    let mut tallies: BTreeMap<&str, Tally> = BTreeMap::new();
    let mut unjoined = 0usize;
    let mut no_cve_sender = 0usize;
    let mut unreadable = 0usize;
    let mut alerts_read = 0usize;
    for path in eves {
        let data = std::fs::read(path).unwrap_or_default();
        let (alerts, errors) = IdsAlert::parse_eve_lines(&data, usize::MAX);
        unreadable += errors.len();
        for a in alerts {
            alerts_read += 1;
            let key = (
                a.http_method.clone().unwrap_or_default(),
                a.http_url.clone().unwrap_or_default(),
            );
            let Some(truth) = sent.get(&key) else {
                unjoined += 1;
                continue;
            };
            let Some(c) = mapping.contribution(&a) else {
                continue;
            };
            let basis = c.evidence.first().map_or("", String::as_str);
            let basis = if basis.ends_with("(identifiers from rule metadata or references)") {
                "metadata or references"
            } else if basis.ends_with("(identifiers from rule message text)") {
                "message text only"
            } else {
                "no identifier"
            };
            if truth.is_empty() && basis != "no identifier" {
                no_cve_sender += 1;
                continue;
            }
            let t = tallies.entry(basis).or_default();
            t.alerts += 1;
            t.rules.insert(a.sid);
            t.correct += usize::from(c.vulns.iter().any(|v| truth.contains(v)));
        }
    }
    println!(
        "alerts read: {alerts_read}, records refused: {unreadable}, not joined to a request: \
         {unjoined}, naming a CVE on a request of no CVE template: {no_cve_sender}"
    );
    for (basis, t) in tallies {
        if basis == "no identifier" {
            println!(
                "{basis:<24} alerts {:>6}, rules {:>4}",
                t.alerts,
                t.rules.len()
            );
        } else {
            println!(
                "{basis:<24} alerts {:>6}, rules {:>4}, names the sender's CVE {:>6} ({:.1}%)",
                t.alerts,
                t.rules.len(),
                t.correct,
                t.correct as f64 * 100.0 / t.alerts.max(1) as f64
            );
        }
    }
}
