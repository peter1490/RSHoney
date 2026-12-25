//! Measures template attribution on requests whose sender is known.
//!
//! ```text
//! cargo run --release --example template_eval -- <templates dir> <labelled.jsonl> [<other.jsonl>…]
//! ```
//!
//! `labelled.jsonl` holds requests labelled with the template that sent them (see
//! `capture/nuclei_debug.py`); the other files hold requests of other clients (the records of
//! `capture/extract.py`), where any template label is counted as wrong. Only counts and
//! template ids are printed. Labels that name a vulnerability are counted apart from those
//! that name none (the request carries nothing of its template's check). The last lines give
//! how often a label is right when the two kinds of traffic come in equal numbers of
//! requests, for each of the four confidences: what the confidence defaults are set from.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rsh_attrib::{
    HttpHeader, HttpObservation, Limits, Observation, TemplateConfig, TemplateIndex,
    TemplateIndexBuilder,
};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn latin1(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}

/// Method, target, headers and body of one record of either format.
fn request(v: &Value) -> Option<HttpObservation> {
    let mut http = HttpObservation {
        body_prefix: unhex(v.get("body").and_then(Value::as_str).unwrap_or_default()),
        ..HttpObservation::default()
    };
    if let Some(head) = v.get("head").and_then(Value::as_str) {
        let mut lines = head.split("\r\n");
        let mut first = lines.next()?.split(' ');
        http.method = first.next()?.to_owned();
        http.target = latin1(first.next()?);
        for l in lines {
            if let Some((n, val)) = l.split_once(':') {
                http.headers.push(HttpHeader::new(n, latin1(val.trim())));
            }
        }
    } else {
        http.method = v.get("method")?.as_str()?.to_owned();
        http.target = latin1(v.get("target")?.as_str()?);
        for h in v.get("headers")?.as_array()? {
            let name = h.get(0)?.as_str()?;
            let value = h.get(1)?.as_str()?;
            http.headers.push(HttpHeader::new(name, latin1(value)));
        }
    }
    Some(http)
}

fn load(path: &str) -> Vec<(String, HttpObservation)> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(2);
    });
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| {
            let label = v
                .get("template")
                .or_else(|| v.get("run"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            request(&v).map(|r| (label, r))
        })
        .collect()
}

/// A label: its confidence, whether it names a vulnerability, and why it was given.
type Labels = BTreeMap<String, (f64, bool, String)>;

/// Template ids labelling the request.
fn matched(index: &TemplateIndex, http: &HttpObservation) -> Labels {
    let obs = Observation {
        protocol: "http".into(),
        http: Some(http.clone()),
        ..Observation::default()
    };
    index
        .match_observation(&obs)
        .into_iter()
        .map(|c| {
            let why = c.evidence.join("; ");
            (c.id, (c.confidence, !c.vulns.is_empty(), why))
        })
        .collect()
}

fn percent(a: usize, b: usize) -> f64 {
    if b == 0 {
        0.0
    } else {
        a as f64 * 100.0 / b as f64
    }
}

fn create(path: std::ffi::OsString) -> std::io::BufWriter<std::fs::File> {
    std::io::BufWriter::new(std::fs::File::create(&path).unwrap_or_else(|e| {
        eprintln!("{}: {e}", path.to_string_lossy());
        std::process::exit(2);
    }))
}

fn write_line(out: &mut impl std::io::Write, line: &Value) {
    if writeln!(out, "{line}").is_err() {
        std::process::exit(2);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, labelled, others @ ..] = args.as_slice() else {
        eprintln!("usage: template_eval <templates dir> <labelled.jsonl> [<other.jsonl>…]");
        std::process::exit(2);
    };
    let limits = Limits {
        max_template_files: usize::MAX,
        ..Limits::default()
    };
    let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse().ok());
    let mut cfg = TemplateConfig::default();
    if let Some(v) = env("MIN_SPECIFICITY") {
        cfg.min_specificity = v;
    }
    if let Some(v) = env("MAX_LABELS") {
        cfg.max_labels = v as usize;
    }
    let mut builder = TemplateIndexBuilder::new(cfg, limits);
    if let Err(e) = builder.add_dir(Path::new(dir)) {
        eprintln!("{dir}: {e}");
        std::process::exit(2);
    }
    let (index, report) = builder.build();
    println!(
        "index: {} templates, {} HTTP shapes",
        index.templates().len(),
        report.http_shapes
    );
    let indexed: BTreeSet<&str> = index.templates().iter().map(|t| t.id.as_str()).collect();
    // Templates whose label names a CVE.
    let cves: BTreeSet<&str> = index
        .templates()
        .iter()
        .filter(|t| !t.vulns.is_empty())
        .map(|t| t.id.as_str())
        .collect();

    let base = TemplateConfig::default().base_confidence;
    let probe = TemplateConfig::default().probe_confidence;
    // The class of a label: naming no vulnerability, on the URL alone, with more than the URL,
    // and with a marker of its own.
    let class = |confidence: f64| {
        if confidence >= base {
            2 + usize::from(confidence > base)
        } else {
            usize::from(confidence > probe)
        }
    };
    let requests = load(labelled);
    // `DUMP_MISSED=<file>`: the requests of indexed templates whose sender is not among the
    // labels, one JSON line each, to find what the reader gets wrong.
    let mut missed = std::env::var_os("DUMP_MISSED").map(create);
    // Templates that send byte-identical requests cannot be told apart.
    let key = |h: &HttpObservation| (h.method.clone(), h.target.clone(), h.body_prefix.clone());
    let mut senders: BTreeMap<_, BTreeSet<String>> = BTreeMap::new();
    for (t, h) in &requests {
        senders.entry(key(h)).or_default().insert(t.clone());
    }
    let mut total_indexed = 0usize;
    let mut hit = 0usize;
    let mut any = 0usize;
    let mut labels = 0usize;
    let mut own_labels = 0usize;
    // (right, all) labels of each class.
    let mut by_class = [(0usize, 0usize); 4];
    // Requests of indexed templates that name a vulnerability: all, those whose sender is
    // among the labels, and those whose sender's vulnerability is named.
    let (mut vuln_requests, mut vuln_hit, mut vuln_named) = (0usize, 0usize, 0usize);
    // (right, all) labels that name a vulnerability.
    let mut vuln_labels = (0usize, 0usize);
    let mut sizes = [0usize; 4];
    let mut unindexed_labelled = 0usize;
    let mut templates_seen: BTreeSet<&str> = BTreeSet::new();
    let mut templates_hit: BTreeSet<&str> = BTreeSet::new();
    for (t, h) in &requests {
        let m = matched(&index, h);
        let group = senders.get(&key(h));
        labels += m.len();
        for (x, (confidence, names, _)) in &m {
            let own = group.is_some_and(|g| g.contains(x));
            own_labels += usize::from(own);
            by_class[class(*confidence)].0 += usize::from(own);
            by_class[class(*confidence)].1 += 1;
            if *names {
                vuln_labels.0 += usize::from(own);
                vuln_labels.1 += 1;
            }
        }
        if cves.contains(t.as_str()) {
            vuln_requests += 1;
            vuln_hit += usize::from(m.contains_key(t));
            vuln_named += usize::from(m.get(t).is_some_and(|(_, names, _)| *names));
        }
        if indexed.contains(t.as_str()) {
            total_indexed += 1;
            templates_seen.insert(t);
            any += usize::from(!m.is_empty());
            if m.contains_key(t) {
                hit += 1;
                templates_hit.insert(t);
                let bucket = match m.len() {
                    1 => 0,
                    2..=5 => 1,
                    6..=20 => 2,
                    _ => 3,
                };
                sizes[bucket] += 1;
            } else if let Some(out) = missed.as_mut() {
                write_line(
                    out,
                    &serde_json::json!({
                        "template": t,
                        "method": h.method,
                        "target": String::from_utf8_lossy(&h.target),
                        "body": String::from_utf8_lossy(&h.body_prefix),
                    }),
                );
            }
        } else {
            unindexed_labelled += usize::from(!m.is_empty());
        }
    }
    let unindexed = requests.len() - total_indexed;
    println!(
        "requests: {} ({total_indexed} from indexed templates, {unindexed} from others)",
        requests.len()
    );
    println!(
        "sender among the labels: {hit} of {total_indexed} requests ({:.1}%), {} of {} templates ({:.1}%)",
        percent(hit, total_indexed),
        templates_hit.len(),
        templates_seen.len(),
        percent(templates_hit.len(), templates_seen.len())
    );
    println!("any label: {any} of {total_indexed} requests of indexed templates");
    println!(
        "labels of templates that send this very request: {own_labels} of {labels} ({:.1}%)",
        percent(own_labels, labels)
    );
    let classes = [
        "naming no vulnerability",
        "on the URL alone",
        "without a marker",
        "with a marker",
    ];
    for (what, (right, all)) in classes.iter().zip(by_class) {
        println!("  {what}: {right} of {all} ({:.1}%)", percent(right, all));
    }
    println!(
        "labels naming a vulnerability that are right: {} of {} ({:.1}%)",
        vuln_labels.0,
        vuln_labels.1,
        percent(vuln_labels.0, vuln_labels.1)
    );
    println!(
        "requests of indexed templates with a CVE: {vuln_requests}; sender among the labels \
         {vuln_hit} ({:.1}%), its CVE named {vuln_named} ({:.1}%)",
        percent(vuln_hit, vuln_requests),
        percent(vuln_named, vuln_requests)
    );
    println!(
        "labels per request when the sender is among them: 1: {}, 2-5: {}, 6-20: {}, >20: {}",
        sizes[0], sizes[1], sizes[2], sizes[3]
    );
    println!(
        "requests of unindexed templates that got a label: {unindexed_labelled} of {unindexed}"
    );

    // `DUMP_LABELLED=<file>`: the labelled requests of the other files, one JSON line each,
    // with the labels and why each was given.
    let mut dump = std::env::var_os("DUMP_LABELLED").map(create);
    // Requests of the other files, and their labels of each class.
    let (mut other_requests, mut other_labels) = (0usize, [0usize; 4]);
    for path in others {
        let reqs = load(path);
        let mut runs: BTreeMap<String, (usize, usize, BTreeSet<String>)> = BTreeMap::new();
        for (run, h) in &reqs {
            let m = matched(&index, h);
            if let (Some(out), false) = (dump.as_mut(), m.is_empty()) {
                write_line(
                    out,
                    &serde_json::json!({
                        "run": run,
                        "method": h.method,
                        "target": String::from_utf8_lossy(&h.target),
                        "body": String::from_utf8_lossy(&h.body_prefix),
                        "labels": m.keys().collect::<Vec<_>>(),
                        "cves": m.values().filter(|(_, names, _)| *names).count(),
                        "why": m.values().map(|(_, _, why)| why).collect::<Vec<_>>(),
                    }),
                );
            }
            other_requests += 1;
            for (confidence, _, _) in m.values() {
                other_labels[class(*confidence)] += 1;
            }
            let e = runs.entry(run.clone()).or_default();
            e.0 += 1;
            e.1 += usize::from(!m.is_empty());
            e.2.extend(m.into_keys());
        }
        println!("{path}:");
        let total: usize = runs.values().map(|r| r.0).sum();
        let labelled: usize = runs.values().map(|r| r.1).sum();
        let names = |h: &HttpObservation| matched(&index, h).values().any(|(_, names, _)| *names);
        let named: usize = reqs.iter().filter(|(_, h)| names(h)).count();
        println!("  all: {labelled} of {total} requests labelled, {named} of them naming a CVE");
        for (run, (n, with, ids)) in runs {
            let shown: Vec<&str> = ids.iter().map(String::as_str).take(5).collect();
            let named = reqs.iter().filter(|(r, h)| *r == run && names(h)).count();
            println!(
                "  {run:<16} {with:>5} of {n:>5} requests labelled ({named} naming a CVE), {} \
                 distinct templates {}",
                ids.len(),
                shown.join(",")
            );
        }
    }
    if other_requests > 0 && !requests.is_empty() {
        println!("in equal numbers of requests of both kinds, a label is right:");
        for (what, ((right, all), other)) in
            classes.iter().zip(by_class.into_iter().zip(other_labels))
        {
            let per = |n: usize, of: usize| n as f64 / of as f64;
            let right = per(right, requests.len());
            let all = per(all, requests.len()) + per(other, other_requests);
            let share = if all > 0.0 { right * 100.0 / all } else { 0.0 };
            println!("  {what}: {share:.1}% ({other} labels on {other_requests} other requests)");
        }
    }
}
