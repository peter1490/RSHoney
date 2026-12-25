//! Measures the scanner-template reader over a directory of templates: per protocol block, how
//! many templates are indexed with at least one request shape, and why the others are not.
//!
//! ```text
//! cargo run --release --example template_coverage -- <templates dir> [--reasons N]
//! ```
//!
//! Nothing of the templates is written anywhere: only counts and skip reasons are printed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsh_attrib::{Limits, TemplateConfig, TemplateIndexBuilder};
use serde_yaml_ng::Value;

/// Top-level keys of a template that name a protocol block.
const PROTOCOLS: &[&str] = &[
    "http",
    "requests",
    "network",
    "tcp",
    "dns",
    "ssl",
    "file",
    "headless",
    "javascript",
    "code",
    "websocket",
    "whois",
];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            walk(&p, out);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yaml" || e == "yml")
        {
            out.push(p);
        }
    }
}

#[derive(Default)]
struct Count {
    templates: usize,
    usable: usize,
}

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: template_coverage <templates dir> [--reasons N]");
        std::process::exit(2);
    };
    let mut reasons_shown = 12usize;
    if args.next().as_deref() == Some("--reasons") {
        reasons_shown = args.next().and_then(|n| n.parse().ok()).unwrap_or(12);
    }
    let mut files = Vec::new();
    walk(Path::new(&dir), &mut files);
    let limits = Limits {
        max_template_files: usize::MAX,
        ..Limits::default()
    };
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), limits.clone());
    builder.set_root(Path::new(&dir));
    let mut per: BTreeMap<&str, Count> = BTreeMap::new();
    let mut reasons: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut total = Count::default();
    let mut not_templates = 0usize;
    // The protocol blocks of the templates the reader took, to count again after `build`.
    let mut taken: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else {
            not_templates += 1;
            continue;
        };
        let Ok(doc) = serde_yaml_ng::from_str::<Value>(&text) else {
            not_templates += 1;
            continue;
        };
        // A template has an `id` and an `info` block; anything else in the tree (profiles,
        // word lists, workflows lists) is not one.
        if doc.get("id").is_none() || doc.get("info").is_none() {
            not_templates += 1;
            continue;
        }
        let mut protos: Vec<&str> = PROTOCOLS
            .iter()
            .copied()
            .filter(|p| doc.get(p).is_some())
            .map(|p| match p {
                "requests" => "http",
                "tcp" => "network",
                other => other,
            })
            .collect();
        protos.dedup();
        if protos.is_empty() {
            protos.push(if doc.get("workflows").is_some() {
                "workflow"
            } else {
                "none"
            });
        }
        let origin = path.display().to_string();
        let result = builder.add_yaml(&origin, &text);
        total.templates += 1;
        total.usable += usize::from(result.is_ok());
        for p in &protos {
            let c = per.entry(p).or_default();
            c.templates += 1;
            c.usable += usize::from(result.is_ok());
        }
        match result {
            Ok(_) => {
                taken.insert(origin, protos);
            }
            Err(reason) => {
                let reason = normalise(&reason);
                *reasons.entry((protos.join("+"), reason)).or_default() += 1;
            }
        }
    }
    let (index, report) = builder.build();
    // `build` drops the templates none of whose requests identifies them.
    for skipped in &report.skipped {
        let Some(protos) = taken.remove(&skipped.origin) else {
            continue;
        };
        total.usable = total.usable.saturating_sub(1);
        for p in &protos {
            if let Some(c) = per.get_mut(p) {
                c.usable = c.usable.saturating_sub(1);
            }
        }
        *reasons
            .entry((protos.join("+"), normalise(&skipped.reason)))
            .or_default() += 1;
    }
    println!(
        "templates read: {} (other YAML files: {not_templates})",
        total.templates
    );
    println!(
        "indexed: {} ({:.1}%), HTTP shapes: {}, network shapes: {}, distinct ids: {}",
        total.usable,
        percent(total.usable, total.templates),
        report.http_shapes,
        report.network_shapes,
        index.templates().len()
    );
    println!(
        "{:<12} {:>9} {:>8} {:>7}",
        "protocol", "templates", "indexed", "share"
    );
    for (p, c) in &per {
        println!(
            "{p:<12} {:>9} {:>8} {:>6.1}%",
            c.templates,
            c.usable,
            percent(c.usable, c.templates)
        );
    }
    let mut ranked: Vec<_> = reasons.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    println!("most frequent skip reasons:");
    for ((proto, reason), n) in ranked.into_iter().take(reasons_shown) {
        println!("{n:>6}  [{proto}] {reason}");
    }
}

fn percent(a: usize, b: usize) -> f64 {
    if b == 0 {
        0.0
    } else {
        a as f64 * 100.0 / b as f64
    }
}

/// Removes numbers and quoted identifiers so that equal reasons group together.
fn normalise(reason: &str) -> String {
    let mut out = String::new();
    let mut in_tick = false;
    for c in reason.chars() {
        match c {
            '`' => {
                in_tick = !in_tick;
                out.push('`');
            }
            _ if in_tick && reason.starts_with("duplicate") => {}
            c if c.is_ascii_digit() => {
                if !out.ends_with('N') {
                    out.push('N');
                }
            }
            c => out.push(c),
        }
    }
    out
}
