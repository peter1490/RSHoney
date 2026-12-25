//! Confusion matrix of the tool signatures (`rules/`) on labelled captured traffic.
//!
//! Usage: `tool_eval <rules dir> <records.jsonl>...` where the records are those of
//! `capture/extract.py`. The actual tool of a run is its name without the variant
//! (`curl-spoof` is `curl`). Two matrices are printed: per record (stateless) and per run
//! (all records of a run attributed as one session; the most confident tool is taken).

use std::collections::BTreeMap;
use std::path::Path;

use rsh_attrib::{Attributor, AttributorConfig, Library, Limits, TemplateIndex};

#[path = "../tests/common/records.rs"]
mod records;

/// Predicted tool -> count, per actual tool.
type Matrix = BTreeMap<String, BTreeMap<String, usize>>;

fn actual(run: &str) -> &str {
    // A browser with its normal user agent: no tool.
    if run == "chromium-ua" {
        return "chromeua";
    }
    let name = run.rsplit_once('-').map_or(run, |(name, _)| name);
    match name {
        "requests" => "python-requests",
        "go" => "go-http",
        "chromium" => "headless-chrome",
        other => other,
    }
}

fn print(title: &str, m: &Matrix) {
    println!("{title}");
    for (tool, row) in m {
        let total: usize = row.values().sum();
        let cells: Vec<String> = row.iter().map(|(p, n)| format!("{p} {n}")).collect();
        println!("  {tool:16} {total:6}: {}", cells.join(", "));
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let rules = args.next().ok_or("rules directory")?;
    let mut library = Library::new();
    library.add_dir(Path::new(&rules), &Limits::default())?;
    let mut config = AttributorConfig::default();
    if let Ok(v) = std::env::var("TOOL_MIN") {
        config.tool_min_confidence = v.parse()?;
    }
    let attributor = Attributor::new(library, TemplateIndex::default(), config)?;

    let mut runs: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for path in args {
        for line in std::fs::read_to_string(path)?.lines() {
            let record: serde_json::Value = serde_json::from_str(line)?;
            let run = record["run"].as_str().ok_or("record without a run")?;
            runs.entry(run.to_owned()).or_default().push(record);
        }
    }
    let (mut per_record, mut per_run) = (Matrix::new(), Matrix::new());
    for (run, mut records) in runs {
        records.sort_by_key(|r| r["t_ms"].as_u64());
        let tool = actual(&run).to_owned();
        let mut session = attributor.new_session();
        let mut tools: BTreeMap<String, f64> = BTreeMap::new();
        let mut any = false;
        for obs in records.iter().filter_map(records::observation) {
            any = true;
            let alone = attributor.attribute(&obs);
            let predicted = alone.tool.unwrap_or_else(|| "-".to_owned());
            *per_record
                .entry(tool.clone())
                .or_default()
                .entry(predicted)
                .or_default() += 1;
            for t in attributor.attribute_in_session(&obs, &mut session).tools {
                let best = tools.entry(t.id).or_default();
                *best = best.max(t.confidence);
            }
        }
        if !any {
            continue;
        }
        let mut ranked: Vec<(String, f64)> = tools.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let predicted = ranked.first().map_or("-", |(t, _)| t.as_str());
        let all: Vec<String> = ranked.iter().map(|(t, c)| format!("{t} {c:.2}")).collect();
        println!("run {run:16} -> {}", all.join(", "));
        *per_run
            .entry(tool)
            .or_default()
            .entry(predicted.to_owned())
            .or_default() += 1;
    }
    print("per record (actual: predicted count)", &per_record);
    print("per run (actual: predicted count)", &per_run);
    Ok(())
}
