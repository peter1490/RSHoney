//! The tool signatures of `rules/` against recorded traffic of the tools themselves
//! (`fixtures/captured-tools`, see its `PROVENANCE.md`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use rsh_attrib::{Attributor, AttributorConfig, Library, Limits, TemplateIndex};

#[path = "common/records.rs"]
mod records;

/// Run and the tool a session of its records is attributed to first (`""`: none).
///
/// Runs ending in `-a`, `-b` or `-spoof` are those the signatures were written from; runs
/// ending in `-h1` or `-h2` were recorded afterwards.
const EXPECTED: &[(&str, &str)] = &[
    ("chromeua-h1", ""),
    ("chromium-a", "headless-chrome"),
    ("chromium-b", "headless-chrome"),
    ("chromium-h1", "headless-chrome"),
    ("chromium-ua", ""),
    ("curl-a", "curl"),
    ("curl-b", "curl"),
    ("curl-h1", "curl"),
    ("curl-h2", "curl"),
    ("curl-spoof", "curl"),
    ("ffuf-a", "ffuf"),
    ("ffuf-b", "ffuf"),
    ("ffuf-h1", ""),
    ("ffuf-spoof", "go-http"),
    ("firefox-a", ""),
    ("firefox-h1", ""),
    ("ftp-a", ""),
    ("go-a", "go-http"),
    ("go-b", "go-http"),
    ("go-h1", "go-http"),
    ("hydra-a", "hydra"),
    ("hydra-b", "hydra"),
    ("hydra-h1", "hydra"),
    ("masscan-a", "masscan"),
    ("masscan-b", "masscan"),
    ("masscan-h1", "masscan"),
    ("nikto-a", "nikto"),
    ("nikto-b", "nikto"),
    ("nikto-h1", "nikto"),
    ("nmap-a", "nmap"),
    ("nmap-b", "nmap"),
    ("nmap-h1", "nmap"),
    ("nuclei-a", "nuclei"),
    ("nuclei-b", "nuclei"),
    ("nuclei-c", "nuclei"),
    ("nuclei-h1", "nuclei"),
    ("openssh-a", "openssh"),
    ("openssh-h1", "openssh"),
    ("pyftp-h1", ""),
    ("requests-a", "python-requests"),
    ("requests-b", "python-requests"),
    ("requests-h1", "python-requests"),
    ("requests-spoof", "python-requests"),
    ("sqlmap-a", "sqlmap"),
    ("sqlmap-b", "sqlmap"),
    ("sqlmap-h1", ""),
    ("sqlmap-spoof", "sqlmap"),
    ("urllib-h1", ""),
    ("wget-a", "wget"),
    ("wget-b", "wget"),
    ("wget-h1", "wget"),
    ("whatweb-a", "whatweb"),
    ("whatweb-b", "whatweb"),
    ("whatweb-h1", "whatweb"),
    ("wpscan-a", "wpscan"),
    ("wpscan-b", "wpscan"),
    ("wpscan-h1", "wpscan"),
    ("zgrab2-a", "zgrab2"),
    ("zgrab2-b", "zgrab2"),
    ("zgrab2-h1", "zgrab2"),
];

fn dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name)
}

fn attributor() -> Attributor {
    let mut library = Library::new();
    let summary = library.add_dir(&dir("rules"), &Limits::default()).unwrap();
    assert!(summary.tools > 0);
    Attributor::new(
        library,
        TemplateIndex::default(),
        AttributorConfig::default(),
    )
    .unwrap()
}

/// The most confident tool of each recorded run, attributed as one session.
fn predictions(attributor: &Attributor) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir("tests/fixtures/captured-tools")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "jsonl") {
            continue;
        }
        let run = path.file_stem().unwrap().to_string_lossy().into_owned();
        let mut session = attributor.new_session();
        let mut best: BTreeMap<String, f64> = BTreeMap::new();
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let record = serde_json::from_str(line).unwrap();
            let obs = records::observation(&record).unwrap_or_else(|| panic!("{run}: {line}"));
            for t in attributor.attribute_in_session(&obs, &mut session).tools {
                let c = best.entry(t.id).or_default();
                *c = c.max(t.confidence);
            }
        }
        let top = best
            .into_iter()
            .max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)))
            .map_or_else(String::new, |(tool, _)| tool);
        out.insert(run, top);
    }
    out
}

#[test]
fn every_recorded_run_is_attributed_as_recorded_here() {
    let got = predictions(&attributor());
    let want: BTreeMap<String, String> = EXPECTED
        .iter()
        .map(|(r, t)| ((*r).to_owned(), (*t).to_owned()))
        .collect();
    assert_eq!(got, want);
}

/// The misses are spoofed user agents with a header layout the signatures do not know; no
/// run is attributed to another tool of a different kind than the one that sent it.
#[test]
fn a_wrong_tool_is_never_named_first() {
    for (run, tool) in predictions(&attributor()) {
        let name = match run.as_str() {
            // A browser with its normal user agent: no tool.
            "chromium-ua" => "chromeua",
            _ => run.rsplit_once('-').map_or(run.as_str(), |(name, _)| name),
        };
        let actual = match name {
            "requests" => "python-requests",
            "go" => "go-http",
            "chromium" => "headless-chrome",
            other => other,
        }
        .to_owned();
        // ffuf is written in Go: naming its HTTP library is right as far as it goes.
        let library_of_ffuf = actual == "ffuf" && tool == "go-http";
        assert!(
            tool.is_empty() || tool == actual || library_of_ffuf,
            "{run} was attributed to {tool}"
        );
    }
}
