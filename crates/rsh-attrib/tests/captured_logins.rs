//! Ordinary logins and password guessers must not be named after a check that logs in too
//! (`fixtures/captured-logins`, see its `PROVENANCE.md`): hydra, ffuf, nmap, curl and
//! python-requests against ordinary login forms, APIs and a WordPress login.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsh_attrib::{
    Attributor, AttributorConfig, Library, Limits, SourceKind, TemplateConfig, TemplateIndexBuilder,
};
use serde_json::Value;

#[path = "common/records.rs"]
mod records;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/captured-logins")
}

#[test]
fn logins_of_other_clients_get_no_template_label() {
    let templates = dir().join("templates");
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    builder.set_root(&templates);
    builder.add_dir(&templates).unwrap();
    let (index, report) = builder.build();
    // The templates that share these logins' words are still indexed for what is their own.
    assert!(report.loaded >= 10, "{report:?}");
    let index = Attributor::new(Library::new(), index, AttributorConfig::default()).unwrap();

    let mut seen = 0;
    let mut labelled = Vec::new();
    for line in std::fs::read_to_string(dir().join("requests.jsonl"))
        .unwrap()
        .lines()
    {
        let record: Value = serde_json::from_str(line).unwrap();
        let obs = records::observation(&record).unwrap();
        let got: BTreeSet<String> = index
            .attribute(&obs)
            .contributions
            .into_iter()
            .filter(|c| c.source == SourceKind::ScannerTemplate)
            .map(|c| c.id)
            .collect();
        seen += 1;
        if !got.is_empty() {
            let http = obs.http.unwrap();
            labelled.push(format!(
                "{} {} {}: {got:?}",
                record["run"],
                http.method,
                String::from_utf8_lossy(&http.target)
            ));
        }
    }
    assert_eq!(seen, 47);
    assert_eq!(labelled, Vec::<String>::new());
}
