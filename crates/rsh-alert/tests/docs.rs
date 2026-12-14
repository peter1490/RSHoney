//! The examples in README.md and RULES.md stay valid: they are parsed from the documents.

mod common;

use common::*;
use rsh_alert::{Engine, EngineConfig, MemoryStateStore, RulePack};

/// The first ```yaml block after `heading`.
fn yaml_block(doc: &str, heading: &str) -> String {
    let at = doc
        .find(heading)
        .unwrap_or_else(|| panic!("heading {heading:?} not found"));
    let rest = &doc[at..];
    let start = rest.find("```yaml\n").expect("yaml block") + "```yaml\n".len();
    let end = rest[start..].find("```").expect("block end");
    rest[start..start + end].to_owned()
}

#[test]
fn readme_configuration_example_is_valid() {
    let src = yaml_block(include_str!("../README.md"), "## Engine configuration");
    let cfg = EngineConfig::from_yaml(&src).unwrap();
    assert_eq!(cfg.destinations.len(), 3);
    assert_eq!(cfg.mutes.len(), 1);
    assert_eq!(cfg.maintenance.len(), 1);
    // The mute and the maintenance window pass validation (clock before their expiry).
    let e = Engine::with_config(
        RulePack::default_pack().unwrap(),
        Box::new(MemoryStateStore::default()),
        env(),
        cfg,
    )
    .unwrap();
    assert_eq!(e.mutes().len(), 1);
    assert_eq!(e.maintenance_windows().len(), 1);
}

#[test]
fn rules_md_pack_example_is_valid() {
    let src = yaml_block(include_str!("../RULES.md"), "## 1. Pack file");
    let pack = RulePack::from_yaml(&src).unwrap();
    assert_eq!(pack.rules.len(), 1);
}
