//! `schemas/event.schema.json` must match the types, and the OCSF table the exporter is built
//! with (`data/ocsf-mapping.yaml`) the published one (`schemas/ocsf-mapping.yaml`). Regenerate
//! both with `RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh`.

use std::path::PathBuf;

use rsh_core::schema::{event_schema, event_schema_text};
use serde_json::Value;

fn schema_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/event.schema.json")
}

#[test]
fn checked_in_event_schema_is_fresh() {
    let path = schema_path();
    if std::env::var_os("RSH_UPDATE_SCHEMAS").is_some() {
        std::fs::write(&path, event_schema_text()).expect("write schema");
        return;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}; run `RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh`",
            path.display()
        )
    });
    let on_disk: Value = serde_json::from_str(&text).expect("checked-in schema is JSON");
    assert!(
        on_disk == event_schema(),
        "schemas/event.schema.json is stale; run `RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh` in crates/rsh-core"
    );
}

/// The exporter is built from a copy inside the crate (images are built from `crates/` alone);
/// the copy is generated from the published table.
#[test]
fn bundled_ocsf_table_is_the_published_one() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let published = root.join("../../schemas/ocsf-mapping.yaml");
    let bundled = root.join("data/ocsf-mapping.yaml");
    let source = std::fs::read_to_string(&published).expect("schemas/ocsf-mapping.yaml");
    if std::env::var_os("RSH_UPDATE_SCHEMAS").is_some() {
        std::fs::write(&bundled, &source).expect("write the bundled table");
        return;
    }
    let copy = std::fs::read_to_string(&bundled).expect("data/ocsf-mapping.yaml");
    assert!(
        copy == source && rsh_core::ocsf::BUNDLED_MAPPING_YAML == source,
        "crates/rsh-core/data/ocsf-mapping.yaml differs from schemas/ocsf-mapping.yaml; edit \
         the latter and run `RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh`"
    );
}

#[test]
fn schema_generation_is_deterministic() {
    assert_eq!(event_schema_text(), event_schema_text());
}
