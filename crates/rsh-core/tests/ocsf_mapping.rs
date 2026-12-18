//! Consistency checks for `schemas/ocsf-mapping.yaml`: every dataset is mapped exactly once,
//! class and category agree, and every RSHoney field path named in the mapping exists in the
//! generated event schema.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsh_core::Dataset;
use rsh_core::schema::{event_schema, field_paths};
use serde_yaml_ng::Value;

fn mapping() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/ocsf-mapping.yaml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_yaml_ng::from_str(&text).unwrap_or_else(|e| panic!("bad YAML: {e}"))
}

fn str_keys(map: &Value) -> Vec<String> {
    map.as_mapping()
        .map(|m| {
            m.keys()
                .map(|k| {
                    k.as_str()
                        .unwrap_or_else(|| panic!("non-string key {k:?}"))
                        .to_owned()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Checks a class block (dataset or variant). Returns the RSHoney paths it names.
fn check_class(name: &str, block: &Value, errors: &mut Vec<String>) -> Vec<String> {
    let class_uid = block.get("class_uid");
    match class_uid.and_then(Value::as_u64) {
        Some(uid) => {
            let category = block.get("category_uid").and_then(Value::as_u64);
            if category != Some(uid / 1000) {
                errors.push(format!(
                    "{name}: category_uid {category:?} != class_uid/1000"
                ));
            }
            if block.get("class_name").and_then(Value::as_str).is_none() {
                errors.push(format!("{name}: class_name missing"));
            }
        }
        None if class_uid.is_some_and(Value::is_null) => {
            if block.get("note").and_then(Value::as_str).is_none() {
                errors.push(format!("{name}: unmapped class without a note"));
            }
        }
        None => errors.push(format!("{name}: class_uid missing or not an integer")),
    }
    let mut paths = Vec::new();
    match block.get("fields") {
        Some(fields) if fields.is_mapping() => {
            for key in str_keys(fields) {
                if fields.get(&key).and_then(Value::as_str).is_none() {
                    errors.push(format!("{name}: target of {key} is not a string"));
                }
                paths.push(key);
            }
        }
        _ => errors.push(format!("{name}: fields missing")),
    }
    paths
}

#[test]
fn mapping_covers_every_dataset_and_names_real_fields() {
    let doc = mapping();
    let known: BTreeSet<String> = field_paths(&event_schema()).into_iter().collect();
    let mut errors = Vec::new();
    let mut paths: Vec<(String, String)> = Vec::new();

    assert!(doc.get("ocsf_version").and_then(Value::as_str).is_some());
    let common = doc
        .get("common")
        .unwrap_or_else(|| panic!("common missing"));
    let common_fields = common
        .get("fields")
        .unwrap_or_else(|| panic!("common.fields"));
    for key in str_keys(common_fields) {
        paths.push(("common".to_owned(), key));
    }

    let datasets = doc
        .get("datasets")
        .unwrap_or_else(|| panic!("datasets missing"));
    let mapped: BTreeSet<String> = str_keys(datasets).into_iter().collect();
    let expected: BTreeSet<String> = Dataset::ALL.iter().map(|d| d.as_str().to_owned()).collect();
    assert_eq!(mapped, expected, "datasets mapped != Dataset::ALL");

    for name in &mapped {
        let block = datasets
            .get(name.as_str())
            .unwrap_or_else(|| panic!("{name}"));
        for p in check_class(name, block, &mut errors) {
            paths.push((name.clone(), p));
        }
        if let Some(variants) = block.get("variants") {
            let list = variants
                .as_sequence()
                .unwrap_or_else(|| panic!("{name}: variants"));
            for (i, variant) in list.iter().enumerate() {
                let label = format!("{name}.variants[{i}]");
                match variant
                    .get("when")
                    .and_then(|w| w.get("field"))
                    .and_then(Value::as_str)
                {
                    Some(f) => paths.push((label.clone(), f.to_owned())),
                    None => errors.push(format!("{label}: when.field missing")),
                }
                for p in check_class(&label, variant, &mut errors) {
                    paths.push((label.clone(), p));
                }
            }
        }
    }

    for (owner, path) in &paths {
        if !known.contains(path) {
            errors.push(format!(
                "{owner}: `{path}` is not a field of the event schema"
            ));
        }
    }
    assert!(errors.is_empty(), "mapping errors:\n{}", errors.join("\n"));
}

#[test]
fn field_paths_include_nested_and_renamed_fields() {
    let known = field_paths(&event_schema());
    for p in [
        "@timestamp",
        "source.as.number",
        "dns.answers.ttl",
        "rshoney.decoy.id",
        "rshoney.attribution.stage",
        "rshoney.credential.secret_hash",
    ] {
        assert!(known.iter().any(|k| k == p), "{p} missing from field_paths");
    }
    for p in [
        "rshoney.decoy.nope",
        "extra",
        "rshoney.extra",
        "rshoney.credential.secret.value.x",
    ] {
        assert!(
            !known.iter().any(|k| k == p),
            "{p} should not be a field path"
        );
    }
}
