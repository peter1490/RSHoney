// UNVERIFIED — not captured from a reference system
//
// The templates here are illustrative: written for these tests, about no real product. They
// exercise the reader and the index; `captured_templates.rs` checks real ones.

use std::collections::BTreeSet;
use std::path::Path;

use rsh_attrib::{
    HttpObservation, Limits, Observation, TemplateConfig, TemplateIndex, TemplateIndexBuilder,
};

fn get(target: &str) -> Observation {
    Observation {
        protocol: "http".into(),
        http: Some(HttpObservation {
            method: "GET".into(),
            target: target.as_bytes().to_vec(),
            ..HttpObservation::default()
        }),
        ..Observation::default()
    }
}

fn ids(index: &TemplateIndex, target: &str) -> BTreeSet<String> {
    index
        .match_observation(&get(target))
        .into_iter()
        .map(|c| c.id)
        .collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn template(id: &str, http: &str) -> String {
    format!("id: {id}\ninfo: {{name: illustrative}}\nhttp:\n{http}\n")
}

fn path_template(id: &str, path: &str) -> String {
    template(id, &format!("  - path: ['{{{{BaseURL}}}}{path}']"))
}

fn build(config: TemplateConfig, templates: &[String]) -> TemplateIndex {
    let mut builder = TemplateIndexBuilder::new(config, Limits::default());
    for (i, t) in templates.iter().enumerate() {
        builder.add_yaml(&format!("{i}.yaml"), t).unwrap();
    }
    builder.build().0
}

#[test]
fn payload_files_are_read_only_under_the_templates_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("templates");
    std::fs::create_dir_all(root.join("helpers")).unwrap();
    std::fs::write(root.join("helpers/words.txt"), "from-inside-the-root\n").unwrap();
    std::fs::write(dir.path().join("outside.txt"), "from-outside-the-root\n").unwrap();
    let outside = dir.path().join("outside.txt");
    let uses = |id: &str, file: &str| {
        template(
            id,
            &format!(
                "  - path: ['{{{{BaseURL}}}}/i/{{{{word}}}}']\n    payloads:\n      \
                 word: '{file}'"
            ),
        )
    };
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    builder.set_root(&root);
    builder
        .add_yaml("in.yaml", &uses("inside", "helpers/words.txt"))
        .unwrap();
    // Neither is read: the placeholder stays a wildcard, and `/i/*` is too generic to index.
    for (id, file) in [
        ("climbing", "../outside.txt"),
        ("absolute", outside.to_str().unwrap()),
    ] {
        let _ = builder.add_yaml(id, &uses(id, file));
    }
    let (index, _) = builder.build();
    assert_eq!(ids(&index, "/i/from-inside-the-root"), set(&["inside"]));
    assert_eq!(ids(&index, "/i/from-outside-the-root"), set(&[]));
}

#[test]
fn a_fixed_third_party_host_is_not_a_request_to_us() {
    let t = "id: illustrative-token-check\ninfo: {name: illustrative}\nself-contained: true\n\
             http:\n  - path: ['https://api.example.com/illustrative/token-check']\n";
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    let reason = builder.add_yaml("t.yaml", t).unwrap_err();
    assert!(reason.contains("fixed third-party host"), "{reason}");
}

#[test]
fn headless_navigations_are_requests() {
    let t = "id: illustrative-headless\ninfo: {name: illustrative}\nheadless:\n  - steps:\n      \
             - action: navigate\n        args: {url: '{{BaseURL}}/illustrative/viewer.html?doc=x'}\n\
             \x20     - action: waitload\n";
    let index = build(TemplateConfig::default(), &[t.to_owned()]);
    assert_eq!(
        ids(&index, "/illustrative/viewer.html?doc=x"),
        set(&["illustrative-headless"])
    );
}

#[test]
fn the_most_specific_shape_wins_and_a_crowd_names_nothing() {
    let general = path_template("general", "/illustrative/{{randstr}}/settings");
    let exact = path_template("exact", "/illustrative/admin/settings");
    let index = build(TemplateConfig::default(), &[general.clone(), exact]);
    assert_eq!(ids(&index, "/illustrative/admin/settings"), set(&["exact"]));
    assert_eq!(
        ids(&index, "/illustrative/other/settings"),
        set(&["general"])
    );

    // Six templates sending the same request: the request does not say which ran.
    let crowd: Vec<String> = (0..6)
        .map(|i| path_template(&format!("same-{i}"), "/illustrative/login.action"))
        .collect();
    let index = build(TemplateConfig::default(), &crowd);
    assert_eq!(ids(&index, "/illustrative/login.action"), set(&[]));
    let index = build(
        TemplateConfig {
            max_labels: 6,
            ..TemplateConfig::default()
        },
        &crowd,
    );
    assert_eq!(ids(&index, "/illustrative/login.action").len(), 6);
}

#[test]
fn adding_a_directory_sets_the_root_for_payload_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("words.txt"), "listed-word\n").unwrap();
    std::fs::write(
        dir.path().join("t.yaml"),
        "id: illustrative-listed\ninfo: {name: illustrative}\nhttp:\n  - path: \
         ['{{BaseURL}}/illustrative/{{word}}']\n    payloads: {word: words.txt}\n",
    )
    .unwrap();
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    builder.add_dir(Path::new(dir.path())).unwrap();
    let (index, _) = builder.build();
    assert_eq!(
        ids(&index, "/illustrative/listed-word"),
        set(&["illustrative-listed"])
    );
}

#[test]
fn only_the_first_bytes_of_a_target_are_matched() {
    let templates = [path_template(
        "long",
        "/plugins/distinctive-name/readme.txt",
    )];
    let target = "/plugins/distinctive-name/readme.txt";
    assert_eq!(
        ids(&build(TemplateConfig::default(), &templates), target),
        set(&["long"])
    );
    let limits = Limits {
        max_value_len: target.len() - 1,
        ..Limits::default()
    };
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), limits);
    builder.add_yaml("long.yaml", &templates[0]).unwrap();
    assert_eq!(ids(&builder.build().0, target), set(&[]));
}
