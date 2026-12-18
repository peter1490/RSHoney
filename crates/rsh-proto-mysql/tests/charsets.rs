//! The `charsets` persona section: validation and the lookups the session uses. The
//! behaviour itself is compared byte for byte with the reference in `captured_mysql_8_4.rs`
//! (scenarios `charset-*`).

use rsh_proto_mysql::{CharsetEntry, Charsets, CollationEntry, MyPersona};

fn captured() -> MyPersona {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-mysql-8.4.13/persona.yaml"
    );
    let p: MyPersona =
        serde_yaml_ng::from_str(&std::fs::read_to_string(path).expect("persona readable"))
            .expect("persona parses");
    p.validate().expect("persona valid");
    p
}

#[test]
fn captured_table_lookups() {
    let p = captured();
    let cs = &p.charsets;
    assert_eq!(cs.collations.len(), 286);
    assert_eq!(cs.sets.len(), 41);
    let latin1 = cs.collation(8).expect("collation 8");
    assert_eq!(
        (latin1.charset.as_str(), latin1.name.as_str()),
        ("latin1", "latin1_swedish_ci")
    );
    assert_eq!(cs.default_of("utf8mb4"), Some((255, 4)));
    assert_eq!(cs.default_of(" LATIN1 "), Some((8, 1)));
    assert_eq!(cs.default_of("nosuch"), None);
    assert_eq!(cs.maxlen_of(45), Some(4));
    assert_eq!(cs.maxlen_of(0), None);
    assert_eq!(cs.refused_client.len(), 4);
}

#[test]
fn personas_without_the_section_still_load() {
    // The illustrative personas predate the section: it defaults to empty.
    for name in ["illustrative-mysql-alpha", "illustrative-mysql-beta"] {
        let path = format!("{}/tests/fixtures/{name}.yaml", env!("CARGO_MANIFEST_DIR"));
        let p: MyPersona =
            serde_yaml_ng::from_str(&std::fs::read_to_string(path).expect("readable"))
                .expect("parses");
        p.validate().expect("valid");
        assert_eq!(p.charsets, Charsets::default());
    }
}

#[test]
fn validation_rejects_inconsistent_tables() {
    let base = captured();
    let check = |f: &dyn Fn(&mut MyPersona), want: &str| {
        let mut p = base.clone();
        f(&mut p);
        let e = p.validate().expect_err(want);
        assert!(
            format!("{e:?}").contains(want),
            "{e:?} should mention {want}"
        );
    };
    check(
        &|p| {
            p.charsets
                .refused_client
                .insert("ucs2".into(), "no_such_error".into());
        },
        "no_such_error",
    );
    check(
        &|p| {
            p.charsets.collations.push(CollationEntry {
                id: 999,
                charset: "klingon".into(),
                name: "klingon_ci".into(),
            });
        },
        "klingon",
    );
    check(
        &|p| {
            p.charsets.sets.insert(
                "empty".into(),
                CharsetEntry {
                    default_collation: "empty_ci".into(),
                    maxlen: 1,
                },
            );
        },
        "charsets.sets.empty",
    );
    check(
        &|p| p.charsets.results_variable = Some("no_such_variable".into()),
        "results_variable",
    );
}
