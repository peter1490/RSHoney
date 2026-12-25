// UNVERIFIED — not captured from a reference system
//
// The templates here are illustrative: written for these tests, about no real product. Their
// request lines have the forms that traversal checks of many products take.

use rsh_attrib::{
    HttpObservation, Limits, Observation, TemplateConfig, TemplateIndex, TemplateIndexBuilder,
};

fn template(number: usize, path: &str) -> String {
    format!(
        "id: CVE-2099-{number:04}\ninfo:\n  name: illustrative\n  classification: {{cve-id: \
         CVE-2099-{number:04}}}\n  metadata: {{product: illustrative-{number}}}\nhttp:\n  - path: \
         ['{{{{BaseURL}}}}{path}']\n"
    )
}

fn build(paths: &[String]) -> TemplateIndex {
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    for (i, p) in paths.iter().enumerate() {
        builder
            .add_yaml(&format!("{i}.yaml"), &template(i, p))
            .unwrap();
    }
    builder.build().0
}

/// The labels' template ids, vulnerabilities and products.
fn labels(index: &TemplateIndex, target: &str) -> (usize, Vec<String>, Vec<String>) {
    let obs = Observation {
        protocol: "http".into(),
        http: Some(HttpObservation {
            method: "GET".into(),
            target: target.as_bytes().to_vec(),
            ..HttpObservation::default()
        }),
        ..Observation::default()
    };
    let found = index.match_observation(&obs);
    let count = found.len();
    let vulns = found.iter().flat_map(|c| c.vulns.clone()).collect();
    let products = found.into_iter().filter_map(|c| c.product).collect();
    (count, vulns, products)
}

/// Traversal checks: `(step, how many, file)`.
fn traversal_paths() -> Vec<String> {
    [
        ("%2e%2e/", 2, "etc/passwd"),
        ("%2e%2e%2f", 3, "etc%2fpasswd"),
        ("../", 4, "etc/passwd"),
        ("../", 5, "etc/passwd"),
        ("../", 6, "etc/passwd"),
        ("%2e%2e%2f", 6, "etc/passwd"),
        ("%2e%2e/", 7, "etc/passwd"),
        ("..%2f", 12, "etc/passwd"),
        ("../", 13, "etc/passwd"),
        ("..%2f", 16, "etc/passwd"),
        ("%2e%2e/", 2, "windows/win.ini"),
    ]
    .iter()
    .map(|(step, n, file)| format!("/{}{file}", step.repeat(*n)))
    // `cgi-bin` is in many templates, as in a real set.
    .chain(["/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd".to_owned()])
    .chain((0..6).map(|i| format!("/cgi-bin/illustrative-{i}.cgi")))
    .collect()
}

/// No depth and no form of a traversal to a well-known file names a vulnerability or a
/// product: among many templates, whose shared words name nothing, and in a directory so
/// small that every word is rare.
#[test]
fn a_traversal_to_a_well_known_file_names_nothing() {
    let all = traversal_paths();
    let few: Vec<String> = all.iter().take(3).cloned().collect();
    for paths in [all, few] {
        let index = build(&paths);
        let mut labelled = 0usize;
        for n in 1..=17 {
            for (prefix, step, file) in [
                ("/", "../", "etc/passwd"),
                ("/", "%2e%2e/", "etc/passwd"),
                ("/", "..%2f", "etc/passwd"),
                ("/", "%2e%2e%2f", "etc%2fpasswd"),
                ("/app/", "%2e%2e/", "etc/passwd"),
                ("/%00", "../", "etc/passwd"),
                ("/////////", "../", "etc/passwd"),
                ("/", "%252e%252e%252f", "etc/passwd"),
                ("/", "%2e%2e/", "windows/win.ini"),
                ("/cgi-bin/", "%2e%2e/", "etc/passwd"),
                ("/cgi-bin/", "../", "etc/passwd"),
            ] {
                let target = format!("{prefix}{}{file}", step.repeat(n));
                let (count, vulns, products) = labels(&index, &target);
                labelled += count;
                assert!(
                    vulns.is_empty() && products.is_empty(),
                    "{} templates, {target}: {vulns:?} {products:?}",
                    paths.len()
                );
            }
        }
        assert!(
            labelled > 0 || paths.len() > 3,
            "nothing was matched at all"
        );
    }
}

/// What has something of its own still names its check: a path, a parameter, or a
/// half-encoded dot segment that exploits one server's decoding.
#[test]
fn a_traversal_with_something_of_its_own_names_its_check() {
    let mut paths = vec![
        "/illustrative-plugin/get.php?f=../../../etc/passwd".to_owned(),
        "/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd".to_owned(),
    ];
    // `cgi-bin`, `etc` and `passwd` are in many templates.
    paths.extend((0..8).map(|i| format!("/cgi-bin/illustrative-{i}.cgi?f=/etc/passwd")));
    let index = build(&paths);
    for (target, cve) in [
        (
            "/illustrative-plugin/get.php?f=../../../etc/passwd",
            "CVE-2099-0000",
        ),
        (
            "/shop/illustrative-plugin/get.php?f=../../../etc/passwd",
            "CVE-2099-0000",
        ),
        ("/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd", "CVE-2099-0001"),
    ] {
        assert_eq!(labels(&index, target).1, [cve], "{target}");
    }
}

/// A base path holds no dot segment, NUL or empty segment.
#[test]
fn a_base_path_does_not_cover_a_traversal() {
    let index = build(&["/illustrative-plugin/backup.conf".to_owned()]);
    for target in [
        "/illustrative-plugin/backup.conf",
        "/app/v2/illustrative-plugin/backup.conf",
        "//illustrative-plugin/backup.conf",
    ] {
        assert_eq!(labels(&index, target).1, ["CVE-2099-0000"], "{target}");
    }
    for target in [
        "/%00/illustrative-plugin/backup.conf",
        "/a/../illustrative-plugin/backup.conf",
        "/..%2f..%2fillustrative-plugin/backup.conf",
        "/a//b/illustrative-plugin/backup.conf",
    ] {
        assert_eq!(labels(&index, target).0, 0, "{target}");
    }
}
