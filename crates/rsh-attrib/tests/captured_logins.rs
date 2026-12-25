//! Other clients must not be named after a check that happens to send similar requests
//! (`fixtures/captured-logins`, `fixtures/captured-product-logins` and
//! `fixtures/captured-wordpress-session`, see their `PROVENANCE.md`): hydra, ffuf, nmap,
//! curl and python-requests against ordinary login forms, APIs and a WordPress login,
//! hydra against the login forms of products that checks of the corpus log in to, and a
//! browser using a WordPress site.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsh_attrib::{
    Attributor, AttributorConfig, Contribution, HttpHeader, HttpObservation, Library, Limits,
    Observation, SourceKind, TemplateConfig, TemplateIndexBuilder,
};
use serde_json::Value;

#[path = "common/records.rs"]
mod records;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// An index over the templates of the fixtures named.
fn index(fixtures: &[&str]) -> Attributor {
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    for name in fixtures {
        let templates = fixture(name).join("templates");
        builder.set_root(&templates);
        builder.add_dir(&templates).unwrap();
    }
    let (index, report) = builder.build();
    // The templates that share these logins' words are still indexed for what is their own.
    assert!(report.loaded >= 10, "{report:?}");
    Attributor::new(Library::new(), index, AttributorConfig::default()).unwrap()
}

fn records(fixture_name: &str) -> Vec<(Value, Observation)> {
    std::fs::read_to_string(fixture(fixture_name).join("requests.jsonl"))
        .unwrap()
        .lines()
        .map(|line| {
            let record: Value = serde_json::from_str(line).unwrap();
            let obs = records::observation(&record).unwrap();
            (record, obs)
        })
        .collect()
}

fn template_contributions(index: &Attributor, obs: &Observation) -> Vec<Contribution> {
    index
        .attribute(obs)
        .contributions
        .into_iter()
        .filter(|c| c.source == SourceKind::ScannerTemplate)
        .collect()
}

fn describe(record: &Value, obs: &Observation) -> String {
    let http = obs.http.as_ref().unwrap();
    format!(
        "{} {} {}",
        record["run"].as_str().unwrap(),
        http.method,
        String::from_utf8_lossy(&http.target)
    )
}

#[test]
fn logins_of_other_clients_get_no_template_label() {
    let index = index(&["captured-logins"]);
    let mut seen = 0;
    let mut labelled = Vec::new();
    for (record, obs) in records("captured-logins") {
        let got: BTreeSet<String> = template_contributions(&index, &obs)
            .into_iter()
            .map(|c| c.id)
            .collect();
        seen += 1;
        if !got.is_empty() {
            labelled.push(format!("{}: {got:?}", describe(&record, &obs)));
        }
    }
    assert_eq!(seen, 47);
    assert_eq!(labelled, Vec::<String>::new());
}

/// Guessing a password on the login form of a product is the request a check of that
/// product sends before its exploit: it names no vulnerability. What it may name is what
/// the request itself is: the fetch of a login page, and a guess whose user and password
/// are both in the lists of `weblogic-weak-login` (the reader does not keep the pairs of a
/// `pitchfork` list together).
#[test]
fn password_guessing_on_product_forms_names_no_vulnerability() {
    let index = index(&["captured-logins", "captured-product-logins"]);
    let weblogic_passwords = [
        "weblogic",
        "weblogic1",
        "welcome1",
        "Oracle@123",
        "weblogic123",
        "12345678",
        "security",
        "password",
    ];
    let mut seen = 0;
    let mut named = Vec::new();
    let mut posts = Vec::new();
    for (record, obs) in records("captured-product-logins") {
        seen += 1;
        for c in template_contributions(&index, &obs) {
            if !c.vulns.is_empty() {
                named.push(format!(
                    "{}: {} {:?}",
                    describe(&record, &obs),
                    c.id,
                    c.vulns
                ));
            }
            let http = obs.http.as_ref().unwrap();
            if http.method == "POST" {
                let body = String::from_utf8_lossy(&http.body_prefix);
                let listed = weblogic_passwords.iter().any(|p| {
                    body == format!("j_username=admin&j_password={p}&j_character_encoding=UTF-8")
                });
                if c.id != "weblogic-weak-login" || !listed {
                    posts.push(format!("{}: {} {body}", describe(&record, &obs), c.id));
                }
            }
        }
    }
    assert_eq!(seen, 240);
    assert_eq!(named, Vec::<String>::new());
    assert_eq!(posts, Vec::<String>::new());
}

/// The same templates, on the request that carries their exploit.
#[test]
fn the_exploit_of_those_checks_is_still_named() {
    let index = index(&["captured-logins", "captured-product-logins"]);
    let request = |method: &str, target: &str, content_type: Option<&str>, body: &str| {
        let mut http = HttpObservation {
            method: method.into(),
            target: target.as_bytes().to_vec(),
            version: Some("HTTP/1.1".into()),
            body_prefix: body.as_bytes().to_vec(),
            ..HttpObservation::default()
        };
        if let Some(value) = content_type {
            http.headers
                .push(HttpHeader::new("Content-Type", value.as_bytes().to_vec()));
        }
        Observation {
            protocol: "http".into(),
            http: Some(http),
            ..Observation::default()
        }
    };
    for (cve, obs) in [
        (
            "CVE-2024-42327",
            request(
                "POST",
                "/api_jsonrpc.php",
                Some("application/json"),
                r#"{"jsonrpc":"2.0","method":"user.get","params":{"output":["userid","username"],"selectRole":["roleid","name","type","readonly AND (SELECT(SLEEP(6)))"],"userids":["1"]},"auth":"0f3c9d","id":2}"#,
            ),
        ),
        (
            "CVE-2017-3131",
            request(
                "GET",
                "/ng/fortiview/app/15832%22%20onmouseover=alert(document.domain)%20x=%22y",
                None,
                "",
            ),
        ),
    ] {
        let named: BTreeSet<String> = template_contributions(&index, &obs)
            .into_iter()
            .flat_map(|c| c.vulns)
            .collect();
        assert!(named.contains(cve), "{cve}: {named:?}");
    }
}

/// A browser using a WordPress site, visitor and administrator: not one request carries an
/// exploit, so none names a vulnerability.
#[test]
fn a_wordpress_session_names_no_vulnerability() {
    let index = index(&["captured-logins", "captured-wordpress-session"]);
    let mut seen = 0;
    let mut named = Vec::new();
    for (record, obs) in records("captured-wordpress-session") {
        seen += 1;
        for c in template_contributions(&index, &obs) {
            if !c.vulns.is_empty() {
                named.push(format!(
                    "{}: {} {:?}",
                    describe(&record, &obs),
                    c.id,
                    c.vulns
                ));
            }
        }
    }
    assert_eq!(seen, 135);
    assert_eq!(named, Vec::<String>::new());
}

/// Checks fetch files with random names to see what they have written or deleted. An
/// ordinary file in the same directory is not such a fetch.
#[test]
fn an_ordinary_file_where_a_check_fetches_a_random_one_names_no_vulnerability() {
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    // Written here: nuclei replaces the helpers with random names.
    for (id, path) in [
        ("random-cgi", "{{BaseURL}}/cgi-bin/{{randstr}}.cgi"),
        ("random-upload", "{{BaseURL}}/wp-content/uploads/{{folder}}"),
    ] {
        let text = format!(
            "id: {id}\ninfo:\n  name: {id}\n  severity: high\n  classification:\n    \
             cve-id: CVE-2099-0001\nhttp:\n  - method: GET\n    path:\n      - \"{path}\"\n"
        );
        builder.add_yaml(id, &text).unwrap();
    }
    let templates = fixture("captured-wordpress-session").join("templates");
    builder.set_root(&templates);
    builder.add_dir(&templates).unwrap();
    let (index, _) = builder.build();
    let index = Attributor::new(Library::new(), index, AttributorConfig::default()).unwrap();
    for target in [
        "/cgi-bin/index.cgi",
        "/cgi-bin/status.cgi?page=1",
        "/wp-content/uploads/2026/12/warehouse.png",
        "/wp-content/uploads/2026/12/autumn-price-list-2026.pdf",
    ] {
        let obs = Observation {
            protocol: "http".into(),
            http: Some(HttpObservation {
                method: "GET".into(),
                target: target.as_bytes().to_vec(),
                version: Some("HTTP/1.1".into()),
                ..HttpObservation::default()
            }),
            ..Observation::default()
        };
        let named: Vec<String> = template_contributions(&index, &obs)
            .into_iter()
            .flat_map(|c| c.vulns)
            .collect();
        assert_eq!(named, Vec::<String>::new(), "{target}");
    }
}

/// A check that is one fetch names its vulnerability only when fetching is all there is to
/// it: not for the page a script goes on from, a version is read from, or another check
/// fetches too.
#[test]
fn a_page_load_names_no_vulnerability_unless_fetching_it_is_the_check() {
    let template = |id: &str, path: &str, rest: &str| {
        format!(
            "id: {id}\ninfo:\n  name: {id}\n  severity: high\n  classification:\n    \
             cve-id: {id}\nhttp:\n  - method: GET\n    path:\n      - \
             \"{{{{BaseURL}}}}{path}\"\n{rest}"
        )
    };
    let version =
        "    matchers:\n      - type: dsl\n        dsl:\n          - compare_versions(v, '< 2')\n";
    let script = "javascript:\n  - code: |\n      let x = 1;\n";
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    for (id, path, rest) in [
        ("CVE-2099-2001", "/illustrative/admin/settings.backup", ""),
        (
            "CVE-2099-2002",
            "/illustrative/auth/signin-page.cgi",
            version,
        ),
        (
            "CVE-2099-2003",
            "/illustrative/vpn/portal-login.esp",
            script,
        ),
        ("CVE-2099-2004", "/illustrative/console/overview-page", ""),
        ("CVE-2099-2005", "/illustrative/console/overview-page", ""),
    ] {
        builder.add_yaml(id, &template(id, path, rest)).unwrap();
    }
    let (index, report) = builder.build();
    assert_eq!(report.loaded, 5, "{report:?}");
    let index = Attributor::new(Library::new(), index, AttributorConfig::default()).unwrap();
    let named = |target: &str| {
        let obs = Observation {
            protocol: "http".into(),
            http: Some(HttpObservation {
                method: "GET".into(),
                target: target.as_bytes().to_vec(),
                version: Some("HTTP/1.1".into()),
                ..HttpObservation::default()
            }),
            ..Observation::default()
        };
        let found = template_contributions(&index, &obs);
        assert!(!found.is_empty(), "{target}");
        found.into_iter().flat_map(|c| c.vulns).collect::<Vec<_>>()
    };
    assert_eq!(
        named("/illustrative/admin/settings.backup"),
        ["CVE-2099-2001"]
    );
    for target in [
        "/illustrative/auth/signin-page.cgi",
        "/illustrative/vpn/portal-login.esp",
        "/illustrative/console/overview-page",
    ] {
        assert_eq!(named(target), Vec::<String>::new(), "{target}");
    }
}
