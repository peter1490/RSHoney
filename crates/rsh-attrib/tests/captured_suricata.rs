//! The EVE reader and the default mapping against records of real sensors
//! (`fixtures/captured-suricata`, see its `PROVENANCE.md`).

use rsh_attrib::{Contribution, IdsAlert, IdsMapping, defaults};

/// Where the identifiers of a record come from.
#[derive(Clone, Copy, Debug)]
enum Basis {
    /// Rule metadata or references.
    Structured,
    /// The rule message only.
    Message,
    /// No vulnerability named.
    Unlabelled,
}

/// Rule, vulnerabilities, basis and techniques.
type Row = (u64, &'static [&'static str], Basis, &'static [&'static str]);

use Basis::{Message, Structured, Unlabelled};

/// Suricata 7.0.10: rule metadata, no references.
const SEVEN: &[Row] = &[
    (9000001, &["CVE-2021-44228"], Structured, &["T1190"]),
    (
        9000004,
        &["CVE-2014-6271", "CVE-2014-7169"],
        Structured,
        &[],
    ),
    (9000005, &[], Unlabelled, &[]),
    (9000002, &[], Unlabelled, &["T1083"]),
    (9000003, &["CVE-2014-6271"], Message, &[]),
    (
        2036738,
        &["CVE-2021-35064", "CVE-2021-36356"],
        Structured,
        &["T1190"],
    ),
    (
        2049531,
        &["CVE-2023-26360", "CVE-2023-26359"],
        Structured,
        &["T1190"],
    ),
    (2013001, &["CVE-2002-0953"], Structured, &["T1190"]),
    (2019422, &["CVE-2014-3704"], Structured, &[]),
    (2019239, &["CVE-2014-6271"], Structured, &[]),
    (2024045, &["CVE-2017-5638"], Message, &[]),
    (2025494, &["CVE-2018-7600"], Message, &[]),
    (2016935, &[], Unlabelled, &["T1190"]),
    (2011565, &[], Unlabelled, &["T1190"]),
    (2049400, &[], Unlabelled, &[]),
    (2009714, &[], Unlabelled, &[]),
];

/// Suricata 8.0.8: rule metadata and references written as URLs.
const EIGHT: &[Row] = &[
    (9000002, &[], Unlabelled, &["T1083"]),
    (9000003, &["CVE-2014-6271"], Message, &[]),
    (9000001, &["CVE-2021-44228"], Structured, &["T1190"]),
    (
        9000004,
        &["CVE-2014-6271", "CVE-2014-7169"],
        Structured,
        &[],
    ),
    (9000005, &[], Unlabelled, &[]),
    (
        2036738,
        &["CVE-2021-35064", "CVE-2021-36356"],
        Structured,
        &["T1190"],
    ),
    (
        2049531,
        &["CVE-2023-26360", "CVE-2023-26359"],
        Structured,
        &["T1190"],
    ),
    (2012998, &["CVE-2002-0953"], Structured, &["T1190"]),
    (2033985, &["CVE-2017-7504"], Structured, &["T1190"]),
    (2019422, &["CVE-2014-3704"], Structured, &[]),
    // The metadata names nothing: the CVE is that of a reference URL.
    (2025494, &["CVE-2018-7600"], Structured, &[]),
    (2027712, &["CVE-2019-11580"], Structured, &[]),
    (2016935, &[], Unlabelled, &["T1190"]),
    (2053461, &[], Unlabelled, &["T1190"]),
    (2011768, &[], Unlabelled, &[]),
    (2017260, &[], Unlabelled, &[]),
];

fn read(name: &str) -> Vec<IdsAlert> {
    let path = format!(
        "{}/tests/fixtures/captured-suricata/{name}.eve.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(path).unwrap();
    let (alerts, errors) = IdsAlert::parse_eve_lines(&data, 1000);
    assert!(errors.is_empty(), "{errors:?}");
    alerts
}

fn check(name: &str, rows: &[Row]) -> Vec<(IdsAlert, Contribution)> {
    let alerts = read(name);
    assert_eq!(alerts.len(), rows.len());
    alerts
        .into_iter()
        .zip(rows)
        .map(|(a, (sid, vulns, basis, techniques))| {
            assert_eq!(a.sid, *sid, "{name}");
            let c = IdsMapping::default().contribution(&a).unwrap();
            assert_eq!(c.vulns, *vulns, "{name} {sid}");
            assert_eq!(c.techniques, *techniques, "{name} {sid}");
            let want = match basis {
                Structured => defaults::IDS_STRUCTURED_CONFIDENCE,
                Message => defaults::IDS_MESSAGE_CONFIDENCE,
                Unlabelled => defaults::IDS_UNLABELLED_CONFIDENCE,
            };
            assert!((c.confidence - want).abs() < 1e-9, "{name} {sid}");
            (a, c)
        })
        .collect()
}

#[test]
fn records_of_suricata_7() {
    for (a, _) in check("suricata-7.0.10", SEVEN) {
        // The fields the join uses are all there.
        assert!(a.ts_ms.is_some() && a.flow_id.is_some());
        assert!(a.src_ip.is_some() && a.dest_ip.is_some());
        assert_eq!(a.proto.as_deref(), Some("tcp"));
        assert!(a.http_url.is_some() && a.http_method.is_some());
        assert!(a.references.is_empty(), "this version writes none");
    }
}

#[test]
fn records_of_suricata_8() {
    let out = check("suricata-8.0.8", EIGHT);
    let of = |sid: u64| out.iter().find(|(a, _)| a.sid == sid).unwrap();
    // A CVE reference URL is read, not passed on as a link.
    let (a, c) = of(9000001);
    assert_eq!(
        a.references,
        vec!["https://cve.mitre.org/cgi-bin/cvename.cgi?name=2021-44228".to_owned()]
    );
    assert!(c.references.is_empty());
    // Any other URL stays a reference.
    let (a, c) = of(9000002);
    assert_eq!(c.references, a.references);
    assert_eq!(c.references.len(), 1);
}
