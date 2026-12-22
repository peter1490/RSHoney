//! Padding must never lower a score: whatever is put in front of a payload, it is either
//! still analysed, or the request is marked as not analysed in full and scored for it.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_novelty::UpdateKind;

/// Shapes that several extractors see: traversal and injection, wrapped serialised data.
const PAYLOADS: [&str; 3] = [
    "../../../../etc/passwd;id|sh",
    "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3Rvcg==",
    "' UNION SELECT password FROM users-- ",
];

#[derive(Clone, Copy, Debug)]
enum Padding {
    /// That many parameters (parts, pairs, members) in front.
    Parameters(usize),
    /// One parameter of that many KiB in front.
    Large(usize),
    /// That many header lines in front of the one before the body.
    Headers(usize),
    /// That many query pairs on the request line.
    Query(usize),
    /// That many base64-looking words in front, inside the payload's own value.
    Words(usize),
    /// That many bytes of plain text in front, inside the payload's own value.
    Inside(usize),
}

#[derive(Clone, Copy, Debug)]
enum Carrier {
    Multipart,
    Form,
    Text,
}

fn request(carrier: Carrier, payload: &str, padding: Option<Padding>) -> Vec<u8> {
    let mut before: Vec<(String, String)> = Vec::new();
    let mut headers = String::new();
    let mut target = "/in".to_owned();
    let mut value = payload.to_owned();
    match padding {
        Some(Padding::Parameters(n)) => {
            before.extend((0..n).map(|i| (format!("a{i}"), "1".to_owned())));
        }
        Some(Padding::Large(kib)) => before.push(("pad".into(), "a ".repeat(kib * 512))),
        Some(Padding::Headers(n)) => {
            headers = (0..n).map(|i| format!("X-P{i}: 1\r\n")).collect();
        }
        Some(Padding::Query(n)) => {
            let pairs: Vec<String> = (0..n).map(|i| format!("q{i}=1")).collect();
            target = format!("/in?{}", pairs.join("&"));
        }
        Some(Padding::Words(n)) => value = format!("{}{payload}", "QUFBQUFBQUFBQUFB ".repeat(n)),
        Some(Padding::Inside(n)) => value = format!("{}{payload}", "x ".repeat(n / 2)),
        None => {}
    }
    let (content_type, body) = match carrier {
        Carrier::Multipart => {
            let part = |n: &str, v: &str| {
                format!("--b\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\n{v}\r\n")
            };
            let mut body: String = before.iter().map(|(n, v)| part(n, v)).collect();
            body.push_str(&part("cmd", &value));
            body.push_str("--b--\r\n");
            ("multipart/form-data; boundary=b", body)
        }
        Carrier::Form => {
            let mut body: String = before.iter().map(|(n, v)| format!("{n}={v}&")).collect();
            body.push_str(&format!("cmd={value}"));
            ("application/x-www-form-urlencoded", body)
        }
        Carrier::Text => {
            let mut body: String = before.iter().map(|(n, v)| format!("{n} {v}\n")).collect();
            body.push_str(&value);
            ("text/plain", body)
        }
    };
    format!(
        "POST {target} HTTP/1.1\r\nHost: d\r\n{headers}Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Score total and whether the request was marked as not analysed in full.
fn assess(raw: &[u8]) -> (f64, bool) {
    let ctx = Ctx::new("example-app", "198.51.100.7").pre_auth();
    let (analysis, score) = engine().assess(&http("o", 1, raw, &ctx));
    (score.total, analysis.truncated)
}

fn padding() -> impl Strategy<Value = Padding> {
    prop_oneof![
        (1usize..700).prop_map(Padding::Parameters),
        Just(Padding::Parameters(5_000)),
        (1usize..1_500).prop_map(Padding::Large),
        (1usize..400).prop_map(Padding::Headers),
        (1usize..400).prop_map(Padding::Query),
        (1usize..1_500).prop_map(Padding::Words),
        (1usize..100_000).prop_map(Padding::Inside),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn padding_never_lowers_a_score(
        payload in 0..PAYLOADS.len(),
        carrier in prop_oneof![Just(Carrier::Multipart), Just(Carrier::Form), Just(Carrier::Text)],
        padding in padding(),
    ) {
        let payload = PAYLOADS[payload];
        let (plain, truncated) = assess(&request(carrier, payload, None));
        prop_assert!(!truncated);
        let (padded, truncated) = assess(&request(carrier, payload, Some(padding)));
        prop_assert!(
            padded >= plain - 1e-6,
            "{carrier:?} {padding:?}: {plain} -> {padded} (truncated {truncated})"
        );
    }
}

/// The reviewed case and its neighbours, at the sizes where each cap starts to bite.
#[test]
fn padding_at_every_cap_never_lowers_a_score() {
    let mut cases = vec![
        Padding::Large(70),
        Padding::Large(1_100),
        Padding::Inside(70_000),
        Padding::Words(20),
        Padding::Words(1_100),
    ];
    for n in [15, 63, 64, 65, 200, 255, 256, 300, 600, 5_000] {
        cases.extend([
            Padding::Parameters(n),
            Padding::Headers(n),
            Padding::Query(n),
        ]);
    }
    let mut worst = Vec::new();
    for carrier in [Carrier::Multipart, Carrier::Form, Carrier::Text] {
        for payload in PAYLOADS {
            let (plain, _) = assess(&request(carrier, payload, None));
            for padding in &cases {
                let (padded, truncated) = assess(&request(carrier, payload, Some(*padding)));
                if padded < plain - 1e-6 {
                    worst.push(format!(
                        "{carrier:?} {padding:?}: {plain} -> {padded} (truncated {truncated})"
                    ));
                }
            }
        }
    }
    assert!(worst.is_empty(), "{worst:#?}");
}

#[test]
fn a_padded_candidate_says_so() {
    let ctx = Ctx::new("example-app", "198.51.100.7").pre_auth();
    for (n, marked) in [(1, false), (5_000, true)] {
        let mut e = engine();
        let raw = request(
            Carrier::Multipart,
            PAYLOADS[0],
            Some(Padding::Parameters(n)),
        );
        let updates = e.observe(&http("o", 1, &raw, &ctx));
        let created = updates
            .iter()
            .find(|u| matches!(u.kind, UpdateKind::Created { .. }))
            .expect("a candidate");
        let candidate = e.candidate(&created.candidate).unwrap();
        assert_eq!(candidate.truncated, marked, "{n}");
        assert!(candidate.score.total >= e.config().scoring.queue_threshold);
    }
}

/// A header of names no parser reads in full does not switch decoding off unnoticed.
#[test]
fn more_coding_names_than_are_read_are_reported() {
    let body = "cmd=1";
    let codings = "identity, ".repeat(40);
    let raw = format!(
        "POST /in HTTP/1.1\r\nHost: d\r\nContent-Encoding: {codings}gzip\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\n{body}"
    );
    assert!(assess(raw.as_bytes()).1);
}

/// The payload itself behind the padding, where the cap that drops it is its own.
#[test]
fn a_payload_behind_more_than_is_read_is_still_scored_for() {
    let encoded = "..%2f..%2f..%2f..%2fetc%2fpasswd%3bid%7csh";
    let get = |query: &str, headers: &str| {
        format!("GET /in?{query} HTTP/1.1\r\nHost: d\r\n{headers}\r\n").into_bytes()
    };
    let part = |headers: &str, value: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"cmd\"\r\n{headers}\r\n{value}\r\n")
    };
    let multipart = |body: String| {
        format!(
            "POST /in HTTP/1.1\r\nHost: d\r\nContent-Type: multipart/form-data; boundary=b\r\n\
             Content-Length: {}\r\n\r\n{body}--b--\r\n",
            body.len() + 7
        )
        .into_bytes()
    };
    // Base64 of `../../../../etc/passwd;id|sh`, which only a part's own coding reveals.
    let wrapped = "Li4vLi4vLi4vLi4vZXRjL3Bhc3N3ZDtpZHxzaA==";
    let coding = "Content-Transfer-Encoding: base64\r\n";
    let header_line = |n: usize| "X-P: 1\r\n".repeat(n);
    let cases = [
        (
            "query",
            get(&format!("cmd={encoded}"), ""),
            get(&format!("{}cmd={encoded}", "a&".repeat(300)), ""),
        ),
        (
            "header",
            get("a", &format!("X-Cmd: {encoded}\r\n")),
            get("a", &format!("{}X-Cmd: {encoded}\r\n", header_line(300))),
        ),
        (
            "part after the last one split",
            multipart(part(coding, wrapped)),
            multipart(part("", "1").repeat(70) + &part(coding, wrapped)),
        ),
        (
            "coding after the last part header read",
            multipart(part(coding, wrapped)),
            multipart(part(&(header_line(30) + coding), wrapped)),
        ),
    ];
    for (name, plain, padded) in cases {
        let (plain, truncated) = assess(&plain);
        assert!(!truncated, "{name}");
        let (padded, truncated) = assess(&padded);
        assert!(
            truncated && padded >= plain - 1e-6,
            "{name}: {plain} -> {padded}"
        );
    }
}

#[test]
fn what_the_caller_cut_off_counts_like_any_other_cap() {
    let ctx = Ctx::new("example-app", "198.51.100.7").pre_auth();
    let raw = request(Carrier::Form, "1", None);
    let mut obs = http("o", 1, &raw, &ctx);
    let (_, whole) = engine().assess(&obs);
    obs.cut = true;
    let (analysis, cut) = engine().assess(&obs);
    assert!(analysis.truncated && cut.total > whole.total);
}
