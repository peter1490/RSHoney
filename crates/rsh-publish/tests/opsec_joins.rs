//! Values cut between the fields of a document: found when they are a decoy, and ordinary
//! documents stay whole, whatever short names the decoys have.

use rsh_publish::net::Cidr;
use rsh_publish::opsec::{OpsecFilter, OpsecPolicy};
use serde_json::{Value, json};

fn filter(names: &[&str], networks: &[&str]) -> OpsecFilter {
    OpsecPolicy {
        sensitive_strings: names.iter().map(|n| (*n).to_owned()).collect(),
        sensor_networks: networks.iter().map(|n| Cidr::parse(n).unwrap()).collect(),
        ..OpsecPolicy::none()
    }
    .compile()
}

#[test]
fn ordinary_documents_stay_whole_with_short_decoy_names() {
    let filter = filter(
        &["web1", "web2", "db1", "ssh2", "server01", "host2026"],
        &[],
    );
    for doc in [
        json!({"service": "web", "timestamp": "2026-12-24T05:00:00.000Z"}),
        json!({"kind": "web", "port": 1433, "count": 12}),
        json!({"technology": "mongodb", "sessions": 17}),
        json!({"protocol": "ssh", "first_seen": "2026-12-24T05:00:00.000Z", "count": 2}),
        // A name of eight characters and more is not made of a word and a number, nor of a
        // word and a time.
        json!({"role": "server", "retries": 1, "errors": 0}),
        json!(["server", 1]),
        json!({"a": "host", "b": "2026-12-24T05:00:00Z"}),
        json!({"a": "host", "b": "2026-12-24"}),
        json!({"technology": "web", "version": "1.2", "count": 1, "sessions": 2,
               "events": ["web", "1", "2"]}),
    ] {
        assert_eq!(filter.apply(&doc), doc, "{doc}");
    }
}

#[test]
fn a_wide_sensor_network_is_not_made_of_ordinary_numbers() {
    let filter = filter(&[], &["10.0.0.0/8", "fd00::/8"]);
    for doc in [
        json!({"a": 10, "b": 0, "c": 0, "d": 1}),
        json!({"version": "10.0.0", "count": 1}),
        json!(["10", "0", "0", "1"]),
    ] {
        assert_eq!(filter.apply(&doc), doc, "{doc}");
    }
}

#[test]
fn what_is_cut_between_neighbouring_values_is_still_found() {
    let filter = filter(
        &["edge-fw-01", "dc01.corp"],
        &["198.51.100.10", "10.9.9.0/24"],
    );
    for (doc, gone) in [
        (json!(["edge-", "fw-01"]), "edge-"),
        (json!({"a": "edge-", "b": "fw-01"}), "edge-"),
        // The fields may sort the other way round.
        (json!({"first": "fw-01", "second": "edge-"}), "fw-01"),
        (json!(["dc01", "corp"]), "dc01"),
        (json!(["edge", "-fw", "-01"]), "-fw"),
        (json!(["198.51.", "100.10"]), "100.10"),
        (json!(["198", "51", "100", "10"]), "198"),
        (json!({"a": 198, "b": 51, "c": 100, "d": 10}), "198"),
        (json!(["10.9.", "9.7"]), "9.7"),
        // Escaped and defanged parts.
        (json!(["edge%2D", "fw-01"]), "fw-01"),
        (json!(["198[.]51[.]", "100[.]10"]), "100[.]10"),
    ] {
        let out = filter.apply(&doc).to_string();
        assert!(!out.contains(gone), "{doc} -> {out}");
    }
}

/// Cuts that leave only hexadecimal letters on one side.
#[test]
fn an_address_cut_where_a_side_has_no_digit_is_found() {
    let filter = filter(&[], &["2001:db8::abcd", "198.51.100.10"]);
    for (doc, gone) in [
        (json!(["2001:db8::", "abcd"]), "abcd"),
        (json!(["2001:db8::ab", "cd"]), "2001"),
        (json!(["MTk4LjUxLjEwMC4", "xMA=="]), "MTk4"),
    ] {
        let out = filter.apply(&doc).to_string();
        assert!(!out.contains(gone), "{doc} -> {out}");
    }
}

/// Numbers give the most pairs that could be pieces of an address: many small arrays of them.
#[test]
fn many_small_arrays_of_numbers_stay_whole_and_cheap() {
    let filter = filter(&["edge-fw-01"], &["198.51.100.10", "10.9.9.0/24"]);
    let doc = Value::Array(vec![json!([1, 2, 3, 4, 5, 6, 7, 8]); 7500]);
    assert!(doc.to_string().len() > 130_000);
    let started = std::time::Instant::now();
    let out = filter.apply(&doc);
    let spent = started.elapsed();
    eprintln!("7500 arrays of 8 numbers: {spent:?}");
    assert_eq!(out, doc);
    assert!(spent < std::time::Duration::from_secs(120), "{spent:?}");
}

#[test]
fn an_encoded_value_cut_between_two_values_is_found() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let filter = filter(&["edge-fw-01"], &[]);
    for encoded in [
        STANDARD.encode("edge-fw-01"),
        hex::encode("edge-fw-01"),
        STANDARD.encode("the host edge-fw-01 is up"),
    ] {
        for cut in [1, encoded.len() / 2, encoded.len() - 1] {
            let doc = json!([&encoded[..cut], &encoded[cut..]]);
            let out = filter.apply(&doc);
            assert_ne!(out, doc, "{cut} of {encoded}");
        }
    }
}

/// Objects and arrays of many short values, as session lists and matrices are, cost about as
/// much as their values, and an ordinary document of any size stays whole.
#[test]
fn a_large_ordinary_document_stays_whole_and_cheap() {
    let filter = filter(&["edge-fw-01"], &["198.51.100.10"]);
    let words = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango", "uniform", "victor", "whiskey", "xray",
    ];
    let row: Value = json!(words);
    let doc = Value::Array(vec![row; 700]);
    let started = std::time::Instant::now();
    assert_eq!(filter.apply(&doc), doc);
    // In a debug build: a hang, not a slow machine, is what this catches.
    assert!(started.elapsed() < std::time::Duration::from_secs(120));
}

/// A value cut between fields is found also when a gzip member stands next to the cut that
/// expands past what a joined text may take: before it, behind it, and in three parts.
#[test]
fn a_member_that_expands_too_much_beside_a_cut_does_not_hide_it() {
    let filter = filter(&["edge-fw-01"], &["198.51.100.10"]);
    // Short enough to stand with a half of the name in the 96 bytes looked at.
    let member = expanding_member();
    assert!(member.len() <= 85, "{}", member.len());
    let pad = "plain words ".repeat(10);
    assert!(pad.len() > 96);
    let behind = |half: &str| format!("{half} {member} {pad}");
    let ahead = |half: &str| format!("{pad} {member} {half}");
    for (doc, halves) in [
        // Hexadecimal text, of a name and of an address.
        (
            json!({"a": "656467652d", "b": behind("66772d3031")}),
            ["656467652d", "66772d3031"],
        ),
        (
            json!({"a": "3139382e3531", "b": behind("2e3130302e3130")}),
            ["3139382e3531", "2e3130302e3130"],
        ),
        (
            json!({"a": ahead("656467652d"), "b": format!("66772d3031 {pad}")}),
            ["656467652d", "66772d3031"],
        ),
        // Cut by a line break.
        (json!(["edge-", behind("fw-\n01")]), ["edge-", "fw-"]),
        (
            json!([ahead("edge-"), format!("fw-\n01 {pad}")]),
            ["edge-", "fw-"],
        ),
        // In three values.
        (
            json!(["65646765", "2d66772d", behind("3031")]),
            ["65646765", "2d66772d"],
        ),
        (
            json!([format!("{member} 6564"), "67652d66772d", "3031"]),
            ["67652d66772d", "3031"],
        ),
        // As two headers.
        (
            json!({"http": {"headers": {"x-a": "656467652d", "x-b": behind("66772d3031")}}}),
            ["656467652d", "66772d3031"],
        ),
    ] {
        let out = filter.apply(&doc).to_string();
        for half in halves {
            assert!(!out.contains(half), "{half} of {doc} -> {out}");
        }
    }
    // With nothing protected across the cut, the value the member starts in goes and the
    // one beside it stays.
    assert_eq!(
        filter.apply(&json!({"a": member, "b": "POST"})),
        json!({"a": "[redacted]", "b": "POST"})
    );
}

/// The base64 of a gzip of the first 120 bytes of a gzip of 500,000 letters: some 80
/// characters that expand past what a joined text may take (to about 100,000 bytes).
fn expanding_member() -> String {
    use base64::Engine as _;
    use std::io::Write as _;
    let packed = |content: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(content).unwrap();
        gz.finish().unwrap()
    };
    let inner = packed(&[b'a'; 500_000]);
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(packed(&inner[..120]))
}

/// The cost of ordinary web requests. `cargo test --release --test opsec_joins
/// ordinary_requests_cost -- --nocapture` prints the figures the README gives.
#[test]
fn ordinary_requests_cost_little_and_stay_whole() {
    // The strict policy, which takes the `host` header out and reads the rest.
    let filter = OpsecPolicy {
        sensitive_strings: vec!["edge-fw-01".into()],
        sensor_networks: vec![Cidr::parse("198.51.100.10").unwrap()],
        ..OpsecPolicy::strict_default()
    }
    .compile();
    for (label, doc, times) in [
        ("one event, 5 headers", event(5), 40),
        ("one event, 16 headers", event(16), 40),
        (
            "100 requests of 16 headers",
            json!({"requests": (0..100).map(|i| request(16, i)).collect::<Vec<_>>()}),
            1,
        ),
    ] {
        let (started, cpu) = (std::time::Instant::now(), thread_cpu());
        for _ in 0..times {
            let out = filter.apply(&doc).to_string();
            assert!(!out.contains("redacted"), "{label}: {out}");
        }
        let spent = match (cpu, thread_cpu()) {
            (Some(a), Some(b)) => b.saturating_sub(a),
            _ => started.elapsed(),
        };
        println!(
            "{label}: {} bytes, {:.2?} of CPU each",
            doc.to_string().len(),
            spent / times
        );
        assert!(spent.as_secs() < 90, "{label}: {spent:?}");
    }
}

/// The CPU time of this thread, where the system says it.
fn thread_cpu() -> Option<std::time::Duration> {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = stat.split_whitespace().next()?.parse().ok()?;
    Some(std::time::Duration::from_nanos(nanos))
}

fn request(headers: usize, n: usize) -> serde_json::Value {
    let all = [
        ("host", "203.0.113.10"),
        (
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        ),
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        ),
        ("accept-language", "en-US,en;q=0.5"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        (
            "cookie",
            "JSESSIONID=0A1B2C3D4E5F60718293A4B5C6D7E8F9; lang=en; theme=dark",
        ),
        ("referer", "https://203.0.113.10/login?next=%2Fadmin%2F"),
        (
            "sec-ch-ua",
            "\"Google Chrome\";v=\"143\", \"Chromium\";v=\"143\", \"Not A(Brand\";v=\"24\"",
        ),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "none"),
        ("upgrade-insecure-requests", "1"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", "37"),
    ];
    let headers: serde_json::Map<String, serde_json::Value> = all
        .iter()
        .take(headers)
        .map(|(k, v)| ((*k).to_owned(), json!(v)))
        .collect();
    json!({"method": "POST", "n": n, "headers": headers})
}

fn event(headers: usize) -> serde_json::Value {
    json!({"@timestamp": "2026-12-24T05:00:00.000Z",
        "source": {"ip": "203.0.113.7", "port": 4000},
        "http": {"request": request(headers, 0)}})
}
