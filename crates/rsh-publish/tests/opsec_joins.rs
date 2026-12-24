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
