//! What the spelling reader must not let pass, and what reading it may cost: gzip members
//! behind bytes that look like their start, budgets that run out, long punycode labels. Only
//! the public API is used.

use std::io::Write as _;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use proptest::prelude::*;
use rsh_publish::opsec::{OpsecFilter, OpsecPolicy, REDACTED};
use rsh_publish::spellings::{MAX_DERIVED_BYTES, Reading, needle_spans};

const NAME: &str = "edge-fw-01";

fn filter() -> OpsecFilter {
    OpsecPolicy {
        sensitive_strings: vec![NAME.into()],
        ..OpsecPolicy::none()
    }
    .compile()
}

fn gzip(content: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(content).unwrap();
    e.finish().unwrap()
}

/// The gzip member that holds the name, and how each way of writing bytes spells it.
fn body() -> Vec<u8> {
    gzip(format!("the host is {NAME} ok").as_bytes())
}

fn escaped(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

fn percent(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("%{b:02x}")).collect()
}

/// Whether anything the scrubbed text still holds inflates to the name: its raw bytes as
/// written in `written`.
fn leaks(filter: &OpsecFilter, text: &str, written: &str) -> bool {
    let out = filter.scrub(text);
    // The start of the body is what a reader needs.
    let start: String = written.chars().take(written.len().min(40)).collect();
    out.contains(&start)
}

/// The start of a member, cut off or damaged, in several ways a text writes it.
const FALSE_STARTS: [&str; 7] = [
    "\\x1f\\x8b ",
    "\\x1f\\x8b\\x00 ",
    "\\x1f\\x8b\\x08\\x00 ",
    "\\x1f\\x8b\\x08\\x08\\x00\\x00\\x00\\x00\\x00\\x03 ",
    "\\u001f\\u008b ",
    "%1f%8b ",
    "\u{1f}\u{8b} ",
];

#[test]
fn a_gzip_body_behind_a_false_start_is_read() {
    let filter = filter();
    let body = body();
    for written in [escaped(&body), percent(&body)] {
        assert!(!leaks(&filter, &written, &written), "alone");
        for false_start in FALSE_STARTS {
            for count in [1, 15, 16, 17, 40] {
                let text = format!("{}{written} end", false_start.repeat(count));
                assert!(
                    !leaks(&filter, &text, &written),
                    "{count} of {false_start:?}: {}",
                    filter.scrub(&text)
                );
            }
        }
    }
}

#[test]
fn a_gzip_body_behind_more_starts_than_the_budget_reads_is_unread() {
    let filter = filter();
    let written = escaped(&body());
    // Every one of these looks like a header and costs an attempt: at some point the budget
    // is gone, and what is left of the text is unread.
    let text = format!(
        "{}{written}",
        "\\x1f\\x8b\\x08\\x00\\x00\\x00\\x00\\x00 ".repeat(40_000)
    );
    assert!(!leaks(&filter, &text, &written));
}

/// Bytes that are no gzip member, or are one with more after it, inside an encoded run.
#[test]
fn what_follows_a_gzip_start_inside_an_encoded_run_is_read() {
    let filter = filter();
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // The name itself after the two bytes of a start.
    cases.push([b"\x1f\x8b ".as_slice(), NAME.as_bytes()].concat());
    cases.push([b"\x1f\x8b\x08\x00".as_slice(), NAME.as_bytes()].concat());
    // A whole member, then plain text.
    cases.push([gzip(b"nothing"), format!(" {NAME} ").into_bytes()].concat());
    // Two members one after the other, as `cat a.gz b.gz` writes them.
    cases.push([gzip(b"nothing"), body()].concat());
    // A member after other bytes, and one inside another.
    cases.push([b"POST / HTTP/1.1\r\n\r\n".as_slice(), &body()].concat());
    cases.push(gzip(&body()));
    for bytes in cases {
        for text in [STANDARD.encode(&bytes), hex::encode(&bytes)] {
            let out = filter.scrub(&format!("data={text};"));
            assert!(!out.contains(&text), "{bytes:?}: {out}");
        }
    }
}

proptest! {
    /// Whatever starts, whole or not, stand before a body that holds the name, it never
    /// passes.
    #[test]
    fn no_marker_bytes_before_a_body_let_it_pass(
        before in proptest::collection::vec(
            prop_oneof![
                Just("\\x1f\\x8b".to_owned()),
                Just("\\x1f\\x8b\\x08".to_owned()),
                Just("\\x1f\\x8b\\x08\\x04".to_owned()),
                Just("\\x1f\\x8b\\x08\\x10".to_owned()),
                Just("%1f%8b%08".to_owned()),
                Just("\\x00".to_owned()),
                Just("\\xff".to_owned()),
                "[ a-z0-9]{0,6}",
            ],
            0..24,
        ),
        after in "[ a-z0-9]{0,12}",
    ) {
        let written = escaped(&body());
        let text = format!("{}{written}{after}", before.concat());
        prop_assert!(!leaks(&filter(), &text, &written), "{text}");
    }
}

/// The reader's budget may run out exactly: what was then not looked at is unread.
#[test]
fn a_budget_used_up_exactly_leaves_the_rest_unread() {
    let filter = filter();
    let encoded = STANDARD.encode(format!("x {NAME}"));
    // Undoing the one escape takes exactly the budget: the base64 is never decoded.
    for extra in [0usize, 1] {
        let length = MAX_DERIVED_BYTES + 2 - extra;
        let text = format!("%41{}{encoded}", " ".repeat(length - 3 - encoded.len()));
        assert!(
            !filter.scrub(&text).contains(&encoded),
            "length {length}: the name passed"
        );
    }
}

/// `Reading::all` cannot say that it left something out, so it must read at least what
/// escaping and encodings give, however long the text is. Its callers have no `unread`.
#[test]
fn all_readings_are_read_of_a_long_text() {
    let encoded = STANDARD.encode(format!("the name is {NAME} ok"));
    let text = format!("{encoded} {}", "%2541 ".repeat(1_500_000));
    let found = Reading::all(&text)
        .iter()
        .any(|r| !needle_spans(r.text(), &[NAME]).is_empty());
    assert!(found, "the name was not read");
}

/// A punycode label longer than a label may be is not decoded: decoding it costs the square
/// of its length.
#[test]
fn a_label_longer_than_dns_allows_is_not_read_as_punycode() {
    let found = |text: &str, needle: &str| {
        Reading::all(text)
            .iter()
            .any(|r| !needle_spans(r.text(), &[needle]).is_empty())
    };
    // 60 letters and an accent: a label of more than 63 bytes once written as `xn--`.
    let long = format!("{}é", "a".repeat(60));
    let ascii = format!("xn--{}", idna::punycode::encode_str(&long).unwrap());
    assert!(ascii.len() > 63, "{}", ascii.len());
    assert!(!found(&format!("GET http://{ascii}/"), &long));
    // The same at the limit is read.
    let short = format!("{}é", "a".repeat(50));
    let ascii = format!("xn--{}", idna::punycode::encode_str(&short).unwrap());
    assert!(ascii.len() <= 63, "{}", ascii.len());
    assert!(found(&format!("GET http://{ascii}/"), &short));

    // A very long one costs no more than its length.
    let text = format!("xn--{}", "a".repeat(400_000));
    let started = Instant::now();
    let readings = Reading::all(&text);
    assert!(!readings.is_empty());
    let took = started.elapsed();
    assert!(took < Duration::from_secs(60), "{took:?}");
}

#[test]
fn a_text_that_is_only_false_starts_stays_cheap_and_whole() {
    // Nothing looks like a header, so nothing is spent on it, and nothing is found.
    let filter = filter();
    let text = "\\x1f\\x8b ".repeat(20_000);
    assert_eq!(filter.scrub(&text), text);
    assert_ne!(filter.scrub(&text), REDACTED);
}

/// An address after more colon groups than any address has is still found.
#[test]
fn an_address_after_many_colon_groups_is_found() {
    let filter = OpsecPolicy {
        sensor_networks: vec![rsh_publish::net::Cidr::parse("2001:db8::20").unwrap()],
        ..OpsecPolicy::none()
    }
    .compile();
    for groups in [1, 15, 16, 17, 40, 400] {
        for after in ["", ".", ":443", ".443"] {
            let text = format!("{}2001:db8::20{after}", "a:".repeat(groups));
            let out = filter.scrub(&text);
            assert!(!out.contains("2001:db8::20"), "{groups} {after:?}: {out}");
        }
    }
}

/// A member written among the characters of a text is read for so many bytes; one that goes
/// on past them is unread, not taken for read.
#[test]
fn a_written_member_longer_than_is_read_is_unread() {
    // Empty stored blocks, as many as a member may be long and more, then the name.
    let mut member = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    for _ in 0..215_000 {
        member.extend_from_slice(&[0, 0, 0, 0xff, 0xff]);
    }
    let name = format!("host {NAME}");
    let mut deflate = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    deflate.write_all(name.as_bytes()).unwrap();
    member.extend(deflate.finish().unwrap());
    let mut crc = flate2::Crc::new();
    crc.update(name.as_bytes());
    member.extend(crc.sum().to_le_bytes());
    member.extend(u32::try_from(name.len()).unwrap().to_le_bytes());
    assert!(member.len() > rsh_publish::spellings::MAX_INFLATED + 1024);

    let text = format!("body={}", percent(&member));
    let read = Reading::read(&text);
    assert!(
        read.unread
            .iter()
            .any(|r| r.start <= 5 && r.end == text.len()),
        "{:?}",
        read.unread
    );
    assert_eq!(filter().scrub(&text), format!("body={REDACTED}"));
}
