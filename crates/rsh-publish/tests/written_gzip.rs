//! Gzip bodies as real writers escape bytes: what Python wrote for some (captured, see
//! `fixtures/captured-python-3.13.18/PROVENANCE.md`), and what Rust's own writers and
//! `serde_json` write for any body.

use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;
use proptest::prelude::*;
use rsh_publish::opsec::{OpsecFilter, OpsecPolicy, REDACTED};
use serde_json::Value;

const NAME: &str = "edge-fw-01";

fn filter() -> OpsecFilter {
    let mut policy = OpsecPolicy::none();
    policy.sensitive_strings = vec![NAME.into()];
    policy.compile()
}

#[test]
fn what_python_writes_for_a_gzip_body_is_read() {
    let f = filter();
    let rows = include_str!("fixtures/captured-python-3.13.18/written-gzip.jsonl");
    let mut read = 0;
    for line in rows.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        assert!(row["body"].as_str().unwrap().contains(NAME));
        // How many characters stand before and after the bytes of the body in each form:
        // `b'…'` or `b"…"`, `"…"`, nothing.
        for (form, before, after) in [
            ("repr", 2, 1),
            ("json_ascii", 1, 1),
            ("json_unicode", 1, 1),
            ("quote_plus", 0, 0),
            ("quote", 0, 0),
        ] {
            let written = row[form].as_str().unwrap();
            assert!(!written.contains(NAME), "{form}: the name is compressed");
            let out = f.scrub(&format!("body={written} end"));
            let (open, close) = (&written[..before], &written[written.len() - after..]);
            assert_eq!(
                out,
                format!("body={open}{REDACTED}{close} end"),
                "{written}"
            );
            read += 1;
        }
    }
    assert_eq!(read, 24 * 5);
}

fn gzip(content: &[u8], level: u32) -> Vec<u8> {
    let mut out = GzEncoder::new(Vec::new(), Compression::new(level));
    out.write_all(content).unwrap();
    out.finish().unwrap()
}

/// `bytes` as each writer spells them, without the quotes around them.
fn written(bytes: &[u8]) -> [(&'static str, String); 4] {
    let unquoted = |s: String| s[1..s.len() - 1].to_owned();
    let text: String = bytes.iter().map(|b| char::from(*b)).collect();
    let percent = bytes
        .iter()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(*b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    [
        ("escape_ascii", bytes.escape_ascii().to_string()),
        ("debug", unquoted(format!("{text:?}"))),
        (
            "serde_json",
            unquoted(serde_json::to_string(&text).unwrap()),
        ),
        ("percent", percent),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_gzip_body_is_read_however_a_real_writer_escapes_it(
        before in "[ -~\\n]{0,160}",
        after in "[ -~\\n]{0,160}",
        level in 1u32..=9,
    ) {
        let body = format!("{before} {NAME} {after}");
        let packed = gzip(body.as_bytes(), level);
        // Stored as it is, the name needs no decompression to be found.
        prop_assume!(!packed.windows(NAME.len()).any(|w| w == NAME.as_bytes()));
        let f = filter();
        for (writer, text) in written(&packed) {
            prop_assume!(!text.contains(NAME));
            let out = f.scrub(&format!("body {text} end"));
            prop_assert_eq!(out, format!("body {REDACTED} end"), "{}: {}", writer, text);
        }
    }
}
