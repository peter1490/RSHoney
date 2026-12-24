//! The peak memory of reading a text that holds many gzip bodies. Alone in its binary, so that
//! the peak of the process is that of this reading.

use std::io::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsh_publish::opsec::{OpsecPolicy, REDACTED};
use rsh_publish::spellings::{MAX_DERIVED_BYTES, MAX_INFLATED, Reading};

/// The largest resident size of the process so far, in bytes (Linux).
fn peak_resident() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: usize = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// A gzip member of `MAX_INFLATED` bytes, a different one each time.
fn member(n: usize) -> Vec<u8> {
    let mut content = vec![b'a'; MAX_INFLATED];
    let tag = format!("body {n} ");
    content[..tag.len()].copy_from_slice(tag.as_bytes());
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&content).unwrap();
    e.finish().unwrap()
}

#[test]
fn many_gzip_bodies_cost_no_more_memory_than_the_budget() {
    let filter = OpsecPolicy {
        sensitive_strings: vec!["edge-fw-01".into()],
        ..OpsecPolicy::none()
    }
    .compile();
    // Hundreds of bodies of a mebibyte each, in a little over a mebibyte of text.
    let text: Vec<String> = (0..700).map(|n| STANDARD.encode(member(n))).collect();
    let text = text.join(" ");
    let before = peak_resident();

    let read = Reading::read(&text);
    assert_eq!(
        read.unread.last(),
        Some(&(0..text.len())),
        "what is past the budget is unread"
    );
    let derived: usize = read.readings.iter().skip(1).map(|r| r.text().len()).sum();
    assert!(derived <= MAX_DERIVED_BYTES, "{derived}");
    drop(read);
    assert_eq!(filter.scrub(&text), REDACTED);

    if let (Some(before), Some(after)) = (before, peak_resident()) {
        let grown = after.saturating_sub(before);
        eprintln!("the peak grew by {} MiB", grown >> 20);
        // The budget (8 MiB) with its copies and maps, not the 700 MiB the bodies hold.
        assert!(grown < 192 << 20, "the peak grew by {} MiB", grown >> 20);
    }
}
