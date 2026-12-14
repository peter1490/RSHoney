//! False-positive measurement: random bytes, log-like text, and — the worst case —
//! strings that parse perfectly as each carrier's format but were never minted.
//! Run with `--nocapture` to see the measured rates.

mod common;

use common::*;
use rsh_base::Env;

#[test]
fn no_trips_on_random_bytes_and_text() {
    let env = env(41);
    let m = minter(env.as_ref());
    let scanner = m.scanner(env.clone());

    let mut random = vec![0u8; 4 << 20];
    env.fill_random(&mut random);
    let r1 = scanner.scan(&random);

    // Printable noise: words from the same synthetic lists the password kinds use, hex and
    // base64 blobs, key=value pairs, separators.
    let w = words(2, 4096, 0);
    let mut text = Vec::with_capacity(4 << 20);
    let mut r = [0u8; 8];
    while text.len() < (4 << 20) {
        env.fill_random(&mut r);
        let word = &w[usize::from(u16::from_be_bytes([r[0], r[1]])) % w.len()];
        match r[2] % 8 {
            0 => text.extend(
                format!(
                    "{}{}{:04}!",
                    capitalise(word),
                    capitalise(&w[usize::from(r[3]) * 13 % w.len()]),
                    u16::from_be_bytes([r[4], r[5]]) % 10_000
                )
                .bytes(),
            ),
            1 => text.extend(hex::encode(r).bytes()),
            2 => text.extend(b64(&hex::encode(r)).bytes()),
            3 => text.extend(
                format!(
                    "user={word}.{}{:02}",
                    w[usize::from(r[6]) % w.len()],
                    r[7] % 100
                )
                .bytes(),
            ),
            4 => text.extend(
                format!(
                    "{}-{}{:03}",
                    word,
                    w[usize::from(r[3]) % w.len()],
                    u16::from(r[4]) % 1000
                )
                .bytes(),
            ),
            _ => text.extend(word.bytes()),
        }
        text.push(if r[7] % 11 == 0 { b'\n' } else { b' ' });
    }
    let r2 = scanner.scan(&text);
    eprintln!(
        "random bytes: {} bytes, {} candidates, {} verifications, {} trips",
        r1.stats.bytes,
        r1.stats.candidates,
        r1.stats.verifications,
        r1.trips.len()
    );
    eprintln!(
        "noise text:   {} bytes, {} candidates, {} verifications, {} trips",
        r2.stats.bytes,
        r2.stats.candidates,
        r2.stats.verifications,
        r2.trips.len()
    );
    assert!(r1.trips.is_empty(), "{:?}", r1.trips);
    assert!(r2.trips.is_empty(), "{:?}", r2.trips);
    assert!(
        r2.stats.verifications > 10_000,
        "corpus should exercise verification"
    );
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}

/// Every free-text carrier, fed format-valid strings that were never minted.
#[test]
fn format_valid_non_tokens_measured_rate() {
    let env = env(42);
    let m = minter(env.as_ref());
    let scanner = m.scanner(env.clone());
    let mut total = 0u64;
    let mut observed = 0u64;
    let mut expected = 0f64;
    for id in m.kind_ids() {
        let kind = m.kind(id).unwrap().clone();
        for c in kind.carriers() {
            let Some(f) = c.domain.format() else { continue };
            let layout = m.layout(id, &c.role).unwrap();
            // More samples where the tag is short (that is where false positives would show).
            let n: u64 = if layout.tag_bits <= 32 { 20_000 } else { 2_000 };
            let mut hits = 0u64;
            for _ in 0..n {
                let v = random_below(env.as_ref(), f.size());
                let s = f.render(&v).unwrap();
                if scanner
                    .verify_candidate(id, &c.role, s.as_bytes())
                    .is_some()
                {
                    hits += 1;
                }
            }
            // A random value opens only if the deciphered value is below 2^capacity and the
            // tag matches: probability ≤ 2^-tag.
            let p = 2f64.powi(-(layout.tag_bits as i32));
            expected += p * n as f64;
            total += n;
            observed += hits;
            eprintln!(
                "{id:>18}/{:<18} tier {:?} tag {:>3} bits: {hits}/{n} (bound {:.2e} per candidate)",
                c.role, layout.tier, layout.tag_bits, p
            );
        }
    }
    eprintln!(
        "format-valid non-tokens: {observed} false positives in {total} candidates (rate {:.2e}); expected ≤ {expected:.3}",
        observed as f64 / total as f64
    );
    assert!(
        observed as f64 <= (expected * 5.0).max(2.0),
        "{observed} > bound"
    );
}
