//! Scanner correctness on large inputs, streaming across chunk boundaries, bounded memory.

mod common;

use common::*;
use rsh_base::Env;
use rsh_honeytoken::{Discriminator, PlacementId, ScanLimits, Token};

fn filler(env: &dyn Env, len: usize) -> Vec<u8> {
    // Log-like noise: words, numbers, hex blobs, base64 blobs, punctuation.
    let mut out = Vec::with_capacity(len + 128);
    let mut r = [0u8; 4];
    let alpha = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    while out.len() < len {
        env.fill_random(&mut r);
        let n = 3 + usize::from(r[1] % 40);
        match r[0] % 6 {
            0 => out.extend(b"GET /index.php?id="),
            1 => out.extend(b"\" status=200 bytes="),
            2 => out.extend((0..n).map(|i| {
                b"0123456789abcdef"
                    [usize::from(r[(i % 3) + 1].wrapping_mul((i as u8).wrapping_add(7))) % 16]
            })),
            _ => out.extend((0..n).map(|i| {
                alpha[usize::from(r[(i % 3) + 1].wrapping_add((i as u8).wrapping_mul(31)))
                    % alpha.len()]
            })),
        }
        out.push(if r[2] % 9 == 0 { b'\n' } else { b' ' });
    }
    out.truncate(len);
    out
}

fn plant<'a>(
    env: &dyn Env,
    tokens: &'a [Token],
    total: usize,
) -> (Vec<u8>, Vec<(usize, &'a Token)>) {
    let gap = total / (tokens.len() + 1);
    let mut buf = Vec::new();
    let mut planted = Vec::new();
    for t in tokens {
        buf.extend(filler(env, gap));
        buf.extend(b" secret=");
        planted.push((buf.len(), t));
        buf.extend(t.value.as_bytes());
        buf.push(b'\n');
    }
    buf.extend(filler(env, gap));
    (buf, planted)
}

fn tokens(m: &rsh_honeytoken::Minter, env: &dyn Env, n: u32) -> Vec<Token> {
    let kinds = [
        "session-hex32",
        "api-key",
        "pw-human",
        "jwt",
        "pem-ed25519",
        "conn-pg",
        "email",
        "hash-sha512crypt",
    ];
    (0..n)
        .map(|i| {
            let p = m.new_placement(PlacementId(i + 1), env).unwrap();
            m.mint(
                kinds[i as usize % kinds.len()],
                &p,
                &Discriminator::None,
                env,
            )
            .unwrap()
        })
        .collect()
}

#[test]
fn finds_every_planted_token_in_a_large_buffer_with_exact_offsets() {
    let env = env(31);
    let m = minter(env.as_ref());
    let toks = tokens(&m, env.as_ref(), 40);
    let (buf, planted) = plant(env.as_ref(), &toks, 3 << 20);
    let report = m.scanner(env.clone()).scan(&buf);
    for (off, t) in &planted {
        let hit = report
            .trips
            .iter()
            .find(|tr| tr.kind == t.kind && tr.placement == t.placement)
            .unwrap_or_else(|| panic!("{} at {off} missed", t.kind));
        if hit.location.exact
            && t.kind != "pem-ed25519"
            && t.kind != "jwt"
            && t.kind != "hash-sha512crypt"
            && t.kind != "conn-pg"
        {
            assert_eq!(hit.location.offset, *off as u64, "{}", t.kind);
            assert_eq!(hit.location.length, t.value.len() as u64, "{}", t.kind);
        }
    }
    let planted_ids: Vec<_> = planted
        .iter()
        .map(|(_, t)| (t.kind.clone(), t.placement))
        .collect();
    for tr in &report.trips {
        assert!(
            planted_ids.contains(&(tr.kind.clone(), tr.placement)),
            "unexpected trip {tr:?}"
        );
    }
    assert!(!report.stats.truncated, "{:?}", report.stats);
    eprintln!("3 MiB scan stats: {:?}", report.stats);
}

#[test]
fn streaming_with_tiny_windows_and_odd_chunks_matches_one_shot() {
    let env = env(32);
    let m = minter(env.as_ref());
    let toks = tokens(&m, env.as_ref(), 24);
    let (buf, planted) = plant(env.as_ref(), &toks, 400_000);
    let limits = ScanLimits {
        window_size: 4096,
        overlap: 1024,
        ..ScanLimits::default()
    };
    let scanner = m.scanner(env.clone()).with_limits(limits.clone());
    let one_shot = m.scanner(env.clone()).scan(&buf).trips;
    for chunk in [1usize, 7, 333, 4096, 10_000] {
        let mut stream = scanner.stream();
        let mut trips = Vec::new();
        for c in buf.chunks(chunk) {
            trips.extend(stream.feed(c));
            assert!(stream.buffered() <= limits.window_size + limits.overlap);
        }
        let last = stream.finish();
        trips.extend(last.trips);
        assert_eq!(last.stats.bytes, buf.len() as u64);
        let key = |t: &rsh_honeytoken::TokenTrip| (t.kind.clone(), t.placement, t.location.offset);
        let mut a: Vec<_> = trips.iter().map(key).collect();
        let mut b: Vec<_> = one_shot.iter().map(key).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "chunk size {chunk}");
        assert_eq!(a.len(), planted.len());
    }
}

#[test]
fn token_straddling_a_window_boundary_is_reported_once() {
    let env = env(33);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(1), env.as_ref()).unwrap();
    let t = m
        .mint("session-b64", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    let limits = ScanLimits {
        window_size: 1000,
        overlap: 200,
        ..ScanLimits::default()
    };
    for pos in [990usize, 995, 1000, 1005, 1180, 1195] {
        let mut buf = vec![b' '; 3000];
        buf[pos..pos + t.value.len()].copy_from_slice(t.value.as_bytes());
        let trips = m
            .scanner(env.clone())
            .with_limits(limits.clone())
            .scan(&buf)
            .trips;
        assert_eq!(trips.len(), 1, "pos {pos}: {trips:?}");
        assert_eq!(trips[0].location.offset, pos as u64);
    }
}

#[test]
fn budgets_bound_work_and_flag_truncation() {
    let env = env(34);
    let m = minter(env.as_ref());
    let limits = ScanLimits {
        max_candidates: 1_000,
        max_decoded_bytes: 10_000,
        ..ScanLimits::default()
    };
    let buf = filler(env.as_ref(), 1 << 20);
    let report = m.scanner(env.clone()).with_limits(limits).scan(&buf);
    assert!(report.stats.truncated);
    assert!(report.stats.candidates <= 1_000 + 64);
}

#[test]
fn depth_zero_disables_transformations() {
    let env = env(35);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(1), env.as_ref()).unwrap();
    let t = m
        .mint("session-hex32", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    let wrapped = b64(&t.value);
    let s = m.scanner(env.clone());
    assert_eq!(s.scan(wrapped.as_bytes()).trips.len(), 1);
    let s0 = s.with_limits(ScanLimits {
        max_depth: 0,
        ..ScanLimits::default()
    });
    assert!(s0.scan(wrapped.as_bytes()).trips.is_empty());
    assert_eq!(s0.scan(t.value.as_bytes()).trips.len(), 1);
}

#[test]
fn context_is_redacted_and_escaped() {
    let env = env(36);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(1), env.as_ref()).unwrap();
    let t = m
        .mint("api-key", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    let line = format!("\x01\x02 Authorization: Bearer {} \u{e9}\n", t.value);
    let trips = m.scanner(env.clone()).scan(line.as_bytes()).trips;
    assert_eq!(trips.len(), 1);
    let ctx = &trips[0].context;
    assert!(!ctx.contains(&t.value));
    assert!(ctx.contains("«redacted api-key/secret»"), "{ctx}");
    assert!(ctx.contains("\\x02"), "{ctx}");
    assert!(ctx.contains("\\xc3\\xa9"), "{ctx}");
}
