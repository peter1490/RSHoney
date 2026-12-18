//! Forgery resistance, determinism, per-actor variation and key rotation.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::Env;
use rsh_honeytoken::{
    Discriminator, HoneytokenError, KeyEntry, KeyId, KeyStanding, KeyState, Keyring, KindSpec,
    Minter, MinterConfig, PlacementId, Tier,
};

#[test]
fn deterministic_re_minting() {
    let env = env(1);
    let m = minter(env.as_ref());
    for id in m.kind_ids() {
        let p = m.new_placement(PlacementId(7), env.as_ref()).unwrap();
        let a = m.mint(id, &p, &Discriminator::None, env.as_ref()).unwrap();
        env.advance(Duration::from_secs(40 * 86_400));
        let b = m.mint(id, &p, &Discriminator::None, env.as_ref()).unwrap();
        assert_eq!(a.value, b.value, "{id} not deterministic");
        assert_ne!(a.minted_at, b.minted_at);
        // A fresh minter over the same key material gives the same token.
        let m2 =
            Minter::from_specs(m.keyring().clone(), &all_specs(), MinterConfig::default()).unwrap();
        assert_eq!(
            m2.mint(id, &p, &Discriminator::None, env.as_ref())
                .unwrap()
                .value,
            a.value
        );
    }
}

#[test]
fn different_placements_differ() {
    let env = env(2);
    let m = minter(env.as_ref());
    for id in m.kind_ids() {
        let a = m
            .mint(
                id,
                &m.new_placement(PlacementId(1), env.as_ref()).unwrap(),
                &Discriminator::None,
                env.as_ref(),
            )
            .unwrap();
        let b = m
            .mint(
                id,
                &m.new_placement(PlacementId(2), env.as_ref()).unwrap(),
                &Discriminator::None,
                env.as_ref(),
            )
            .unwrap();
        assert_ne!(a.value, b.value, "{id}");
    }
}

#[test]
fn per_actor_variation_and_attribution() {
    let env = env(3);
    let m = minter(env.as_ref());
    let scanner = m.scanner(env.clone());
    let p = m.new_placement(PlacementId(9), env.as_ref()).unwrap();
    for id in [
        "session-hex32",
        "api-key",
        "pw-long",
        "jwt",
        "hash-sha512crypt",
        "canary-dns",
    ] {
        let alice = m
            .mint(id, &p, &Discriminator::from("session-alice"), env.as_ref())
            .unwrap();
        let bob = m
            .mint(id, &p, &Discriminator::from("session-bob"), env.as_ref())
            .unwrap();
        let none = m.mint(id, &p, &Discriminator::None, env.as_ref()).unwrap();
        assert_ne!(alice.value, bob.value, "{id}");
        assert_ne!(alice.value, none.value, "{id}");
        assert_eq!(
            alice.value,
            m.mint(id, &p, &Discriminator::from("session-alice"), env.as_ref())
                .unwrap()
                .value
        );
        let trips = scanner.scan(alice.value.as_bytes()).trips;
        let t = trips
            .iter()
            .find(|t| t.kind == id)
            .unwrap_or_else(|| panic!("{id}: {trips:?}"));
        assert!(t.discriminator.is_some(), "{id}");
        assert!(scanner.discriminator_matches(t, "session-alice"), "{id}");
        assert!(
            !scanner.discriminator_matches(t, "session-bob") || t.discriminator.unwrap().bits < 8
        );
    }
}

#[test]
fn discriminator_needs_room() {
    let env = env(4);
    let m = minter(env.as_ref());
    assert_eq!(m.layout("pw-human", "secret").unwrap().tier, Tier::Micro);
    let p = m.new_placement(PlacementId(9), env.as_ref()).unwrap();
    let err = m
        .mint("pw-human", &p, &Discriminator::from("actor"), env.as_ref())
        .unwrap_err();
    assert!(matches!(err, HoneytokenError::DiscriminatorNotEncodable(_)));
}

#[test]
fn placement_range_is_enforced() {
    let env = env(5);
    let m = minter(env.as_ref());
    assert_eq!(m.max_placement("pw-human"), Some(1023));
    let p = m.new_placement(PlacementId(1024), env.as_ref()).unwrap();
    assert!(matches!(
        m.mint("pw-human", &p, &Discriminator::None, env.as_ref()),
        Err(HoneytokenError::PlacementOutOfRange { .. })
    ));
    let big = m
        .new_placement(PlacementId(u32::MAX), env.as_ref())
        .unwrap();
    assert!(
        m.mint("session-b64", &big, &Discriminator::None, env.as_ref())
            .is_ok()
    );
}

#[test]
fn issue_week_is_reported() {
    let env = env(6);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(3), env.as_ref()).unwrap();
    let t = m
        .mint("session-b64", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    env.advance(Duration::from_secs(30 * 86_400));
    let trips = m.scanner(env.clone()).scan(t.value.as_bytes()).trips;
    assert_eq!(trips[0].issued_week, Some(p.issued_week));
    assert_eq!(trips[0].tier, Some(Tier::Full));
}

#[test]
fn bit_flips_and_near_misses_are_rejected() {
    let env = env(7);
    let m = minter(env.as_ref());
    let scanner = m.scanner(env.clone());
    let mut checked = 0u32;
    for id in [
        "session-hex32",
        "session-alnum26",
        "session-b64",
        "api-key",
        "pw-human",
        "user-name",
        "canary-url",
        "conn-pg",
    ] {
        let p = m.new_placement(PlacementId(5), env.as_ref()).unwrap();
        let t = m.mint(id, &p, &Discriminator::None, env.as_ref()).unwrap();
        let role = &t.parts[0].role;
        let text = t.parts[0].text.clone().unwrap();
        assert!(
            scanner
                .verify_candidate(id, role, text.as_bytes())
                .is_some()
        );
        let alphabet: Vec<u8> = {
            let mut a: Vec<u8> = text.bytes().filter(u8::is_ascii_alphanumeric).collect();
            a.extend(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
            a.sort_unstable();
            a.dedup();
            a
        };
        // Every single-character substitution (near misses), and every single-bit flip.
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            for &c in &alphabet {
                if c == bytes[i] || c.eq_ignore_ascii_case(&bytes[i]) {
                    continue;
                }
                let mut v = bytes.to_vec();
                v[i] = c;
                assert!(
                    scanner.verify_candidate(id, role, &v).is_none(),
                    "{id}: near miss verified"
                );
                checked += 1;
            }
            for bit in 0..7 {
                let mut v = bytes.to_vec();
                v[i] ^= 1 << bit;
                if v[i].eq_ignore_ascii_case(&bytes[i]) {
                    continue;
                }
                assert!(
                    scanner.verify_candidate(id, role, &v).is_none(),
                    "{id}: bit flip verified"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 5_000, "{checked}");
}

#[test]
fn tokens_are_bound_to_their_kind_and_key() {
    let env = env(8);
    let m = minter(env.as_ref());
    let p = m.new_placement(PlacementId(5), env.as_ref()).unwrap();
    let t = m
        .mint("session-hex32", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    let scanner = m.scanner(env.clone());
    // Same format, different kind: different MAC domain.
    let other = KindSpec::single(
        "session-hex32-b",
        rsh_honeytoken::KindClass::SessionId,
        rsh_honeytoken::FormatSpec::hex(32),
    );
    let m2 = Minter::from_specs(m.keyring().clone(), &[other], MinterConfig::default()).unwrap();
    assert!(
        m2.scanner(env.clone())
            .scan(t.value.as_bytes())
            .trips
            .is_empty()
    );
    // Same kind, unrelated key: nothing verifies.
    let stranger = Minter::from_specs(
        keyring(common::env(999).as_ref()),
        &all_specs(),
        MinterConfig::default(),
    )
    .unwrap();
    assert!(
        stranger
            .scanner(env.clone())
            .scan(t.value.as_bytes())
            .trips
            .is_empty()
    );
    assert_eq!(scanner.scan(t.value.as_bytes()).trips.len(), 1);
}

#[test]
fn key_rotation() {
    let env = env(9);
    let k1 = KeyEntry::generate(KeyId(1), env.as_ref());
    let m1 = Minter::from_specs(
        Keyring::new(vec![k1]).unwrap(),
        &all_specs(),
        MinterConfig::default(),
    )
    .unwrap();
    let p_old = m1.new_placement(PlacementId(1), env.as_ref()).unwrap();
    let old = m1
        .mint("api-key", &p_old, &Discriminator::None, env.as_ref())
        .unwrap();
    assert_eq!(old.key_id, KeyId(1));

    // Step 1: introduce key 2, starting tomorrow.
    let mut k2 = KeyEntry::generate(KeyId(2), env.as_ref());
    k2.not_before = rsh_base::unix_seconds(env.as_ref()) + 86_400;
    let ring = m1.keyring().with_added(k2).unwrap();
    let m2 = m1.with_keyring(ring.clone()).unwrap();
    assert_eq!(
        m2.new_placement(PlacementId(2), env.as_ref())
            .unwrap()
            .key_id,
        KeyId(1)
    );
    env.advance(Duration::from_secs(2 * 86_400));
    let p_new = m2.new_placement(PlacementId(2), env.as_ref()).unwrap();
    assert_eq!(p_new.key_id, KeyId(2));
    let new = m2
        .mint("api-key", &p_new, &Discriminator::None, env.as_ref())
        .unwrap();
    // Re-minting the old placement still uses key 1 and gives the same token.
    assert_eq!(
        m2.mint("api-key", &p_old, &Discriminator::None, env.as_ref())
            .unwrap()
            .value,
        old.value
    );

    // Step 2: demote key 1 to verify-only; both tokens verify and report their key.
    let m3 = m2
        .with_keyring(ring.with_state(KeyId(1), KeyState::VerifyOnly).unwrap())
        .unwrap();
    let s = m3.scanner(env.clone());
    let both = format!("{} {}", old.value, new.value);
    let trips = s.scan(both.as_bytes()).trips;
    assert_eq!(trips.len(), 2);
    assert_eq!(trips[0].key_id, Some(KeyId(1)));
    assert_eq!(trips[1].key_id, Some(KeyId(2)));
    assert!(
        trips
            .iter()
            .all(|t| t.key_standing == Some(KeyStanding::Current))
    );

    // Revoked keys still verify but are flagged, and never mint.
    let revoked = m3
        .keyring()
        .with_state(KeyId(1), KeyState::Revoked)
        .unwrap();
    let m4 = m3.with_keyring(revoked.clone()).unwrap();
    let t = &m4.scanner(env.clone()).scan(old.value.as_bytes()).trips[0];
    assert_eq!(t.key_standing, Some(KeyStanding::Revoked));
    assert!(matches!(
        m4.mint("api-key", &p_old, &Discriminator::None, env.as_ref()),
        Err(HoneytokenError::KeyUnavailable(KeyId(1)))
    ));

    // Step 3: remove key 1; its tokens stop verifying, key 2's keep working.
    let m5 = m4.with_keyring(revoked.without(KeyId(1)).unwrap()).unwrap();
    let trips = m5.scanner(env.clone()).scan(both.as_bytes()).trips;
    assert_eq!(trips.len(), 1);
    assert_eq!(trips[0].placement, PlacementId(2));
}

#[test]
fn expired_key_is_flagged() {
    let env = env(10);
    let mut k = KeyEntry::generate(KeyId(1), env.as_ref());
    k.mint_until = Some(rsh_base::unix_seconds(env.as_ref()) + 100);
    let m = Minter::from_specs(
        Keyring::new(vec![k]).unwrap(),
        &all_specs(),
        MinterConfig::default(),
    )
    .unwrap();
    let p = m.new_placement(PlacementId(1), env.as_ref()).unwrap();
    let t = m
        .mint("session-hex32", &p, &Discriminator::None, env.as_ref())
        .unwrap();
    env.advance(Duration::from_secs(200));
    assert!(
        m.mint("session-hex32", &p, &Discriminator::None, env.as_ref())
            .is_err()
    );
    let trip = &m.scanner(env.clone()).scan(t.value.as_bytes()).trips[0];
    assert_eq!(trip.key_standing, Some(KeyStanding::Expired));
}

#[test]
fn random_candidates_do_not_verify() {
    let env = env(11);
    let m = minter(env.as_ref());
    let scanner = m.scanner(env.clone());
    for id in ["session-hex32", "session-b64", "api-key", "conn-pg"] {
        let kind = m.kind(id).unwrap().clone();
        for c in kind.carriers() {
            let f = c.domain.format().unwrap();
            for _ in 0..2_000 {
                let v = random_below(env.as_ref(), f.size());
                let s = f.render(&v).unwrap();
                assert!(
                    scanner
                        .verify_candidate(id, &c.role, s.as_bytes())
                        .is_none(),
                    "{id}: {s}"
                );
            }
        }
    }
    let _ = env.now();
}

#[test]
fn min_tag_floor_rejects_weak_formats() {
    let env = env(12);
    let err = Minter::from_specs(
        keyring(env.as_ref()),
        &all_specs(),
        MinterConfig { min_tag_bits: 32 },
    )
    .unwrap_err();
    assert!(
        matches!(err, HoneytokenError::InsufficientCapacity { .. }),
        "{err}"
    );
}
