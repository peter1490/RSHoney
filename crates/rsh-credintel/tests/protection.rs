//! Protection: wrong key and tampered ciphertext fail; rotation; hashing.
//! (The no-clear-secret search is in `no_leak.rs`, alone in its binary for log capture.)

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use rsh_base::Env;
use rsh_credintel::*;

#[test]
fn wrong_key_and_tampering_fail() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let p = Protector::new(
        keys.clone(),
        ShapeConfig::default(),
        IntakeLimits::default(),
    );
    let rec = p
        .protect(obs(&env, ip(1), "root", "Correct-Horse-9"), &env)
        .expect("protect");
    let revealer = Revealer::new(
        keys.clone(),
        Arc::new(RoleGrantPolicy {
            roles: BTreeSet::from(["admin".to_owned()]),
            require_grant: false,
        }),
        Arc::new(MemoryAuditSink::new()),
    );
    let who = Requester {
        principal: "a".into(),
        roles: vec!["admin".into()],
        grant: None,
    };
    let why = RevealReason {
        text: "test".into(),
        case_id: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");

    // Tampered ciphertext, nonce, record id.
    let mut t1 = rec.clone();
    if let Some(s) = t1.secret.sealed.as_mut()
        && let Some(b) = s.ciphertext.last_mut()
    {
        *b ^= 0x80;
    }
    assert_eq!(
        rt.block_on(revealer.reveal(&t1, &who, &why, &env)).err(),
        Some(RevealError::Crypto(CryptoError::Authentication))
    );
    let mut t2 = rec.clone();
    if let Some(s) = t2.secret.sealed.as_mut()
        && let Some(b) = s.nonce.first_mut()
    {
        *b ^= 1;
    }
    assert!(rt.block_on(revealer.reveal(&t2, &who, &why, &env)).is_err());
    let mut t3 = rec.clone();
    t3.record_id = RecordId::from_string("cred_other".into());
    assert_eq!(
        rt.block_on(revealer.reveal(&t3, &who, &why, &env)).err(),
        Some(RevealError::Crypto(CryptoError::Authentication))
    );
    // Truncated ciphertext.
    let mut t4 = rec.clone();
    if let Some(s) = t4.secret.sealed.as_mut() {
        s.ciphertext.truncate(3);
    }
    assert!(rt.block_on(revealer.reveal(&t4, &who, &why, &env)).is_err());

    // Same key id, different key material.
    let other = Arc::new(InMemoryKeyProvider::new());
    let key_id = rec
        .secret
        .sealed
        .as_ref()
        .map(|s| s.key_id.clone())
        .expect("sealed");
    other.add_encryption_key(key_id, [9u8; 32], true);
    let wrong = Revealer::new(
        other,
        Arc::new(RoleGrantPolicy {
            roles: BTreeSet::from(["admin".to_owned()]),
            require_grant: false,
        }),
        Arc::new(MemoryAuditSink::new()),
    );
    assert_eq!(
        rt.block_on(wrong.reveal(&rec, &who, &why, &env)).err(),
        Some(RevealError::Crypto(CryptoError::Authentication))
    );

    // Unknown key id.
    let mut t5 = rec.clone();
    if let Some(s) = t5.secret.sealed.as_mut() {
        s.key_id = KeyId::new("enc-404");
    }
    assert!(matches!(
        rt.block_on(revealer.reveal(&t5, &who, &why, &env)).err(),
        Some(RevealError::Crypto(CryptoError::Key(KeyError::UnknownKey(
            _
        ))))
    ));

    // The original still opens.
    let ok = rt
        .block_on(revealer.reveal(&rec, &who, &why, &env))
        .expect("reveal");
    match ok.secret {
        RevealedSecret::Password(p) => assert_eq!(p.expose(), b"Correct-Horse-9"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn rotation_reencrypts_under_the_current_key() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let p = Protector::new(
        keys.clone(),
        ShapeConfig::default(),
        IntakeLimits::default(),
    );
    let mut rec = p
        .protect(obs(&env, ip(1), "root", "Rotate-Me-123"), &env)
        .expect("protect");
    let old_id = rec
        .secret
        .sealed
        .as_ref()
        .map(|s| s.key_id.clone())
        .expect("sealed");

    // Already current: nothing to do.
    let sealed = rec.secret.sealed.clone().expect("sealed");
    assert_eq!(
        reencrypt(keys.as_ref(), &env, &rec.record_id, &sealed),
        Ok(None)
    );

    let new_id = keys.rotate_encryption_key(&env);
    let resealed = reencrypt(keys.as_ref(), &env, &rec.record_id, &sealed)
        .expect("reencrypt")
        .expect("changed");
    assert_eq!(resealed.key_id, new_id);
    assert_ne!(resealed.ciphertext, sealed.ciphertext);
    rec.secret.sealed = Some(resealed);
    keys.retire_encryption_key(&old_id);

    let revealer = Revealer::new(
        keys.clone(),
        Arc::new(RoleGrantPolicy {
            roles: BTreeSet::from(["admin".to_owned()]),
            require_grant: false,
        }),
        Arc::new(MemoryAuditSink::new()),
    );
    let who = Requester {
        principal: "a".into(),
        roles: vec!["admin".into()],
        grant: None,
    };
    let why = RevealReason {
        text: "rotation check".into(),
        case_id: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let r = rt
        .block_on(revealer.reveal(&rec, &who, &why, &env))
        .expect("reveal");
    match r.secret {
        RevealedSecret::Password(p) => assert_eq!(p.expose(), b"Rotate-Me-123"),
        other => panic!("unexpected {other:?}"),
    }
    // The old ciphertext is unreadable once its key is retired.
    let mut stale = rec.clone();
    stale.secret.sealed = Some(sealed);
    assert!(
        rt.block_on(revealer.reveal(&stale, &who, &why, &env))
            .is_err()
    );
}

#[test]
fn keyed_hashes_group_equal_secrets_and_differ_across_peppers() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let p = Protector::new(
        keys.clone(),
        ShapeConfig::default(),
        IntakeLimits::default(),
    );
    let a = p
        .protect(obs(&env, ip(1), "root", "same"), &env)
        .expect("a");
    let b = p
        .protect(obs(&env, ip(2), "admin", "same"), &env)
        .expect("b");
    let c = p
        .protect(obs(&env, ip(2), "root", "other"), &env)
        .expect("c");
    assert_eq!(a.secret.secret_hash, b.secret.secret_hash);
    assert_ne!(a.secret.secret_hash, c.secret.secret_hash);
    assert_eq!(a.user_hash, c.user_hash);
    assert_ne!(a.secret.pair_hash, b.secret.pair_hash);
    // Nonces differ, so equal secrets do not give equal ciphertexts.
    assert_ne!(
        a.secret.sealed.as_ref().map(|s| s.ciphertext.clone()),
        b.secret.sealed.as_ref().map(|s| s.ciphertext.clone())
    );
    keys.rotate_pepper(&env);
    let d = p
        .protect(obs(&env, ip(1), "root", "same"), &env)
        .expect("d");
    assert_ne!(a.secret.secret_hash, d.secret.secret_hash);
    // The public helper reproduces a stored hash for a given pepper.
    let h = a.secret.secret_hash.clone().expect("hash");
    assert_eq!(secret_hash_with(keys.as_ref(), &h.key_id, b"same"), Ok(h));
    let _ = env.now();
}

#[test]
fn intake_fails_cleanly_without_keys() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::new());
    let p = Protector::new(keys, ShapeConfig::default(), IntakeLimits::default());
    let err = p
        .protect(obs(&env, ip(1), "root", "NoKeys-Secret-1"), &env)
        .err();
    assert!(matches!(
        err,
        Some(IntakeError::Key(KeyError::NoCurrentKey(_)))
    ));
    assert!(!format!("{err:?}").contains("NoKeys-Secret-1"));
}

#[test]
fn records_round_trip_through_json() {
    let env = test_env();
    let (engine, _) = engine(&env);
    let out = engine
        .observe(obs(&env, ip(3), "j\u{0}doe", "RoundTrip-99"), &env)
        .expect("observe");
    let json = serde_json::to_string(&out.record).expect("json");
    let back: CredentialRecord = serde_json::from_str(&json).expect("parse");
    assert_eq!(back, out.record);
    let shape = out.record.secret.shape.as_ref().expect("shape");
    assert_eq!(shape.structure, "ASD");
    assert_eq!(shape.length_bytes, 12);
}
