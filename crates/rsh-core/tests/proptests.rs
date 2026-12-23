//! Hostile-input properties: every parser and verifier fed arbitrary input returns an error or a
//! value, never panics, and stays within its limits; well-formed values round-trip.

mod common;

use std::sync::Arc;

use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_core::event::credential::SECRET_CONTEXT;
use rsh_core::event::{EventLimits, SealedSecret};
use rsh_core::fleet::DesiredState;
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys, generate_signing_key, key_id_for};
use rsh_core::ids::{AnyId, DecoyId, HoneytokenId, Id, SessionId};
use rsh_core::persona::{self, Persona, check};
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::{MEMORY_SECRET_BOX_ALGORITHM, MemorySecretBox};
use rsh_core::{Event, ProfileRef, Sha256Digest, Timestamp};
use serde_json::Value;

const FW_PERSONA: &str = include_str!("fixtures/illustrative-persona-fw-edge-02.yaml");
const FILESRV_PERSONA: &str = include_str!("fixtures/illustrative-persona-filesrv-01.yaml");

fn now() -> Timestamp {
    Timestamp::from_unix_seconds(1_780_000_000).unwrap_or_else(|| unreachable!())
}

/// Runs every read-only operation on a parsed event; none may panic.
fn exercise_event(event: &Event) {
    let _ = event.validate();
    let row = event.to_flat_row();
    for (column, (name, value)) in rsh_core::event::flat::columns().zip(row.0.iter()) {
        assert_eq!(column.name, *name);
        assert!(
            value.fits(column),
            "{name} = {value:?} does not fit {:?}",
            column.ty
        );
    }
    let _ = event.payload();
    let _ = event.redacted();
    let _ = event.has_clear_secret();
    let text = event.to_json_string();
    // What we serialise we read back, to the same value.
    let again = Event::from_json_slice(text.as_bytes(), &EventLimits::default())
        .unwrap_or_else(|e| panic!("re-reading our own output failed: {e}\n{text}"));
    assert_eq!(again.to_json_value(), event.to_json_value());
}

/// Replaces the node at a pseudo-random position in `tree` (chosen by `pick`) with `leaf`.
fn mutate(tree: &mut Value, pick: usize, leaf: Value) {
    fn count(v: &Value) -> usize {
        1 + match v {
            Value::Object(m) => m.values().map(count).sum(),
            Value::Array(a) => a.iter().map(count).sum(),
            _ => 0,
        }
    }
    fn walk(v: &mut Value, target: &mut usize, leaf: &mut Option<Value>) {
        if *target == 0 {
            if let Some(l) = leaf.take() {
                *v = l;
            }
            return;
        }
        *target -= 1;
        match v {
            Value::Object(m) => m.values_mut().for_each(|c| walk(c, target, leaf)),
            Value::Array(a) => a.iter_mut().for_each(|c| walk(c, target, leaf)),
            _ => {}
        }
    }
    let total = count(tree);
    let mut target = pick % total;
    walk(tree, &mut target, &mut Some(leaf));
}

fn json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>()
            .prop_map(|f| serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)),
        ".{0,40}".prop_map(Value::String),
        prop_oneof![
            Just("tcp"),
            Just("open"),
            Just("check"),
            Just("exact"),
            Just("dcy_01h455vb4pex5vsknk084sn02q"),
            Just("2026-02-30T00:00:00Z"),
            Just("::ffff:1.2.3.4"),
            Just("not-an-ip"),
            Just("clear"),
            Just("sealed"),
        ]
        .prop_map(|s| Value::String(s.to_owned())),
        Just(Value::Array(vec![])),
        Just(Value::Object(serde_json::Map::new())),
    ]
}

fn json_tree() -> impl Strategy<Value = Value> {
    json_leaf().prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    ".{0,8}",
                    Just("rshoney".to_owned()),
                    Just("event".to_owned()),
                    Just("dataset".to_owned()),
                    Just("source".to_owned()),
                    Just("ip".to_owned()),
                    Just("credential".to_owned()),
                    Just("secret".to_owned()),
                ],
                inner,
                0..6
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn sample_values() -> Vec<Value> {
    common::sample_events()
        .iter()
        .map(Event::to_json_value)
        .collect()
}

proptest! {
    // 512 cases by default; `PROPTEST_CASES=n` overrides.
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(512),
        ..ProptestConfig::default()
    })]

    #[test]
    fn event_from_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        if let Ok(event) = Event::from_json_slice(&bytes, &EventLimits::default()) {
            exercise_event(&event);
        }
    }

    #[test]
    fn event_from_arbitrary_json(tree in json_tree()) {
        if let Ok(event) = Event::from_json_value(tree) {
            exercise_event(&event);
        }
    }

    #[test]
    fn event_from_mutated_samples(which in any::<usize>(), pick in any::<usize>(), leaf in json_tree()) {
        let samples = sample_values();
        let mut tree = samples[which % samples.len()].clone();
        mutate(&mut tree, pick, leaf);
        if let Ok(event) = Event::from_json_value(tree) {
            exercise_event(&event);
        }
    }

    #[test]
    fn event_size_limit_is_enforced(extra in 0usize..64) {
        let limits = EventLimits { max_json_bytes: 32 };
        let bytes = vec![b' '; 33 + extra];
        prop_assert!(Event::from_json_slice(&bytes, &limits).is_err());
    }

    #[test]
    fn persona_from_arbitrary_text(text in ".{0,512}") {
        if let Ok(p) = Persona::from_yaml_str(&text) {
            let _ = check(&p, now());
            let _ = p.facts();
        }
    }

    #[test]
    fn persona_from_mutated_fixture(
        which in any::<bool>(),
        at in any::<usize>(),
        insert in ".{0,16}",
        cut in 0usize..16,
    ) {
        let base = if which { FW_PERSONA } else { FILESRV_PERSONA };
        let mut chars: Vec<char> = base.chars().collect();
        let at = at % (chars.len() + 1);
        let end = at.saturating_add(cut).min(chars.len());
        chars.splice(at..end, insert.chars());
        let text: String = chars.into_iter().collect();
        if let Ok(p) = Persona::from_yaml_str(&text) {
            let now = now();
            let _ = check(&p, now);
            let facts = p.facts();
            let _ = persona::lookup(&facts, &insert);
            let _ = p.validate();
        }
    }

    #[test]
    fn lookup_arbitrary_paths(path in ".{0,64}") {
        let p = Persona::from_yaml_str(FW_PERSONA).unwrap_or_else(|e| panic!("{e}"));
        let _ = persona::lookup(&p.facts(), &path);
    }

    #[test]
    fn scalar_parsers_never_panic(s in ".{0,96}") {
        let _ = Timestamp::parse(&s);
        let _ = Sha256Digest::parse(&s);
        let _ = s.parse::<ProfileRef>();
        let _ = s.parse::<AnyId>();
        let _ = s.parse::<DecoyId>();
        let _ = s.parse::<SessionId>();
    }

    #[test]
    fn id_shaped_strings_never_panic(
        prefix in prop_oneof![Just("dcy"), Just("ses"), Just("tok"), Just("xyz"), Just("")],
        sep in prop_oneof![Just("_"), Just("-"), Just("")],
        body in "[0-9a-zA-Z_~]{0,30}",
    ) {
        let s = format!("{prefix}{sep}{body}");
        if let Ok(any) = s.parse::<AnyId>() {
            prop_assert_eq!(any.to_string(), s.clone());
        }
        if let Ok(id) = s.parse::<HoneytokenId>() {
            prop_assert_eq!(id.to_string(), s);
        }
    }

    #[test]
    fn v7_ids_round_trip(bits in any::<u128>()) {
        // Force version 7 and the RFC 4122 variant.
        let v7 = (bits & !(0xF_u128 << 76) & !(0b11_u128 << 62)) | (0x7_u128 << 76) | (0b10_u128 << 62);
        let uuid = uuid::Uuid::from_u128(v7);
        let id: DecoyId = Id::from_uuid(uuid).unwrap_or_else(|e| panic!("{e}"));
        let text = id.to_string();
        prop_assert_eq!(text.len(), 4 + 26);
        let back: DecoyId = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
        prop_assert_eq!(back, id);
        prop_assert_eq!(back.uuid(), uuid);
        let any: AnyId = text.parse().unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(any.uuid(), uuid);
    }

    #[test]
    fn timestamps_round_trip(nanos in -62_135_596_800_000_000_000_i128..253_402_300_799_000_000_000_i128) {
        if let Some(t) = Timestamp::from_unix_nanos(nanos) {
            let text = t.to_string();
            prop_assert_eq!(Timestamp::parse(&text).ok(), Some(t));
        }
    }

    #[test]
    fn signed_document_verify_rejects_garbage(
        kind in prop_oneof![Just(rsh_core::fleet::signing::DESIRED_STATE_KIND.to_owned()), ".{0,24}"],
        use_known_key in any::<bool>(),
        other_key_id in ".{0,24}",
        payload in ".{0,256}",
        signature in prop_oneof!["[0-9a-f]{128}", ".{0,140}"],
    ) {
        let env = TestEnv::default();
        let key = generate_signing_key(&env);
        let key_id = key_id_for(&key.verifying_key());
        let mut trusted = TrustedKeys::default();
        trusted.insert(key_id.clone(), key.verifying_key());
        let doc = SignedDocument {
            kind,
            key_id: if use_known_key { key_id } else { other_key_id },
            payload,
            signature,
        };
        // A random signature never verifies.
        prop_assert!(DesiredState::verify(&doc, &trusted).is_err());
    }

    #[test]
    fn catalogue_and_report_parsing_never_panics(payload in prop_oneof![
        ".{0,512}",
        r#"\{"generation":[0-9]{1,24},"issued_at":".{0,32}","personas":\[(\{"id":".{0,8}","sha256":"[0-9a-f]{0,66}","size":[0-9]{1,24}\},?){0,4}\],"releases":\[(\{"profile":".{0,16}","manifest":\{"sha256":"[0-9a-f]{64}","size":[0-9]{1,24}\}\},?){0,4}\]\}"#,
    ]) {
        use rsh_core::fleet::catalogue::{NodeCatalogue, NodeReport};
        if let Ok(c) = serde_json::from_str::<NodeCatalogue>(&payload) {
            let _ = c.check();
        }
        if let Ok(r) = serde_json::from_str::<NodeReport>(&payload) {
            let _ = r.check();
        }
    }

    #[test]
    fn kill_list_parsing_never_panics(payload in prop_oneof![
        ".{0,512}",
        r#"\{"generation":[0-9]{1,24},"issued_at":".{0,32}","engaged":\[(\{"id":".{0,8}","scope":"[a-z_]{0,12}","target":".{0,8}"\},?){0,4}\]\}"#,
    ]) {
        let _ = serde_json::from_str::<rsh_core::fleet::kill::KillList>(&payload);
    }

    #[test]
    fn tampered_signed_document_is_rejected(flip in any::<usize>(), byte in any::<u8>()) {
        let env = TestEnv::default();
        let key = generate_signing_key(&env);
        let key_id = key_id_for(&key.verifying_key());
        let mut trusted = TrustedKeys::default();
        trusted.insert(key_id.clone(), key.verifying_key());
        let state = DesiredState {
            generation: 1,
            issued_at: now(),
            decoys: vec![],
            sensors: vec![],
            farm_nodes: vec![],
            twin_pools: vec![],
            twins_disabled: false,
            internal_ranges: vec![],
            audience: None,
        };
        let doc = state.sign(&key, &key_id).unwrap_or_else(|e| panic!("{e}"));
        let mut bytes = doc.payload.clone().into_bytes();
        let i = flip % bytes.len();
        if bytes[i] == byte {
            return Ok(());
        }
        bytes[i] = byte;
        let tampered = SignedDocument { payload: String::from_utf8_lossy(&bytes).into_owned(), ..doc };
        prop_assert!(DesiredState::verify(&tampered, &trusted).is_err());
    }

    #[test]
    fn secret_box_open_rejects_garbage(
        key_id in prop_oneof![Just("k1".to_owned()), ".{0,8}"],
        algorithm in prop_oneof![Just(MEMORY_SECRET_BOX_ALGORITHM.to_owned()), ".{0,16}"],
        nonce in prop_oneof!["[0-9a-f]{32}", ".{0,40}"],
        ciphertext in prop_oneof!["([0-9a-f]{2}){0,96}", ".{0,200}"],
        context in prop_oneof![Just(SECRET_CONTEXT), Just("other")],
    ) {
        let env: Arc<dyn rsh_base::Env> = Arc::new(TestEnv::default());
        let secret_box = MemorySecretBox::new([7u8; 32], "k1", env);
        let sealed = SealedSecret { key_id, algorithm, nonce, ciphertext };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("{e}"));
        let opened = rt.block_on(secret_box.open(context, &sealed));
        // Without the key, nothing random authenticates.
        prop_assert!(opened.is_err());
    }

    #[test]
    fn secret_box_round_trips(plaintext in prop::collection::vec(any::<u8>(), 0..512)) {
        let env: Arc<dyn rsh_base::Env> = Arc::new(TestEnv::default());
        let secret_box = MemorySecretBox::new([7u8; 32], "k1", env);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("{e}"));
        let sealed = rt
            .block_on(secret_box.seal(SECRET_CONTEXT, &plaintext))
            .unwrap_or_else(|e| panic!("{e}"));
        let opened = rt
            .block_on(secret_box.open(SECRET_CONTEXT, &sealed))
            .unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(opened, plaintext);
        // Bound to its context.
        prop_assert!(rt.block_on(secret_box.open("other", &sealed)).is_err());
    }
}
