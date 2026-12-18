//! End-to-end runs of the example handlers built by `handlers/build.sh`, plus determinism,
//! hot reload, signatures and directory loading. Skips (passes with a note) when the prebuilt
//! modules are missing.

mod common;

use std::sync::Arc;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use rsh_script::abi::{
    DeterministicInputs, Disposition, Header, HoneytokenRequest, Invocation, RequestView,
    StateValue,
};
use rsh_script::{
    HandlerInvoker, HandlerOutcome, HandlerRef, HostConfig, LoadError, ModuleSet, ModuleSource,
    ScriptError, ScriptHost, SignaturePolicy, connection_facts, signing_message,
};

/// HMAC-SHA-256 in hex (the SDK helper is checked against RFC 4231 vectors in its own tests).
fn hmac_hex(key: &[u8], msg: &[u8]) -> String {
    rsh_handler_sdk::encoding::hex_lower(&rsh_handler_sdk::encoding::hmac_sha256(key, msg))
}

fn token_invocation(nonce: &str, unix_time_ms: u64, random: Vec<u8>) -> Invocation {
    Invocation {
        request: RequestView {
            method: b"POST".to_vec(),
            target: b"/api/v2/token?x=1".to_vec(),
            version: b"HTTP/1.1".to_vec(),
            headers: vec![
                Header::new("Host", "edge"),
                Header::new("x-client-nonce", nonce),
            ],
            body: b"{}".to_vec(),
            anomalies: vec![],
        },
        connection: connection_facts(&rsh_base::ConnInfo::for_test()),
        persona_json: persona(),
        state: Default::default(),
        inputs: DeterministicInputs {
            unix_time_ms,
            random,
        },
    }
}

fn reply(outcome: Result<HandlerOutcome, ScriptError>) -> rsh_script::Reply {
    match outcome {
        Ok(HandlerOutcome::Respond(r)) => r,
        other => panic!("expected a reply, got {other:?}"),
    }
}

fn tokens_host() -> Option<ScriptHost> {
    let wasm = prebuilt("derive_token")?;
    let host = host(HostConfig::default());
    host.install(ModuleSet::new().with(ModuleSource::new("tokens", wasm)))
        .expect("install derive_token");
    Some(host)
}

#[test]
fn derive_token_end_to_end() {
    let Some(host) = tokens_host() else { return };
    let h = HandlerRef::new("tokens", "derive-token");
    let inv = token_invocation("abc", 1_767_225_600_000, vec![5; 64]);
    let r = reply(host.invoke(&h, &inv));
    let plan = r.response.expect("response");

    // Recompute the token independently: HMAC-SHA-256(serial, method \n target \n nonce \n window).
    let window = 1_767_225_600u64 / 300;
    let msg = format!("POST\n/api/v2/token?x=1\nabc\n{window}");
    let expected = hmac_hex(b"EXAMPLE-SERIAL-0001", msg.as_bytes());
    let token = &expected[..32];
    let body = String::from_utf8(plan.body.clone()).unwrap();
    assert_eq!(
        body,
        format!("{{\"token\":\"{token}\",\"node\":\"edge-gw-01\"}}")
    );
    assert_eq!(plan.status_line, b"HTTP/1.1 200 OK");
    assert_eq!(
        plan.headers[0],
        Header::new("Content-Type", "application/json")
    );
    assert_eq!(plan.headers[1].name, b"X-Request-Id");
    assert_eq!(plan.headers[1].value.len(), 16);
    assert_eq!(r.annotations.route_id.as_deref(), Some("derive-token"));
    assert_eq!(
        r.annotations.honeytokens,
        vec![HoneytokenRequest::Register {
            kind: "example-derived-api-token".into(),
            value: token.as_bytes().to_vec()
        }]
    );
    assert_eq!(r.mutations.len(), 1);

    // Same window: same token. Next window: a different token.
    let later = reply(host.invoke(&h, &token_invocation("abc", 1_767_225_700_000, vec![5; 64])));
    assert!(
        String::from_utf8(later.response.unwrap().body)
            .unwrap()
            .contains(token)
    );
    let next = reply(host.invoke(&h, &token_invocation("abc", 1_767_226_000_000, vec![5; 64])));
    assert!(
        !String::from_utf8(next.response.unwrap().body)
            .unwrap()
            .contains(token)
    );
}

#[test]
fn derive_token_misses_without_persona_facts() {
    let Some(host) = tokens_host() else { return };
    let mut inv = token_invocation("abc", 0, vec![]);
    inv.persona_json = r#"{"host":{"name":"x"}}"#.into();
    assert_eq!(
        host.invoke(&HandlerRef::new("tokens", "derive-token"), &inv),
        Ok(HandlerOutcome::Miss)
    );
}

#[test]
fn same_inputs_same_bytes() {
    let Some(host) = tokens_host() else { return };
    let h = HandlerRef::new("tokens", "derive-token");
    let inv = token_invocation("n", 1_767_225_600_000, vec![1; 64]);
    let a = host.invoke_detailed(&h, &inv);
    let b = host.invoke_detailed(&h, &inv);
    assert!(a.outcome.is_ok());
    assert_eq!(a.output, b.output);
    assert!(a.output.is_some());
    assert_eq!(
        a.fuel_consumed, b.fuel_consumed,
        "fuel is deterministic too"
    );

    // A second host, separately compiled, produces the same bytes.
    let other = tokens_host().unwrap();
    assert_eq!(other.invoke_detailed(&h, &inv).output, a.output);

    // Randomness arrives as data: other random bytes, other request id.
    let c = host.invoke_detailed(&h, &token_invocation("n", 1_767_225_600_000, vec![2; 64]));
    assert_ne!(c.output, a.output);
}

#[test]
fn session_counter_changes_answer_after_threshold() {
    let Some(wasm) = prebuilt("session_counter") else {
        return;
    };
    let host = host(HostConfig::default());
    host.install(ModuleSet::new().with(ModuleSource::new("counter", wasm)))
        .unwrap();
    let h = HandlerRef::new("counter", "session-counter");
    let mut a = token_invocation("", 0, vec![]);
    let mut b = a.clone();
    let mut statuses = Vec::new();
    for _ in 0..5 {
        let r = reply(host.invoke(&h, &a));
        statuses.push(String::from_utf8(r.response.clone().unwrap().status_line).unwrap());
        a.state.apply(&r.mutations);
    }
    assert_eq!(
        statuses,
        [
            "HTTP/1.1 401 Unauthorized",
            "HTTP/1.1 401 Unauthorized",
            "HTTP/1.1 401 Unauthorized",
            "HTTP/1.1 429 Too Many Requests",
            "HTTP/1.1 429 Too Many Requests",
        ]
    );
    assert_eq!(
        a.state.session.get("login_attempts"),
        Some(&StateValue::Int(5))
    );
    assert_eq!(
        a.state.actor.get("locked_out"),
        Some(&StateValue::Bool(true))
    );
    let locked = reply(host.invoke(&h, &a));
    let plan = locked.response.unwrap();
    assert_eq!(plan.disposition, Disposition::Close);
    assert_eq!(plan.body, b"locked on edge-gw-01");
    assert_eq!(locked.annotations.tags, vec!["example-lockout".to_owned()]);

    // Another session is unaffected: state lives in the snapshot, not in the module.
    let fresh = reply(host.invoke(&h, &b));
    assert_eq!(fresh.response.unwrap().body, b"attempt 1, 2 left");
    b.state.apply(&fresh.mutations);
    assert_eq!(
        b.state.session.get("login_attempts"),
        Some(&StateValue::Int(1))
    );
}

#[test]
fn hot_reload_swaps_modules() {
    let (Some(tokens), Some(counter)) = (prebuilt("derive_token"), prebuilt("session_counter"))
    else {
        return;
    };
    let host = host(HostConfig::default());
    host.install(ModuleSet::new().with(ModuleSource::new("m", tokens.clone())))
        .unwrap();
    let inv = token_invocation("n", 0, vec![]);
    assert!(
        host.invoke(&HandlerRef::new("m", "derive-token"), &inv)
            .is_ok()
    );

    let infos = host
        .install(ModuleSet::new().with(ModuleSource::new("m", counter)))
        .unwrap();
    assert_eq!(infos[0].handlers, vec!["session-counter".to_owned()]);
    assert!(matches!(
        host.invoke(&HandlerRef::new("m", "derive-token"), &inv),
        Err(ScriptError::UnknownHandler { .. })
    ));
    assert!(
        host.invoke(&HandlerRef::new("m", "session-counter"), &inv)
            .is_ok()
    );

    host.upsert(ModuleSource::new("t", tokens)).unwrap();
    assert_eq!(host.modules().len(), 2);
    assert!(host.remove("m"));
    assert!(!host.remove("m"));
    assert_eq!(host.modules().len(), 1);

    let metrics = host.metrics();
    assert!(
        metrics
            .iter()
            .any(|m| m.handler == "derive-token" && m.replies >= 1)
    );
    assert!(
        metrics
            .iter()
            .any(|m| m.handler == "session-counter" && m.replies == 1)
    );
}

fn signed_config(key: &SigningKey, required: bool) -> HostConfig {
    HostConfig {
        signatures: SignaturePolicy {
            required,
            trusted_keys: vec![hex::encode(key.verifying_key().as_bytes())],
            ..SignaturePolicy::default()
        },
        ..fast_config()
    }
}

#[test]
fn signature_verification_accepts_and_rejects() {
    let module = wasm(&returning(&rsh_script::abi::HandlerResult::Miss));
    let trusted = SigningKey::from_bytes(&[7u8; 32]);
    let rogue = SigningKey::from_bytes(&[8u8; 32]);
    let good_sig = trusted.sign(&signing_message(&module)).to_bytes().to_vec();
    let rogue_sig = rogue.sign(&signing_message(&module)).to_bytes().to_vec();

    let host = host(signed_config(&trusted, true));
    let load = |src: ModuleSource| host.install(ModuleSet::new().with(src));

    let info = load(ModuleSource::new("m", module.clone()).with_signature(good_sig.clone()))
        .expect("trusted signature accepted");
    assert_eq!(
        info[0].signed_by.as_deref(),
        Some(hex::encode(trusted.verifying_key().as_bytes()).as_str())
    );
    assert!(matches!(
        load(ModuleSource::new("m", module.clone())),
        Err(LoadError::SignatureMissing { .. })
    ));
    assert!(matches!(
        load(ModuleSource::new("m", module.clone()).with_signature(rogue_sig)),
        Err(LoadError::SignatureInvalid { .. })
    ));
    let mut tampered = module.clone();
    tampered.push(0);
    assert!(matches!(
        load(ModuleSource::new("m", tampered).with_signature(good_sig.clone())),
        Err(LoadError::SignatureInvalid { .. })
    ));
    assert!(matches!(
        load(ModuleSource::new("m", module.clone()).with_signature(vec![1, 2, 3])),
        Err(LoadError::SignatureInvalid { .. })
    ));

    // Optional signatures: unsigned accepted, a bad signature still refused.
    let host = host_optional(&trusted);
    assert!(
        host.install(ModuleSet::new().with(ModuleSource::new("m", module.clone())))
            .is_ok()
    );
    let mut bad = good_sig;
    bad[0] ^= 1;
    assert!(matches!(
        host.install(ModuleSet::new().with(ModuleSource::new("m", module).with_signature(bad))),
        Err(LoadError::SignatureInvalid { .. })
    ));
}

fn host_optional(key: &SigningKey) -> ScriptHost {
    host(signed_config(key, false))
}

#[test]
fn loads_a_signed_directory() {
    let module = wasm(&returning(&rsh_script::abi::HandlerResult::Miss));
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("alpha.wasm"), &module).unwrap();
    std::fs::write(
        dir.path().join("alpha.wasm.sig"),
        hex::encode(key.sign(&signing_message(&module)).to_bytes()),
    )
    .unwrap();
    std::fs::write(dir.path().join("beta.wasm"), &module).unwrap();
    std::fs::write(
        dir.path().join("beta.wasm.sig"),
        key.sign(&signing_message(&module)).to_bytes(),
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.txt"), "ignored").unwrap();

    let host = host(signed_config(&key, true));
    let set = ModuleSet::from_dir(dir.path(), 1 << 20).unwrap();
    let infos = host.install(set).unwrap();
    let ids: Vec<_> = infos.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["alpha", "beta"]);
    assert!(matches!(
        ModuleSet::from_dir(dir.path(), 4),
        Err(LoadError::TooLarge { .. })
    ));
}

#[test]
fn async_invoke_and_trait_object() {
    let Some(host) = tokens_host() else { return };
    let host = Arc::new(host);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let inv = token_invocation("n", 0, vec![]);
    let out =
        rt.block_on(host.invoke_async(HandlerRef::new("tokens", "derive-token"), inv.clone()));
    assert!(matches!(out, Ok(HandlerOutcome::Respond(_))));
    let dynamic: Arc<dyn HandlerInvoker> = host;
    assert!(
        dynamic
            .invoke(&HandlerRef::new("tokens", "derive-token"), &inv)
            .is_ok()
    );
}

#[test]
fn fresh_inputs_come_from_env() {
    let host = host(HostConfig::default());
    let a = host.fresh_inputs();
    let b = host.fresh_inputs();
    assert_eq!(a.unix_time_ms, 1_767_225_600_000);
    assert_eq!(a.random.len(), 64);
    assert_ne!(a.random, b.random);
}
