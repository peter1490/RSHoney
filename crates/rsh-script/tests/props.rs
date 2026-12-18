//! Property tests: arbitrary bytes as a module, as a manifest, as a handler result, and
//! arbitrary requests through a real handler. The property is always the same: no panic, and
//! every failure is a typed error.

mod common;

use std::sync::OnceLock;

use common::*;
use proptest::prelude::*;
use rsh_script::abi::{self, Header, Invocation, RequestView, StateValue};
use rsh_script::{HandlerOutcome, HandlerRef, ModuleSet, ModuleSource, ScriptError, ScriptHost};

fn shared_host() -> &'static ScriptHost {
    static HOST: OnceLock<ScriptHost> = OnceLock::new();
    HOST.get_or_init(|| host(fast_config()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_bytes_never_decode_into_a_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = abi::decode_result(&data);
        let _ = abi::decode_manifest(&data);
        let _ = abi::decode_call(&data);
        let mut framed = b"RSHR\x01\x00".to_vec();
        framed.extend_from_slice(&data);
        let _ = abi::decode_result(&framed);
    }

    #[test]
    fn arbitrary_bytes_as_a_module_are_refused_cleanly(
        data in proptest::collection::vec(any::<u8>(), 0..2048),
        with_header in any::<bool>(),
    ) {
        let mut bytes = if with_header { b"\0asm\x01\0\0\0".to_vec() } else { Vec::new() };
        bytes.extend_from_slice(&data);
        let r = shared_host().install(ModuleSet::new().with(ModuleSource::new("fuzz", bytes)));
        prop_assert!(r.is_err());
    }
}

proptest! {
    // Each case compiles a module; keep the count modest.
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn arbitrary_result_bytes_yield_typed_outcomes(
        data in proptest::collection::vec(any::<u8>(), 0..256),
        framed in any::<bool>(),
    ) {
        let mut bytes = if framed { b"RSHR\x01\x00".to_vec() } else { Vec::new() };
        bytes.extend_from_slice(&data);
        let host = host(fast_config());
        install(&host, &returning_wat(&bytes)).expect("install");
        match host.invoke(&HandlerRef::new("m", "h"), &Invocation::default()) {
            Ok(_)
            | Err(ScriptError::MalformedOutput { .. })
            | Err(ScriptError::HandlerFailed { .. })
            | Err(ScriptError::InvalidOutput { .. }) => {}
            Err(other) => prop_assert!(false, "unexpected error kind: {other:?}"),
        }
    }

    #[test]
    fn arbitrary_manifest_bytes_load_or_fail_cleanly(
        data in proptest::collection::vec(any::<u8>(), 0..128),
        framed in any::<bool>(),
    ) {
        let mut bytes = if framed { b"RSHM\x01\x00".to_vec() } else { Vec::new() };
        bytes.extend_from_slice(&data);
        let host = host(fast_config());
        let _ = install(&host, &guest_wat(&bytes, "(i64.const 0)", ""));
    }
}

fn tokens_host() -> Option<&'static ScriptHost> {
    static HOST: OnceLock<Option<ScriptHost>> = OnceLock::new();
    HOST.get_or_init(|| {
        let wasm = prebuilt("derive_token")?;
        let counter = prebuilt("session_counter")?;
        let h = host(rsh_script::HostConfig::default());
        h.install(
            ModuleSet::new()
                .with(ModuleSource::new("tokens", wasm))
                .with(ModuleSource::new("counter", counter)),
        )
        .ok()?;
        Some(h)
    })
    .as_ref()
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..max)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn example_handlers_survive_arbitrary_requests(
        method in bytes(16),
        target in bytes(128),
        headers in proptest::collection::vec((bytes(24), bytes(64)), 0..8),
        body in bytes(256),
        random in bytes(80),
        time in any::<u64>(),
        counter in any::<i64>(),
        persona in prop_oneof![Just(None), bytes(64).prop_map(|b| Some(String::from_utf8_lossy(&b).into_owned()))],
    ) {
        let Some(host) = tokens_host() else { return Ok(()) };
        let mut inv = Invocation {
            request: RequestView {
                method,
                target,
                version: b"HTTP/1.1".to_vec(),
                headers: headers.into_iter().map(|(n, v)| Header::new(n, v)).collect(),
                body,
                anomalies: vec![],
            },
            persona_json: persona.unwrap_or_else(common::persona),
            ..Invocation::default()
        };
        inv.inputs.unix_time_ms = time;
        inv.inputs.random = random;
        inv.state.session.insert("login_attempts".into(), StateValue::Int(counter));
        for h in [HandlerRef::new("tokens", "derive-token"), HandlerRef::new("counter", "session-counter")] {
            let out = host.invoke(&h, &inv);
            prop_assert!(
                matches!(out, Ok(HandlerOutcome::Respond(_)) | Ok(HandlerOutcome::Miss)),
                "{h:?}: {out:?}"
            );
        }
    }
}
