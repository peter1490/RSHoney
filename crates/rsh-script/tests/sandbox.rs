//! Sandbox bounds and ABI enforcement, with hand-written hostile modules.

mod common;

use common::*;
use rsh_script::abi::{self, HandlerResult, Invocation, Reply, ResponsePlan};
use rsh_script::{
    HandlerOutcome, HandlerRef, HostConfig, LoadError, ModuleSet, ModuleSource, ScriptError,
};

fn call(host: &rsh_script::ScriptHost) -> Result<HandlerOutcome, ScriptError> {
    host.invoke(&HandlerRef::new("m", "h"), &Invocation::default())
}

fn run_body(config: HostConfig, body: &str, extra: &str) -> Result<HandlerOutcome, ScriptError> {
    let host = host(config);
    install(&host, &guest_wat(&manifest(&["h"]), body, extra)).expect("install");
    call(&host)
}

#[test]
fn canned_miss_round_trips() {
    let host = host(fast_config());
    install(&host, &returning(&HandlerResult::Miss)).unwrap();
    assert_eq!(call(&host), Ok(HandlerOutcome::Miss));
    let info = host.modules();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].handlers, vec!["h".to_owned()]);
    assert_eq!(info[0].sdk_version, "wat-test");
}

#[test]
fn infinite_loop_is_stopped_by_fuel() {
    let r = run_body(fast_config(), "(loop $l (br $l)) (i64.const 0)", "");
    assert_eq!(r, Err(ScriptError::CpuLimit));
}

#[test]
fn infinite_loop_is_stopped_by_wall_clock() {
    let config = HostConfig {
        fuel_per_call: u64::MAX,
        timeout_ms: 100,
        epoch_tick_ms: 10,
        ..HostConfig::default()
    };
    let started = std::time::Instant::now();
    let r = run_body(config, "(loop $l (br $l)) (i64.const 0)", "");
    assert_eq!(r, Err(ScriptError::Timeout));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn unbounded_allocation_is_stopped_by_memory_limit() {
    let body = "(loop $l (br_if $l (i32.ne (memory.grow (i32.const 16)) (i32.const -1)))) \
                (i64.const 0)";
    let r = run_body(fast_config(), body, "");
    assert_eq!(r, Err(ScriptError::MemoryLimit));
}

#[test]
fn unbounded_table_growth_is_stopped() {
    let body = "(loop $l (br_if $l (i32.ne (table.grow $t (ref.null func) (i32.const 1000)) \
                (i32.const -1)))) (i64.const 0)";
    let r = run_body(fast_config(), body, "(table $t 1 funcref)");
    assert_eq!(r, Err(ScriptError::MemoryLimit));
}

#[test]
fn deep_recursion_traps() {
    let extra =
        "(func $f (param i32) (result i32) (call $f (i32.add (local.get 0) (i32.const 1))))";
    let r = run_body(
        fast_config(),
        "(drop (call $f (i32.const 0))) (i64.const 0)",
        extra,
    );
    assert!(
        matches!(r, Err(ScriptError::Trap { ref message }) if message.contains("stack")),
        "{r:?}"
    );
}

#[test]
fn guest_panic_is_a_trap() {
    let r = run_body(fast_config(), "unreachable", "");
    assert!(matches!(r, Err(ScriptError::Trap { .. })), "{r:?}");
}

#[test]
fn oversized_output_is_refused() {
    // Length beyond the limit, wherever it points.
    let r = run_body(
        fast_config(),
        &format!("(i64.const {})", packed(0, 16 * 1024 * 1024)),
        "",
    );
    assert_eq!(
        r,
        Err(ScriptError::OutputTooLarge {
            len: 16 * 1024 * 1024,
            max: 2 * 1024 * 1024
        })
    );
    // Valid bytes in memory, but more than a small configured limit.
    let config = HostConfig {
        max_output_bytes: 8,
        ..fast_config()
    };
    let big = abi::encode_result(&HandlerResult::fail("x".repeat(64))).unwrap();
    let host = host(config);
    // The manifest itself must fit the limit too: describe is checked the same way.
    let err = install(&host, &returning_wat(&big)).unwrap_err();
    assert!(matches!(
        err,
        LoadError::Describe {
            error: ScriptError::OutputTooLarge { .. },
            ..
        }
    ));
}

#[test]
fn output_outside_memory_is_malformed() {
    let r = run_body(
        fast_config(),
        &format!("(i64.const {})", packed(2 * 65536 - 4, 100)),
        "",
    );
    assert!(
        matches!(r, Err(ScriptError::MalformedOutput { .. })),
        "{r:?}"
    );
    let r = run_body(
        fast_config(),
        &format!("(i64.const {})", packed(u32::MAX, 16)),
        "",
    );
    assert!(
        matches!(r, Err(ScriptError::MalformedOutput { .. })),
        "{r:?}"
    );
}

#[test]
fn malformed_output_is_a_typed_error() {
    for bytes in [
        &b"garbage!"[..],
        b"",
        b"RSHR",
        b"RSHI\x01\x00\x00",
        b"RSHR\x02\x00\x00",
        b"RSHR\x01\x00\x09",
        b"RSHR\x01\x00\x00\x00",
        b"RSHR\x01\x00\x01\x01\xff\xff\xff\xff\x0f",
    ] {
        let host = host(fast_config());
        install(&host, &returning_wat(bytes)).unwrap();
        let r = call(&host);
        assert!(
            matches!(r, Err(ScriptError::MalformedOutput { .. })),
            "{bytes:?} -> {r:?}"
        );
    }
}

#[test]
fn unknown_result_version_is_rejected() {
    // A result is version 1, or version 2 when the reply carries effects (ABI.md §5.2). Any
    // other version is refused, even around a body that would otherwise decode.
    let valid = abi::encode_result(&HandlerResult::Miss).expect("encode");
    for version in [0, abi::RESULT_EFFECTS_VERSION + 1, u16::MAX] {
        let mut bytes = valid.clone();
        bytes[4..6].copy_from_slice(&version.to_le_bytes());
        let host = host(fast_config());
        install(&host, &returning_wat(&bytes)).unwrap();
        let Err(ScriptError::MalformedOutput { message }) = call(&host) else {
            panic!("version {version}: expected malformed output");
        };
        assert!(
            message.contains(&format!("unsupported ABI version {version}")),
            "{message}"
        );
    }
}

#[test]
fn effects_travel_in_a_version_2_result() {
    let mut reply = Reply::new().respond(ResponsePlan::new("HTTP/1.1 200 OK"));
    reply.effects.flow_events.push(abi::FlowEvent {
        flow: "login".into(),
        event: "failure".into(),
    });
    reply.effects.latency_class = Some("slow".into());
    let result = HandlerResult::Respond(reply.clone());
    let bytes = abi::encode_result(&result).expect("encode");
    assert_eq!(bytes[4..6], abi::RESULT_EFFECTS_VERSION.to_le_bytes());
    let host = host(fast_config());
    install(&host, &returning_wat(&bytes)).unwrap();
    assert_eq!(call(&host), Ok(HandlerOutcome::Respond(reply)));

    // Version 2 belongs to replies: effects after a miss are refused.
    let mut miss = abi::encode_result(&HandlerResult::Miss).expect("encode");
    miss[4..6].copy_from_slice(&abi::RESULT_EFFECTS_VERSION.to_le_bytes());
    miss.extend_from_slice(&[0, 0]); // empty `Effects`
    install(&host, &returning_wat(&miss)).unwrap();
    let Err(ScriptError::MalformedOutput { message }) = call(&host) else {
        panic!("expected malformed output");
    };
    assert!(message.contains("not a reply"), "{message}");
}

#[test]
fn handler_failure_and_policy_violation_are_typed() {
    let host = host(fast_config());
    install(&host, &returning(&HandlerResult::fail("no config"))).unwrap();
    assert_eq!(
        call(&host),
        Err(ScriptError::HandlerFailed {
            reason: "no config".into()
        })
    );
    let slow = HandlerResult::Respond(
        Reply::new().respond(ResponsePlan::new("HTTP/1.1 200 OK").delay_ms(3_600_000)),
    );
    install(&host, &returning(&slow)).unwrap();
    assert!(matches!(
        call(&host),
        Err(ScriptError::InvalidOutput { .. })
    ));
}

#[test]
fn modules_with_any_import_are_rejected_at_load() {
    let imports = [
        r#"(import "env" "now" (func (result i64)))"#,
        r#"(import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))"#,
        r#"(import "env" "g" (global i32))"#,
        r#"(import "env" "t" (table 1 funcref))"#,
    ];
    for import in imports {
        let host = host(fast_config());
        let err = install(
            &host,
            &guest_wat(&manifest(&["h"]), "(i64.const 0)", import),
        )
        .unwrap_err();
        assert!(
            matches!(err, LoadError::ForbiddenImport { .. }),
            "{import}: {err:?}"
        );
    }
    // An imported memory instead of an exported one.
    let wat = r#"(module (import "env" "memory" (memory 1)))"#;
    let host = host(fast_config());
    assert!(matches!(
        install(&host, wat).unwrap_err(),
        LoadError::ForbiddenImport { .. }
    ));
}

#[test]
fn missing_or_mistyped_exports_are_rejected() {
    let host = host(fast_config());
    let no_describe = r#"(module (memory (export "memory") 1)
        (func (export "rsh_alloc") (param i32) (result i32) (i32.const 0))
        (func (export "rsh_invoke") (param i32 i32) (result i64) (i64.const 0)))"#;
    let err = install(&host, no_describe).unwrap_err();
    assert!(
        matches!(err, LoadError::MissingExport { ref export, .. } if export == "rsh_describe"),
        "{err:?}"
    );
    let wrong_type = r#"(module (memory (export "memory") 1)
        (func (export "rsh_alloc") (param i64) (result i32) (i32.const 0))
        (func (export "rsh_describe") (result i64) (i64.const 0))
        (func (export "rsh_invoke") (param i32 i32) (result i64) (i64.const 0)))"#;
    let err = install(&host, wrong_type).unwrap_err();
    assert!(
        matches!(err, LoadError::MissingExport { ref export, .. } if export == "rsh_alloc"),
        "{err:?}"
    );
    let no_memory = r#"(module
        (func (export "rsh_alloc") (param i32) (result i32) (i32.const 0))
        (func (export "rsh_describe") (result i64) (i64.const 0))
        (func (export "rsh_invoke") (param i32 i32) (result i64) (i64.const 0)))"#;
    let err = install(&host, no_memory).unwrap_err();
    assert!(
        matches!(err, LoadError::MissingExport { ref export, .. } if export == "memory"),
        "{err:?}"
    );
}

#[test]
fn oversized_initial_memory_is_rejected_at_load() {
    let wat = guest_wat(&manifest(&["h"]), "(i64.const 0)", "").replace(
        r#"(memory (export "memory") 2)"#,
        r#"(memory (export "memory") 1024)"#,
    );
    let host = host(fast_config());
    assert!(matches!(
        install(&host, &wat).unwrap_err(),
        LoadError::MemoryTooLarge { .. }
    ));
}

#[test]
fn bad_manifests_are_rejected_at_load() {
    let host = host(fast_config());
    for (describe, what) in [
        (manifest(&[]), "empty"),
        (manifest(&["a", "a"]), "duplicate"),
        (manifest(&[""]), "empty name"),
        (b"RSHM\x02\x00\x00\x00".to_vec(), "version"),
        (b"RSHR\x01\x00\x00".to_vec(), "magic"),
        (b"\x00".to_vec(), "garbage"),
    ] {
        let err = install(&host, &guest_wat(&describe, "(i64.const 0)", "")).unwrap_err();
        assert!(
            matches!(
                err,
                LoadError::BadManifest { .. } | LoadError::Describe { .. }
            ),
            "{what}: {err:?}"
        );
    }
}

#[test]
fn runaway_start_function_fails_the_load() {
    let extra = "(func $spin (loop $l (br $l))) (start $spin)";
    let host = host(fast_config());
    let err = install(&host, &guest_wat(&manifest(&["h"]), "(i64.const 0)", extra)).unwrap_err();
    assert_eq!(
        err,
        LoadError::Describe {
            module: "m".into(),
            error: ScriptError::CpuLimit
        }
    );
}

#[test]
fn text_format_and_garbage_are_not_modules() {
    let host = host(fast_config());
    let text = returning(&HandlerResult::Miss).into_bytes();
    for bytes in [text, b"\0asm\x01\0\0\0\xff".to_vec(), vec![]] {
        let err = host
            .install(ModuleSet::new().with(ModuleSource::new("m", bytes)))
            .unwrap_err();
        assert!(matches!(err, LoadError::Compile { .. }), "{err:?}");
    }
}

#[test]
fn bad_alloc_results_are_abi_violations() {
    let host = host(fast_config());
    let zero = guest_wat(&manifest(&["h"]), "(i64.const 0)", "")
        .replace("(i32.const 65536))", "(i32.const 0))");
    install(&host, &zero).unwrap();
    assert!(matches!(call(&host), Err(ScriptError::AbiViolation { .. })));
    let outside = guest_wat(&manifest(&["h"]), "(i64.const 0)", "")
        .replace("(i32.const 65536))", "(i32.const 131070))");
    install(&host, &outside).unwrap();
    assert!(matches!(call(&host), Err(ScriptError::AbiViolation { .. })));
}

#[test]
fn unknown_module_handler_and_large_input() {
    let config = HostConfig {
        max_input_bytes: 64,
        ..fast_config()
    };
    let host = host(config);
    install(&host, &returning(&HandlerResult::Miss)).unwrap();
    assert!(matches!(
        host.invoke(&HandlerRef::new("x", "h"), &Invocation::default()),
        Err(ScriptError::UnknownModule { .. })
    ));
    assert!(matches!(
        host.invoke(&HandlerRef::new("m", "nope"), &Invocation::default()),
        Err(ScriptError::UnknownHandler { .. })
    ));
    let mut big = Invocation::default();
    big.request.body = vec![0; 100];
    assert!(matches!(
        host.invoke(&HandlerRef::new("m", "h"), &big),
        Err(ScriptError::InputTooLarge { max: 64, .. })
    ));
}

#[test]
fn each_call_gets_a_fresh_instance() {
    // A global counter, incremented per call: the first call of an instance returns Miss,
    // any later call in the same instance would return Fail.
    let miss = abi::encode_result(&HandlerResult::Miss).unwrap();
    let fail = abi::encode_result(&HandlerResult::fail("state leaked")).unwrap();
    let fail_at = OUTPUT_AT + 256;
    let extra = format!(
        r#"(global $calls (mut i32) (i32.const 0))
           (data (i32.const {OUTPUT_AT}) "{}")
           (data (i32.const {fail_at}) "{}")"#,
        escape(&miss),
        escape(&fail)
    );
    let body = format!(
        "(global.set $calls (i32.add (global.get $calls) (i32.const 1)))
         (if (result i64) (i32.eq (global.get $calls) (i32.const 1))
            (then (i64.const {}))
            (else (i64.const {})))",
        packed(OUTPUT_AT, miss.len()),
        packed(fail_at, fail.len())
    );
    let host = host(fast_config());
    install(&host, &guest_wat(&manifest(&["h"]), &body, &extra)).unwrap();
    for _ in 0..5 {
        assert_eq!(call(&host), Ok(HandlerOutcome::Miss));
    }
}

#[test]
fn failed_install_keeps_the_previous_set() {
    let host = host(fast_config());
    install(&host, &returning(&HandlerResult::Miss)).unwrap();
    let bad = ModuleSet::new()
        .with(ModuleSource::new(
            "ok",
            wasm(&returning(&HandlerResult::Miss)),
        ))
        .with(ModuleSource::new("bad", b"nope".to_vec()));
    assert!(host.install(bad).is_err());
    assert_eq!(host.modules().len(), 1);
    assert_eq!(call(&host), Ok(HandlerOutcome::Miss));
    let dup = ModuleSet::new()
        .with(ModuleSource::new(
            "m",
            wasm(&returning(&HandlerResult::Miss)),
        ))
        .with(ModuleSource::new(
            "m",
            wasm(&returning(&HandlerResult::Miss)),
        ));
    assert!(matches!(
        host.install(dup),
        Err(LoadError::DuplicateModule { .. })
    ));
}

#[test]
fn metrics_count_outcomes_by_kind() {
    let host = host(fast_config());
    install(&host, &returning(&HandlerResult::Miss)).unwrap();
    call(&host).unwrap();
    call(&host).unwrap();
    install(&host, &returning_wat(b"junk!!")).unwrap();
    call(&host).unwrap_err();
    let m = host.metrics();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].invocations, 3);
    assert_eq!(m[0].misses, 2);
    assert_eq!(m[0].failures, 1);
    assert_eq!(m[0].failures_by_kind.get("malformed_output"), Some(&1));
    assert!(m[0].fuel_consumed > 0);
}

#[test]
fn invalid_configuration_is_refused() {
    let env = std::sync::Arc::new(rsh_base::TestEnv::default());
    let bad = [
        HostConfig {
            fuel_per_call: 0,
            ..HostConfig::default()
        },
        HostConfig {
            signatures: rsh_script::SignaturePolicy {
                required: true,
                trusted_keys: vec![],
                ..rsh_script::SignaturePolicy::default()
            },
            ..HostConfig::default()
        },
        HostConfig {
            signatures: rsh_script::SignaturePolicy {
                required: false,
                trusted_keys: vec!["zz".into()],
                ..rsh_script::SignaturePolicy::default()
            },
            ..HostConfig::default()
        },
    ];
    for config in bad {
        assert!(matches!(
            rsh_script::ScriptHost::new(config, env.clone()),
            Err(LoadError::Config { .. })
        ));
    }
}

#[test]
fn module_limits_decide_how_much_initial_memory_loads() {
    // 1024 pages are 64 MiB, twice the default limit.
    let wat = guest_wat(&manifest(&["h"]), "(i64.const 0)", "").replace(
        r#"(memory (export "memory") 2)"#,
        r#"(memory (export "memory") 1024)"#,
    );
    let with = |bytes: u64| rsh_script::ModuleLimits {
        module: rsh_script::CallLimits {
            max_memory_bytes: Some(bytes),
            ..Default::default()
        },
        ..Default::default()
    };
    let h = host(fast_config());
    h.upsert_with_limits(ModuleSource::new("m", wasm(&wat)), with(128 << 20))
        .expect("a module given more memory loads");
    // A handler held below what the module starts with could never run.
    let mut limits = with(128 << 20);
    limits.handlers.insert(
        "h".into(),
        rsh_script::CallLimits {
            max_memory_bytes: Some(32 << 20),
            ..Default::default()
        },
    );
    let e = h
        .upsert_with_limits(ModuleSource::new("m", wasm(&wat)), limits)
        .unwrap_err();
    assert!(matches!(e, LoadError::MemoryTooLarge { .. }), "{e}");
    // A module held below the default is judged by its own limit.
    let small = guest_wat(&manifest(&["h"]), "(i64.const 0)", "");
    let e = h
        .upsert_with_limits(ModuleSource::new("s", wasm(&small)), with(64 * 1024))
        .unwrap_err();
    assert!(matches!(e, LoadError::MemoryTooLarge { .. }), "{e}");
}

#[test]
fn a_full_pool_makes_a_call_wait_when_asked_to() {
    let config = HostConfig {
        fuel_per_call: u64::MAX,
        timeout_ms: 300,
        pooling: Some(rsh_script::PoolingConfig {
            max_instances: 1,
            max_unused_warm_slots: 1,
            max_wait_ms: 60_000,
        }),
        ..HostConfig::default()
    };
    let host = std::sync::Arc::new(host(config));
    let looping = guest_wat(&manifest(&["h"]), "(loop $l (br $l)) (i64.const 0)", "");
    let set = ModuleSet::new()
        .with(ModuleSource::new("m", wasm(&looping)))
        .with(ModuleSource::new(
            "quick",
            wasm(&returning(&HandlerResult::Miss)),
        ));
    host.install(set).expect("install");
    // Calls that hold the only instance until the clock stops them, and quick ones beside
    // them: every call gets its turn.
    let threads: Vec<_> = (0..6)
        .map(|i| {
            let host = host.clone();
            std::thread::spawn(move || {
                let module = if i % 2 == 0 { "m" } else { "quick" };
                (
                    i,
                    host.invoke(&HandlerRef::new(module, "h"), &Invocation::default()),
                )
            })
        })
        .collect();
    for t in threads {
        let (i, r) = t.join().unwrap();
        if i % 2 == 0 {
            assert_eq!(r, Err(ScriptError::Timeout), "call {i}");
        } else {
            assert_eq!(r, Ok(HandlerOutcome::Miss), "call {i}");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_cache_directory_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("made-here");
    let config = |d: &std::path::Path| HostConfig {
        cache_dir: Some(d.to_owned()),
        ..fast_config()
    };
    let env = std::sync::Arc::new(rsh_base::TestEnv::default());
    rsh_script::ScriptHost::new(config(&dir), env.clone()).expect("a new directory");
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o720)).unwrap();
    let e = rsh_script::ScriptHost::new(config(&dir), env).unwrap_err();
    assert!(e.to_string().contains("may write it"), "{e}");
}

#[cfg(unix)]
#[test]
fn a_cache_directory_others_can_replace_is_refused() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let tmp = tempfile::tempdir().unwrap();
    let mode = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let start = |d: std::path::PathBuf| {
        let config = HostConfig {
            cache_dir: Some(d),
            ..fast_config()
        };
        let env = std::sync::Arc::new(rsh_base::TestEnv::default());
        rsh_script::ScriptHost::new(config, env).map_err(|e| e.to_string())
    };
    let open = tmp.path().join("open");
    std::fs::create_dir(&open).unwrap();
    mode(&open, 0o777);
    // Private itself, under a directory where anyone can rename it and put another there.
    let e = start(open.join("cache")).unwrap_err();
    assert!(e.contains("could replace it"), "{e}");
    let e = start(open.join("cache/deeper")).unwrap_err();
    assert!(e.contains("could replace it"), "{e}");
    // The sticky bit prevents that.
    mode(&open, 0o1777);
    start(open.join("cache")).expect("under a sticky directory");
    // A link is resolved once: what it points at is checked, and used even if the link moves.
    let private = tmp.path().join("private");
    std::fs::create_dir(&private).unwrap();
    mode(&private, 0o700);
    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    mode(&shared, 0o777);
    let link = tmp.path().join("link");
    symlink(&shared, &link).unwrap();
    let e = start(link.clone()).unwrap_err();
    assert!(e.contains("may write it"), "{e}");
    std::fs::remove_file(&link).unwrap();
    symlink(&private, &link).unwrap();
    let host = start(link.clone()).expect("a link to a private directory");
    std::fs::remove_file(&link).unwrap();
    symlink(&shared, &link).unwrap();
    install(&host, &returning(&HandlerResult::Miss)).unwrap();
    assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
    // Of another account (only root could write there, and then it is root's own).
    let system = std::path::Path::new("/usr/lib");
    let ours = std::fs::metadata(tmp.path()).unwrap().uid();
    if ours != 0 && system.is_dir() {
        let e = start(system.to_owned()).unwrap_err();
        assert!(e.contains("not writable"), "{e}");
    }
}

#[cfg(unix)]
#[test]
fn a_cache_that_holds_something_others_could_write_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = tempfile::tempdir().unwrap();
    let start_at = |dir: &std::path::Path| {
        let config = HostConfig {
            cache_dir: Some(dir.to_owned()),
            ..fast_config()
        };
        let env = std::sync::Arc::new(rsh_base::TestEnv::default());
        rsh_script::ScriptHost::new(config, env).map_err(|e| e.to_string())
    };
    let mode = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    // Filled by a real module, then taken over as it stands.
    let filled = tmp.path().join("filled");
    let host = start_at(&filled).unwrap();
    install(&host, &returning(&HandlerResult::Miss)).unwrap();
    assert_eq!(call(&host), Ok(HandlerOutcome::Miss));
    drop(host);
    start_at(&filled).expect("the cache this account filled");
    // The rest in a cache nothing was compiled into: the compiler's cleaner, which removes
    // what it does not know, has nothing to start it there.
    let dir = tmp.path().join("cache");
    let start = || start_at(&dir);
    start().expect("a new directory");
    let refused = |what: &str| {
        let e = start().map(|_| ()).expect_err(what);
        assert!(e.contains("could put code in it"), "{what}: {e}");
    };
    // A directory inside that anyone may write, wherever it is.
    for sub in ["modules", "modules/x/y"] {
        let sub = dir.join(sub);
        std::fs::create_dir_all(&sub).unwrap();
        mode(&sub, 0o777);
        refused("a world-writable directory");
        mode(&sub, 0o1777);
        refused("a sticky one too: others add files to it");
        mode(&sub, 0o700);
    }
    start().expect("repaired");
    // A file anyone may rewrite.
    let file = dir.join("modules/x/y/compiled");
    std::fs::write(&file, b"code").unwrap();
    mode(&file, 0o646);
    refused("a world-writable file");
    std::fs::remove_file(&file).unwrap();
    // A link leads wherever it leads.
    let link = dir.join("modules/x/link");
    symlink(tmp.path(), &link).unwrap();
    refused("a link");
    std::fs::remove_file(&link).unwrap();
    // A group that cannot enter the directory cannot write what is below, whatever its mode
    // (an account with umask 002 makes such files itself); one that can enter could.
    let sub = dir.join("modules/x");
    mode(&sub, 0o775);
    start().expect("out of the group's reach");
    mode(&dir, 0o750);
    refused("a directory its group may write and reach");
}
