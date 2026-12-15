//! Persona loading is strict: unknown fields, unknown placeholders and inconsistencies fail.

mod common;

use common::*;
use rsh_proto_redis::RedisPersona;

fn tweak(from: &str, to: &str) -> Result<RedisPersona, rsh_proto_redis::PersonaError> {
    let text = fixture("illustrative-alpha.yaml");
    assert!(text.contains(from), "{from}");
    RedisPersona::from_yaml(&text.replacen(from, to, 1))
}

#[test]
fn fixtures_load_and_serialise() {
    for p in [alpha(), beta()] {
        let json = serde_json::to_string(&*p).expect("serialise");
        let back: RedisPersona = serde_json::from_str(&json).expect("round trip");
        assert_eq!(back, *p);
    }
}

#[test]
fn strictness() {
    assert!(
        tweak("  port: 6379\n", "  port: 6379\n  colour: blue\n").is_err(),
        "unknown field"
    );
    assert!(
        tweak(
            "{ error: \"ERR alpha: syntax\" }",
            "{ error: \"ERR {nope}\" }"
        )
        .is_err(),
        "unknown placeholder"
    );
    assert!(tweak("rdb_version: \"0010\"", "rdb_version: \"10\"").is_err());
    assert!(tweak("renamed: []", "renamed: [{ from: nosuch, to: x }]").is_err());
    assert!(tweak("  databases: 4\n", "  databases: 0\n").is_err());
    assert!(tweak("  max_proto: 3", "  max_proto: 4").is_err());
    assert!(
        tweak("{ raw: \"2b 72 61 77 0d 0a\" }", "{ raw: \"2b7\" }").is_err(),
        "odd hex"
    );
    assert!(
        tweak("  - { name: get, arity: 2,", "  - { name: set, arity: 2,").is_err(),
        "duplicate command"
    );
    assert!(tweak("  max_commands: 100000", "  max_commands: 0").is_err());
    let e = tweak("session_secs: 3600", "session_secs: 0").unwrap_err();
    assert_eq!(e.path, "timeouts");
}
