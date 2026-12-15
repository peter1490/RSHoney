//! Persona and directory validation.

mod common;

use common::*;
use rsh_proto_kerberos::persona::{KdcPersona, Outcome};
use rsh_proto_kerberos::principal::MemoryPrincipalStore;

#[test]
fn fixtures_load_and_start_with_the_unverified_marker() {
    for f in [
        "illustrative-persona-a.yaml",
        "illustrative-persona-b.yaml",
        "illustrative-directory.yaml",
    ] {
        assert!(
            fixture_text(f).starts_with("# UNVERIFIED — not captured from a reference system"),
            "{f}"
        );
    }
    persona_a().validate().unwrap_or_else(|e| panic!("{e}"));
    persona_b().validate().unwrap_or_else(|e| panic!("{e}"));
    let _ = directory();
}

fn edit(f: impl FnOnce(&mut serde_yaml_ng::Value)) -> Result<KdcPersona, String> {
    let mut v: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&fixture_text("illustrative-persona-a.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
    f(&mut v);
    let text = serde_yaml_ng::to_string(&v).unwrap_or_else(|e| panic!("{e}"));
    KdcPersona::from_yaml(&text).map_err(|e| e.to_string())
}

#[test]
fn invalid_personas_are_refused() {
    // Missing outcome.
    let e = edit(|v| {
        if let Some(m) = v["errors"]["outcomes"].as_mapping_mut() {
            m.remove("clock_skew");
        }
    });
    assert!(e.as_ref().is_err_and(|e| e.contains("clock_skew")), "{e:?}");
    // Unknown field.
    assert!(edit(|v| v["realm"]["nickname"] = "x".into()).is_err());
    // Bad hex.
    assert!(edit(|v| v["tickets"]["transited_hex"] = "zz".into()).is_err());
    // Wrong enc-part tag.
    assert!(edit(|v| v["encoding"]["enc_as_rep_part_tag"] = 27.into()).is_err());
    // Not a string tag.
    assert!(edit(|v| v["encoding"]["string_tag"] = 2.into()).is_err());
    // Unknown etype.
    assert!(
        edit(|v| v["encryption"]["supported"] =
            serde_yaml_ng::from_str("[18, 99]").unwrap_or_default())
        .is_err()
    );
    // Limits beyond caps.
    assert!(edit(|v| v["decoding"]["limits"]["max_depth"] = 1000.into()).is_err());
    assert!(edit(|v| v["transport"]["datagram"]["max_reply_bytes"] = 10.into()).is_err());
    assert!(edit(|v| v["transport"]["datagram"]["max_amplification_percent"] = 0.into()).is_err());
    // Delay above bound.
    assert!(edit(|v| v["pacing"]["error"]["max_ms"] = 120_000.into()).is_err());
    // Flag bit out of range.
    assert!(
        edit(|v| v["tickets"]["tgt_flags"]["always"] =
            serde_yaml_ng::from_str("[32]").unwrap_or_default())
        .is_err()
    );
    // Transport outcome used as a request outcome.
    assert!(edit(|v| v["as_exchange"]["unsupported_preauth"] = "rate_limited".into()).is_err());
    // Every outcome name round-trips.
    for o in Outcome::ALL {
        assert!(!o.name().is_empty());
    }
}

fn dir(text: &str) -> Result<MemoryPrincipalStore, String> {
    MemoryPrincipalStore::from_yaml(text).map_err(|e| e.to_string())
}

const TGS: &str = "  - { name: [krbtgt, R.EXAMPLE], name_type: 2, kind: ticket_granting, state: active, preauth_required: true, etypes: [18], kvno: 1 }\n";

#[test]
fn invalid_directories_are_refused() {
    // Bait on the ticket-granting principal: refused (its keys are generated per decoy).
    let e = dir(
        "realm: R.EXAMPLE\nprincipals:\n  - { name: [krbtgt, R.EXAMPLE], name_type: 2, kind: ticket_granting, state: active, preauth_required: true, etypes: [18], kvno: 1, bait: { role: honey_account, honeytoken_id: t, password: p } }\n",
    );
    assert!(
        e.as_ref().is_err_and(|e| e.contains("generated per decoy")),
        "{e:?}"
    );
    // No ticket-granting principal.
    assert!(dir("realm: R.EXAMPLE\nprincipals: []\n").is_err());
    // Both password sources.
    let e = dir(&format!(
        "realm: R.EXAMPLE\nprincipals:\n{TGS}  - {{ name: [u], name_type: 1, kind: user, state: active, preauth_required: true, etypes: [18], kvno: 1, bait: {{ role: honey_account, honeytoken_id: t, password: p, password_from_auth_policy: true }} }}\n"
    ));
    assert!(e.is_err());
    // Neither.
    let e = dir(&format!(
        "realm: R.EXAMPLE\nprincipals:\n{TGS}  - {{ name: [u], name_type: 1, kind: user, state: active, preauth_required: true, etypes: [18], kvno: 1, bait: {{ role: honey_account, honeytoken_id: t }} }}\n"
    ));
    assert!(e.is_err());
    // There is no field for raw key material.
    let e = dir(&format!(
        "realm: R.EXAMPLE\nprincipals:\n{TGS}  - {{ name: [u], name_type: 1, kind: user, state: active, preauth_required: true, etypes: [23], kvno: 1, key_hex: 00112233445566778899aabbccddeeff }}\n"
    ));
    assert!(e.is_err());
    // Duplicate names and SPNs.
    let e = dir(&format!(
        "realm: R.EXAMPLE\nprincipals:\n{TGS}  - {{ name: [u], name_type: 1, kind: user, state: active, preauth_required: true, etypes: [18], kvno: 1 }}\n  - {{ name: [u], name_type: 1, kind: user, state: active, preauth_required: true, etypes: [18], kvno: 1 }}\n"
    ));
    assert!(e.is_err());
    // Iterations bound.
    let e = dir(&format!(
        "realm: R.EXAMPLE\nprincipals:\n{TGS}  - {{ name: [u], name_type: 1, kind: user, state: active, preauth_required: true, etypes: [18], iterations: 0, kvno: 1 }}\n"
    ));
    assert!(e.is_err());
}

#[test]
fn bait_debug_output_redacts_passwords() {
    let d: rsh_proto_kerberos::principal::DirectoryDescriptor =
        serde_yaml_ng::from_str(&fixture_text("illustrative-directory.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
    let dbg = format!("{d:?}");
    assert!(!dbg.contains(HONEY_PW) && !dbg.contains(SPN_PW) && dbg.contains("<redacted>"));
    let store = directory();
    let dbg = format!("{store:?}");
    assert!(!dbg.contains(HONEY_PW));
}
