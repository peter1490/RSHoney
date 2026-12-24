//! The illustrative descriptors under `tests/fixtures/` (also quoted in the README) parse and
//! validate, and typos or unsafe values are rejected.

use rsh_twin::{
    BackendSpec, Decision, ExploitStage, KindConfig, PoolConfig, QualificationPolicy, SessionFacts,
    TwinError, TwinKind,
};

const KINDS: &str = include_str!("fixtures/illustrative-twin-kinds.yaml");
const POLICY: &str = include_str!("fixtures/illustrative-qualification-policy.yaml");

fn kinds() -> Vec<KindConfig> {
    serde_yaml_ng::from_str(KINDS).expect("parse kinds")
}

/// Validates one kind the way the pool does (descriptor plus pool-level bounds).
fn validate(kind: &KindConfig) -> Result<(), TwinError> {
    PoolConfig {
        kinds: vec![kind.clone()],
        max_total_twins: 64,
        ..pool_defaults()
    }
    .validate()
}

fn pool_defaults() -> PoolConfig {
    serde_yaml_ng::from_str("max_total_twins: 1\nkinds: []\n").expect("defaults")
}

#[test]
fn illustrative_kinds_parse_and_validate() {
    let kinds = kinds();
    let drivers: Vec<&str> = kinds.iter().map(|k| k.spec.backend.driver_name()).collect();
    assert_eq!(drivers, ["docker", "firecracker", "qemu"]);
    for k in &kinds {
        validate(k).unwrap_or_else(|e| panic!("{}: {e}", k.spec.kind));
    }
    let BackendSpec::Docker(d) = &kinds[0].spec.backend else {
        panic!("docker first");
    };
    assert!(d.read_only_root);
}

#[test]
fn descriptor_typos_and_unsafe_values_are_rejected() {
    for (from, to) in [
        ("read_only_root", "read_only_rot"),
        ("snapshot_path", "snapshot_pth"),
        ("disk_format", "disk_fromat"),
        ("driver: qemu", "driver: vmware"),
        ("from: snapshot", "from: magic"),
    ] {
        assert!(KINDS.contains(from), "{from}");
        let bad = KINDS.replacen(from, to, 1);
        assert!(
            serde_yaml_ng::from_str::<Vec<KindConfig>>(&bad).is_err(),
            "{from} -> {to} accepted"
        );
    }
    for (from, to) in [
        // Shell metacharacters in an image reference.
        ("image: nginx:alpine", "image: \"nginx:alpine;id\""),
        // Path traversal in a VM image path.
        ("slot1.qcow2", "../../etc/shadow"),
        // A snapshot whose baked network differs from the configured one.
        (
            "          twin_address: 10.77.0.10",
            "          twin_address: 10.77.0.11",
        ),
        // Internal snapshots require qcow2.
        ("disk_format: qcow2", "disk_format: raw"),
        // tmpfs larger than the disk budget of a read-only root.
        ("size_mib: 16", "size_mib: 4096"),
    ] {
        assert!(KINDS.contains(from), "{from}");
        let bad = KINDS.replacen(from, to, 1);
        let parsed: Vec<KindConfig> = serde_yaml_ng::from_str(&bad).expect("still parses");
        assert!(
            parsed.iter().any(|k| validate(k).is_err()),
            "{from} -> {to} validated"
        );
    }
}

#[test]
fn illustrative_policy() {
    let policy: QualificationPolicy = serde_yaml_ng::from_str(POLICY).expect("parse policy");
    policy.validate().expect("valid");
    let windows = TwinKind::new("windows-server").expect("kind");
    let web = TwinKind::new("web-nginx").expect("kind");

    let mut facts = SessionFacts {
        session_id: "s1".into(),
        actor_watchlisted: true,
        ..Default::default()
    };
    assert!(policy.evaluate(&facts, Some(&windows)).granted());
    let q = policy.evaluate(&facts, Some(&web));
    assert_eq!(q.decision, Decision::Deny);
    assert_eq!(q.rule, None);

    facts.exploit_stage = ExploitStage::Trigger;
    assert!(policy.evaluate(&facts, Some(&web)).granted());
    facts.exposure_class = Some("BRANDED".into());
    let q = policy.evaluate(&facts, Some(&web));
    assert_eq!(q.rule.as_deref(), Some("deny-branded-exposure"));
    assert!(!q.granted());
}

/// The kind specs shipped with the twin images (`twins/`) load and validate like a farm would
/// load them, and name what the image expects.
#[test]
fn shipped_twin_kinds_parse_and_validate() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../twins/wordpress/kind.yaml");
    let text = std::fs::read_to_string(&path).expect("twins/wordpress/kind.yaml");
    let kinds: Vec<KindConfig> = serde_yaml_ng::from_str(&text).expect("parse");
    let [kind] = kinds.as_slice() else {
        panic!("one kind")
    };
    validate(kind).expect("valid");
    assert_eq!(kind.spec.kind.as_str(), "wordpress");
    assert_eq!(kind.spec.services.len(), 1);
    assert_eq!(
        (
            kind.spec.services[0].name.as_str(),
            kind.spec.services[0].port
        ),
        ("http", 80)
    );
    let BackendSpec::Docker(d) = &kind.spec.backend else {
        panic!("a docker kind")
    };
    assert!(d.read_only_root);
    d.validate(&kind.spec.limits).expect("docker spec");
    // Every vuln pack is off unless the operator switches it on.
    assert_eq!(d.env.get("SITE_VULNS").map(String::as_str), Some(""));
    let site: std::collections::BTreeMap<String, serde_yaml_ng::Value> =
        serde_yaml_ng::from_str(d.env.get("SITE").expect("SITE")).expect("SITE is JSON");
    for key in ["url", "title", "admin", "users", "posts", "uploads"] {
        assert!(site.contains_key(key), "{key}");
    }
}
