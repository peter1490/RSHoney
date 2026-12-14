//! Fleet desired state: validation rules and Ed25519 signing.

use rsh_base::{TestEnv, Transport};
use rsh_core::fleet::signing::{
    DESIRED_STATE_KIND, SignedDocument, SigningError, TrustedKeys, generate_signing_key,
    key_id_for, sign,
};
use rsh_core::fleet::*;
use rsh_core::ids::{DecoyId, PersonaId, SensorId};
use rsh_core::{ExposureClass, Sha256Digest, Timestamp};

fn t(s: &str) -> Timestamp {
    Timestamp::parse(s).unwrap()
}

fn now() -> Timestamp {
    t("2026-12-14T09:00:00Z")
}

fn approval(who: &str, scope: ApprovalScope) -> Approval {
    Approval {
        approver: who.into(),
        scope,
        at: t("2026-12-13T10:00:00Z"),
        comment: None,
    }
}

fn state(env: &TestEnv) -> DesiredState {
    DesiredState {
        generation: 42,
        issued_at: now(),
        sensors: vec![Sensor {
            id: SensorId::generate(env),
            name: "edge-ams-1".into(),
            group: "ams".into(),
            provider: Some("hosting-a".into()),
            region: Some("eu-west".into()),
            addresses: vec![
                "198.51.100.20".parse().unwrap(),
                "198.51.100.21".parse().unwrap(),
            ],
            tunnel_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            state: NodeState::Active,
        }],
        farm_nodes: vec![FarmNode {
            name: "farm-1".into(),
            region: Some("eu-west".into()),
            max_sessions: 10_000,
            state: NodeState::Active,
            labels: Default::default(),
        }],
        twin_pools: vec![TwinPoolSpec {
            name: "wordpress-6".into(),
            dressed: false,
            hypervisor: Hypervisor::Firecracker,
            image: "registry.invalid/twins/wordpress:6".into(),
            image_sha256: Sha256Digest::of(b"image"),
            profile: Some("wordpress@6.4.2".parse().unwrap()),
            min_warm: 2,
            max_size: 8,
            idle_timeout_seconds: 600,
            max_session_seconds: 3600,
            limits: TwinLimits {
                vcpus: 1,
                memory_mib: 1024,
                disk_mib: 4096,
                bandwidth_kbps: 2048,
            },
        }],
        decoys: vec![Decoy {
            id: DecoyId::generate(env),
            name: Some("fw-edge-02".into()),
            persona: PersonaId::generate(env),
            profiles: vec![ProfileBinding {
                profile: "fortinet-fortigate@7.2.4".parse().unwrap(),
                surfaces: vec![
                    Surface {
                        port: 443,
                        transport: Transport::Tcp,
                        protocol: "https".into(),
                        tls: Some(SurfaceTls {
                            tls_persona: "fortios-7.2".into(),
                            certificate: "gui".into(),
                        }),
                    },
                    Surface {
                        port: 500,
                        transport: Transport::Udp,
                        protocol: "ike".into(),
                        tls: None,
                    },
                ],
                vuln_packs: vec!["cve-2024-21762".into()],
            }],
            addresses: vec!["198.51.100.20".parse().unwrap()],
            sensor_group: "ams".into(),
            exposure: ExposureClass::ExternalUnattributed,
            twin_policy: TwinQualificationPolicy {
                enabled: true,
                pool: Some("wordpress-6".into()),
                min_stage: Some(rsh_core::AttackStage::Trigger),
                on_honey_credential: true,
                on_watched_actor: true,
                max_concurrent: 2,
                max_session_seconds: 1800,
            },
            egress: EgressPolicy {
                mode: EgressMode::FakeInternet,
                fetch_proxy: Some(FetchProxyPolicy {
                    max_bytes: 10 << 20,
                    max_fetches_per_session: 5,
                    schemes: vec!["http".into(), "https".into()],
                }),
                controlled_callback: None,
            },
            lifecycle: LifecycleState::Active,
            approvals: vec![
                approval("alice", ApprovalScope::Exposure),
                approval("bob", ApprovalScope::Exposure),
            ],
            labels: Default::default(),
        }],
    }
}

#[test]
fn valid_state_has_no_issues() {
    let env = TestEnv::default();
    assert_eq!(state(&env).validate(now()), vec![]);
}

#[test]
fn json_and_yaml_round_trip() {
    let env = TestEnv::default();
    let s = state(&env);
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(serde_json::from_str::<DesiredState>(&json).unwrap(), s);
    let yaml = serde_yaml_ng::to_string(&s).unwrap();
    assert_eq!(serde_yaml_ng::from_str::<DesiredState>(&yaml).unwrap(), s);
    // Unknown keys in a desired state are typos, not extensions.
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    v["decoys"][0]["exposre"] = "lab".into();
    assert!(serde_json::from_value::<DesiredState>(v).is_err());
}

fn codes(s: &DesiredState) -> Vec<FleetIssueCode> {
    s.validate(now()).into_iter().map(|i| i.code).collect()
}

#[test]
fn internet_exposure_needs_two_distinct_approvers() {
    let env = TestEnv::default();
    let mut s = state(&env);
    s.decoys[0].approvals = vec![
        approval("alice", ApprovalScope::Exposure),
        approval("alice", ApprovalScope::Exposure),
        approval("bob", ApprovalScope::Deploy),
    ];
    assert_eq!(codes(&s), [FleetIssueCode::ExposureNotApproved]);
    // Not exposed yet: fine.
    s.decoys[0].lifecycle = LifecycleState::PendingApproval;
    assert!(codes(&s).is_empty());
    // Internal decoys do not need the internet-exposure rule.
    s.decoys[0].lifecycle = LifecycleState::Active;
    s.decoys[0].exposure = ExposureClass::Internal;
    assert!(codes(&s).is_empty());
}

#[test]
fn controlled_callback_rules() {
    let env = TestEnv::default();
    let mut s = state(&env);
    s.decoys[0].egress.controlled_callback = Some(ControlledCallback {
        destination: "192.0.2.200:4444".parse().unwrap(),
        expires_at: t("2026-12-14T08:00:00Z"),
        max_bytes: 1 << 20,
    });
    s.decoys[0].exposure = ExposureClass::Internal;
    let c = codes(&s);
    assert!(c.contains(&FleetIssueCode::CallbackNotApproved));
    assert!(c.contains(&FleetIssueCode::CallbackExpired));
    assert!(c.contains(&FleetIssueCode::CallbackOnInternalDecoy));
}

#[test]
fn reference_and_conflict_rules() {
    let env = TestEnv::default();
    let mut s = state(&env);
    let mut twin = s.decoys[0].clone();
    twin.addresses = vec![
        "198.51.100.20".parse().unwrap(),
        "203.0.113.9".parse().unwrap(),
    ];
    twin.twin_policy.pool = Some("missing".into());
    twin.profiles[0].surfaces.push(Surface {
        port: 443,
        transport: Transport::Tcp,
        protocol: "http".into(),
        tls: None,
    });
    s.decoys.push(twin);
    s.twin_pools[0].min_warm = 9;
    let c = codes(&s);
    for expected in [
        FleetIssueCode::Duplicate,
        FleetIssueCode::AddressConflict,
        FleetIssueCode::AddressNotOwned,
        FleetIssueCode::UnknownTwinPool,
        FleetIssueCode::SurfaceConflict,
        FleetIssueCode::PoolSizeInverted,
    ] {
        assert!(c.contains(&expected), "{expected} missing from {c:?}");
    }
    let mut s = state(&env);
    s.decoys[0].sensor_group = "nowhere".into();
    s.decoys[0].twin_policy.max_concurrent = 0;
    let c = codes(&s);
    assert!(c.contains(&FleetIssueCode::UnknownSensorGroup));
    assert!(c.contains(&FleetIssueCode::TwinPolicyInert));
}

#[test]
fn sign_and_verify() {
    let env = TestEnv::default();
    let s = state(&env);
    let key = generate_signing_key(&env);
    let key_id = key_id_for(&key.verifying_key());
    assert_eq!(key_id.len(), 16);
    let doc = s.sign(&key, &key_id).unwrap();
    assert_eq!(doc.kind, DESIRED_STATE_KIND);
    let mut trusted = TrustedKeys::new();
    trusted
        .insert_hex(&key_id, &hex::encode(key.verifying_key().as_bytes()))
        .unwrap();
    assert_eq!(DesiredState::verify(&doc, &trusted).unwrap(), s);

    // The signed document itself travels as JSON.
    let wire = serde_json::to_string(&doc).unwrap();
    let doc2: SignedDocument = serde_json::from_str(&wire).unwrap();
    assert_eq!(DesiredState::verify(&doc2, &trusted).unwrap(), s);
}

#[test]
fn tampering_and_wrong_keys_are_rejected() {
    let env = TestEnv::default();
    let s = state(&env);
    let key = generate_signing_key(&env);
    let other = generate_signing_key(&env);
    let doc = s.sign(&key, "k1").unwrap();
    let mut trusted = TrustedKeys::new();
    trusted.insert("k1", key.verifying_key());

    let mut tampered = doc.clone();
    tampered.payload = tampered
        .payload
        .replace("\"generation\":42", "\"generation\":43");
    assert_ne!(tampered.payload, doc.payload);
    assert_eq!(
        DesiredState::verify(&tampered, &trusted),
        Err(SigningError::BadSignature)
    );

    let mut wrong_key = TrustedKeys::new();
    wrong_key.insert("k1", other.verifying_key());
    assert_eq!(
        DesiredState::verify(&doc, &wrong_key),
        Err(SigningError::BadSignature)
    );

    let mut unknown = doc.clone();
    unknown.key_id = "k2".into();
    assert!(matches!(
        DesiredState::verify(&unknown, &trusted),
        Err(SigningError::UnknownKey(_))
    ));

    let mut garbled = doc.clone();
    garbled.signature = "zz".into();
    assert_eq!(
        DesiredState::verify(&garbled, &trusted),
        Err(SigningError::MalformedSignature)
    );

    // A signature for another kind of document does not transfer.
    let other_kind = sign(&s, "rshoney.profile-manifest.v1", &key, "k1").unwrap();
    let mut relabelled = other_kind.clone();
    relabelled.kind = DESIRED_STATE_KIND.into();
    assert_eq!(
        DesiredState::verify(&relabelled, &trusted),
        Err(SigningError::BadSignature)
    );
    assert!(matches!(
        DesiredState::verify(&other_kind, &trusted),
        Err(SigningError::KindMismatch { .. })
    ));

    assert!(matches!(
        doc.verify::<DesiredState>(DESIRED_STATE_KIND, &trusted, 10),
        Err(SigningError::TooLarge { .. })
    ));
}
