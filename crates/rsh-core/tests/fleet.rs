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
            killed: false,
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
                approval("alice", ApprovalScope::Egress),
                approval("bob", ApprovalScope::Egress),
            ],
            labels: Default::default(),
        }],
        twins_disabled: false,
        internal_ranges: vec![],
        audience: None,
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
        approval("alice", ApprovalScope::Egress),
        approval("bob", ApprovalScope::Egress),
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

/// The class of a decoy is what somebody wrote; its addresses say who can reach it.
#[test]
fn a_public_address_is_internet_facing_whatever_the_class_says() {
    for (address, internal) in [
        ("10.1.2.3", true),
        ("172.16.0.1", true),
        ("172.32.0.1", false),
        ("192.168.255.255", true),
        ("127.0.0.1", true),
        ("169.254.1.1", true),
        ("192.0.2.9", true),
        ("198.51.100.9", true),
        ("203.0.113.9", true),
        ("100.64.0.1", false),
        ("8.8.8.8", false),
        ("::1", true),
        ("fd12::1", true),
        ("fe80::1", true),
        ("2001:db8::1", true),
        ("2001:db9::1", false),
        ("3fff:fff::1", true),
        ("3fff:1000::1", false),
        ("2606:4700::1", false),
        ("::ffff:10.0.0.1", true),
        ("::ffff:8.8.8.8", false),
        ("64:ff9b::808:808", false),
    ] {
        let a: std::net::IpAddr = address.parse().unwrap();
        assert_eq!(is_internal_address(a, &[]), internal, "{address}");
    }
    let env = TestEnv::default();
    let mut s = state(&env);
    let public: std::net::IpAddr = "8.8.8.8".parse().unwrap();
    s.sensors[0].addresses = vec![public];
    s.decoys[0].addresses = vec![public];
    s.decoys[0].exposure = ExposureClass::Internal;
    s.decoys[0]
        .approvals
        .retain(|a| a.scope != ApprovalScope::Exposure);
    s.decoys[0].egress = EgressPolicy::default();
    assert!(codes(&s).contains(&FleetIssueCode::ExposureNotApproved));
    assert!(
        s.validate(now())[0].message.contains("8.8.8.8"),
        "the address is named"
    );
    // The organisation's own range makes it internal again.
    s.internal_ranges = vec!["8.8.8.0/24".parse().unwrap()];
    assert_eq!(codes(&s), []);
    s.internal_ranges = vec!["9.0.0.0/8".parse().unwrap()];
    assert!(codes(&s).contains(&FleetIssueCode::ExposureNotApproved));
    s.internal_ranges = vec![];
    for who in ["alice", "bob"] {
        s.decoys[0]
            .approvals
            .push(approval(who, ApprovalScope::Exposure));
    }
    assert_eq!(codes(&s), []);
}

#[test]
fn loosened_egress_needs_two_distinct_approvers() {
    let env = TestEnv::default();
    let mut s = state(&env);
    s.decoys[0].approvals = vec![
        approval("alice", ApprovalScope::Exposure),
        approval("bob", ApprovalScope::Exposure),
        approval("alice", ApprovalScope::Egress),
        approval("alice", ApprovalScope::Egress),
    ];
    let fetch = s.decoys[0].egress.fetch_proxy.clone();
    for (mode, fetch_proxy, path) in [
        (EgressMode::FakeInternet, None, Some("decoys.0.egress.mode")),
        (
            EgressMode::DenyAll,
            fetch,
            Some("decoys.0.egress.fetch_proxy"),
        ),
        (EgressMode::DenyAll, None, None),
    ] {
        s.decoys[0].egress.mode = mode;
        s.decoys[0].egress.fetch_proxy = fetch_proxy;
        let issues: Vec<(FleetIssueCode, String)> = s
            .validate(now())
            .into_iter()
            .map(|i| (i.code, i.path))
            .collect();
        let expected: Vec<(FleetIssueCode, String)> = path
            .map(|p| (FleetIssueCode::EgressNotApproved, p.to_owned()))
            .into_iter()
            .collect();
        assert_eq!(issues, expected);
    }
}

/// A document signed before the twin-farm and sensor switches existed still loads, and one
/// with both switches off is byte-for-byte what it was.
#[test]
fn switch_fields_are_absent_when_off() {
    let env = TestEnv::default();
    let mut s = state(&env);
    let json = serde_json::to_value(&s).unwrap();
    assert!(json.get("twins_disabled").is_none());
    assert!(json["sensors"][0].get("killed").is_none());
    assert_eq!(serde_json::from_value::<DesiredState>(json).unwrap(), s);

    s.twins_disabled = true;
    s.sensors[0].killed = true;
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["twins_disabled"], true);
    assert_eq!(json["sensors"][0]["killed"], true);
    assert_eq!(serde_json::from_value::<DesiredState>(json).unwrap(), s);
}

#[test]
fn kill_list_sign_and_verify() {
    use rsh_core::fleet::kill::*;
    let env = TestEnv::default();
    let key = generate_signing_key(&env);
    let mut trusted = TrustedKeys::new();
    trusted.insert("k1", key.verifying_key());
    let list = KillList {
        generation: 3,
        issued_at: now(),
        engaged: vec![
            KillEntry {
                id: "ks-1".into(),
                scope: KillScope::SensorGroup,
                target: Some("ams".into()),
            },
            KillEntry {
                id: "ks-2".into(),
                scope: KillScope::TwinFarm,
                target: None,
            },
        ],
    };
    let doc = list.sign(&key, "k1").unwrap();
    assert_eq!(doc.kind, KILL_SWITCH_KIND);
    assert_eq!(
        KillList::verify(&doc, &trusted, DEFAULT_MAX_KILL_PAYLOAD).unwrap(),
        list
    );
    assert!(matches!(
        KillList::verify(&doc, &trusted, 10),
        Err(SigningError::TooLarge { .. })
    ));
    // Neither document passes for the other.
    assert!(matches!(
        DesiredState::verify(&doc, &trusted),
        Err(SigningError::KindMismatch { .. })
    ));
    let desired = state(&env).sign(&key, "k1").unwrap();
    assert!(matches!(
        KillList::verify(&desired, &trusted, DEFAULT_MAX_KILL_PAYLOAD),
        Err(SigningError::KindMismatch { .. })
    ));
}

#[test]
fn kill_list_parsing() {
    use rsh_core::fleet::kill::KillList;
    let parse = |s: &str| serde_json::from_str::<KillList>(s);
    let at = "\"issued_at\":\"2026-12-14T09:00:00Z\"";
    // A newer control plane may say more about a switch.
    let list = parse(&format!(
        "{{\"generation\":1,{at},\"engaged\":[{{\"id\":\"a\",\"scope\":\"global\",\"reason\":\"x\"}}]}}"
    ))
    .unwrap();
    assert_eq!(list.engaged.len(), 1);
    // A list that does not say what is engaged is not an empty list.
    assert!(parse(&format!("{{\"generation\":1,{at}}}")).is_err());
    // A scope this side does not know is read as such (a node stops everything for it): the
    // other switches of the list still count.
    let list = parse(&format!(
        "{{\"generation\":1,{at},\"engaged\":[{{\"id\":\"a\",\"scope\":\"planet\"}},{{\"id\":\"b\",\"scope\":\"global\"}}]}}"
    ))
    .unwrap();
    let scopes: Vec<_> = list.engaged.iter().map(|e| e.scope).collect();
    assert_eq!(
        scopes,
        [
            rsh_core::fleet::kill::KillScope::Unknown,
            rsh_core::fleet::kill::KillScope::Global
        ]
    );
    assert!(
        parse(&format!(
            "{{\"generation\":1,{at},\"engaged\":[{{\"id\":\"a\"}}]}}"
        ))
        .is_err()
    );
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
    s.decoys[0]
        .approvals
        .retain(|a| a.scope != ApprovalScope::Egress);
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

#[test]
fn a_document_says_which_node_it_is_for_only_when_it_is_for_one() {
    let mut s = state(&TestEnv::new(1_767_225_600, 1));
    let json = serde_json::to_string(&s).unwrap();
    // A sensor's document, and one of an older control plane, read as before.
    assert!(!json.contains("audience"), "{json}");
    assert_eq!(serde_json::from_str::<DesiredState>(&json).unwrap(), s);
    s.audience = Some("farm-1".into());
    let json = serde_json::to_string(&s).unwrap();
    assert!(json.contains("\"audience\":\"farm-1\""), "{json}");
    assert_eq!(serde_json::from_str::<DesiredState>(&json).unwrap(), s);
}
