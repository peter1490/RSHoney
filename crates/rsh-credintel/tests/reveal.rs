//! Reveal gate, audit-before-reveal, audit-failure behaviour and crackable export.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_credintel::*;

fn setup() -> (
    rsh_base::TestEnv,
    Arc<InMemoryKeyProvider>,
    Protector,
    Arc<MemoryAuditSink>,
    Revealer,
    tokio::runtime::Runtime,
) {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let protector = Protector::new(
        keys.clone(),
        ShapeConfig::default(),
        IntakeLimits::default(),
    );
    let audit = Arc::new(MemoryAuditSink::new());
    let revealer = Revealer::new(
        keys.clone(),
        Arc::new(RoleGrantPolicy {
            roles: BTreeSet::from(["intel".to_owned(), "admin".to_owned()]),
            require_grant: true,
        }),
        audit.clone(),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    (env, keys, protector, audit, revealer, rt)
}

fn intel() -> Requester {
    Requester {
        principal: "ti-analyst".into(),
        roles: vec!["intel".into()],
        grant: Some("GRANT-2026-12".into()),
    }
}

fn reason() -> RevealReason {
    RevealReason {
        text: "W2: check whether a leaked employee password is replayed".into(),
        case_id: Some("CASE-12".into()),
    }
}

#[test]
fn allowed_reveal_is_audited_first() {
    let (env, _keys, p, audit, revealer, rt) = setup();
    let rec = p
        .protect(obs(&env, ip(1), "jdoe", "Leaked-Pass-1"), &env)
        .expect("protect");
    let r = rt
        .block_on(revealer.reveal(&rec, &intel(), &reason(), &env))
        .expect("reveal");
    match &r.secret {
        RevealedSecret::Password(s) => assert_eq!(s.expose(), b"Leaked-Pass-1"),
        other => panic!("unexpected {other:?}"),
    }
    let log = audit.records();
    assert_eq!(log.len(), 1);
    let a = log.first().expect("audit");
    assert_eq!(a.audit_id, r.audit_id);
    assert_eq!(a.action, AuditAction::RevealSecret);
    assert_eq!(a.outcome, AuditOutcome::Authorized);
    assert_eq!(a.principal, "ti-analyst");
    assert_eq!(a.grant.as_deref(), Some("GRANT-2026-12"));
    assert_eq!(a.records, vec![rec.record_id.clone()]);
    assert_eq!(a.case_id.as_deref(), Some("CASE-12"));
}

#[test]
fn denied_reveal_returns_nothing_and_is_audited() {
    let (env, _keys, p, audit, revealer, rt) = setup();
    let rec = p
        .protect(obs(&env, ip(1), "jdoe", "Leaked-Pass-2"), &env)
        .expect("protect");
    let analyst = Requester {
        principal: "soc-analyst".into(),
        roles: vec!["analyst".into()],
        grant: None,
    };
    let err = rt
        .block_on(revealer.reveal(&rec, &analyst, &reason(), &env))
        .err();
    assert!(matches!(err, Some(RevealError::Denied(_))));
    // Right role, no named grant.
    let no_grant = Requester {
        grant: None,
        ..intel()
    };
    let err = rt
        .block_on(revealer.reveal(&rec, &no_grant, &reason(), &env))
        .err();
    assert_eq!(
        err,
        Some(RevealError::Denied("named grant required".into()))
    );
    let log = audit.records();
    assert_eq!(log.len(), 2);
    assert!(
        log.iter()
            .all(|a| matches!(a.outcome, AuditOutcome::Denied { .. }))
    );
}

#[test]
fn audit_failure_fails_the_reveal() {
    let (env, _keys, p, audit, revealer, rt) = setup();
    let rec = p
        .protect(obs(&env, ip(1), "jdoe", "Leaked-Pass-3"), &env)
        .expect("protect");
    audit.set_failing(true);
    let err = rt
        .block_on(revealer.reveal(&rec, &intel(), &reason(), &env))
        .err();
    assert!(matches!(err, Some(RevealError::AuditFailed(_))));
    let err = rt
        .block_on(revealer.export_crackable(std::slice::from_ref(&rec), &intel(), &reason(), &env))
        .err();
    assert!(matches!(err, Some(RevealError::AuditFailed(_))));
    audit.set_failing(false);
    assert!(
        rt.block_on(revealer.reveal(&rec, &intel(), &reason(), &env))
            .is_ok()
    );
    assert_eq!(audit.records().len(), 1);
}

#[test]
fn a_reason_is_required() {
    let (env, _keys, p, audit, revealer, rt) = setup();
    let rec = p
        .protect(obs(&env, ip(1), "jdoe", "Leaked-Pass-4"), &env)
        .expect("protect");
    let empty = RevealReason {
        text: "   ".into(),
        case_id: None,
    };
    assert_eq!(
        rt.block_on(revealer.reveal(&rec, &intel(), &empty, &env))
            .err(),
        Some(RevealError::BadReason)
    );
    let huge = RevealReason {
        text: "x".repeat(10_000),
        case_id: None,
    };
    assert_eq!(
        rt.block_on(revealer.reveal(&rec, &intel(), &huge, &env))
            .err(),
        Some(RevealError::BadReason)
    );
    assert!(audit.records().is_empty());
}

#[test]
fn records_without_sealed_material_reveal_nothing() {
    let (env, _keys, p, _audit, revealer, rt) = setup();
    let probe = Observation::new(
        CapturedCredential {
            mechanism: "none".into(),
            username: Some("root".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::None,
        },
        ctx(&env, ip(1), "dcy_a", None),
    );
    let rec = p.protect(probe, &env).expect("protect");
    assert_eq!(
        rt.block_on(revealer.reveal(&rec, &intel(), &reason(), &env))
            .err(),
        Some(RevealError::NothingSealed)
    );
}

#[test]
fn crackable_export_goes_through_the_gate() {
    let (env, _keys, p, audit, revealer, rt) = setup();
    let cr = |user: &str, line: Option<&str>| {
        Observation::new(
            CapturedCredential {
                mechanism: "ntlm".into(),
                username: Some(user.into()),
                domain: Some("CORP".into()),
                workstation: Some("WS1".into()),
                secret: CapturedSecret::ChallengeResponse {
                    scheme: "ntlmv2".into(),
                    challenge: vec![0x11; 8],
                    response: vec![0x22; 24],
                    crackable: line.map(str::to_owned),
                },
            },
            ctx(&env, ip(9), "dcy_smb", Some("windows-smb@2022")),
        )
    };
    let records = vec![
        p.protect(cr("jdoe", Some("jdoe::CORP:1111111111111111:aa:bb")), &env)
            .expect("a"),
        p.protect(
            cr("asmith", Some("asmith::CORP:1111111111111111:cc:dd")),
            &env,
        )
        .expect("b"),
        p.protect(cr("nobody", None), &env).expect("c"),
        p.protect(cr("evil", Some("evil::CORP:11\ninjected")), &env)
            .expect("d"),
        p.protect(obs(&env, ip(9), "root", "plain"), &env)
            .expect("e"),
    ];
    assert!(records.first().is_some_and(|r| r.secret.crackable));
    // Denied without the role.
    let viewer = Requester {
        principal: "v".into(),
        roles: vec!["viewer".into()],
        grant: None,
    };
    assert!(matches!(
        rt.block_on(revealer.export_crackable(&records, &viewer, &reason(), &env))
            .err(),
        Some(RevealError::Denied(_))
    ));
    let export = rt
        .block_on(revealer.export_crackable(&records, &intel(), &reason(), &env))
        .expect("export");
    let file = export.by_scheme.get("ntlmv2").expect("ntlmv2 group");
    assert_eq!(
        file.expose_str(),
        Some("jdoe::CORP:1111111111111111:aa:bb\nasmith::CORP:1111111111111111:cc:dd\n")
    );
    assert_eq!(export.included.len(), 2);
    let skips: Vec<ExportSkip> = export.skipped.iter().map(|(_, s)| *s).collect();
    assert_eq!(
        skips,
        vec![
            ExportSkip::NoCrackableLine,
            ExportSkip::MalformedLine,
            ExportSkip::NotChallengeResponse
        ]
    );
    // Debug of the export does not show the lines.
    assert!(!format!("{export:?}").contains("jdoe::CORP"));
    let log = audit.records();
    let last = log.last().expect("audit");
    assert_eq!(last.action, AuditAction::ExportCrackable);
    assert_eq!(last.records.len(), 5);
    assert_eq!(last.audit_id, export.audit_id);
}
