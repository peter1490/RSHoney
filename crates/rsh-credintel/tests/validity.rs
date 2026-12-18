//! Validity-check safeguards (decision D7): off by default, approval, per-account caps that
//! hold under any interleaving, global rate limit, audit before every check.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_credintel::*;

fn approved(per_account: u32, global: u32) -> ValidityConfig {
    ValidityConfig {
        enabled: true,
        approval: Some(Approval {
            approver: "dpo@example.invalid".into(),
            approved_at: Timestamp::from_unix_secs(1_797_000_000),
            reference: "DPO-2026-031".into(),
        }),
        max_checks_per_account: per_account,
        account_window_secs: 86_400,
        global_max_checks: global,
        global_window_secs: 3600,
        max_tracked_accounts: 1000,
    }
}

fn system() -> Requester {
    Requester {
        principal: "credintel-validity".into(),
        roles: vec!["system".into()],
        grant: None,
    }
}

struct Rig {
    env: TestEnv,
    protector: Protector,
    audit: Arc<MemoryAuditSink>,
    checker: Arc<MockValidityChecker>,
    gate: ValidityGate,
    rt: tokio::runtime::Runtime,
}

fn rig(cfg: ValidityConfig, checker: MockValidityChecker) -> Rig {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let protector = Protector::new(
        keys.clone(),
        ShapeConfig::default(),
        IntakeLimits::default(),
    );
    let audit = Arc::new(MemoryAuditSink::new());
    let checker = Arc::new(checker);
    let gate = ValidityGate::new(cfg, checker.clone(), audit.clone(), keys).expect("gate");
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    Rig {
        env,
        protector,
        audit,
        checker,
        gate,
        rt,
    }
}

impl Rig {
    fn check(&self, user: &str, pw: &str) -> Result<ValidityResult, ValidityError> {
        let rec = self
            .protector
            .protect(obs(&self.env, ip(1), user, pw), &self.env)
            .expect("protect");
        self.rt
            .block_on(self.gate.check(&rec, &system(), &self.env))
    }
}

#[test]
fn off_by_default_and_requires_approval() {
    let r = rig(ValidityConfig::default(), MockValidityChecker::new());
    assert_eq!(r.check("jdoe", "pw").err(), Some(ValidityError::Disabled));
    assert!(r.checker.calls().is_empty());

    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let no_approval = ValidityConfig {
        enabled: true,
        ..ValidityConfig::default()
    };
    assert_eq!(
        ValidityGate::new(
            no_approval,
            Arc::new(MockValidityChecker::new()),
            Arc::new(MemoryAuditSink::new()),
            keys.clone()
        )
        .err(),
        Some(ValidityError::NotApproved)
    );
    let mut blank = approved(1, 10);
    if let Some(a) = blank.approval.as_mut() {
        a.approver = "  ".into();
    }
    assert!(
        ValidityGate::new(
            blank,
            Arc::new(MockValidityChecker::new()),
            Arc::new(MemoryAuditSink::new()),
            keys.clone()
        )
        .is_err()
    );
    let zero = ValidityConfig {
        max_checks_per_account: 0,
        ..approved(1, 10)
    };
    assert!(matches!(
        ValidityGate::new(
            zero,
            Arc::new(MockValidityChecker::new()),
            Arc::new(MemoryAuditSink::new()),
            keys
        )
        .err(),
        Some(ValidityError::BadConfig(_))
    ));
}

#[test]
fn valid_result_is_audited_and_becomes_a_critical_finding() {
    let r = rig(
        approved(1, 10),
        MockValidityChecker::new().with_valid("jdoe", b"Real-Leaked-Pw"),
    );
    let res = r.check("jdoe", "Real-Leaked-Pw").expect("check");
    assert_eq!(res.validity, Validity::Valid);
    assert!(res.completion_audited);
    let log = r.audit.records();
    assert_eq!(log.len(), 2);
    assert_eq!(
        log.first().map(|a| a.outcome.clone()),
        Some(AuditOutcome::Authorized)
    );
    assert_eq!(
        log.last().map(|a| a.outcome.clone()),
        Some(AuditOutcome::Valid)
    );
    assert!(
        log.iter()
            .all(|a| a.approver.as_deref() == Some("dpo@example.invalid"))
    );
    // The serialised result holds only valid / not valid.
    let json = serde_json::to_string(&res).expect("json");
    assert!(json.contains("\"validity\":\"valid\""));
    assert!(!json.contains("Real-Leaked-Pw"));

    let (engine, _) = engine(&r.env);
    let rec = r
        .protector
        .protect(obs(&r.env, ip(1), "jdoe", "Real-Leaked-Pw"), &r.env)
        .expect("protect");
    let f = engine
        .validity_finding(&rec, &res, &r.env)
        .expect("finding");
    assert_eq!(f.kind, FindingKind::ValidCredential);
    assert_eq!(f.severity, Severity::Critical);
    let not_valid = ValidityResult {
        validity: Validity::NotValid,
        ..res
    };
    assert!(engine.validity_finding(&rec, &not_valid, &r.env).is_none());
}

#[test]
fn per_account_cap_spans_every_form_of_the_name() {
    let r = rig(approved(2, 100), MockValidityChecker::new());
    let forms = [
        "jdoe",
        "CORP\\JDOE",
        "jdoe@corp.example",
        " JDoe ",
        "\u{0458}d\u{043E}e",
    ];
    let mut ok = 0;
    let mut limited = 0;
    for f in forms {
        match r.check(f, "x") {
            Ok(_) => ok += 1,
            Err(ValidityError::AccountLimit) => limited += 1,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!((ok, limited), (2, 3));
    let calls: u32 = r.checker.calls().values().sum();
    assert_eq!(calls, 2);
    // After the window, the account has budget again.
    r.env.advance(Duration::from_secs(86_400));
    assert!(r.check("jdoe", "x").is_ok());
}

#[test]
fn global_rate_limit() {
    let r = rig(approved(5, 3), MockValidityChecker::new());
    for i in 0..3 {
        assert!(r.check(&format!("user{i}"), "x").is_ok());
    }
    assert_eq!(
        r.check("user9", "x").err(),
        Some(ValidityError::GlobalLimit)
    );
    r.env.advance(Duration::from_secs(3600));
    assert!(r.check("user9", "x").is_ok());
}

#[test]
fn audit_failure_prevents_the_check_and_consumes_the_slot() {
    let r = rig(approved(1, 10), MockValidityChecker::new());
    r.audit.set_failing(true);
    assert!(matches!(
        r.check("jdoe", "x").err(),
        Some(ValidityError::AuditFailed(_))
    ));
    assert!(r.checker.calls().is_empty(), "no audit record, no check");
    r.audit.set_failing(false);
    assert_eq!(
        r.check("jdoe", "x").err(),
        Some(ValidityError::AccountLimit)
    );
}

#[test]
fn checker_failure_keeps_the_slot_consumed() {
    let r = rig(approved(1, 10), MockValidityChecker::failing());
    assert!(matches!(
        r.check("jdoe", "x").err(),
        Some(ValidityError::Checker(_))
    ));
    assert_eq!(
        r.check("jdoe", "x").err(),
        Some(ValidityError::AccountLimit)
    );
    assert!(
        r.audit
            .records()
            .iter()
            .any(|a| matches!(a.outcome, AuditOutcome::Failed { .. }))
    );
}

#[test]
fn only_clear_text_passwords_are_checkable() {
    let r = rig(approved(1, 10), MockValidityChecker::new());
    let probe = Observation::new(
        rsh_base::CapturedCredential {
            mechanism: "none".into(),
            username: Some("jdoe".into()),
            domain: None,
            workstation: None,
            secret: rsh_base::CapturedSecret::None,
        },
        ctx(&r.env, ip(1), "dcy", None),
    );
    let rec = r.protector.protect(probe, &r.env).expect("protect");
    assert!(matches!(
        r.rt.block_on(r.gate.check(&rec, &system(), &r.env)),
        Err(ValidityError::NotCheckable(_))
    ));
    assert_eq!(r.gate.budget().tracked_accounts(), 0, "no slot used");
}

#[test]
fn tracking_table_full_fails_closed() {
    let cfg = ValidityConfig {
        max_tracked_accounts: 2,
        ..approved(1, 100)
    };
    let r = rig(cfg, MockValidityChecker::new());
    assert!(r.check("a1", "x").is_ok());
    assert!(r.check("a2", "x").is_ok());
    assert_eq!(r.check("a3", "x").err(), Some(ValidityError::TrackingFull));
    r.env.advance(Duration::from_secs(86_400));
    assert!(r.check("a3", "x").is_ok());
}

#[test]
fn concurrent_checks_never_exceed_the_account_cap() {
    let env = Arc::new(test_env());
    let keys = Arc::new(InMemoryKeyProvider::generate(env.as_ref()));
    let protector = Protector::new(
        keys.clone(),
        ShapeConfig::default(),
        IntakeLimits::default(),
    );
    let checker = Arc::new(MockValidityChecker::new());
    let gate = Arc::new(
        ValidityGate::new(
            approved(3, 10_000),
            checker.clone(),
            Arc::new(MemoryAuditSink::new()),
            keys,
        )
        .expect("gate"),
    );
    let forms = ["jdoe", "CORP\\jdoe", "JDOE@corp.example", "jdoe "];
    let records: Vec<CredentialRecord> = (0..64)
        .map(|i| {
            let f = forms.get(i % forms.len()).copied().unwrap_or("jdoe");
            protector
                .protect(obs(env.as_ref(), ip(1), f, &format!("pw{i}")), env.as_ref())
                .expect("protect")
        })
        .collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .expect("runtime");
    let ok = rt.block_on(async {
        let mut handles = Vec::new();
        for rec in records {
            let gate = gate.clone();
            let env = env.clone();
            handles.push(tokio::spawn(async move {
                gate.check(&rec, &system(), env.as_ref()).await.is_ok()
            }));
        }
        let mut ok = 0;
        for h in handles {
            if h.await.unwrap_or(false) {
                ok += 1;
            }
        }
        ok
    });
    assert_eq!(ok, 3);
    assert_eq!(checker.calls().values().sum::<u32>(), 3);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Whatever the order of names, forms and clock advances, no account ever gets more than
    /// `cap` checks within any window, and the global limit holds.
    #[test]
    fn caps_hold_under_any_interleaving(
        cap in 1u32..4,
        global in 1u32..20,
        ops in proptest::collection::vec((0usize..4, 0usize..5, 0u64..30_000), 1..120),
    ) {
        let window_secs = 3600u64;
        let global_window_secs = 600u64;
        let cfg = ValidityConfig {
            account_window_secs: window_secs,
            global_window_secs,
            ..approved(cap, global)
        };
        let r = rig(cfg, MockValidityChecker::new());
        let accounts = ["jdoe", "asmith", "adm.root", "ceo"];
        let mut granted: HashMap<usize, Vec<u64>> = HashMap::new();
        let mut all: Vec<u64> = Vec::new();
        for (acct, form, advance_ms) in ops {
            r.env.advance(Duration::from_millis(advance_ms));
            let base = accounts.get(acct).copied().unwrap_or("jdoe");
            let name = match form {
                0 => base.to_owned(),
                1 => format!("CORP\\{}", base.to_uppercase()),
                2 => format!("{base}@corp.example"),
                3 => format!("  {base}\t"),
                _ => base.replace('o', "\u{043E}"),
            };
            let now = u64::try_from(rsh_base::Env::monotonic(&r.env).as_millis()).unwrap_or(u64::MAX);
            if r.check(&name, "pw").is_ok() {
                granted.entry(acct).or_default().push(now);
                all.push(now);
            }
        }
        let w = window_secs * 1000;
        for times in granted.values() {
            for (i, t) in times.iter().enumerate() {
                let in_window = times[i..].iter().filter(|u| **u < t + w).count();
                prop_assert!(in_window <= usize::try_from(cap).unwrap_or(usize::MAX));
            }
        }
        let gw = global_window_secs * 1000;
        for (i, t) in all.iter().enumerate() {
            let in_window = all[i..].iter().filter(|u| **u < t + gw).count();
            prop_assert!(in_window <= usize::try_from(global).unwrap_or(usize::MAX));
        }
        let calls: u32 = r.checker.calls().values().sum();
        prop_assert_eq!(usize::try_from(calls).unwrap_or(0), all.len());
    }

    /// The budget alone, driven directly with arbitrary keys and times.
    #[test]
    fn budget_never_exceeds_cap(
        cap in 1u32..5,
        ops in proptest::collection::vec((0u8..6, 0u64..5_000), 1..300),
    ) {
        let cfg = ValidityConfig {
            max_checks_per_account: cap,
            account_window_secs: 10,
            global_max_checks: 1_000_000,
            ..approved(cap, 1)
        };
        let budget = CheckBudget::new(&cfg);
        let mut now = 0u64;
        let mut granted: HashMap<u8, Vec<u64>> = HashMap::new();
        for (k, adv) in ops {
            now += adv;
            if budget.reserve(&format!("acct{k}"), now).is_ok() {
                granted.entry(k).or_default().push(now);
            }
        }
        for times in granted.values() {
            for (i, t) in times.iter().enumerate() {
                let n = times[i..].iter().filter(|u| **u < t + 10_000).count();
                prop_assert!(n <= usize::try_from(cap).unwrap_or(usize::MAX));
            }
        }
    }
}
