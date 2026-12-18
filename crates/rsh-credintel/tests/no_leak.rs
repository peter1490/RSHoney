//! No clear secret in any Debug, log or serialised output: every rendering of every
//! intermediate and final value is searched for the secrets.

mod common;

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_credintel::*;

const SECRETS: &[&str] = &[
    "Zq9#UniqueHoneyPassw0rd!",
    "Hiver2026!Galaxie",
    "Kx7-qwerty-Secret-77",
];

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut g) = self.0.lock() {
            g.extend_from_slice(b);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn assert_clean(label: &str, rendered: &str) {
    for s in SECRETS {
        assert!(!rendered.contains(s), "{label} contains a clear secret");
        assert!(
            !rendered.contains(&hex::encode(s.as_bytes())),
            "{label} contains a hex-encoded clear secret"
        );
        // A distinctive fragment, to catch partial leaks.
        let frag = s.get(..10).unwrap_or(s);
        assert!(
            !rendered.contains(frag),
            "{label} contains a fragment of a clear secret"
        );
    }
}

#[test]
fn no_clear_secret_in_debug_logs_or_serialised_output() {
    let logs = Buf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // Global, and alone in this test binary: tracing caches callsite interest per process,
    // so a thread-local subscriber can miss events when other tests run in parallel.
    tracing::subscriber::set_global_default(subscriber).expect("subscriber");

    let env = test_env();
    let (engine, keys) = engine(&env);
    engine.directory().install(&snapshot(1)).expect("install");
    let audit = Arc::new(MemoryAuditSink::new());
    let revealer = Revealer::new(
        keys.clone(),
        Arc::new(RoleGrantPolicy {
            roles: BTreeSet::from(["intel".to_owned()]),
            require_grant: true,
        }),
        audit.clone(),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");

    let mut rendered = String::new();
    let mut records = Vec::new();
    for (i, s) in SECRETS.iter().enumerate() {
        // The same secret through each plaintext form, and inside a crackable line.
        let forms = vec![
            CapturedSecret::Plaintext {
                password: (*s).to_owned(),
            },
            CapturedSecret::PlaintextBytes {
                password: s.as_bytes().to_vec(),
            },
            CapturedSecret::Hash {
                scheme: "md5".into(),
                value: (*s).to_owned(),
            },
            CapturedSecret::ChallengeResponse {
                scheme: "ntlmv2".into(),
                challenge: vec![1, 2, 3, 4],
                response: s.as_bytes().to_vec(),
                crackable: Some(format!("jdoe::CORP:0102:{s}")),
            },
        ];
        for secret in forms {
            let obs = Observation::new(
                CapturedCredential {
                    mechanism: "password".into(),
                    username: Some("jdoe".into()),
                    domain: Some("CORP".into()),
                    workstation: Some("WS01".into()),
                    secret,
                },
                ctx(
                    &env,
                    ip(u8::try_from(i).unwrap_or(0)),
                    "dcy_a",
                    Some("openssh@9.6"),
                ),
            );
            rendered.push_str(&format!("{obs:?}"));
            let out = engine.observe(obs, &env).expect("observe");
            rendered.push_str(&format!("{out:?}"));
            rendered.push_str(&serde_json::to_string(&out.record).expect("json"));
            for f in &out.findings {
                rendered.push_str(&serde_json::to_string(f).expect("json"));
            }
            records.push(out.record);
        }
    }
    rendered.push_str(&format!("{:?}", engine.sweep(&env)));
    rendered.push_str(&format!("{engine:?}{keys:?}{revealer:?}"));

    // Reveal and export paths: the results are redacted in Debug, audit records are clean.
    let requester = Requester {
        principal: "analyst1".into(),
        roles: vec!["intel".into()],
        grant: Some("grant-42".into()),
    };
    let reason = RevealReason {
        text: "case 7 triage".into(),
        case_id: Some("CASE-7".into()),
    };
    for r in &records {
        let revealed = rt.block_on(revealer.reveal(r, &requester, &reason, &env));
        rendered.push_str(&format!("{revealed:?}"));
    }
    let export = rt.block_on(revealer.export_crackable(&records, &requester, &reason, &env));
    rendered.push_str(&format!("{export:?}"));
    for a in audit.records() {
        rendered.push_str(&serde_json::to_string(&a).expect("json"));
        rendered.push_str(&format!("{a:?}"));
    }
    // Errors render cleanly too.
    let mut tampered = records.first().cloned().expect("record");
    if let Some(s) = tampered.secret.sealed.as_mut()
        && let Some(b) = s.ciphertext.first_mut()
    {
        *b ^= 1;
    }
    let err = rt.block_on(revealer.reveal(&tampered, &requester, &reason, &env));
    rendered.push_str(&format!("{err:?}"));
    if let Err(e) = err {
        rendered.push_str(&e.to_string());
    }
    let log_text = String::from_utf8_lossy(&logs.0.lock().expect("logs")).into_owned();
    assert!(
        log_text.contains("credential attempt protected"),
        "logs were captured: {}",
        log_text.len()
    );
    assert_clean("logs", &log_text);
    assert_clean("rendered output", &rendered);

    // Sanity: the reveal does return the secret, so the search above is meaningful.
    let first = records.first().expect("record");
    let revealed = rt
        .block_on(revealer.reveal(first, &requester, &reason, &env))
        .expect("reveal");
    match &revealed.secret {
        RevealedSecret::Password(p) => assert_eq!(p.expose_str(), SECRETS.first().copied()),
        other => panic!("unexpected {other:?}"),
    }
}
