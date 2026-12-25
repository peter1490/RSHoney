//! The published TLS profiles replayed: each persona compiled from its observation is served on
//! loopback and observed again, and what differs must be what `check.json` says differs. And
//! the compiler's reading of the measurements that are slow to take.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use serde_json::{Value, json};

use super::compile::{CompiledTls, check, compile};
use super::{Difference, ObserveOptions, Patience, Reply, Timeouts, TlsObservation};

fn profiles() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/tls");
    let dirs = |p: &Path| -> Vec<PathBuf> {
        let mut list: Vec<PathBuf> = std::fs::read_dir(p)
            .expect("profiles directory")
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.is_dir())
            .collect();
        list.sort();
        list
    };
    dirs(&root)
        .iter()
        .flat_map(|product| dirs(product))
        .collect()
}

fn read<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> T {
    let text = std::fs::read_to_string(dir.join(name)).expect(name);
    serde_json::from_str(&text).expect(name)
}

fn nginx() -> TlsObservation {
    let dir = profiles()
        .into_iter()
        .find(|p| p.ends_with("nginx/1.30.9"))
        .expect("nginx profile");
    read(&dir, "observation.json")
}

fn compiled(observation: &TlsObservation) -> (Value, CompiledTls) {
    let c = compile(observation, "captured-test").expect("compiles");
    (serde_json::to_value(&c.persona).expect("persona"), c)
}

/// What only waiting out timeouts shows, which the replay does not do.
fn not_waited_for(field: &str) -> bool {
    field.starts_with("timeouts")
}

/// The fields that differ when the persona compiled from the observation in `dir` is served and
/// observed again, and those `check.json` records.
async fn replay(dir: &Path) -> (Vec<String>, Vec<String>) {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut reference: TlsObservation = read(dir, "observation.json");
    let recorded: Vec<Difference> = read(dir, "check.json");
    // Waiting out timeouts takes minutes; `rsh-lab tls` does that when it captures.
    reference.timeouts = None;
    let c = compile(&reference, "captured-test").expect("compiles");
    let mut options = ObserveOptions::new(&reference.sni);
    if let Some(protocol) = reference.starttls {
        options = options.with_protocol(protocol);
    }
    options.timeout = Duration::from_secs(10);
    options.handshake_wait = Some(Duration::ZERO);
    let (_, found) = check(&c.persona, &reference, &options, env)
        .await
        .expect("served and observed");
    let fields = |list: &[Difference]| -> Vec<String> {
        list.iter()
            .map(|d| d.field.clone())
            .filter(|f| !not_waited_for(f))
            .collect()
    };
    (fields(&recorded), fields(&found))
}

/// Whether the two field lists differ in `framing.*_one_read` alone.
fn only_read_counts_differ((recorded, found): &(Vec<String>, Vec<String>)) -> bool {
    let rest = |list: &[String]| -> Vec<String> {
        list.iter()
            .filter(|f| !(f.starts_with("framing.") && f.ends_with("_one_read")))
            .cloned()
            .collect()
    };
    rest(recorded) == rest(found)
}

#[test]
fn every_published_persona_differs_from_its_reference_only_as_recorded() {
    let profiles = profiles();
    assert!(profiles.len() >= 7, "profiles: {}", profiles.len());
    // One thread and runtime per profile: they are independent and mostly wait.
    let results: Vec<_> = std::thread::scope(|scope| {
        let running: Vec<_> = profiles
            .iter()
            .map(|dir| {
                scope.spawn(move || {
                    let runtime = tokio::runtime::Runtime::new().expect("runtime");
                    let mut result = runtime.block_on(replay(dir));
                    // How many reads a flight took is up to the scheduler of a loaded
                    // machine: where nothing else differs, it is looked at again.
                    for _ in 0..3 {
                        if result.0 == result.1 || !only_read_counts_differ(&result) {
                            break;
                        }
                        result = runtime.block_on(replay(dir));
                    }
                    (dir, result)
                })
            })
            .collect();
        running
            .into_iter()
            .map(|t| t.join().expect("replay"))
            .collect()
    });
    for (dir, (recorded, found)) in results {
        assert_eq!(found, recorded, "{}", dir.display());
    }
}

fn patience(closed_after_s: Option<u64>, answer: Option<Reply>) -> Patience {
    Patience {
        closed_after_s,
        answer,
    }
}

fn answer_text(text: &str) -> Reply {
    Reply::Other {
        start: text.to_owned(),
        data: Some(hex::encode(text)),
    }
}

/// The waits measured on the references: nginx closes everything after 60 s; Apache bounds
/// each read by 60 s, the first one later, and not the whole; vsftpd says why after 300 s.
#[test]
fn measured_waits_become_the_handshake_limits() {
    let close = json!({"action": "close"});
    let oops = "500 OOPS: error:00000000:lib(0)::reason(0)\r\n";
    let said = || Some(answer_text(oops));
    let cases = [
        (
            [Some(60), Some(60), Some(60)],
            None,
            (Some(60_000), None, None),
            close.clone(),
        ),
        (
            [Some(92), Some(60), None],
            None,
            (Some(460_000), Some(60_000), Some(92_000)),
            close,
        ),
        (
            [Some(300), Some(300), Some(300)],
            said(),
            (Some(300_000), None, None),
            json!({"action": "respond", "data": hex::encode(oops), "linger_ms": 0}),
        ),
    ];
    let base = nginx();
    for ([silent, partial, trickle], answer, (total, idle, first), reaction) in cases {
        let mut o = base.clone();
        o.timeouts = Some(Timeouts {
            waited_s: 400,
            silent: patience(silent, answer.clone()),
            partial: patience(partial, answer.clone()),
            trickle: patience(trickle, answer.clone()),
        });
        let (persona, c) = compiled(&o);
        let limits = &persona["limits"];
        assert_eq!(
            limits["handshake_timeout_ms"].as_u64(),
            total,
            "{:?}",
            c.unknown
        );
        assert_eq!(limits["handshake_idle_timeout_ms"].as_u64(), idle);
        assert_eq!(limits["first_byte_timeout_ms"].as_u64(), first);
        assert_eq!(persona["reactions"]["timeout"], reaction);
        assert!(c.provenance.contains_key("limits.handshake_timeout_ms"));
    }

    // Nothing closed: the bound is past the wait, and no reaction is claimed.
    let mut o = base;
    o.timeouts = Some(Timeouts {
        waited_s: 100,
        silent: patience(None, None),
        partial: patience(None, None),
        trickle: patience(None, None),
    });
    let (persona, c) = compiled(&o);
    assert_eq!(
        persona["limits"]["handshake_timeout_ms"].as_u64(),
        Some(160_000)
    );
    assert!(c.unknown.iter().any(|u| u.starts_with("reactions.timeout")));
}

#[test]
fn what_follows_an_alert_and_what_the_client_s_alerts_draw_are_kept() {
    let line = "500 OOPS: error:0A0000C1:SSL routines::no shared cipher\r\n";
    let mut o = nginx();
    o.trailers
        .insert("no_common_cipher".to_owned(), line.to_owned());
    let unknown = answer_text("500 OOPS: error:0A000418:SSL routines::tlsv1 alert unknown ca\r\n");
    let closing = answer_text("500 OOPS: error:00000000:lib(0)::reason(0)\r\n");
    o.peer_alerts = [
        ("0".to_owned(), closing),
        ("48".to_owned(), unknown.clone()),
        ("49".to_owned(), unknown),
        ("50".to_owned(), Reply::Closed),
    ]
    .into_iter()
    .collect();
    o.alpn.no_overlap_selected = Some("http/1.1".to_owned());
    o.alpn.no_overlap = Some(Reply::Hello {
        version: "tls1.2".to_owned(),
    });
    o.alpn.no_overlap_before_retry = None;
    o.sessions.tls12_ticket_len = Some(208);
    o.sessions.tls13_ticket_len = Some(256);
    o.sessions.ticket_key_name_len = Some(16);
    o.reactions.insert(
        "sslv2_hello".to_owned(),
        Reply::Hello {
            version: "tls1.0".to_owned(),
        },
    );
    let (persona, _) = compiled(&o);
    assert_eq!(persona["reactions"]["no_common_cipher"]["then_text"], line);
    assert_eq!(persona["reactions"]["sslv2_hello"]["action"], "continue");
    let rules = persona["reactions"]["peer_alert"]
        .as_array()
        .expect("rules");
    let described: Vec<&Value> = rules.iter().map(|r| &r["descriptions"]).collect();
    assert_eq!(
        described,
        [
            &json!(["close_notify"]),
            &json!(["unknown_ca", "access_denied"])
        ]
    );
    assert_eq!(persona["alpn"]["fallback"], "http/1.1");
    assert_eq!(persona["sessions"]["ticket_len"], 256);
    assert_eq!(persona["sessions"]["tls12_ticket_len"], 208);
    assert_eq!(persona["sessions"]["ticket_key_name_len"], 16);
}
