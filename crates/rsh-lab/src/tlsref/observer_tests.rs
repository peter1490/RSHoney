//! The observer against servers whose persona is known, for the questions it asks one at a
//! time: what it records, what it compiles from that, and how that compares.
//! UNVERIFIED — not captured from a reference system: the personas are made up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_tls::identity::IdentityEntry;
use rsh_tls::{AcceptOptions, ServerIdentity, SessionCache, TlsPersona, accept_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{Extension, ObserveOptions, compile, observe};

fn persona(chain_bounded: bool) -> TlsPersona {
    let mut p = serde_json::json!({
        "name": "illustrative-observed",
        "versions": ["tls1.3", "tls1.2"],
        "cipher_suites": [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        ],
        "cipher_preference": "server",
        "groups": ["secp256r1", "x25519"],
        "group_preference": "server",
        "signature_schemes": ["rsa_pss_rsae_sha384", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256"],
        "server_hello": {
            "tls12_extensions": [
                {"type": "renegotiation_info"},
                {"type": "server_name"},
                {"type": "extended_master_secret"},
                {"type": "session_ticket"},
                {"type": "application_layer_protocol_negotiation"},
                {"type": "ec_point_formats"},
            ],
            "tls13_extensions": [
                {"type": "supported_versions"},
                {"type": "key_share"},
                {"type": "pre_shared_key"},
            ],
        },
        "encrypted_extensions": [
            {"type": "application_layer_protocol_negotiation"},
            {"type": "server_name"},
        ],
        "alpn": {
            "protocols": ["http/1.1", "h2"],
            "preference": "server",
            "on_no_overlap": {"action": "alert", "description": 120},
        },
        "sessions": {
            "tls12_tickets": true,
            "tls12_ticket_lifetime_hint": 300,
            "tls12_ticket_resumption": true,
            "tls12_session_id_resumption": true,
            "tls12_session_lifetime": 300,
            "tls12_resume_under_other_name": true,
            "tls13_ticket_count": 2,
            "tls13_ticket_lifetime": 2,
            "tls13_ticket_nonce_len": 8,
            "tls13_psk_resumption": true,
            "tls13_resume_under_other_name": true,
        },
        "records": {"coalesce_handshake": false},
        "reactions": {
            "unsupported_version": {"action": "alert", "description": 70},
            "not_tls": {"action": "close"},
        },
    });
    if !chain_bounded {
        p["sessions"]["tls13_session_lifetime"] = 0.into();
    }
    serde_json::from_value(p).unwrap()
}

async fn serve(persona: TlsPersona) -> SocketAddr {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let template = serde_json::json!({"leaf": {
        "serial": {"mode": "random", "bytes": 16},
        "signature": "rsa_sha256",
        "subject": [{"attr": "CN", "value": "site.test"}],
        "validity": {
            "not_before": {"mode": "relative", "seconds": -60},
            "not_after": {"mode": "relative", "seconds": 86400},
        },
        "key": {"type": "rsa", "bits": 2048},
    }});
    let template = serde_json::from_value(template).unwrap();
    let chain = rsh_tls::cert::generate(&template, env.as_ref()).unwrap();
    let identity = Arc::new(ServerIdentity {
        entries: vec![IdentityEntry {
            names: vec!["site.test".to_owned()],
            keys: vec![chain.certified_key().unwrap()],
        }],
        default_entry: 0,
    });
    let persona = Arc::new(persona);
    let cache = Arc::new(SessionCache::new(256));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (persona, identity, env) = (persona.clone(), identity.clone(), env.clone());
            let options = AcceptOptions::new().with_session_cache(cache.clone());
            tokio::spawn(async move {
                if let Ok((mut tls, _)) =
                    accept_with(stream, &persona, &identity, env.as_ref(), &options).await
                {
                    let mut buf = [0u8; 256];
                    while matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {
                        if tls.write_all(b"\r\n").await.is_err() || tls.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

fn options() -> ObserveOptions {
    let mut o = ObserveOptions::new("site.test");
    o.idle = Duration::from_millis(200);
    o.timeout = Duration::from_secs(3);
    o
}

/// [`persona`] with behaviour the observer asks about one question at a time.
fn particular_persona() -> TlsPersona {
    let mut p = serde_json::to_value(persona(true)).unwrap();
    p["name"] = "illustrative-particular".into();
    p["cipher_suites"] = serde_json::json!([
        "TLS_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        108, // TLS_DH_anon_WITH_AES_128_CBC_SHA256
        109, // TLS_DH_anon_WITH_AES_256_CBC_SHA256
    ]);
    let named = |group: &str| serde_json::json!({"mode": "named", "group": group});
    p["dhe"] = serde_json::json!({
        "params": named("ffdhe2048"),
        "anonymous": [
            {"max_key_bits": 128, "params": named("ffdhe3072")},
            {"params": named("ffdhe2048")},
        ],
    });
    p["server_hello"]["tls12_extensions"] = serde_json::json!([
        {"type": "renegotiation_info"},
        {"type": "server_name"},
        {"type": "ec_point_formats"},
        {"type": "session_ticket"},
        {"type": "application_layer_protocol_negotiation"},
        {"type": "encrypt_then_mac"},
        {"type": "extended_master_secret"},
    ]);
    p["server_hello"]["tls12_resumption_extensions"] = serde_json::json!([
        {"type": "renegotiation_info"},
        {"type": "application_layer_protocol_negotiation"},
        {"type": "encrypt_then_mac"},
        {"type": "extended_master_secret"},
    ]);
    p["recognised_extensions"] = serde_json::json!([
        0, 1, 5, 10, 11, 13, 16, 22, 23, 35, 41, 43, 45, 51, 13172, 65281
    ]);
    p["refused_extensions"] = serde_json::json!([14]);
    let alert = |d: u8| serde_json::json!({"action": "alert", "description": d});
    p["reactions"]["duplicate_extension"] = alert(47);
    p["reactions"]["duplicate_unknown_extension"] = serde_json::json!({"action": "continue"});
    p["reactions"]["refused_extension"] = alert(47);
    p["reactions"]["empty_server_name"] = alert(50);
    p["reactions"]["malformed_status_request"] = alert(50);
    p["reactions"]["tls12_pre_shared_key"] = alert(40);
    p["reactions"]["rsa_premaster_length"] = alert(51);
    p["reactions"]["unanswered_heartbeat"] = alert(10);
    p["reactions"]["second_hello_violation"] = alert(71);
    p["reactions"]["second_hello_without_versions"] = alert(70);
    p["reactions"]["inappropriate_fallback"] =
        serde_json::json!({"action": "alert", "description": 86, "then_text": "bye\r\n"});
    p["sessions"]["tls13_ticket_lifetime"] = 300.into();
    p["sessions"]["tls13_resumption_lifetime_remaining"] = true.into();
    serde_json::from_value(p).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_observer_asks_one_question_at_a_time_is_observed_and_compiled_back() {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let reference = particular_persona();
    reference.validate().unwrap();
    let addr = serve(reference.clone()).await;
    let opts = options();
    let o = observe(addr, &opts, env.clone()).await.unwrap();

    // By the strength of the cipher, and the size of the prime (in hexadecimal digits).
    let sizes: Vec<(u16, usize)> = o
        .dhe
        .as_ref()
        .unwrap()
        .anonymous
        .iter()
        .map(|a| (a.key_bits, a.p.len() * 4))
        .collect();
    assert_eq!(sizes, [(128, 3072), (256, 2048)]);
    let types = |list: &[Extension]| -> Vec<u16> { list.iter().map(|e| e.ext_type).collect() };
    // The session resumed is one of the preferred suite, an AEAD one, which takes no
    // encrypt_then_mac: the persona gets that from the full handshake with a CBC suite.
    assert_eq!(
        types(o.sessions.tls12_resumption_extensions.as_ref().unwrap()),
        [0xff01, 16, 23]
    );
    assert_eq!(o.sessions.tls13_resumption_lifetime_lowered, Some(true));
    assert!(types(o.legacy_hello.cbc_extensions.as_ref().unwrap()).contains(&22));

    let compiled = compile::compile(&o, "illustrative-compiled").unwrap();
    let c = &compiled.persona;
    let r = &c.reactions;
    for (got, want) in [
        (&r.refused_extension, &reference.reactions.refused_extension),
        (&r.empty_server_name, &reference.reactions.empty_server_name),
        (
            &r.malformed_status_request,
            &reference.reactions.malformed_status_request,
        ),
        (
            &r.tls12_pre_shared_key,
            &reference.reactions.tls12_pre_shared_key,
        ),
        (
            &r.rsa_premaster_length,
            &reference.reactions.rsa_premaster_length,
        ),
        (
            &r.unanswered_heartbeat,
            &reference.reactions.unanswered_heartbeat,
        ),
        (
            &r.second_hello_violation,
            &reference.reactions.second_hello_violation,
        ),
        (
            &r.second_hello_without_versions,
            &reference.reactions.second_hello_without_versions,
        ),
    ] {
        assert_eq!(got, want, "{:#?}", compiled.unknown);
    }
    assert_eq!(
        r.inappropriate_fallback,
        reference.reactions.inappropriate_fallback
    );
    assert_eq!(c.refused_extensions, reference.refused_extensions);
    assert_eq!(c.recognised_extensions, reference.recognised_extensions);
    assert!(c.sessions.tls13_resumption_lifetime_remaining);
    assert_eq!(c.dhe.as_ref().unwrap().anonymous.len(), 2);
    let resumed: Vec<u16> = c
        .server_hello
        .tls12_resumption_extensions
        .as_ref()
        .unwrap()
        .iter()
        .map(|e| e.ext_type.0)
        .collect();
    assert_eq!(resumed, [0xff01, 16, 22, 23]);
    for false_statement in [
        "reactions.bad_key_exchange: not probed",
        "max_fragment_length is not probed",
    ] {
        assert!(
            !compiled.unknown.iter().any(|u| u.contains(false_statement)),
            "{:#?}",
            compiled.unknown
        );
    }
    let (_, differences) = compile::check(c, &o, &opts, env).await.unwrap();
    let fields: Vec<&str> = differences.iter().map(|d| d.field.as_str()).collect();
    assert!(
        fields.iter().all(|f| *f == "certificates"),
        "{differences:#?}"
    );
}

/// What a connection does after its handshake, and the longest hello taken: asked of a
/// server that differs from the engine's defaults in each, and of one that does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_follows_a_handshake_is_observed_and_compiled_back() {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    for particular in [true, false] {
        let mut p = serde_json::to_value(persona(true)).unwrap();
        let alert = |d: u8| serde_json::json!({"action": "alert", "description": d});
        if particular {
            p["post_handshake"]["reply_close_notify"] = false.into();
            p["post_handshake"]["key_update_reply"] = "with_next_write".into();
            p["reactions"]["tls13_user_canceled"] = serde_json::json!({"action": "continue"});
            p["reactions"]["tls13_empty_handshake_record"] = alert(10);
            p["reactions"]["finished_length"] = alert(50);
            p["reactions"]["warning_no_renegotiation"] = alert(40);
            p["reactions"]["established_record_version"] = alert(70);
            p["reactions"]["short_hello"] = alert(47);
            p["limits"]["max_handshake_message"] = 100_000.into();
        }
        let reference: TlsPersona = serde_json::from_value(p).unwrap();
        reference.validate().unwrap();
        let addr = serve(reference.clone()).await;
        let opts = options();
        let o = observe(addr, &opts, env.clone()).await.unwrap();
        let compiled = compile::compile(&o, "illustrative-compiled").unwrap();
        let c = &compiled.persona;
        assert_eq!(
            c.post_handshake.reply_close_notify,
            reference.post_handshake.reply_close_notify
        );
        assert_eq!(
            c.post_handshake.key_update_reply,
            reference.post_handshake.key_update_reply
        );
        let (got, want) = (&c.reactions, &reference.reactions);
        assert_eq!(got.warning_no_renegotiation, want.warning_no_renegotiation);
        assert_eq!(got.short_hello, want.short_hello);
        assert_eq!(
            got.established_record_version,
            want.established_record_version
        );
        assert_eq!(
            c.limits.max_handshake_message,
            reference.limits.max_handshake_message
        );
        if particular {
            assert_eq!(got.tls13_user_canceled, want.tls13_user_canceled);
            assert_eq!(
                got.tls13_empty_handshake_record,
                want.tls13_empty_handshake_record
            );
            assert_eq!(got.finished_length, want.finished_length);
        }
        // Whatever was not set is compiled to what the engine does without it.
        let (_, differences) = compile::check(c, &o, &opts, env.clone()).await.unwrap();
        let fields: Vec<&str> = differences.iter().map(|d| d.field.as_str()).collect();
        assert!(
            fields.iter().all(|f| *f == "certificates"),
            "particular {particular}: {differences:#?}"
        );
    }
}

/// An observation made before a question was asked says nothing about its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn questions_an_older_observation_never_asked_are_not_differences() {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let addr = serve(particular_persona()).await;
    let opts = options();
    let mut older = observe(addr, &opts, env.clone()).await.unwrap();
    let compiled = compile::compile(&older, "illustrative-compiled").unwrap();
    older.sessions.tls12_resumption_extensions = None;
    older.sessions.tls13_resumption_lifetime_lowered = None;
    older.legacy_hello.cbc_extensions = None;
    older.dhe.as_mut().unwrap().anonymous = Vec::new();
    let strict = older.strict.as_mut().unwrap();
    strict.recognised_extensions = None;
    for probe in [
        "use_srtp_over_tls",
        "server_name_empty",
        "status_request_truncated",
        "tls12_pre_shared_key",
        "rsa_premaster_empty",
    ] {
        strict.replies.shift_remove(probe);
    }
    let (_, differences) = compile::check(&compiled.persona, &older, &opts, env)
        .await
        .unwrap();
    let fields: Vec<&str> = differences.iter().map(|d| d.field.as_str()).collect();
    assert!(
        fields.iter().all(|f| *f == "certificates"),
        "{differences:#?}"
    );
}

/// A method answered in its own way is named whole, so that a longer word which begins the
/// same way (`TRACEX`, `CONNEX`) is not taken for it.
#[test]
fn further_methods_are_compiled_by_their_whole_names() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../profiles/tls/nginx/1.30.9/observation.json"
    ))
    .unwrap();
    let observation = serde_json::from_str(&text).unwrap();
    let compiled = compile::compile(&observation, "captured-test").unwrap();
    let methods = compiled.persona.reactions.http_methods.unwrap();
    let named: Vec<&str> = methods
        .named
        .iter()
        .flat_map(|rule| &rule.methods)
        .map(String::as_str)
        .collect();
    assert!(
        named.contains(&"TRACE") && named.contains(&"CONNECT"),
        "{named:?}"
    );
    assert!(methods.prefixed.is_empty());
}
