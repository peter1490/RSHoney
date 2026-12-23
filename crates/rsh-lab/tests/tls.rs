//! The TLS observer against a server whose persona is known: what it reports must be what
//! the persona says, and the persona compiled from the report must behave the same.
//! UNVERIFIED — not captured from a reference system: the persona is made up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_lab::tlsref::{ObserveOptions, Order, Reply, TlsObservation, compile, observe};
use rsh_tls::identity::IdentityEntry;
use rsh_tls::{AcceptOptions, ServerIdentity, SessionCache, TlsPersona, accept_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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
                    while matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {}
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

fn names<T: std::fmt::Display>(v: &[T]) -> Vec<String> {
    v.iter().map(ToString::to_string).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_persona_is_observed_and_compiled_back() {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let addr = serve(persona(false)).await;
    let mut opts = options();
    // Enough to wait out 1.5 ticket lifetimes of two seconds.
    opts.lifetime_wait = Duration::from_secs(10);
    let o = observe(addr, &opts, env.clone()).await.unwrap();

    assert_eq!(o.versions, ["tls1.3", "tls1.2"]);
    assert_eq!(
        names(&o.tls13_suites.values),
        ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]
    );
    assert_eq!(o.tls13_suites.preference, Some(Order::Server));
    assert_eq!(
        names(&o.legacy_suites.values),
        [
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        ]
    );
    assert_eq!(names(&o.groups.values), ["secp256r1", "x25519"]);
    assert_eq!(o.groups.preference, Some(Order::Server));
    assert_eq!(
        names(&o.signature_schemes.values),
        [
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256"
        ]
    );
    assert_eq!(o.alpn.protocols, ["http/1.1", "h2"]);
    assert_eq!(o.alpn.preference, Some(Order::Server));
    assert_eq!(
        o.alpn.no_overlap,
        Some(Reply::Alert {
            level: 2,
            description: 120
        })
    );
    let types: Vec<u16> = o
        .legacy_hello
        .extensions
        .iter()
        .map(|e| e.ext_type)
        .collect();
    assert_eq!(types, [0xff01, 0, 23, 35, 16, 11]);
    let types: Vec<u16> = o
        .encrypted_extensions
        .as_ref()
        .unwrap()
        .iter()
        .map(|e| e.ext_type)
        .collect();
    assert_eq!(types, [16, 0]);
    let s = &o.sessions;
    assert_eq!(s.tls13_tickets, Some(2), "{s:#?}");
    assert_eq!(s.tls13_ticket_lifetime, Some(2));
    assert_eq!(s.tls13_ticket_nonce_len, Some(8));
    assert_eq!(s.tls13_resumption, Some(true));
    assert_eq!(s.tls13_other_name, Some(true));
    assert_eq!(s.tls13_chain_bounded, Some(false));
    assert_eq!(s.tls12_ticket_lifetime_hint, Some(300));
    assert_eq!(s.tls12_ticket_resumption, Some(true));
    assert_eq!(s.tls12_session_id_resumption, Some(true));
    assert_eq!(s.tls12_other_name, Some(true));
    assert_eq!(o.framing.tls12_coalesced, Some(false));
    assert_eq!(o.framing.tls13_coalesced, Some(false));
    assert_eq!(
        o.framing.compat_ccs.as_deref(),
        Some("if_client_session_id")
    );
    assert_eq!(o.downgrade_sentinel, Some(true));
    assert_eq!(o.honors_fallback_scsv, Some(true));
    assert_eq!(o.reactions["not_tls"], Reply::Closed, "{:#?}", o.reactions);
    assert_eq!(
        o.reactions["unsupported_version"],
        Reply::Alert {
            level: 2,
            description: 70
        }
    );
    assert_eq!(o.certificates.len(), 1);

    let compiled = compile::compile(&o, "illustrative-compiled").unwrap();
    assert!(compiled.persona.sessions.tls13_resume_under_other_name);
    assert!(compiled.persona.sessions.tls12_resume_under_other_name);
    assert_eq!(compiled.persona.sessions.tls13_session_lifetime, Some(0));
    assert!(compiled.provenance.contains_key("cipher_suites"));
    assert!(
        compiled
            .unknown
            .iter()
            .any(|u| u.starts_with("certificate chain")),
        "{:#?}",
        compiled.unknown
    );
    let (_, differences) = compile::check(&compiled.persona, &o, &opts, env)
        .await
        .unwrap();
    let fields: Vec<&str> = differences.iter().map(|d| d.field.as_str()).collect();
    assert!(
        fields.iter().all(|f| *f == "certificates"),
        "{differences:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_differs_is_named_field_by_field() {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let a = observe(serve(persona(true)).await, &options(), env.clone())
        .await
        .unwrap();
    // Without a wait, whether ticket chains end is unknown, not guessed.
    assert_eq!(a.sessions.tls13_chain_bounded, None);
    assert!(
        a.unknown
            .iter()
            .any(|u| u.starts_with("sessions.tls13_session_lifetime")),
        "{:#?}",
        a.unknown
    );
    let mut other = persona(true);
    other.cipher_suites.reverse();
    other.sessions.tls13_resume_under_other_name = false;
    let b = observe(serve(other).await, &options(), env).await.unwrap();
    let fields: Vec<String> = rsh_lab::tlsref::compare(&a, &b)
        .into_iter()
        .map(|d| d.field)
        .collect();
    for expected in [
        "tls13_suites.values",
        "legacy_suites.values",
        "sessions.tls13_other_name",
    ] {
        assert!(
            fields.iter().any(|f| f == expected),
            "{expected}: {fields:?}"
        );
    }
}

/// Every published TLS persona is what its observation compiles to, and each of its fields is
/// either settled by the observation or listed as unknown. After a change of the compiler,
/// `RSH_LAB_UPDATE_TLS=1` rewrites `persona.yaml` and `provenance.json` from the observations.
#[test]
fn published_personas_hold_nothing_the_observation_does_not_say() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/tls");
    let update = std::env::var_os("RSH_LAB_UPDATE_TLS").is_some();
    let mut seen = 0;
    for product in std::fs::read_dir(&root).unwrap() {
        for version in std::fs::read_dir(product.unwrap().path()).unwrap() {
            let dir = version.unwrap().path();
            let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
            let obs: TlsObservation = serde_json::from_str(&read("observation.json")).unwrap();
            let published: TlsPersona = serde_yaml_ng::from_str(&read("persona.yaml")).unwrap();
            let compiled = compile::compile(&obs, &published.name).unwrap();
            let provenance = serde_json::json!({
                "provenance": compiled.provenance,
                "unknown": compiled.unknown,
                "warnings": compiled.warnings,
            });
            if update {
                let persona = serde_yaml_ng::to_string(&compiled.persona).unwrap();
                std::fs::write(dir.join("persona.yaml"), persona).unwrap();
                let text = serde_json::to_string_pretty(&provenance).unwrap() + "\n";
                std::fs::write(dir.join("provenance.json"), text).unwrap();
            }
            let at = dir.display();
            assert_eq!(
                serde_json::to_value(&compiled.persona).unwrap(),
                serde_json::to_value(&published).unwrap(),
                "{at}: persona.yaml is not what observation.json compiles to"
            );
            let kept: serde_json::Value = serde_json::from_str(&read("provenance.json")).unwrap();
            assert_eq!(kept, provenance, "{at}: provenance.json");
            // Field by field, whatever the compiler thinks it settled.
            let persona = serde_json::to_value(&compiled.persona).unwrap();
            let unknown: Vec<&str> = compiled
                .unknown
                .iter()
                .filter_map(|u| u.split(':').next())
                .flat_map(|fields| fields.split(", "))
                .collect();
            for (key, value) in persona.as_object().unwrap() {
                let settled =
                    |path: &str| compiled.provenance.contains_key(path) || unknown.contains(&path);
                match value {
                    serde_json::Value::Object(section) if !settled(key) => {
                        for field in section.keys() {
                            let path = format!("{key}.{field}");
                            assert!(settled(&path), "{at}: {path} says nothing of its origin");
                        }
                    }
                    _ => assert!(settled(key), "{at}: {key} says nothing of its origin"),
                }
            }
            seen += 1;
        }
    }
    assert!(seen >= 6, "{seen} personas");
}

/// A persona has one cipher preference; servers have been seen with two.
#[test]
fn a_cipher_preference_that_differs_by_version_is_the_earlier_one_and_said_to_be_unknown() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/tls/nginx/1.30.9/observation.json");
    let text = std::fs::read_to_string(path).unwrap();
    let mut obs: TlsObservation = serde_json::from_str(&text).unwrap();
    for (tls13, earlier, persona) in [
        (Order::Client, Order::Server, "server"),
        (Order::Server, Order::Client, "client"),
    ] {
        obs.tls13_suites.preference = Some(tls13);
        obs.legacy_suites.preference = Some(earlier);
        let compiled = compile::compile(&obs, "illustrative").unwrap();
        let value = serde_json::to_value(&compiled.persona).unwrap();
        assert_eq!(value["cipher_preference"], persona);
        assert!(
            compiled
                .unknown
                .iter()
                .any(|u| u.starts_with("cipher_preference:")),
            "{:?}",
            compiled.unknown
        );
    }
}

/// A web server answers plain bytes on its TLS port with HTTP: each distinct answer becomes a
/// `respond` reaction, with the `Date` of the moment of sending.
#[test]
fn plain_requests_on_the_tls_port_are_answered_as_the_reference_answered_them() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/tls/nginx/1.30.9/observation.json");
    let text = std::fs::read_to_string(path).unwrap();
    let mut obs: TlsObservation = serde_json::from_str(&text).unwrap();
    // UNVERIFIED — not captured from a reference system.
    let answer = |body: &str| {
        let bytes = format!(
            "HTTP/1.1 400 Bad Request\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n{body}"
        );
        Reply::Other {
            start: bytes.escape_default().to_string(),
            data: Some(hex::encode(bytes)),
        }
    };
    for (name, body) in [
        ("not_tls", "plain request"),
        ("not_tls_head", ""),
        ("not_tls_post", "plain request"),
        ("not_tls_options", "no request"),
        ("not_tls_garbage", "no request"),
        ("bad_record", "no request"),
    ] {
        obs.reactions.insert(name.to_owned(), answer(body));
    }
    let persona = compile::compile(&obs, "illustrative").unwrap().persona;
    let value = serde_json::to_value(&persona).unwrap();
    let reactions = &value["reactions"];
    let text_of = |v: &serde_json::Value| {
        let data = v["data"].as_str().unwrap();
        String::from_utf8(hex::decode(data).unwrap()).unwrap()
    };
    assert_eq!(reactions["not_tls"]["action"], "respond");
    let other = text_of(&reactions["not_tls"]);
    assert!(other.ends_with("\r\n\r\nno request"), "{other:?}");
    assert!(other.contains("\r\nDate: {http_date}\r\n"), "{other:?}");
    let rules = reactions["not_tls_prefixed"].as_array().unwrap();
    assert_eq!(rules.len(), 2, "{rules:?}");
    assert_eq!(rules[0]["prefixes"], serde_json::json!(["GET ", "POST "]));
    assert_eq!(rules[1]["prefixes"], serde_json::json!(["HEAD "]));
    // The bad record is answered like other non-requests: no rule of its own.
    assert!(
        reactions
            .get("first_record_unknown_type")
            .is_none_or(serde_json::Value::is_null)
    );
}

/// Apache closes on bytes that are no request and answers a plain request with HTTP: the
/// methods get rules, and everything else the closed connection.
#[test]
fn a_server_that_closes_on_garbage_still_answers_plain_requests() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/tls/nginx/1.30.9/observation.json");
    let text = std::fs::read_to_string(path).unwrap();
    let mut obs: TlsObservation = serde_json::from_str(&text).unwrap();
    // UNVERIFIED — not captured from a reference system.
    let bytes = "HTTP/1.1 400 Bad Request\r\n\r\nplain request";
    let answer = Reply::Other {
        start: bytes.escape_default().to_string(),
        data: Some(hex::encode(bytes)),
    };
    for name in ["not_tls", "not_tls_head", "not_tls_post", "not_tls_options"] {
        obs.reactions.insert(name.to_owned(), answer.clone());
    }
    obs.reactions
        .insert("not_tls_garbage".to_owned(), Reply::Closed);
    obs.reactions.insert("bad_record".to_owned(), Reply::Closed);
    let persona = compile::compile(&obs, "illustrative").unwrap().persona;
    let value = serde_json::to_value(&persona).unwrap();
    let reactions = &value["reactions"];
    assert_eq!(reactions["not_tls"]["action"], "close");
    let rules = reactions["not_tls_prefixed"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(
        rules[0]["prefixes"],
        serde_json::json!(["GET ", "HEAD ", "POST ", "OPTIO"])
    );
}
