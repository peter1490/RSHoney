//! Generic HTTP-JSON provider against a local server on an ephemeral port.
#![cfg(feature = "http-provider")]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{CaptureServer, Reply, ip};
use rsh_base::TestEnv;
use rsh_enrich::provider::http::{
    AuthHeader, FieldMapping, HttpJsonProvider, HttpMethod, HttpProviderConfig, Secret,
};
use rsh_enrich::{
    Classification, EnrichConfig, Enricher, ListClass, PrivacyConfig, Provider, ProviderAnswer,
    ProviderError, ProviderPolicy, ProviderState, ProvidersConfig, SkipReason,
};

const API_KEY: &str = "k-3f9a1c77e0";

fn privacy() -> PrivacyConfig {
    PrivacyConfig {
        forbidden_terms: vec!["Example Org".into(), "dcy_".into(), "ses_".into()],
    }
}

fn config(server: &CaptureServer) -> HttpProviderConfig {
    HttpProviderConfig {
        name: "rep".into(),
        url_template: server.url("/v1/ip/{ip}"),
        method: HttpMethod::Get,
        body_template: None,
        content_type: None,
        auth: Some(AuthHeader {
            header: "X-Api-Key".into(),
            value: Some(Secret::new(API_KEY)),
            value_env: None,
        }),
        accept: Some("application/json".into()),
        not_found_status: vec![404],
        max_response_bytes: 4096,
        connect_timeout_ms: 1_000,
        allow_plain_http: true,
        proxy: None,
        mapping: FieldMapping {
            found: Some("/found".into()),
            classification: Some("/verdict".into()),
            tags: Some("/tags".into()),
            first_seen: Some("/first_seen".into()),
            last_seen: Some("/last_seen".into()),
            confidence: Some("/score".into()),
            confidence_scale: 100.0,
            reference: Some("/link".into()),
            tag_classes: [("tor".to_string(), ListClass::Tor)].into(),
            ..FieldMapping::default()
        },
    }
}

const FOUND: &str = r#"{"found": true, "verdict": "malicious", "tags": ["tor", "bruteforce"],
  "first_seen": "2026-11-01T00:00:00Z", "last_seen": "2026-12-13", "score": 90,
  "link": "https://rep.example/ip/203.0.113.57"}"#;

fn enabled(policy: ProviderPolicy) -> ProviderPolicy {
    ProviderPolicy {
        enabled: true,
        ..policy
    }
}

fn enricher(provider: HttpJsonProvider, policy: ProviderPolicy, env: Arc<TestEnv>) -> Enricher {
    let cfg = EnrichConfig {
        providers: ProvidersConfig {
            enabled: true,
            // The documentation addresses stand in for public sources here.
            send_documentation: true,
            ..ProvidersConfig::default()
        },
        ..EnrichConfig::default()
    };
    Enricher::builder(cfg, env)
        .provider(Arc::new(provider), policy)
        .build()
        .expect("enricher")
}

fn header_names(raw: &[u8]) -> (String, BTreeSet<String>, Vec<u8>) {
    let text = String::from_utf8_lossy(raw).to_string();
    let end = text.find("\r\n\r\n").expect("header end");
    let mut lines = text[..end].split("\r\n");
    let request_line = lines.next().expect("request line").to_owned();
    let names = lines
        .map(|l| l.split(':').next().expect("name").trim().to_lowercase())
        .collect();
    (request_line, names, raw[end + 4..].to_vec())
}

#[tokio::test]
async fn maps_response_and_sends_auth_header() {
    let server = CaptureServer::start(|_| Reply::json(200, FOUND)).await;
    let p = HttpJsonProvider::new(config(&server), &privacy()).expect("provider");
    let answer = p.lookup(ip("203.0.113.57")).await.expect("answer");
    let ProviderAnswer::Found { facts } = answer else {
        panic!("expected found");
    };
    assert_eq!(facts.classification, Some(Classification::Malicious));
    assert_eq!(facts.tags, vec!["tor", "bruteforce"]);
    assert_eq!(facts.confidence, Some(0.9));
    assert_eq!(facts.classes, vec![ListClass::Tor]);
    assert_eq!(
        facts.first_seen.map(|t| t.unix_timestamp()),
        Some(1_793_491_200)
    );
    assert_eq!(
        facts.reference.as_deref(),
        Some("https://rep.example/ip/203.0.113.57")
    );
    let raw = String::from_utf8_lossy(&server.requests()[0]).to_lowercase();
    assert!(raw.contains(&format!("x-api-key: {}", API_KEY.to_lowercase())));
}

#[tokio::test]
async fn outgoing_request_contains_nothing_but_the_address() {
    let server = CaptureServer::start(|_| Reply::json(200, FOUND)).await;
    let p = HttpJsonProvider::new(config(&server), &privacy()).expect("provider");
    let env = Arc::new(TestEnv::default());
    let e = enricher(p, enabled(ProviderPolicy::default()), env);
    let ctx = e
        .enrich_full(ip("203.0.113.57"), Some("host.attacker.example"))
        .await;
    assert_eq!(ctx.provider_facts.len(), 1);

    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    let (line, names, body) = header_names(&reqs[0]);
    assert_eq!(line, "GET /v1/ip/203.0.113.57 HTTP/1.1");
    let expected: BTreeSet<String> = ["host", "accept", "x-api-key"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(names, expected, "only Host, Accept and the auth header");
    assert!(body.is_empty());

    // Remove everything that is fixed configuration; only the address may remain.
    let raw = String::from_utf8_lossy(&reqs[0]).to_string();
    let residue = raw
        .replace("GET /v1/ip/", "")
        .replace(" HTTP/1.1\r\n", "")
        .replace(&format!("host: {}\r\n", server.addr), "")
        .replace("accept: application/json\r\n", "")
        .replace(&format!("x-api-key: {API_KEY}\r\n"), "")
        .replace("\r\n", "");
    assert_eq!(residue, "203.0.113.57");
    for term in [
        "example org",
        "dcy_",
        "ses_",
        "attacker",
        "rshoney",
        "user-agent",
    ] {
        assert!(!raw.to_lowercase().contains(term), "{term} leaked");
    }
}

#[tokio::test]
async fn post_body_carries_only_the_address() {
    let server = CaptureServer::start(|_| Reply::json(200, FOUND)).await;
    let mut cfg = config(&server);
    cfg.url_template = server.url("/v2/lookup?ip={ip}");
    cfg.method = HttpMethod::Post;
    cfg.body_template = Some(r#"{"ip":"{ip}"}"#.into());
    let p = HttpJsonProvider::new(cfg, &privacy()).expect("provider");
    p.lookup(ip("2001:db8::7")).await.expect("answer");
    let (line, names, body) = header_names(&server.requests()[0]);
    assert_eq!(line, "POST /v2/lookup?ip=2001:db8::7 HTTP/1.1");
    let expected: BTreeSet<String> = [
        "host",
        "accept",
        "x-api-key",
        "content-type",
        "content-length",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(names, expected);
    assert_eq!(body, br#"{"ip":"2001:db8::7"}"#.to_vec());
}

#[tokio::test]
async fn not_found_too_large_and_malformed() {
    let server = CaptureServer::start(|path| {
        if path.ends_with("192.0.2.1") {
            Reply::json(404, "{}")
        } else if path.ends_with("192.0.2.2") {
            Reply::json(200, &format!("{{\"pad\":\"{}\"}}", "x".repeat(10_000)))
        } else if path.ends_with("192.0.2.3") {
            Reply::json(200, "{not json")
        } else {
            Reply::json(200, r#"{"found": false}"#)
        }
    })
    .await;
    let p = HttpJsonProvider::new(config(&server), &privacy()).expect("provider");
    assert_eq!(
        p.lookup(ip("192.0.2.1")).await,
        Ok(ProviderAnswer::NotFound)
    );
    assert_eq!(
        p.lookup(ip("192.0.2.2")).await,
        Err(ProviderError::TooLarge(4096))
    );
    assert!(matches!(
        p.lookup(ip("192.0.2.3")).await,
        Err(ProviderError::Malformed(_))
    ));
    assert_eq!(
        p.lookup(ip("192.0.2.4")).await,
        Ok(ProviderAnswer::NotFound)
    );
    assert!(matches!(
        HttpJsonProvider::new(config(&server), &privacy())
            .expect("provider")
            .lookup(ip("192.0.2.5"))
            .await,
        Ok(ProviderAnswer::NotFound)
    ));
}

#[tokio::test]
async fn timeout_is_reported() {
    let server = CaptureServer::start(|_| Reply {
        status: 200,
        body: FOUND.into(),
        delay: Some(Duration::from_secs(3)),
    })
    .await;
    let p = HttpJsonProvider::new(config(&server), &privacy()).expect("provider");
    let env = Arc::new(TestEnv::default());
    let e = enricher(
        p,
        enabled(ProviderPolicy {
            timeout_ms: 200,
            ..ProviderPolicy::default()
        }),
        env,
    );
    let started = std::time::Instant::now();
    let ctx = e
        .enrich_full_within(ip("203.0.113.57"), None, Duration::from_secs(10))
        .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        ctx.provider_status[0].state,
        ProviderState::Failed {
            error: "timed out".into()
        }
    );
    assert!(ctx.provider_facts.is_empty());
}

#[tokio::test]
async fn rate_limit_skips_requests() {
    let server = CaptureServer::start(|_| Reply::json(200, FOUND)).await;
    let p = HttpJsonProvider::new(config(&server), &privacy()).expect("provider");
    let env = Arc::new(TestEnv::default());
    let e = enricher(
        p,
        enabled(ProviderPolicy {
            rate_per_sec: 0.5,
            burst: 1,
            ..ProviderPolicy::default()
        }),
        env.clone(),
    );
    let a = e.enrich_full(ip("203.0.113.1"), None).await;
    let b = e.enrich_full(ip("203.0.113.2"), None).await;
    assert!(matches!(
        a.provider_status[0].state,
        ProviderState::Found { .. }
    ));
    assert_eq!(
        b.provider_status[0].state,
        ProviderState::Skipped {
            reason: SkipReason::RateLimited
        }
    );
    assert_eq!(server.hits(), 1);
    env.advance(Duration::from_secs(2));
    let c = e.enrich_full(ip("203.0.113.2"), None).await;
    assert!(matches!(
        c.provider_status[0].state,
        ProviderState::Found { .. }
    ));
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn circuit_breaker_opens_and_recovers() {
    let server = CaptureServer::start(|_| Reply::json(503, "{}")).await;
    let p = HttpJsonProvider::new(config(&server), &privacy()).expect("provider");
    let env = Arc::new(TestEnv::default());
    let e = enricher(
        p,
        enabled(ProviderPolicy {
            burst: 100,
            breaker_failures: 2,
            breaker_cooldown_secs: 60,
            ..ProviderPolicy::default()
        }),
        env.clone(),
    );
    for i in 1..=2 {
        let ctx = e.enrich_full(ip(&format!("203.0.113.{i}")), None).await;
        assert_eq!(
            ctx.provider_status[0].state,
            ProviderState::Failed {
                error: "HTTP status 503".into()
            }
        );
    }
    let ctx = e.enrich_full(ip("203.0.113.3"), None).await;
    assert_eq!(
        ctx.provider_status[0].state,
        ProviderState::Skipped {
            reason: SkipReason::CircuitOpen
        }
    );
    assert_eq!(server.hits(), 2);

    server.set_script(|_| Reply::json(200, FOUND));
    env.advance(Duration::from_secs(61));
    let ctx = e.enrich_full(ip("203.0.113.3"), None).await;
    assert!(matches!(
        ctx.provider_status[0].state,
        ProviderState::Found { .. }
    ));
    assert_eq!(server.hits(), 3);
    let health = e.provider_health();
    assert_eq!(
        health[0].breaker,
        rsh_enrich::provider::BreakerState::Closed
    );
    assert_eq!(health[0].failures, 2);
}

#[tokio::test]
async fn configuration_is_validated() {
    let server = CaptureServer::start(|_| Reply::json(200, "{}")).await;
    let base = config(&server);
    let bad = |f: &dyn Fn(&mut HttpProviderConfig)| {
        let mut c = base.clone();
        f(&mut c);
        HttpJsonProvider::new(c, &privacy()).is_err()
    };
    assert!(bad(
        &|c| c.url_template = server.url("/v1/ip/{ip}?org=Example%20Org&src=Example Org")
    ));
    assert!(bad(&|c| c.url_template = server.url("/v1/{ip}/{ip}")));
    assert!(bad(&|c| c.url_template = server.url("/v1/{ip}/{decoy}")));
    assert!(bad(&|c| c.url_template = server.url("/v1/ip")));
    assert!(bad(&|c| c.allow_plain_http = false));
    assert!(bad(
        &|c| c.url_template = format!("http://user:pw@{}/v1/{{ip}}", server.addr)
    ));
    assert!(bad(&|c| c.body_template = Some("{ip}".into())));
    assert!(bad(&|c| c.method = HttpMethod::Post));
    assert!(bad(&|c| c.accept = Some("application/json; dcy_123".into())));
    assert!(bad(&|c| {
        c.auth = Some(AuthHeader {
            header: "X-Example Org".into(),
            value: Some(Secret::new("x")),
            value_env: None,
        })
    }));
    assert!(bad(&|c| c.mapping.tags = Some("tags".into())));
    assert!(bad(&|c| {
        c.auth = Some(AuthHeader {
            header: "X-Api-Key".into(),
            value: None,
            value_env: Some("RSH_ENRICH_TEST_SURELY_UNSET_VAR".into()),
        })
    }));
    assert!(!bad(&|_| {}));
}

#[tokio::test]
async fn provider_config_from_yaml() {
    let yaml = r#"
providers:
  enabled: true
  http:
    - name: rep
      url_template: "https://rep.example/v1/ip/{ip}"
      auth: { header: Key, value: "secret" }
      mapping:
        classification: /data/verdict
        confidence: /data/score
        confidence_scale: 100
        tag_classes: { tor: tor }
      policy:
        enabled: true
        rate_per_sec: 2
        daily_quota: 1000
privacy:
  forbidden_terms: ["Example Org"]
"#;
    let cfg: EnrichConfig = serde_yaml_ng::from_str(yaml).expect("yaml");
    assert_eq!(cfg.providers.http.len(), 1);
    assert_eq!(cfg.providers.http[0].policy.daily_quota, Some(1000));
    assert!(!format!("{:?}", cfg.providers.http[0].config.auth).contains("secret"));
    let env = Arc::new(TestEnv::default());
    let e = Enricher::builder(cfg, env)
        .load_configured()
        .expect("load")
        .build()
        .expect("build");
    assert_eq!(e.provider_health()[0].name, "rep");
}
