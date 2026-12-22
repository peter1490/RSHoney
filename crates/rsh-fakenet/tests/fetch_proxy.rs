//! Fetch proxy: default deny, hard forbidden-address rules on every hop, limits and quotas.
//! The "real internet" is a local origin; `MapDialer` records the (checked) address the proxy
//! asked for and connects to the origin instead, so nothing leaves the machine.

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use common::*;
use rsh_base::{Env, SystemEnv, Transport};
use rsh_fakenet::fetch::ForbiddenRange;
use rsh_fakenet::{
    Answer, EventContext, FakeNetEvent, FetchCacheConfig, FetchOutcome, FetchPolicy, FetchProxy,
    FetchRefusal, FetchRequest, FetchUpstream, MemoryArtifacts, MemoryObserver, NamePattern,
    Selector, StaticResolver,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const PUBLIC: &str = "93.184.215.14";
const PAYLOAD: &[u8] = b"\x7fELF-second-stage";

fn resolver() -> StaticResolver {
    let public: IpAddr = PUBLIC.parse().unwrap();
    StaticResolver::new()
        .with("good.test", &[public])
        .with("evil.test", &["10.1.2.3".parse().unwrap()])
        .with("meta.test", &["169.254.169.254".parse().unwrap()])
        .with("mapped.test", &["::ffff:127.0.0.1".parse().unwrap()])
        .with("cgnat.test", &["100.64.3.4".parse().unwrap()])
        .with("mixed.test", &[public, "127.0.0.1".parse().unwrap()])
        .with("blocked.test", &[public])
}

async fn routes_origin() -> Origin {
    let mut routes: Routes = HashMap::new();
    routes.insert(
        "/stage2.bin".into(),
        ok_response("application/x-elf", PAYLOAD),
    );
    routes.insert("/r-ok".into(), redirect("http://good.test/stage2.bin"));
    routes.insert("/r-name".into(), redirect("http://evil.test/stage2.bin"));
    routes.insert(
        "/r-meta".into(),
        redirect("http://169.254.169.254/latest/meta-data/"),
    );
    routes.insert("/loop".into(), redirect("/loop"));
    let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_vec();
    big.extend_from_slice(&[b'A'; 5000]);
    routes.insert("/big".into(), big);
    let mut nolen = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    nolen.extend_from_slice(&[b'B'; 5000]);
    routes.insert("/big-nolen".into(), nolen);
    let o = origin(routes).await;
    // The loopback redirect needs the origin's own port.
    o
}

fn allow_policy() -> FetchPolicy {
    FetchPolicy {
        enabled: true,
        decoys: Selector::Only(vec!["dcy_web".into()]),
        sessions: Selector::All,
        rate_per_minute: 600,
        burst: 50,
        ..FetchPolicy::default()
    }
}

struct Rig {
    proxy: FetchProxy,
    dialer: Arc<MapDialer>,
    artifacts: Arc<MemoryArtifacts>,
    observer: Arc<MemoryObserver>,
    origin: Origin,
}

async fn rig(policy: FetchPolicy) -> Rig {
    let origin = routes_origin().await;
    let dialer = MapDialer::to(origin.addr);
    let artifacts = Arc::new(MemoryArtifacts::default());
    let observer = Arc::new(MemoryObserver::default());
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let proxy = FetchProxy::new(
        policy,
        Arc::new(resolver()),
        dialer.clone(),
        artifacts.clone(),
        observer.clone(),
        env,
    )
    .unwrap()
    // The origin stands in for the internet; `MapDialer` is the only way to it.
    .with_upstream(&FetchUpstream::Direct)
    .unwrap();
    Rig {
        proxy,
        dialer,
        artifacts,
        observer,
        origin,
    }
}

fn ctx() -> EventContext {
    EventContext {
        time_unix_ms: 0,
        conn_id: 1,
        transport: Transport::Tcp,
        client: "10.9.0.2:40000".parse().unwrap(),
        destination: "10.66.0.1:80".parse().unwrap(),
        destination_name: None,
        destination_port: 80,
        session: None,
        tls: false,
        gateway: None,
    }
}

fn req(url: &str, session: &str) -> FetchRequest {
    FetchRequest {
        url: url.into(),
        session: Some(tag("dcy_web", session)),
        client: "10.9.0.2:40000".parse().unwrap(),
    }
}

async fn refused(r: &Rig, url: &str) -> FetchRefusal {
    match r.proxy.fetch(req(url, "ses_1"), &ctx()).await {
        FetchOutcome::Refused(why) => why,
        FetchOutcome::Fetched(o) => panic!("{url} was fetched: {o:?}"),
    }
}

fn public_dial(port: u16) -> SocketAddr {
    SocketAddr::new(PUBLIC.parse().unwrap(), port)
}

#[tokio::test]
async fn default_policy_denies_everything() {
    let r = rig(FetchPolicy::default()).await;
    assert_eq!(
        refused(&r, "http://good.test/stage2.bin").await,
        FetchRefusal::Disabled
    );
    // Even fully selected, nothing is fetched while the master switch is off.
    let r2 = rig(FetchPolicy {
        enabled: false,
        decoys: Selector::All,
        sessions: Selector::All,
        ..FetchPolicy::default()
    })
    .await;
    assert_eq!(
        refused(&r2, "http://good.test/stage2.bin").await,
        FetchRefusal::Disabled
    );
    assert!(r.dialer.dialed().is_empty() && r2.dialer.dialed().is_empty());
    // Enabled but no decoy selected.
    let r3 = rig(FetchPolicy {
        enabled: true,
        ..FetchPolicy::default()
    })
    .await;
    assert!(matches!(
        refused(&r3, "http://good.test/stage2.bin").await,
        FetchRefusal::DecoyNotAllowed { .. }
    ));
    assert!(r3.dialer.dialed().is_empty());
}

#[tokio::test]
async fn allowed_fetch_is_stored_and_sends_no_twin_headers() {
    let r = rig(allow_policy()).await;
    let FetchOutcome::Fetched(obj) = r
        .proxy
        .fetch(
            req("http://user:secret@good.test/stage2.bin#frag", "ses_1"),
            &ctx(),
        )
        .await
    else {
        panic!("not fetched")
    };
    assert_eq!(obj.body.as_ref(), PAYLOAD);
    assert_eq!(obj.status, 200);
    assert_eq!(obj.content_type.as_deref(), Some("application/x-elf"));
    assert_eq!(obj.url, "http://good.test/stage2.bin");
    assert!(!obj.replay_headers.iter().any(|(n, _)| n == "set-cookie"));
    let stored = r.artifacts.get(&obj.sha256).expect("stored by sha256");
    assert_eq!(stored.bytes.as_ref(), PAYLOAD);
    assert_eq!(r.dialer.dialed(), vec![public_dial(80)]);
    let sent = r.origin.requests.lock().clone();
    assert_eq!(sent.len(), 1);
    let head = sent[0].to_ascii_lowercase();
    assert!(head.starts_with("get /stage2.bin http/1.1\r\n"));
    assert!(head.contains("host: good.test\r\n"));
    assert!(head.contains("user-agent: mozilla/5.0\r\n"));
    for banned in [
        "authorization",
        "cookie",
        "referer",
        "x-forwarded",
        "secret",
        "frag",
    ] {
        assert!(!head.contains(banned), "{banned} leaked: {head}");
    }
    let record = r
        .observer
        .events()
        .into_iter()
        .find_map(|e| match e {
            FakeNetEvent::Fetch(f) => Some(f),
            _ => None,
        })
        .unwrap();
    assert!(matches!(record.answer, Answer::Fetched { .. }));
    assert_eq!(record.hops[0].connected, Some(public_dial(80)));
}

#[tokio::test]
async fn names_resolving_to_forbidden_addresses_are_refused_before_dialling() {
    // Refused attempts count against the session quota; raise it for this table.
    let r = rig(FetchPolicy {
        max_fetches_per_session: 100,
        ..allow_policy()
    })
    .await;
    let cases: &[(&str, ForbiddenRange)] = &[
        ("http://evil.test/x", ForbiddenRange::Private),
        (
            "http://meta.test/latest/meta-data/",
            ForbiddenRange::CloudMetadata,
        ),
        ("http://mapped.test/x", ForbiddenRange::Loopback),
        ("http://cgnat.test/x", ForbiddenRange::CarrierGradeNat),
        // One forbidden address among public ones refuses the whole hop.
        ("http://mixed.test/x", ForbiddenRange::Loopback),
        ("http://127.0.0.1/x", ForbiddenRange::Loopback),
        ("http://0x7f.1/x", ForbiddenRange::Loopback),
        ("http://[::1]/x", ForbiddenRange::Loopback),
        ("http://[::ffff:10.0.0.1]/x", ForbiddenRange::Private),
        ("http://169.254.169.254/x", ForbiddenRange::CloudMetadata),
        ("http://[fd00:ec2::254]/x", ForbiddenRange::CloudMetadata),
        ("http://224.0.0.1/x", ForbiddenRange::Multicast),
    ];
    for (url, range) in cases {
        match refused(&r, url).await {
            FetchRefusal::ForbiddenAddress { range: got, .. } => assert_eq!(got, *range, "{url}"),
            other => panic!("{url}: {other:?}"),
        }
    }
    for url in [
        "http://localhost/x",
        "http://metadata.google.internal/x",
        "http://nas.local/x",
    ] {
        assert!(
            matches!(refused(&r, url).await, FetchRefusal::HostDenied { .. }),
            "{url}"
        );
    }
    assert!(
        r.dialer.dialed().is_empty(),
        "nothing forbidden was dialled"
    );
    // The fetch record shows what the name pointed at, even though nothing was dialled.
    let evil = r
        .observer
        .events()
        .into_iter()
        .find_map(|e| match e {
            FakeNetEvent::Fetch(rec) if rec.requested_url == "http://evil.test/x" => Some(rec),
            _ => None,
        })
        .expect("fetch record for evil.test");
    assert_eq!(evil.hops.len(), 1);
    assert_eq!(
        evil.hops[0].resolved,
        vec!["10.1.2.3".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(evil.hops[0].connected, None);
    assert!(matches!(evil.answer, Answer::Refused { .. }));
}

#[tokio::test]
async fn redirects_are_rechecked_on_every_hop() {
    // Any port, so that the loopback redirect reaches the address check.
    let r = rig(FetchPolicy {
        ports: Vec::new(),
        ..allow_policy()
    })
    .await;
    // Redirect to the origin's own loopback address: refused at the second hop.
    let loop_url = format!("http://127.0.0.1:{}/stage2.bin", r.origin.addr.port());
    let mut routes: Routes = HashMap::new();
    routes.insert("/r-loopback".into(), redirect(&loop_url));
    let o2 = origin(routes).await;
    *r.dialer.origin.lock() = Some(o2.addr);
    match refused(&r, "http://good.test/r-loopback").await {
        FetchRefusal::ForbiddenAddress { range, .. } => assert_eq!(range, ForbiddenRange::Loopback),
        other => panic!("{other:?}"),
    }
    *r.dialer.origin.lock() = Some(r.origin.addr);
    match refused(&r, "http://good.test/r-name").await {
        FetchRefusal::ForbiddenAddress { range, .. } => assert_eq!(range, ForbiddenRange::Private),
        other => panic!("{other:?}"),
    }
    match refused(&r, "http://good.test/r-meta").await {
        FetchRefusal::ForbiddenAddress { range, .. } => {
            assert_eq!(range, ForbiddenRange::CloudMetadata)
        }
        other => panic!("{other:?}"),
    }
    // Only the public first hops were ever dialled.
    assert!(r.dialer.dialed().iter().all(|a| *a == public_dial(80)));
    assert_eq!(r.dialer.dialed().len(), 3);

    // A redirect to an allowed host is followed.
    let FetchOutcome::Fetched(obj) = r
        .proxy
        .fetch(req("http://good.test/r-ok", "ses_2"), &ctx())
        .await
    else {
        panic!("redirect to allowed host not followed")
    };
    assert_eq!(obj.final_url, "http://good.test/stage2.bin");
    assert_eq!(obj.url, "http://good.test/r-ok");
    assert_eq!(obj.body.as_ref(), PAYLOAD);

    let record = r
        .observer
        .events()
        .into_iter()
        .filter_map(|e| match e {
            FakeNetEvent::Fetch(f) => Some(f),
            _ => None,
        })
        .find(|f| f.requested_url.ends_with("/r-loopback"))
        .unwrap();
    assert_eq!(record.hops.len(), 2);
    assert_eq!(record.hops[0].status, Some(302));
    assert!(record.hops[1].connected.is_none());
    assert!(
        record.hops[1]
            .error
            .as_deref()
            .unwrap()
            .contains("forbidden")
    );
}

#[tokio::test]
async fn redirect_limit_size_limit_and_url_rules() {
    let r = rig(FetchPolicy {
        max_redirects: 2,
        max_bytes: 1_000,
        max_fetches_per_session: 100,
        ..allow_policy()
    })
    .await;
    assert_eq!(
        refused(&r, "http://good.test/loop").await,
        FetchRefusal::TooManyRedirects
    );
    assert_eq!(
        refused(&r, "http://good.test/big").await,
        FetchRefusal::TooLarge { limit: 1_000 }
    );
    assert_eq!(
        refused(&r, "http://good.test/big-nolen").await,
        FetchRefusal::TooLarge { limit: 1_000 }
    );
    assert_eq!(
        refused(&r, "http://good.test/x?id=pc1").await,
        FetchRefusal::QueryNotAllowed
    );
    assert!(matches!(
        refused(&r, "ftp://good.test/x").await,
        FetchRefusal::SchemeNotAllowed { .. }
    ));
    assert!(matches!(
        refused(&r, "file:///etc/passwd").await,
        FetchRefusal::SchemeNotAllowed { .. }
    ));
    assert_eq!(
        refused(&r, "http://good.test:8080/x").await,
        FetchRefusal::PortNotAllowed { port: 8080 }
    );
    assert!(
        r.dialer
            .dialed()
            .iter()
            .all(|a| a.ip() == PUBLIC.parse::<IpAddr>().unwrap())
    );
}

#[tokio::test]
async fn deny_lists_extend_the_hard_rules() {
    let r = rig(FetchPolicy {
        deny_hosts: vec![
            NamePattern::parse("*.blocked.test"),
            NamePattern::parse("blocked.test"),
        ],
        deny_cidrs: vec!["93.184.0.0/16".parse().unwrap()],
        ..allow_policy()
    })
    .await;
    assert!(matches!(
        refused(&r, "http://blocked.test/x").await,
        FetchRefusal::HostDenied { .. }
    ));
    assert!(matches!(
        refused(&r, "http://good.test/stage2.bin").await,
        FetchRefusal::AddressDenied { .. }
    ));
    assert!(r.dialer.dialed().is_empty());
}

#[tokio::test]
async fn session_selectors_quota_and_rate() {
    let r = rig(FetchPolicy {
        sessions: Selector::Only(vec!["ses_ok".into(), "ses_other".into()]),
        max_fetches_per_session: 2,
        ..allow_policy()
    })
    .await;
    let url = "http://good.test/stage2.bin";
    let fetched = |o: FetchOutcome| matches!(o, FetchOutcome::Fetched(_));
    assert!(fetched(r.proxy.fetch(req(url, "ses_ok"), &ctx()).await));
    assert!(fetched(r.proxy.fetch(req(url, "ses_ok"), &ctx()).await));
    assert_eq!(
        r.proxy.fetch(req(url, "ses_ok"), &ctx()).await,
        FetchOutcome::Refused(FetchRefusal::SessionQuotaExceeded)
    );
    assert!(fetched(r.proxy.fetch(req(url, "ses_other"), &ctx()).await));
    assert!(matches!(
        r.proxy.fetch(req(url, "ses_nope"), &ctx()).await,
        FetchOutcome::Refused(FetchRefusal::SessionNotAllowed { .. })
    ));
    let mut no_session = req(url, "x");
    no_session.session = None;
    assert_eq!(
        r.proxy.fetch(no_session, &ctx()).await,
        FetchOutcome::Refused(FetchRefusal::UnknownSession)
    );
    r.proxy.forget_session("ses_ok");
    assert!(fetched(r.proxy.fetch(req(url, "ses_ok"), &ctx()).await));

    // Byte quota per session.
    let rb = rig(FetchPolicy {
        max_bytes_per_session: PAYLOAD.len() as u64,
        ..allow_policy()
    })
    .await;
    assert!(fetched(rb.proxy.fetch(req(url, "s"), &ctx()).await));
    assert_eq!(
        rb.proxy.fetch(req(url, "s"), &ctx()).await,
        FetchOutcome::Refused(FetchRefusal::SessionQuotaExceeded)
    );

    // Global rate: a burst of one and no refill. Every fetch that goes out takes a token.
    let rn = rig(FetchPolicy {
        burst: 1,
        rate_per_minute: 0,
        cache: FetchCacheConfig {
            max_entries: 0,
            ..FetchCacheConfig::default()
        },
        ..allow_policy()
    })
    .await;
    assert!(fetched(rn.proxy.fetch(req(url, "a"), &ctx()).await));
    assert_eq!(
        rn.proxy.fetch(req(url, "b"), &ctx()).await,
        FetchOutcome::Refused(FetchRefusal::RateLimited)
    );
    assert_eq!(rn.dialer.dialed(), vec![public_dial(80)]);

    // With the response cache (on by default), an object already fetched is answered from it:
    // nothing goes out, so no token is taken (the session quota still counts it). Anything
    // that would go out is still refused once the bucket is empty.
    let rr = rig(FetchPolicy {
        burst: 1,
        rate_per_minute: 0,
        ..allow_policy()
    })
    .await;
    assert!(fetched(rr.proxy.fetch(req(url, "a"), &ctx()).await));
    assert!(fetched(rr.proxy.fetch(req(url, "b"), &ctx()).await));
    assert_eq!(
        rr.dialer.dialed(),
        vec![public_dial(80)],
        "a cache hit sends nothing out"
    );
    let cached: Vec<bool> = rr
        .observer
        .events()
        .into_iter()
        .filter_map(|e| match e {
            FakeNetEvent::Fetch(f) => Some(f.cached),
            _ => None,
        })
        .collect();
    assert_eq!(cached, vec![false, true]);
    assert_eq!(
        rr.proxy
            .fetch(req("http://good.test/big", "c"), &ctx())
            .await,
        FetchOutcome::Refused(FetchRefusal::RateLimited)
    );
    assert_eq!(rr.dialer.dialed(), vec![public_dial(80)]);
    assert_eq!(rr.origin.requests.lock().len(), 1);
}

#[tokio::test]
async fn twin_download_end_to_end_through_the_http_sink() {
    let o = routes_origin().await;
    let dialer = MapDialer::to(o.addr);
    let mut cfg = base_config();
    cfg.fetch_upstream = FetchUpstream::Direct;
    let h = start(cfg, resolver(), dialer.clone()).await;
    let twin: IpAddr = LOCALHOST;
    let get = |path: &'static str| {
        let addr = h.handle.bound().tcp[0];
        async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: good.test\r\nCookie: sid=twin\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .unwrap();
            read_http_response(&mut s).await
        }
    };

    // Default policy: the twin gets the generic sink page; nothing is dialled.
    let (_, body) = get("/stage2.bin").await;
    assert_ne!(body, PAYLOAD);
    assert!(dialer.dialed().is_empty());

    // Grant the decoy at run time; register the twin's session.
    h.sessions.register(twin, tag("dcy_web", "ses_live"));
    h.handle.set_fetch_policy(allow_policy()).unwrap();
    let (head, body) = get("/stage2.bin").await;
    assert_eq!(body, PAYLOAD, "{head}");
    assert!(head.contains("content-type: application/x-elf"));
    assert!(!head.to_ascii_lowercase().contains("set-cookie"));
    let sent = o.requests.lock().clone();
    assert!(!sent[0].to_ascii_lowercase().contains("cookie"));

    let events = wait_for(&h.observer, |ev| {
        ev.iter().any(|e| {
            e.as_verdict()
                .is_some_and(|v| matches!(v.answer, Answer::Fetched { .. }))
        })
    })
    .await;
    let v = events
        .iter()
        .filter_map(FakeNetEvent::as_verdict)
        .find(|v| matches!(v.answer, Answer::Fetched { .. }))
        .unwrap();
    assert_eq!(v.ctx.session.as_ref().unwrap().decoy_id, "dcy_web");
    assert!(
        h.artifacts
            .all()
            .iter()
            .any(|a| a.bytes.as_ref() == PAYLOAD)
    );

    // Revoking takes effect immediately.
    h.handle.set_fetch_policy(FetchPolicy::default()).unwrap();
    let (_, body) = get("/stage2.bin").await;
    assert_ne!(body, PAYLOAD);
    h.handle.shutdown().await;
}

/// An HTTPS origin whose certificate comes from a private CA (a [`SinkTls`] stands in for it).
/// Records the SNI it was asked for.
async fn tls_origin(routes: Routes) -> (SocketAddr, Arc<parking_lot::Mutex<Vec<String>>>) {
    use rsh_fakenet::{SinkTls, TlsConfig};
    use tokio::io::AsyncReadExt;
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let tls = Arc::new(SinkTls::new(TlsConfig::default(), env).unwrap());
    let listener = tokio::net::TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let snis = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = snis.clone();
    let routes = Arc::new(routes);
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let (tls, seen, routes) = (tls.clone(), seen.clone(), routes.clone());
            tokio::spawn(async move {
                let Ok(acc) = tls.accept(Box::new(s), LOCALHOST).await else {
                    return;
                };
                seen.lock()
                    .push(acc.summary.sni.clone().unwrap_or_default());
                let mut io = acc.io;
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match io.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let resp = routes.get(&path).cloned().unwrap_or_else(|| {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
                });
                let _ = io.write_all(&resp).await;
                let _ = io.shutdown().await;
            });
        }
    });
    (addr, snis)
}

#[tokio::test]
async fn https_fetch_verifies_the_origin_certificate_by_default() {
    let mut routes: Routes = HashMap::new();
    routes.insert(
        "/stage2.bin".into(),
        ok_response("application/x-elf", PAYLOAD),
    );
    let (addr, snis) = tls_origin(routes).await;
    let observer = Arc::new(MemoryObserver::default());
    let proxy_with = |policy: FetchPolicy, dialer: Arc<MapDialer>| {
        FetchProxy::new(
            policy,
            Arc::new(resolver()),
            dialer,
            Arc::new(MemoryArtifacts::default()),
            observer.clone(),
            Arc::new(SystemEnv::new()),
        )
        .unwrap()
        .with_upstream(&FetchUpstream::Direct)
        .unwrap()
    };

    // verify_tls defaults to true: a certificate from an unknown CA is refused.
    let dialer = MapDialer::to(addr);
    let strict = proxy_with(allow_policy(), dialer.clone());
    let outcome = strict
        .fetch(req("https://good.test/stage2.bin", "ses_1"), &ctx())
        .await;
    assert!(
        matches!(outcome, FetchOutcome::Refused(FetchRefusal::Tls { .. })),
        "{outcome:?}"
    );
    assert_eq!(dialer.dialed(), vec![public_dial(443)]);

    // With verification off (an explicit policy choice) the object is fetched over TLS,
    // with the URL's host name as SNI.
    let dialer = MapDialer::to(addr);
    let lax = proxy_with(
        FetchPolicy {
            verify_tls: false,
            ..allow_policy()
        },
        dialer.clone(),
    );
    let FetchOutcome::Fetched(obj) = lax
        .fetch(req("https://good.test/stage2.bin", "ses_1"), &ctx())
        .await
    else {
        panic!("not fetched")
    };
    assert_eq!(obj.body.as_ref(), PAYLOAD);
    assert_eq!(obj.final_url, "https://good.test/stage2.bin");
    assert_eq!(dialer.dialed(), vec![public_dial(443)]);
    assert!(snis.lock().iter().all(|s| s == "good.test"));
    assert!(!snis.lock().is_empty());
}
