//! The way out of payload fetches, and the node policy as the ceiling of every decoy policy.
//!
//! Everything is on the loopback interface: the `CONNECT` proxy is a local fake, the
//! "internet" behind it a local origin, and `MapDialer` records every address the fetch proxy
//! asked to connect to, so a test can tell that nothing else was ever dialled.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use rsh_base::{BoxFuture, Env, SystemEnv, Transport};
use rsh_fakenet::fetch::ForbiddenRange;
use rsh_fakenet::{
    ConnectProxy, EventContext, FakeNet, FakeNetDeps, FakeNetEvent, FetchOutcome, FetchPolicy,
    FetchProxy, FetchRefusal, FetchRequest, FetchUpstream, MemoryArtifacts, MemoryObserver,
    NamePattern, PortRange, Resolution, Resolver, Selector, StaticResolver,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const PUBLIC: &str = "93.184.215.14";
/// The configured proxy address; `MapDialer` connects it to the local fake.
const PROXY: &str = "10.9.9.9:3128";
const BODY: &[u8] = b"\x7fELF-second-stage";

/// Counts the names looked up.
struct CountingResolver {
    inner: StaticResolver,
    calls: AtomicUsize,
}

impl Resolver for CountingResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(host)
    }
}

fn resolver() -> Arc<CountingResolver> {
    let public: IpAddr = PUBLIC.parse().unwrap();
    Arc::new(CountingResolver {
        inner: StaticResolver::new()
            .with("good.test", &[public])
            .with("evil.test", &["10.1.2.3".parse().unwrap()]),
        calls: AtomicUsize::new(0),
    })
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

fn req(url: &str) -> FetchRequest {
    FetchRequest {
        url: url.into(),
        session: Some(tag("dcy_web", "ses_1")),
        client: "10.9.0.2:40000".parse().unwrap(),
    }
}

fn policy() -> FetchPolicy {
    FetchPolicy {
        enabled: true,
        decoys: Selector::All,
        sessions: Selector::All,
        rate_per_minute: 600,
        burst: 50,
        ..FetchPolicy::default()
    }
}

struct Rig {
    proxy: FetchProxy,
    dialer: Arc<MapDialer>,
    resolver: Arc<CountingResolver>,
    observer: Arc<MemoryObserver>,
}

/// A fetch proxy with `upstream`, whose every connection goes to `behind`.
fn rig(policy: FetchPolicy, upstream: &FetchUpstream, behind: SocketAddr) -> Rig {
    let dialer = MapDialer::to(behind);
    let resolver = resolver();
    let observer = Arc::new(MemoryObserver::default());
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let proxy = FetchProxy::new(
        policy,
        resolver.clone(),
        dialer.clone(),
        Arc::new(MemoryArtifacts::default()),
        observer.clone(),
        env,
    )
    .unwrap()
    .with_upstream(upstream)
    .unwrap();
    Rig {
        proxy,
        dialer,
        resolver,
        observer,
    }
}

impl Rig {
    async fn fetch(&self, url: &str) -> FetchOutcome {
        self.proxy.fetch(req(url), &ctx()).await
    }

    async fn refused(&self, url: &str) -> FetchRefusal {
        match self.fetch(url).await {
            FetchOutcome::Refused(why) => why,
            FetchOutcome::Fetched(o) => panic!("{url} was fetched: {o:?}"),
        }
    }

    async fn fetched(&self, url: &str) -> Vec<u8> {
        match self.fetch(url).await {
            FetchOutcome::Fetched(o) => o.body.to_vec(),
            FetchOutcome::Refused(why) => panic!("{url} was refused: {why}"),
        }
    }

    fn last_record(&self) -> rsh_fakenet::FetchRecord {
        self.observer
            .events()
            .into_iter()
            .rev()
            .find_map(|e| match e {
                FakeNetEvent::Fetch(r) => Some(r),
                _ => None,
            })
            .expect("a fetch record")
    }
}

fn proxied(resolve: Resolution) -> FetchUpstream {
    FetchUpstream::ConnectProxy(ConnectProxy {
        address: PROXY.parse().unwrap(),
        resolve,
        credentials_file: None,
        max_response_bytes: 4096,
    })
}

#[derive(Clone)]
enum Behave {
    /// Answers 200 and relays to the origin.
    Tunnel,
    /// Writes these bytes and closes.
    Reply(Vec<u8>),
    /// Reads the request and says nothing.
    Silent,
    /// Sends header lines for ever.
    Endless,
}

struct FakeProxy {
    addr: SocketAddr,
    /// The request heads received.
    heads: Arc<parking_lot::Mutex<Vec<String>>>,
}

async fn fake_proxy(behave: Behave, origin: SocketAddr) -> FakeProxy {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let behave = behave.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                seen.lock()
                    .push(String::from_utf8_lossy(&head).into_owned());
                match behave {
                    Behave::Tunnel => {
                        let Ok(mut up) = TcpStream::connect(origin).await else {
                            return;
                        };
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    }
                    Behave::Reply(bytes) => {
                        let _ = s.write_all(&bytes).await;
                        let _ = s.shutdown().await;
                    }
                    Behave::Silent => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Behave::Endless => {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n").await;
                        while s.write_all(b"X-Filler: aaaaaaaaaaaaaaaa\r\n").await.is_ok() {}
                    }
                }
            });
        }
    });
    FakeProxy { addr, heads }
}

async fn plain_origin() -> Origin {
    let mut routes: Routes = HashMap::new();
    routes.insert("/s".into(), ok_response("application/x-elf", BODY));
    routes.insert("/to-private".into(), redirect("http://10.1.2.3/x"));
    routes.insert(
        "/to-metadata".into(),
        redirect("http://metadata.google.internal/x"),
    );
    origin(routes).await
}

fn proxy_address() -> SocketAddr {
    PROXY.parse().unwrap()
}

#[tokio::test]
async fn without_a_way_out_nothing_is_looked_up_or_dialled() {
    let o = plain_origin().await;
    let r = rig(policy(), &FetchUpstream::Refuse, o.addr);
    assert_eq!(
        r.refused("http://good.test/s").await,
        FetchRefusal::NoEgress
    );
    assert_eq!(
        r.refused("http://93.184.215.14/s").await,
        FetchRefusal::NoEgress
    );
    assert!(r.dialer.dialed().is_empty());
    assert_eq!(r.resolver.calls.load(Ordering::SeqCst), 0);
    assert!(o.requests.lock().is_empty());
}

#[tokio::test]
async fn the_server_refuses_fetches_until_a_way_out_is_configured() {
    let o = plain_origin().await;
    let dialer = MapDialer::to(o.addr);
    let mut cfg = base_config();
    cfg.fetch = policy();
    assert_eq!(cfg.fetch_upstream, FetchUpstream::Refuse, "the default");
    let h = start(
        cfg,
        StaticResolver::new().with("good.test", &[PUBLIC.parse().unwrap()]),
        dialer.clone(),
    )
    .await;
    h.sessions.register(LOCALHOST, tag("dcy_web", "ses_1"));
    let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    s.write_all(b"GET /s HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).await.unwrap();
    assert!(!answer.windows(BODY.len()).any(|w| w == BODY));
    assert!(dialer.dialed().is_empty(), "{:?}", dialer.dialed());
    let events = wait_for(&h.observer, |ev| {
        ev.iter().any(|e| matches!(e, FakeNetEvent::Fetch(_)))
    })
    .await;
    let record = events
        .iter()
        .find_map(|e| match e {
            FakeNetEvent::Fetch(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert!(format!("{:?}", record.answer).contains("no egress path"));
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_local_resolution_asks_the_proxy_for_the_checked_address() {
    let o = plain_origin().await;
    let p = fake_proxy(Behave::Tunnel, o.addr).await;
    let r = rig(policy(), &proxied(Resolution::Local), p.addr);
    assert_eq!(r.fetched("http://good.test/s").await, BODY);
    assert_eq!(r.dialer.dialed(), vec![proxy_address()], "only the proxy");
    let head = p.heads.lock().last().unwrap().clone();
    assert!(
        head.starts_with("CONNECT 93.184.215.14:80 HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nHost: 93.184.215.14:80\r\n"), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "{head}"
    );
    // The origin still sees the name the twin asked for.
    assert!(o.requests.lock()[0].contains("host: good.test"));
    let hop = r.last_record().hops.pop().unwrap();
    assert_eq!(hop.via, Some(proxy_address()));
    assert_eq!(hop.connected, Some("93.184.215.14:80".parse().unwrap()));

    // The address rules apply before the proxy is bothered at all.
    let before = r.dialer.dialed().len();
    assert!(matches!(
        r.refused("http://evil.test/s").await,
        FetchRefusal::ForbiddenAddress {
            range: ForbiddenRange::Private,
            ..
        }
    ));
    assert_eq!(r.dialer.dialed().len(), before);
}

#[tokio::test]
async fn a_proxy_resolution_performs_no_lookup_and_keeps_the_rules_it_can() {
    let o = plain_origin().await;
    let p = fake_proxy(Behave::Tunnel, o.addr).await;
    let mut narrow = policy();
    narrow.deny_hosts = vec![NamePattern::parse("bad.test")];
    narrow.max_fetches_per_session = 100;
    let r = rig(narrow, &proxied(Resolution::Proxy), p.addr);
    assert_eq!(r.fetched("http://good.test/s").await, BODY);
    assert_eq!(r.resolver.calls.load(Ordering::SeqCst), 0);
    let head = p.heads.lock().last().unwrap().clone();
    assert!(
        head.starts_with("CONNECT good.test:80 HTTP/1.1\r\n"),
        "{head}"
    );
    let hop = r.last_record().hops.pop().unwrap();
    assert_eq!(hop.connected, None, "the farm does not know the address");
    assert!(hop.resolved.is_empty());

    // Address literals in any spelling, forbidden names and policy names never reach the
    // proxy, on the first hop or after a redirect.
    for url in [
        "http://10.1.2.3/x",
        "http://127.1/x",
        "http://0x7f.0.0.1/x",
        "http://2130706433/x",
        "http://[::ffff:127.0.0.1]/x",
        "http://169.254.169.254/latest/",
        "http://localhost/x",
        "http://metadata.google.internal/x",
        "http://printer.local/x",
        "http://bad.test/x",
        "http://exa%0d%0ample.test/x",
    ] {
        let before = p.heads.lock().len();
        let why = r.refused(url).await;
        assert_eq!(p.heads.lock().len(), before, "{url}: {why}");
    }
    for url in [
        "http://good.test/to-private",
        "http://good.test/to-metadata",
    ] {
        let before = p.heads.lock().len();
        let why = r.refused(url).await;
        assert_eq!(p.heads.lock().len(), before + 1, "{url}: {why}");
    }
    assert!(r.dialer.dialed().iter().all(|a| *a == proxy_address()));
    assert_eq!(r.resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_hostile_or_broken_proxy_is_refused() {
    let o = plain_origin().await;
    let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(5000));
    let injected = [
        b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil",
    ]
    .concat();
    let cases: Vec<(&str, Behave, &str)> = vec![
        (
            "forbidden",
            Behave::Reply(b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec()),
            "403",
        ),
        (
            "auth required",
            Behave::Reply(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_vec()),
            "407",
        ),
        (
            "switching",
            Behave::Reply(b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec()),
            "101",
        ),
        (
            "not http",
            Behave::Reply(b"SSH-2.0-x\r\n\r\n".to_vec()),
            "not HTTP",
        ),
        ("closes", Behave::Reply(Vec::new()), "closed"),
        (
            "cut short",
            Behave::Reply(b"HTTP/1.1 200 OK\r\n".to_vec()),
            "closed",
        ),
        ("huge head", Behave::Reply(long.into_bytes()), "too large"),
        ("endless head", Behave::Endless, "too large"),
        (
            "injected data",
            Behave::Reply(injected),
            "before the tunnel",
        ),
        ("silent", Behave::Silent, "proxy timeout"),
    ];
    for (name, behave, expect) in cases {
        let p = fake_proxy(behave, o.addr).await;
        let mut quick = policy();
        quick.connect_timeout_ms = 500;
        let r = rig(quick, &proxied(Resolution::Local), p.addr);
        match r.refused("http://good.test/s").await {
            FetchRefusal::Connect { detail } => {
                assert!(detail.contains(expect), "{name}: {detail}")
            }
            other => panic!("{name}: {other}"),
        }
        assert_eq!(r.dialer.dialed(), vec![proxy_address()], "{name}");
    }
    assert!(o.requests.lock().is_empty());
}

#[tokio::test]
async fn credentials_come_from_a_file_and_stay_out_of_logs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy-auth");
    std::fs::write(&path, "farm:s3cret\n").unwrap();
    let upstream = |path: &std::path::Path| {
        FetchUpstream::ConnectProxy(ConnectProxy {
            address: PROXY.parse().unwrap(),
            resolve: Resolution::Local,
            credentials_file: Some(path.to_owned()),
            max_response_bytes: 4096,
        })
    };
    let o = plain_origin().await;
    let p = fake_proxy(Behave::Tunnel, o.addr).await;
    let r = rig(policy(), &upstream(&path), p.addr);
    assert_eq!(r.fetched("http://good.test/s").await, BODY);
    let head = p.heads.lock().last().unwrap().clone();
    assert!(
        head.contains("\r\nProxy-Authorization: Basic ZmFybTpzM2NyZXQ=\r\n"),
        "{head}"
    );
    // Neither the origin nor a debug print sees them.
    assert!(!o.requests.lock()[0].contains("ZmFybTpzM2NyZXQ"));
    let printed = format!("{:?}", upstream(&path));
    assert!(!printed.contains("s3cret"), "{printed}");

    // A file that is missing or not `user:password` stops the start; there is no fallback to
    // an unauthenticated proxy, let alone to a direct connection.
    let start_fails = |upstream: FetchUpstream| {
        let mut cfg = base_config();
        cfg.fetch_upstream = upstream;
        async move {
            FakeNet::start(cfg, FakeNetDeps::default(), Arc::new(SystemEnv::new()))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    };
    let missing = start_fails(upstream(&dir.path().join("nope"))).await;
    assert!(missing.unwrap_err().contains("credentials_file"));
    for bad in [
        "",
        "nocolon",
        ":pw",
        "a:b\nc:d\n",
        "a:b\rX: y",
        &"x".repeat(9000),
    ] {
        std::fs::write(&path, bad).unwrap();
        let err = start_fails(upstream(&path)).await;
        assert!(err.unwrap_err().contains("credentials_file"), "{bad:?}");
    }
}

#[test]
fn upstream_settings_are_checked_and_have_no_accidental_default() {
    let parse = |yaml: &str| serde_yaml_ng::from_str::<FetchUpstream>(yaml);
    assert_eq!(parse("mode: refuse").unwrap(), FetchUpstream::Refuse);
    assert_eq!(parse("mode: direct").unwrap(), FetchUpstream::Direct);
    let ok = parse("mode: connect_proxy\naddress: 10.0.0.5:3128\nresolve: proxy\n").unwrap();
    ok.validate().unwrap();
    // Who resolves decides who checks the addresses: it must be said.
    assert!(parse("mode: connect_proxy\naddress: 10.0.0.5:3128\n").is_err());
    assert!(parse("mode: connect_proxy\nresolve: local\n").is_err());
    assert!(parse("mode: connect_proxy\naddress: proxy.test:3128\nresolve: local\n").is_err());
    assert!(
        parse("mode: connect_proxy\naddress: 10.0.0.5:3128\nresolve: local\npassword: x\n")
            .is_err()
    );
    for bad in ["address: 10.0.0.5:0", "address: 0.0.0.0:3128"] {
        let u = parse(&format!("mode: connect_proxy\nresolve: local\n{bad}\n")).unwrap();
        assert!(u.validate().is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------------------- policy ceiling

#[tokio::test]
async fn the_node_policy_bounds_every_decoy_policy() {
    let o = plain_origin().await;
    let r = rig(FetchPolicy::default(), &FetchUpstream::Direct, o.addr);
    r.proxy.set_decoy_policy("dcy_web", policy()).unwrap();
    // The node's master switch is off: an enabled decoy policy does not open the way.
    assert_eq!(
        r.refused("http://good.test/s").await,
        FetchRefusal::Disabled
    );
    assert!(r.dialer.dialed().is_empty());
    assert!(!r.proxy.is_enabled());

    r.proxy.set_policy(policy()).unwrap();
    assert_eq!(r.fetched("http://good.test/s").await, BODY);

    // What the node denies, no decoy policy allows.
    type Narrow = fn(&mut FetchPolicy);
    let cases: [(&str, Narrow); 5] = [
        ("deny_cidrs", |p| {
            p.deny_cidrs = vec!["93.184.0.0/16".parse().unwrap()]
        }),
        ("deny_hosts", |p| {
            p.deny_hosts = vec![NamePattern::parse("good.test")]
        }),
        ("ports", |p| p.ports = vec![PortRange::single(8080)]),
        ("decoys", |p| p.decoys = Selector::None),
        ("sessions", |p| {
            p.sessions = Selector::Only(vec!["other".into()])
        }),
    ];
    for (name, narrow) in cases {
        let mut node = policy();
        narrow(&mut node);
        r.proxy.set_policy(node).unwrap();
        let dialled = r.dialer.dialed().len();
        let why = r.refused("http://good.test/s").await;
        assert_eq!(r.dialer.dialed().len(), dialled, "{name}: {why}");
    }

    // Sizes, redirects, schemes and timeouts too: the decoy policy says more everywhere.
    // (A fresh proxy: the rate bucket of the one above was filled for a narrower policy.)
    let r = rig(policy(), &FetchUpstream::Direct, o.addr);
    let mut generous = policy();
    generous.max_bytes = 1 << 20;
    generous.max_redirects = 10;
    generous.max_fetches_per_session = 1_000;
    r.proxy.set_decoy_policy("dcy_web", generous).unwrap();
    let mut node = policy();
    node.max_fetches_per_session = 1_000;
    r.proxy.set_policy(node.clone()).unwrap();
    assert_eq!(r.fetched("http://good.test/s").await, BODY);
    let mut small = node.clone();
    small.max_bytes = 1;
    r.proxy.set_policy(small).unwrap();
    assert_eq!(
        r.refused("http://good.test/s").await,
        FetchRefusal::TooLarge { limit: 1 }
    );
    let mut direct_only = node.clone();
    direct_only.max_redirects = 0;
    r.proxy.set_policy(direct_only).unwrap();
    assert_eq!(
        r.refused("http://good.test/to-private").await,
        FetchRefusal::TooManyRedirects
    );
    let mut https_only = node;
    https_only.schemes = vec!["https".into()];
    r.proxy.set_policy(https_only).unwrap();
    assert_eq!(
        r.refused("http://good.test/s").await,
        FetchRefusal::SchemeNotAllowed {
            scheme: "http".into()
        }
    );
}

#[test]
fn a_bounded_policy_never_exceeds_the_node_in_any_limit() {
    let mut node = policy();
    node.max_bytes = 10;
    node.max_header_bytes = 2_048;
    node.max_redirects = 1;
    node.timeout_ms = 100;
    node.connect_timeout_ms = 50;
    node.rate_per_minute = 1;
    node.burst = 1;
    node.max_fetches_per_session = 1;
    node.max_bytes_per_session = 20;
    node.max_tracked_sessions = 3;
    node.schemes = vec!["https".into()];
    let held = policy().bounded_by(&node);
    assert_eq!(
        (held.max_bytes, held.max_header_bytes, held.max_redirects),
        (10, 2_048, 1)
    );
    assert_eq!((held.timeout_ms, held.connect_timeout_ms), (100, 50));
    assert_eq!((held.rate_per_minute, held.burst), (1, 1));
    assert_eq!(
        (held.max_fetches_per_session, held.max_bytes_per_session),
        (1, 20)
    );
    assert_eq!(held.max_tracked_sessions, 3);
    assert_eq!(held.schemes, vec!["https".to_owned()]);
}

#[test]
fn a_bounded_policy_keeps_the_node_egress_addresses_when_it_has_none() {
    let mut node = policy();
    node.egress.bind_v4 = Some("192.0.2.7".parse().unwrap());
    node.allow_query = false;
    node.verify_tls = true;
    let mut decoy = policy();
    decoy.allow_query = true;
    decoy.verify_tls = false;
    let held = decoy.bounded_by(&node);
    assert_eq!(held.egress.bind_v4, node.egress.bind_v4);
    assert!(!held.allow_query);
    assert!(held.verify_tls);
}

// ------------------------------------------------------------------------- concurrent fetches

/// An origin that holds every answer until `release` is notified.
async fn gated_origin(release: Arc<Notify>, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let release = release.clone();
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                release.notified().await;
                let _ = s.write_all(&ok_response("text/plain", &[b'z'; 80])).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..500 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn an_object_fetched_under_a_replaced_policy_is_not_cached() {
    let release = Arc::new(Notify::new());
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = gated_origin(release.clone(), hits.clone()).await;
    let r = Arc::new(rig(policy(), &FetchUpstream::Direct, addr));
    for change in ["node", "decoy", "all"] {
        let url = format!("http://good.test/{change}");
        let running = tokio::spawn({
            let (r, url) = (r.clone(), url.clone());
            async move { r.fetched(&url).await }
        });
        let seen = hits.load(Ordering::SeqCst);
        until("the origin", || hits.load(Ordering::SeqCst) > seen).await;
        match change {
            "node" => r.proxy.set_policy(policy()).unwrap(),
            "decoy" => r.proxy.set_decoy_policy("dcy_web", policy()).unwrap(),
            _ => r
                .proxy
                .set_decoy_policies(BTreeMap::from([("dcy_web".into(), policy())]))
                .unwrap(),
        }
        release.notify_one();
        running.await.unwrap();
        // The next fetch goes to the origin again.
        let again = tokio::spawn({
            let (r, url) = (r.clone(), url.clone());
            async move { r.fetched(&url).await }
        });
        until("a second request", || {
            hits.load(Ordering::SeqCst) > seen + 1
        })
        .await;
        release.notify_one();
        again.await.unwrap();
        assert!(!r.last_record().cached, "{change}");
    }
}

#[tokio::test]
async fn fetches_side_by_side_cannot_spend_the_same_bytes() {
    let release = Arc::new(Notify::new());
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = gated_origin(release.clone(), hits.clone()).await;
    let mut tight = policy();
    tight.max_bytes = 100;
    tight.max_bytes_per_session = 100;
    let r = Arc::new(rig(tight, &FetchUpstream::Direct, addr));
    let first = tokio::spawn({
        let r = r.clone();
        async move { r.fetched("http://good.test/1").await }
    });
    until("the origin", || hits.load(Ordering::SeqCst) == 1).await;
    // The whole budget is held by the fetch in flight.
    assert_eq!(
        r.refused("http://good.test/2").await,
        FetchRefusal::SessionQuotaExceeded
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    release.notify_one();
    assert_eq!(first.await.unwrap().len(), 80);
    // 80 of 100 are spent; the unused 20 came back, and the next object does not fit them.
    let second = tokio::spawn({
        let r = r.clone();
        async move { r.refused("http://good.test/3").await }
    });
    until("the origin", || hits.load(Ordering::SeqCst) == 2).await;
    release.notify_one();
    assert!(matches!(
        second.await.unwrap(),
        FetchRefusal::TooLarge { limit: 20 }
    ));
    // A cached object that no longer fits is not served either.
    assert_eq!(
        r.refused("http://good.test/1").await,
        FetchRefusal::SessionQuotaExceeded
    );
}

#[tokio::test]
async fn a_failed_fetch_gives_its_bytes_back() {
    let o = plain_origin().await;
    let mut tight = policy();
    tight.max_bytes = 100;
    tight.max_bytes_per_session = 100;
    let r = rig(tight, &FetchUpstream::Direct, o.addr);
    *r.dialer.origin.lock() = None;
    assert!(matches!(
        r.refused("http://good.test/s").await,
        FetchRefusal::Connect { .. }
    ));
    *r.dialer.origin.lock() = Some(o.addr);
    assert_eq!(r.fetched("http://good.test/s").await, BODY);
}

// ------------------------------------------------------- one address, written several ways

#[tokio::test]
async fn a_denied_network_is_denied_in_every_spelling() {
    let o = plain_origin().await;
    let mut node = policy();
    node.deny_cidrs = vec!["93.184.0.0/16".parse().unwrap()];
    for upstream in [
        FetchUpstream::Direct,
        proxied(Resolution::Local),
        proxied(Resolution::Proxy),
    ] {
        let proxy = fake_proxy(Behave::Tunnel, o.addr).await;
        let behind = match upstream {
            FetchUpstream::Direct => o.addr,
            _ => proxy.addr,
        };
        for url in [
            "http://93.184.215.14/s",
            "http://[::ffff:93.184.215.14]/s",
            "http://[::ffff:5db8:d70e]/s",
            "http://[64:ff9b::93.184.215.14]/s",
        ] {
            let r = rig(node.clone(), &upstream, behind);
            assert!(
                matches!(r.refused(url).await, FetchRefusal::AddressDenied { .. }),
                "{upstream:?} {url}"
            );
            assert!(r.dialer.dialed().is_empty(), "{upstream:?} {url}");
        }
        // Spellings the hard rules refuse on their own, whatever the policy says.
        for url in [
            "http://[2002:5db8:d70e::1]/s",
            "http://[::93.184.215.14]/s",
            "http://[2001:0:5db8:d70e::1]/s",
        ] {
            let r = rig(node.clone(), &upstream, behind);
            assert!(
                matches!(r.refused(url).await, FetchRefusal::ForbiddenAddress { .. }),
                "{upstream:?} {url}"
            );
            assert!(r.dialer.dialed().is_empty(), "{upstream:?} {url}");
        }
        assert!(
            proxy.heads.lock().is_empty(),
            "nothing was asked of the proxy"
        );
    }
}

#[tokio::test]
async fn a_mapped_address_is_dialled_as_the_ipv4_address_it_is() {
    let o = plain_origin().await;
    let r = rig(policy(), &FetchUpstream::Direct, o.addr);
    assert_eq!(r.fetched("http://[::ffff:93.184.215.14]/s").await, BODY);
    assert_eq!(
        r.dialer.dialed(),
        vec![SocketAddr::new(PUBLIC.parse().unwrap(), 80)]
    );
    // And named to a proxy as such.
    let proxy = fake_proxy(Behave::Tunnel, o.addr).await;
    let r = rig(policy(), &proxied(Resolution::Local), proxy.addr);
    assert_eq!(r.fetched("http://[::ffff:93.184.215.14]/s").await, BODY);
    assert!(
        proxy.heads.lock()[0].starts_with("CONNECT 93.184.215.14:80 HTTP/1.1\r\n"),
        "{:?}",
        proxy.heads.lock()
    );
}

// ---------------------------------------------------------- a policy change under a fetch

/// What an origin under the test's control has seen.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    /// Connections the fetch proxy closed before the origin was done.
    abandoned: AtomicUsize,
}

/// An origin that answers each request with `head` once `gate` is notified (at once when
/// there is none), then keeps the connection until the other side closes it or `finish` is
/// notified, when it sends `rest`.
async fn held_origin(
    gate: Option<Arc<Notify>>,
    head: Vec<u8>,
    finish: Arc<Notify>,
    rest: Vec<u8>,
) -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let (gate, head, finish, rest) =
                (gate.clone(), head.clone(), finish.clone(), rest.clone());
            let seen = counted.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match s.read(&mut byte).await {
                        Ok(1) => request.push(byte[0]),
                        _ => return,
                    }
                }
                seen.requests.fetch_add(1, Ordering::SeqCst);
                if let Some(gate) = gate {
                    gate.notified().await;
                }
                let _ = s.write_all(&head).await;
                tokio::select! {
                    () = finish.notified() => {
                        let _ = s.write_all(&rest).await;
                        let _ = s.shutdown().await;
                    }
                    _ = s.read(&mut byte) => {
                        seen.abandoned.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// The first half of a ten-byte answer.
fn half() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello".to_vec()
}

#[tokio::test]
async fn switching_the_policy_off_stops_a_fetch_at_its_next_hop() {
    let gate = Arc::new(Notify::new());
    let (addr, seen) = held_origin(
        Some(gate.clone()),
        redirect("http://good.test/next"),
        Arc::new(Notify::new()),
        Vec::new(),
    )
    .await;
    let r = Arc::new(rig(policy(), &FetchUpstream::Direct, addr));
    let running = tokio::spawn({
        let r = r.clone();
        async move { r.refused("http://good.test/s").await }
    });
    until("the first hop", || {
        seen.requests.load(Ordering::SeqCst) == 1
    })
    .await;
    r.proxy.set_policy(FetchPolicy::default()).unwrap();
    gate.notify_one();
    assert_eq!(running.await.unwrap(), FetchRefusal::Disabled);
    assert_eq!(
        r.dialer.dialed().len(),
        1,
        "a connection after the switch-off"
    );
}

#[tokio::test]
async fn a_narrowing_applies_from_the_next_hop() {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let (counted, held) = (requests.clone(), gate.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && s.read(&mut byte).await.unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let answer = if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                held.notified().await;
                redirect("http://good.test/next")
            } else {
                ok_response("text/plain", b"second")
            };
            let _ = s.write_all(&answer).await;
            let _ = s.shutdown().await;
        }
    });
    let r = Arc::new(rig(policy(), &FetchUpstream::Direct, addr));
    let running = tokio::spawn({
        let r = r.clone();
        async move { r.refused("http://good.test/s").await }
    });
    until("the first hop", || requests.load(Ordering::SeqCst) == 1).await;
    // The hop under way is still allowed; what follows is held to the new size.
    let mut small = policy();
    small.max_bytes = 3;
    r.proxy.set_policy(small).unwrap();
    gate.notify_one();
    assert_eq!(running.await.unwrap(), FetchRefusal::TooLarge { limit: 3 });
    assert_eq!(r.last_record().hops.len(), 2);
}

/// A resolver that answers once it is let through.
#[derive(Default)]
struct HeldResolver {
    asked: AtomicUsize,
    go: Notify,
}

impl Resolver for HeldResolver {
    fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.go.notified().await;
            Ok(vec![PUBLIC.parse().unwrap()])
        })
    }
}

#[tokio::test]
async fn an_address_denied_while_its_name_is_looked_up_is_not_dialled() {
    let o = plain_origin().await;
    let held = Arc::new(HeldResolver::default());
    let dialer = MapDialer::to(o.addr);
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let proxy = Arc::new(
        FetchProxy::new(
            policy(),
            held.clone(),
            dialer.clone(),
            Arc::new(MemoryArtifacts::default()),
            Arc::new(MemoryObserver::default()),
            env,
        )
        .unwrap()
        .with_upstream(&FetchUpstream::Direct)
        .unwrap(),
    );
    let running = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.fetch(req("http://good.test/s"), &ctx()).await }
    });
    until("the lookup", || held.asked.load(Ordering::SeqCst) == 1).await;
    let mut denying = policy();
    denying.deny_cidrs = vec!["93.184.0.0/16".parse().unwrap()];
    proxy.set_policy(denying).unwrap();
    held.go.notify_one();
    assert!(matches!(
        running.await.unwrap(),
        FetchOutcome::Refused(FetchRefusal::AddressDenied { .. })
    ));
    assert!(dialer.dialed().is_empty());
}

#[tokio::test]
async fn a_policy_change_cancels_the_body_under_way() {
    type Change = fn(&FetchProxy);
    type Expected = fn(&FetchRefusal) -> bool;
    let cases: [(&str, Change, Expected); 6] = [
        (
            "switched off",
            |p| p.set_policy(FetchPolicy::default()).unwrap(),
            |why| *why == FetchRefusal::Disabled,
        ),
        (
            "host denied",
            |p| {
                let mut n = policy();
                n.deny_hosts = vec![NamePattern::parse("good.test")];
                p.set_policy(n).unwrap();
            },
            |why| matches!(why, FetchRefusal::HostDenied { .. }),
        ),
        (
            "address denied",
            |p| {
                let mut n = policy();
                n.deny_cidrs = vec!["93.184.0.0/16".parse().unwrap()];
                p.set_policy(n).unwrap();
            },
            |why| matches!(why, FetchRefusal::AddressDenied { .. }),
        ),
        (
            "decoy switched off",
            |p| {
                let mut d = policy();
                d.enabled = false;
                p.set_decoy_policy("dcy_web", d).unwrap();
            },
            |why| *why == FetchRefusal::Disabled,
        ),
        (
            "decoy no longer selected",
            |p| {
                let mut d = policy();
                d.sessions = Selector::None;
                p.set_decoy_policies(BTreeMap::from([("dcy_web".into(), d)]))
                    .unwrap();
            },
            |why| matches!(why, FetchRefusal::SessionNotAllowed { .. }),
        ),
        (
            "back to a narrower fallback",
            |p| {
                let mut n = policy();
                n.ports = vec![PortRange::single(443)];
                p.set_policy(n).unwrap();
                p.remove_decoy_policy("dcy_web");
            },
            |why| matches!(why, FetchRefusal::PortNotAllowed { .. }),
        ),
    ];
    for (name, change, expected) in cases {
        let (addr, seen) = held_origin(None, half(), Arc::new(Notify::new()), Vec::new()).await;
        let r = Arc::new(rig(policy(), &FetchUpstream::Direct, addr));
        let running = tokio::spawn({
            let r = r.clone();
            async move { r.refused("http://good.test/s").await }
        });
        until("the request", || seen.requests.load(Ordering::SeqCst) == 1).await;
        change(&r.proxy);
        let why = tokio::time::timeout(Duration::from_secs(5), running)
            .await
            .unwrap_or_else(|_| panic!("{name}: the transfer went on"))
            .unwrap();
        assert!(expected(&why), "{name}: {why}");
        until("the connection to close", || {
            seen.abandoned.load(Ordering::SeqCst) == 1
        })
        .await;
        let record = r.last_record();
        assert!(record.hops[0].error.is_some(), "{name}: {record:?}");
    }
}

#[tokio::test]
async fn a_change_that_still_allows_the_fetch_lets_it_finish() {
    let finish = Arc::new(Notify::new());
    let (addr, seen) = held_origin(None, half(), finish.clone(), b"world".to_vec()).await;
    let r = Arc::new(rig(policy(), &FetchUpstream::Direct, addr));
    let running = tokio::spawn({
        let r = r.clone();
        async move { r.fetched("http://good.test/s").await }
    });
    until("the request", || seen.requests.load(Ordering::SeqCst) == 1).await;
    // As the farm does when another session starts.
    r.proxy.set_policy(policy()).unwrap();
    r.proxy.set_decoy_policy("dcy_web", policy()).unwrap();
    r.proxy.set_decoy_policy("dcy_other", policy()).unwrap();
    finish.notify_one();
    assert_eq!(running.await.unwrap(), b"helloworld");
    assert_eq!(seen.abandoned.load(Ordering::SeqCst), 0);
}

// ------------------------------------------------------------- the record of every request

#[tokio::test]
async fn a_fetch_given_up_half_way_still_leaves_its_record() {
    let (addr, seen) = held_origin(None, half(), Arc::new(Notify::new()), Vec::new()).await;
    let r = rig(policy(), &FetchUpstream::Direct, addr);
    // Dropped, as a connection that is cut drops it.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), r.fetch("http://good.test/s"))
            .await
            .is_err()
    );
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
    let record = r.last_record();
    assert_eq!(record.requested_url, "http://good.test/s");
    assert!(
        matches!(&record.answer, rsh_fakenet::Answer::Refused { reason } if reason.contains("abandoned")),
        "{record:?}"
    );
    assert_eq!(record.hops.len(), 1);
    assert_eq!(record.hops[0].status, Some(200));
    assert!(record.hops[0].connected.is_some());
    assert!(record.elapsed_ms >= 400);
}

#[tokio::test]
async fn the_connection_limit_cuts_a_fetch_but_not_its_record() {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = gated_origin(Arc::new(Notify::new()), hits.clone()).await;
    let mut cfg = base_config();
    cfg.fetch = policy();
    cfg.fetch_upstream = FetchUpstream::Direct;
    cfg.limits.max_connection_ms = 800;
    let h = start(
        cfg,
        StaticResolver::new().with("good.test", &[PUBLIC.parse().unwrap()]),
        MapDialer::to(addr),
    )
    .await;
    h.sessions.register(LOCALHOST, tag("dcy_web", "ses_1"));
    let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    s.write_all(b"GET /s HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer).await;
    wait_for(&h.observer, |events| {
        events.iter().any(|e| matches!(e, FakeNetEvent::Fetch(_)))
    })
    .await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    h.handle.shutdown().await;
}

/// A sink that takes the artifact only once it is let through.
#[derive(Default)]
struct SlowSink {
    asked: AtomicUsize,
    go: Notify,
    stored: MemoryArtifacts,
}

impl rsh_fakenet::ArtifactSink for SlowSink {
    fn store(
        &self,
        artifact: rsh_fakenet::Artifact,
    ) -> BoxFuture<'_, Result<(), rsh_fakenet::ArtifactError>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.go.notified().await;
            self.stored.store(artifact).await
        })
    }
}

#[tokio::test]
async fn a_payload_that_arrived_is_kept_when_the_fetch_is_dropped_while_storing_it() {
    let o = plain_origin().await;
    let sink = Arc::new(SlowSink::default());
    let observer = Arc::new(MemoryObserver::default());
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let proxy = FetchProxy::new(
        policy(),
        resolver(),
        MapDialer::to(o.addr),
        sink.clone(),
        observer.clone(),
        env,
    )
    .unwrap()
    .with_upstream(&FetchUpstream::Direct)
    .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(500),
            proxy.fetch(req("http://good.test/s"), &ctx())
        )
        .await
        .is_err()
    );
    assert_eq!(sink.asked.load(Ordering::SeqCst), 1);
    let answer = observer.events().into_iter().find_map(|e| match e {
        FakeNetEvent::Fetch(r) => Some(r.answer),
        _ => None,
    });
    assert!(
        matches!(answer, Some(rsh_fakenet::Answer::Fetched { size, .. }) if size == BODY.len() as u64),
        "{answer:?}"
    );
    sink.go.notify_one();
    until("the artifact", || !sink.stored.is_empty()).await;
}
