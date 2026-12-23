//! Gateway listeners (PROXY protocol), DNS over TLS and over HTTPS, HTTP/2, line profiles,
//! the fetch cache and per-decoy policies as a client of the running service sees them.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_fakenet::datagram;
use rsh_fakenet::proxy::encode_v2;
use rsh_fakenet::{
    Answer, FakeNet, FakeNetConfig, FakeNetDeps, FakeNetEvent, FetchPolicy, FetchRefusal,
    FetchUpstream, GatewayListen, LineProfile, Selector, StaticResolver,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const PUBLIC: &str = "93.184.215.14";
const TWIN: &str = "twn0123456789abcdef";

fn gateway(trusted: &str) -> GatewayListen {
    GatewayListen {
        datagrams: false,
        address: SocketAddr::new(LOCALHOST, 0),
        trusted_peers: vec![trusted.parse().unwrap()],
        header_timeout_ms: 300,
        max_header_bytes: 256,
    }
}

fn http_requests(events: &[FakeNetEvent]) -> Vec<(&rsh_fakenet::EventContext, String, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            FakeNetEvent::HttpRequest { ctx, request } => Some((
                ctx,
                request.host.clone().unwrap_or_default(),
                request.target.clone(),
            )),
            _ => None,
        })
        .collect()
}

fn anomalies(events: &[FakeNetEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            FakeNetEvent::Anomaly { detail, .. } => Some(detail.clone()),
            _ => None,
        })
        .collect()
}

/// Everything the peer sends until it closes.
async fn read_all(s: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("the connection was not closed");
    out
}

fn header(tlvs: &[(u8, &[u8])]) -> Vec<u8> {
    encode_v2(
        "10.77.0.10:41000".parse().unwrap(),
        "203.0.113.50:80".parse().unwrap(),
        tlvs,
    )
    .unwrap()
}

const GET: &[u8] = b"GET /x HTTP/1.1\r\nHost: c2.example\r\nConnection: close\r\n\r\n";

// ---------------------------------------------------------------------------------- gateway

#[tokio::test]
async fn a_trusted_gateway_names_the_twin_and_its_original_destination() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![gateway("127.0.0.1/32")];
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    h.sessions.register_gateway(TWIN, tag("dcy_web", "ses_1"));
    let addr = h.handle.bound().gateway[0];
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&header(&[(0x05, TWIN.as_bytes())]))
        .await
        .unwrap();
    s.write_all(GET).await.unwrap();
    assert!(read_all(&mut s).await.starts_with(b"HTTP/1.1 200"));
    let events = wait_for(&h.observer, |ev| !http_requests(ev).is_empty()).await;
    let (ctx, host, _) = http_requests(&events).remove(0);
    assert_eq!(host, "c2.example");
    assert_eq!(ctx.client, "10.77.0.10:41000".parse().unwrap());
    assert_eq!(ctx.destination, "203.0.113.50:80".parse().unwrap());
    assert_eq!(ctx.gateway.as_deref(), Some(TWIN));
    assert_eq!(ctx.session.as_ref().unwrap().session_id, "ses_1");

    // A gateway nobody registered is not attributed by its (reused) twin address.
    h.sessions
        .register("10.77.0.10".parse().unwrap(), tag("dcy_web", "other"));
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&header(&[(0x05, b"twnffffffffffffffff")]))
        .await
        .unwrap();
    s.write_all(GET).await.unwrap();
    read_all(&mut s).await;
    let events = wait_for(&h.observer, |ev| http_requests(ev).len() == 2).await;
    assert_eq!(http_requests(&events)[1].0.session, None);
    h.handle.shutdown().await;
}

#[tokio::test]
async fn an_untrusted_peer_cannot_speak_for_a_twin() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![gateway("10.0.0.0/8")];
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    h.sessions.register_gateway(TWIN, tag("dcy_web", "ses_1"));
    let mut s = TcpStream::connect(h.handle.bound().gateway[0])
        .await
        .unwrap();
    let _ = s.write_all(&header(&[(0x05, TWIN.as_bytes())])).await;
    let _ = s.write_all(GET).await;
    assert!(read_all(&mut s).await.is_empty());
    let events = wait_for(&h.observer, |ev| !anomalies(ev).is_empty()).await;
    assert!(anomalies(&events)[0].contains("untrusted"));
    assert!(http_requests(&events).is_empty());
    assert!(events.iter().all(|e| match e {
        FakeNetEvent::Verdict(v) => v.ctx.session.is_none(),
        _ => true,
    }));
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_gateway_connection_without_a_good_header_is_served_nothing() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![gateway("127.0.0.1/32")];
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let addr = h.handle.bound().gateway[0];
    let udp = {
        // A version 2 header for a datagram (family and transport byte 0x12).
        let mut b = header(&[]);
        b[13] = 0x12;
        b
    };
    let oversized = header(&[(0x04, &[0u8; 400])]);
    let cases: [(&str, Vec<u8>); 5] = [
        ("no header", GET.to_vec()),
        ("cut short", header(&[])[..20].to_vec()),
        ("too large", oversized),
        ("datagram", udp),
        ("garbage", vec![0xff; 64]),
    ];
    for (name, bytes) in cases {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let _ = s.write_all(&bytes).await;
        let _ = s.write_all(GET).await;
        let answer = read_all(&mut s).await;
        assert!(answer.is_empty(), "{name}: {answer:?}");
    }
    // The gateway's own health check (LOCAL) is closed without an answer or an event.
    let before = h.observer.events().len();
    let mut local = rsh_fakenet::proxy::V2_SIGNATURE.to_vec();
    local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&local).await.unwrap();
    assert!(read_all(&mut s).await.is_empty());
    let events = h.observer.events();
    assert!(http_requests(&events).is_empty());
    assert_eq!(events.len(), before);
    h.handle.shutdown().await;
}

#[tokio::test]
async fn gateway_connections_count_against_the_connection_limit() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![gateway("127.0.0.1/32")];
    cfg.limits.max_connections = 1;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let addr = h.handle.bound().gateway[0];
    let mut held = TcpStream::connect(addr).await.unwrap();
    held.write_all(&header(&[])).await.unwrap();
    held.write_all(b"GET ").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(&header(&[])).await;
    let _ = s.write_all(GET).await;
    assert!(read_all(&mut s).await.is_empty());
    drop(held);
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_gateway_listener_without_trusted_peers_does_not_start() {
    let mut cfg = base_config();
    let mut g = gateway("127.0.0.1/32");
    g.trusted_peers.clear();
    cfg.listen.gateway = vec![g];
    let started = FakeNet::start(
        cfg,
        FakeNetDeps::default(),
        Arc::new(rsh_base::SystemEnv::new()),
    )
    .await;
    let Err(error) = started else {
        panic!("started without trusted peers");
    };
    assert!(error.to_string().contains("trusted_peers"));
}

// -------------------------------------------------------------------------------- DNS, DoH

/// A DNS query for the A record of `name`.
fn query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn answers_with_sink(response: &[u8]) -> bool {
    response.len() > 12
        && response[..2] == [0x12, 0x34]
        && response.windows(4).any(|w| w == [10, 66, 0, 1])
}

#[allow(deprecated)]
fn tls_client(ca_pem: &str, alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

async fn tls_connect(
    h: &Harness,
    name: &str,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let ca = h.handle.ca_cert_pem().expect("sink CA");
    let tcp = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    tls_client(&ca, alpn)
        .connect(ServerName::try_from(name.to_owned()).unwrap(), tcp)
        .await
        .unwrap()
}

async fn dns_exchange(s: &mut (impl AsyncRead + AsyncWrite + Unpin), name: &str) -> Vec<u8> {
    let q = query(name);
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    s.write_all(&framed).await.unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await.unwrap();
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut body).await.unwrap();
    body
}

#[tokio::test]
async fn a_dns_port_answers_in_the_clear_and_over_tls() {
    let mut cfg = base_config();
    cfg.tcp.default_behaviour.dns = true;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    assert!(answers_with_sink(
        &dns_exchange(&mut s, "plain.example").await
    ));
    let mut s = tls_connect(&h, "dns.example", &[b"dot"]).await;
    assert!(answers_with_sink(
        &dns_exchange(&mut s, "dot.example").await
    ));
    let events = wait_for(&h.observer, |ev| {
        ev.iter()
            .filter_map(FakeNetEvent::as_verdict)
            .any(|v| v.summary == "A dot.example")
    })
    .await;
    let dot = events
        .iter()
        .filter_map(FakeNetEvent::as_verdict)
        .find(|v| v.summary == "A dot.example")
        .unwrap();
    assert!(dot.ctx.tls);
    h.handle.shutdown().await;
}

async fn http_exchange(s: &mut (impl AsyncRead + AsyncWrite + Unpin), request: &[u8]) -> Vec<u8> {
    s.write_all(request).await.unwrap();
    read_all(s).await
}

fn split(response: &[u8]) -> (String, Vec<u8>) {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a response head")
        + 4;
    (
        String::from_utf8_lossy(&response[..end]).into_owned(),
        response[end..].to_vec(),
    )
}

#[tokio::test]
async fn dns_over_https_is_answered_by_the_sinkhole() {
    let h = start(base_config(), StaticResolver::new(), Arc::default()).await;
    let addr = h.handle.bound().tcp[0];
    let q = query("doh.example");
    let mut post = format!(
        "POST /dns-query HTTP/1.1\r\nHost: dns.example\r\nContent-Type: application/dns-message\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    )
    .into_bytes();
    post.extend_from_slice(&q);
    let mut s = TcpStream::connect(addr).await.unwrap();
    let (head, body) = split(&http_exchange(&mut s, &post).await);
    assert!(
        head.contains("Content-Type: application/dns-message"),
        "{head}"
    );
    assert!(answers_with_sink(&body));

    let get = format!(
        "GET /dns-query?dns={} HTTP/1.1\r\nHost: dns.example\r\nConnection: close\r\n\r\n",
        base64url(&q)
    );
    let mut s = tls_connect(&h, "dns.example", &[b"http/1.1"]).await;
    let (_, body) = split(&http_exchange(&mut s, get.as_bytes()).await);
    assert!(answers_with_sink(&body));

    // Unusable DoH is a bad request, never a generic page or a fetch.
    for bad in [
        "GET /dns-query HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n",
        "GET /dns-query?dns=!!! HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n",
        "PUT /dns-query HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n",
        "POST /dns-query HTTP/1.1\r\nHost: d\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let (head, _) = split(&http_exchange(&mut s, bad.as_bytes()).await);
        assert!(head.starts_with("HTTP/1.1 400"), "{bad:?}: {head}");
    }
    h.handle.shutdown().await;
}

fn base64url(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

// ------------------------------------------------------------------------------------ HTTP/2

async fn h2_get(
    send: &mut h2::client::SendRequest<Bytes>,
    method: &str,
    url: &str,
) -> (u16, Vec<u8>) {
    let request = http::Request::builder()
        .method(method)
        .uri(url)
        .body(())
        .unwrap();
    let ready = send.clone().ready().await.unwrap();
    *send = ready;
    let (response, _) = send.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("no answer")
        .unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    (status, data)
}

async fn h2_client<S>(io: S) -> h2::client::SendRequest<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) = h2::client::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send
}

#[tokio::test]
async fn http2_is_answered_with_prior_knowledge_and_over_tls() {
    let mut cfg = base_config();
    cfg.http.max_requests_per_connection = 3;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let tcp = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    let mut send = h2_client(tcp).await;
    let (status, body) = h2_get(&mut send, "GET", "http://c2.example/one").await;
    assert_eq!(status, 200);
    let (status, head_body) = h2_get(&mut send, "HEAD", "http://c2.example/two").await;
    assert_eq!(status, 200);
    assert!(head_body.is_empty());
    assert!(!body.is_empty() || head_body.is_empty());
    h2_get(&mut send, "GET", "http://c2.example/three").await;
    // The fourth request is over the connection's limit: refused, not served.
    let request = http::Request::get("http://c2.example/four")
        .body(())
        .unwrap();
    let fourth = match send.clone().ready().await {
        Ok(mut s) => match s.send_request(request, true) {
            Ok((response, _)) => response.await.is_ok(),
            Err(_) => false,
        },
        Err(_) => false,
    };
    assert!(!fourth);

    let tls = tls_connect(&h, "secure.example", &[b"h2"]).await;
    let mut send = h2_client(tls).await;
    let (status, _) = h2_get(&mut send, "GET", "https://secure.example/s").await;
    assert_eq!(status, 200);
    let events = wait_for(&h.observer, |ev| http_requests(ev).len() == 4).await;
    let seen: Vec<String> = http_requests(&events)
        .iter()
        .map(|(_, host, target)| format!("{host}{target}"))
        .collect();
    assert_eq!(
        seen,
        [
            "c2.example/one",
            "c2.example/two",
            "c2.example/three",
            "secure.example/s"
        ]
    );
    assert!(http_requests(&events)[3].0.tls);
    h.handle.shutdown().await;
}

#[tokio::test]
async fn an_http2_request_is_recorded_when_the_client_leaves_before_the_answer() {
    let mut cfg = base_config();
    cfg.limits.idle_timeout_ms = 1_000;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let tcp = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    let (send, conn) = h2::client::handshake::<_>(tcp).await.unwrap();
    let conn = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut send: h2::client::SendRequest<Bytes> = send.ready().await.unwrap();
    // Headers and part of a body; the stream is never finished.
    let request = http::Request::post("http://c2.example/exfil")
        .body(())
        .unwrap();
    let (_response, mut stream) = send.send_request(request, false).unwrap();
    stream
        .send_data(Bytes::from_static(b"secret data"), false)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    conn.abort();
    let events = wait_for(&h.observer, |ev| !http_requests(ev).is_empty()).await;
    assert_eq!(http_requests(&events)[0].2, "/exfil");
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_disabled_http2_persona_records_the_preface_as_malformed_http() {
    let mut cfg = base_config();
    cfg.http.h2.enabled = false;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    let answer = read_all(&mut s).await;
    assert!(answer.starts_with(b"HTTP/1.1 400"), "{answer:?}");
    h.handle.shutdown().await;
}

// ----------------------------------------------------------------------- what may be fetched

fn fetch_config() -> FakeNetConfig {
    let mut cfg = base_config();
    cfg.fetch = FetchPolicy {
        enabled: true,
        decoys: Selector::All,
        sessions: Selector::All,
        rate_per_minute: 600,
        burst: 100,
        max_fetches_per_session: 100,
        ..FetchPolicy::default()
    };
    cfg.fetch_upstream = FetchUpstream::Direct;
    cfg
}

async fn fetching(cfg: FakeNetConfig, o: &Origin) -> (Harness, Arc<MapDialer>) {
    let dialer = MapDialer::to(o.addr);
    let resolver = StaticResolver::new()
        .with("good.test", &[PUBLIC.parse().unwrap()])
        .with("evil.test", &[PUBLIC.parse().unwrap()]);
    let h = start(cfg, resolver, dialer.clone()).await;
    h.sessions.register(LOCALHOST, tag("dcy_web", "ses_1"));
    (h, dialer)
}

async fn origin_with_payload() -> Origin {
    let mut routes: Routes = HashMap::new();
    routes.insert("/p".into(), ok_response("text/plain", b"PAYLOAD"));
    origin(routes).await
}

async fn get_raw(h: &Harness, request: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    http_exchange(&mut s, request.as_bytes()).await
}

fn refusals(events: &[FakeNetEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            FakeNetEvent::Fetch(r) => match &r.answer {
                Answer::Refused { reason } => Some(reason.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn only_a_request_that_names_one_url_is_fetched() {
    let o = origin_with_payload().await;
    let (h, dialer) = fetching(fetch_config(), &o).await;
    // Hosts and targets that would change which host the URL names.
    for request in [
        "GET /p HTTP/1.1\r\nHost: good.test@evil.test\r\nConnection: close\r\n\r\n",
        "GET /p HTTP/1.1\r\nHost: good.test/x?\r\nConnection: close\r\n\r\n",
        "GET /p HTTP/1.1\r\nHost: good.test#\r\nConnection: close\r\n\r\n",
        "GET @evil.test/p HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n",
        "GET .evil.test/p HTTP/1.1\r\nHost: good\r\nConnection: close\r\n\r\n",
        "GET :1/p HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n",
    ] {
        let answer = get_raw(&h, request).await;
        assert!(!answer.windows(7).any(|w| w == b"PAYLOAD"), "{request:?}");
    }
    assert!(dialer.dialed().is_empty(), "{:?}", dialer.dialed());

    // The port of the Host header is part of the URL, so the port rule sees it.
    get_raw(
        &h,
        "GET /p HTTP/1.1\r\nHost: good.test:22\r\nConnection: close\r\n\r\n",
    )
    .await;
    let events = wait_for(&h.observer, |ev| !refusals(ev).is_empty()).await;
    assert_eq!(
        refusals(&events),
        [FetchRefusal::PortNotAllowed { port: 22 }.to_string()]
    );
    assert!(dialer.dialed().is_empty());
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_fetched_object_is_cached_per_policy_scope() {
    let o = origin_with_payload().await;
    let (h, dialer) = fetching(fetch_config(), &o).await;
    let get = "GET /p HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n";
    assert!(get_raw(&h, get).await.ends_with(b"PAYLOAD"));
    assert!(get_raw(&h, get).await.ends_with(b"PAYLOAD"));
    assert_eq!(
        dialer.dialed().len(),
        1,
        "the second answer came from the cache"
    );

    // A policy of the session's decoy is another scope: nothing cached elsewhere is used.
    let proxy = h.handle.fetch_proxy();
    let mut own = fetch_config().fetch;
    own.ports = vec![rsh_fakenet::PortRange::single(80)];
    proxy.set_decoy_policy("dcy_web", own.clone()).unwrap();
    assert!(get_raw(&h, get).await.ends_with(b"PAYLOAD"));
    assert_eq!(dialer.dialed().len(), 2);
    // And a decoy policy that denies the host is not answered from the earlier cache.
    own.deny_hosts = vec![rsh_fakenet::NamePattern::parse("good.test")];
    proxy.set_decoy_policy("dcy_web", own).unwrap();
    assert!(!get_raw(&h, get).await.ends_with(b"PAYLOAD"));
    assert_eq!(dialer.dialed().len(), 2);
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_session_without_a_decoy_policy_gets_the_strictest_one() {
    let o = origin_with_payload().await;
    let (h, dialer) = fetching(fetch_config(), &o).await;
    let proxy = h.handle.fetch_proxy();
    let mut strict = fetch_config().fetch;
    strict.deny_hosts = vec![rsh_fakenet::NamePattern::parse("good.test")];
    proxy.set_decoy_policy("dcy_other", strict).unwrap();
    // dcy_web has no policy of its own: the restriction of dcy_other applies to it.
    let get = "GET /p HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n";
    assert!(!get_raw(&h, get).await.ends_with(b"PAYLOAD"));
    assert!(dialer.dialed().is_empty());
    assert!(proxy.remove_decoy_policy("dcy_other"));
    assert!(get_raw(&h, get).await.ends_with(b"PAYLOAD"));
    h.handle.shutdown().await;
}

// ------------------------------------------------------------------------------ line profiles

/// UNVERIFIED — not captured from a reference system.
fn illustrative_lines() -> LineProfile {
    serde_yaml_ng::from_str(
        r#"
label: illustrative-lines
greeting: ["hello"]
max_line_bytes: 64
max_lines: 4
rules:
  - command: NICK
    capture: [{var: nick, arg: 1}]
    reply: ["hi {nick}"]
  - command: PASS
    credential: {user_var: nick, secret_arg: 1}
    reply: ["ok"]
  - command: QUIT
    reply: ["bye"]
    close: true
default_reply: ["? {cmd}"]
"#,
    )
    .unwrap()
}

#[tokio::test]
async fn a_line_profile_answers_captures_and_stays_within_its_limits() {
    let mut cfg = base_config();
    cfg.tcp.default_behaviour.lines = Some(illustrative_lines());
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let addr = h.handle.bound().tcp[0];
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"NICK bot\r\nPASS hunter2\r\nQUIT\r\nNICK never\r\n")
        .await
        .unwrap();
    let answer = String::from_utf8(read_all(&mut s).await).unwrap();
    assert_eq!(answer, "hello\r\nhi bot\r\nok\r\nbye\r\n");
    let events = wait_for(&h.observer, |ev| {
        ev.iter()
            .any(|e| matches!(e, FakeNetEvent::Credential { .. }))
    })
    .await;
    let credential = events
        .iter()
        .find_map(|e| match e {
            FakeNetEvent::Credential { credential, .. } => Some(format!("{credential:?}")),
            _ => None,
        })
        .unwrap();
    assert!(credential.contains("bot"), "{credential}");

    // The line limit closes the connection; a longer line is cut, not buffered.
    let mut s = TcpStream::connect(addr).await.unwrap();
    let long = "A".repeat(10_000);
    s.write_all(format!("{long}\r\nb\r\nc\r\nd\r\ne\r\nf\r\n").as_bytes())
        .await
        .unwrap();
    let answer = String::from_utf8(read_all(&mut s).await).unwrap();
    assert!(answer.lines().count() <= 5, "{answer}");
    assert!(answer.len() < 1_000, "{}", answer.len());
    h.handle.shutdown().await;
}

// -------------------------------------------------------------------- relayed UDP datagrams

fn datagram_gateway(trusted: &str) -> GatewayListen {
    GatewayListen {
        datagrams: true,
        ..gateway(trusted)
    }
}

/// What a gateway sends first: its PROXY header for the relay's connection, and the magic.
fn tunnel_opening() -> Vec<u8> {
    let mut out = encode_v2(
        "10.77.0.10:50000".parse().unwrap(),
        "10.77.0.1:15002".parse().unwrap(),
        &[(0x05, TWIN.as_bytes())],
    )
    .unwrap();
    out.extend_from_slice(&datagram::MAGIC);
    out
}

fn frame(port: u16, remote: &str, payload: &[u8]) -> Vec<u8> {
    datagram::encode(port, remote.parse().unwrap(), payload).unwrap()
}

async fn read_frame(s: &mut TcpStream, buf: &mut Vec<u8>) -> datagram::Datagram {
    loop {
        match datagram::parse(buf, 65_535) {
            datagram::FrameParse::Complete { datagram, consumed } => {
                buf.drain(..consumed);
                return datagram;
            }
            datagram::FrameParse::Invalid(why) => panic!("{why}"),
            datagram::FrameParse::NeedMore => {}
        }
        let mut chunk = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk))
            .await
            .expect("no answer")
            .unwrap();
        assert!(n > 0, "closed");
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn udp_verdicts(events: &[FakeNetEvent]) -> Vec<&rsh_fakenet::Verdict> {
    events
        .iter()
        .filter_map(FakeNetEvent::as_verdict)
        .filter(|v| v.ctx.transport == rsh_base::Transport::Udp)
        .collect()
}

fn dns_query(name: &str) -> Vec<u8> {
    use rsh_fakenet::dns::wire::{Builder, Name, Question, class, rtype};
    let mut b = Builder::new(7, 0x0100);
    b.question(&Question {
        name: Name::parse(name).unwrap(),
        qtype: rtype::A,
        qclass: class::IN,
    });
    b.finish()
}

#[tokio::test]
async fn relayed_datagrams_are_attributed_answered_and_recorded() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![datagram_gateway("127.0.0.1/32")];
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    h.sessions.register_gateway(TWIN, tag("dcy_web", "ses_1"));
    let mut s = TcpStream::connect(h.handle.bound().gateway[0])
        .await
        .unwrap();
    // The opening arrives one byte at a time.
    for b in tunnel_opening() {
        s.write_all(&[b]).await.unwrap();
    }
    let mut ntp = vec![0u8; 48];
    ntp[0] = (4 << 3) | 3;
    ntp[40..48].copy_from_slice(&[9; 8]);
    let mut all = frame(41001, "198.51.100.9:4444", b"beacon");
    all.extend(frame(41002, "203.0.113.5:123", &ntp));
    all.extend(frame(41003, "192.0.2.53:53", &dns_query("c2.evil.example")));
    s.write_all(&all).await.unwrap();

    let mut buf = Vec::new();
    let time = read_frame(&mut s, &mut buf).await;
    assert_eq!(time.port, 41002);
    assert_eq!(time.remote, "203.0.113.5:123".parse().unwrap());
    assert_eq!(time.payload.len(), 48);
    assert_eq!(&time.payload[24..32], &[9u8; 8]);
    let name = read_frame(&mut s, &mut buf).await;
    assert_eq!(name.port, 41003);
    assert_eq!(name.remote, "192.0.2.53:53".parse().unwrap());
    let answer = rsh_fakenet::dns::wire::parse_message(&name.payload).unwrap();
    assert_eq!((answer.header.id, answer.header.ancount), (7, 1));

    let events = wait_for(&h.observer, |ev| udp_verdicts(ev).len() == 3).await;
    let seen = udp_verdicts(&events);
    for v in &seen {
        assert_eq!(v.ctx.gateway.as_deref(), Some(TWIN), "{v:?}");
        assert_eq!(v.ctx.session.as_ref().unwrap().session_id, "ses_1");
        assert_eq!(v.ctx.client.ip().to_string(), "10.77.0.10");
    }
    assert_eq!(seen[0].ctx.client.port(), 41001);
    assert_eq!(
        seen[0].ctx.destination,
        "198.51.100.9:4444".parse().unwrap()
    );
    assert_eq!(seen[0].answer, Answer::Recorded);
    assert_eq!(seen[0].payload.as_ref().unwrap().size, 6);
    assert_eq!(seen[1].answer, Answer::Sinkholed);
    assert_eq!(seen[2].summary, "A c2.evil.example");
    h.handle.shutdown().await;
}

#[tokio::test]
async fn a_datagram_listener_serves_nothing_else() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![datagram_gateway("127.0.0.1/32")];
    cfg.limits.max_udp_datagram = 100;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let addr = h.handle.bound().gateway[0];

    // A relayed TCP stream sent here by mistake is not served.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&header(&[(0x05, TWIN.as_bytes())]))
        .await
        .unwrap();
    s.write_all(GET).await.unwrap();
    assert!(read_all(&mut s).await.is_empty());
    let events = wait_for(&h.observer, |ev| !anomalies(ev).is_empty()).await;
    assert_eq!(anomalies(&events), ["not a relayed datagram stream"]);
    assert!(http_requests(&events).is_empty());

    // A datagram over the limit ends the stream; the one before it was served.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&tunnel_opening()).await.unwrap();
    s.write_all(&frame(1000, "198.51.100.9:9", &[1; 100]))
        .await
        .unwrap();
    s.write_all(&frame(1000, "198.51.100.9:9", &[2; 101]))
        .await
        .unwrap();
    assert!(read_all(&mut s).await.is_empty());
    let events = wait_for(&h.observer, |ev| anomalies(ev).len() == 2).await;
    assert_eq!(anomalies(&events)[1], "datagram over the size limit");
    assert_eq!(udp_verdicts(&events).len(), 1);
    h.handle.shutdown().await;
}

#[tokio::test]
async fn datagram_tunnels_are_bounded_in_events_time_and_number() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![datagram_gateway("127.0.0.1/32")];
    cfg.limits.max_udp_events_per_sec = 3;
    cfg.limits.idle_timeout_ms = 400;
    cfg.limits.max_connections = 1;
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let addr = h.handle.bound().gateway[0];

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&tunnel_opening()).await.unwrap();
    let query = frame(1, "192.0.2.53:53", &dns_query("flood.example"));
    s.write_all(&query.repeat(40)).await.unwrap();
    // Every query is answered even when its event is suppressed.
    let mut buf = Vec::new();
    for _ in 0..40 {
        read_frame(&mut s, &mut buf).await;
    }

    // A second tunnel finds no free slot and is served nothing.
    let mut other = TcpStream::connect(addr).await.unwrap();
    let _ = other.write_all(&tunnel_opening()).await;
    let _ = other.write_all(&query).await;
    assert!(read_all(&mut other).await.is_empty());

    // The idle tunnel is closed.
    assert!(read_all(&mut s).await.is_empty());
    let events = h.observer.events();
    let reported = udp_verdicts(&events).len();
    // Three per second, and the flood may straddle a second boundary.
    assert!((3..=6).contains(&reported), "{reported}");
    h.handle.shutdown().await;
}

#[tokio::test]
async fn an_untrusted_peer_cannot_send_datagrams_for_a_twin() {
    let mut cfg = base_config();
    cfg.listen.gateway = vec![datagram_gateway("10.0.0.0/8")];
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let mut s = TcpStream::connect(h.handle.bound().gateway[0])
        .await
        .unwrap();
    let _ = s.write_all(&tunnel_opening()).await;
    let _ = s
        .write_all(&frame(1, "192.0.2.53:53", &dns_query("x.example")))
        .await;
    assert!(read_all(&mut s).await.is_empty());
    let events = wait_for(&h.observer, |ev| !anomalies(ev).is_empty()).await;
    assert!(anomalies(&events)[0].contains("untrusted"));
    assert!(udp_verdicts(&events).is_empty());
    h.handle.shutdown().await;
}

// ------------------------------------------------------------------------------- h2c upgrade

const SWITCHING: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

fn upgrade_request(extra: &str, body: &str) -> String {
    format!(
        "GET /upgraded HTTP/1.1\r\nHost: c2.example\r\nConnection: Upgrade, HTTP2-Settings\r\n\
         Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n{extra}\r\n{body}"
    )
}

/// The client preface and an empty SETTINGS frame.
fn client_preface() -> Vec<u8> {
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    out
}

/// `(type, flags, stream, payload)` of the next frame.
async fn h2_frame(s: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
    let mut head = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut head))
        .await
        .expect("a frame")
        .expect("a frame");
    let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    let mut payload = vec![0; length];
    s.read_exact(&mut payload).await.unwrap();
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
    (head[3], head[4], stream, payload)
}

/// The header block and body of the response on `stream`.
async fn h2_response(s: &mut TcpStream, stream: u32) -> (Vec<u8>, Vec<u8>) {
    let (mut block, mut body) = (Vec::new(), Vec::new());
    loop {
        let (kind, flags, on, payload) = h2_frame(s).await;
        assert_ne!(kind, 7, "GOAWAY: {payload:?}");
        assert_ne!(kind, 3, "RST_STREAM: {payload:?}");
        if on != stream {
            continue;
        }
        match kind {
            1 => block = payload,
            0 => body.extend(payload),
            _ => continue,
        }
        if flags & 1 != 0 {
            return (block, body);
        }
    }
}

fn upgrading_config() -> FakeNetConfig {
    let mut cfg = base_config();
    cfg.http.h2.upgrade_response = Some(SWITCHING.into());
    cfg.http.h2.handshake_timeout_ms = 500;
    cfg
}

#[tokio::test]
async fn an_h2c_upgrade_answers_the_request_as_stream_one() {
    let h = start(upgrading_config(), StaticResolver::new(), Arc::default()).await;
    let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
    s.write_all(upgrade_request("", "").as_bytes())
        .await
        .unwrap();
    let mut answer = vec![0; SWITCHING.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut answer))
        .await
        .expect("101")
        .unwrap();
    assert_eq!(answer, SWITCHING.as_bytes());
    // The preface arrives in pieces.
    for piece in client_preface().chunks(5) {
        s.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (block, body) = h2_response(&mut s, 1).await;
    assert_eq!(block[0], 0x88, ":status 200");
    assert_eq!(body, b"<html><body></body></html>\n");
    // Acknowledge the server's settings, then a request of its own on stream 3:
    // indexed :method GET and :scheme http, literal :path and :authority.
    s.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
    let mut block = vec![0x82, 0x86, 0x04, 6];
    block.extend_from_slice(b"/next1");
    block.extend_from_slice(&[0x01, 10]);
    block.extend_from_slice(b"c2.example");
    let mut frame = vec![0, 0, u8::try_from(block.len()).unwrap(), 1, 5, 0, 0, 0, 3];
    frame.extend(block);
    s.write_all(&frame).await.unwrap();
    let (block, _) = h2_response(&mut s, 3).await;
    assert!(!block.is_empty());

    let events = wait_for(&h.observer, |ev| http_requests(ev).len() == 2).await;
    let requests = http_requests(&events);
    assert_eq!(requests[0].2, "/upgraded");
    assert_eq!(requests[1].2, "/next1");
    let first = events
        .iter()
        .find_map(|e| match e {
            FakeNetEvent::HttpRequest { request, .. } => Some(request),
            _ => None,
        })
        .unwrap();
    assert_eq!(first.version, Some(1));
    assert!(first.head_raw.starts_with(b"GET /upgraded HTTP/1.1\r\n"));
    let verdicts: Vec<_> = events.iter().filter_map(FakeNetEvent::as_verdict).collect();
    assert_eq!(verdicts[0].summary, "h2c upgrade c2.example/upgraded");
    assert_eq!(verdicts[1].summary, "GET c2.example/upgraded");
    assert!(
        verdicts[1].notes.iter().any(|n| n.contains("h2c upgrade")),
        "{:?}",
        verdicts[1].notes
    );
    h.handle.shutdown().await;
}

#[tokio::test]
async fn an_upgrade_is_answered_as_http_1_unless_configured_and_well_formed() {
    let off = start(base_config(), StaticResolver::new(), Arc::default()).await;
    let on = start(upgrading_config(), StaticResolver::new(), Arc::default()).await;
    let with_body = upgrade_request("Content-Length: 2\r\n", "hi");
    let old = upgrade_request("", "").replace("HTTP/1.1\r\nHost", "HTTP/1.0\r\nHost");
    for (h, request) in [
        (&off, upgrade_request("Connection: close\r\n", "")),
        (&on, with_body.replace("Upgrade, ", "close, Upgrade, ")),
        (&on, old),
    ] {
        let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let answer = read_all(&mut s).await;
        assert!(answer.starts_with(b"HTTP/1.1 200"), "{request}");
    }
    off.handle.shutdown().await;
    on.handle.shutdown().await;
}

#[tokio::test]
async fn after_the_101_only_http2_is_served() {
    let h = start(upgrading_config(), StaticResolver::new(), Arc::default()).await;
    let mut long_settings = client_preface();
    long_settings.truncate(24);
    long_settings.extend_from_slice(&[0xff, 0xff, 0xff, 4, 0, 0, 0, 0, 0]);
    let mut not_settings = client_preface();
    not_settings[24 + 3] = 1;
    for after in [
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
        long_settings,
        not_settings,
        Vec::new(),
    ] {
        let mut s = TcpStream::connect(h.handle.bound().tcp[0]).await.unwrap();
        s.write_all(upgrade_request("", "").as_bytes())
            .await
            .unwrap();
        s.write_all(&after).await.unwrap();
        assert_eq!(read_all(&mut s).await, SWITCHING.as_bytes(), "{after:?}");
    }
    let events = wait_for(&h.observer, |ev| anomalies(ev).len() == 4).await;
    assert!(
        anomalies(&events)
            .iter()
            .all(|a| a == "h2c upgrade without an HTTP/2 preface")
    );
    h.handle.shutdown().await;
}

#[test]
fn a_persona_gives_a_whole_101_or_none() {
    for bad in [
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\n",
        "101",
    ] {
        let mut cfg = base_config();
        cfg.http.h2.upgrade_response = Some(bad.into());
        assert!(cfg.validate().is_err(), "{bad:?}");
    }
    assert!(upgrading_config().validate().is_ok());
    assert!(FakeNetConfig::default().http.h2.upgrade_response.is_none());
}
