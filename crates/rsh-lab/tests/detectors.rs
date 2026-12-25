//! The in-house checks of docs/03 §12 against small fake servers: each one is clean for a decoy
//! that behaves as the reference does and fires for a deliberately bad one. The servers are
//! UNVERIFIED — not captured from a reference system: they only have to differ in one way.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_lab::detectors::{CheckResult, CheckStatus};
use rsh_lab::detectors_checks::{self, Endpoint, Pair, Subject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const HOST: &str = "www.illustrative.test";

#[derive(Clone)]
struct Cert {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn cert(years: (i32, i32)) -> Cert {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned()]).expect("params");
    params.not_before = rcgen::date_time_ymd(years.0, 1, 1);
    params.not_after = rcgen::date_time_ymd(years.1, 1, 1);
    let cert = params.self_signed(&key).expect("cert");
    Cert {
        der: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}

/// How one fake server behaves.
#[derive(Clone)]
struct Site {
    server: String,
    error_version: String,
    pages: BTreeMap<String, String>,
    etag_tag: String,
    /// The status of a request line that is not HTTP.
    garbage: u16,
    /// Header lines beyond this many bytes are refused.
    max_line: usize,
    /// Whether a second request of one connection is answered.
    keep_alive: bool,
    /// Close an idle connection after this long.
    idle: Option<Duration>,
    /// Status of a wrong password on `/private`; `None` leaves the path open.
    wrong_password: Option<u16>,
    cert: Option<Cert>,
    /// Application protocols offered over TLS.
    alpn: Vec<String>,
    /// Whether HTTP/2 is answered after ALPN agreed on it.
    speaks_h2: bool,
    set_cookie: Option<String>,
    /// The time the files were written: pages then carry `Last-Modified` and an ETag
    /// `<time>-<length>`, as some servers make them, instead of `etag_tag`.
    stamped: Option<i64>,
    /// A path whose ETag states this length instead of the body's.
    wrong_length: Option<(String, usize)>,
    /// Behaves unlike itself the first time only: the first `GET /a.html` has another `Server`
    /// header, and the first connection of pipelined requests stays open.
    moody: Option<Arc<Moods>>,
}

#[derive(Default)]
struct Moods {
    page: AtomicBool,
    pipe: AtomicBool,
}

impl Site {
    fn good() -> Self {
        Self {
            server: "illustrative/2.1.0".into(),
            error_version: "2.1.0".into(),
            pages: BTreeMap::from([
                (
                    "/".into(),
                    "<a href=\"/a.html\">A</a> <img src=\"/logo.svg\">".into(),
                ),
                ("/a.html".into(), "page a".into()),
                ("/logo.svg".into(), "<svg/>".into()),
            ]),
            etag_tag: "one".into(),
            garbage: 400,
            max_line: 4096,
            keep_alive: true,
            idle: Some(Duration::from_millis(600)),
            wrong_password: None,
            cert: None,
            alpn: Vec::new(),
            speaks_h2: false,
            set_cookie: None,
            stamped: None,
            wrong_length: None,
            moody: None,
        }
    }

    fn answer(&self, head: &[u8]) -> (Vec<u8>, bool) {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let line = lines.next().unwrap_or_default();
        let parts: Vec<&str> = line.split(' ').collect();
        let headers: Vec<&str> = lines.collect();
        let http = parts.len() == 3 && parts[2].starts_with("HTTP/1.");
        let (status, body, close) = if !http || headers.iter().any(|h| h.len() > self.max_line) {
            (self.garbage, self.error_page(), true)
        } else if parts[1] == "/private" {
            let authorised = headers.iter().any(|h| h.starts_with("Authorization:"));
            match (self.wrong_password, authorised) {
                (None, _) => (200, "open".into(), false),
                (Some(_), false) => (401, "who are you".into(), false),
                (Some(s), true) => (s, "no".into(), false),
            }
        } else {
            match self.pages.get(parts[1]) {
                Some(p) => (200, p.clone(), false),
                None => (404, self.error_page(), false),
            }
        };
        let close = close
            || headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case("connection: close"));
        let date = http_date(time::OffsetDateTime::now_utc().unix_timestamp());
        let first = |seen: fn(&Moods) -> &AtomicBool| {
            self.moody
                .as_deref()
                .is_some_and(|m| !seen(m).swap(true, Ordering::Relaxed))
        };
        let server = if line == "GET /a.html HTTP/1.1" && first(|m| &m.page) {
            "warming-up"
        } else {
            self.server.as_str()
        };
        let mut out = format!(
            "HTTP/1.1 {status} X\r\nServer: {server}\r\nDate: {date}\r\nContent-Length: {}\r\n",
            body.len(),
        );
        match self.stamped {
            Some(t) if status == 200 => {
                let path = parts.get(1).copied().unwrap_or_default();
                let length = match &self.wrong_length {
                    Some((p, n)) if p == path => *n,
                    _ => body.len(),
                };
                out.push_str(&format!(
                    "Last-Modified: {}\r\nETag: \"{t:x}-{length:x}\"\r\n",
                    http_date(t)
                ));
            }
            _ => out.push_str(&format!("ETag: \"{}\"\r\n", self.etag_tag)),
        }
        if status == 401 {
            out.push_str("WWW-Authenticate: Basic realm=\"r\"\r\n");
        }
        if let Some(c) = &self.set_cookie {
            out.push_str(&format!("Set-Cookie: sid={c}; Path=/\r\n"));
        }
        out.push_str("\r\n");
        out.push_str(&body);
        (out.into_bytes(), close)
    }

    fn error_page(&self) -> String {
        format!("<center>illustrative/{}</center>", self.error_version)
    }
}

fn http_date(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .expect("time")
        .format(&time::macros::format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        ))
        .expect("date")
}

async fn serve_one<S>(mut s: S, site: Site)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut served = 0;
    let mut keep_alive = site.keep_alive;
    loop {
        // A request head, or a first line that is not HTTP at all.
        let head = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head: Vec<u8> = buf.drain(..at + 4).collect();
                break head[..at].to_vec();
            }
            let first = buf.iter().position(|&b| b == b'\n');
            if first.is_some_and(|at| !String::from_utf8_lossy(&buf[..at]).contains("HTTP/")) {
                break std::mem::take(&mut buf);
            }
            if buf.len() > 70_000 {
                break std::mem::take(&mut buf);
            }
            let mut chunk = [0u8; 8192];
            let read = s.read(&mut chunk);
            let n = match site.idle {
                Some(t) => tokio::time::timeout(t, read)
                    .await
                    .ok()
                    .and_then(Result::ok),
                None => read.await.ok(),
            };
            match n {
                Some(0) | None => return,
                Some(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        served += 1;
        if served == 1
            && head.starts_with(b"GET /rsh-pipe ")
            && site
                .moody
                .as_deref()
                .is_some_and(|m| !m.pipe.swap(true, Ordering::Relaxed))
        {
            keep_alive = true;
        }
        let (answer, close) = site.answer(&head);
        if s.write_all(&answer).await.is_err() {
            return;
        }
        if close || (!keep_alive && served >= 1) {
            let _ = s.shutdown().await;
            // What is still being sent is read, so that no reset overtakes the answer.
            let mut sink = [0u8; 8192];
            while let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(100), s.read(&mut sink)).await
            {
                if n == 0 {
                    break;
                }
            }
            return;
        }
    }
}

/// Serves `site` on an ephemeral port, over TLS when it has a certificate.
async fn serve(site: Site) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = site.cert.as_ref().map(|c| {
        // The provider names its post-quantum key exchange as deprecated; a test has no use
        // for it.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![c.der.clone().into()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(c.key.clone()).into(),
            )
            .expect("config");
        config.alpn_protocols = site.alpn.iter().map(|a| a.clone().into_bytes()).collect();
        TlsAcceptor::from(Arc::new(config))
    });
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let site = site.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    None => serve_one(conn, site).await,
                    Some(a) => {
                        let Ok(mut tls) = a.accept(conn).await else {
                            return;
                        };
                        if tls.get_ref().1.alpn_protocol() == Some(b"h2") && site.speaks_h2 {
                            let mut buf = [0u8; 4096];
                            let _ = tls.read(&mut buf).await;
                            // SETTINGS, then HEADERS of stream 1.
                            let _ = tls
                                .write_all(&[
                                    0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88,
                                ])
                                .await;
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        } else {
                            serve_one(tls, site).await;
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn endpoint(site: &Site) -> Endpoint {
    let addr = serve(site.clone()).await;
    let tls = site.cert.is_some();
    Endpoint {
        http: (!tls).then_some(addr),
        https: tls.then_some(addr),
        host: HOST.into(),
    }
}

async fn pair(reference: &Site, replica: &Site) -> Pair {
    Pair {
        reference: endpoint(reference).await,
        replica: endpoint(replica).await,
    }
}

async fn subject(reference: &Site, replica: &Site) -> Subject {
    Subject {
        main: pair(reference, replica).await,
        second: None,
        no_second: "not set up".into(),
        product_version: "2.1.0".into(),
        surface_ports: vec![80],
        product_ports: vec![80],
        bundle_files: Vec::new(),
        declares_credentials: false,
        auth_paths: Vec::new(),
        quick: true,
        timeout_wait: Duration::from_secs(2),
        env: Arc::new(SystemEnv::new()) as Arc<dyn Env>,
    }
}

#[track_caller]
fn assert_hit(c: &CheckResult, words: &str) {
    assert_eq!(c.status(), CheckStatus::Hit, "{c:#?}");
    assert!(
        c.hits.iter().any(|h| h.contains(words)),
        "no hit says {words:?}: {c:#?}"
    );
}

#[track_caller]
fn assert_clean(c: &CheckResult) {
    assert_eq!(c.status(), CheckStatus::Clean, "{c:#?}");
}

#[tokio::test]
async fn ports_the_product_does_not_offer() {
    let good = Site::good();
    let mut s = subject(&good, &good).await;
    assert_clean(&detectors_checks::ports(&s));
    s.surface_ports = vec![18000, 80];
    assert_hit(&detectors_checks::ports(&s), "port(s) 18000,");
    s.product_ports.clear();
    assert_eq!(detectors_checks::ports(&s).status(), CheckStatus::NotRun);
}

#[tokio::test]
async fn a_protocol_answered_unlike_the_product() {
    let good = Site::good();
    let s = subject(&good, &good).await;
    assert_clean(&detectors_checks::protocols(&s).await);

    let mut bad = Site::good();
    bad.garbage = 404;
    let s = subject(&good, &bad).await;
    let c = detectors_checks::protocols(&s).await;
    assert_hit(
        &c,
        "SSH banner: reference HTTP 400, closed; decoy HTTP 404, closed",
    );
}

#[tokio::test]
async fn alpn_that_promises_what_is_not_spoken() {
    let mut good = Site::good();
    good.cert = Some(cert((2025, 2035)));
    good.alpn = vec!["h2".into(), "http/1.1".into()];
    good.speaks_h2 = true;
    let mut bad = good.clone();
    bad.speaks_h2 = false;
    let s = subject(&good, &good).await;
    assert_clean(&detectors_checks::protocols(&s).await);
    let s = subject(&good, &bad).await;
    let c = detectors_checks::protocols(&s).await;
    assert_hit(
        &c,
        "HTTP/2 SETTINGS and a response; decoy ALPN agrees on h2, then HTTP",
    );
}

#[tokio::test]
async fn versions_and_dates_that_disagree() {
    let good = Site::good();
    let s = subject(&good, &good).await;
    assert_clean(&detectors_checks::versions(&s).await);

    let mut bad = Site::good();
    bad.error_version = "1.9.0".into();
    let s = subject(&good, &bad).await;
    assert_hit(
        &detectors_checks::versions(&s).await,
        "body says illustrative/1.9.0",
    );

    let mut bad = Site::good();
    bad.server = "illustrative".into();
    let s = subject(&good, &bad).await;
    assert_hit(&detectors_checks::versions(&s).await, "Server is");

    // The reference's own disagreement is reported and not counted.
    let mut odd = Site::good();
    odd.error_version = "1.9.0".into();
    let s = subject(&odd, &odd).await;
    let c = detectors_checks::versions(&s).await;
    assert_clean(&c);
    assert!(!c.on_reference.is_empty(), "{c:#?}");
}

#[tokio::test]
async fn an_expired_certificate_is_a_disagreement_of_dates() {
    let mut good = Site::good();
    good.cert = Some(cert((2025, 2035)));
    let mut bad = good.clone();
    bad.cert = Some(cert((2019, 2020)));
    let s = subject(&good, &bad).await;
    assert_hit(&detectors_checks::versions(&s).await, "has expired");
}

#[tokio::test]
async fn per_install_values_copied_from_the_reference() {
    let mut reference = Site::good();
    reference.cert = Some(cert((2025, 2035)));
    let mut own = reference.clone();
    own.cert = Some(cert((2025, 2035)));
    let s = subject(&reference, &own).await;
    assert_clean(&detectors_checks::per_install(&s).await);

    let mut s = subject(&reference, &reference).await;
    assert_hit(
        &detectors_checks::per_install(&s).await,
        "presents the reference's certificate",
    );

    // The reference's certificate or a key left in the bundle.
    s = subject(&reference, &own).await;
    let der = reference.cert.as_ref().expect("cert").der.clone();
    s.bundle_files = vec![
        ("blobs/x".into(), der),
        (
            "blobs/y".into(),
            b"-----BEGIN PRIVATE KEY-----\nMC4=\n".to_vec(),
        ),
    ];
    let c = detectors_checks::per_install(&s).await;
    assert_hit(&c, "blobs/x holds the reference's certificate");
    assert_hit(&c, "blobs/y holds a private key");
}

#[tokio::test]
async fn a_cookie_fixed_where_the_reference_changes_it() {
    // A reference whose session id differs on every connection.
    async fn random_cookie() -> Endpoint {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut n = 0u32;
            while let Ok((conn, _)) = listener.accept().await {
                n += 1;
                let mut site = Site::good();
                site.set_cookie = Some(format!("id{n}"));
                tokio::spawn(serve_one(conn, site));
            }
        });
        Endpoint {
            http: Some(addr),
            https: None,
            host: HOST.into(),
        }
    }
    let mut s = subject(&Site::good(), &Site::good()).await;
    s.main.reference = random_cookie().await;
    let mut fixed = Site::good();
    fixed.set_cookie = Some("stuck".into());
    s.main.replica = endpoint(&fixed).await;
    assert_hit(
        &detectors_checks::per_install(&s).await,
        "cookie sid is the same twice",
    );
    s.main.replica = random_cookie().await;
    let c = detectors_checks::per_install(&s).await;
    assert!(!c.hits.iter().any(|h| h.contains("twice")), "{c:#?}");
}

#[tokio::test]
async fn a_value_two_decoys_share_that_two_installations_do_not() {
    let a = Site::good();
    let mut b = Site::good();
    b.etag_tag = "two".into();
    b.pages.insert("/logo.svg".into(), "<svg>b</svg>".into());

    let mut s = subject(&a, &a).await;
    assert_eq!(
        detectors_checks::shared(&s).await.status(),
        CheckStatus::NotRun
    );
    s.second = Some(pair(&b, &b).await);
    assert_clean(&detectors_checks::shared(&s).await);

    // The second decoy shows the first installation's values.
    s.second = Some(pair(&b, &a).await);
    let c = detectors_checks::shared(&s).await;
    assert_hit(&c, "header etag differs between the two references");
    assert_hit(&c, "body differs between the two references");

    // One certificate for both decoys, though the references differ.
    let (mut ra, mut rb, mut decoy) = (a.clone(), b.clone(), a.clone());
    ra.cert = Some(cert((2025, 2035)));
    rb.cert = Some(cert((2025, 2035)));
    decoy.cert = Some(cert((2025, 2035)));
    let mut s = subject(&ra, &decoy).await;
    s.second = Some(pair(&rb, &decoy).await);
    assert_hit(&detectors_checks::shared(&s).await, "the same certificate");
}

/// An installation of the illustrative product: its own title and install identifier.
fn installation(title: &str, install: &str) -> Site {
    let mut site = Site::good();
    site.pages.insert(
        "/".into(),
        format!(
            "<title>{title}</title><a href=\"/a.html\">A</a> <p>install-id {install}</p> \
             <p>the same words on every installation</p>"
        ),
    );
    site
}

const ID_A: &str = "5f1c9a77e0b24d6c";
const ID_B: &str = "c3d8e2146a9b7f05";

#[tokio::test]
async fn an_identifier_shared_within_pages_that_differ_elsewhere() {
    let a = installation("Shop Arabica", ID_A);
    let b = installation("Shop Sencha", ID_B);
    let mut s = subject(&a, &a).await;
    s.second = Some(pair(&b, &b).await);
    assert_clean(&detectors_checks::shared(&s).await);

    // The second decoy has its own title and the first installation's identifier: no page is
    // the same on both decoys, and the identifier is.
    let bad = installation("Shop Sencha", ID_A);
    s.second = Some(pair(&b, &bad).await);
    let c = detectors_checks::shared(&s).await;
    assert_hit(&c, ID_A);
    assert_hit(&c, "body");
    assert_eq!(c.hits.len(), 1, "{c:#?}");

    // An identifier neither installation has, on both decoys.
    let invented = "9ab31f0c77de4a52";
    let (x, y) = (
        installation("Shop Arabica", invented),
        installation("Shop Sencha", invented),
    );
    let mut s = subject(&a, &x).await;
    s.second = Some(pair(&b, &y).await);
    assert_hit(&detectors_checks::shared(&s).await, invented);
}

#[tokio::test]
async fn a_part_of_a_header_shared_by_both_decoys() {
    let mut a = Site::good();
    a.etag_tag = "aaaa0000-564".into();
    let mut b = Site::good();
    b.etag_tag = "bbbb1111-501".into();
    let mut bad = Site::good();
    // Its own first half, the first installation's second half.
    bad.etag_tag = "bbbb1111-564".into();
    let mut s = subject(&a, &a).await;
    s.second = Some(pair(&b, &b).await);
    assert_clean(&detectors_checks::shared(&s).await);
    s.second = Some(pair(&b, &bad).await);
    let c = detectors_checks::shared(&s).await;
    assert_hit(&c, "header etag");
    assert_hit(&c, "564");
}

#[tokio::test]
async fn a_second_decoy_that_contradicts_itself() {
    let mut a = Site::good();
    a.stamped = Some(0x69b5_29dd);
    let mut b = Site::good();
    b.stamped = Some(0x69c0_11aa);
    b.pages
        .insert("/a.html".into(), "page a of the second".into());
    let mut s = subject(&a, &a).await;
    s.second = Some(pair(&b, &b).await);
    assert_clean(&detectors_checks::versions(&s).await);

    // The ETag of the second decoy keeps the first installation's length.
    let mut bad = b.clone();
    let first = a.pages["/"].len();
    bad.wrong_length = Some(("/".into(), first + 40));
    s.second = Some(pair(&b, &bad).await);
    assert_hit(
        &detectors_checks::versions(&s).await,
        "second decoy: http GET /: the ETag",
    );

    // The same on a linked page only.
    let mut bad = b.clone();
    bad.wrong_length = Some(("/a.html".into(), a.pages["/a.html"].len()));
    s.second = Some(pair(&b, &bad).await);
    assert_hit(
        &detectors_checks::versions(&s).await,
        "second decoy: http GET /a.html: the ETag",
    );
}

#[tokio::test]
async fn a_difference_the_reference_does_not_show_twice_is_not_counted() {
    let mut reference = Site::good();
    reference.keep_alive = false;
    reference.moody = Some(Arc::default());
    let mut decoy = Site::good();
    decoy.keep_alive = false;

    let s = subject(&reference, &decoy).await;
    let c = detectors_checks::versions(&s).await;
    assert!(c.hits.is_empty(), "{c:#?}");
    assert!(
        c.not_run.iter().any(|l| l.contains("and then another")),
        "{c:#?}"
    );
    let c = detectors_checks::limits(&s).await;
    assert!(c.hits.is_empty(), "{c:#?}");
    assert!(
        c.not_run.iter().any(|l| l.starts_with("pipelining: ")),
        "{c:#?}"
    );
}

#[tokio::test]
async fn a_second_decoy_that_copies_what_is_per_installation() {
    let mut a = Site::good();
    a.cert = Some(cert((2025, 2035)));
    let mut b = Site::good();
    b.cert = Some(cert((2025, 2035)));
    let mut own = a.clone();
    own.cert = Some(cert((2025, 2035)));
    let mut own_b = b.clone();
    own_b.cert = Some(cert((2025, 2035)));
    let mut s = subject(&a, &own).await;
    s.second = Some(pair(&b, &own_b).await);
    assert_clean(&detectors_checks::per_install(&s).await);

    // Only the second decoy presents its reference's certificate.
    s.second = Some(pair(&b, &b).await);
    assert_hit(
        &detectors_checks::per_install(&s).await,
        "second decoy: the decoy presents the reference's certificate",
    );
}

#[tokio::test]
async fn resource_limits_unlike_the_products() {
    let good = Site::good();
    let s = subject(&good, &good).await;
    let c = detectors_checks::limits(&s).await;
    // Timeouts were left out: said, and not clean.
    assert_eq!(c.status(), CheckStatus::NotRun, "{c:#?}");
    assert!(c.hits.is_empty(), "{c:#?}");

    let mut bad = Site::good();
    bad.max_line = 100_000;
    bad.keep_alive = false;
    let s = subject(&good, &bad).await;
    let c = detectors_checks::limits(&s).await;
    assert_hit(&c, "header value of 8100 bytes");
    assert_hit(&c, "pipelining");
}

#[tokio::test]
async fn a_server_timeout_unlike_the_products() {
    let good = Site::good();
    let mut patient = Site::good();
    patient.idle = None;
    let mut s = subject(&good, &patient).await;
    s.quick = false;
    let c = detectors_checks::limits(&s).await;
    assert_hit(&c, "idle keep-alive connection");
}

#[tokio::test]
async fn authentication_that_fails_unlike_the_products() {
    let mut good = Site::good();
    good.wrong_password = Some(401);
    let mut s = subject(&good, &good).await;
    let c = detectors_checks::authentication(&s).await;
    assert_eq!(c.status(), CheckStatus::NotApplicable, "{c:#?}");
    s.declares_credentials = true;
    let c = detectors_checks::authentication(&s).await;
    assert_eq!(c.status(), CheckStatus::NotRun, "{c:#?}");
    s.auth_paths = vec!["/private".into()];
    assert_clean(&detectors_checks::authentication(&s).await);

    // The decoy lets anyone in after the first try.
    let mut bad = good.clone();
    bad.wrong_password = Some(200);
    let mut s = subject(&good, &bad).await;
    s.auth_paths = vec!["/private".into()];
    assert_hit(
        &detectors_checks::authentication(&s).await,
        "at wrong password 1",
    );
}

#[tokio::test]
async fn the_whole_list_runs_and_names_every_check() {
    let good = Site::good();
    let s = subject(&good, &good).await;
    let report = detectors_checks::run(&s).await;
    let names: Vec<&str> = report.checks.iter().map(|c| c.check.as_str()).collect();
    assert_eq!(
        names,
        [
            "ports",
            "protocols",
            "versions",
            "per-install",
            "shared",
            "authentication",
            "limits"
        ]
    );
    assert_eq!(report.hits(), 0, "{report:#?}");
    // Without a second installation and without the timeouts, this is not a pass.
    assert_eq!(report.record().state, rsh_profile::CheckState::Incomplete);
}
