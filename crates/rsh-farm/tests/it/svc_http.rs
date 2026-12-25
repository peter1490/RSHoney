//! HTTP service: profile routes that depend on the farm's NTLM exchange, which the farm hands
//! to the profile runtime as a verdict (the profile is rsh-profile's illustrative bundle with
//! an extractor and routes added to a copy), and the captured TLS personas of the reference web
//! servers (`profiles/tls`) served on the HTTPS surface.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsh_farm::config::{BundleLocation, NodeConfig};
use rsh_proto_ntlm::NegotiateFlags;
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use rustls::crypto::ring;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;

/// Extractors and routes added to the copied profile.
const ROUTES: &str = r#"
  - id: api-whoami-challenged
    layer: framework
    match: { exact: { method: GET, target: /api/whoami } }
    priority: 4
    when: { auth: { state: challenged, extractor: ntlm } }
    response:
      status: HTTP/1.1 401 Unauthorized
      headers:
        - [X-Challenge, "${auth.challenge | base64}"]
        - [WWW-Authenticate, "NTLM"]
        - [Content-Length, "0"]

  - id: api-whoami-ntlm-rejected
    layer: framework
    match: { exact: { method: GET, target: /api/whoami } }
    priority: 3
    when: { auth: { state: rejected, extractor: ntlm } }
    response:
      status: HTTP/1.1 403 Forbidden
      headers:
        - [X-Verdict, "rejected ${auth.username}"]
        - [Content-Length, "0"]

  - id: api-whoami-failed
    layer: framework
    match: { exact: { method: GET, target: /api/whoami } }
    priority: 3
    when: { auth: { state: failed, extractor: ntlm } }
    response:
      status: HTTP/1.1 400 Bad Request
      headers:
        - [Content-Length, "0"]
"#;

/// An extractor that only takes verdicts.
const EXTERNAL: &str = r#"
  - id: ntlm
    when:
      header: { name: Authorization, value: { prefix: "NTLM ", case_insensitive: true } }
    mechanism: ntlm
    scheme: { external: {} }
"#;

/// An extractor that names fields: with a verdict it reads none of them.
const FIELDS: &str = r#"
  - id: ntlm
    when:
      header: { name: Authorization, present: true }
    mechanism: ntlm
    username: { header: authorization }
"#;

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
    for entry in std::fs::read_dir(from)
        .unwrap_or_else(|e| panic!("{}: {e}", from.display()))
        .flatten()
    {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

/// Edits one file of a bundle and its manifest line.
fn edit(bundle: &Path, file: &str, f: impl FnOnce(String) -> String) {
    let path = bundle.join(file);
    let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{file}: {e}"));
    let text = f(read(&path));
    std::fs::write(&path, &text).unwrap_or_else(|e| panic!("{e}"));
    let manifest = bundle.join("manifest.yaml");
    let entry = format!(
        "  - {{ path: \"{file}\", sha256: {}, size: {} }}",
        hex::encode(Sha256::digest(text.as_bytes())),
        text.len()
    );
    let needle = format!("path: \"{file}\"");
    let lines: Vec<String> = read(&manifest)
        .lines()
        .map(|l| {
            if l.contains(&needle) {
                entry.clone()
            } else {
                l.to_owned()
            }
        })
        .collect();
    std::fs::write(&manifest, lines.join("\n") + "\n").unwrap_or_else(|e| panic!("{e}"));
}

/// The illustrative bundle with `extractor` and the routes on its verdict.
fn bundle_with(dir: &Path, extractor: &str) -> PathBuf {
    let out = dir.join("bundle");
    copy_dir(&bundle_dir(), &out);
    edit(&out, "profile.yaml", |s| {
        s.replacen("\ncredentials:", &format!("\ncredentials:{extractor}"), 1)
    });
    edit(&out, "routes/conditions.yaml", |s| {
        s.replacen(
            "  # --- Auth verdicts.",
            &format!("{ROUTES}\n  # --- Auth verdicts."),
            1,
        )
    });
    out
}

fn configure(extractor: &'static str) -> Configure {
    Box::new(move |c: &mut NodeConfig, dir: &Path| {
        let bundle = bundle_with(dir, extractor);
        c.catalog
            .bundles
            .insert(PROFILE.into(), BundleLocation::Path(bundle));
        c.catalog.ntlm_personas.insert(
            "illustrative-ntlm".into(),
            crate_dir().join("tests/fixtures/svc-windows/illustrative-ntlm-fs-store.yaml"),
        );
        c.catalog
            .ntlm_by_profile
            .insert("illustrative-gateway".into(), "illustrative-ntlm".into());
        c.http.ntlm_verdict_mechanisms = vec!["ntlm".into()];
    })
}

fn client(password: &str) -> NtlmClient {
    NtlmClient::new(
        "admin",
        "RETAIL",
        password,
        ClientMode::NtlmV2,
        NegotiateFlags(0xe208_8297),
    )
}

/// One request of a keep-alive connection; the answer as text.
async fn whoami(s: &mut TcpStream, authorization: Option<&str>) -> String {
    let auth = authorization.map_or_else(String::new, |a| format!("Authorization: {a}\r\n"));
    let request = format!("GET /api/whoami HTTP/1.1\r\nHost: {HOST}\r\n{auth}\r\n");
    s.write_all(request.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    String::from_utf8_lossy(&read_response(s).await).into_owned()
}

fn status(answer: &str) -> &str {
    answer.lines().next().unwrap_or_default()
}

fn header<'a>(answer: &'a str, name: &str) -> Option<&'a str> {
    answer
        .lines()
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(": "))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// Negotiate, then authenticate: the two answers.
async fn handshake(s: &mut TcpStream, password: &str) -> (String, String) {
    let mut ntlm = client(password);
    let first = whoami(
        s,
        Some(&format!("NTLM {}", STANDARD.encode(ntlm.negotiate()))),
    )
    .await;
    let challenge = header(&first, "WWW-Authenticate")
        .and_then(|v| v.strip_prefix("NTLM "))
        .and_then(|t| STANDARD.decode(t).ok())
        .unwrap_or_else(|| panic!("no challenge in {first}"));
    let message = ntlm
        .authenticate(&challenge)
        .unwrap_or_else(|e| panic!("authenticate: {e}"));
    let second = whoami(s, Some(&format!("NTLM {}", STANDARD.encode(message)))).await;
    (first, second)
}

async fn profile_routes_follow_the_exchange(extractor: &'static str) {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(configure(extractor)),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.addr(DECOY_IP, 80);
    let connect = || async move {
        TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
    };

    // No credential: no verdict.
    let mut s = connect().await;
    let anonymous = whoami(&mut s, None).await;
    assert_eq!(status(&anonymous), "HTTP/1.1 401 Unauthorized");
    assert_eq!(
        header(&anonymous, "WWW-Authenticate"),
        Some("Basic realm=\"Demo Gateway\"")
    );

    // The right password: the profile sees the leg go on, then the accepted account.
    let (first, second) = handshake(&mut s, "correct-horse").await;
    assert_eq!(status(&first), "HTTP/1.1 401 Unauthorized", "{first}");
    let token = header(&first, "WWW-Authenticate").and_then(|v| v.strip_prefix("NTLM "));
    assert!(token.is_some(), "{first}");
    assert_eq!(header(&first, "X-Challenge"), token, "{first}");
    assert_eq!(status(&second), "HTTP/1.1 200 OK", "{second}");
    assert!(second.ends_with("(admin)\n"), "{second}");

    // A wrong one, on a new connection.
    drop(s);
    let mut s = connect().await;
    let (_, refused) = handshake(&mut s, "wrong-password").await;
    assert_eq!(status(&refused), "HTTP/1.1 403 Forbidden", "{refused}");
    assert_eq!(header(&refused, "X-Verdict"), Some("rejected admin"));

    // A token that does not decode.
    drop(s);
    let mut s = connect().await;
    let junk = whoami(&mut s, Some("NTLM AAAA")).await;
    assert_eq!(status(&junk), "HTTP/1.1 400 Bad Request", "{junk}");
    drop(s);

    let events = farm.wait_summaries(3).await;
    assert_events_valid(&events);
    // Each exchange that completed is one credential: the exchange's own, never the header.
    let credentials = of_dataset(&events, "rshoney.credential");
    assert_eq!(credentials.len(), 2, "{credentials:?}");
    for c in &credentials {
        assert_eq!(
            c.pointer("/user/name").and_then(|v| v.as_str()),
            Some("admin"),
            "{c}"
        );
    }
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_external_extractor_follows_the_ntlm_exchange() {
    profile_routes_follow_the_exchange(EXTERNAL).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extractor_of_the_mechanism_is_decided_by_the_exchange_not_the_accounts() {
    profile_routes_follow_the_exchange(FIELDS).await;

    // Another scheme's header never reaches the honey accounts through this mechanism.
    let farm = Farm::start(FarmOpts {
        configure: Some(configure(FIELDS)),
        ..FarmOpts::default()
    })
    .await;
    let mut s = TcpStream::connect(farm.addr(DECOY_IP, 80))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let other = whoami(&mut s, Some("Bearer abc")).await;
    assert_eq!(status(&other), "HTTP/1.1 400 Bad Request", "{other}");
}

// ---------------------------------------------------------------------------------------------
// Digest
// ---------------------------------------------------------------------------------------------

/// A Digest extractor on `/secure`.
const DIGEST: &str = r#"
  - id: digest
    when: { path: { equals: /secure } }
    mechanism: http-digest
    scheme:
      digest:
        realm: "gw"
        algorithms: [md5]
        nonce: { bytes: 16, encoding: hex, lifetime_secs: 300 }
"#;

const DIGEST_ROUTES: &str = r#"
  - id: secure-ok
    layer: framework
    match: { exact: { method: GET, target: /secure } }
    priority: 4
    when: { auth: { state: accepted, extractor: digest } }
    response:
      status: HTTP/1.1 200 OK
      headers:
        - [Content-Length, "0"]
  - id: secure-rejected
    layer: framework
    match: { exact: { method: GET, target: /secure } }
    priority: 3
    when: { auth: { state: rejected, extractor: digest } }
    response:
      status: HTTP/1.1 403 Forbidden
      headers:
        - [Content-Length, "0"]
  - id: secure
    layer: framework
    match: { exact: { method: GET, target: /secure } }
    priority: 2
    response:
      status: HTTP/1.1 401 Unauthorized
      headers:
        - [WWW-Authenticate, 'Digest realm="gw", qop="auth", nonce="${auth.challenge}"']
        - [Content-Length, "0"]
"#;

/// `Authorization` of a client that knows `password` (RFC 7616, MD5, `qop=auth`).
fn digest_header(user: &str, password: &str, nonce: &str, target: &str) -> String {
    use md5::{Digest as _, Md5};
    let h = |s: String| hex::encode(Md5::digest(s.as_bytes()));
    let ha1 = h(format!("{user}:gw:{password}"));
    let ha2 = h(format!("GET:{target}"));
    let response = h(format!("{ha1}:{nonce}:00000001:0a4f113b:auth:{ha2}"));
    format!(
        "Digest username=\"{user}\", realm=\"gw\", nonce=\"{nonce}\", uri=\"{target}\", \
         qop=auth, nc=00000001, cnonce=\"0a4f113b\", response=\"{response}\""
    )
}

async fn get_with(s: &mut TcpStream, target: &str, authorization: Option<&str>) -> String {
    let auth = authorization.map_or_else(String::new, |a| format!("Authorization: {a}\r\n"));
    let request = format!("GET {target} HTTP/1.1\r\nHost: {HOST}\r\n{auth}\r\n");
    s.write_all(request.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    String::from_utf8_lossy(&read_response(s).await).into_owned()
}

/// A Digest login with the honey account's password is accepted, a wrong one is refused,
/// whether the profile's extractor reads it or only the wire engine does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn digest_logins_are_verified_against_the_honey_accounts() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir: &Path| {
            let out = dir.join("bundle");
            copy_dir(&bundle_dir(), &out);
            edit(&out, "profile.yaml", |s| {
                s.replacen("\ncredentials:", &format!("\ncredentials:{DIGEST}"), 1)
            });
            edit(&out, "routes/conditions.yaml", |s| {
                s.replacen(
                    "  # --- Auth verdicts.",
                    &format!("{DIGEST_ROUTES}\n  # --- Auth verdicts."),
                    1,
                )
            });
            c.catalog
                .bundles
                .insert(PROFILE.into(), BundleLocation::Path(out));
        })),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.addr(DECOY_IP, 80);
    let connect = || async move {
        TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let mut s = connect().await;
    let challenge = get_with(&mut s, "/secure", None).await;
    assert_eq!(
        status(&challenge),
        "HTTP/1.1 401 Unauthorized",
        "{challenge}"
    );
    let nonce = header(&challenge, "WWW-Authenticate")
        .and_then(|v| v.split("nonce=\"").nth(1))
        .and_then(|v| v.split('"').next())
        .unwrap_or_else(|| panic!("no nonce: {challenge}"))
        .to_owned();

    // The profile's extractor: right and wrong password.
    let right = digest_header("admin", "correct-horse", &nonce, "/secure");
    let ok = get_with(&mut s, "/secure", Some(&right)).await;
    assert_eq!(status(&ok), "HTTP/1.1 200 OK", "{ok}");
    let wrong = digest_header("admin", "battery-staple", &nonce, "/secure");
    let refused = get_with(&mut s, "/secure", Some(&wrong)).await;
    assert_eq!(status(&refused), "HTTP/1.1 403 Forbidden", "{refused}");
    // A path no extractor reads: the wire engine captures it, the farm verifies it.
    let right = digest_header("admin", "correct-horse", &nonce, "/elsewhere");
    let _ = get_with(&mut s, "/elsewhere", Some(&right)).await;
    let wrong = digest_header("admin", "battery-staple", &nonce, "/elsewhere2");
    let _ = get_with(&mut s, "/elsewhere2", Some(&wrong)).await;
    drop(s);

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let results: Vec<(String, String)> = of_dataset(&events, "rshoney.credential")
        .into_iter()
        .map(|e| {
            let at = |p: &str| e.pointer(p).and_then(|v| v.as_str()).unwrap_or_default();
            (
                at("/rshoney/credential/mechanism").to_owned(),
                at("/rshoney/credential/result").to_owned(),
            )
        })
        .collect();
    // One event for each request that carried a credential, never two for one.
    assert_eq!(
        results.iter().map(|(_, r)| r.as_str()).collect::<Vec<_>>(),
        ["accepted", "rejected", "accepted", "rejected"],
        "{results:?}"
    );
    farm.stop().await;
}

/// What a handshake settled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub suite: String,
    pub group: String,
    pub alpn: Option<String>,
}

/// A TLS 1.3 handshake over `io` offering AES-128-GCM before ChaCha20, and x25519 before the
/// NIST curves: the servers differ in whose order they follow and in the groups they hold. The
/// client is the ring one, as in the other tests: it offers no post-quantum group.
#[allow(deprecated)]
pub(crate) async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    alpn: &[&[u8]],
) -> (tokio_rustls::client::TlsStream<S>, Negotiated) {
    let mut provider = ring::default_provider();
    provider.cipher_suites = vec![
        ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let provider = Arc::new(provider);
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("{e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap_or_else(|e| panic!("{e}"))
        .to_owned();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await
        .unwrap_or_else(|e| panic!("TLS handshake: {e}"));
    let c = tls.get_ref().1;
    let negotiated = Negotiated {
        suite: c
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
            .unwrap_or_default(),
        group: c
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_default(),
        alpn: c
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
    };
    (tls, negotiated)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_captured_web_server_tls_personas_are_served_over_https() {
    // Apache follows its own suite order, nginx and the WordPress image the client's; only
    // nginx offers h2.
    for (persona, suite, alpn) in [
        (
            "apache-httpd/2.4.72",
            "TLS13_CHACHA20_POLY1305_SHA256",
            "http/1.1",
        ),
        ("nginx/1.30.9", "TLS13_AES_128_GCM_SHA256", "h2"),
        ("wordpress/7.2.0", "TLS13_AES_128_GCM_SHA256", "http/1.1"),
    ] {
        let mut farm = Farm::start(FarmOpts {
            configure: Some(Box::new(move |c: &mut NodeConfig, _| {
                // The name the decoy's HTTPS surface asks for.
                c.catalog.tls_personas.insert(
                    "illustrative-modern".into(),
                    crate_dir().join(format!("../../profiles/tls/{persona}/persona.yaml")),
                );
            })),
            ..FarmOpts::default()
        })
        .await;
        let addr = farm.https_addr();
        let connect = || async move {
            TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let (tls, got) = negotiate(connect().await, &[b"h2", b"http/1.1"]).await;
        assert_eq!(
            got,
            Negotiated {
                suite: suite.into(),
                group: "X25519".into(),
                alpn: Some(alpn.into()),
            },
            "{persona}"
        );
        drop(tls);
        // The profile is served inside it.
        let (mut tls, _) = negotiate(connect().await, &[b"http/1.1"]).await;
        tls.write_all(&get_request("/favicon.ico"))
            .await
            .unwrap_or_else(|e| panic!("{persona}: {e}"));
        assert_eq!(
            read_response(&mut tls).await,
            golden("favicon.http"),
            "{persona}"
        );
        drop(tls);
        farm.stop().await;
    }
}

/// A client that posts logins and leaves: each password is in one credential event and in no
/// other, the domain is split as the profile splits it, and the requests that could not be
/// answered are marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logins_of_a_client_that_left_are_recorded_and_not_executed() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let passwords: Vec<String> = (0..6).map(|i| format!("Form-Left-{i}x")).collect();
    let mut all = Vec::new();
    for password in &passwords {
        let body = format!("username=RETAIL%5Cann&password={password}");
        all.extend(post_form("/api/login", &body));
    }
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.set_nodelay(true).unwrap_or_else(|e| panic!("{e}"));
    s.write_all(&all).await.unwrap_or_else(|e| panic!("{e}"));
    drop(s);
    farm.wait_summaries(1).await;
    farm.stop().await;

    let events = farm.event_values();
    let holding = |dataset_name: &str, text: &str| {
        events
            .iter()
            .filter(|e| (dataset(e) == "rshoney.credential") == (dataset_name == "credential"))
            .filter(|e| e.to_string().contains(text))
            .count()
    };
    for password in &passwords {
        assert_eq!(
            holding("credential", password),
            1,
            "{password}: {events:#?}"
        );
        assert_eq!(holding("other", password), 0, "{password}: {events:#?}");
    }
    let requests = of_dataset(&events, "rshoney.http");
    assert_eq!(requests.len(), passwords.len(), "{events:#?}");
    let unanswered = requests
        .iter()
        .filter(|e| e.to_string().contains("\"answered\":false"))
        .count();
    assert!(unanswered >= 1, "{events:#?}");
    let logins = of_dataset(&events, "rshoney.credential");
    assert_eq!(logins.len(), passwords.len(), "{logins:#?}");
    for login in logins {
        let text = login.to_string();
        assert!(
            text.contains("\"ann\"") && text.contains("RETAIL"),
            "{text}"
        );
    }
}

// --- Published bundles, anomaly routes and the session's byte bound ------------------------------

/// A farm serving the published bundle `profiles/<name>` for a persona with the free facts
/// the bundle was compiled with, over HTTP; with `h2`, also over HTTPS with its captured
/// HTTP/2 persona.
async fn published(name: &'static str, h2: bool) -> Farm {
    let root = crate_dir().join("../../profiles").join(name);
    let version = name.rsplit('/').next().unwrap_or_default();
    let id = name.replace('/', "-");
    let profile = format!("{id}@{version}");
    let key = profile.clone();
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, dir: &Path| {
            let lab = std::fs::read_to_string(root.join("bundle/.lab/persona-illustrative.yaml"))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            // The lab's own address is not something an operator would write.
            let facts: String = lab
                .lines()
                .filter(|l| *l != "addresses:" && !l.starts_with("  server: "))
                .map(|l| format!("  {l}\n"))
                .collect();
            let fixture = std::fs::read_to_string(
                crate_dir().join("tests/fixtures/illustrative-persona-gw-edge-01.yaml"),
            )
            .unwrap_or_else(|e| panic!("{e}"));
            let head = fixture.split("accounts:").next().unwrap_or_default();
            let persona = dir.join("persona.yaml");
            std::fs::write(&persona, format!("{head}facts:\n{facts}"))
                .unwrap_or_else(|e| panic!("{e}"));
            for path in c.catalog.personas.values_mut() {
                path.clone_from(&persona);
            }
            c.catalog
                .bundles
                .insert(key, BundleLocation::Path(root.join("bundle")));
            if h2 {
                c.catalog.h2_personas.insert(
                    "published".into(),
                    crate_dir().join(format!("../../profiles/h2/{name}/persona.yaml")),
                );
                c.catalog.h2_by_profile.insert(id, "published".into());
            }
        })),
        decoys_from: Some(Box::new(move |fleet: &Fleet| {
            let mut surfaces = vec![Fleet::surface_http()];
            if h2 {
                surfaces.push(Fleet::surface_https());
            }
            let mut decoy = fleet.decoy_with(&fleet.decoy, DECOY_IP, surfaces);
            for binding in &mut decoy.profiles {
                binding.profile = profile.parse().unwrap_or_else(|e| panic!("{e:?}"));
                binding.vuln_packs.clear();
            }
            vec![decoy]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// Status, header fields (sorted; `Date` without its value, those HTTP/2 forbids left out)
/// and body of an answer.
type Seen = (u16, Vec<(String, String)>, Vec<u8>);

fn comparable(fields: impl Iterator<Item = (String, String)>) -> Vec<(String, String)> {
    const FORBIDDEN: [&str; 5] = [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ];
    let mut out: Vec<(String, String)> = fields
        .map(|(n, v)| (n.to_ascii_lowercase(), v))
        .filter(|(n, _)| !FORBIDDEN.contains(&n.as_str()))
        .map(|(n, v)| {
            let v = if n == "date" { String::new() } else { v };
            (n, v)
        })
        .collect();
    out.sort();
    out
}

/// The HTTP/1.1 keep-alive form of a request, which is the form an HTTP/2 request takes.
async fn over_http11(farm: &Farm, method: &str, path: &str) -> Seen {
    use tokio::io::AsyncReadExt as _;
    let mut tls = tls_connect(farm.https_addr(), &[b"http/1.1"]).await;
    let request =
        format!("{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: keep-alive\r\n\r\n");
    tls.write_all(request.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let answer = if method == "HEAD" {
        // Everything that comes: a body after the head would be seen.
        let mut got = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let wait = std::time::Duration::from_secs(2);
            match tokio::time::timeout(wait, tls.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => got.extend_from_slice(&chunk[..n]),
                _ => break got,
            }
        }
    } else {
        read_response(&mut tls).await
    };
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("{method} {path}: {answer:?}"));
    let head = String::from_utf8_lossy(&answer[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("{head}"));
    let fields = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_owned(), v.trim().to_owned()));
    (status, comparable(fields), answer[end + 4..].to_vec())
}

async fn over_http2(farm: &Farm, method: &str, path: &str) -> Seen {
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    let (client, connection) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(connection);
    let mut client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    let request = http::Request::builder()
        .method(method)
        .uri(format!("https://{HOST}{path}"))
        .body(())
        .unwrap_or_else(|e| panic!("{e}"));
    let (response, _) = client
        .send_request(request, true)
        .unwrap_or_else(|e| panic!("{e}"));
    let response = response.await.unwrap_or_else(|e| panic!("{e}"));
    let status = response.status().as_u16();
    let fields = comparable(response.headers().iter().map(|(n, v)| {
        (
            n.as_str().to_owned(),
            String::from_utf8_lossy(v.as_bytes()).into_owned(),
        )
    }));
    let mut body = response.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap_or_else(|e| panic!("{method} {path}: {e}"));
        let _ = body.flow_control().release_capacity(chunk.len());
        got.extend_from_slice(&chunk);
    }
    drop(client);
    driver.abort();
    (status, fields, got)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn published_bundles_answer_http2_as_they_answer_http11() {
    for name in ["nginx/1.28.3", "apache-httpd/2.4.72"] {
        let mut farm = published(name, true).await;
        for (method, path, status) in [
            ("GET", "/", 200),
            ("GET", "/assets/css/site.css", 200),
            ("GET", "/no-such-page.html", 404),
            ("GET", "/zz-never-captured-7f3a", 404),
            ("HEAD", "/", 200),
        ] {
            let one = over_http11(&farm, method, path).await;
            let two = over_http2(&farm, method, path).await;
            assert_eq!(one.0, status, "{name} {method} {path}: {:?}", one.1);
            assert_eq!(one.2.is_empty(), method == "HEAD", "{name} {method} {path}");
            assert_eq!(one, two, "{name} {method} {path}");
        }
        farm.stop().await;
    }
}

/// Routes compiled for bytes the engine could not delimit match what the farm shows the
/// runtime: a request line past the limit, and a head the reference's own timer ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anomaly_routes_of_a_published_bundle_are_reached_through_the_farm() {
    use tokio::io::AsyncReadExt as _;
    let mut farm = published("phpmyadmin/5.2.3", false).await;
    let long = format!("GET /{} HTTP/1.1\r\nHost: {HOST}\r\n\r\n", "a".repeat(9000));
    let answer = http_once(farm.http_addr(), long.as_bytes()).await;
    let answer = String::from_utf8_lossy(&answer);
    assert!(
        answer.starts_with("HTTP/1.1 414 Request-URI Too Long\r\n"),
        "{answer}"
    );
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {HOST}\r\n").as_bytes())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut timed = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        s.read_to_end(&mut timed),
    )
    .await;
    let timed = String::from_utf8_lossy(&timed);
    assert!(
        timed.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{timed}"
    );
    drop(s);
    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let requests = of_dataset(&events, "rshoney.http");
    for route in ["phpmyadmin.long-target.0", "phpmyadmin.idle-partial.0"] {
        assert!(
            requests.iter().any(|e| e.to_string().contains(route)),
            "{route}: {requests:?}"
        );
    }
    farm.stop().await;
}

/// The default farm with `limits.max_session_held_bytes: 40000`.
async fn farm_holding_40000_bytes() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir: &Path| {
            let out = dir.join("bundle");
            copy_dir(&bundle_dir(), &out);
            edit(&out, "profile.yaml", |s| {
                s.replacen("\nlimits:", "\nlimits:\n  max_session_held_bytes: 40000", 1)
            });
            c.catalog
                .bundles
                .insert(PROFILE.into(), BundleLocation::Path(out));
        })),
        ..FarmOpts::default()
    })
    .await
}

/// Requests of many header fields, each reset, then bodies the client never ends: past
/// `limits.max_session_held_bytes` they are cut or dropped, and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_holds_no_more_request_bytes_than_its_budget() {
    const RESET: usize = 15;
    const UPLOADS: usize = 4;
    let mut farm = farm_holding_40000_bytes().await;
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    let (client, connection) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(connection);
    let mut client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    let post = |fields: usize| {
        let mut request = http::Request::builder()
            .method("POST")
            .uri(format!("https://{HOST}/api/upload"))
            .header("content-type", "application/octet-stream");
        for i in 0..fields {
            request = request.header(format!("x-field-{i:03}"), "v".repeat(40));
        }
        request.body(()).unwrap_or_else(|e| panic!("{e}"))
    };
    let pause = std::time::Duration::from_millis(50);
    for _ in 0..RESET {
        let (_response, mut stream) = client
            .send_request(post(100), false)
            .unwrap_or_else(|e| panic!("{e}"));
        tokio::time::sleep(pause).await;
        stream.send_reset(h2::Reason::CANCEL);
        tokio::time::sleep(pause).await;
    }
    let mut open = Vec::new();
    for _ in 0..UPLOADS {
        let (response, mut stream) = client
            .send_request(post(0), false)
            .unwrap_or_else(|e| panic!("{e}"));
        stream
            .send_data(bytes::Bytes::from(vec![b'u'; 15_000]), false)
            .unwrap_or_else(|e| panic!("{e}"));
        open.push((response, stream));
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    // The client leaves with the streams open.
    driver.abort();
    let _ = driver.await;
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let recorded = of_dataset(&events, "rshoney.http").len();
    // The count an anomaly of the session states, first word of its detail.
    let detail = |code: &str| -> u64 {
        of_dataset(&events, "rshoney.anomaly")
            .iter()
            .filter_map(|e| e.pointer("/rshoney/anomaly"))
            .filter(|a| a["code"] == code)
            .filter_map(|a| a["detail"].as_str()?.split(' ').next()?.parse().ok())
            .next()
            .unwrap_or(0)
    };
    let dropped = detail("unanswered_requests_dropped");
    assert!(dropped > 0, "{events:?}");
    assert!(detail("held_bytes_dropped") > 0, "{events:?}");
    // Nothing is silently lost: each request is recorded or counted.
    assert_eq!(
        recorded as u64 + dropped,
        (RESET + UPLOADS) as u64,
        "{events:?}"
    );
    drop(open);
    farm.stop().await;
}

/// Reset uploads are kept until the session ends and are charged to its byte budget. However
/// many there are, a later login of the same connection keeps its password.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_uploads_leave_room_for_the_next_login() {
    let mut farm = farm_holding_40000_bytes().await;
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    let (client, connection) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(connection);
    let mut client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    let post = |path: &str| {
        http::Request::builder()
            .method("POST")
            .uri(format!("https://{HOST}{path}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(())
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let pause = std::time::Duration::from_millis(100);
    for _ in 0..6 {
        let (_response, mut stream) = client
            .send_request(post("/api/upload"), false)
            .unwrap_or_else(|e| panic!("{e}"));
        stream
            .send_data(bytes::Bytes::from(vec![b'u'; 8_000]), false)
            .unwrap_or_else(|e| panic!("{e}"));
        tokio::time::sleep(pause).await;
        stream.send_reset(h2::Reason::CANCEL);
        tokio::time::sleep(pause).await;
    }
    let (response, mut stream) = client
        .send_request(post("/api/login"), false)
        .unwrap_or_else(|e| panic!("{e}"));
    // Longer than the few hundred bytes a filled budget has left over.
    let login = format!(
        "username=admin&pad={}&password=Form-After-Resets-7",
        "a".repeat(2_000)
    );
    stream
        .send_data(bytes::Bytes::from(login), true)
        .unwrap_or_else(|e| panic!("{e}"));
    response.await.unwrap_or_else(|e| panic!("{e}"));
    drop(client);
    driver.abort();
    let _ = driver.await;
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let logins = of_dataset(&events, "rshoney.credential");
    assert_eq!(logins.len(), 1, "{events:?}");
    assert!(
        logins[0].to_string().contains("Form-After-Resets-7"),
        "{logins:?}"
    );
    // The budget was filled: not all of the reset uploads were kept.
    assert!(
        of_dataset(&events, "rshoney.anomaly")
            .iter()
            .any(|e| e.to_string().contains("unanswered_requests_dropped")),
        "{events:?}"
    );
    farm.stop().await;
}
