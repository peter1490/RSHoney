//! HTTP service: profile routes that depend on the farm's NTLM exchange, which the farm hands
//! to the profile runtime as a verdict. The profile is rsh-profile's illustrative bundle with
//! an extractor and two routes added to a copy.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsh_farm::config::{BundleLocation, NodeConfig};
use rsh_proto_ntlm::NegotiateFlags;
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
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
