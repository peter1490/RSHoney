//! One compile per rule of the compiler: a made-up server shows the behaviour the rule is
//! for, and the test reads the routes compiled from its captures.
//! UNVERIFIED — not captured from a reference system: the servers are made up.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::{Env, SystemEnv};
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::compiler::{Compiled, CompilerConfig, Source, compile};
use rsh_lab::corpus::load_set;
use rsh_lab::target::load_target;
use rsh_profile::spec::{ConditionSpec, MatchSpec, RouteSpec};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// What the made-up server is asked.
struct Asked {
    tls: bool,
    path: String,
    host: String,
    body: String,
}

/// Its answer: status line without the version, further header lines and body.
type Answer = (&'static str, String, String);

type Handler = Arc<dyn Fn(&Asked) -> Answer + Send + Sync>;

/// One request of a connection: read to the end of its head and of its declared body. Bytes
/// that never end a head are read until the client leaves.
async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, tls: bool, handler: Handler) {
    let mut received = Vec::new();
    let mut chunk = [0u8; 2048];
    let (head, body) = loop {
        if let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&received[..end]).into_owned();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if received.len() >= end + 4 + length {
                let body = String::from_utf8_lossy(&received[end + 4..end + 4 + length]);
                break (head, body.into_owned());
            }
        }
        match stream.read(&mut chunk).await {
            Ok(n) if n > 0 && received.len() < 64 * 1024 => {
                received.extend_from_slice(&chunk[..n]);
            }
            _ => return,
        }
    };
    let asked = Asked {
        tls,
        path: head.split(' ').nth(1).unwrap_or("/").to_owned(),
        host: head
            .lines()
            .find_map(|l| l.strip_prefix("Host: "))
            .unwrap_or_default()
            .to_owned(),
        body,
    };
    let (status, headers, body) = handler(&asked);
    // A handler that names a transfer coding has written the body in it already.
    let length = if headers.contains("Transfer-Encoding:") {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\nServer: lab-demo/2.4\r\n{headers}Content-Type: text/html\r\n\
         {length}Connection: close\r\n\r\n{body}"
    );
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The server, in clear and over TLS, on two loopback ports.
async fn start(handler: Handler) -> (SocketAddr, SocketAddr) {
    // The provider names its post-quantum key exchange as deprecated; a test has no use for it.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified =
        rcgen::generate_simple_self_signed(vec!["www.example.test".to_owned()]).unwrap();
    let certificate: CertificateDer<'static> = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let clear = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addrs = (clear.local_addr().unwrap(), secure.local_addr().unwrap());
    let in_clear = handler.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = clear.accept().await {
            tokio::spawn(serve_one(stream, false, in_clear.clone()));
        }
    });
    tokio::spawn(async move {
        while let Ok((stream, _)) = secure.accept().await {
            let (acceptor, handler) = (acceptor.clone(), handler.clone());
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    serve_one(stream, true, handler).await;
                }
            });
        }
    });
    addrs
}

/// A probe of one request, read until the server closes.
fn probe(id: &str, class: &str, over_tls: bool, payload: &str) -> String {
    let tags = if class.is_empty() {
        String::new()
    } else {
        format!("    tags: [\"class:{class}\"]\n")
    };
    let surface = if over_tls {
        "    transport: tls\n    service: https\n"
    } else {
        ""
    };
    format!(
        "  - id: {id}\n{tags}{surface}    steps:\n      - send: '{payload}'\n      \
         - recv: {{ until: close, timeout_ms: 3000 }}\n"
    )
}

fn get(id: &str, class: &str, over_tls: bool, path: &str) -> String {
    probe(
        id,
        class,
        over_tls,
        &format!(r"GET {path} HTTP/1.1\r\nHost: {{{{target.host}}}}\r\n\r\n"),
    )
}

fn post(id: &str, path: &str, body: &str) -> String {
    probe(
        id,
        "",
        false,
        &format!(
            r"POST {path} HTTP/1.1\r\nHost: {{{{target.host}}}}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {{{{len:body}}}}\r\n\r\n{{{{begin:body}}}}{body}{{{{end:body}}}}"
        ),
    )
}

/// Captures `probes` from the server and compiles them.
async fn compiled(handler: Handler, probes: &[String], facts: &str) -> Compiled {
    compiled_with(handler, probes, facts, false).await
}

/// [`compiled`], leaving out the probes that do not compile when `partial`.
async fn compiled_with(
    handler: Handler,
    probes: &[String],
    facts: &str,
    partial: bool,
) -> Compiled {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let (clear, secure) = start(handler).await;
    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("illustrative-rules");
    std::fs::create_dir_all(&corpus).unwrap();
    std::fs::write(
        corpus.join("set.yaml"),
        format!(
            "set: illustrative-rules\nversion: 1\nformat: 2\n\
             defaults: {{ transport: tcp, service: http }}\nprobes:\n{}",
            probes.concat()
        ),
    )
    .unwrap();
    let target = dir.path().join("target.yaml");
    std::fs::write(
        &target,
        format!(
            "ref: illustrative-rules\nvariant: A\nhost: www.example.test\nfacts: {facts}\n\
             services:\n  http: {{ host: 127.0.0.1, port: {} }}\n  \
             https: {{ host: 127.0.0.1, port: {}, sni: www.example.test }}\n",
            clear.port(),
            secure.port()
        ),
    )
    .unwrap();
    let captured = captured(&corpus, &target, dir.path(), env.clone()).await;
    let dirs = vec![captured];
    let analysis = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(analysis.verdict.ok, "{:#?}", analysis.issues);
    let path = dir.path().join("analysis.json");
    std::fs::write(&path, serde_json::to_vec(&analysis).unwrap()).unwrap();
    let sources = vec![Source::load(&path, &dirs).unwrap()];
    let mut config = CompilerConfig::default();
    config.profile.vendor = Some("Illustrative".into());
    config.profile.name = Some("Rules".into());
    config.profile.version = Some("0".into());
    config.profile.build = Some("test".into());
    config.tls_persona = Some("nginx/1.30.9".into());
    config.partial = partial;
    compile(&sources, &config, env)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
}

async fn captured(corpus: &Path, target: &Path, dir: &Path, env: Arc<dyn Env>) -> PathBuf {
    let mut options = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "immediate".into(),
        note: None,
    });
    options.reps = 3;
    capture(
        &load_set(corpus).unwrap(),
        &load_target(target).unwrap(),
        &options,
        env,
        &dir.join("captures"),
    )
    .await
    .unwrap()
}

/// The routes keyed on exactly `target`.
fn exact<'a>(c: &'a Compiled, target: &str) -> Vec<&'a RouteSpec> {
    c.routes
        .iter()
        .filter(|r| matches!(&r.matcher, MatchSpec::Exact(e) if e.target.0 == target.as_bytes()))
        .collect()
}

/// Everything `route` requires.
fn conditions(route: &RouteSpec) -> Vec<ConditionSpec> {
    match &route.when {
        Some(ConditionSpec::All(all)) => all.clone(),
        Some(one) => vec![one.clone()],
        None => Vec::new(),
    }
}

fn surface_of(route: &RouteSpec) -> Vec<bool> {
    conditions(route)
        .iter()
        .filter_map(|c| match c {
            ConditionSpec::Tls(tls) => Some(*tls),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_surface_keeps_its_own_answer() {
    let handler: Handler = Arc::new(|a: &Asked| match a.path.as_str() {
        "/surface" => {
            let body = if a.tls {
                "<p>sealed</p>\n"
            } else {
                "<p>clear</p>\n"
            };
            ("200 OK", String::new(), body.to_owned())
        }
        "/dir" => {
            let scheme = if a.tls { "https" } else { "http" };
            let location = format!("Location: {scheme}://{}/dir/\r\n", a.host);
            (
                "301 Moved Permanently",
                location,
                "<p>moved</p>\n".to_owned(),
            )
        }
        // In clear, a move to the same resource over TLS.
        "/secure" if !a.tls => {
            let location = format!("Location: https://{}/secure\r\n", a.host);
            ("302 Found", location, String::new())
        }
        _ => ("200 OK", String::new(), "<p>page</p>\n".to_owned()),
    });
    let probes = [
        get("surface-clear", "", false, "/surface"),
        get("surface-tls", "", true, "/surface"),
        get("dir-clear", "", false, "/dir"),
        get("page-clear", "", false, "/page"),
        get("secure-clear", "", false, "/secure"),
    ];
    let c = compiled(handler, &probes, "{}").await;
    // The same request answered differently: the TLS condition tells the two apart. One of
    // the two routes may be left unconditioned, as what answers when the other does not.
    let both = exact(&c, "/surface");
    assert_eq!(both.len(), 2, "{both:#?}");
    assert!(both.iter().any(|r| !surface_of(r).is_empty()), "{both:#?}");
    // A redirect naming `http://`, asked in clear only: not an answer over TLS.
    let dir = exact(&c, "/dir");
    assert_eq!(dir.len(), 1);
    assert_eq!(surface_of(dir[0]), [false], "{:#?}", dir[0].when);
    // Served over TLS, this redirect would send the client back where it is.
    let secure = exact(&c, "/secure");
    assert_eq!(secure.len(), 1);
    assert_eq!(surface_of(secure[0]), [false], "{:#?}", secure[0].when);
    // A page that names no scheme is served on both.
    let page = exact(&c, "/page");
    assert_eq!(page.len(), 1);
    assert!(surface_of(page[0]).is_empty(), "{:#?}", page[0].when);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_rules_that_claim_the_same_requests_the_larger_family_is_kept() {
    let handler: Handler = Arc::new(|a: &Asked| {
        if a.path.starts_with("/y-") {
            ("410 Gone", String::new(), "<p>gone</p>\n".to_owned())
        } else {
            (
                "404 Not Found",
                String::new(),
                "<p>nothing</p>\n".to_owned(),
            )
        }
    });
    // By name `gone` comes first; by size `missing` does.
    let mut probes: Vec<String> = ["y-one", "y-two", "y-three"]
        .iter()
        .map(|p| get(p, "gone", false, &format!("/{p}")))
        .collect();
    probes.extend(
        ["x-one", "x-two", "x-three", "x-four", "x-five"]
            .iter()
            .map(|p| get(p, "missing", false, &format!("/{p}"))),
    );
    let c = compiled(handler, &probes, "{}").await;
    let proposal = |family: &str| {
        c.report
            .proposals
            .iter()
            .find(|p| p.kind == "class" && p.family == family)
            .unwrap_or_else(|| panic!("no proposal for {family}: {:#?}", c.report.proposals))
    };
    assert!(proposal("missing").accepted, "{:#?}", proposal("missing"));
    let gone = proposal("gone");
    assert!(!gone.accepted, "{gone:#?}");
    assert!(
        gone.reason
            .contains("same conditions and answers differently"),
        "{}",
        gone.reason
    );
    let rules = c
        .routes
        .iter()
        .filter(|r| matches!(r.matcher, MatchSpec::Class(_)))
        .count();
    assert_eq!(rules, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_rule_learned_from_redirects_answers_an_unknown_path_with_a_loop() {
    // Four directories are moved to their path plus `/`; four old pages are moved to one page
    // nobody captured.
    let handler: Handler = Arc::new(|a: &Asked| {
        let moved = |to: String| {
            (
                "301 Moved Permanently",
                format!("Location: http://{}{to}\r\n", a.host),
                "<p>moved</p>\n".to_owned(),
            )
        };
        if ["/alpha", "/beta", "/gamma", "/delta"].contains(&a.path.as_str()) {
            moved(format!("{}/", a.path))
        } else if a.path.starts_with("/old/") {
            moved("/new".to_owned())
        } else {
            (
                "404 Not Found",
                String::new(),
                "<p>nothing</p>\n".to_owned(),
            )
        }
    });
    let mut probes: Vec<String> = ["alpha", "beta", "gamma", "delta"]
        .iter()
        .map(|p| get(p, "directory", false, &format!("/{p}")))
        .collect();
    probes.extend(
        ["one", "two", "three", "four"]
            .iter()
            .map(|p| get(p, "moved", false, &format!("/old/{p}"))),
    );
    let c = compiled(handler, &probes, "{}").await;
    assert!(c.report.errors.is_empty(), "{:#?}", c.report.errors);
    let reason = |kind: &str, family: &str| {
        let p = c
            .report
            .proposals
            .iter()
            .find(|p| p.kind == kind && p.family == family)
            .unwrap_or_else(|| panic!("no {kind} {family}: {:#?}", c.report.proposals));
        assert!(!p.accepted, "{p:#?}");
        p.reason.clone()
    };
    // Any path would be called a directory.
    for (kind, family) in [("class", "directory"), ("parametric", "/{p}a")] {
        let why = reason(kind, family);
        assert!(why.contains("captured directories"), "{kind}: {why}");
    }
    // The answer to `/new` would again be a move to `/new`.
    let why = reason("class", "moved");
    assert!(why.contains("answered by the same rule again"), "{why}");
    let generalised: Vec<&RouteSpec> = c
        .routes
        .iter()
        .filter(|r| matches!(r.matcher, MatchSpec::Class(_)))
        .collect();
    assert!(generalised.is_empty(), "{generalised:#?}");
    // Under `/old/` the move leaves the rule, so that one stays.
    assert!(
        c.report
            .proposals
            .iter()
            .any(|p| p.family == "/old/{p}" && p.accepted),
        "{:#?}",
        c.report.proposals
    );
    // Each captured directory keeps its own answer.
    for p in ["/alpha", "/beta", "/gamma", "/delta"] {
        assert_eq!(exact(&c, p).len(), 1, "{p}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_learned_on_one_surface_stays_there_when_the_other_answers_otherwise() {
    // Missing in clear, refused over TLS.
    let handler: Handler = Arc::new(|a: &Asked| {
        if a.tls {
            (
                "400 Bad Request",
                String::new(),
                "<p>refused</p>\n".to_owned(),
            )
        } else {
            (
                "404 Not Found",
                String::new(),
                "<p>nothing</p>\n".to_owned(),
            )
        }
    });
    // Over TLS, paths alike in shape only. In clear, a class of missing paths, one of which
    // (`/q-two`) is also asked over TLS.
    let mut probes: Vec<String> = ["one", "two", "three", "four"]
        .iter()
        .map(|n| get(&format!("a-tls-{n}"), "", true, &format!("/q-{n}")))
        .collect();
    probes.extend(
        ["/c-one", "/c-two", "/c-three", "/c-four", "/q-two"]
            .iter()
            .enumerate()
            .map(|(i, path)| get(&format!("b-clear-{i}"), "missing", false, path)),
    );
    let c = compiled(handler, &probes, "{}").await;
    let surfaces = |parametric: bool| {
        c.routes
            .iter()
            .filter(|r| match r.matcher {
                MatchSpec::Parametric(_) => parametric,
                MatchSpec::Class(_) => !parametric,
                _ => false,
            })
            .map(surface_of)
            .collect::<Vec<_>>()
    };
    assert_eq!(surfaces(false), [vec![false]], "{:#?}", c.routes);
    assert_eq!(surfaces(true), [vec![true]], "{:#?}", c.routes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_class_answered_mostly_one_way_keeps_that_way_as_its_rule() {
    // Missing pages, and among them two missing API routes with an answer of their own.
    let handler: Handler = Arc::new(|a: &Asked| {
        let body = if a.path.starts_with("/api/") {
            "{\"code\":\"no_route\"}\n"
        } else {
            "<p>nothing</p>\n"
        };
        ("404 Not Found", String::new(), body.to_owned())
    });
    let probes: Vec<String> = [
        "/a-one", "/a-two", "/a-three", "/a-four", "/a-five", "/api/one", "/api/two",
    ]
    .iter()
    .enumerate()
    .map(|(i, path)| get(&format!("p{i}"), "missing", false, path))
    .collect();
    let c = compiled(handler, &probes, "{}").await;
    assert!(c.report.errors.is_empty(), "{:#?}", c.report.errors);
    let most = c
        .report
        .proposals
        .iter()
        .find(|p| p.family == "missing answered mostly")
        .unwrap_or_else(|| panic!("{:#?}", c.report.proposals));
    assert!(most.accepted, "{most:#?}");
    assert_eq!(most.members.len(), 5);
    // The API probes keep their own answer, and the rule does not claim their shape.
    assert_eq!(most.exceptions.len(), 2, "{most:#?}");
    assert!(!most.exclusions.is_empty(), "{most:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_majority_rule_says_that_something_exists() {
    // Five spellings that lead to the index, and two that lead nowhere. A rule for the index
    // alone would hand it to every path nobody asked.
    let handler: Handler = Arc::new(|a: &Asked| {
        if a.path.starts_with("/no/") {
            (
                "404 Not Found",
                String::new(),
                "<p>nothing</p>\n".to_owned(),
            )
        } else {
            ("200 OK", String::new(), "<p>home</p>\n".to_owned())
        }
    });
    let probes: Vec<String> = [
        "/a-one", "/a-two", "/a-three", "/a-four", "/a-five", "/no/one", "/no/two",
    ]
    .iter()
    .enumerate()
    .map(|(i, path)| get(&format!("p{i}"), "spelled", false, path))
    .collect();
    let c = compiled(handler, &probes, "{}").await;
    assert!(c.report.errors.is_empty(), "{:#?}", c.report.errors);
    assert!(
        c.report
            .proposals
            .iter()
            .all(|p| p.family != "spelled answered mostly"),
        "{:#?}",
        c.report.proposals
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_missing_page_rules_that_differ_by_surface_are_both_kept() {
    let handler: Handler = Arc::new(|a: &Asked| {
        let body = if a.tls {
            "<p>sealed</p>\n"
        } else {
            "<p>clear</p>\n"
        };
        ("404 Not Found", String::new(), body.to_owned())
    });
    let mut probes = Vec::new();
    for (class, over_tls, letter) in [("clear-miss", false, "c"), ("tls-miss", true, "t")] {
        for n in ["one", "two", "three", "four"] {
            let path = format!("/{letter}-{n}");
            probes.push(get(&format!("{letter}{n}"), class, over_tls, &path));
        }
    }
    let c = compiled(handler, &probes, "{}").await;
    let mut surfaces: Vec<Vec<bool>> = c
        .routes
        .iter()
        .filter(|r| matches!(r.matcher, MatchSpec::Class(_)))
        .map(surface_of)
        .collect();
    surfaces.sort();
    assert_eq!(
        surfaces,
        [vec![false], vec![true]],
        "{:#?}",
        c.report.proposals
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paths_with_a_malformed_escape_have_their_own_rule() {
    let handler: Handler = Arc::new(|a: &Asked| {
        if a.path.contains('%') {
            ("400 Bad Request", String::new(), "<p>bad</p>\n".to_owned())
        } else {
            (
                "404 Not Found",
                String::new(),
                "<p>nothing</p>\n".to_owned(),
            )
        }
    });
    let mut probes: Vec<String> = [("a", "/%zz-a"), ("b", "/b%q1"), ("c", "/c%2")]
        .iter()
        .map(|(id, path)| get(&format!("bad-{id}"), "bad-uri", false, path))
        .collect();
    probes.extend(
        ["one", "two", "three", "four"]
            .iter()
            .map(|p| get(&format!("missing-{p}"), "missing", false, &format!("/{p}"))),
    );
    let c = compiled(handler, &probes, "{}").await;
    let rule = |family: &str| {
        let proposal = c
            .report
            .proposals
            .iter()
            .find(|p| p.kind == "class" && p.family == family)
            .unwrap_or_else(|| panic!("no proposal for {family}: {:#?}", c.report.proposals));
        assert!(proposal.accepted, "{proposal:#?}");
        let route = c.routes.iter().find(|r| r.id == proposal.route).unwrap();
        conditions(route)
    };
    let escape = |c: &ConditionSpec| matches!(c, ConditionSpec::Path(m) if m.regex.is_some());
    assert!(rule("bad-uri").iter().any(escape), "{:#?}", rule("bad-uri"));
    assert!(
        rule("missing")
            .iter()
            .any(|c| matches!(c, ConditionSpec::Not(x) if escape(x))),
        "{:#?}",
        rule("missing")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_waits_for_a_line_is_compiled_as_reading_junk() {
    let handler: Handler =
        Arc::new(|_: &Asked| ("200 OK", String::new(), "<p>page</p>\n".to_owned()));
    let probes = [
        get("root", "", false, "/"),
        // No line ever ends: the server reads on, without an answer or a close.
        "  - id: junk\n    steps:\n      - send_hex: '00000000'\n      \
         - recv: { until: idle, idle_ms: 1200, timeout_ms: 3000 }\n"
            .to_owned(),
    ];
    let c = compiled(handler, &probes, "{}").await;
    assert!(
        c.report
            .flows
            .iter()
            .any(|f| f.detail.contains("non_http.on_signature = parse_as_http")),
        "{:#?}",
        c.report.flows
    );
}

/// The value of a form field as the made-up server reads it (nothing is percent-encoded here).
fn field(body: &str, name: &str) -> String {
    body.split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_form_value_is_answered_back_and_never_kept_as_a_constant() {
    let handler: Handler = Arc::new(|a: &Asked| {
        if a.path != "/login" {
            return ("200 OK", String::new(), "<p>Log in here</p>\n".to_owned());
        }
        let user = field(&a.body, "log");
        let accounts = ["alice", "bobby", "carol"];
        let body = if accounts.contains(&user.as_str()) {
            format!("<p>The password for <b>{user}</b> is wrong</p>\n")
        } else {
            format!("<p>The name <b>{user}</b> is not registered</p>\n")
        };
        ("200 OK", String::new(), body)
    });
    let sent =
        |user: &str, password: usize| format!("log={user}&pwd={{{{rand.alnum:{password}}}}}");
    let probes = [
        post("account-1", "/login", &sent("{{fact.users.logins.0}}", 6)),
        post("account-2", "/login", &sent("{{fact.users.logins.1}}", 14)),
        post("account-3", "/login", &sent("{{fact.users.logins.2}}", 9)),
        post("stranger-1", "/login", &sent("{{rand.alnum:7}}", 11)),
        post("stranger-2", "/login", &sent("{{rand.alnum:12}}", 8)),
        // Written as it is: nothing says the answer took the word from the request.
        post("literal", "/login", &sent("mallory", 10)),
    ];
    let facts = "{ users.logins: [alice, bobby, carol] }";
    let c = compiled_with(handler, &probes, facts, true).await;
    let dropped: Vec<&str> = c.report.errors.iter().map(|e| e.probe.as_str()).collect();
    assert_eq!(dropped, ["literal"], "{:#?}", c.report.errors);
    let routes = exact(&c, "/login");
    assert_eq!(routes.len(), 2, "{routes:#?}");
    let text = serde_yaml_ng::to_string(&routes).unwrap();
    // Accounts are told from strangers by the field, neither by a length nor by a whole body.
    assert!(text.contains("users.logins"), "{text}");
    assert!(!text.contains("content-length"), "{text}");
    assert!(!text.contains("mallory"), "{text}");
    let bundle: String = c
        .files
        .values()
        .map(|f| String::from_utf8_lossy(f).into_owned())
        .collect();
    // Both pages write the name back, with its markup escaped.
    assert_eq!(
        bundle.matches("${req.form.log | html}").count(),
        2,
        "{bundle}"
    );
    for word in ["alice", "bobby", "carol", "mallory"] {
        assert!(!bundle.contains(word), "{word} is in the bundle");
    }
    assert_eq!(c.persona["users"]["logins"][1], "bobby");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_chunk_that_holds_the_echo_is_the_one_that_grows() {
    let handler: Handler = Arc::new(|a: &Asked| {
        let user = field(&a.body, "log");
        let first = format!("<p>No one is called <b>{user}</b></p>\n");
        let last = "<p>end of the page</p>\n";
        let body = format!(
            "{:x}\r\n{first}\r\n{:x}\r\n{last}\r\n0\r\n\r\n",
            first.len(),
            last.len()
        );
        ("200 OK", "Transfer-Encoding: chunked\r\n".to_owned(), body)
    });
    let probes = [
        post("short", "/login", "log={{rand.alnum:5}}"),
        post("long", "/login", "log={{rand.alnum:19}}"),
    ];
    // Both names are one rule, whose replay gave each probe its own sizes.
    let c = compiled(handler, &probes, "{}").await;
    assert!(c.report.errors.is_empty(), "{:#?}", c.report.errors);
    let routes = exact(&c, "/login");
    assert_eq!(routes.len(), 1, "{routes:#?}");
    let text = serde_yaml_ng::to_string(&routes).unwrap();
    assert!(text.contains("tail:"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_captures_of_one_chunked_page_are_one_rule_whatever_length_its_token_had() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler: Handler = Arc::new(move |_: &Asked| {
        // Each capture sees a token of nine digits and one above 2^31, so both have one range
        // to draw from, and their first tokens differ in length.
        const TOKENS: [u64; 6] = [
            934_561_270,
            3_612_993_011,
            1_905_671_220,
            287_345_601,
            3_108_552_467,
            1_274_003_918,
        ];
        let n = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let first = format!("<p>token {}</p>\n", TOKENS[n % TOKENS.len()]);
        let last = "<p>end of the page</p>\n";
        let body = format!(
            "{:x}\r\n{first}\r\n{:x}\r\n{last}\r\n0\r\n\r\n",
            first.len(),
            last.len()
        );
        ("200 OK", "Transfer-Encoding: chunked\r\n".to_owned(), body)
    });
    let probes = [
        get("one", "", false, "/page"),
        get("two", "", false, "/page"),
    ];
    let c = compiled(handler, &probes, "{}").await;
    assert!(c.report.errors.is_empty(), "{:#?}", c.report.errors);
    let routes = exact(&c, "/page");
    assert_eq!(routes.len(), 1, "{routes:#?}");
}

/// The paths of the routes that take any query.
fn any_query(c: &Compiled) -> Vec<String> {
    c.routes
        .iter()
        .filter_map(|r| match &r.matcher {
            MatchSpec::Parametric(p) if p.query.is_none() => Some(p.path.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_no_one_knows_is_answered_like_the_bare_path_when_two_shapes_show_it() {
    let handler: Handler = Arc::new(|a: &Asked| {
        let body = match a.path.split_once('?') {
            None => "<p>page</p>\n",
            Some(("/static", _)) => "<p>page</p>\n",
            Some(_) => "<p>results</p>\n",
        };
        ("200 OK", String::new(), body.to_owned())
    });
    let mut probes = Vec::new();
    // `/static` and `/search` ask two shapes, `/once` one.
    for (name, path, queries) in [
        ("static", "/static", 2),
        ("search", "/search", 2),
        ("once", "/once", 1),
    ] {
        probes.push(get(name, "", false, path));
        let shapes = ["?{{rand.alnum:3}}={{rand.digits:4}}", "?{{rand.hex:8}}"];
        for (i, query) in shapes.iter().take(queries).enumerate() {
            probes.push(get(
                &format!("{name}-{i}"),
                "",
                false,
                &format!("{path}{query}"),
            ));
        }
    }
    let c = compiled(handler, &probes, "{}").await;
    assert_eq!(any_query(&c), ["/static"], "{:#?}", c.routes);
}
