//! What the compiler may answer for requests nobody captured, shown on a synthetic site.
//!
//! UNVERIFIED — not captured from a reference system. The site below is made up to exercise the
//! mechanisms; nothing in it describes a product.

use std::sync::Arc;

use rsh_base::{Env, TestEnv};
use rsh_profile::{HttpRequestView, Outcome, RequestContext, Runtime};

use super::*;
use crate::analysis::tests::{T0, http_date, meta, run};
use crate::analysis::{AnalyzeOptions, analyze};
use crate::capture::model::{ConditionKind, OutcomeKind, Party, ProbeInfo, TlsRecord};
use crate::capture::view::Captures;
use crate::corpus::TransportKind;

/// The site's own name.
const NAME: &str = "www.example.test";

/// Files of the site: path, media type, entity tag, content.
const FILES: [(&str, &str, &str, &str); 7] = [
    (
        "/",
        "text/html",
        "\"t-root\"",
        "<p>the front page of it</p>",
    ),
    (
        "/robots.txt",
        "text/plain",
        "\"t-robots\"",
        // It names the site: its compiled body is generated.
        "User-agent: *\nSitemap: http://www.example.test/map.xml\n",
    ),
    ("/about.html", "text/html", "\"t-about\"", "<p>about us</p>"),
    (
        "/docs/guide.html",
        "text/html",
        "\"t-guide\"",
        "<p>a guide to it</p>",
    ),
    ("/images/logo.svg", "image/svg+xml", "\"t-logo\"", "<svg/>"),
    (
        "/assets/app.js",
        "text/javascript",
        "\"t-app\"",
        "console.log('app');\n",
    ),
    // Served below a path the site says it does not have.
    (
        "/cgi-bin/test.sh",
        "text/plain",
        "\"t-test\"",
        "#!/bin/sh\necho test\n",
    ),
];

/// Directories asked without their slash.
const DIRECTORIES: [&str; 2] = ["/docs", "/images"];
/// A directory the site redirects although no probe asks for it: `app.js` is in it.
const UNASKED: &str = "/assets";

/// One request: method, target, header lines, and whether over TLS.
#[derive(Clone)]
struct Sent {
    method: &'static str,
    target: String,
    headers: Vec<(String, String)>,
}

impl Sent {
    fn new(method: &'static str, target: &str) -> Self {
        Sent {
            method,
            target: target.to_owned(),
            headers: vec![("Host".to_owned(), NAME.to_owned())],
        }
    }

    fn host(mut self, host: &str) -> Self {
        self.headers[0].1 = host.to_owned();
        self
    }

    fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// `close`, `keep-alive` or none.
    fn connection(self, c: Option<&str>) -> Self {
        match c {
            Some(c) => self.with("Connection", c),
            None => self,
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} HTTP/1.1\r\n", self.method, self.target);
        for (n, v) in &self.headers {
            out.push_str(&format!("{n}: {v}\r\n"));
        }
        out.push_str("\r\n");
        out.into_bytes()
    }

    fn view(&self) -> HttpRequestView {
        let mut view = HttpRequestView::new(self.method, self.target.clone().into_bytes());
        for (n, v) in &self.headers {
            view = view.with_header(n.clone().into_bytes(), v.clone().into_bytes());
        }
        view
    }
}

fn message(status: &str, headers: &[(&str, String)], body: &str, send: bool, c: &str) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nServer: demo\r\n");
    for (n, v) in headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str(&format!("Connection: {c}\r\n\r\n"));
    if send {
        out.push_str(body);
    }
    out.into_bytes()
}

/// The synthetic server.
fn answer(req: &Sent, tls: bool) -> Vec<u8> {
    let connection = match req.header("Connection") {
        Some("close") => "close",
        _ => "keep-alive",
    };
    let send = req.method != "HEAD";
    let page = |status: &str, extra: Vec<(&str, String)>, body: String| {
        let mut headers = extra;
        headers.push(("Content-Type", "text/html".to_owned()));
        headers.push(("Content-Length", body.len().to_string()));
        message(status, &headers, &body, send, connection)
    };
    let host = req.header("Host").unwrap_or(NAME);
    // A port that is announced and not given.
    if host.ends_with(':') {
        return page("400 Bad Request", Vec::new(), "<h1>400</h1>".to_owned());
    }
    if req.method == "OPTIONS" {
        return page(
            "405 Not Allowed",
            vec![("Allow", "GET, HEAD".to_owned())],
            "<h1>405</h1>".to_owned(),
        );
    }
    let path = req.target.split('?').next().unwrap_or("/");
    if DIRECTORIES.contains(&path) || path == UNASKED {
        let location = format!("http{}://{host}{path}/", if tls { "s" } else { "" });
        return page(
            "301 Moved Permanently",
            vec![("Location", location)],
            "<h1>moved</h1>".to_owned(),
        );
    }
    let Some((_, kind, tag, content)) = FILES.iter().find(|f| f.0 == path) else {
        let name = host.split(':').next().unwrap_or(host);
        let body = format!(
            "<h1>404</h1><i>Server at {name} Port {}</i>",
            if tls { 443 } else { 80 }
        );
        return page("404 Not Found", Vec::new(), body);
    };
    if req.method == "POST" {
        return page("405 Not Allowed", Vec::new(), "<h1>405</h1>".to_owned());
    }
    let validator = vec![("ETag", (*tag).to_owned())];
    if let Some(wanted) = req.header("If-Match")
        && wanted != "*"
        && !wanted.contains(tag)
    {
        return page("412 Precondition Failed", validator, String::new());
    }
    if let Some(wanted) = req.header("If-None-Match")
        && (wanted == "*" || wanted.contains(tag))
    {
        return message("304 Not Modified", &validator, "", false, connection);
    }
    if let Some((_, part)) = req
        .header("Range")
        .and_then(|r| rsh_profile::byte_range(r.as_bytes(), "bytes", content.len() as u64))
    {
        let mut headers = validator.clone();
        let Some((from, to)) = part else {
            headers.push(("Content-Range", format!("bytes */{}", content.len())));
            return page(
                "416 Range Not Satisfiable",
                headers,
                "<h1>416</h1>".to_owned(),
            );
        };
        let slice = &content[from as usize..=to as usize];
        // A directory index says so when it sends a part.
        if path.ends_with('/') {
            headers.push(("X-Index", "1".to_owned()));
        }
        headers.push(("Content-Type", (*kind).to_owned()));
        headers.push((
            "Content-Range",
            format!("bytes {from}-{to}/{}", content.len()),
        ));
        headers.push(("Content-Length", slice.len().to_string()));
        return message("206 Partial Content", &headers, slice, send, connection);
    }
    let mut headers = validator;
    headers.push(("Content-Type", (*kind).to_owned()));
    headers.push(("Content-Length", content.len().to_string()));
    message("200 OK", &headers, content, send, connection)
}

/// The tagging server's own values, after `Server`: a file says when it was sent and until
/// when it holds, a refused method says when and names the request.
fn tag(answer: Vec<u8>, at_ms: i64, serial: u64) -> Vec<u8> {
    let extra = if answer.starts_with(b"HTTP/1.1 200 ") {
        format!(
            "Date: {}\r\nExpires: {}\r\n",
            http_date(at_ms),
            http_date(at_ms + 3_600_000)
        )
    } else if answer.starts_with(b"HTTP/1.1 405 ") {
        let id = crate::util::sha256_hex(format!("request {serial}").as_bytes());
        format!(
            "Date: {}\r\nX-Request-Id: {}\r\n",
            http_date(at_ms),
            &id[..32]
        )
    } else {
        return answer;
    };
    let after = b"Server: demo\r\n";
    let at = crate::util::find(&answer, after).expect("Server header") + after.len();
    let mut out = answer;
    out.splice(at..at, extra.into_bytes());
    out
}

/// One probe: its class, whether over TLS, and its requests.
struct Probe {
    class: String,
    tls: bool,
    requests: Vec<Sent>,
}

#[derive(Default)]
struct Corpus {
    probes: Vec<Probe>,
    /// The server closes after a `412` although its header says `keep-alive`, and the
    /// capture sees it close.
    closes_after_412: bool,
    /// Runs taken of every probe (none set: one).
    reps: usize,
    /// The server puts values that change from run to run into some answers ([`tag`]).
    tagged: bool,
    /// The probe whose answer a miss gets (`miss.answer`).
    miss: Option<usize>,
}

impl Corpus {
    fn add(&mut self, class: &str, request: Sent) {
        self.probes.push(Probe {
            class: class.to_owned(),
            tls: false,
            requests: vec![request],
        });
    }

    fn add_tls(&mut self, class: &str, request: Sent) {
        self.probes.push(Probe {
            class: class.to_owned(),
            tls: true,
            requests: vec![request],
        });
    }

    /// Every file and directory in the three `Connection` forms, directories and the front
    /// page included.
    fn site() -> Self {
        let mut c = Corpus::default();
        for connection in [Some("close"), Some("keep-alive"), None] {
            for (path, ..) in FILES {
                c.add("file", Sent::new("GET", path).connection(connection));
            }
        }
        // The path below which `test.sh` is served: the site does not have it.
        c.add(
            "notfound",
            Sent::new("GET", "/cgi-bin/").connection(Some("close")),
        );
        c
    }

    fn redirects(mut self) -> Self {
        for host in [NAME, "other.example.net", "192.0.2.10"] {
            for dir in DIRECTORIES {
                self.add(
                    "redirect",
                    Sent::new("GET", dir).host(host).connection(Some("close")),
                );
            }
        }
        self
    }

    async fn compile(&self) -> (Compiled, Arc<dyn Env>) {
        let mut captures = Captures::default();
        let mut m = meta(
            "a",
            "A",
            ConditionKind::Immediate,
            &[("server_names", NAME)],
        );
        let mut https = m.target.services.get("http").expect("the service").clone();
        https.port = 443;
        https.sni = Some(NAME.to_owned());
        Arc::make_mut(&mut m.target)
            .services
            .insert("https".to_owned(), https);
        for (i, p) in self.probes.iter().enumerate() {
            let id = format!("p{i:03}");
            m.probes.push(ProbeInfo {
                id: id.clone(),
                tags: vec![format!("class:{}", p.class)],
                route_class: p.class.clone(),
                transport: if p.tls {
                    TransportKind::Tls
                } else {
                    TransportKind::Tcp
                },
                service: if p.tls { "https" } else { "http" }.to_owned(),
                recv_steps: (0..p.requests.len()).map(|k| 2 * k + 1).collect(),
            });
            for rep in 0..self.reps.max(1) {
                let seq = rep * self.probes.len() + i;
                let at_ms = T0 + 1000 * seq as i64;
                let exchanges: Vec<(Vec<u8>, Vec<u8>)> = p
                    .requests
                    .iter()
                    .map(|r| {
                        let sent = answer(r, p.tls);
                        let sent = if self.tagged {
                            tag(sent, at_ms, seq as u64)
                        } else {
                            sent
                        };
                        (r.bytes(), sent)
                    })
                    .collect();
                let t_ms = if self.tagged { at_ms } else { T0 + i as i64 };
                let mut view = run(0, seq as u64, &id, t_ms, &exchanges, &[]);
                view.run.rep = u32::try_from(rep).expect("few");
                view.run.started_at = "2026-12-14T18:39:00Z".to_owned();
                let closes = self.closes_after_412
                    && exchanges.iter().any(|(q, a)| {
                        a.starts_with(b"HTTP/1.1 412 ")
                            || crate::util::find(q, b"Connection: close").is_some()
                    });
                if closes {
                    view.run.outcome.kind = OutcomeKind::Fin;
                    view.run.outcome.by = Party::Server;
                    view.run.outcome.t_us = 1;
                }
                if p.tls {
                    view.run.transport = TransportKind::Tls;
                    view.run.target.service = "https".to_owned();
                    view.run.target.port = 443;
                    view.run.target.sni = Some(NAME.to_owned());
                    view.run.tls.push(TlsRecord {
                        at_step: None,
                        t_us: 0,
                        version: "TLSv1.3".to_owned(),
                        cipher_suite: "TLS13_AES_128_GCM_SHA256".to_owned(),
                        alpn: None,
                        sni: Some(NAME.to_owned()),
                        certs: Vec::new(),
                    });
                }
                captures.runs.push(view);
            }
        }
        captures.meta.push(m);
        let source = Source {
            analysis: analyze(&captures, &AnalyzeOptions::default()).expect("analysis"),
            captures,
            analysis_path: None,
            capture_dirs: Vec::new(),
        };
        let mut cfg = CompilerConfig::default();
        cfg.profile.vendor = Some("lab".into());
        cfg.profile.name = Some("illustrative-site".into());
        cfg.profile.version = Some("0".into());
        cfg.profile.build = Some("test".into());
        cfg.partial = true;
        cfg.miss.answer = self.miss.map(|i| format!("s/p{i:03}"));
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_797_273_540, 7));
        let compiled = match compile(std::slice::from_ref(&source), &cfg, env.clone()).await {
            Ok(c) => c,
            Err(CompileError::Bundle(e)) => panic!("bundle: {e}"),
            Err(e) => panic!("{e}"),
        };
        (compiled, env)
    }

    async fn replica(&self) -> Replica {
        let (compiled, env) = self.compile().await;
        let bundle = rsh_profile::Bundle::from_files(
            compiled.files.clone(),
            &rsh_profile::LoadOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{e}: {:#?}", e.errors().collect::<Vec<_>>()));
        let runtime =
            lab_runtime(Arc::new(bundle), compiled.persona.clone(), env).expect("runtime");
        Replica { runtime, compiled }
    }
}

struct Replica {
    runtime: Runtime,
    compiled: Compiled,
}

impl Replica {
    /// What the replica sends for `req`, as text; empty for a miss.
    async fn send(&self, req: &Sent, tls: bool) -> String {
        let mut conn = rsh_base::ConnInfo::for_test();
        if tls {
            conn.tls = Some(rsh_base::TlsSummary {
                sni: Some(NAME.to_owned()),
                ..Default::default()
            });
        }
        let outcome = self
            .runtime
            .respond(
                &req.view(),
                &RequestContext {
                    conn: &conn,
                    actor: None,
                },
            )
            .await;
        match outcome {
            Outcome::Answer(plan) => String::from_utf8_lossy(&plan.wire_bytes()).into_owned(),
            Outcome::Miss(_) => String::new(),
        }
    }

    /// What the replica sends for a miss, in its degraded way.
    async fn send_degraded(&self, req: &Sent, tls: bool) -> String {
        let mut conn = rsh_base::ConnInfo::for_test();
        if tls {
            conn.tls = Some(rsh_base::TlsSummary {
                sni: Some(NAME.to_owned()),
                ..Default::default()
            });
        }
        let outcome = self
            .runtime
            .respond(
                &req.view(),
                &RequestContext {
                    conn: &conn,
                    actor: None,
                },
            )
            .await;
        match outcome {
            Outcome::Miss(miss) => miss.degraded.map_or_else(String::new, |plan| {
                String::from_utf8_lossy(&plan.wire_bytes()).into_owned()
            }),
            Outcome::Answer(plan) => {
                panic!("answered: {}", String::from_utf8_lossy(&plan.wire_bytes()))
            }
        }
    }

    /// The status line's code and whether the replica closes after it.
    async fn outcome(&self, req: &Sent) -> (String, bool) {
        let conn = rsh_base::ConnInfo::for_test();
        let ctx = RequestContext {
            conn: &conn,
            actor: None,
        };
        match self.runtime.respond(&req.view(), &ctx).await {
            Outcome::Answer(plan) => {
                let closes = plan.connection != rsh_profile::ConnectionDisposition::KeepAlive;
                let text = String::from_utf8_lossy(&plan.wire_bytes()).into_owned();
                (text.get(9..12).unwrap_or_default().to_owned(), closes)
            }
            Outcome::Miss(_) => (String::new(), false),
        }
    }

    /// The replica answers `req` with what the synthetic server sends.
    async fn same(&self, req: Sent, tls: bool) {
        let want = String::from_utf8_lossy(&answer(&req, tls)).into_owned();
        let got = self.send(&req, tls).await;
        assert_eq!(
            got, want,
            "{} {} {:?} tls={tls}\nrefused: {:#?}",
            req.method, req.target, req.headers, self.compiled.report.derivation.refused
        );
    }
}

/// A file below a path does not make the path a directory when the site says it has nothing
/// there.
#[tokio::test]
async fn a_path_the_site_denies_is_not_redirected_as_a_directory() {
    let replica = Corpus::site().redirects().replica().await;
    // The redirect itself is derived from the captured ones.
    replica
        .same(Sent::new("GET", "/assets").connection(Some("close")), false)
        .await;
    let got = replica
        .send(
            &Sent::new("GET", "/cgi-bin").connection(Some("close")),
            false,
        )
        .await;
    assert!(!got.contains(" 301 "), "{got}");
    assert!(!got.contains("Location:"), "{got}");
    // Nothing was asked of `/assets/`: the report says where its redirect leads.
    let notes = &replica.compiled.report.derivation.notes;
    assert!(
        notes.iter().any(
            |n| n.contains("lead to a directory no capture asked") && n.ends_with(": /assets/")
        ),
        "{notes:#?}"
    );
}

/// Each captured directory redirect is predicted from the others and counted.
#[tokio::test]
async fn directory_redirects_are_held_out() {
    let mut corpus = Corpus::site().redirects();
    corpus.add(
        "redirect",
        Sent::new("GET", UNASKED).connection(Some("close")),
    );
    let (compiled, _) = corpus.compile().await;
    let held = compiled
        .report
        .derivation
        .held_out
        .get("directory redirect")
        .unwrap_or_else(|| panic!("{:#?}", compiled.report.derivation.held_out));
    assert!(held.correct > 0, "{held:?}");
    assert_eq!(held.wrong, 0, "{held:?}");
}

/// The `Host` is written back only in the shapes captured; anything else gets the site's name.
#[tokio::test]
async fn a_host_is_echoed_only_in_captured_shapes() {
    let replica = Corpus::site().redirects().replica().await;
    let dir = |host: &str| {
        Sent::new("GET", "/docs")
            .host(host)
            .connection(Some("close"))
    };
    for host in ["third.example.org", "198.51.100.7", NAME] {
        replica.same(dir(host), false).await;
    }
    for host in ["www.example.test:8080", "Third.Example.ORG", "under_score"] {
        let got = replica.send(&dir(host), false).await;
        assert!(
            got.contains(&format!("Location: http://{NAME}/docs/\r\n")),
            "{host}: {got}"
        );
    }
}

/// A conditional request changes the answer of every resource that sends the validator, in
/// every `Connection` form, once two resources showed the change.
#[tokio::test]
async fn conditional_requests_are_derived_for_every_resource_with_a_validator() {
    let mut corpus = Corpus::site();
    for (path, tag) in [("/", "\"t-root\""), ("/robots.txt", "\"t-robots\"")] {
        for (name, value) in [
            ("If-None-Match", tag),
            ("If-None-Match", "*"),
            ("If-Match", "\"0-0\""),
            // Two that succeed, so that the refusal is told apart by the value captured.
            ("If-Match", tag),
            ("If-Match", "*"),
        ] {
            // A class each, so that no captured class rule answers for the derived ones.
            corpus.add(
                &format!("conditional{}", corpus.probes.len()),
                Sent::new("GET", path)
                    .with(name, value)
                    .connection(Some("close")),
            );
        }
    }
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        for (name, value) in [
            ("If-None-Match", "\"t-about\""),
            ("If-None-Match", "*"),
            ("If-Match", "\"0-0\""),
            // Quoting it is not "another tag".
            ("If-Match", "\"t-about\""),
            ("If-Match", "\"x\", \"t-about\""),
            ("If-None-Match", "\"zzz\""),
        ] {
            replica
                .same(
                    Sent::new("GET", "/about.html")
                        .with(name, value)
                        .connection(connection),
                    false,
                )
                .await;
        }
        // Another tag than the captured one, on a resource that was captured with one.
        replica
            .same(
                Sent::new("GET", "/robots.txt")
                    .with("If-Match", "\"9-9\"")
                    .connection(connection),
                false,
            )
            .await;
    }
}

/// What a change does to a connection that would persist is only seen where it was asked on
/// one: a change learned from requests that closed it is not carried there against that.
#[tokio::test]
async fn a_change_is_not_carried_to_a_persistent_connection_against_what_was_seen_there() {
    // How many resources were also asked on a persistent connection.
    for persistent in [1usize, 2] {
        let mut corpus = Corpus::site();
        corpus.closes_after_412 = true;
        for (i, path) in ["/", "/robots.txt"].into_iter().enumerate() {
            let mut ask = |connection| {
                corpus.add(
                    &format!("conditional{}", corpus.probes.len()),
                    Sent::new("GET", path)
                        .with("If-Match", "\"0-0\"")
                        .connection(connection),
                );
            };
            ask(Some("close"));
            if i < persistent {
                ask(Some("keep-alive"));
            }
        }
        let replica = corpus.replica().await;
        let ask = |connection| {
            Sent::new("GET", "/about.html")
                .with("If-Match", "\"0-0\"")
                .connection(connection)
        };
        assert_eq!(
            replica.outcome(&ask(Some("close"))).await,
            ("412".to_owned(), true),
            "persistent={persistent}"
        );
        for connection in [Some("keep-alive"), None] {
            let (status, closes) = replica.outcome(&ask(connection)).await;
            if persistent == 2 {
                // Two resources showed it: the change closes, without the header too.
                assert_eq!((status.as_str(), closes), ("412", true), "{connection:?}");
            } else {
                // One is too few for a rule, and enough to refute the other.
                assert!(
                    status != "412" || closes,
                    "{connection:?}: {status} left open"
                );
            }
        }
    }
}

/// A class rule of the clear surface does not claim the forms of the TLS one, and a value a
/// host echo replaced does not keep the TLS answers from being one class.
#[tokio::test]
async fn missing_paths_over_tls_keep_their_own_answer_in_every_form() {
    let mut corpus = Corpus::site().redirects();
    let missing = [
        "/aaaa.html",
        "/bbbb.html",
        "/cccc.html",
        "/dddd.html",
        "/gggg.php?x=1",
    ];
    for connection in [Some("close"), Some("keep-alive"), None] {
        for path in missing {
            corpus.add("notfound", Sent::new("GET", path).connection(connection));
        }
    }
    for path in missing {
        for connection in [Some("close"), Some("keep-alive")] {
            corpus.add_tls("notfound", Sent::new("GET", path).connection(connection));
        }
    }
    // Too few without `Connection` for a class rule over TLS: that form is derived.
    for path in &missing[..2] {
        corpus.add_tls("notfound", Sent::new("GET", path));
    }
    // Another host named back in the body.
    for path in ["/eeee.html", "/ffff.html"] {
        corpus.add_tls(
            "notfound",
            Sent::new("GET", path)
                .host("other.example.net")
                .connection(Some("close")),
        );
    }
    // Forms of files over TLS, to learn what `Connection` changes there.
    for connection in [Some("close"), Some("keep-alive"), None] {
        for (path, ..) in FILES {
            corpus.add_tls("file", Sent::new("GET", path).connection(connection));
        }
    }
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        for target in ["/nothing/here.html", "/index.php?id=1"] {
            replica
                .same(Sent::new("GET", target).connection(connection), true)
                .await;
            replica
                .same(Sent::new("GET", target).connection(connection), false)
                .await;
        }
    }
}

const MISSING: [&str; 4] = ["/aaaa.html", "/bbbb.html", "/cccc.html", "/dddd.html"];

/// A value generated for the site's name and then replaced by the echo of the `Host` must not
/// tell apart two answers that render the same: the class rule over missing paths stays.
#[tokio::test]
async fn a_replaced_value_does_not_split_a_class_of_missing_paths() {
    let mut corpus = Corpus::default();
    for (i, path) in MISSING
        .iter()
        .chain(&["/eeee.html", "/ffff.html"])
        .enumerate()
    {
        let host = if i % 2 == 0 {
            NAME
        } else {
            "other.example.net"
        };
        corpus.add(
            "notfound",
            Sent::new("GET", path).host(host).connection(Some("close")),
        );
    }
    let replica = corpus.replica().await;
    for host in [NAME, "third.example.org"] {
        replica
            .same(
                Sent::new("GET", "/nothing/here.html")
                    .host(host)
                    .connection(Some("close")),
                false,
            )
            .await;
    }
}

/// Only the clear surface was asked for missing paths with a query, and it shows that a query
/// changes nothing: over TLS such a request gets the page TLS gives without one.
#[tokio::test]
async fn a_query_that_changes_nothing_on_one_surface_changes_nothing_on_the_other() {
    let mut corpus = Corpus::site().redirects();
    for connection in [Some("close"), Some("keep-alive"), None] {
        for path in MISSING.iter().chain(&["/eeee.html", "/ffff.html"]) {
            corpus.add("notfound", Sent::new("GET", path).connection(connection));
        }
        // Its own class, and other paths: a rule of its own for that surface's page.
        for path in [
            "/g.html", "/h.html", "/i.html", "/j.html", "/k.html", "/l.html",
        ] {
            corpus.add_tls(
                "notfound-tls",
                Sent::new("GET", path).connection(connection),
            );
        }
        for (path, ..) in FILES {
            corpus.add("file", Sent::new("GET", path).connection(connection));
            corpus.add_tls("file", Sent::new("GET", path).connection(connection));
        }
    }
    for path in ["/a.php?x=1", "/b.php?y=2", "/c?z=3", "/d.cgi?w=4"] {
        corpus.add("lookup", Sent::new("GET", path).connection(Some("close")));
    }
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        for tls in [true, false] {
            replica
                .same(
                    Sent::new("GET", "/index.php?id=1").connection(connection),
                    tls,
                )
                .await;
        }
    }
}

/// A rule learned in clear does not answer over TLS, in a form TLS never showed, when the two
/// surfaces give the same requests different pages.
#[tokio::test]
async fn a_page_that_differs_by_surface_is_not_answered_across_it() {
    let mut corpus = Corpus::default();
    for path in MISSING {
        corpus.add(
            "notfound",
            Sent::new("GET", path).connection(Some("keep-alive")),
        );
        corpus.add_tls(
            "notfound-tls",
            Sent::new("GET", path).connection(Some("close")),
        );
    }
    let replica = corpus.replica().await;
    let got = replica
        .send(
            &Sent::new("GET", "/nothing/here.html").connection(Some("keep-alive")),
            true,
        )
        .await;
    assert!(!got.contains("Port 80"), "{got}");
    replica
        .same(
            Sent::new("GET", "/nothing/here.html").connection(Some("keep-alive")),
            false,
        )
        .await;
}

/// A method answered alike on every captured path, a missing one among them, is answered so on
/// any path; one whose answer tells the paths apart is not.
#[tokio::test]
async fn a_method_that_ignores_the_path_is_answered_on_any_path() {
    let mut corpus = Corpus::site();
    for connection in [Some("close"), Some("keep-alive"), None] {
        for (path, ..) in FILES {
            corpus.add("options", Sent::new("OPTIONS", path).connection(connection));
        }
    }
    corpus.add(
        "notfound",
        Sent::new("GET", "/nothing.html").connection(Some("close")),
    );
    corpus.add(
        "options",
        Sent::new("OPTIONS", "/nothing.html").connection(Some("close")),
    );
    // `POST` is refused for a file and not found for a missing path.
    for path in ["/robots.txt", "/about.html", "/nothing.html"] {
        corpus.add("post", Sent::new("POST", path).connection(Some("close")));
    }
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        replica
            .same(Sent::new("OPTIONS", "/a/b/c").connection(connection), false)
            .await;
    }
    let got = replica
        .send(
            &Sent::new("POST", "/a/b/c").connection(Some("close")),
            false,
        )
        .await;
    assert!(!got.contains(" 405 "), "{got}");
}

/// A surface that was asked a method of one path only, and answered it as the other surface
/// answers it on any path, takes that surface's rule.
#[tokio::test]
async fn a_method_shown_on_one_surface_covers_the_other_where_it_answered_alike() {
    let mut corpus = Corpus::site();
    // One class each, so that no captured class rule answers for the derived one.
    for (i, connection) in [Some("close"), Some("keep-alive"), None]
        .into_iter()
        .enumerate()
    {
        for (k, (path, ..)) in FILES.iter().enumerate() {
            corpus.add(
                &format!("options{i}x{k}"),
                Sent::new("OPTIONS", path).connection(connection),
            );
        }
    }
    corpus.add(
        "notfound",
        Sent::new("GET", "/nothing.html").connection(Some("close")),
    );
    corpus.add(
        "lost",
        Sent::new("OPTIONS", "/nothing.html").connection(Some("close")),
    );
    corpus.add_tls("lone", Sent::new("OPTIONS", "/").connection(Some("close")));
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        replica
            .same(Sent::new("OPTIONS", "/a/b/c").connection(connection), true)
            .await;
    }
}

/// The parts of resources nobody asked for are those the captured parts of two resources show:
/// each with its own bytes and lengths.
#[tokio::test]
async fn one_part_of_a_resource_is_served_as_captured_resources_serve_theirs() {
    let mut corpus = Corpus::site();
    // The front page answers a part in its own way, and speaks for no file.
    for path in ["/", "/robots.txt", "/about.html"] {
        for range in ["bytes=0-3", "bytes=5-", "bytes=-2", "bytes=500-"] {
            corpus.add(
                "range",
                Sent::new("GET", path)
                    .with("Range", range)
                    .connection(Some("close")),
            );
        }
    }
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        for path in ["/docs/guide.html", "/images/logo.svg", "/assets/app.js"] {
            for range in [
                "bytes=1-4",
                "bytes=0-0",
                "bytes=2-",
                "bytes=-5",
                "bytes=9999-",
            ] {
                replica
                    .same(
                        Sent::new("GET", path)
                            .with("Range", range)
                            .connection(connection),
                        false,
                    )
                    .await;
            }
        }
    }
    // A resource whose body is generated shows the change but is not cut: its length is the
    // persona's.
    let got = replica
        .send(
            &Sent::new("GET", "/robots.txt")
                .with("Range", "bytes=1-4")
                .connection(Some("close")),
            false,
        )
        .await;
    assert!(got.starts_with("HTTP/1.1 200 OK"), "{got}");
}

/// With one resource asked for a part, the value captured is answered as captured, and no
/// other value is answered with its bytes.
#[tokio::test]
async fn a_captured_part_answers_only_the_value_it_was_asked_with() {
    let mut corpus = Corpus::site();
    corpus.add(
        "range",
        Sent::new("GET", "/robots.txt")
            .with("Range", "bytes=0-3")
            .connection(Some("close")),
    );
    let replica = corpus.replica().await;
    let ask = |range: &str| {
        Sent::new("GET", "/robots.txt")
            .with("Range", range)
            .connection(Some("close"))
    };
    replica.same(ask("bytes=0-3"), false).await;
    let got = replica.send(&ask("bytes=2-4"), false).await;
    assert!(got.starts_with("HTTP/1.1 200 OK"), "{got}");
}

/// A request whose `Host` is no host at all is answered about that: it does not leave the
/// resource it asked for without a plain answer.
#[tokio::test]
async fn a_refused_host_does_not_hide_what_the_resource_answers() {
    let mut corpus = Corpus::site();
    corpus.add(
        "range",
        Sent::new("GET", "/robots.txt")
            .host("other.example.net:")
            .connection(Some("close")),
    );
    corpus.add(
        "revalidate",
        Sent::new("GET", "/robots.txt")
            .with("If-None-Match", "\"t-robots\"")
            .connection(Some("close")),
    );
    corpus.add(
        "revalidate",
        Sent::new("GET", "/about.html")
            .with("If-None-Match", "\"t-about\"")
            .connection(Some("close")),
    );
    let replica = corpus.replica().await;
    replica
        .same(
            Sent::new("GET", "/assets/app.js")
                .with("If-None-Match", "\"t-app\"")
                .connection(Some("close")),
            false,
        )
        .await;
}

/// A header taken from the changed answer of a pair reads its own variable there, not the one
/// the source's answer happens to call by the same name.
#[tokio::test]
async fn a_taken_value_keeps_the_generator_it_was_captured_with() {
    let mut corpus = Corpus::site();
    corpus.tagged = true;
    corpus.reps = 4;
    for path in ["/robots.txt", "/about.html", "/docs/guide.html"] {
        corpus.add("post", Sent::new("POST", path).connection(Some("close")));
    }
    let replica = corpus.replica().await;
    let got = replica
        .send(
            &Sent::new("POST", "/images/logo.svg").connection(Some("close")),
            false,
        )
        .await;
    assert!(
        got.starts_with("HTTP/1.1 405"),
        "{got}\n{:#?}",
        replica.compiled.report.derivation
    );
    let value = |name: &str| {
        got.split("\r\n")
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name}in {got}"))
    };
    let id = value("X-Request-Id: ");
    assert!(
        id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "{got}"
    );
    assert!(value("Date: ").ends_with(" GMT"), "{got}");
    assert!(!got.contains("Expires:"), "{got}");
}

/// A query that changes nothing for `GET` in clear changes nothing there for `HEAD` and `POST`
/// either, as derived from them; over TLS those methods, asked without a query only, get their
/// own page with one.
#[tokio::test]
async fn a_query_changes_nothing_for_other_methods_on_the_other_surface_either() {
    let mut corpus = Corpus::site().redirects();
    for connection in [Some("close"), Some("keep-alive"), None] {
        for method in ["GET", "HEAD", "POST"] {
            for path in MISSING.iter().chain(&["/eeee.html", "/ffff.html"]) {
                corpus.add("notfound", Sent::new(method, path).connection(connection));
            }
            // Its own class and other paths, so that TLS has a rule of its own.
            for path in [
                "/g.html", "/h.html", "/i.html", "/j.html", "/k.html", "/l.html",
            ] {
                corpus.add_tls(
                    "notfound-tls",
                    Sent::new(method, path).connection(connection),
                );
            }
        }
        for (path, ..) in FILES {
            corpus.add("file", Sent::new("GET", path).connection(connection));
            corpus.add_tls("file", Sent::new("GET", path).connection(connection));
        }
    }
    // Only `GET`, in clear, was ever asked with a query.
    for path in ["/a.php?x=1", "/b.php?y=2", "/c?z=3", "/d.cgi?w=4"] {
        corpus.add("lookup", Sent::new("GET", path).connection(Some("close")));
    }
    let replica = corpus.replica().await;
    for connection in [Some("close"), Some("keep-alive"), None] {
        for method in ["GET", "HEAD", "POST"] {
            for tls in [true, false] {
                replica
                    .same(
                        Sent::new(method, "/index.php?s=captcha").connection(connection),
                        tls,
                    )
                    .await;
            }
        }
    }
}

/// The degraded answer to a miss is the page its own surface gave the same request.
#[tokio::test]
async fn a_miss_over_tls_gets_the_page_that_surface_gave() {
    let mut corpus = Corpus::site();
    let asked = Sent::new("GET", "/no-such-page.html").connection(Some("close"));
    corpus.miss = Some(corpus.probes.len());
    corpus.add("notfound", asked.clone());
    corpus.add_tls("notfound", asked.clone());
    let replica = corpus.replica().await;
    let page = |tls: bool| String::from_utf8_lossy(&answer(&asked, tls)).into_owned();
    // A method nobody sent: a miss, answered in a degraded way.
    for tls in [false, true] {
        let got = replica
            .send_degraded(&Sent::new("PUT", "/about.html"), tls)
            .await;
        assert_eq!(got, page(tls), "tls={tls}");
    }
}
