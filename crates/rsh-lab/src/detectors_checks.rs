//! The in-house checklist of docs/03 §12, as far as it can be automated from a bundle and a
//! served decoy. Every check compares the decoy with the real reference wherever the reference
//! is the only source of what is right: no product knowledge is written here (rule R1). What
//! both show is reported and not counted.
//!
//! A difference counts only when the reference shows the same thing when asked again, where
//! asking again is possible: the authentication check is not repeated, because a product that
//! locks an account answers a second run of wrong passwords differently for that reason.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rsh_base::Env;
use rsh_fingerprint::x509::parse_certificate;

use crate::detectors::{CheckResult, DetectorReport};
use crate::detectors_net::{Answer, Conn, HttpAnswer, Tls, Wait, exchange, response, responses};

/// Where one server is reached, and the name it is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    /// `Host` header and TLS server name.
    pub host: String,
}

/// A reference and the decoy made of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub reference: Endpoint,
    pub replica: Endpoint,
}

/// What the checks are run on.
pub struct Subject {
    pub main: Pair,
    /// A second installation of the product and a second decoy of the same bundle carrying its
    /// persona, to tell what must differ between two decoys.
    pub second: Option<Pair>,
    /// Why there is no second pair.
    pub no_second: String,
    /// The version the bundle declares.
    pub product_version: String,
    /// The ports the bundle's surfaces declare.
    pub surface_ports: Vec<u16>,
    /// The ports the product offers on an installation (not the lab's published ones).
    pub product_ports: Vec<u16>,
    /// The bundle's files, by path.
    pub bundle_files: Vec<(String, Vec<u8>)>,
    /// Whether the bundle extracts credentials.
    pub declares_credentials: bool,
    /// Paths the product protects (`--auth-path`).
    pub auth_paths: Vec<String>,
    /// Leave out the checks that wait for server timeouts.
    pub quick: bool,
    /// Longest wait of a timeout case.
    pub timeout_wait: Duration,
    pub env: Arc<dyn Env>,
}

/// Runs the whole checklist.
pub async fn run(subject: &Subject) -> DetectorReport {
    // The limit and timeout checks take long and do not disturb the others.
    let (limits, rest) = tokio::join!(limits(subject), async {
        vec![
            ports(subject),
            protocols(subject).await,
            versions(subject).await,
            per_install(subject).await,
            shared(subject).await,
            authentication(subject).await,
        ]
    });
    let mut checks = rest;
    checks.push(limits);
    DetectorReport { checks }
}

fn list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Counts that the decoy does `decoy` where the reference does `reference`, if the reference
/// does the same when asked `again`; else says that this could not be judged.
fn counted(c: &mut CheckResult, what: &str, reference: &str, again: &str, decoy: &str) {
    if again == reference {
        c.hit(format!("{what}: reference {reference}; decoy {decoy}"));
    } else {
        c.skipped(format!(
            "{what}: the reference answered {reference} and then {again}"
        ));
    }
}

/// §12 "No answer on a protocol or port the product does not offer", the port half: the bundle's
/// surfaces against the ports of a real installation.
pub fn ports(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "ports",
        "no answer on a port the product does not offer",
        "the ports of the bundle's surfaces against the reference's ports",
    );
    if s.product_ports.is_empty() {
        c.skipped(
            "the reference's target definition names no port of the installation \
             (product.deployment.internal_*)",
        );
        return c;
    }
    let product: BTreeSet<u16> = s.product_ports.iter().copied().collect();
    let extra: Vec<u16> = s
        .surface_ports
        .iter()
        .copied()
        .filter(|p| !product.contains(p))
        .collect();
    if !extra.is_empty() {
        c.hit(format!(
            "the bundle's surfaces declare port(s) {}, which the product does not offer (it \
             offers {})",
            list(&extra),
            list(&s.product_ports)
        ));
    }
    c
}

// ---- protocols ----------------------------------------------------------------------------

/// What a client of another protocol sends.
const GREETINGS: [(&str, &[u8]); 10] = [
    ("silence", b""),
    ("SSH banner", b"SSH-2.0-OpenSSH_9.6\r\n"),
    ("SMTP EHLO", b"EHLO scanner.invalid\r\n"),
    ("FTP USER", b"USER anonymous\r\n"),
    ("Redis PING", b"*1\r\n$4\r\nPING\r\n"),
    ("RTSP OPTIONS", b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
    (
        "HTTP/2 preface",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    ),
    (
        "TLS ClientHello",
        b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03\
          \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
          \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
          \x00\x00\x02\x00\x2f\x01\x00\x00\x00",
    ),
    (
        "RDP connection request",
        b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00",
    ),
    ("binary noise", b"\x00\x01\x02\x03\xff\xfe\r\n\r\n"),
];

/// Longest wait for the answer to a greeting of another protocol.
const GREETING_WAIT: Wait = Wait {
    total: Duration::from_secs(4),
    idle: Duration::from_millis(600),
};

/// The frame types of an HTTP/2 byte stream (empty when it is not one).
fn h2_frames(mut data: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while types.len() < 64 {
        let Some(&[a, b, c, kind, ..]) = data.get(..9) else {
            break;
        };
        let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        if len > 1 << 20 || kind > 9 {
            break;
        }
        types.push(kind);
        data = data.get(9usize.saturating_add(len)..).unwrap_or_default();
    }
    types
}

/// What an answer is, in words that two servers of one product share.
pub fn class(a: &Answer) -> String {
    if !a.connected {
        return "no connection".into();
    }
    let what = if a.data.is_empty() {
        "no bytes".to_owned()
    } else if let Some(h) = response(&a.data) {
        format!("HTTP {}", h.status)
    } else {
        match a.data.first() {
            Some(0x15) => "a TLS alert".into(),
            Some(0x16) => "a TLS handshake".into(),
            Some(b'<') => "a body without a status line".into(),
            _ if !h2_frames(&a.data).is_empty() => "HTTP/2 frames".into(),
            _ => "other bytes".into(),
        }
    };
    format!("{what}, {}", if a.closed { "closed" } else { "left open" })
}

/// Sends the HTTP/2 preface, SETTINGS and one GET, and says what came back.
async fn h2_exchange(addr: SocketAddr, host: &str) -> String {
    let Ok(tls) = Tls::new(host, &["h2", "http/1.1"], addr) else {
        return "no TLS client".into();
    };
    let Some(mut conn) = Conn::open(addr, Some(&tls)).await else {
        return "no TLS connection".into();
    };
    let agreed = conn.alpn.clone().unwrap_or_else(|| "no protocol".into());
    if agreed != "h2" {
        return format!("ALPN agrees on {agreed}");
    }
    let mut send = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    send.extend_from_slice(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00");
    // HEADERS, END_STREAM and END_HEADERS, stream 1: `:method GET`, `:scheme https`,
    // `:path /` and `:authority`.
    let name = host.as_bytes().get(..host.len().min(120)).unwrap_or(b"");
    let mut block = vec![
        0x82,
        0x87,
        0x84,
        0x41,
        u8::try_from(name.len()).unwrap_or(0),
    ];
    block.extend_from_slice(name);
    send.extend_from_slice(&[
        0,
        0,
        u8::try_from(block.len()).unwrap_or(0),
        1,
        5,
        0,
        0,
        0,
        1,
    ]);
    send.extend_from_slice(&block);
    let mut answer = Answer {
        connected: true,
        ..Answer::default()
    };
    let _ = conn.send(&send).await;
    conn.read(GREETING_WAIT, &mut answer).await;
    let frames = h2_frames(&answer.data);
    let spoken = if frames.contains(&4) && frames.contains(&1) {
        "HTTP/2 SETTINGS and a response".to_owned()
    } else if frames.contains(&4) {
        "HTTP/2 SETTINGS and no response".to_owned()
    } else {
        class(&answer)
    };
    format!("ALPN agrees on h2, then {spoken}")
}

/// §12 "No answer on a protocol or port the product does not offer", the protocol half: what
/// clients of other protocols get, and whether what ALPN offers is really spoken.
pub async fn protocols(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "protocols",
        "no answer on a protocol the product does not offer",
        "the reply class of greetings of other protocols on every port, and HTTP/2 after ALPN",
    );
    let (reference, replica) = (&s.main.reference, &s.main.replica);
    let ports: [(&str, Option<SocketAddr>, Option<SocketAddr>, bool); 2] = [
        ("http", reference.http, replica.http, false),
        ("https", reference.https, replica.https, true),
    ];
    for (port, r, d, tls) in ports {
        let (Some(r), Some(d)) = (r, d) else {
            if r.is_some() != d.is_some() {
                c.hit(format!(
                    "the {port} service is answered by only one of the reference and the decoy"
                ));
            }
            continue;
        };
        let tls_of = |addr| {
            tls.then(|| Tls::new(&reference.host, &["http/1.1"], addr).ok())
                .flatten()
        };
        let (tls_r, tls_d) = (tls_of(r), tls_of(d));
        if tls {
            // A plain request on the TLS port.
            let get = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", reference.host);
            let a = class(&exchange(r, None, get.as_bytes(), GREETING_WAIT).await);
            let b = class(&exchange(d, None, get.as_bytes(), GREETING_WAIT).await);
            if a != b {
                let again = class(&exchange(r, None, get.as_bytes(), GREETING_WAIT).await);
                counted(
                    &mut c,
                    &format!("{port}, plain HTTP request"),
                    &a,
                    &again,
                    &b,
                );
            }
        }
        for (name, bytes) in GREETINGS {
            let (a, b) = tokio::join!(
                exchange(r, tls_r.as_ref(), bytes, GREETING_WAIT),
                exchange(d, tls_d.as_ref(), bytes, GREETING_WAIT)
            );
            let (a, b) = (class(&a), class(&b));
            if a == b {
                continue;
            }
            let again = class(&exchange(r, tls_r.as_ref(), bytes, GREETING_WAIT).await);
            counted(&mut c, &format!("{port}, {name}"), &a, &again, &b);
        }
        if tls {
            let a = h2_exchange(r, &reference.host).await;
            let b = h2_exchange(d, &reference.host).await;
            if a != b {
                let again = h2_exchange(r, &reference.host).await;
                counted(&mut c, port, &a, &again, &b);
            }
        }
    }
    c
}

// ---- versions and dates -------------------------------------------------------------------

/// Days from 1970-01-01 to the given date (proleptic Gregorian).
fn days(year: i64, month: i64, day: i64) -> Option<i64> {
    let month = time::Month::try_from(u8::try_from(month).ok()?).ok()?;
    let date =
        time::Date::from_calendar_date(i32::try_from(year).ok()?, month, u8::try_from(day).ok()?)
            .ok()?;
    Some(i64::from(date.to_julian_day()) - 2_440_588)
}

fn seconds(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..62).contains(&s) {
        return None;
    }
    days(y, mo, d)?
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + s)
}

/// An IMF-fixdate (`Sat, 14 Mar 2026 09:26:53 GMT`) in Unix seconds.
pub fn parse_http_date(text: &str) -> Option<i64> {
    let mut parts = text.split_whitespace().skip(1);
    let day: i64 = parts.next()?.parse().ok()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| Some(m) == parts.clone().next().as_ref())?;
    let _ = parts.next();
    let year: i64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':').map(|n| n.parse::<i64>().ok());
    let (h, m, s) = (clock.next()??, clock.next()??, clock.next()??);
    seconds(year, i64::try_from(month).ok()? + 1, day, h, m, s)
}

/// A certificate time (`YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ`) in Unix seconds.
fn parse_cert_time(text: &str) -> Option<i64> {
    let digits: Vec<i64> = text
        .strip_suffix('Z')?
        .bytes()
        .map(|b| b.is_ascii_digit().then(|| i64::from(b - b'0')))
        .collect::<Option<_>>()?;
    let two = |at: usize| Some(digits.get(at)? * 10 + digits.get(at + 1)?);
    let (year, at) = match digits.len() {
        12 => {
            let y = two(0)?;
            (if y < 50 { 2000 + y } else { 1900 + y }, 2)
        }
        14 => (two(0)? * 100 + two(2)?, 4),
        _ => return None,
    };
    seconds(
        year,
        two(at)?,
        two(at + 2)?,
        two(at + 4)?,
        two(at + 6)?,
        two(at + 8)?,
    )
}

fn now_s(env: &dyn Env) -> i64 {
    i64::try_from(rsh_base::unix_seconds(env)).unwrap_or(i64::MAX)
}

fn nonce(env: &dyn Env) -> String {
    hex::encode(rsh_base::random_array::<6>(env))
}

/// Most linked pages whose dates and tags are read besides the front page.
const MAX_LINKED: usize = 8;

/// The requests whose answers carry versions and dates: a page, the pages it links to, a
/// missing page, a method and a protocol version nobody uses, and a malformed target.
fn version_requests(host: &str, missing: &str, linked: &[String]) -> Vec<(String, Vec<u8>)> {
    let get = |method: &str, target: &str, version: &str| {
        format!("{method} {target} HTTP/{version}\r\nHost: {host}\r\nConnection: close\r\n\r\n")
            .into_bytes()
    };
    let mut out = vec![("GET /".to_owned(), get("GET", "/", "1.1"))];
    for path in linked {
        out.push((format!("GET {path}"), get("GET", path, "1.1")));
    }
    for (name, request) in [
        ("missing page", get("GET", &format!("/{missing}"), "1.1")),
        ("unknown method", get("BOGUS", "/", "1.1")),
        ("unknown version", get("GET", "/", "7.3")),
        ("bad target", get("GET", "/%%", "1.1")),
    ] {
        out.push((name.to_owned(), request));
    }
    out
}

/// One of those answers.
struct Observed {
    /// Scheme and what was asked.
    name: String,
    https: bool,
    request: Vec<u8>,
    answer: HttpAnswer,
    /// The clock when it came, in Unix seconds.
    at: i64,
}

async fn ask(e: &Endpoint, https: bool, request: &[u8]) -> Option<HttpAnswer> {
    let addr = if https { e.https? } else { e.http? };
    let tls = match https {
        true => Some(Tls::new(&e.host, &["http/1.1"], addr).ok()?),
        false => None,
    };
    response(
        &exchange(addr, tls.as_ref(), request, Wait::SHORT)
            .await
            .data,
    )
}

async fn observe(e: &Endpoint, missing: &str, linked: &[String], env: &dyn Env) -> Vec<Observed> {
    let mut out = Vec::new();
    for (scheme, https) in [("http", false), ("https", true)] {
        if (if https { e.https } else { e.http }).is_none() {
            continue;
        }
        for (name, request) in version_requests(&e.host, missing, linked) {
            if let Some(answer) = ask(e, https, &request).await {
                out.push(Observed {
                    name: format!("{scheme} {name}"),
                    https,
                    request,
                    answer,
                    at: now_s(env),
                });
            }
        }
    }
    out
}

/// Every `name/version` in `text` whose name is `product`.
fn versions_named<'a>(text: &'a str, product: &str) -> Vec<&'a str> {
    let lower = text.to_ascii_lowercase();
    let wanted = format!("{product}/");
    let mut out = Vec::new();
    for (at, _) in lower.match_indices(&wanted) {
        let from = at.saturating_add(wanted.len());
        let rest = text.get(from..).unwrap_or_default();
        let end = rest
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '.'))
            .unwrap_or(rest.len());
        let found = rest.get(..end).unwrap_or_default().trim_end_matches('.');
        if found.starts_with(|c: char| c.is_ascii_digit()) {
            out.push(found);
        }
    }
    out
}

/// `true` when the ETag is `<mtime hex>-<length hex>` of this answer.
fn etag_of_mtime_and_length(h: &HttpAnswer) -> Option<bool> {
    let tag = h.header("etag")?.trim_start_matches("W/").trim_matches('"');
    let modified = parse_http_date(h.header("last-modified")?)?;
    let length: usize = h.header("content-length")?.parse().ok()?;
    let (a, b) = tag.split_once('-')?;
    Some(
        i64::from_str_radix(a, 16).ok() == Some(modified)
            && usize::from_str_radix(b, 16).ok() == Some(length),
    )
}

/// What disagrees within one server's answers.
fn version_violations(
    answers: &[Observed],
    product: Option<&str>,
    version: &str,
    etag_rule: bool,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    for o in answers {
        let (name, h) = (&o.name, &o.answer);
        if let Some(product) = product {
            let body = String::from_utf8_lossy(&h.body);
            for (place, text) in [
                ("Server header", h.header("server").unwrap_or_default()),
                ("body", body.as_ref()),
            ] {
                for v in versions_named(text, product) {
                    if v != version {
                        out.insert(format!(
                            "{place} says {product}/{v}, the bundle says version {version}"
                        ));
                    }
                }
            }
        }
        let date = h.header("date").and_then(parse_http_date);
        match date {
            Some(d) if (d - o.at).abs() > 10 => {
                out.insert(format!("{name}: the Date header is {} s off", d - o.at));
            }
            None if h.header("date").is_some() => {
                out.insert(format!("{name}: the Date header cannot be read"));
            }
            _ => {}
        }
        if let (Some(m), Some(d)) = (h.header("last-modified").and_then(parse_http_date), date)
            && m > d
        {
            out.insert(format!("{name}: Last-Modified is later than Date"));
        }
        if etag_rule && h.status == 200 && etag_of_mtime_and_length(h) == Some(false) {
            out.insert(format!(
                "{name}: the ETag does not agree with Last-Modified and Content-Length as the \
                 reference's do"
            ));
        }
    }
    out.into_iter().collect()
}

/// The decoys of a subject, each with the words that say which a finding is about.
fn decoys(s: &Subject) -> Vec<(&'static str, &Pair)> {
    match &s.second {
        Some(second) => vec![("first decoy: ", &s.main), ("second decoy: ", second)],
        None => vec![("", &s.main)],
    }
}

async fn leaf_of(e: &Endpoint) -> Option<Vec<u8>> {
    let addr = e.https?;
    let tls = Tls::new(&e.host, &["http/1.1"], addr).ok()?;
    Conn::open(addr, Some(&tls)).await?.chain.into_iter().next()
}

fn certificate_violations(der: &[u8], host: &str, now: i64) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(cert) = parse_certificate(der) else {
        return vec!["the certificate cannot be parsed".into()];
    };
    match parse_cert_time(&cert.values.not_before) {
        Some(t) if t > now => out.push("the certificate is not valid yet".into()),
        _ => {}
    }
    match parse_cert_time(&cert.values.not_after) {
        Some(t) if t < now => out.push("the certificate has expired".into()),
        _ => {}
    }
    let covers = cert.values.subject_alt_names.iter().any(|n| {
        n.strip_prefix("dns:").is_some_and(|d| {
            d.eq_ignore_ascii_case(host)
                || d.strip_prefix("*.")
                    .is_some_and(|z| host.split_once('.').is_some_and(|(_, h)| h == z))
        })
    });
    if !covers && !cert.values.subject_alt_names.is_empty() && host.parse::<IpAddr>().is_err() {
        out.push("the certificate does not name the host".into());
    }
    out
}

/// §12 "Version strings, asset dates, patch level, uptime and certificate dates agree".
pub async fn versions(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "versions",
        "version strings, asset dates and certificate dates agree",
        "for each decoy: Server headers and error pages against the bundle's version; Date, \
         Last-Modified and ETag of the front page, the pages it links to and errors; validity \
         and names of the certificate",
    );
    if s.second.is_none() {
        c.compared
            .push_str(" (one decoy: there is no second installation)");
    }
    for (of, pair) in decoys(s) {
        versions_of(s, pair, of, &mut c).await;
    }
    c
}

async fn versions_of(s: &Subject, pair: &Pair, of: &str, c: &mut CheckResult) {
    let env = s.env.as_ref();
    let missing = format!("rsh-{}", nonce(env));
    let mut linked = get(&pair.reference, "/")
        .await
        .map(|h| links(&h.body))
        .unwrap_or_default();
    let mut seen = BTreeSet::new();
    linked.retain(|p| p != "/" && seen.insert(p.clone()));
    linked.truncate(MAX_LINKED);
    let (r, d) = (
        observe(&pair.reference, &missing, &linked, env).await,
        observe(&pair.replica, &missing, &linked, env).await,
    );
    if r.is_empty() || d.is_empty() {
        c.skipped(format!(
            "{of}the reference or the decoy answered no request"
        ));
        return;
    }
    // The product's name in the Server header is the reference's own word for itself.
    let product = r
        .iter()
        .filter_map(|o| o.answer.header("server"))
        .find_map(|v| v.split_once('/').map(|(n, _)| n.to_ascii_lowercase()));
    let product = product.as_deref();
    let etag_rule = {
        let of: Vec<bool> = r
            .iter()
            .filter(|o| o.answer.status == 200)
            .filter_map(|o| etag_of_mtime_and_length(&o.answer))
            .collect();
        !of.is_empty() && of.iter().all(|x| *x)
    };
    let version = s.product_version.as_str();
    let mut reference = version_violations(&r, product, version, etag_rule);
    let mut decoy = version_violations(&d, product, version, etag_rule);
    // The same request shows the version on one side only.
    for o in &r {
        let name = &o.name;
        let Some(other) = d.iter().find(|x| &x.name == name) else {
            let again = ask(&pair.reference, o.https, &o.request).await;
            let again = if again.is_some() { "an answer" } else { "none" };
            counted(c, &format!("{of}{name}"), "an answer", again, "none");
            continue;
        };
        let server = |h: &HttpAnswer| h.header("server").map(str::to_owned);
        let (a, b) = (server(&o.answer), server(&other.answer));
        if a == b {
            continue;
        }
        let again = ask(&pair.reference, o.https, &o.request).await;
        let absent = |v: &Option<String>| v.clone().unwrap_or_else(|| "absent".into());
        if again.as_ref().map(&server) == Some(a.clone()) {
            c.hit(format!(
                "{of}{name}: Server is {:?} on the reference and {:?} on the decoy",
                absent(&a),
                absent(&b)
            ));
        } else {
            c.skipped(format!(
                "{of}{name}: the reference's Server header was {:?} and then another",
                absent(&a)
            ));
        }
    }
    let now = now_s(env);
    for (side, list, e) in [
        ("reference", &mut reference, &pair.reference),
        ("decoy", &mut decoy, &pair.replica),
    ] {
        if e.https.is_some() {
            match leaf_of(e).await {
                Some(der) => list.extend(certificate_violations(&der, &e.host, now)),
                None => c.skipped(format!("{of}no certificate from the {side}")),
            }
        }
    }
    for line in decoy {
        if reference.contains(&line) {
            c.also_on_reference(format!("{of}{line}"));
        } else {
            c.hit(format!("{of}{line}"));
        }
    }
}

// ---- per-install values -------------------------------------------------------------------

fn cookies(h: &HttpAnswer) -> BTreeMap<String, String> {
    h.headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split(';').next()?.split_once('='))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Files of the bundle holding a private key, or the reference's certificate.
fn secrets_in_bundle(files: &[(String, Vec<u8>)], leaf: Option<&[u8]>) -> Vec<String> {
    let mut out = Vec::new();
    // A stretch of the certificate that covers its key: particular to one installation.
    let der = leaf.and_then(|d| d.get(d.len() / 2..d.len() / 2 + 48));
    let text = leaf.map(|d| BASE64.encode(d));
    let text = text.as_deref().and_then(|t| {
        let half = t.len() / 2;
        t.get(half..half + 40)
    });
    for (path, bytes) in files {
        let folded: Vec<u8> = bytes
            .iter()
            .copied()
            .filter(|b| !matches!(b, b'\r' | b'\n' | b' ' | b'\\'))
            .collect();
        if contains(bytes, b"PRIVATE KEY-----") {
            out.push(format!("bundle file {path} holds a private key"));
        }
        if der.is_some_and(|d| contains(bytes, d))
            || text.is_some_and(|t| contains(&folded, t.as_bytes()))
        {
            out.push(format!(
                "bundle file {path} holds the reference's certificate"
            ));
        }
    }
    out
}

/// §12 "Nothing left at a default value that the real product generates per installation".
pub async fn per_install(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "per-install",
        "nothing the product generates per installation is copied from the reference",
        "for each decoy: certificate and serial, private keys and certificates in the bundle's \
         files, cookies",
    );
    if s.second.is_none() {
        c.compared
            .push_str(" (one decoy: there is no second installation)");
    }
    for (of, pair) in decoys(s) {
        per_install_of(s, pair, of, &mut c).await;
    }
    c
}

async fn per_install_of(s: &Subject, pair: &Pair, of: &str, c: &mut CheckResult) {
    let leaf_r = leaf_of(&pair.reference).await;
    let leaf_d = leaf_of(&pair.replica).await;
    match (&leaf_r, &leaf_d) {
        (Some(r), Some(d)) => {
            if r == d {
                c.hit(format!(
                    "{of}the decoy presents the reference's certificate"
                ));
            }
            let serial = |x: &[u8]| parse_certificate(x).ok().map(|p| p.values.serial_hex);
            if r != d && serial(r).is_some() && serial(r) == serial(d) {
                c.hit(format!(
                    "{of}the decoy's certificate has the reference's serial number"
                ));
            }
        }
        (None, None) => {}
        _ => c.skipped(format!(
            "{of}only one of the reference and the decoy gave a certificate"
        )),
    }
    for line in secrets_in_bundle(&s.bundle_files, leaf_r.as_deref()) {
        c.hit(line);
    }
    let (r1, r2) = (
        get(&pair.reference, "/").await,
        get(&pair.reference, "/").await,
    );
    let (d1, d2) = (get(&pair.replica, "/").await, get(&pair.replica, "/").await);
    let (Some(r1), Some(r2), Some(d1), Some(d2)) = (r1, r2, d1, d2) else {
        c.skipped(format!(
            "{of}the reference or the decoy did not answer GET /"
        ));
        return;
    };
    let (r1, r2, d1, d2) = (cookies(&r1), cookies(&r2), cookies(&d1), cookies(&d2));
    for (name, value) in &d1 {
        let random_on_reference = r1.get(name).is_some_and(|a| r2.get(name) != Some(a));
        if random_on_reference && r1.get(name) == Some(value) {
            c.hit(format!("{of}cookie {name} has the reference's value"));
        }
        if random_on_reference && d2.get(name) == Some(value) {
            c.hit(format!(
                "{of}cookie {name} is the same twice; the reference's changes"
            ));
        }
    }
}

// ---- values shared between two decoys -----------------------------------------------------

/// Headers that depend on the clock of the request.
const CLOCK_HEADERS: [&str; 3] = ["date", "expires", "age"];
/// Most paths compared between two decoys.
const MAX_PATHS: usize = 24;

/// The local links of a page.
fn links(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut out = Vec::new();
    for attr in ["href=\"/", "src=\"/"] {
        for (at, _) in text.match_indices(attr) {
            let from = at + attr.len() - 1;
            let rest = text.get(from..).unwrap_or_default();
            let Some(end) = rest.find('"') else { continue };
            let path = rest.get(..end).unwrap_or_default();
            if !path.starts_with("//")
                && path.len() <= 200
                && path.bytes().all(|b| b.is_ascii_graphic())
            {
                out.push(path.to_owned());
            }
        }
    }
    out
}

/// One field of one answer: what to call it and what it holds.
fn fields(h: &HttpAnswer) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    out.insert("status".to_owned(), h.status.to_string().into_bytes());
    out.insert("body".to_owned(), h.body.clone());
    for (n, v) in &h.headers {
        let name = n.to_ascii_lowercase();
        if !CLOCK_HEADERS.contains(&name.as_str()) {
            let e: &mut Vec<u8> = out.entry(format!("header {name}")).or_default();
            e.extend_from_slice(v.as_bytes());
            e.push(b'\n');
        }
    }
    out
}

async fn get(e: &Endpoint, path: &str) -> Option<HttpAnswer> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        e.host
    );
    let (addr, tls) = match (e.http, e.https) {
        (Some(a), _) => (a, None),
        (None, Some(a)) => (a, Tls::new(&e.host, &["http/1.1"], a).ok()),
        (None, None) => return None,
    };
    response(
        &exchange(addr, tls.as_ref(), request.as_bytes(), Wait::SHORT)
            .await
            .data,
    )
}

/// The runs of letters, digits and non-ASCII bytes of a field that are at least `min` bytes
/// long: the words and identifiers in it, and the parts of a header value.
fn values_of(field: &[u8], min: usize) -> impl Iterator<Item = &[u8]> {
    field
        .split(|b| b.is_ascii() && !b.is_ascii_alphanumeric())
        .filter(move |v| v.len() >= min)
        .take(MAX_VALUES)
}

/// Most values read from one field.
const MAX_VALUES: usize = 100_000;

/// Shortest value compared: in a header, and in a body, where short words say little.
const HEADER_VALUE: usize = 3;
const BODY_VALUE: usize = 4;

/// A long run of letters and digits mixed: what an identifier made for one installation looks
/// like, and a word or a number does not.
fn is_identifier(v: &[u8]) -> bool {
    v.len() >= 16
        && v.iter().all(u8::is_ascii_alphanumeric)
        && v.iter().filter(|b| b.is_ascii_digit()).count() >= 3
        && v.iter().filter(|b| b.is_ascii_alphabetic()).count() >= 3
}

/// A value found in a field of a path.
type Value = (String, String, String);

/// What two decoys have in common that two installations would not.
#[derive(Default)]
struct Common {
    /// (field, path): the field differs between the references and not between the decoys.
    fields: BTreeSet<(String, String)>,
    /// (field, value, path): a value of one installation only that both decoys carry.
    copied: BTreeSet<Value>,
    /// (field, value, path): an identifier both decoys carry and neither installation.
    invented: BTreeSet<Value>,
    /// Paths a server did not answer.
    unanswered: BTreeSet<String>,
    compared: usize,
}

impl Common {
    fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.copied.is_empty() && self.invented.is_empty()
    }

    /// Keeps what `again` found too.
    fn confirmed_by(&mut self, again: &Common) {
        self.fields.retain(|x| again.fields.contains(x));
        self.copied.retain(|x| again.copied.contains(x));
        self.invented.retain(|x| again.invented.contains(x));
        self.unanswered.extend(again.unanswered.iter().cloned());
    }
}

/// Asks two references and two decoys for every path and compares what they say.
async fn common(paths: &[String], references: [&Endpoint; 2], decoys: [&Endpoint; 2]) -> Common {
    let mut out = Common::default();
    let mut answers = Vec::new();
    for path in paths {
        let (Some(a), Some(b), Some(x), Some(y)) = (
            get(references[0], path).await,
            get(references[1], path).await,
            get(decoys[0], path).await,
            get(decoys[1], path).await,
        ) else {
            out.unanswered.insert(path.clone());
            continue;
        };
        answers.push((path, [fields(&a), fields(&b)], [fields(&x), fields(&y)]));
    }
    out.compared = answers.len();
    // Every value each installation shows anywhere.
    let mut shown: [BTreeSet<&[u8]>; 2] = Default::default();
    for (_, installations, _) in &answers {
        for (all, fields) in shown.iter_mut().zip(installations) {
            for value in fields.values() {
                all.extend(values_of(value, HEADER_VALUE));
            }
        }
    }
    for (path, [a, b], [x, y]) in &answers {
        for (name, value) in a {
            let Some(other) = b.get(name) else { continue };
            if value != other && x.contains_key(name) && x.get(name) == y.get(name) {
                out.fields.insert((name.clone(), (*path).clone()));
            }
        }
        for (name, first) in x {
            if name == "status" || out.fields.contains(&(name.clone(), (*path).clone())) {
                continue;
            }
            let Some(second) = y.get(name) else { continue };
            let min = if name == "body" {
                BODY_VALUE
            } else {
                HEADER_VALUE
            };
            let of = |f: &BTreeMap<String, Vec<u8>>| -> BTreeSet<Vec<u8>> {
                f.get(name)
                    .map(|v| values_of(v, min).map(<[u8]>::to_vec).collect())
                    .unwrap_or_default()
            };
            let (own_a, own_b) = (of(a), of(b));
            let second: BTreeSet<&[u8]> = values_of(second, min).collect();
            for v in values_of(first, min).filter(|v| second.contains(v)) {
                let one_installation = (own_a.contains(v) && !shown[1].contains(v))
                    || (own_b.contains(v) && !shown[0].contains(v));
                let neither = !shown[0].contains(v) && !shown[1].contains(v) && is_identifier(v);
                let found = || {
                    let text = String::from_utf8_lossy(v).chars().take(40).collect();
                    (name.clone(), text, (*path).clone())
                };
                if one_installation {
                    out.copied.insert(found());
                } else if neither {
                    out.invented.insert(found());
                }
            }
        }
    }
    out
}

/// Up to `n` of `items`, comma separated, and how many are left.
fn some(items: &[&str], n: usize) -> String {
    let shown = items
        .get(..items.len().min(n))
        .unwrap_or_default()
        .join(", ");
    match items.len().saturating_sub(n) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// One line per field for values found in it.
fn value_lines(found: &BTreeSet<Value>, what: &str) -> Vec<String> {
    let mut by_field: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
    for (field, value, path) in found {
        let e = by_field.entry(field).or_default();
        e.0.insert(value);
        e.1.insert(path);
    }
    by_field
        .into_iter()
        .map(|(field, (values, paths))| {
            let (values, paths): (Vec<&str>, Vec<&str>) =
                (values.into_iter().collect(), paths.into_iter().collect());
            format!(
                "the {field} carries in both decoys {what}: {} ({} path(s): {})",
                some(&values, 6),
                paths.len(),
                some(&paths, 4)
            )
        })
        .collect()
}

/// §12 "No value shared between decoys that should be unique". A value counts as one that must
/// be unique when two real installations differ in it: a whole field (a header, a body), or a
/// word, identifier or part of a header value inside fields that differ elsewhere. An
/// identifier both decoys carry and neither installation shows counts too.
pub async fn shared(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "shared",
        "no value shared between decoys that two real installations differ in",
        "certificates, statuses, headers and bodies of two decoys against two references, \
         whole and value by value",
    );
    let Some(second) = &s.second else {
        c.skipped(format!("no second installation: {}", s.no_second));
        return c;
    };
    let (ra, rb) = (&s.main.reference, &second.reference);
    let (da, db) = (&s.main.replica, &second.replica);
    let mut paths = vec!["/".to_owned()];
    for e in [ra, rb] {
        if let Some(h) = get(e, "/").await {
            paths.extend(links(&h.body));
        }
    }
    paths.extend(
        ["/robots.txt", "/favicon.ico", "/rsh-no-such-page"]
            .iter()
            .map(|p| (*p).to_owned()),
    );
    let mut seen = BTreeSet::new();
    paths.retain(|p| seen.insert(p.clone()));
    paths.truncate(MAX_PATHS);

    if ra.https.is_some() || rb.https.is_some() {
        match (leaf_of(da).await, leaf_of(db).await) {
            (Some(a), Some(b)) => {
                if a == b {
                    c.hit("both decoys present the same certificate");
                } else {
                    let serial = |x: &[u8]| parse_certificate(x).ok().map(|p| p.values.serial_hex);
                    if serial(&a).is_some() && serial(&a) == serial(&b) {
                        c.hit("both decoys' certificates have one serial number");
                    }
                }
            }
            _ => c.skipped("a decoy gave no certificate"),
        }
    }
    let mut found = common(&paths, [ra, rb], [da, db]).await;
    if !found.is_empty() {
        // Asked again later, so that a value of the moment does not count.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let again = common(&paths, [ra, rb], [da, db]).await;
        found.confirmed_by(&again);
    }
    for path in &found.unanswered {
        c.skipped(format!("{path}: a server did not answer"));
    }
    if found.compared == 0 {
        c.skipped("no page could be compared");
    }
    let mut same: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, path) in &found.fields {
        same.entry(name).or_default().push(path);
    }
    for (name, paths) in same {
        c.hit(format!(
            "the {name} differs between the two references and not between the two decoys \
             ({} path(s): {})",
            paths.len(),
            some(&paths, 4)
        ));
    }
    for line in value_lines(&found.copied, "values of one installation only")
        .into_iter()
        .chain(value_lines(
            &found.invented,
            "identifiers neither installation shows",
        ))
    {
        c.hit(line);
    }
    c
}

// ---- resource limits ----------------------------------------------------------------------

/// Requests per connection tried against the keep-alive limit.
const PIPELINED: usize = 1100;
/// Idle connections held open while one more is served.
const IDLE_CONNECTIONS: usize = 200;

fn request(target: &str, host: &str, headers: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{headers}Connection: close\r\n\r\n")
        .into_bytes()
}

fn limit_cases(host: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for kib in [4usize, 8, 16, 64] {
        let n = if kib == 8 { 8100 } else { kib * 1024 };
        out.push((
            format!("request target of {n} bytes"),
            request(&format!("/{}", "a".repeat(n - 1)), host, ""),
        ));
        out.push((
            format!("header value of {n} bytes"),
            request("/", host, &format!("X-Long: {}\r\n", "a".repeat(n))),
        ));
    }
    out.push((
        "header value of 9000 bytes".into(),
        request("/", host, &format!("X-Long: {}\r\n", "a".repeat(9000))),
    ));
    for count in [100usize, 999, 1100, 5000] {
        let headers: String = (0..count).map(|i| format!("X-{i}: v\r\n")).collect();
        out.push((
            format!("{count} header lines"),
            request("/", host, &headers),
        ));
    }
    out.push((
        "a declared body of 10^12 bytes".into(),
        format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 1000000000000\r\n\r\n")
            .into_bytes(),
    ));
    out
}

async fn pipelined(addr: SocketAddr, host: &str) -> String {
    let one = format!("GET /rsh-pipe HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let all = one.repeat(PIPELINED).into_bytes();
    let wait = Wait {
        total: Duration::from_secs(30),
        idle: Duration::from_millis(1500),
    };
    let a = exchange(addr, None, &all, wait).await;
    let n = responses(&a.data, false).len();
    format!(
        "{n} of {PIPELINED} pipelined requests answered, {}",
        if a.closed { "closed" } else { "left open" }
    )
}

async fn crowded(addr: SocketAddr, host: &str) -> String {
    let mut held = Vec::new();
    for _ in 0..IDLE_CONNECTIONS {
        match Conn::open(addr, None).await {
            Some(c) => held.push(c),
            None => break,
        }
    }
    let n = held.len();
    let a = exchange(addr, None, &request("/", host, ""), Wait::SHORT).await;
    drop(held);
    format!(
        "{n} idle connections held, the next request gets {}",
        class(&a)
    )
}

/// How a connection that stalls ends.
struct Stall {
    status: Option<u16>,
    after: Option<Duration>,
}

impl Stall {
    fn words(&self, waited: Duration) -> String {
        let status = self
            .status
            .map_or_else(|| "no answer".to_owned(), |s| format!("HTTP {s}"));
        match self.after {
            Some(t) => format!("{status}, closed after {:.0} s", t.as_secs_f64()),
            None => format!("{status}, still open after {} s", waited.as_secs()),
        }
    }

    /// Whether two servers can be told apart by this: another status, or a close time more
    /// than 3 s and 5 % apart.
    fn differs(&self, other: &Stall) -> bool {
        if self.status != other.status {
            return true;
        }
        match (self.after, other.after) {
            (Some(a), Some(b)) => {
                let gap = a.abs_diff(b);
                gap > Duration::from_secs(3) && gap > a.mul_f64(0.05)
            }
            (None, None) => false,
            _ => true,
        }
    }
}

async fn stall(addr: SocketAddr, send: Vec<u8>, wait: Duration) -> Stall {
    let wait = Wait {
        total: wait,
        idle: wait,
    };
    let a = exchange(addr, None, &send, wait).await;
    // For a connection that was kept open after an answer, the last answer is the one to name.
    Stall {
        status: responses(&a.data, false).last().map(|r| r.status),
        after: a.closed_after.filter(|_| a.closed),
    }
}

/// §12 "Resource-limit behaviour is real: maximum header size, body size, connection counts,
/// timeouts".
pub async fn limits(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "limits",
        "resource limits behave like the product's: sizes, counts, connections, timeouts",
        format!(
            "long targets and headers, many headers, a huge body, {PIPELINED} pipelined \
             requests, {IDLE_CONNECTIONS} idle connections{}",
            if s.quick {
                ""
            } else {
                ", stalled requests and idle keep-alive connections"
            }
        ),
    );
    let (reference, replica) = (&s.main.reference, &s.main.replica);
    let (Some(r), Some(d)) = (reference.http, replica.http) else {
        c.skipped("the limit cases need a plain HTTP port");
        return c;
    };
    let host = reference.host.as_str();
    for (name, send) in limit_cases(host) {
        let a = class(&exchange(r, None, &send, Wait::SHORT).await);
        let b = class(&exchange(d, None, &send, Wait::SHORT).await);
        if a != b {
            let again = class(&exchange(r, None, &send, Wait::SHORT).await);
            if again == a {
                c.hit(format!("{name}: reference {a}; decoy {b}"));
            } else {
                c.skipped(format!(
                    "{name}: the reference answered {a} and then {again}"
                ));
            }
        }
    }
    let (a, b) = (pipelined(r, host).await, pipelined(d, host).await);
    if a != b {
        let again = pipelined(r, host).await;
        counted(&mut c, "pipelining", &a, &again, &b);
    }
    let (a, b) = (crowded(r, host).await, crowded(d, host).await);
    if a != b {
        let again = crowded(r, host).await;
        counted(&mut c, "idle connections", &a, &again, &b);
    }
    if s.quick {
        c.skipped("server timeouts were not waited for (--quick)");
        return c;
    }
    let cases: [(&str, Vec<u8>); 3] = [
        (
            "a request line never finished",
            b"GET / HTTP/1.1\r\n".to_vec(),
        ),
        (
            "an idle keep-alive connection",
            format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        ),
        (
            "a body never finished",
            format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 100\r\n\r\nab")
                .into_bytes(),
        ),
    ];
    let wait = s.timeout_wait;
    let [x, y, z] = cases;
    let one = |(name, send): (&'static str, Vec<u8>)| async move {
        let (a, b) = tokio::join!(stall(r, send.clone(), wait), stall(d, send.clone(), wait));
        // The reference once more, when the two differ.
        let again = match a.differs(&b) {
            true => Some(stall(r, send, wait).await),
            false => None,
        };
        (name, a, b, again)
    };
    let (x, y, z) = tokio::join!(one(x), one(y), one(z));
    for (name, a, b, again) in [x, y, z] {
        let Some(again) = again else { continue };
        if a.differs(&again) {
            c.skipped(format!(
                "{name}: the reference gave {} and then {}",
                a.words(wait),
                again.words(wait)
            ));
        } else {
            c.hit(format!(
                "{name}: reference {}; decoy {}",
                a.words(wait),
                b.words(wait)
            ));
        }
    }
    c
}

// ---- authentication -----------------------------------------------------------------------

/// Wrong passwords tried to see a lockout.
const ATTEMPTS: usize = 12;

async fn attempt(
    addr: SocketAddr,
    path: &str,
    host: &str,
    secret: Option<&str>,
) -> (String, Duration) {
    let auth = secret.map_or_else(String::new, |p| {
        format!(
            "Authorization: Basic {}\r\n",
            BASE64.encode(format!("admin:{p}"))
        )
    });
    let a = exchange(addr, None, &request(path, host, &auth), Wait::SHORT).await;
    let h = response(&a.data);
    let what = h.map_or_else(
        || class(&a),
        |h| {
            format!(
                "HTTP {} {}",
                h.status,
                h.header("www-authenticate").unwrap_or_default()
            )
        },
    );
    (what, a.first_byte.unwrap_or_default())
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or_default()
}

/// §12 "Authentication fails like the real product, with its delays and lockouts" (HTTP Basic).
pub async fn authentication(s: &Subject) -> CheckResult {
    let mut c = CheckResult::new(
        "authentication",
        "authentication fails like the product's, with its delays and lockouts",
        format!("{ATTEMPTS} wrong HTTP Basic passwords on each protected path"),
    );
    if s.auth_paths.is_empty() {
        if s.declares_credentials {
            c.skipped("the bundle extracts credentials: name a protected path with --auth-path");
        } else {
            c.not_applicable =
                Some("the bundle extracts no credential and no protected path was named".into());
        }
        return c;
    }
    let (reference, replica) = (&s.main.reference, &s.main.replica);
    let (Some(r), Some(d)) = (reference.http, replica.http) else {
        c.skipped("authentication is tried over plain HTTP only");
        return c;
    };
    for path in &s.auth_paths {
        if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic()) {
            c.skipped(format!("{path:?} is not a request path"));
            continue;
        }
        let host = reference.host.as_str();
        let (mut seq_r, mut seq_d) = (Vec::new(), Vec::new());
        let (mut t_r, mut t_d) = (Vec::new(), Vec::new());
        for i in 0..=ATTEMPTS {
            let secret = (i > 0).then(|| format!("wrong-{}", nonce(s.env.as_ref())));
            let (a, ta) = attempt(r, path, host, secret.as_deref()).await;
            let (b, tb) = attempt(d, path, host, secret.as_deref()).await;
            seq_r.push(a);
            seq_d.push(b);
            t_r.push(ta);
            t_d.push(tb);
        }
        if !seq_r.iter().any(|x| x.starts_with("HTTP 401")) {
            c.skipped(format!("{path}: the reference asks for no password"));
            continue;
        }
        if let Some((i, (a, b))) = seq_r
            .iter()
            .zip(&seq_d)
            .enumerate()
            .find(|(_, (a, b))| a != b)
        {
            let when = if i == 0 {
                "without a password".to_owned()
            } else {
                format!("at wrong password {i}")
            };
            c.hit(format!("{path} {when}: reference {a}; decoy {b}"));
        }
        let (a, b) = (median(t_r), median(t_d));
        let (slow, fast) = (a.max(b), a.min(b));
        if slow > fast.saturating_mul(3) && slow - fast > Duration::from_millis(200) {
            c.hit(format!(
                "{path}: a failure takes {} ms on the reference and {} ms on the decoy",
                a.as_millis(),
                b.as_millis()
            ));
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_of_headers_and_certificates_are_read() {
        assert_eq!(
            parse_http_date("Sat, 14 Mar 2026 09:26:53 GMT"),
            Some(0x69b5_29dd)
        );
        assert_eq!(parse_cert_time("260314092653Z"), Some(0x69b5_29dd));
        assert_eq!(parse_cert_time("20260314092653Z"), Some(0x69b5_29dd));
        for bad in ["", "yesterday", "Sat, 99 Zzz 2026 99:99:99 GMT"] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
        assert_eq!(parse_cert_time("26031409265Z"), None);
    }

    #[test]
    fn versions_are_read_from_headers_and_bodies() {
        let body = "<hr><center>nginx/1.30.9</center> Nginx/1.2.3. nginx/x";
        assert_eq!(versions_named(body, "nginx"), ["1.30.9", "1.2.3"]);
        assert!(versions_named("Apache/2.4", "nginx").is_empty());
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_are_classified_without_panic(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300), text in ".{0,80}") {
            let a = Answer { data: data.clone(), connected: true, ..Answer::default() };
            let _ = (class(&a), h2_frames(&data), links(&data), versions_named(&text, "x"));
            let _ = (parse_http_date(&text), parse_cert_time(&text));
        }
    }
}
