//! A fake internet event as the sections of an rsh-core event.
//!
//! Every string that came from the twin is cut to a bounded length, lists to a bounded number
//! of items. `destination` is what the twin tried to reach: `destination.ip` is filled only
//! with an address of the outside world, never with one of the sinkhole's or of a private
//! network, which would tie unrelated actors together when addresses are compared
//! (`destination.address` carries it either way).

use std::net::IpAddr;

use rsh_base::Transport;
use rsh_core::event::{
    AnomalyDetail, CredentialAttempt, Dns, DnsAnswer, DnsQuestion, Email, EmailAddresses, Endpoint,
    HeaderField, Http, HttpBody, HttpDetail, HttpRequest, OutboundDetail, OutboundVerdict, Payload,
    Tls, TlsClient, TlsDetail, TlsHandshake, Url, UserAgent,
};
use rsh_fakenet::{
    Answer, EventContext, FakeNetEvent, HttpRequestRecord, PayloadSummary, Protocol, SinkAddressing,
};
use serde_json::{Map, Value, json};

use crate::shared::auth::HoneyAuth;
use crate::shared::redact::cut_hex;
use crate::shared::text::{EVENT_ITEMS, cap, capped, lossy};

/// Most characters of a banner or payload preview copied into an event.
const PREVIEW: usize = 512;
/// Most bytes of request headers copied into one event; the whole head is in the recording.
const HEADER_BYTES: usize = 32 * 1024;
/// Most bytes of a banner written in hexadecimal.
const HEX: usize = 256;
/// Most hops of a fetch listed.
const HOPS: usize = 8;

/// The addresses the DNS sinkhole hands out, which are the node's and nobody's evidence.
#[derive(Clone, Debug, Default)]
pub(crate) struct Sinks(Option<SinkAddressing>);

impl Sinks {
    pub(crate) fn new(sink: SinkAddressing) -> Self {
        Self(Some(sink))
    }

    fn holds(&self, ip: IpAddr) -> bool {
        match &self.0 {
            None => false,
            Some(SinkAddressing::Fixed { v4, v6 }) => match ip {
                IpAddr::V4(a) => v4.contains(&a),
                IpAddr::V6(a) => v6.contains(&a),
            },
            Some(SinkAddressing::PerName {
                v4_pool, v6_pool, ..
            }) => v4_pool.contains(ip) || v6_pool.as_ref().is_some_and(|p| p.contains(ip)),
        }
    }

    /// Whether `ip` is an address of the outside world.
    pub(crate) fn outside(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let public = match ip {
            IpAddr::V4(a) => {
                let [o0, o1, _, _] = a.octets();
                !(o0 == 0
                    || o0 >= 224
                    || a.is_private()
                    || a.is_loopback()
                    || a.is_link_local()
                    || a.is_documentation()
                    || (o0 == 100 && (64..128).contains(&o1))
                    || (o0 == 198 && (18..20).contains(&o1)))
            }
            IpAddr::V6(a) => {
                let [s0, s1, ..] = a.segments();
                !(a.is_loopback()
                    || a.is_unspecified()
                    || a.is_multicast()
                    || (s0 & 0xfe00) == 0xfc00
                    || (s0 & 0xffc0) == 0xfe80
                    || (s0 == 0x2001 && s1 == 0x0db8))
            }
        };
        public && !self.holds(ip)
    }
}

/// An object the event refers to, still to be stored.
#[derive(Debug)]
pub(crate) struct Attach {
    pub(crate) slot: Slot,
    pub(crate) label: &'static str,
    pub(crate) bytes: Vec<u8>,
}

/// Where the reference of a stored object goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    /// `rshoney.tls.client_hello`.
    ClientHello,
    /// `rshoney.outbound.request_head`.
    RequestHead,
}

/// An event still to be built.
#[derive(Debug)]
pub(crate) struct Draft {
    pub(crate) payload: Payload,
    pub(crate) action: String,
    pub(crate) reason: Option<String>,
    pub(crate) dns: Option<Dns>,
    pub(crate) http: Option<Http>,
    pub(crate) url: Option<Url>,
    pub(crate) user_agent: Option<UserAgent>,
    pub(crate) email: Option<Email>,
    pub(crate) request_headers: Option<HttpDetail>,
    /// `network.protocol`.
    pub(crate) protocol: &'static str,
    /// The real upstream of a fetch, when it is known.
    pub(crate) target: Option<Endpoint>,
    /// Added to `rshoney.outbound`.
    pub(crate) extra: Map<String, Value>,
    pub(crate) attach: Option<Attach>,
}

impl Draft {
    fn new(payload: Payload, action: impl Into<String>, protocol: &'static str) -> Self {
        Self {
            payload,
            action: action.into(),
            reason: None,
            dns: None,
            http: None,
            url: None,
            user_agent: None,
            email: None,
            request_headers: None,
            protocol,
            target: None,
            extra: Map::new(),
            attach: None,
        }
    }
}

fn length(b: usize) -> u64 {
    u64::try_from(b).unwrap_or(u64::MAX)
}

/// The words serde writes for a plain enum or tagged value.
fn word<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// What the twin tried to reach, as `destination`.
pub(crate) fn destination(ctx: &EventContext, sinks: &Sinks) -> Endpoint {
    let ip = ctx.destination.ip().to_canonical();
    Endpoint {
        address: Some(ip.to_string()),
        port: Some(ctx.destination_port),
        domain: ctx.destination_name.as_deref().map(capped),
        ip: sinks.outside(ip).then_some(ip),
        ..Endpoint::default()
    }
}

/// Where the traffic went, as aggregated: the name when there is one.
pub(crate) fn destination_key(event: &FakeNetEvent) -> String {
    let ctx = event.ctx();
    let protocol = match event {
        FakeNetEvent::Verdict(v) => v.protocol.as_str(),
        FakeNetEvent::Anomaly { protocol, .. } | FakeNetEvent::ClientBanner { protocol, .. } => {
            protocol.as_str()
        }
        FakeNetEvent::HttpRequest { .. } => "http",
        FakeNetEvent::ClientHello { .. } => "tls",
        FakeNetEvent::Credential { .. } => "credential",
        FakeNetEvent::Fetch(_) => "fetch",
    };
    let host = match &ctx.destination_name {
        Some(n) => cap(n, 128),
        None => ctx.destination.ip().to_canonical().to_string(),
    };
    format!("{protocol} {host}:{}", ctx.destination_port)
}

/// The bytes the twin sent and got back, as far as `event` knows.
pub(crate) fn traffic(event: &FakeNetEvent) -> (u64, u64) {
    match event {
        FakeNetEvent::Verdict(v) => (v.bytes_in, v.bytes_out),
        _ => (0, 0),
    }
}

/// An estimate of what `event` holds in memory.
pub(crate) fn weight(event: &FakeNetEvent) -> u64 {
    let n = match event {
        FakeNetEvent::Verdict(v) => {
            v.summary.len()
                + v.notes.iter().map(String::len).sum::<usize>()
                + v.payload.as_ref().map_or(0, |p| p.preview.len())
                + v.mail
                    .as_ref()
                    .map_or(0, |m| m.rcpt_to.iter().map(String::len).sum())
        }
        FakeNetEvent::HttpRequest { request, .. } => request
            .head_raw
            .len()
            .saturating_mul(3)
            .saturating_add(request.target.len()),
        FakeNetEvent::ClientHello { records, .. } => records.len(),
        FakeNetEvent::ClientBanner { bytes, .. } => bytes.len(),
        FakeNetEvent::Credential { .. } => 1024,
        FakeNetEvent::Anomaly { detail, .. } => detail.len(),
        FakeNetEvent::Fetch(f) => f.requested_url.len() + f.hops.len().saturating_mul(512),
    };
    length(n).saturating_add(512)
}

fn outbound(
    ctx: &EventContext,
    sinks: &Sinks,
    verdict: OutboundVerdict,
    url: Option<&str>,
) -> (Payload, Endpoint) {
    let target = destination(ctx, sinks);
    let detail = OutboundDetail {
        verdict: Some(verdict),
        url: url.map(capped),
        ..OutboundDetail::default()
    };
    (
        Payload::Outbound(rsh_core::event::OutboundAttempt {
            target: target.clone(),
            url: None,
            detail,
        }),
        target,
    )
}

fn detail_of(payload: &mut Payload) -> Option<&mut OutboundDetail> {
    match payload {
        Payload::Outbound(o) => Some(&mut o.detail),
        _ => None,
    }
}

/// `url` split as the ECS `url` object.
pub(crate) fn url_of(url: &str, port: u16) -> Url {
    let full = capped(url);
    let (scheme, rest) = match full.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, full.as_str()),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let domain = match host.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map_or(v6, |(a, _)| a),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    let (tail, fragment) = match tail.split_once('#') {
        Some((t, f)) => (t, Some(f.to_owned())),
        None => (tail, None),
    };
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q.to_owned())),
        None => (tail, None),
    };
    Url {
        original: Some(full.clone()),
        scheme,
        domain: (!domain.is_empty()).then(|| domain.to_ascii_lowercase()),
        port: Some(port),
        path: (!path.is_empty()).then(|| path.to_owned()),
        query,
        fragment,
        full: Some(full.clone()),
        ..Url::default()
    }
}

/// The URL a request names, from its target and the host it gave.
fn request_url(ctx: &EventContext, r: &HttpRequestRecord) -> String {
    let lower = r.target.get(..8).unwrap_or(&r.target).to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return r.target.clone();
    }
    let host = r
        .host
        .clone()
        .or_else(|| ctx.destination_name.clone())
        .unwrap_or_else(|| ctx.destination.ip().to_canonical().to_string());
    if r.method.eq_ignore_ascii_case("CONNECT") {
        return format!("https://{}", cap(&r.target, 512));
    }
    let scheme = if ctx.tls { "https" } else { "http" };
    format!("{scheme}://{}{}", cap(&host, 512), r.target)
}

fn payload_summary(p: &PayloadSummary) -> Value {
    json!({
        "size": p.size,
        "sha256": p.sha256,
        "preview": cap(&p.preview, PREVIEW),
        "truncated": p.truncated,
    })
}

fn verdict_of(protocol: Protocol, answer: &Answer) -> OutboundVerdict {
    match answer {
        // A mail or a chat the sink accepted is a success the twin was made to believe in.
        Answer::Sinkholed if matches!(protocol, Protocol::Smtp | Protocol::Irc) => {
            OutboundVerdict::Simulated
        }
        Answer::Sinkholed | Answer::NxDomain | Answer::Recorded => OutboundVerdict::Sinkholed,
        Answer::Fetched { .. } => OutboundVerdict::Fetched,
        Answer::Refused { .. } => OutboundVerdict::Denied,
    }
}

fn dns_of(d: &rsh_fakenet::events::DnsDetail) -> Dns {
    let answers: Vec<DnsAnswer> = d
        .answers
        .iter()
        .take(EVENT_ITEMS)
        .map(|a| DnsAnswer {
            data: Some(capped(a)),
            ..DnsAnswer::default()
        })
        .collect();
    let resolved: Vec<IpAddr> = d
        .answers
        .iter()
        .filter(|a| a.starts_with("A ") || a.starts_with("AAAA "))
        .filter_map(|a| a.split_whitespace().nth(1)?.parse().ok())
        .take(EVENT_ITEMS)
        .collect();
    Dns {
        id: Some(d.id.to_string()),
        dns_type: Some(
            if answers.is_empty() {
                "query"
            } else {
                "answer"
            }
            .to_owned(),
        ),
        response_code: Some(capped(&d.rcode)),
        question: Some(DnsQuestion {
            name: Some(capped(&d.qname)),
            record_type: Some(capped(&d.qtype_name)),
            class: Some(if d.qclass == 1 {
                "IN".to_owned()
            } else {
                d.qclass.to_string()
            }),
            ..DnsQuestion::default()
        }),
        answers: (!answers.is_empty()).then_some(answers),
        resolved_ip: (!resolved.is_empty()).then_some(resolved),
        ..Dns::default()
    }
}

fn client_hello_records(records: &[u8]) -> Option<Vec<u8>> {
    let mut handshake = Vec::new();
    let mut rest = records;
    // Each record: type, version, length, fragment. The message may span several.
    while let [22, _, _, hi, lo, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*hi, *lo]));
        let fragment = tail.get(..n)?;
        handshake.extend_from_slice(fragment);
        rest = tail.get(n..)?;
        if let [_, a, b, c, ..] = handshake.as_slice() {
            let want = 4 + (usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c));
            if handshake.len() >= want {
                handshake.truncate(want);
                return Some(handshake);
            }
        }
    }
    None
}

/// The sections of `event`. `auth` is the decoy's, for the honey account mark.
pub(crate) fn draft(event: FakeNetEvent, sinks: &Sinks, auth: Option<&HoneyAuth>) -> Draft {
    match event {
        FakeNetEvent::Verdict(v) => {
            let url = match &v.answer {
                Answer::Fetched { url, .. } => Some(url.clone()),
                _ => None,
            };
            let (mut payload, _) = outbound(
                &v.ctx,
                sinks,
                verdict_of(v.protocol, &v.answer),
                url.as_deref(),
            );
            if let Some(d) = detail_of(&mut payload) {
                d.bytes_out = Some(v.bytes_in);
                d.bytes_in = Some(v.bytes_out);
                if v.answer == Answer::NxDomain {
                    d.policy_rule = Some("nxdomain".into());
                }
            }
            let mut out = Draft::new(
                payload,
                format!("twin-{}", v.protocol.as_str()),
                v.protocol.as_str(),
            );
            out.reason = Some(capped(&v.summary));
            out.dns = v.dns.as_ref().map(dns_of);
            out.url = url.as_deref().map(|u| url_of(u, v.ctx.destination_port));
            match &v.answer {
                Answer::Refused { reason } => {
                    out.extra.insert("refused".into(), capped(reason).into());
                }
                Answer::Fetched {
                    final_url,
                    status,
                    sha256,
                    size,
                    ..
                } => {
                    out.extra
                        .insert("final_url".into(), capped(final_url).into());
                    out.extra.insert("status".into(), (*status).into());
                    out.extra.insert("sha256".into(), capped(sha256).into());
                    out.extra.insert("size".into(), (*size).into());
                }
                _ => {}
            }
            if let Some(p) = &v.payload {
                out.extra.insert("payload".into(), payload_summary(p));
            }
            if let Some(m) = &v.mail {
                let to: Vec<String> = m
                    .rcpt_to
                    .iter()
                    .take(EVENT_ITEMS)
                    .map(|r| capped(r))
                    .collect();
                out.email = Some(Email {
                    from: Some(EmailAddresses {
                        address: Some(vec![capped(&m.mail_from)]),
                        ..EmailAddresses::default()
                    }),
                    to: Some(EmailAddresses {
                        address: Some(to),
                        ..EmailAddresses::default()
                    }),
                    ..Email::default()
                });
                out.extra.insert(
                    "mail".into(),
                    json!({
                        "helo": m.helo.as_deref().map(capped),
                        "queue_id": capped(&m.queue_id),
                        "tls": m.tls,
                        "auth_user": m.auth_user.as_deref().map(capped),
                        "recipients": m.rcpt_to.len(),
                        "size": m.size,
                        "sha256": capped(&m.sha256),
                    }),
                );
            }
            if !v.notes.is_empty() {
                let notes: Vec<String> = v.notes.iter().take(16).map(|n| capped(n)).collect();
                out.extra.insert("notes".into(), notes.into());
            }
            out
        }
        FakeNetEvent::HttpRequest { ctx, request } => {
            let full = request_url(&ctx, &request);
            let (mut payload, _) = outbound(&ctx, sinks, OutboundVerdict::Sinkholed, Some(&full));
            let body = request.body.as_ref().map_or(0, |b| b.size);
            if let Some(d) = detail_of(&mut payload) {
                d.bytes_out = Some(length(request.head_raw.len()).saturating_add(body));
            }
            let mut out = Draft::new(payload, "twin-http-request", "http");
            let version = match request.version {
                Some(0) => Some("1.0"),
                Some(1) => Some("1.1"),
                _ => None,
            };
            out.http = Some(Http {
                version: version.map(str::to_owned),
                request: Some(HttpRequest {
                    method: Some(cap(&request.method, 64)),
                    bytes: Some(length(request.head_raw.len()).saturating_add(body)),
                    body: request.body.as_ref().map(|b| HttpBody {
                        bytes: Some(b.size),
                        ..HttpBody::default()
                    }),
                    ..HttpRequest::default()
                }),
                ..Http::default()
            });
            out.url = Some(url_of(&full, ctx.destination_port));
            out.user_agent = request
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| UserAgent {
                    original: Some(capped(v)),
                    ..UserAgent::default()
                });
            let mut copied = 0usize;
            let headers: Vec<HeaderField> = request
                .headers
                .iter()
                .take(EVENT_ITEMS)
                .map_while(|(n, v)| {
                    let (name, value) = (capped(n), capped(v));
                    copied = copied.saturating_add(name.len().saturating_add(value.len()));
                    (copied <= HEADER_BYTES).then(|| HeaderField {
                        name: Some(name),
                        value: Some(value),
                        ..HeaderField::default()
                    })
                })
                .collect();
            let order = headers
                .iter()
                .filter_map(|h| h.name.as_deref())
                .collect::<Vec<_>>()
                .join(",");
            if headers.len() < request.headers.len() {
                out.extra
                    .insert("headers".into(), request.headers.len().into());
            }
            out.request_headers = Some(HttpDetail {
                header_order: Some(capped(&order)),
                request_headers: Some(headers),
                ..HttpDetail::default()
            });
            if let Some(m) = &request.malformed {
                out.extra.insert("malformed".into(), capped(m).into());
            }
            if let Some(b) = &request.body {
                out.extra.insert("body".into(), payload_summary(b));
            }
            if !request.head_raw.is_empty() {
                out.attach = Some(Attach {
                    slot: Slot::RequestHead,
                    label: "twin-http-request-head",
                    bytes: request.head_raw,
                });
            }
            out
        }
        FakeNetEvent::ClientHello {
            ctx,
            sni,
            alpn,
            records,
            incomplete,
        } => {
            let (ja3_string, ja3, ja4) = client_hello_records(&records)
                .map(|m| crate::shared::tls::client_hello_fingerprints(&m))
                .unwrap_or_default();
            let tls = Tls {
                client: Some(TlsClient {
                    ja3,
                    ja4,
                    server_name: sni.as_deref().map(capped),
                    ..TlsClient::default()
                }),
                ..Tls::default()
            };
            let detail = TlsDetail {
                ja3_string: ja3_string.as_deref().map(capped),
                offered_alpn: (!alpn.is_empty())
                    .then(|| alpn.iter().take(EVENT_ITEMS).map(|a| capped(a)).collect()),
                ..TlsDetail::default()
            };
            let _ = &ctx;
            let mut out = Draft::new(
                Payload::Tls(TlsHandshake {
                    tls,
                    detail: Some(detail),
                }),
                "twin-tls-client-hello",
                "tls",
            );
            if incomplete {
                out.extra.insert("incomplete".into(), true.into());
            }
            if !records.is_empty() {
                out.attach = Some(Attach {
                    slot: Slot::ClientHello,
                    label: "twin-tls-client-hello",
                    bytes: records,
                });
            }
            out
        }
        FakeNetEvent::ClientBanner {
            ctx,
            protocol,
            bytes,
        } => {
            let (mut payload, _) = outbound(&ctx, sinks, OutboundVerdict::Sinkholed, None);
            if let Some(d) = detail_of(&mut payload) {
                d.bytes_out = Some(length(bytes.len()));
            }
            let mut out = Draft::new(payload, "twin-banner", protocol.as_str());
            out.extra
                .insert("banner".into(), lossy(&bytes, PREVIEW).into());
            out.extra
                .insert("banner_hex".into(), cut_hex(&bytes, HEX).into());
            out
        }
        FakeNetEvent::Credential {
            ctx: _,
            service,
            credential,
        } => {
            let service = cap(&service, 64);
            let mut c = CredentialAttempt::from_captured(&service, &credential, None);
            c.credential.honey_account = auth.map(|a| a.is_honey_credential(&credential));
            Draft::new(Payload::Credential(c), "twin-credential", "credential")
        }
        FakeNetEvent::Anomaly {
            ctx: _,
            protocol,
            kind,
            detail,
        } => {
            let code = match word(&kind) {
                Value::String(s) => s,
                _ => "anomaly".to_owned(),
            };
            Draft::new(
                Payload::Anomaly(AnomalyDetail {
                    protocol: Some(protocol.as_str().to_owned()),
                    code: Some(code),
                    detail: Some(capped(&detail)),
                    ..AnomalyDetail::default()
                }),
                "twin-anomaly",
                protocol.as_str(),
            )
        }
        FakeNetEvent::Fetch(f) => {
            let fetched = matches!(f.answer, Answer::Fetched { .. });
            let verdict = if fetched {
                OutboundVerdict::Fetched
            } else {
                OutboundVerdict::Denied
            };
            let (mut payload, mut target) =
                outbound(&f.ctx, sinks, verdict, Some(&f.requested_url));
            let policy = f.policy.as_ref().map(word);
            if let Some(d) = detail_of(&mut payload) {
                d.policy_rule = policy.as_ref().map(|p| {
                    match (
                        p.get("scope").and_then(Value::as_str),
                        p.get("decoy").and_then(Value::as_str),
                    ) {
                        (Some(s), Some(decoy)) => cap(&format!("fetch-{s}:{decoy}"), 256),
                        (Some(s), None) => format!("fetch-{s}"),
                        _ => "fetch".to_owned(),
                    }
                });
            }
            let mut out = Draft::new(payload, "twin-fetch", "fetch");
            out.url = Some(url_of(&f.requested_url, f.ctx.destination_port));
            // The real upstream of the first hop, when the proxy connected to an address.
            if let Some(a) = f.hops.iter().find_map(|h| h.connected)
                && f.hops.iter().all(|h| h.via.is_none())
                && sinks.outside(a.ip())
            {
                let ip = a.ip().to_canonical();
                target = Endpoint {
                    ip: Some(ip),
                    address: Some(ip.to_string()),
                    port: Some(a.port()),
                    domain: out.url.as_ref().and_then(|u| u.domain.clone()),
                    ..Endpoint::default()
                };
                out.target = Some(target.clone());
            }
            let _ = target;
            let hops: Vec<Value> = f
                .hops
                .iter()
                .take(HOPS)
                .map(|h| {
                    json!({
                        "url": capped(&h.url),
                        "resolved": h.resolved.iter().take(16).collect::<Vec<_>>(),
                        "connected": h.connected,
                        "via": h.via,
                        "status": h.status,
                        "error": h.error.as_deref().map(capped),
                    })
                })
                .collect();
            if !hops.is_empty() {
                out.extra.insert("hops".into(), hops.into());
            }
            if let Some(t) = &f.content_type {
                out.extra.insert("content_type".into(), capped(t).into());
            }
            out.extra.insert("elapsed_ms".into(), f.elapsed_ms.into());
            if f.cached {
                out.extra.insert("cached".into(), true.into());
            }
            match &f.answer {
                Answer::Fetched {
                    final_url,
                    status,
                    sha256,
                    size,
                    ..
                } => {
                    out.extra
                        .insert("final_url".into(), capped(final_url).into());
                    out.extra.insert("status".into(), (*status).into());
                    out.extra.insert("sha256".into(), capped(sha256).into());
                    out.extra.insert("size".into(), (*size).into());
                }
                Answer::Refused { reason } => {
                    out.extra.insert("refused".into(), capped(reason).into());
                }
                _ => {}
            }
            out
        }
    }
}

/// `tcp` or `udp`.
pub(crate) fn transport(t: Transport) -> &'static str {
    match t {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::SystemEnv;
    use rsh_core::Timestamp;
    use rsh_core::event::Event;
    use rsh_fakenet::{
        AnomalyKind, Answer, FetchHop, FetchRecord, HttpRequestRecord, MailEnvelope,
        PayloadSummary, Protocol, Verdict,
    };
    use std::net::SocketAddr;

    #[test]
    fn only_outside_addresses_are_destination_ips() {
        let s = Sinks::new(SinkAddressing::Fixed {
            v4: vec!["93.184.216.34".parse().unwrap_or_else(|e| panic!("{e}"))],
            v6: Vec::new(),
        });
        for inside in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.168.1.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "203.0.113.9",
            // The sinkhole's own.
            "93.184.216.34",
        ] {
            assert!(
                !s.outside(inside.parse().unwrap_or_else(|e| panic!("{e}"))),
                "{inside}"
            );
        }
        for out in ["93.184.216.35", "8.8.8.8", "2606:4700::1111"] {
            assert!(
                s.outside(out.parse().unwrap_or_else(|e| panic!("{e}"))),
                "{out}"
            );
        }
    }

    #[test]
    fn urls_are_split() {
        let u = url_of("http://u:p@Evil.Example:8080/a/b.sh?x=1#f", 8080);
        assert_eq!(u.scheme.as_deref(), Some("http"));
        assert_eq!(u.domain.as_deref(), Some("evil.example"));
        assert_eq!(u.path.as_deref(), Some("/a/b.sh"));
        assert_eq!(u.query.as_deref(), Some("x=1"));
        assert_eq!(u.fragment.as_deref(), Some("f"));
        assert_eq!(
            url_of("https://[::1]:8443/", 8443).domain.as_deref(),
            Some("::1")
        );
        assert_eq!(url_of("nonsense", 1).domain.as_deref(), Some("nonsense"));
    }

    #[test]
    fn a_client_hello_is_taken_out_of_its_records() {
        let message = [1, 0, 0, 3, 9, 8, 7];
        let mut records = vec![22, 3, 1, 0, 4];
        records.extend_from_slice(&message[..4]);
        records.extend_from_slice(&[22, 3, 1, 0, 3]);
        records.extend_from_slice(&message[4..]);
        assert_eq!(
            client_hello_records(&records).as_deref(),
            Some(&message[..])
        );
        assert_eq!(client_hello_records(&records[..7]), None);
        assert_eq!(client_hello_records(&[23, 3, 1, 0, 1, 0]), None);
    }

    /// One event of every kind that carries what a twin sent, made of `bytes` and `text`.
    fn events(bytes: &[u8], text: &str) -> Vec<FakeNetEvent> {
        let ctx = EventContext {
            time_unix_ms: bytes.len() as u64,
            conn_id: 1,
            transport: Transport::Tcp,
            client: SocketAddr::from(([10, 0, 0, 2], 40_000)),
            destination: SocketAddr::from(([93, 184, 216, 34], 80)),
            destination_name: Some(text.to_owned()),
            destination_port: 80,
            session: None,
            tls: false,
            gateway: None,
        };
        let text = text.to_owned();
        vec![
            FakeNetEvent::Verdict(Verdict {
                ctx: ctx.clone(),
                protocol: Protocol::Smtp,
                summary: text.clone(),
                answer: Answer::Refused {
                    reason: text.clone(),
                },
                bytes_in: u64::MAX,
                bytes_out: u64::MAX,
                payload: Some(PayloadSummary {
                    size: u64::MAX,
                    sha256: text.clone(),
                    preview: text.clone(),
                    truncated: true,
                }),
                mail: Some(MailEnvelope {
                    helo: Some(text.clone()),
                    mail_from: text.clone(),
                    rcpt_to: vec![text.clone(); 3],
                    size: u64::MAX,
                    sha256: text.clone(),
                    queue_id: text.clone(),
                    tls: true,
                    auth_user: Some(text.clone()),
                }),
                dns: None,
                notes: vec![text.clone(); 40],
            }),
            FakeNetEvent::HttpRequest {
                ctx: ctx.clone(),
                request: HttpRequestRecord {
                    method: text.clone(),
                    target: text.clone(),
                    version: bytes.first().copied(),
                    host: Some(text.clone()),
                    headers: vec![(text.clone(), text.clone()); 200],
                    head_raw: bytes.to_vec(),
                    body: None,
                    malformed: Some(text.clone()),
                },
            },
            FakeNetEvent::ClientHello {
                ctx: ctx.clone(),
                sni: Some(text.clone()),
                alpn: vec![text.clone(); 40],
                records: bytes.to_vec(),
                incomplete: true,
            },
            FakeNetEvent::ClientBanner {
                ctx: ctx.clone(),
                protocol: Protocol::Generic,
                bytes: bytes.to_vec(),
            },
            FakeNetEvent::Anomaly {
                ctx: ctx.clone(),
                protocol: Protocol::Generic,
                kind: AnomalyKind::Malformed,
                detail: text.clone(),
            },
            FakeNetEvent::Fetch(FetchRecord {
                ctx,
                requested_url: text.clone(),
                hops: vec![
                    FetchHop {
                        url: text.clone(),
                        resolved: Vec::new(),
                        connected: None,
                        via: None,
                        status: Some(u16::MAX),
                        error: Some(text.clone()),
                    };
                    40
                ],
                answer: Answer::Fetched {
                    url: text.clone(),
                    final_url: text.clone(),
                    status: u16::MAX,
                    sha256: text.clone(),
                    size: u64::MAX,
                },
                content_type: Some(text),
                elapsed_ms: u64::MAX,
                cached: true,
                policy: None,
            }),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        #[test]
        fn any_bytes_are_safe(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
            let _ = client_hello_records(&bytes);
            let text = String::from_utf8_lossy(&bytes);
            let _ = url_of(&text, 80);
            let sinks = Sinks::default();
            for event in events(&bytes, &text) {
                let _ = (destination_key(&event), traffic(&event), weight(&event));
                let drawn = draft(event, &sinks, None);
                let mut written = Event::from_payload(Timestamp::now(&SystemEnv::new()), drawn.payload);
                written.url = drawn.url;
                written.http = drawn.http;
                written.user_agent = drawn.user_agent;
                written.email = drawn.email;
                written.rshoney.http = drawn.request_headers;
                written.event.reason = drawn.reason;
                let held = serde_json::to_vec(&(written, drawn.extra)).map_or(usize::MAX, |v| v.len());
                // What one event keeps of an attacker's bytes is bounded.
                proptest::prop_assert!(held < 256 * 1024, "{held}");
            }
        }
    }
}
