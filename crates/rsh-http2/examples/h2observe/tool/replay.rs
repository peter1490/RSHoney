//! Serves a persona so that the tool can observe it as it observed the reference.
//!
//! The handler answers each request with the response the reference gave (status, fields
//! and body); how that is framed and encoded, and everything around it, is the engine's and
//! the persona's. The transport is TLS with ALPN `h2`, over loopback TCP ([`over_tcp`]) or
//! an in-memory pipe ([`over_pipe`]), which the tests run on tokio's paused clock.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, SystemEnv, TlsSummary};
use rsh_http2::frame::{self, FrameHeader, PREFACE};
use rsh_http2::hpack::Decoder;
use rsh_http2::persona::WindowUpdatePolicy;
use rsh_http2::{
    BodyFraming, H2Handler, H2Persona, H2Request, Response, ResponseField, ResponsePlan,
    StreamingRequest, serve_connection,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::client::{run_script, run_script_on, stalls};
use super::model::{Act, Event, FrameRec, Observation, ProbeRecord, unpack_hex};
use super::probes::{SITE_FILES, site_file};

/// Method and path of a request.
type Target = (String, String);

/// A response of the reference.
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Bytes,
    /// The DATA sizes of a `multipart/byteranges` response: the server makes each part's
    /// header and content separately, which is the application's doing, not the engine's.
    parts: Option<Vec<u32>>,
}

/// The requests of a script, by stream.
fn requests(script: &[Act]) -> BTreeMap<u32, Target> {
    let mut out = BTreeMap::new();
    let mut decoder = Decoder::for_connection(1 << 17);
    for act in script {
        match act {
            Act::Conditional { stream, path, .. } => {
                out.entry(*stream)
                    .or_insert_with(|| ("GET".to_string(), path.clone()));
            }
            Act::Send { hex, .. } => {
                let Ok(data) = unpack_hex(hex) else {
                    continue;
                };
                let mut rest = data
                    .strip_prefix(PREFACE.as_slice())
                    .unwrap_or(&data)
                    .to_vec();
                let mut open: Option<(u32, BytesMut)> = None;
                while let Some(h) = FrameHeader::parse(&rest) {
                    let total = 9 + h.length as usize;
                    if rest.len() < total {
                        break;
                    }
                    let payload = Bytes::copy_from_slice(rest.get(9..total).unwrap_or_default());
                    rest.drain(..total);
                    let ended = h.flags & 0x4 != 0;
                    match frame::decode_payload(&h, payload) {
                        Ok(frame::Frame::Headers { fragment, .. }) => {
                            open = Some((h.stream_id, BytesMut::from(&fragment[..])));
                        }
                        Ok(frame::Frame::Continuation { fragment, .. }) => {
                            if let Some((_, block)) = open.as_mut() {
                                block.extend_from_slice(&fragment);
                            }
                        }
                        _ => continue,
                    }
                    if !ended {
                        continue;
                    }
                    let Some((stream, block)) = open.take() else {
                        continue;
                    };
                    let Ok(decoded) = decoder.decode(&block.freeze(), 1 << 20) else {
                        continue;
                    };
                    let value = |name: &str| {
                        decoded
                            .fields
                            .iter()
                            .find(|f| f.name == name.as_bytes())
                            .map(|f| String::from_utf8_lossy(&f.value).into_owned())
                    };
                    if let (Some(method), Some(path)) = (value(":method"), value(":path")) {
                        out.entry(stream).or_insert((method, path));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The response on `stream` of a run, and whether its body is all there.
fn reply(events: &[Event], stream: u32, method: &str) -> Option<(Reply, bool)> {
    let frames: Vec<&FrameRec> = events
        .iter()
        .filter_map(|e| match e {
            Event::Frame(f) if f.stream == stream => Some(f.as_ref()),
            _ => None,
        })
        .collect();
    let head = frames.iter().find(|f| f.kind == "HEADERS")?;
    let fields = head.fields.as_ref()?;
    let status: u16 = fields
        .iter()
        .find(|f| f.name == ":status")?
        .value
        .parse()
        .ok()?;
    let headers: Vec<(String, String)> = fields
        .iter()
        .filter(|f| f.name != ":status")
        .map(|f| (f.name.clone(), f.value.clone()))
        .collect();
    let length: Option<usize> = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok());
    if method == "HEAD" || status == 304 || head.flags & 1 != 0 {
        let body = Bytes::new();
        return Some((
            Reply {
                status,
                headers,
                body,
                parts: None,
            },
            true,
        ));
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let mut body = Vec::new();
    let mut complete = true;
    let mut ended = false;
    for f in frames.iter().filter(|f| f.kind == "DATA") {
        match f.body.as_deref().and_then(|b| engine.decode(b).ok()) {
            Some(b) => body.extend(b),
            None => complete = complete && f.length == 0,
        }
        ended |= f.flags & 1 != 0;
    }
    if length.is_some_and(|l| l != body.len()) || !ended {
        complete = false;
    }
    if !complete
        && let Some(l) = length
        && SITE_FILES.iter().any(|(_, len)| *len == l)
    {
        body = site_file(l);
        complete = true;
    }
    let multipart = headers
        .iter()
        .any(|(n, v)| n == "content-type" && v.starts_with("multipart/byteranges"));
    let parts = (multipart && complete).then(|| {
        frames
            .iter()
            .filter(|f| f.kind == "DATA")
            .map(|f| f.length)
            .collect()
    });
    Some((
        Reply {
            status,
            headers,
            body: body.into(),
            parts,
        },
        complete,
    ))
}

/// The responses of the reference, by request.
pub struct Site {
    by_target: BTreeMap<Target, Reply>,
}

impl Site {
    pub fn new(obs: &Observation) -> Site {
        let mut by_target = BTreeMap::new();
        for p in &obs.probes {
            for (stream, target) in requests(&p.script) {
                if let Some((r, true)) = reply(&p.events, stream, &target.0) {
                    by_target.entry(target).or_insert(r);
                }
            }
        }
        Site { by_target }
    }
}

/// The handler of one connection: what the reference answered in one probe.
pub struct Replay {
    site: Arc<Site>,
    by_stream: BTreeMap<u32, Reply>,
    /// The persona opens a stream window when the body is first read.
    read_opens_window: bool,
}

/// The request is for the reference's reverse proxy.
fn proxied(request: &H2Request) -> bool {
    request
        .field(":path")
        .is_some_and(|p| p.starts_with(b"/app/"))
}

fn opens_on_read(persona: &H2Persona) -> bool {
    persona.flow_control.stream == WindowUpdatePolicy::MaximumOnRead
}

impl Replay {
    pub fn new(site: Arc<Site>, probe: &ProbeRecord, persona: &H2Persona) -> Replay {
        let mut by_stream = BTreeMap::new();
        for (stream, target) in requests(&probe.script) {
            if let Some((mut r, complete)) = reply(&probe.events, stream, &target.0) {
                if !complete && let Some(full) = site.by_target.get(&target) {
                    r.body = full.body.clone();
                }
                by_stream.insert(stream, r);
            }
        }
        Replay {
            site,
            by_stream,
            read_opens_window: opens_on_read(persona),
        }
    }

    fn answer(&self, request: &H2Request) -> ResponsePlan {
        let value = |name: &str| {
            request
                .field(name)
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .unwrap_or_default()
        };
        let target = (value(":method"), value(":path"));
        let reply = self
            .by_stream
            .get(&request.stream_id)
            .or_else(|| self.site.by_target.get(&target))
            .or_else(|| {
                self.site
                    .by_target
                    .get(&("GET".to_string(), "/".to_string()))
            });
        match reply {
            Some(r) => {
                let mut response = Response::new(r.status);
                response.headers = r
                    .headers
                    .iter()
                    .map(|(n, v)| ResponseField {
                        name: Bytes::copy_from_slice(n.as_bytes()),
                        value: Bytes::copy_from_slice(v.as_bytes()),
                        sensitive: false,
                    })
                    .collect();
                response.body = r.body.clone();
                if let Some(parts) = &r.parts {
                    response.framing = BodyFraming::Sizes(parts.clone());
                }
                ResponsePlan::Respond(response)
            }
            None => ResponsePlan::NoResponse,
        }
    }
}

/// Serves any client on an ephemeral port: each request is answered with what the reference
/// answered to the same method and path.
// Used by the tests with real clients; the binary checks probe by probe.
#[allow(dead_code)]
pub async fn listen(target: &Candidate) -> Result<std::net::SocketAddr, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (tls, persona, site) = (
        target.tls.clone(),
        target.persona.clone(),
        target.site.clone(),
    );
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = Arc::new(Replay {
                site: site.clone(),
                by_stream: BTreeMap::new(),
                read_opens_window: opens_on_read(&persona),
            });
            tokio::spawn(serve(
                Box::new(socket),
                tls.clone(),
                persona.clone(),
                handler,
            ));
        }
    });
    Ok(addr)
}

impl H2Handler for Replay {
    fn handle<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: H2Request,
    ) -> BoxFuture<'a, ResponsePlan> {
        let plan = self.answer(&request);
        Box::pin(async move { plan })
    }

    /// Like the reference, answers before the body has arrived. Where a location served by
    /// an application (`/app/`, the reference's reverse proxy) reads it first, a server
    /// that opens the window when it starts to read is followed by a handler that reads;
    /// for one that returns what it has read, the engine collects the body itself, so that
    /// the updates do not depend on how soon a handler runs.
    fn stream_request(&self, _conn: &ConnInfo, request: &H2Request) -> bool {
        !proxied(request) || self.read_opens_window
    }

    fn handle_stream<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        stream: StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        let plan = self.answer(&stream.request);
        let read = proxied(&stream.request);
        // Elsewhere the body is dropped, so the engine credits it back as it arrives.
        Box::pin(async move {
            if read {
                let limit = stream.body.collect_limit();
                stream.body.collect(limit).await;
            }
            plan
        })
    }
}

/// A TLS server with a new self-signed certificate that offers `h2`.
// `ring::default_provider` is deprecated for lacking post-quantum groups; a loopback
// check needs none.
#[allow(deprecated)]
pub fn acceptor(authority: &str) -> Result<TlsAcceptor, String> {
    let certified = rcgen::generate_simple_self_signed(vec![authority.to_string()])
        .map_err(|e| e.to_string())?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn serve(io: BoxedIo, tls: TlsAcceptor, persona: Arc<H2Persona>, handler: Arc<Replay>) {
    let Ok(stream) = tls.accept(io).await else {
        return;
    };
    let mut conn = ConnInfo::for_test();
    // The engine applies its cleartext rules to a connection without TLS.
    conn.tls = Some(TlsSummary {
        version: "TLSv1.3".into(),
        cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
        sni: None,
        alpn: Some("h2".into()),
    });
    let _ = serve_connection(stream, conn, persona, handler, Arc::new(SystemEnv::new())).await;
}

/// What a probe is run against.
#[derive(Clone)]
pub struct Candidate {
    pub tls: TlsAcceptor,
    pub persona: Arc<H2Persona>,
    pub site: Arc<Site>,
    pub authority: String,
}

/// Runs one probe against the persona over an in-memory pipe.
// The binary checks over TCP; the tests replay over a pipe.
#[allow(dead_code)]
pub async fn over_pipe(target: &Candidate, probe: &ProbeRecord) -> Vec<Event> {
    // A client that stalls stands behind a path that does not take a whole download.
    let room = if stalls(&probe.script) {
        64 << 10
    } else {
        32 << 20
    };
    let (client, server) = tokio::io::duplex(room);
    let handler = Arc::new(Replay::new(target.site.clone(), probe, &target.persona));
    let task = tokio::spawn(serve(
        Box::new(server),
        target.tls.clone(),
        target.persona.clone(),
        handler,
    ));
    let events = run_script_on(
        Box::new(client),
        &target.authority,
        &probe.script,
        probe.compact,
        probe.slow,
    )
    .await;
    task.abort();
    events
}

/// Runs one probe against the persona over loopback TCP, as against a real server.
pub async fn over_tcp(target: &Candidate, probe: &ProbeRecord) -> Result<Vec<Event>, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let handler = Arc::new(Replay::new(target.site.clone(), probe, &target.persona));
    let (tls, persona) = (target.tls.clone(), target.persona.clone());
    let task = tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            let _ = socket.set_nodelay(true);
            serve(Box::new(socket), tls, persona, handler).await;
        }
    });
    let events = run_script(
        addr,
        &target.authority,
        &probe.script,
        probe.compact,
        probe.slow,
    )
    .await;
    task.abort();
    Ok(events)
}
