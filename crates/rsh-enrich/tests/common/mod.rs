//! Test support: a tiny MaxMind DB writer and a capturing HTTP server.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------------------------
// MaxMind DB writer (format 2.0): IPv6 tree, 24-bit records, IPv4 under ::/96.
// ---------------------------------------------------------------------------------------------

/// A value in the MaxMind DB data section.
#[derive(Clone, Debug)]
pub enum MV {
    Str(String),
    U16(u16),
    U32(u32),
    U64(u64),
    F64(f64),
    Bool(bool),
    Map(Vec<(String, MV)>),
    Arr(Vec<MV>),
}

pub fn s(v: &str) -> MV {
    MV::Str(v.to_owned())
}

pub fn map(entries: Vec<(&str, MV)>) -> MV {
    MV::Map(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn control(out: &mut Vec<u8>, ty: u8, size: usize) {
    let (bits, ext): (u8, Vec<u8>) = if size < 29 {
        (size as u8, vec![])
    } else if size < 285 {
        (29, vec![(size - 29) as u8])
    } else if size < 65_821 {
        let s = size - 285;
        (30, vec![(s >> 8) as u8, s as u8])
    } else {
        let s = size - 65_821;
        (31, vec![(s >> 16) as u8, (s >> 8) as u8, s as u8])
    };
    if ty <= 7 {
        out.push((ty << 5) | bits);
    } else {
        out.push(bits);
        out.push(ty - 7);
    }
    out.extend(ext);
}

fn minimal_be(n: u64, width: usize) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let b = &bytes[8 - width..];
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    b[first..].to_vec()
}

pub fn encode(v: &MV, out: &mut Vec<u8>) {
    match v {
        MV::Str(s) => {
            control(out, 2, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        MV::F64(f) => {
            control(out, 3, 8);
            out.extend_from_slice(&f.to_be_bytes());
        }
        MV::U16(n) => {
            let b = minimal_be(u64::from(*n), 2);
            control(out, 5, b.len());
            out.extend(b);
        }
        MV::U32(n) => {
            let b = minimal_be(u64::from(*n), 4);
            control(out, 6, b.len());
            out.extend(b);
        }
        MV::Map(m) => {
            control(out, 7, m.len());
            for (k, v) in m {
                encode(&MV::Str(k.clone()), out);
                encode(v, out);
            }
        }
        MV::U64(n) => {
            let b = minimal_be(*n, 8);
            control(out, 9, b.len());
            out.extend(b);
        }
        MV::Arr(a) => {
            control(out, 11, a.len());
            for v in a {
                encode(v, out);
            }
        }
        MV::Bool(b) => control(out, 14, usize::from(*b)),
    }
}

#[derive(Clone, Copy)]
enum Rec {
    Empty,
    Node(usize),
    Data(usize),
}

/// Builds a database from disjoint networks.
pub struct MmdbBuilder {
    nodes: Vec<[Rec; 2]>,
    data: Vec<u8>,
    database_type: String,
    build_epoch: u64,
}

impl MmdbBuilder {
    pub fn new(database_type: &str, build_epoch: u64) -> Self {
        Self {
            nodes: vec![[Rec::Empty, Rec::Empty]],
            data: Vec::new(),
            database_type: database_type.to_owned(),
            build_epoch,
        }
    }

    /// Inserts `record` for `net` (IPv4 networks go under `::/96`).
    pub fn insert(&mut self, net: &str, record: MV) -> &mut Self {
        let net: ipnet::IpNet = net.parse().expect("test network");
        let (bits, len): (u128, u8) = match net {
            ipnet::IpNet::V4(n) => (u128::from(u32::from(n.network())), 96 + n.prefix_len()),
            ipnet::IpNet::V6(n) => (u128::from(n.network()), n.prefix_len()),
        };
        assert!(len > 0);
        let offset = self.data.len();
        encode(&record, &mut self.data);
        let mut node = 0usize;
        for depth in 0..len {
            let bit = ((bits >> (127 - u32::from(depth))) & 1) as usize;
            if depth == len - 1 {
                self.nodes[node][bit] = Rec::Data(offset);
                break;
            }
            node = match self.nodes[node][bit] {
                Rec::Node(n) => n,
                Rec::Empty => {
                    let n = self.nodes.len();
                    self.nodes.push([Rec::Empty, Rec::Empty]);
                    self.nodes[node][bit] = Rec::Node(n);
                    n
                }
                Rec::Data(_) => panic!("overlapping networks are not supported"),
            };
        }
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let count = self.nodes.len();
        let value = |r: Rec| -> u32 {
            match r {
                Rec::Empty => count as u32,
                Rec::Node(n) => n as u32,
                Rec::Data(off) => (count + 16 + off) as u32,
            }
        };
        let mut out = Vec::new();
        for [l, r] in &self.nodes {
            for v in [value(*l), value(*r)] {
                out.extend_from_slice(&v.to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        let meta = map(vec![
            ("binary_format_major_version", MV::U16(2)),
            ("binary_format_minor_version", MV::U16(0)),
            ("build_epoch", MV::U64(self.build_epoch)),
            ("database_type", s(&self.database_type)),
            (
                "description",
                map(vec![("en", s("rsh-enrich test database"))]),
            ),
            ("ip_version", MV::U16(6)),
            ("languages", MV::Arr(vec![s("en")])),
            ("node_count", MV::U32(count as u32)),
            ("record_size", MV::U16(24)),
        ]);
        encode(&meta, &mut out);
        out
    }
}

/// A GeoIP2-City-layout record.
pub fn city_record(country: &str, region: &str, city: &str, lat: f64, lon: f64, radius: u16) -> MV {
    map(vec![
        ("city", map(vec![("names", map(vec![("en", s(city))]))])),
        (
            "country",
            map(vec![
                ("iso_code", s(country)),
                ("names", map(vec![("en", s(&format!("Country {country}")))])),
            ]),
        ),
        (
            "location",
            map(vec![
                ("accuracy_radius", MV::U16(radius)),
                ("latitude", MV::F64(lat)),
                ("longitude", MV::F64(lon)),
            ]),
        ),
        (
            "subdivisions",
            MV::Arr(vec![map(vec![
                ("iso_code", s(region)),
                ("names", map(vec![("en", s(&format!("Region {region}")))])),
            ])]),
        ),
    ])
}

/// A GeoLite2-ASN-layout record.
pub fn asn_record(asn: u32, org: &str) -> MV {
    map(vec![
        ("autonomous_system_number", MV::U32(asn)),
        ("autonomous_system_organization", s(org)),
    ])
}

/// Writes `bytes` to `path` atomically (temporary file, then rename).
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).expect("write temp db");
    std::fs::rename(&tmp, path).expect("rename db");
}

// ---------------------------------------------------------------------------------------------
// Capturing HTTP server.
// ---------------------------------------------------------------------------------------------

/// A canned HTTP response.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub delay: Option<Duration>,
}

impl Reply {
    pub fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_owned(),
            delay: None,
        }
    }
}

type Script = Arc<dyn Fn(&str) -> Reply + Send + Sync>;

/// A one-request-per-connection HTTP/1.1 server on an ephemeral port that records the raw
/// bytes of every request.
pub struct CaptureServer {
    pub addr: SocketAddr,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    hits: Arc<AtomicUsize>,
    script: Arc<Mutex<Script>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CaptureServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

impl CaptureServer {
    pub async fn start(script: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let script: Arc<Mutex<Script>> = Arc::new(Mutex::new(Arc::new(script)));
        let (r2, h2, s2) = (requests.clone(), hits.clone(), script.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (r3, h3, s3) = (r2.clone(), h2.clone(), s2.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    // Read headers, then the body announced by Content-Length.
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(i) = find(&buf, b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_lowercase();
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while buf.len() < header_end + len {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let path = String::from_utf8_lossy(&buf)
                        .lines()
                        .next()
                        .and_then(|l| l.split(' ').nth(1))
                        .unwrap_or("")
                        .to_owned();
                    r3.lock().push(buf);
                    h3.fetch_add(1, Ordering::SeqCst);
                    let f = s3.lock().clone();
                    let reply = f(&path);
                    if let Some(d) = reply.delay {
                        tokio::time::sleep(d).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        reply.status,
                        reply.body.len(),
                        reply.body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Self {
            addr,
            requests,
            hits,
            script,
            task,
        }
    }

    pub fn set_script(&self, script: impl Fn(&str) -> Reply + Send + Sync + 'static) {
        *self.script.lock() = Arc::new(script);
    }

    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().clone()
    }

    pub fn url(&self, path_template: &str) -> String {
        format!("http://{}{}", self.addr, path_template)
    }
}

pub fn ip(s: &str) -> IpAddr {
    s.parse().expect("test address")
}
