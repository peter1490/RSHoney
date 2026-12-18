//! Synthetic observation builders shared by the integration tests.
//!
//! Every request here is synthetic: generic shapes that trigger extractors, not working
//! exploits for any real product.

#![allow(dead_code)]

use rsh_novelty::{
    Engine, EngineConfig, MarkerDescriptor, Millis, Observation, ObservationContext, RouteMatch,
    SourceClass,
};

pub fn markers() -> MarkerDescriptor {
    MarkerDescriptor::starter().expect("starter descriptor")
}

pub fn engine() -> Engine {
    Engine::new(EngineConfig::default(), &markers()).expect("engine")
}

pub fn engine_with(cfg: EngineConfig) -> Engine {
    Engine::new(cfg, &markers()).expect("engine")
}

/// Context builder.
#[derive(Clone)]
pub struct Ctx(pub ObservationContext);

impl Ctx {
    pub fn new(product: &str, source: &str) -> Self {
        Ctx(ObservationContext {
            decoy: "decoy-1".into(),
            product: product.into(),
            version: Some("1.0".into()),
            source: source.parse().expect("ip"),
            session: format!("ses-{source}"),
            route: RouteMatch::Miss,
            ..Default::default()
        })
    }
    pub fn decoy(mut self, d: &str) -> Self {
        self.0.decoy = d.into();
        self
    }
    pub fn session(mut self, s: &str) -> Self {
        self.0.session = s.into();
        self
    }
    pub fn pre_auth(mut self) -> Self {
        self.0.pre_auth = true;
        self
    }
    pub fn edge(mut self) -> Self {
        self.0.edge_device = true;
        self
    }
    pub fn route(mut self, r: RouteMatch) -> Self {
        self.0.route = r;
        self
    }
    pub fn class(mut self, c: SourceClass) -> Self {
        self.0.source_class = c;
        self
    }
    pub fn signature(mut self, s: &str) -> Self {
        self.0.signatures.push(s.into());
        self
    }
    pub fn version(mut self, v: &str) -> Self {
        self.0.version = Some(v.into());
        self
    }
}

pub fn http(id: &str, at: u64, raw: &[u8], ctx: &Ctx) -> Observation {
    Observation::new(id, Millis(at), "http", raw.to_vec(), ctx.0.clone())
}

/// A synthetic binary body: a serialisation magic followed by a deterministic filler.
pub fn serial_body(seed: u8, len: usize) -> Vec<u8> {
    let mut b = vec![0xac, 0xed, 0x00, 0x05, 0x73, 0x72];
    let mut x = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(17);
    while b.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b.push((x & 0xff) as u8);
    }
    b
}

/// A POST carrying a serialised-object body to a path the profile does not know. `seed`
/// picks the payload family; `token` varies the path and a short field inside the body, as a
/// replayed exploit with a fresh callback token would.
pub fn operator_request(token: &str, seed: u8) -> Vec<u8> {
    let mut body = serial_body(seed, 300);
    for (i, b) in token.bytes().take(16).enumerate() {
        if let Some(slot) = body.get_mut(100 + i) {
            *slot = b;
        }
    }
    let mut r = format!(
        "POST /portal/{token}/session-handler HTTP/1.1\r\nHost: vpn.example\r\nContent-Type: application/x-java-serialized-object\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(&body);
    r
}

/// A GET with a query parameter.
pub fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: decoy.example\r\nUser-Agent: synthetic\r\n\r\n")
        .into_bytes()
}
