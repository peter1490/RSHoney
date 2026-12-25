//! Replays of the exchanges captured from MIT Kerberos 1.21.3 (Debian 13) against the engine
//! with the captured persona (`tests/fixtures/captured-krb5-1.21.3/`, see its PROVENANCE.md).
//!
//! Every captured request is sent to the engine with its clock at the capture time. The
//! engine's ticket-granting keys are the reference's (restored through the sealed form), so
//! the captured tickets and authenticators verify, and both replies can be decrypted. Replies
//! are compared as DER trees, in order, after decryption of the encrypted parts. Normalised:
//! `stime`/`susec` of errors, times within two seconds, and the octets (not the lengths) of
//! session keys, strengthen keys, ciphers, checksums and PAC signatures that depend on random
//! keys. Everything else is compared octet for octet.
//!
//! Where the engine differs from MIT on purpose, the scenario is listed with the answer the
//! engine gives instead, and the test fails if either side changes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use proptest::prelude::*;
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_kerberos::crypto::{self, Etype, Key};
use rsh_proto_kerberos::pac::resign_pac;
use rsh_proto_kerberos::persona::ServiceReferral;
use rsh_proto_kerberos::state::{SealedSecrets, TicketStore};
use rsh_proto_kerberos::{
    DatagramAction, DecoyState, EventLog, HeuristicTable, KdcDatagram, KdcEventKind, KdcHandler,
    KdcPersona, KdcServices, MemoryPrincipalStore, serve_connection, serve_kpasswd_connection,
};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const REALM: &str = "NORTHWIND-TRADING.EXAMPLE";

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/captured-krb5-1.21.3/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn transcripts() -> Vec<Value> {
    let v: Value = serde_json::from_str(&fixture("transcripts.json")).expect("transcripts.json");
    v["scenarios"].as_array().expect("scenarios").clone()
}

fn base_persona() -> KdcPersona {
    KdcPersona::from_yaml(&fixture("persona.yaml")).unwrap_or_else(|e| panic!("{e}"))
}

/// The persona of a variant of the reference (`kdc.conf` or `krb5.conf` changes).
fn persona_for(variant: &str) -> KdcPersona {
    let mut p = base_persona();
    match variant {
        "kdc" => {}
        // kdc_max_dgram_reply_size = 200
        "kdc-toobig" => p.transport.datagram.max_reply_bytes = 200,
        // clockskew = 10
        "kdc-shortskew" => p.clock_skew_secs = 10,
        // [domain_realm] .kestrel.test = PARTNER.KESTREL.TEST, host-based referrals
        "kdc-referral" => {
            p.tgs_exchange.referrals = vec![ServiceReferral {
                domain: "kestrel.test".to_owned(),
                realm: "PARTNER.KESTREL.TEST".to_owned(),
            }];
        }
        other => panic!("unknown variant {other}"),
    }
    p.validate().unwrap_or_else(|e| panic!("{e}"));
    p
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// The reference's random keys, by `name@REALM`, from its `klist -k -K -e` output.
fn reference_keys() -> BTreeMap<(String, i32), Vec<u8>> {
    let mut keys = BTreeMap::new();
    for line in fixture("klist.txt").lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [_, principal, etype, key] = parts.as_slice() else {
            continue;
        };
        let id = match *etype {
            "(aes256-cts-hmac-sha1-96)" => 18,
            "(aes128-cts-hmac-sha1-96)" => 17,
            other => panic!("unexpected key type {other}"),
        };
        let key = hex::decode(key.trim_start_matches("(0x").trim_end_matches(')')).expect("key");
        let name = principal.split('@').next().expect("name").to_owned();
        keys.insert((name, id), key);
    }
    assert_eq!(keys.len(), 8, "krbtgt, both kadmin services and the trust");
    keys
}

/// The bait passwords of `directory.yaml`, by `name`.
fn passwords() -> BTreeMap<String, String> {
    let v: Value = serde_yaml_ng::from_str(&fixture("directory.yaml")).expect("directory.yaml");
    v["principals"]
        .as_array()
        .expect("principals")
        .iter()
        .filter_map(|p| {
            let name: Vec<&str> = p["name"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            Some((name.join("/"), p["bait"]["password"].as_str()?.to_owned()))
        })
        .collect()
}

/// Who holds the random keys: the reference's for tickets and messages it produced, the
/// decoy's (same ticket-granting keys, password keys elsewhere) for the engine's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Reference,
    Decoy,
}

struct Keys {
    reference: BTreeMap<(String, i32), Vec<u8>>,
    passwords: BTreeMap<String, String>,
    /// String-to-key is slow: each password key is derived once.
    derived: Mutex<BTreeMap<(String, i32), Key>>,
}

impl Keys {
    fn new() -> Self {
        Self {
            reference: reference_keys(),
            passwords: passwords(),
            derived: Mutex::default(),
        }
    }

    fn of_password(&self, name: &str, etype: i32) -> Option<Key> {
        let pw = self.passwords.get(name)?;
        let e = Etype::from_id(etype)?;
        let mut derived = self.derived.lock().expect("cache");
        if let Some(k) = derived.get(&(name.to_owned(), etype)) {
            return Some(k.clone());
        }
        let salt = format!("{REALM}{}", name.replace('/', ""));
        let key = crypto::string_to_key(e, pw.as_bytes(), salt.as_bytes(), None).ok()?;
        derived.insert((name.to_owned(), etype), key.clone());
        Some(key)
    }

    /// The key that encrypts tickets for `name`.
    fn service(&self, side: Side, name: &str, etype: i32) -> Key {
        self.try_service(side, name, etype)
            .unwrap_or_else(|| panic!("no key for {name} etype {etype}"))
    }

    /// The same, for a request that may name anything.
    fn try_service(&self, side: Side, name: &str, etype: i32) -> Option<Key> {
        let tgs = name == format!("krbtgt/{REALM}");
        if (side == Side::Reference || tgs)
            && let Some(k) = self.reference.get(&(name.to_owned(), etype))
        {
            return Key::from_bytes(Etype::from_id(etype)?, k).ok();
        }
        self.of_password(name, etype)
    }
}

/// The captured directory, built once (its planted keys are derived when it is loaded).
fn directory() -> Arc<MemoryPrincipalStore> {
    static STORE: OnceLock<Arc<MemoryPrincipalStore>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            Arc::new(
                MemoryPrincipalStore::from_yaml(&fixture("directory.yaml"))
                    .unwrap_or_else(|e| panic!("{e}")),
            )
        })
        .clone()
}

/// The decoy's ticket-granting keys, restored from the sealed form holding the reference's.
struct ReferenceTgtKeys(Vec<u8>);

impl ReferenceTgtKeys {
    fn new(keys: &Keys) -> Arc<Self> {
        // The format of `DecoySecrets::seal`.
        let mut body = b"RSHKDCS1".to_vec();
        body.extend_from_slice(b"captured");
        let tgs: Vec<_> = keys
            .reference
            .iter()
            .filter(|((n, _), _)| *n == format!("krbtgt/{REALM}"))
            .collect();
        body.push(u8::try_from(tgs.len()).expect("count"));
        for ((_, etype), key) in tgs {
            body.extend_from_slice(&etype.to_be_bytes());
            body.push(u8::try_from(key.len()).expect("length"));
            body.extend_from_slice(key);
        }
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(
            b"rsh-proto-kerberos sealed decoy ticket-granting keys v1",
        )
        .expect("hmac");
        mac.update(&body);
        body.extend_from_slice(&mac.finalize().into_bytes());
        Arc::new(Self(body))
    }
}

impl TicketStore for ReferenceTgtKeys {
    fn load_secrets(&self, _decoy_id: &str) -> Option<SealedSecrets> {
        Some(SealedSecrets::from_bytes(self.0.clone()))
    }
    fn save_secrets(&self, _decoy_id: &str, _sealed: &SealedSecrets) {}
}

// ---------------------------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------------------------

struct Engine {
    env: Arc<TestEnv>,
    persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>,
    udp: KdcDatagram,
    kpasswd: KdcDatagram,
    log: EventLog,
    /// Milliseconds since the epoch the engine's clock stands at.
    now_ms: u64,
}

/// The address the capture client had on the lab network: address-bound tickets name it.
fn peer() -> SocketAddr {
    "10.231.22.50:50123".parse().expect("address")
}

impl Engine {
    fn new(keys: &Keys, persona: KdcPersona, at_ms: u64) -> Self {
        let env = Arc::new(TestEnv::new(at_ms / 1000, 7));
        env.advance(Duration::from_millis(at_ms % 1000));
        let persona = Arc::new(persona);
        let state = Arc::new(DecoyState::with_store(
            env.as_ref(),
            &persona,
            HeuristicTable::shipped(),
            ReferenceTgtKeys::new(keys),
            "dcy_captured",
        ));
        let log = EventLog::new(10_000);
        let services = KdcServices::new(directory(), state).with_observer(Arc::new(log.clone()));
        let handler: Arc<dyn KdcHandler> = Arc::new(services);
        let dyn_env: Arc<dyn Env> = env.clone();
        let udp = KdcDatagram::new(persona.clone(), handler.clone(), dyn_env.clone(), "dcy")
            .unwrap_or_else(|e| panic!("{e}"));
        let kpasswd = KdcDatagram::kpasswd(persona.clone(), handler.clone(), dyn_env, "dcy")
            .unwrap_or_else(|e| panic!("{e}"));
        Self {
            env,
            persona,
            handler,
            udp,
            kpasswd,
            log,
            now_ms: at_ms,
        }
    }

    fn advance_to(&mut self, at_ms: u64) {
        if at_ms > self.now_ms {
            self.env.advance(Duration::from_millis(at_ms - self.now_ms));
            self.now_ms = at_ms;
        }
    }

    fn local(port: u16) -> SocketAddr {
        // The address the reference served from: kpasswd replies carry it.
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    async fn datagram(&self, port: u16, local: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        let d = if port == 464 {
            &self.kpasswd
        } else {
            &self.udp
        };
        d.handle_datagram(self.env.monotonic(), peer(), local, bytes)
            .await
            .into_iter()
            .next()
            .map(|DatagramAction::Send { bytes, .. }| bytes)
    }

    /// Sends `bytes` (framing included) on a fresh connection; returns what came back and
    /// whether the engine closed.
    async fn stream(
        &self,
        port: u16,
        local: SocketAddr,
        bytes: &[u8],
        half_close: bool,
    ) -> (Vec<u8>, bool) {
        let (mut client, server) = tokio::io::duplex(1 << 21);
        let conn = ConnInfo {
            peer: peer(),
            local,
            ..ConnInfo::for_test()
        };
        let (persona, handler) = (self.persona.clone(), self.handler.clone());
        let env: Arc<dyn Env> = self.env.clone();
        let task = tokio::spawn(async move {
            if port == 464 {
                serve_kpasswd_connection(server, conn, persona, handler, env).await
            } else {
                serve_connection(server, conn, persona, handler, env).await
            }
        });
        // The engine may refuse from the length alone and close before the rest is written.
        let _ = client.write_all(bytes).await;
        if half_close {
            let _ = client.shutdown().await;
        }
        let mut got = Vec::new();
        let mut buf = [0u8; 65536];
        let closed = loop {
            match tokio::time::timeout(Duration::from_millis(400), client.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break true,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Err(_) => break false,
            }
        };
        task.abort();
        (got, closed)
    }
}

// ---------------------------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct Node {
    /// The identifier octet (all captured tags are below 31).
    id: u8,
    header: usize,
    content: Vec<u8>,
    children: Vec<Node>,
    /// The whole element, identifier and length included.
    raw: Vec<u8>,
}

impl Node {
    fn parse_one(b: &[u8]) -> Option<(Node, usize)> {
        let id = *b.first()?;
        if id & 0x1f == 0x1f {
            return None;
        }
        let first = *b.get(1)?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = len << 8 | usize::from(*b.get(2 + i)?);
            }
            (len, 2 + n)
        };
        let content = b.get(header..header.checked_add(len)?)?.to_vec();
        let mut children = Vec::new();
        if id & 0x20 != 0 {
            let mut rest = content.as_slice();
            while !rest.is_empty() {
                let (child, used) = Node::parse_one(rest)?;
                children.push(child);
                rest = rest.get(used..)?;
            }
        }
        let raw = b.get(..header + len)?.to_vec();
        Some((
            Node {
                id,
                header,
                content,
                children,
                raw,
            },
            header + len,
        ))
    }

    fn parse(b: &[u8]) -> Node {
        let (n, used) = Node::parse_one(b).unwrap_or_else(|| panic!("DER: {}", hex::encode(b)));
        assert_eq!(used, b.len(), "trailing octets");
        n
    }

    /// The SEQUENCE inside an APPLICATION or context tag, or the node itself.
    fn seq(&self) -> &Node {
        match self.id & 0xc0 {
            0 => self,
            _ => self.children.first().expect("explicit tag"),
        }
    }

    /// Explicit context field `n` of the structure.
    fn field(&self, n: u8) -> Option<&Node> {
        self.seq()
            .children
            .iter()
            .find(|c| c.id == 0xa0 | n)
            .map(|c| c.children.first().expect("field"))
    }

    fn req(&self, n: u8) -> &Node {
        self.field(n).unwrap_or_else(|| panic!("field [{n}]"))
    }

    fn int(&self) -> i64 {
        self.content
            .iter()
            .fold(if self.content[0] >= 0x80 { -1 } else { 0 }, |v, b| {
                v << 8 | i64::from(*b)
            })
    }

    fn name(&self) -> String {
        self.req(1)
            .children
            .iter()
            .map(|c| String::from_utf8_lossy(&c.content).into_owned())
            .collect::<Vec<_>>()
            .join("/")
    }

    fn fields(&self) -> Vec<u8> {
        self.seq().children.iter().map(|c| c.id & 0x1f).collect()
    }
}

/// Unix seconds of a KerberosTime (`YYYYMMDDHHMMSSZ`).
fn unix(t: &[u8]) -> i64 {
    let s = std::str::from_utf8(t).expect("time");
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().expect("digits");
    let (y, m, d) = (n(0..4), n(4..6), n(6..8));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + n(8..10) * 3600 + n(10..12) * 60 + n(12..14)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    Exact,
    /// Same length, any content.
    Length,
    /// A microsecond count from the clock: any value from 0 to 999999, minimally encoded.
    Usec,
}

fn is_usec(n: &Node) -> bool {
    n.id == 0x02
        && !n.content.is_empty()
        && !(n.content.len() > 1 && n.content[0] == 0 && n.content[1] < 0x80)
        && (0..1_000_000).contains(&n.int())
}

/// Compares two DER trees node by node, in order. `how` is asked with the path of context tag
/// numbers.
fn diff(a: &Node, b: &Node, path: &mut Vec<u8>, how: &dyn Fn(&[u8]) -> How) -> Result<(), String> {
    let here = format!("at {path:?}: ");
    let at = |what: String| Err(format!("{here}{what}"));
    if a.id != b.id {
        return at(format!("tag {:#04x} != {:#04x}", a.id, b.id));
    }
    if a.header != b.header {
        return at(format!("length encoding {} != {}", a.header, b.header));
    }
    if a.id == 0x18 {
        let d = unix(&a.content) - unix(&b.content);
        if d.abs() > 2 {
            return at(format!("time differs by {d} s"));
        }
        return Ok(());
    }
    if how(path) == How::Usec && a.id == 0x02 {
        return if is_usec(a) && is_usec(b) {
            Ok(())
        } else {
            at(format!("microseconds {} and {}", a.int(), b.int()))
        };
    }
    if how(path) == How::Length {
        if a.content.len() != b.content.len() {
            return at(format!("length {} != {}", a.content.len(), b.content.len()));
        }
        return Ok(());
    }
    if a.id & 0x20 == 0 {
        if a.content != b.content {
            return at(format!(
                "{} != {}",
                hex::encode(&a.content),
                hex::encode(&b.content)
            ));
        }
        return Ok(());
    }
    if a.children.len() != b.children.len() {
        let tags = |n: &Node| n.children.iter().map(|c| c.id & 0x1f).collect::<Vec<_>>();
        return at(format!("fields {:?} != {:?}", tags(a), tags(b)));
    }
    for (x, y) in a.children.iter().zip(&b.children) {
        let tagged = x.id & 0xc0 == 0x80;
        if tagged {
            path.push(x.id & 0x1f);
        }
        let r = diff(x, y, path, how);
        if tagged {
            path.pop();
        }
        r?;
    }
    Ok(())
}

fn exact(_: &[u8]) -> How {
    How::Exact
}

fn same(a: &Node, b: &Node, what: &str, how: &dyn Fn(&[u8]) -> How) -> Result<(), String> {
    diff(a, b, &mut Vec::new(), how).map_err(|e| format!("{what} {e}"))
}

/// PA-DATA of a METHOD-DATA (or of a padata field): type and value.
fn padata(list: &Node) -> Vec<(i64, Vec<u8>)> {
    list.children
        .iter()
        .map(|p| (p.req(1).int(), p.req(2).content.clone()))
        .collect()
}

fn pad(list: &[(i64, Vec<u8>)], t: i64) -> Option<&Vec<u8>> {
    list.iter().find(|p| p.0 == t).map(|p| &p.1)
}

// ---------------------------------------------------------------------------------------------
// What a request tells about the keys of its reply
// ---------------------------------------------------------------------------------------------

struct Request {
    tgs: bool,
    /// Key and usage the reply's encrypted part is made with, before FAST strengthening.
    reply: Option<(Key, u32)>,
    /// The client name of an AS-REQ (the armored one when there is FAST).
    cname: Option<String>,
    armor: Option<Key>,
}

fn key_of(n: &Node) -> Key {
    Key::from_bytes(
        Etype::from_id(i32::try_from(n.req(0).int()).expect("etype")).expect("etype"),
        &n.req(1).content,
    )
    .expect("key")
}

fn encrypted(n: &Node) -> (i32, &[u8]) {
    (
        i32::try_from(n.req(0).int()).expect("etype"),
        &n.req(2).content,
    )
}

/// A DER element that may be anything: `None` when it is not one.
fn any_der(b: &[u8]) -> Option<Node> {
    let (n, used) = Node::parse_one(b)?;
    (used == b.len()).then_some(n)
}

/// The session key of the ticket-granting ticket in an AP-REQ, and the authenticator's subkey.
/// `None` for an AP-REQ that is none (the armor of some scenarios).
fn ap_req(keys: &Keys, ap: &Node, usage: u32) -> Option<(Key, Option<Key>)> {
    if ap.id != 0x6e {
        return None;
    }
    let ticket = ap.field(3)?;
    let (etype, cipher) = encrypted(ticket.field(3)?);
    let tgs = keys.try_service(Side::Reference, &ticket.field(2)?.name(), etype)?;
    let part = any_der(&crypto::decrypt(&tgs, 2, cipher).ok()?)?;
    let session = key_of(part.field(1)?);
    let (_, auth) = encrypted(ap.field(4)?);
    let auth = any_der(&crypto::decrypt(&session, usage, auth).ok()?)?;
    Some((session, auth.field(6).map(key_of)))
}

/// The KrbFastArmoredReq of a PA-FX-FAST value, when it is one.
fn armored_req(value: &[u8]) -> Option<Node> {
    let n = any_der(value)?;
    (n.id == 0xa0)
        .then(|| n.children.first().cloned())
        .flatten()
        .filter(|s| s.field(1).is_some() && s.field(2).is_some())
}

/// The armor key of explicit AP-REQ armor, however the request then fares.
fn explicit_armor(keys: &Keys, fast: &Node) -> Option<Key> {
    let ap = any_der(&fast.field(0)?.field(1)?.content)?;
    let (session, sub) = ap_req(keys, &ap, 11)?;
    crypto::fx_cf2(&sub?, &session, b"subkeyarmor", b"ticketarmor").ok()
}

fn request(keys: &Keys, bytes: &[u8]) -> Option<Request> {
    let top = Node::parse_one(bytes)?.0;
    let tgs = match top.id {
        0x6a => false,
        0x6c => true,
        _ => return None,
    };
    let pas = top.field(3).map(padata).unwrap_or_default();
    let body = top.field(4)?;
    let mut cname = body.field(1).map(Node::name);
    let mut reply = None;
    let mut armor = None;
    let fast = pad(&pas, 136).and_then(|v| armored_req(v));
    if tgs {
        if let Some(ap) = pad(&pas, 1).and_then(|v| any_der(v))
            && let Some((session, sub)) = ap_req(keys, &ap, 7)
        {
            armor = match (&fast, &sub) {
                (Some(_), Some(sub)) => {
                    crypto::fx_cf2(sub, &session, b"subkeyarmor", b"ticketarmor").ok()
                }
                (Some(f), None) => explicit_armor(keys, f),
                (None, _) => None,
            };
            reply = Some(match sub {
                Some(k) => (k, 9),
                None => (session, 8),
            });
        }
    } else if let Some(fast) = &fast
        && let Some(key) = explicit_armor(keys, fast)
    {
        // Some scenarios send an armored request that does not open: the armor key is
        // still what the refusal is made with.
        let (_, cipher) = encrypted(fast.req(2));
        if let Some(inner) = crypto::decrypt(&key, 51, cipher)
            .ok()
            .and_then(|p| any_der(&p))
        {
            cname = inner.field(2).and_then(|b| b.field(1)).map(Node::name);
        }
        armor = Some(key);
    }
    Some(Request {
        tgs,
        reply,
        cname,
        armor,
    })
}

// ---------------------------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------------------------

/// KRB-ERRORs: every field but stime [4] and susec [5], in order.
fn same_error(keys: &Keys, req: Option<&Request>, a: &Node, b: &Node) -> Result<(), String> {
    let strip = |n: &Node| {
        let mut s = n.seq().clone();
        for c in &mut s.children {
            if matches!(c.id & 0x1f, 4 | 5) {
                c.children.clear();
                c.content.clear();
            }
        }
        s
    };
    let (a, b) = (strip(a), strip(b));
    let tags = |n: &Node| n.children.iter().map(|c| c.id & 0x1f).collect::<Vec<_>>();
    if tags(&a) != tags(&b) {
        let code = |n: &Node| {
            n.children
                .iter()
                .find(|c| c.id == 0xa6)
                .map(|c| c.children[0].int())
        };
        return Err(format!(
            "error {:?} fields {:?} != error {:?} fields {:?}",
            code(&a),
            tags(&a),
            code(&b),
            tags(&b)
        ));
    }
    for (x, y) in a.children.iter().zip(&b.children) {
        let tag = x.id & 0x1f;
        if matches!(tag, 4 | 5) {
            continue;
        }
        if tag == 12
            && let Some(armor) = req.and_then(|r| r.armor.as_ref())
        {
            let open = |n: &Node| -> Result<Node, String> {
                let md = Node::parse(&n.children[0].content);
                let pas = padata(&md);
                if pas.len() != 1 {
                    return Err(format!("armored e-data holds {} entries", pas.len()));
                }
                let rep = Node::parse(pad(&pas, 136).ok_or("no PA-FX-FAST")?);
                let (_, cipher) = encrypted(rep.seq().req(0));
                Ok(Node::parse(
                    &crypto::decrypt(armor, 52, cipher).map_err(|e| e.to_string())?,
                ))
            };
            same_fast_response(keys, None, &open(x)?, &open(y)?)?;
            continue;
        }
        diff(x, y, &mut vec![tag], &exact).map_err(|e| format!("error {e}"))?;
        // Outside the clock fields and FAST, the octets are the reference's.
        if x.raw != y.raw {
            return Err(format!(
                "error field [{tag}]: {} != {}",
                hex::encode(&x.raw),
                hex::encode(&y.raw)
            ));
        }
    }
    Ok(())
}

/// The client's long-term key on one side: the reference keyed its administrative principals
/// at random, the decoy has passwords for them.
fn client_key(keys: &Keys, side: Side, name: &str, etype: i32) -> Result<Key, String> {
    if side == Side::Reference
        && let Some(k) = keys.reference.get(&(name.to_owned(), etype))
    {
        return Key::from_bytes(Etype::from_id(etype).ok_or("etype")?, k)
            .map_err(|e| e.to_string());
    }
    keys.of_password(name, etype)
        .ok_or_else(|| format!("no client key for {name}"))
}

/// The KDC's encrypted challenge (RFC 6113 §5.4.6): the same structure and, decrypted, the
/// same fields.
fn same_challenge(keys: &Keys, armor: &Key, name: &str, a: &[u8], b: &[u8]) -> Result<(), String> {
    let (x, y) = (Node::parse(a), Node::parse(b));
    if x.fields() != y.fields() || x.req(0) != y.req(0) {
        return Err("encrypted challenge structure".to_owned());
    }
    let open = |n: &Node, side: Side| -> Result<Node, String> {
        let (etype, cipher) = encrypted(n);
        let key = crypto::fx_cf2(
            armor,
            &client_key(keys, side, name, etype)?,
            b"kdcchallengearmor",
            b"challengelongterm",
        )
        .map_err(|e| e.to_string())?;
        Ok(Node::parse(
            &crypto::decrypt(&key, 55, cipher).map_err(|e| format!("encrypted challenge: {e}"))?,
        ))
    };
    same(
        &open(&x, Side::Reference)?,
        &open(&y, Side::Decoy)?,
        "encrypted challenge",
        &|path| match path {
            [1] => How::Usec,
            _ => How::Exact,
        },
    )
}

/// KrbFastResponse: padata in order, the armored error inside, lengths of what is random.
/// `client`: the armor key and the client's name, to read the KDC's encrypted challenge.
fn same_fast_response(
    keys: &Keys,
    client: Option<(&Key, &str)>,
    a: &Node,
    b: &Node,
) -> Result<(), String> {
    if a.fields() != b.fields() {
        return Err(format!(
            "fast response fields {:?} != {:?}",
            a.fields(),
            b.fields()
        ));
    }
    let (pa, pb) = (padata(a.req(0)), padata(b.req(0)));
    let types = |p: &[(i64, Vec<u8>)]| p.iter().map(|x| x.0).collect::<Vec<_>>();
    if types(&pa) != types(&pb) {
        return Err(format!("fast padata {:?} != {:?}", types(&pa), types(&pb)));
    }
    for ((t, x), (_, y)) in pa.iter().zip(&pb) {
        match t {
            137 => same_error(keys, None, &Node::parse(x), &Node::parse(y))?,
            138 if !x.is_empty() => {
                let (armor, name) = client.ok_or("encrypted challenge without a client")?;
                same_challenge(keys, armor, name, x, y)?;
            }
            _ if x != y => {
                return Err(format!(
                    "fast padata {t}: {} != {}",
                    hex::encode(x),
                    hex::encode(y)
                ));
            }
            _ => {}
        }
    }
    // strengthen-key [1] value and finished [2]: times, names, checksum length.
    for n in [1u8, 2] {
        if let (Some(x), Some(y)) = (a.field(n), b.field(n)) {
            same(x, y, "fast", &|path| match (n, path) {
                // strengthen-key value and finished ticket checksum; finished usec.
                (1, [1]) | (2, [4, 1]) => How::Length,
                (2, [1]) => How::Usec,
                _ => How::Exact,
            })?;
        }
    }
    same(a.req(3), b.req(3), "fast nonce", &exact)
}

/// The PAC of a ticket's authorization data: version, buffers, client info, signature types.
fn same_pac(a: &[u8], b: &[u8]) -> Result<(), String> {
    let le32 = |p: &[u8], at: usize| u32::from_le_bytes(p[at..at + 4].try_into().expect("u32"));
    let buffers = |p: &[u8]| -> Vec<(u32, Vec<u8>)> {
        (0..le32(p, 0) as usize)
            .map(|i| {
                let e = 8 + 16 * i;
                let size = le32(p, e + 4) as usize;
                let off = le32(p, e + 8) as usize;
                (le32(p, e), p[off..off + size].to_vec())
            })
            .collect()
    };
    if le32(a, 4) != le32(b, 4) {
        return Err("PAC version".to_owned());
    }
    let (x, y) = (buffers(a), buffers(b));
    let shape = |p: &[(u32, Vec<u8>)]| p.iter().map(|b| (b.0, b.1.len())).collect::<Vec<_>>();
    if shape(&x) != shape(&y) {
        return Err(format!("PAC buffers {:?} != {:?}", shape(&x), shape(&y)));
    }
    if a.len() != b.len() {
        return Err("PAC length".to_owned());
    }
    for ((t, p), (_, q)) in x.iter().zip(&y) {
        match t {
            10 => {
                let secs = |v: &[u8]| {
                    i64::from_ne_bytes(v[..8].try_into().expect("filetime")) / 10_000_000
                };
                if (secs(p) - secs(q)).abs() > 2 || p[8..] != q[8..] {
                    return Err("PAC client info".to_owned());
                }
            }
            6 | 7 | 16 | 19 => {
                if p[..4] != q[..4] {
                    return Err(format!("PAC signature type of buffer {t}"));
                }
            }
            other => return Err(format!("unexpected PAC buffer {other}")),
        }
    }
    Ok(())
}

fn same_ticket(keys: &Keys, a: &Node, b: &Node) -> Result<(), String> {
    // The ciphertext length covers the structure; its octets are random.
    same(a, b, "ticket", &|path| match path {
        [3, 2] => How::Length,
        _ => How::Exact,
    })?;
    let open = |t: &Node, side: Side| -> Result<Node, String> {
        let (etype, cipher) = encrypted(t.seq().req(3));
        let key = keys.service(side, &t.seq().req(2).name(), etype);
        Ok(Node::parse(
            &crypto::decrypt(&key, 2, cipher).map_err(|e| format!("ticket: {e}"))?,
        ))
    };
    let (x, y) = (open(a, Side::Reference)?, open(b, Side::Decoy)?);
    let strip_pac = |n: &Node| -> (Node, Option<Vec<u8>>) {
        let mut n = n.seq().clone();
        let mut pac = None;
        for f in &mut n.children {
            if f.id == 0xaa {
                let ad = &mut f.children[0];
                let entry = &ad.children[0];
                assert_eq!(entry.req(0).int(), 1, "AD-IF-RELEVANT first");
                let inner = Node::parse(&entry.req(1).content);
                assert_eq!(inner.children[0].req(0).int(), 128, "PAC");
                pac = Some(inner.children[0].req(1).content.clone());
                ad.children.remove(0);
                f.header = 0;
                ad.header = 0;
            }
        }
        (n, pac)
    };
    let ((x, pa), (y, pb)) = (strip_pac(&x), strip_pac(&y));
    same(&x, &y, "enc-ticket-part", &|path| match path {
        // Session key value.
        [1, 1] => How::Length,
        _ => How::Exact,
    })?;
    match (pa, pb) {
        (None, None) => Ok(()),
        (Some(p), Some(q)) => same_pac(&p, &q),
        (p, q) => Err(format!("PAC present: {} != {}", p.is_some(), q.is_some())),
    }
}

/// AS-REP and TGS-REP, decrypted.
fn same_rep(keys: &Keys, req: &Request, a: &Node, b: &Node) -> Result<(), String> {
    let (x, y) = (a.seq(), b.seq());
    if x.fields() != y.fields() {
        return Err(format!("reply fields {:?} != {:?}", x.fields(), y.fields()));
    }
    for n in [0u8, 1, 3, 4] {
        if let Some(f) = x.field(n) {
            same(f, y.req(n), &format!("reply [{n}]"), &exact)?;
        }
    }
    let mut strengthen = (None, None);
    if let Some(p) = x.field(2) {
        let (p, q) = (padata(p), padata(y.req(2)));
        let types = |p: &[(i64, Vec<u8>)]| p.iter().map(|x| x.0).collect::<Vec<_>>();
        if types(&p) != types(&q) {
            return Err(format!("reply padata {:?} != {:?}", types(&p), types(&q)));
        }
        for ((t, v), (_, w)) in p.iter().zip(&q) {
            if *t != 136 {
                if v != w {
                    return Err(format!(
                        "reply padata {t}: {} != {}",
                        hex::encode(v),
                        hex::encode(w)
                    ));
                }
                continue;
            }
            let armor = req.armor.as_ref().ok_or("PA-FX-FAST without armor")?;
            let open = |v: &[u8]| -> Result<Node, String> {
                let rep = Node::parse(v);
                let (_, cipher) = encrypted(rep.seq().req(0));
                Ok(Node::parse(
                    &crypto::decrypt(armor, 52, cipher).map_err(|e| e.to_string())?,
                ))
            };
            let (r, s) = (open(v)?, open(w)?);
            let client = req.cname.as_deref().map(|name| (armor, name));
            same_fast_response(keys, client, &r, &s)?;
            strengthen = (r.field(1).map(key_of), s.field(1).map(key_of));
        }
    }
    same_ticket(keys, x.req(5), y.req(5))?;
    same(x.req(6), y.req(6), "enc-part", &|path| match path {
        [2] => How::Length,
        _ => How::Exact,
    })?;
    let open = |n: &Node, strengthen: &Option<Key>, side: Side| -> Result<Node, String> {
        let (etype, cipher) = encrypted(n.seq().req(6));
        let (mut key, usage) = if req.tgs {
            let (k, u) = req.reply.as_ref().ok_or("no TGS reply key")?;
            (k.clone(), *u)
        } else {
            let name = req.cname.as_deref().ok_or("no client name")?;
            (client_key(keys, side, name, etype)?, 3)
        };
        if let Some(s) = strengthen {
            key = crypto::fx_cf2(s, &key, b"strengthenkey", b"replykey")
                .map_err(|e| e.to_string())?;
        }
        Ok(Node::parse(
            &crypto::decrypt(&key, usage, cipher).map_err(|e| format!("enc-part: {e}"))?,
        ))
    };
    let p = open(a, &strengthen.0, Side::Reference)?;
    let q = open(b, &strengthen.1, Side::Decoy)?;
    if p.id != q.id {
        return Err(format!("enc-part tag {:#04x} != {:#04x}", p.id, q.id));
    }
    same(&p, &q, "enc-kdc-rep-part", &|path| match path {
        [0, 1] => How::Length,
        // Under FAST the PA-REQ-ENC-PA-REP checksum is made with the strengthened key.
        [12, 2] if req.armor.is_some() => How::Length,
        _ => How::Exact,
    })
}

/// Compares the engine's reply with the reference's (framing removed).
fn same_reply(keys: &Keys, sent: &[u8], want: &[u8], got: &[u8]) -> Result<(), String> {
    let (a, b) = (Node::parse(want), Node::parse(got));
    if a.id != b.id {
        let code = |n: &Node| (n.id == 0x7e).then(|| n.req(6).int());
        return Err(format!(
            "message {:#04x} {:?} != {:#04x} {:?}",
            a.id,
            code(&a),
            b.id,
            code(&b)
        ));
    }
    let req = request(keys, sent);
    match a.id {
        0x7e => same_error(keys, req.as_ref(), &a, &b),
        0x6b | 0x6d => same_rep(keys, req.as_ref().ok_or("request not read")?, &a, &b),
        other => Err(format!("unexpected reply tag {other:#04x}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(text(v)).expect("hex")
}

/// Where the engine differs from MIT on purpose: scenario, what MIT answers, what the engine
/// answers (`None`: a ticket).
const DIVERGENCES: &[(&str, Option<i64>, Option<i64>)] = &[
    // Per-account lockout policy is not modelled.
    ("as-locked-then-right", Some(18), None),
    ("as-locked-nopreauth", Some(18), Some(25)),
    ("as-locked-then-wrong", Some(18), Some(24)),
    // Postdated tickets are not issued.
    ("as-postdated", None, Some(13)),
    // Service-for-user and user-to-user are refused.
    ("tgs-s4u2self-by-user", None, Some(36)),
    ("tgs-s4u2self", None, Some(36)),
    ("tgs-s4u2self-unknown-user", Some(6), Some(36)),
    ("tgs-s4u2self-other-service", Some(36), Some(36)),
    ("tgs-u2u", None, Some(26)),
    ("tgs-enc-tkt-in-skey", Some(26), Some(26)),
    ("tgs-u2u-service-ticket", Some(12), Some(26)),
];

/// The error code of a reply that is a KRB-ERROR, bare or behind the password-change header.
fn error_code(reply: &[u8]) -> Option<i64> {
    let der = if reply.first() == Some(&0x7e) {
        reply
    } else {
        reply.get(6..)?
    };
    let n = any_der(der)?;
    (n.id == 0x7e).then(|| n.req(6).int())
}

/// `stime` (Unix seconds) and `susec` of a KRB-ERROR.
fn error_stamp(reply: &[u8]) -> (i64, i64) {
    let n = Node::parse(reply);
    (unix(&n.req(4).content), n.req(5).int())
}

/// The first record of a stream, without its length.
fn first_record(v: &[u8]) -> Vec<u8> {
    v.get(..4)
        .map(|l| u32::from_be_bytes(l.try_into().expect("4")) as usize)
        .and_then(|n| v.get(4..4 + n))
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

/// Scenarios that run on one engine, in order.
fn sequence(id: &str) -> &str {
    for prefix in [
        "lookaside-",
        "as-locked-",
        "as-resend-",
        "tgs-resend-",
        "toobig-preauth-",
        "susec-",
    ] {
        if id.starts_with(prefix) {
            return prefix;
        }
    }
    id
}

#[tokio::test(start_paused = true)]
async fn captured_requests_get_the_reference_s_answers() {
    let keys = Keys::new();
    let mut engine: Option<(String, Engine)> = None;
    let (mut compared, mut diverged, mut failures) = (0usize, Vec::new(), Vec::new());
    // Reference and engine replies by scenario, without framing.
    let mut replies: BTreeMap<String, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    // Error stamps of the scenarios that probe `susec`, in the order they were sent.
    let mut stamps = Vec::new();
    for s in transcripts() {
        let (id, group) = (text(&s["id"]).to_owned(), text(&s["group"]));
        let variant = text(&s["kdc"]).to_owned();
        // Tool scenarios are replayed below; SPAKE is not offered by the engine.
        if group == "tool" || variant == "kdc-spake" {
            continue;
        }
        let transport = text(&s["transport"]);
        let port = if ["kpasswd", "kpwchange", "kpwerr"].contains(&group) {
            464
        } else {
            88
        };
        for step in s["steps"].as_array().expect("steps") {
            let at = step["t_ms"].as_u64().expect("t_ms");
            let key = format!("{variant}/{}", sequence(&id));
            if engine.as_ref().is_none_or(|(k, _)| *k != key) {
                engine = Some((key, Engine::new(&keys, persona_for(&variant), at)));
            }
            let e = &mut engine.as_mut().expect("engine").1;
            e.advance_to(at);
            let mut sent = bytes(&step["sent"]);
            let want = bytes(&step["received"]);
            // The reference's password-change tickets, sealed for the decoy.
            let original = sent.clone();
            if group == "susec" {
                // The reference counts microseconds within one of its seconds: the engine's
                // clock stands in the same one, and moves on between requests as a real one.
                let stamp = if transport == "tcp" {
                    error_stamp(&first_record(&want))
                } else {
                    error_stamp(&want)
                };
                let second = u64::try_from(stamp.0).expect("stime") * 1000;
                e.advance_to(second.max(e.now_ms + 1));
            }
            if port == 464 {
                reseal_changepw(&keys, &mut sent, transport == "tcp");
            } else {
                reseal_admin_tickets(&keys, &mut sent, transport == "tcp");
            }
            let local = if port == 464 {
                // The reference's address: MIT puts it into the reply as s-address.
                SocketAddr::from(([10, 231, 22, 10], 464))
            } else {
                Engine::local(port)
            };
            e.log.clear();
            let (want, got) = if transport == "tcp" {
                let half = id.contains("half-close");
                let (got, closed) = e.stream(port, local, &sent, half).await;
                let want_closed = step["closed"].as_bool().expect("closed");
                if closed != want_closed {
                    failures.push(format!("{id}: closed {closed}, reference {want_closed}"));
                }
                // Length framing: the first record of each side.
                if got.len() != 4 + first_record(&got).len() && !got.is_empty() {
                    failures.push(format!("{id}: more than one record came back"));
                }
                (first_record(&want), first_record(&got))
            } else {
                let got = e.datagram(port, local, &sent).await;
                (want, got.unwrap_or_default())
            };
            replies.insert(id.clone(), (want.clone(), got.clone()));
            // A presented ticket is reported once, and as refused only when the request was.
            let presented: Vec<bool> = e
                .log
                .events()
                .iter()
                .filter_map(|v| match &v.kind {
                    KdcEventKind::TicketPresented(t) => Some(t.rejection.is_some()),
                    _ => None,
                })
                .collect();
            assert!(presented.len() <= 1, "{id}: {presented:?}");
            if group == "fastopt" {
                let served = error_code(&got).is_none();
                let not_for_its_server = error_code(&got) == Some(35);
                assert_eq!(presented.len(), 1, "{id}");
                assert!(!served || presented == [false], "{id}: {presented:?}");
                assert!(
                    !not_for_its_server || presented == [true],
                    "{id}: {presented:?}"
                );
            }
            if group == "susec" && !got.is_empty() {
                stamps.push((error_stamp(&want), error_stamp(&got)));
            }
            let original = if transport == "tcp" {
                original.get(4..).unwrap_or_default().to_vec()
            } else {
                original
            };
            if let Some((_, mit, ours)) = DIVERGENCES.iter().find(|d| d.0 == id) {
                let seen = (!want.is_empty()).then(|| error_code(&want)).flatten();
                assert_eq!(seen, *mit, "{id}: the capture");
                assert!(!got.is_empty(), "{id}: no reply");
                assert_eq!(error_code(&got), *ours, "{id}: the engine");
                diverged.push(id.clone());
                continue;
            }
            compared += 1;
            let result = match (want.is_empty(), got.is_empty()) {
                (true, true) => Ok(()),
                (false, false) if port == 464 => same_kpasswd(&keys, &original, &want, &got),
                (false, false) => same_reply(&keys, &original, &want, &got),
                (w, _) => Err(if w {
                    format!("reference silent, engine sent {}", hex::encode(&got))
                } else {
                    format!("reference sent {:?}, engine silent", error_code(&want))
                }),
            };
            if let Err(why) = result {
                failures.push(format!("{id}: {why}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {compared} differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // Within one second every further answer is one microsecond after the last, over both
    // transports; the next second starts from the clock.
    let follows = |a: (i64, i64), b: (i64, i64)| a.0 == b.0 && b.1 == a.1 + 1;
    let mut counted = 0;
    for pair in stamps.windows(2) {
        let (before, after) = (pair[0], pair[1]);
        assert_eq!(
            follows(before.0, after.0),
            follows(before.1, after.1),
            "susec: reference {:?} then {:?}, engine {:?} then {:?}",
            before.0,
            after.0,
            before.1,
            after.1
        );
        counted += usize::from(follows(before.0, after.0));
    }
    assert!(counted >= 30, "only {counted} counted answers compared");
    // A repeated request gets the same octets back, over either transport, until the reply is
    // forgotten.
    for (first, later, repeated) in [
        ("lookaside-first-udp", "lookaside-again-udp", true),
        ("lookaside-first-udp", "lookaside-after-60s-udp", true),
        ("lookaside-first-udp", "lookaside-after-135s-udp", false),
        ("lookaside-first-tcp", "lookaside-again-tcp", true),
        ("lookaside-first-tcp", "lookaside-after-60s-tcp", true),
        ("lookaside-first-tcp", "lookaside-after-135s-tcp", false),
        ("as-resend-first", "as-resend-again", true),
        ("tgs-resend-first", "tgs-resend-again", true),
    ] {
        let (a, b) = (&replies[first], &replies[later]);
        assert_eq!(a.0 == b.0, repeated, "reference: {first} and {later}");
        assert_eq!(a.1 == b.1, repeated, "engine: {first} and {later}");
    }
    assert_eq!(diverged.len(), DIVERGENCES.len(), "{diverged:?}");
    println!(
        "{compared} exchanges as the reference, {} known divergences",
        diverged.len()
    );
    assert!(compared >= 1072, "only {compared} exchanges compared");
}

/// The ticket of a password-change request (without its record mark) that is for
/// `kadmin/changepw`, decrypted with the reference's key: the ciphertext and the plaintext.
fn changepw_ticket(keys: &Keys, msg: &[u8]) -> Option<(i32, Vec<u8>, Vec<u8>)> {
    let ap_len = usize::from(u16::from_be_bytes([*msg.get(4)?, *msg.get(5)?]));
    let ap = Node::parse_one(msg.get(6..6 + ap_len)?)?.0;
    let ticket = ap.field(3)?;
    if ticket.field(2)?.name() != "kadmin/changepw" {
        return None;
    }
    let (etype, cipher) = encrypted(ticket.req(3));
    let reference = keys.service(Side::Reference, "kadmin/changepw", etype);
    let plain = crypto::decrypt(&reference, 2, cipher).ok()?;
    Some((etype, cipher.to_vec(), plain))
}

/// Replaces the reference's `kadmin/changepw` ticket in a request by the same ticket under
/// the decoy's key (same plaintext, same length).
fn reseal_changepw(keys: &Keys, sent: &mut [u8], framed: bool) {
    let skip = if framed { 4 } else { 0 };
    let Some(msg) = sent.get(skip..) else {
        return;
    };
    let Some((etype, cipher, plain)) = changepw_ticket(keys, msg) else {
        return;
    };
    let ours = keys
        .of_password("kadmin/changepw", etype)
        .expect("changepw");
    let confounder = vec![0x5a; ours.etype().confounder_len()];
    let resealed = crypto::encrypt(&ours, 2, &plain, &confounder).expect("encrypt");
    assert_eq!(resealed.len(), cipher.len());
    let at = sent
        .windows(cipher.len())
        .position(|w| w == cipher)
        .expect("ticket in request");
    sent[at..at + resealed.len()].copy_from_slice(&resealed);
}

/// Every ticket for a principal the reference keyed at random (`kadmin/...`) inside a
/// message, however deeply wrapped: its name, etype and ciphertext.
fn admin_tickets(n: &Node, out: &mut Vec<(String, i32, Vec<u8>)>) {
    if n.id == 0x61
        && let Some(name) = n.field(2).map(Node::name)
        && name.starts_with("kadmin/")
    {
        let (etype, cipher) = encrypted(n.req(3));
        out.push((name, etype, cipher.to_vec()));
    }
    if n.id == 0x04
        && let Some(inner) = any_der(&n.content)
    {
        admin_tickets(&inner, out);
    }
    for c in &n.children {
        admin_tickets(c, out);
    }
}

/// The PAC in the plaintext of a ticket, if there is one.
fn ticket_pac(plain: &Node) -> Option<Vec<u8>> {
    let entry = plain.field(10)?.children.first()?;
    if entry.field(0)?.int() != 1 {
        return None;
    }
    let inner = any_der(&entry.field(1)?.content)?;
    let pac = inner.children.first()?;
    (pac.field(0)?.int() == 128).then(|| pac.field(1).map(|d| d.content.clone()))?
}

/// The PAC's server signature is made with the key of the service: signs it again with the
/// decoy's. Only for `kadmin/changepw`, whose PAC carries no ticket signature.
fn resign_changepw_pac(keys: &Keys, plain: &mut [u8], ours: &Key) {
    let Some(pac) = any_der(plain).as_ref().and_then(ticket_pac) else {
        return;
    };
    let cfg = base_persona().tickets.pac.expect("pac");
    let krbtgt = keys.service(Side::Reference, &format!("krbtgt/{REALM}"), 18);
    let signed = resign_pac(&cfg, &pac, ours, &krbtgt, None).expect("PAC signatures");
    assert_eq!(signed.len(), pac.len());
    let at = plain
        .windows(pac.len())
        .position(|w| w == pac)
        .expect("PAC in ticket");
    plain[at..at + signed.len()].copy_from_slice(&signed);
}

/// Seals the administrative service tickets of a KDC request (without its record mark) under
/// the decoy's keys: same plaintext but the PAC's signatures, same length.
fn reseal_admin_tickets(keys: &Keys, sent: &mut [u8], framed: bool) {
    let skip = if framed { 4 } else { 0 };
    let Some(msg) = sent.get(skip..).and_then(any_der) else {
        return;
    };
    let mut found = Vec::new();
    admin_tickets(&msg, &mut found);
    for (name, etype, cipher) in found {
        let Some(reference) = keys.try_service(Side::Reference, &name, etype) else {
            continue;
        };
        let Ok(mut plain) = crypto::decrypt(&reference, 2, &cipher) else {
            continue;
        };
        let ours = keys.of_password(&name, etype).expect("decoy key");
        if name == "kadmin/changepw" {
            resign_changepw_pac(keys, &mut plain, &ours);
        }
        let confounder = vec![0x5a; ours.etype().confounder_len()];
        let resealed = crypto::encrypt(&ours, 2, &plain, &confounder).expect("encrypt");
        assert_eq!(resealed.len(), cipher.len());
        let at = sent
            .windows(cipher.len())
            .position(|w| w == cipher)
            .expect("ticket in request");
        sent[at..at + resealed.len()].copy_from_slice(&resealed);
    }
}

/// A password-change reply: AP-REP and KRB-PRIV (compared decrypted), or a KRB-ERROR.
fn same_kpasswd(keys: &Keys, sent: &[u8], want: &[u8], got: &[u8]) -> Result<(), String> {
    let has_ap_rep = |b: &[u8]| b.first() != Some(&0x7e) && b.get(4..6) != Some(&[0, 0]);
    match (has_ap_rep(want), has_ap_rep(got)) {
        (false, false) => same_kpasswd_error(keys, want, got),
        (true, true) => same_kpasswd_result(keys, sent, want, got),
        (w, _) => Err(if w {
            "reference sent AP-REP and KRB-PRIV, engine a KRB-ERROR".to_owned()
        } else {
            "reference sent a KRB-ERROR, engine AP-REP and KRB-PRIV".to_owned()
        }),
    }
}

/// The keys of a password-change exchange: the ticket's session key and the key of the
/// KRB-PRIVs (the authenticator's subkey, else the session key).
fn kpasswd_keys(keys: &Keys, sent: &[u8]) -> Result<(Key, Key), String> {
    let (_, _, plain) = changepw_ticket(keys, sent).ok_or("no changepw ticket in the request")?;
    let session = key_of(Node::parse(&plain).req(1));
    let ap_len = usize::from(u16::from_be_bytes([sent[4], sent[5]]));
    let ap = Node::parse(&sent[6..6 + ap_len]);
    let (_, auth) = encrypted(ap.req(4));
    let auth = Node::parse(
        &crypto::decrypt(&session, 11, auth).map_err(|e| format!("authenticator: {e}"))?,
    );
    let subkey = auth.field(6).map_or_else(|| session.clone(), key_of);
    Ok((session, subkey))
}

fn same_kpasswd_result(keys: &Keys, sent: &[u8], want: &[u8], got: &[u8]) -> Result<(), String> {
    // The request is the captured one: its authenticator opens with the reference's key.
    let (session, subkey) = kpasswd_keys(keys, sent)?;
    let open = |msg: &[u8]| -> Result<(u16, Node, Node, Node), String> {
        let be16 = |at: usize| u16::from_be_bytes([msg[at], msg[at + 1]]);
        if usize::from(be16(0)) != msg.len() {
            return Err("kpasswd length field".to_owned());
        }
        let ap_len = usize::from(be16(4));
        let ap_rep = Node::parse(&msg[6..6 + ap_len]);
        let krb_priv = Node::parse(&msg[6 + ap_len..]);
        let (_, c) = encrypted(ap_rep.req(2));
        let rep =
            Node::parse(&crypto::decrypt(&session, 12, c).map_err(|e| format!("AP-REP: {e}"))?);
        let (_, c) = encrypted(krb_priv.req(3));
        let part =
            Node::parse(&crypto::decrypt(&subkey, 13, c).map_err(|e| format!("KRB-PRIV: {e}"))?);
        Ok((be16(2), krb_priv, rep, part))
    };
    let (v1, priv1, rep1, part1) = open(want)?;
    let (v2, priv2, rep2, part2) = open(got)?;
    if v1 != v2 {
        return Err(format!("reply version {v1} != {v2}"));
    }
    if priv1.fields() != priv2.fields() {
        return Err("KRB-PRIV fields".to_owned());
    }
    for (what, a, b) in [
        ("EncAPRepPart", &rep1, &rep2),
        ("EncKrbPrivPart", &part1, &part2),
    ] {
        if a.id != b.id {
            return Err(format!("{what}: tag {:#04x} != {:#04x}", a.id, b.id));
        }
        if a.fields() != b.fields() {
            return Err(format!(
                "{what}: fields {:?} != {:?}",
                a.fields(),
                b.fields()
            ));
        }
        for n in a.fields() {
            // seq-number [3] is random in both.
            if n != 3 {
                same(a.req(n), b.req(n), what, &exact)?;
            }
        }
    }
    Ok(())
}

/// The KRB-ERROR of the password-change port, bare or framed.
fn same_kpasswd_error(keys: &Keys, want: &[u8], got: &[u8]) -> Result<(), String> {
    let split = |b: &[u8]| -> Result<(Vec<u8>, Node), String> {
        if b.first() == Some(&0x7e) {
            return Ok((Vec::new(), Node::parse(b)));
        }
        // length, version, AP-REP length (0 for an error).
        let header = b.get(..6).ok_or("short kpasswd reply")?;
        if usize::from(u16::from_be_bytes([header[0], header[1]])) != b.len() {
            return Err("kpasswd length field".to_owned());
        }
        Ok((header[2..].to_vec(), Node::parse(&b[6..])))
    };
    let ((h1, a), (h2, b)) = (split(want)?, split(got)?);
    if h1 != h2 {
        return Err(format!("framing {h1:?} != {h2:?}"));
    }
    same_error(keys, None, &a, &b)
}

/// How one connection over a real loopback socket ends for the client: `fin`, `reset` (the
/// server closed with input unread) or `open`; with whether anything came back.
async fn loopback_end(
    e: &Engine,
    port: u16,
    sent: &[u8],
    half_close: bool,
) -> (&'static str, bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let at = listener.local_addr().expect("address");
    let mut client = tokio::net::TcpStream::connect(at).await.expect("connect");
    let (server, _) = listener.accept().await.expect("accept");
    let conn = ConnInfo {
        peer: peer(),
        local: Engine::local(port),
        ..ConnInfo::for_test()
    };
    let (persona, handler) = (e.persona.clone(), e.handler.clone());
    let env: Arc<dyn Env> = e.env.clone();
    let task = tokio::spawn(async move {
        if port == 464 {
            serve_kpasswd_connection(server, conn, persona, handler, env).await
        } else {
            serve_connection(server, conn, persona, handler, env).await
        }
    });
    let _ = client.write_all(sent).await;
    if half_close {
        let _ = client.shutdown().await;
    }
    let (mut got, mut buf) = (0, [0u8; 4096]);
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(10), client.read(&mut buf)).await {
            Ok(Ok(0)) => break "fin",
            Ok(Ok(n)) => got += n,
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionReset => break "reset",
            Ok(Err(err)) => panic!("read: {err}"),
            Err(_) => break "open",
        }
    };
    task.abort();
    (end, got > 0)
}

/// How the reference ended each captured connection (an orderly end, or a reset when it
/// closed with input unread), compared over real loopback connections. Scenarios sent in
/// several pieces with pauses and those the reference left open are not repeated here.
#[tokio::test]
async fn captured_connections_end_as_the_reference_s_do() {
    let keys = Keys::new();
    let (mut compared, mut resets) = (0, 0);
    for s in transcripts() {
        let (id, group) = (text(&s["id"]).to_owned(), text(&s["group"]));
        let tcp_scenario = ["tcp", "malformed", "kpasswd"].contains(&group)
            && s["transport"] == "tcp"
            && ![
                "tcp-two-sequential",
                "tcp-split-good",
                "tcp-request-then-zero",
            ]
            .contains(&id.as_str());
        let steps = s["steps"].as_array();
        let Some(step) = steps.filter(|_| tcp_scenario).and_then(|x| x.first()) else {
            continue;
        };
        let reference = text(&step["end"]);
        if reference == "open" {
            continue;
        }
        let port = if group == "kpasswd" { 464 } else { 88 };
        let mut sent = bytes(&step["sent"]);
        if port == 464 {
            reseal_changepw(&keys, &mut sent, true);
        }
        let at = step["t_ms"].as_u64().expect("t_ms");
        let e = Engine::new(&keys, persona_for(text(&s["kdc"])), at);
        let (end, answered) = loopback_end(&e, port, &sent, id.contains("half-close")).await;
        // Known difference: the engine has to read the octet after a record of length zero
        // to learn that it arrived, so nothing is unread when it closes.
        let want = if id == "tcp-zero-then-octet" {
            assert_eq!(reference, "reset", "{id}: the capture");
            "fin"
        } else {
            reference
        };
        assert_eq!(end, want, "{id}");
        assert_eq!(
            answered,
            !bytes(&step["received"]).is_empty(),
            "{id}: whether there is a reply"
        );
        compared += 1;
        resets += usize::from(reference == "reset");
    }
    assert!(resets >= 5, "only {resets} resets");
    assert!(compared >= 35, "only {compared} connections compared");
}

/// Client-tool runs whose exchanges do not replay: the variant is not emulated, the account is
/// locked by a per-account policy, or the request is one the engine refuses.
const TOOL_SKIPPED: &[&str] = &[
    "kinit-spake",
    "kinit-locked",
    "impacket-getst-s4u",
    "impacket-getst-s4u-self",
    // Logs in with a password changed by the run before it; the decoy changes none.
    "kpasswd-changed-login",
];

/// Exchanges about the account the reference had locked by then (the decoy models no lockout
/// policy), by the client they name: tools send their requests in no fixed order.
const TOOL_LOCKED: &[(&str, &str)] = &[
    ("impacket-getnpusers", "locked.tool"),
    ("nmap-enum-users", "locked.tool"),
];

/// Exchanges after the reference changed an expired password: for the engine the account is
/// still expired.
const TOOL_STILL_EXPIRED: &[(&str, usize)] =
    &[("kpasswd-expired-user", 4), ("kpasswd-expired-user", 5)];

/// The requests real clients (MIT kinit/kvno, impacket, nmap) sent to the reference.
#[tokio::test(start_paused = true)]
async fn captured_client_tool_requests_get_the_reference_s_answers() {
    let keys = Keys::new();
    let (mut compared, mut diverged, mut failures) = (0usize, 0usize, Vec::new());
    for s in transcripts() {
        let id = text(&s["id"]).to_owned();
        if text(&s["group"]) != "tool" || TOOL_SKIPPED.contains(&id.as_str()) {
            continue;
        }
        let variant = text(&s["kdc"]).to_owned();
        assert_ne!(variant, "kdc-spake", "{id}");
        let mut engine: Option<Engine> = None;
        for (i, x) in s["exchanges"]
            .as_array()
            .expect("exchanges")
            .iter()
            .enumerate()
        {
            let sent = bytes(&x["sent"]);
            // The password changes themselves are compared below.
            if sent.is_empty() || x["port"] == 464 {
                continue;
            }
            let at = x["t_ms"].as_u64().expect("t_ms");
            let e = engine.get_or_insert_with(|| Engine::new(&keys, persona_for(&variant), at));
            e.advance_to(at);
            let want = bytes(&x["received"]);
            let (sent, want, got) = if text(&x["proto"]) == "tcp" {
                let (got, _) = e.stream(88, Engine::local(88), &sent, false).await;
                let body = |v: &[u8]| v.get(4..).unwrap_or_default().to_vec();
                (body(&sent), body(&want), body(&got))
            } else {
                let got = e.datagram(88, Engine::local(88), &sent).await;
                (sent.clone(), want, got.unwrap_or_default())
            };
            // The account the reference had locked by then.
            let client = || request(&keys, &sent).and_then(|r| r.cname);
            if TOOL_LOCKED
                .iter()
                .any(|(scenario, name)| *scenario == id && client().as_deref() == Some(name))
            {
                assert_eq!(error_code(&want), Some(18), "{id}[{i}]: the capture");
                assert!(!got.is_empty() && error_code(&got) != Some(18), "{id}[{i}]");
                diverged += 1;
                continue;
            }
            if TOOL_STILL_EXPIRED.contains(&(id.as_str(), i)) {
                assert_eq!(error_code(&got), Some(23), "{id}[{i}]: the engine");
                assert_ne!(error_code(&want), Some(23), "{id}[{i}]: the capture");
                diverged += 1;
                continue;
            }
            compared += 1;
            let result = match (want.is_empty(), got.is_empty()) {
                (true, true) => Ok(()),
                (false, false) => same_reply(&keys, &sent, &want, &got),
                (w, _) => Err(if w {
                    "reference silent".to_owned()
                } else {
                    "engine silent".to_owned()
                }),
            };
            if let Err(why) = result {
                failures.push(format!("{id}[{i}]: {why}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {compared} differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(diverged, TOOL_LOCKED.len() + TOOL_STILL_EXPIRED.len());
    println!("{compared} client-tool exchanges as the reference");
    assert!(compared >= 110, "only {compared} exchanges compared");
}

/// The parts of a framed password-change message: version, AP-REQ or AP-REP, KRB-PRIV.
fn kpasswd_parts(record: &[u8]) -> (u16, Node, Node) {
    let msg = &record[4..];
    let be16 = |at: usize| u16::from_be_bytes([msg[at], msg[at + 1]]);
    assert_eq!(usize::from(be16(0)), msg.len(), "message length");
    let ap_len = usize::from(be16(4));
    (
        be16(2),
        Node::parse(&msg[6..6 + ap_len]),
        Node::parse(&msg[6 + ap_len..]),
    )
}

/// A password change that the reference carried out. The request is the captured one with the
/// ticket re-encrypted under the decoy's `kadmin/changepw` key (same plaintext, same length);
/// the reply is compared decrypted.
#[tokio::test(start_paused = true)]
async fn captured_password_changes_get_the_reference_s_reply() {
    let keys = Keys::new();
    let mut compared = 0;
    for s in transcripts() {
        let id = text(&s["id"]).to_owned();
        if !["kpasswd-change", "kpasswd-expired-user"].contains(&id.as_str()) {
            continue;
        }
        let x = s["exchanges"]
            .as_array()
            .expect("exchanges")
            .iter()
            .find(|x| x["port"] == 464)
            .expect("kpasswd exchange");
        assert_eq!(text(&x["proto"]), "tcp", "{id}");
        let (mut sent, want) = (bytes(&x["sent"]), bytes(&x["received"]));
        let (version, ap, _) = kpasswd_parts(&sent);
        let ticket = ap.req(3).clone();
        let (etype, cipher) = encrypted(ticket.req(3));
        let reference = keys.service(Side::Reference, "kadmin/changepw", etype);
        let plain = crypto::decrypt(&reference, 2, cipher).expect("reference ticket");
        let session = key_of(Node::parse(&plain).req(1));
        let ours = keys
            .of_password("kadmin/changepw", etype)
            .expect("changepw");
        let confounder = vec![0x5a; ours.etype().confounder_len()];
        let resealed = crypto::encrypt(&ours, 2, &plain, &confounder).expect("encrypt");
        assert_eq!(resealed.len(), cipher.len());
        let at = sent
            .windows(cipher.len())
            .position(|w| w == cipher)
            .expect("ticket in request");
        sent[at..at + resealed.len()].copy_from_slice(&resealed);
        // The authenticator's subkey protects both KRB-PRIVs.
        let (_, auth) = encrypted(ap.req(4));
        let auth = Node::parse(&crypto::decrypt(&session, 11, auth).expect("authenticator"));
        let subkey = key_of(auth.req(6));

        let at_ms = x["t_ms"].as_u64().expect("t_ms");
        let e = Engine::new(&keys, base_persona(), at_ms);
        // The reference's address: MIT puts it into the reply as s-address.
        let local = SocketAddr::from(([10, 231, 22, 10], 464));
        let (got, closed) = e.stream(464, local, &sent, false).await;
        assert!(closed, "{id}");

        let open = |record: &[u8]| -> (u16, Node, Node, Node) {
            let (v, ap_rep, krb_priv) = kpasswd_parts(record);
            let (_, c) = encrypted(ap_rep.req(2));
            let rep = Node::parse(&crypto::decrypt(&session, 12, c).expect("AP-REP"));
            let (_, c) = encrypted(krb_priv.req(3));
            let part = Node::parse(&crypto::decrypt(&subkey, 13, c).expect("KRB-PRIV"));
            let mut outer = ap_rep.clone();
            // The ciphertexts depend on random sequence numbers.
            outer.raw.clear();
            (v, outer, rep, part)
        };
        let (v1, outer1, rep1, part1) = open(&want);
        let (v2, outer2, rep2, part2) = open(&got);
        assert_eq!((v1, v2), (1, 1), "{id}: reply version (request {version})");
        assert_eq!(outer1.fields(), outer2.fields(), "{id}: AP-REP");
        for (what, a, b) in [
            ("EncAPRepPart", &rep1, &rep2),
            ("EncKrbPrivPart", &part1, &part2),
        ] {
            assert_eq!(a.id, b.id, "{id}: {what}");
            assert_eq!(a.fields(), b.fields(), "{id}: {what} fields");
            for n in a.fields() {
                // seq-number [3] is random in both.
                if n != 3 {
                    same(a.req(n), b.req(n), what, &exact)
                        .unwrap_or_else(|err| panic!("{id}: {err}"));
                }
            }
        }
        compared += 1;
    }
    assert_eq!(compared, 2);
}

/// The retransmission cache forgets the oldest request beyond its bound.
#[tokio::test(start_paused = true)]
async fn the_retransmission_cache_is_bounded() {
    let keys = Keys::new();
    let all = transcripts();
    let request = |id: &str| {
        let s = all.iter().find(|s| s["id"] == id).expect("scenario");
        (
            bytes(&s["steps"][0]["sent"]),
            s["steps"][0]["t_ms"].as_u64().expect("t_ms"),
        )
    };
    let mut p = base_persona();
    p.transport
        .lookaside
        .as_mut()
        .expect("lookaside")
        .max_entries = 2;
    let (a, at) = request("as-nopreauth-udp");
    let (b, _) = request("as-unknown-udp");
    let (c, _) = request("as-preauth-wrong-password-udp");
    let mut e = Engine::new(&keys, p, at);
    let mut first = Vec::new();
    for (i, msg) in [&a, &b, &c].into_iter().enumerate() {
        e.advance_to(at + 1000 * (i as u64 + 1));
        first.push(e.datagram(88, Engine::local(88), msg).await.expect("reply"));
    }
    e.advance_to(at + 10_000);
    let again_c = e.datagram(88, Engine::local(88), &c).await.expect("reply");
    assert_eq!(again_c, first[2], "still remembered");
    let again_a = e.datagram(88, Engine::local(88), &a).await.expect("reply");
    assert_ne!(again_a, first[0], "forgotten: a new stime");
}

/// Every request of the captures, with the time it was sent at and its port.
fn corpus() -> &'static [(Vec<u8>, u64, u16)] {
    static CORPUS: OnceLock<Vec<(Vec<u8>, u64, u16)>> = OnceLock::new();
    CORPUS.get_or_init(|| {
        let mut out = Vec::new();
        for s in transcripts() {
            let exchanges = s["steps"].as_array().or_else(|| s["exchanges"].as_array());
            for x in exchanges.into_iter().flatten() {
                let mut sent = bytes(&x["sent"]);
                let port = if s["group"] == "kpasswd" || x["port"] == 464 {
                    464
                } else {
                    88
                };
                if s["transport"] == "tcp" || x["proto"] == "tcp" {
                    sent = sent.get(4..).unwrap_or_default().to_vec();
                }
                if let Some(at) = x["t_ms"].as_u64()
                    && !sent.is_empty()
                {
                    out.push((sent, at, port));
                }
            }
        }
        assert!(out.len() > 300);
        out
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Damaged captured requests, through both transports of the captured persona: no panic,
    /// bounded replies.
    #[test]
    fn damaged_captured_requests_are_survived(
        which in any::<prop::sample::Index>(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        keep in prop::option::of(any::<prop::sample::Index>()),
        tail in prop::collection::vec(any::<u8>(), 0..32),
    ) {
        static KEYS: OnceLock<Keys> = OnceLock::new();
        let keys = KEYS.get_or_init(Keys::new);
        let (mut msg, at, port) = corpus()[which.index(corpus().len())].clone();
        for (i, v) in flips {
            let i = i.index(msg.len());
            msg[i] ^= v;
        }
        if let Some(k) = keep {
            msg.truncate(k.index(msg.len()) + 1);
        }
        msg.extend_from_slice(&tail);
        let mut framed = u32::try_from(msg.len()).expect("length").to_be_bytes().to_vec();
        framed.extend_from_slice(&msg);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("runtime");
        rt.block_on(async {
            let e = Engine::new(keys, base_persona(), at);
            if let Some(reply) = e.datagram(port, Engine::local(port), &msg).await {
                assert!(reply.len() <= 65_507);
            }
            let (reply, _) = e.stream(port, Engine::local(port), &framed, true).await;
            assert!(reply.len() <= 1 << 20);
        });
    }
}
