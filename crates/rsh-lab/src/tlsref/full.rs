//! Complete handshakes with the reference, through rustls, and what they show: what a TLS 1.3
//! server says under encryption (read back from the wire bytes with the secrets rustls logs),
//! its session tickets, and whether it resumes a session, also under another name.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::Mutex;
use ring::{aead, hkdf};
use rsh_base::Env;
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls12Resumption,
    Tls13ClientSessionValue,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, HandshakeKind, NamedGroup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use super::wire::{self, Waits};
use crate::capture::model::TlsClientProfile;
use crate::capture::tls::{TapIo, WireLog, client_config};
use crate::error::LabError;

/// Most bytes of one connection kept for reading back.
const WIRE_CAP: usize = 1 << 20;
/// Bytes of a ticket kept to find what all of a server's tickets begin with.
pub(crate) const TICKET_HEAD: usize = 48;
/// Most tickets remembered.
const MAX_TICKETS: usize = 16;
/// Most certificates and extensions read from one message.
const MAX_LIST: usize = 64;

/// The secrets of the connection in progress.
#[derive(Default)]
struct Keys(Mutex<BTreeMap<String, Vec<u8>>>);

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys")
    }
}

impl rustls::KeyLog for Keys {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        self.0.lock().insert(label.to_owned(), secret.to_vec());
    }
}

/// One stored session for every server name: what a client that ignores the name would offer.
#[derive(Default)]
struct Store {
    group: Mutex<Option<NamedGroup>>,
    tls12: Mutex<Option<Tls12ClientSessionValue>>,
    tls13: Mutex<Vec<Tls13ClientSessionValue>>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store")
    }
}

impl ClientSessionStore for Store {
    fn set_kx_hint(&self, _: ServerName<'static>, group: NamedGroup) {
        *self.group.lock() = Some(group);
    }

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        *self.group.lock()
    }

    fn set_tls12_session(&self, _: ServerName<'static>, value: Tls12ClientSessionValue) {
        *self.tls12.lock() = Some(value);
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.tls12.lock().clone()
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {
        *self.tls12.lock() = None;
    }

    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        let mut t = self.tls13.lock();
        if t.len() >= MAX_TICKETS {
            t.remove(0);
        }
        t.push(value);
    }

    /// The newest ticket.
    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.tls13.lock().pop()
    }
}

/// One session ticket, as sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ticket {
    pub lifetime: u32,
    /// TLS 1.3 only.
    pub nonce_len: u8,
    pub len: u16,
    /// Its first bytes, zeros past its end.
    pub head: [u8; TICKET_HEAD],
}

/// What one complete handshake showed.
#[derive(Clone, Debug, Default)]
pub(crate) struct Handshake {
    pub version: u16,
    pub suite: u16,
    pub alpn: Option<String>,
    pub resumed: bool,
    /// Extension types and bodies of EncryptedExtensions (TLS 1.3).
    pub encrypted_extensions: Option<Vec<(u16, Vec<u8>)>>,
    /// DER certificates as sent, leaf first.
    pub certificates: Vec<Vec<u8>>,
    pub tickets: Vec<Ticket>,
    /// TLS 1.3: encrypted records and handshake messages of the server's flight.
    pub flight_records: usize,
    pub flight_messages: usize,
    /// A ChangeCipherSpec record came from the server.
    pub ccs: bool,
    /// TLS 1.2: the session id of the ServerHello and the ticket, whole, to offer again.
    pub session_id: Vec<u8>,
    pub tls12_ticket: Vec<u8>,
}

/// A client that keeps its session for the next handshake.
pub(crate) struct Client {
    config: Arc<ClientConfig>,
    keys: Arc<Keys>,
    store: Arc<Store>,
}

impl Client {
    /// `versions` are `"1.2"` and/or `"1.3"`; `alpn` is offered in order.
    pub fn new(versions: &[&str], alpn: &[&str], ids_only: bool) -> Result<Self, LabError> {
        let profile = TlsClientProfile {
            versions: versions.iter().map(|v| (*v).to_owned()).collect(),
            alpn: alpn.iter().map(|a| (*a).to_owned()).collect(),
            ..TlsClientProfile::default()
        };
        let mut config = (*client_config(&profile)?).clone();
        let keys = Arc::new(Keys::default());
        let store = Arc::new(Store::default());
        config.key_log = keys.clone();
        config.resumption = Resumption::store(store.clone()).tls12_resumption(if ids_only {
            Tls12Resumption::SessionIdOnly
        } else {
            Tls12Resumption::SessionIdOrTickets
        });
        Ok(Self {
            config: Arc::new(config),
            keys,
            store,
        })
    }

    /// Forgets every session but the newest ticket.
    pub fn keep_newest_ticket(&self) {
        let mut t = self.store.tls13.lock();
        if t.len() > 1 {
            let n = t.len() - 1;
            t.drain(..n);
        }
    }

    /// Connects, completes the handshake, waits for what the server sends unprompted
    /// (session tickets), and closes properly. A failed handshake is `Ok(None)`.
    pub async fn handshake(
        &self,
        addr: SocketAddr,
        name: &str,
        env: Arc<dyn Env>,
        waits: Waits,
    ) -> Result<Option<Handshake>, LabError> {
        let server = ServerName::try_from(name.to_owned())
            .map_err(|e| LabError::Invalid(format!("server name {name:?}: {e}")))?;
        let tcp = super::wire::connect(addr, waits).await?;
        self.keys.0.lock().clear();
        let log = Arc::new(Mutex::new(WireLog {
            cap: WIRE_CAP,
            ..WireLog::default()
        }));
        let origin = env.monotonic();
        let tap = TapIo::new(tcp, log.clone(), env.clone(), origin);
        let connector = TlsConnector::from(self.config.clone());
        let Ok(Ok(mut stream)) =
            tokio::time::timeout(waits.timeout, connector.connect(server, tap)).await
        else {
            return Ok(None);
        };
        let mut buf = [0u8; 1024];
        // Tickets arrive unprompted; the server sends nothing else before a request.
        let _ = tokio::time::timeout(waits.idle, stream.read(&mut buf)).await;
        let conn = stream.get_ref().1;
        let mut out = Handshake {
            version: conn.protocol_version().map_or(0, u16::from),
            suite: conn
                .negotiated_cipher_suite()
                .map_or(0, |s| u16::from(s.suite())),
            alpn: conn
                .alpn_protocol()
                .map(|a| String::from_utf8_lossy(a).into_owned()),
            resumed: conn.handshake_kind() == Some(HandshakeKind::Resumed),
            ..Handshake::default()
        };
        let _ = stream.shutdown().await;
        let _ = tokio::time::timeout(waits.idle, stream.read(&mut buf)).await;
        drop(stream);
        let rx = log.lock().rx.clone();
        if out.version == 0x0304 {
            let secrets = self.keys.0.lock().clone();
            read_tls13(&rx, out.suite, &secrets, &mut out);
        } else {
            read_tls12(&rx, &mut out);
        }
        Ok(Some(out))
    }
}

/// A cursor over one message.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn uint(&mut self, width: usize) -> Option<u64> {
        Some(
            self.take(width)?
                .iter()
                .fold(0u64, |a, &b| a << 8 | u64::from(b)),
        )
    }

    fn vec(&mut self, width: usize) -> Option<&'a [u8]> {
        let n = usize::try_from(self.uint(width)?).ok()?;
        self.take(n)
    }
}

/// `(type, body)` of each extension of a block (without its length).
pub(crate) fn extensions(block: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut c = Cursor(block);
    let mut out = Vec::new();
    while out.len() < MAX_LIST {
        let (Some(t), Some(body)) = (c.uint(2), c.vec(2)) else {
            break;
        };
        out.push((u16::try_from(t).unwrap_or(0), body.to_vec()));
    }
    out
}

fn certificates(body: &[u8], tls13: bool) -> Vec<Vec<u8>> {
    let mut c = Cursor(body);
    if tls13 && c.vec(1).is_none() {
        return Vec::new();
    }
    let Some(list) = c.vec(3) else {
        return Vec::new();
    };
    let mut c = Cursor(list);
    let mut out = Vec::new();
    while out.len() < MAX_LIST {
        let Some(der) = c.vec(3) else { break };
        out.push(der.to_vec());
        if tls13 && c.vec(2).is_none() {
            break;
        }
    }
    out
}

fn ticket(body: &[u8], tls13: bool) -> Option<Ticket> {
    let mut c = Cursor(body);
    let lifetime = u32::try_from(c.uint(4)?).ok()?;
    let nonce_len = if tls13 {
        c.take(4)?;
        u8::try_from(c.vec(1)?.len()).ok()?
    } else {
        0
    };
    let value = c.vec(2)?;
    let len = u16::try_from(value.len()).ok()?;
    let mut head = [0u8; TICKET_HEAD];
    for (to, from) in head.iter_mut().zip(value) {
        *to = *from;
    }
    Some(Ticket {
        lifetime,
        nonce_len,
        len,
        head,
    })
}

/// The ticket of a TLS 1.2 NewSessionTicket, whole.
fn ticket_value(body: &[u8]) -> Option<Vec<u8>> {
    let mut c = Cursor(body);
    c.uint(4)?;
    c.vec(2).map(<[u8]>::to_vec)
}

fn read_tls12(rx: &[u8], out: &mut Handshake) {
    let f = wire::flight(rx);
    out.ccs = f.ccs;
    if let Some(sh) = &f.server_hello {
        out.session_id.clone_from(&sh.session_id);
    }
    for (kind, body) in &f.messages {
        match kind {
            4 => {
                out.tickets.extend(ticket(body, false));
                out.tls12_ticket = ticket_value(body).unwrap_or_default();
            }
            11 => out.certificates = certificates(body, false),
            _ => {}
        }
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.
fn expand_label(prk: &hkdf::Prk, label: &str, len: usize) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}");
    let size = u16::try_from(len).ok()?.to_be_bytes();
    let label_len = [u8::try_from(full.len()).ok()?];
    let info: [&[u8]; 4] = [&size, &label_len, full.as_bytes(), &[0]];
    let mut out = vec![0u8; len];
    prk.expand(&info, Len(len)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

/// The record protection of one direction and epoch.
struct Opener {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Opener {
    fn new(suite: u16, secret: &[u8]) -> Option<Self> {
        let (cipher, hash, len) = match suite {
            0x1301 => (&aead::AES_128_GCM, hkdf::HKDF_SHA256, 16),
            0x1302 => (&aead::AES_256_GCM, hkdf::HKDF_SHA384, 32),
            0x1303 => (&aead::CHACHA20_POLY1305, hkdf::HKDF_SHA256, 32),
            _ => return None,
        };
        let prk = hkdf::Prk::new_less_safe(hash, secret);
        let key = expand_label(&prk, "key", len)?;
        let iv = expand_label(&prk, "iv", 12)?.try_into().ok()?;
        Some(Self {
            key: aead::LessSafeKey::new(aead::UnboundKey::new(cipher, &key).ok()?),
            iv,
            seq: 0,
        })
    }

    /// The content type and content of one protected record.
    fn open(&mut self, version: u16, body: &[u8]) -> Option<(u8, Vec<u8>)> {
        let mut nonce = self.iv;
        for (n, s) in nonce.iter_mut().skip(4).zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        let mut aad = vec![wire::APPLICATION_DATA];
        aad.extend_from_slice(&version.to_be_bytes());
        aad.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
        let mut data = body.to_vec();
        let plain = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut data,
            )
            .ok()?;
        self.seq = self.seq.checked_add(1)?;
        let end = plain.iter().rposition(|&b| b != 0)?;
        let kind = *plain.get(end)?;
        Some((kind, plain.get(..end)?.to_vec()))
    }
}

fn read_tls13(rx: &[u8], suite: u16, secrets: &BTreeMap<String, Vec<u8>>, out: &mut Handshake) {
    let open = |label: &str| secrets.get(label).and_then(|s| Opener::new(suite, s));
    let Some(mut opener) = open("SERVER_HANDSHAKE_TRAFFIC_SECRET") else {
        return;
    };
    let mut finished = false;
    let mut handshake = Vec::new();
    let mut messages = Vec::new();
    for (kind, version, body) in wire::records(rx) {
        if kind == wire::CCS {
            out.ccs = true;
        }
        if kind != wire::APPLICATION_DATA {
            continue;
        }
        let Some((inner, content)) = opener.open(version, body) else {
            break;
        };
        if inner != wire::HANDSHAKE {
            continue;
        }
        if !finished {
            out.flight_records = out.flight_records.saturating_add(1);
        }
        handshake.extend_from_slice(&content);
        let before = messages.len();
        wire::take_messages(&mut handshake, &mut messages);
        let done = messages.iter().skip(before).any(|(t, _)| *t == 20);
        if done && !finished {
            finished = true;
            out.flight_messages = messages.len();
            let Some(next) = open("SERVER_TRAFFIC_SECRET_0") else {
                break;
            };
            opener = next;
        }
    }
    for (kind, body) in &messages {
        match kind {
            4 => out.tickets.extend(ticket(body, true)),
            8 => {
                out.encrypted_extensions = Cursor(body).vec(2).map(extensions);
            }
            11 => out.certificates = certificates(body, true),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn never_panics(data in prop::collection::vec(any::<u8>(), 0..300), suite in 0x1300u16..0x1305) {
            let _ = extensions(&data);
            let _ = certificates(&data, true);
            let _ = certificates(&data, false);
            let _ = ticket(&data, true);
            let _ = ticket(&data, false);
            let mut out = Handshake::default();
            let secrets = BTreeMap::from([
                ("SERVER_HANDSHAKE_TRAFFIC_SECRET".to_owned(), vec![1u8; 32]),
            ]);
            read_tls13(&data, suite, &secrets, &mut out);
            read_tls12(&data, &mut out);
        }
    }
}
