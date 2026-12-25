//! What a server does with a connection once its handshake is complete: records of the client
//! that are well protected and yet wrong, or that ask something of it.
//!
//! TLS 1.3 is spoken with the engine's observer client, TLS 1.2 by completing a handshake with
//! rustls and going on with its keys. The server's bytes are hostile input.

use std::time::Duration;

use ring::aead;
use rsh_tls::probe::{ClientKeys, ClientShare, read_flight_keys};
use rustls::ConnectionTrafficSecrets;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::strict::{Seen, Strict};
use super::wire::{self, ALERT, APPLICATION_DATA, HANDSHAKE, Reply, vec16};
use super::{Prober, StartTls};
use crate::capture::model::TlsClientProfile;
use crate::capture::tls::client_config;
use crate::error::LabError;

/// A `Finished` whose `verify_data` is a byte short.
pub(super) const FINISHED_SHORT: &str = "established_finished_short";
/// A `user_canceled` warning (TLS 1.3).
pub(super) const USER_CANCELED: &str = "established_user_canceled";
/// A protected handshake record with nothing in it (TLS 1.3).
pub(super) const EMPTY_HANDSHAKE: &str = "established_empty_handshake_record";
/// A `KeyUpdate` that asks for one of the server's.
pub(super) const KEY_UPDATE: &str = "established_key_update";
/// `close_notify`.
pub(super) const CLOSE_NOTIFY: &str = "established_close_notify";
/// A `no_renegotiation` warning nothing asked for (TLS 1.2).
pub(super) const NO_RENEGOTIATION: &str = "established_no_renegotiation";
/// A protected record whose header names TLS 1.0 (TLS 1.2).
pub(super) const RECORD_VERSION: &str = "established_record_version";
/// What [`KEY_UPDATE`] records of a server that answered before it was given anything else.
pub(super) const UPDATE_AT_ONCE: &str = "a KeyUpdate at once";
/// And of one whose `KeyUpdate` came with the answer to what was sent next.
pub(super) const UPDATE_WITH_DATA: &str = "a KeyUpdate before the next data";

/// The `KeyUpdate` handshake type.
const KEY_UPDATE_TYPE: u8 = 24;
/// Most bytes read after one message of ours.
const MAX_ANSWER: usize = 1 << 16;
/// Most reads a server's flight may take: it is read afresh after each.
const FLIGHT_READS: usize = 64;
/// An anonymous search of the root DSE, message id 2 (RFC 4511 §4.5.1).
const LDAP_SEARCH: &[u8] = b"\x30\x25\x02\x01\x02\x63\x20\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00\x87\x0bobjectClass\x30\x00";

/// Something the protocol behind TLS answers.
fn request(starttls: Option<StartTls>) -> &'static [u8] {
    match starttls {
        None => b"GET / HTTP/1.0\r\n\r\n",
        Some(StartTls::Smtp | StartTls::Ftp) => b"NOOP\r\n",
        Some(StartTls::Ldap) => LDAP_SEARCH,
        // A startup message naming no parameter.
        Some(StartTls::Postgres) => b"\x00\x00\x00\x09\x00\x03\x00\x00\x00",
    }
}

/// Reads until the server closes or falls silent: `first` for the first bytes, `p`'s idle
/// time after that. True: it closed.
async fn drain(stream: &mut TcpStream, p: &Prober, first: Duration) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    while out.len() < MAX_ANSWER {
        let wait = if out.is_empty() { first } else { p.waits.idle };
        match tokio::time::timeout(wait, stream.read(&mut buf)).await {
            Err(_) => break,
            Ok(Ok(0)) | Ok(Err(_)) => return (out, true),
            Ok(Ok(n)) => out.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
    }
    (out, false)
}

/// What the records after ours amount to: the first alert among them, else whether the server
/// is still there.
fn answered(records: &[(u8, Vec<u8>)], closed: bool) -> Reply {
    let alert = records.iter().find_map(|(kind, body)| match body[..] {
        [level, description] if *kind == ALERT => Some(Reply::Alert { level, description }),
        _ => None,
    });
    alert.unwrap_or(if closed { Reply::Closed } else { Reply::Silent })
}

fn said(text: &str) -> Reply {
    Reply::Other {
        start: text.to_owned(),
        data: None,
    }
}

/// A TLS 1.3 connection whose server flight has been read.
struct Open {
    stream: TcpStream,
    keys: ClientKeys,
    /// What the server sent after its flight and before anything more of ours.
    early: Vec<u8>,
}

async fn open13(p: &Prober, seen: &Seen<'_>) -> Result<Option<Open>, LabError> {
    let env = p.env.as_ref();
    let Some(share) = seen
        .groups
        .iter()
        .find_map(|&g| ClientShare::generate(g, env))
    else {
        return Ok(None);
    };
    let mut hello = p.shares(&[share.group()], &[]);
    let mut entry = share.group().to_be_bytes().to_vec();
    entry.extend_from_slice(&vec16(share.public()));
    hello.set(51, vec16(&entry));
    // No ALPN: a protocol such as h2 would have the server speak first.
    hello.remove(16);
    let message = hello.message(env);
    let mut stream = wire::connect(p.addr, p.waits).await?;
    if stream
        .write_all(&wire::record(HANDSHAKE, hello.record_version, &message))
        .await
        .is_err()
    {
        return Ok(None);
    }
    let mut answer = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    let deadline = tokio::time::Instant::now() + p.waits.timeout;
    for _ in 0..FLIGHT_READS {
        let Ok(Ok(n @ 1..)) = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await else {
            break;
        };
        answer.extend_from_slice(buf.get(..n).unwrap_or_default());
        if let Some((_, keys, used)) = read_flight_keys(&message, &share, &answer) {
            let early = answer.split_off(used);
            return Ok(Some(Open {
                stream,
                keys,
                early,
            }));
        }
    }
    Ok(None)
}

impl Open {
    /// Completes the handshake and reads what the server sends unprompted (its tickets).
    async fn finish(&mut self, p: &Prober) -> Option<()> {
        let finished = self.keys.finished(None)?;
        self.stream.write_all(&finished).await.ok()?;
        let (rest, closed) = drain(&mut self.stream, p, p.waits.idle).await;
        self.early.extend_from_slice(&rest);
        // Opened to keep the read keys in step.
        let early = std::mem::take(&mut self.early);
        self.keys.open(&early);
        (!closed).then_some(())
    }

    /// Sends `data` as a record of `kind` and reads what follows.
    async fn say(
        &mut self,
        p: &Prober,
        kind: u8,
        data: &[u8],
        first: Duration,
    ) -> Option<(Vec<(u8, Vec<u8>)>, bool)> {
        let record = self.keys.seal(kind, data)?;
        // A server gone already is seen by what is read.
        let _ = self.stream.write_all(&record).await;
        let (answer, closed) = drain(&mut self.stream, p, first).await;
        Some((self.keys.open(&answer), closed))
    }
}

/// One record of `kind` sent after a complete handshake.
async fn after13(
    p: &Prober,
    seen: &Seen<'_>,
    kind: u8,
    data: &[u8],
) -> Result<Option<Reply>, LabError> {
    let Some(mut open) = open13(p, seen).await? else {
        return Ok(None);
    };
    if open.finish(p).await.is_none() {
        return Ok(None);
    }
    Ok(open
        .say(p, kind, data, p.waits.timeout)
        .await
        .map(|(records, closed)| answered(&records, closed)))
}

/// Whether the records hold a `KeyUpdate` message.
fn updated(records: &[(u8, Vec<u8>)]) -> bool {
    records
        .iter()
        .any(|(kind, body)| *kind == HANDSHAKE && body.first() == Some(&KEY_UPDATE_TYPE))
}

async fn key_update(p: &Prober, seen: &Seen<'_>) -> Result<Option<Reply>, LabError> {
    let Some(mut open) = open13(p, seen).await? else {
        return Ok(None);
    };
    if open.finish(p).await.is_none() {
        return Ok(None);
    }
    let request_one = [KEY_UPDATE_TYPE, 0, 0, 1, 1];
    let Some((records, closed)) = open.say(p, HANDSHAKE, &request_one, p.waits.idle).await else {
        return Ok(None);
    };
    if updated(&records) {
        return Ok(Some(said(UPDATE_AT_ONCE)));
    }
    if closed || !records.is_empty() || open.keys.update_write_keys().is_none() {
        return Ok(Some(answered(&records, closed)));
    }
    let data = request(p.waits.start);
    let Some((records, closed)) = open.say(p, APPLICATION_DATA, data, p.waits.timeout).await else {
        return Ok(None);
    };
    Ok(Some(if updated(&records) {
        said(UPDATE_WITH_DATA)
    } else {
        answered(&records, closed)
    }))
}

async fn tls13(p: &Prober, seen: &Seen<'_>, out: &mut Strict) -> Result<(), LabError> {
    if let Some(mut open) = open13(p, seen).await? {
        let short = open.keys.verify_data_len().saturating_sub(1);
        if let Some(finished) = open.keys.finished(Some(short)) {
            let _ = open.stream.write_all(&finished).await;
            let (answer, closed) = drain(&mut open.stream, p, p.waits.timeout).await;
            let mut records = std::mem::take(&mut open.early);
            records.extend_from_slice(&answer);
            let reply = answered(&open.keys.open(&records), closed);
            out.replies.insert(FINISHED_SHORT.to_owned(), reply);
        }
    }
    for (name, kind, data) in [
        (USER_CANCELED, ALERT, &[1u8, 90][..]),
        (EMPTY_HANDSHAKE, HANDSHAKE, &[]),
        (CLOSE_NOTIFY, ALERT, &[1, 0]),
    ] {
        if let Some(reply) = after13(p, seen, kind, data).await? {
            out.replies.insert(name.to_owned(), reply);
        }
    }
    if let Some(reply) = key_update(p, seen).await? {
        out.replies.insert(KEY_UPDATE.to_owned(), reply);
    }
    Ok(())
}

/// A TLS 1.2 connection after a handshake of rustls's, and what it takes to go on by hand.
struct Old {
    stream: TcpStream,
    write: Direction,
    read: Direction,
}

struct Direction {
    key: aead::LessSafeKey,
    iv: Vec<u8>,
    seq: u64,
}

impl Direction {
    fn new((seq, secrets): (u64, ConnectionTrafficSecrets)) -> Option<Self> {
        let (algorithm, key, iv) = match &secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (&aead::AES_128_GCM, key, iv),
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (&aead::AES_256_GCM, key, iv),
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (&aead::CHACHA20_POLY1305, key, iv)
            }
            _ => return None,
        };
        Some(Self {
            key: aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, key.as_ref()).ok()?),
            iv: iv.as_ref().to_vec(),
            seq,
        })
    }

    /// AES-GCM carries part of its nonce in the record (RFC 5288), ChaCha20 none (RFC 7905).
    fn explicit_len(&self) -> usize {
        if self.key.algorithm() == &aead::CHACHA20_POLY1305 {
            0
        } else {
            8
        }
    }

    fn nonce(&self, explicit: &[u8]) -> Option<aead::Nonce> {
        let mut nonce = [0u8; 12];
        if explicit.is_empty() {
            nonce.copy_from_slice(self.iv.get(..12)?);
            for (to, from) in nonce.iter_mut().skip(4).zip(self.seq.to_be_bytes()) {
                *to ^= from;
            }
        } else {
            let salt = self.iv.get(..4)?;
            for (to, from) in nonce.iter_mut().zip(salt.iter().chain(explicit)) {
                *to = *from;
            }
        }
        Some(aead::Nonce::assume_unique_for_key(nonce))
    }

    fn aad(&self, kind: u8, version: [u8; 2], len: usize) -> Option<aead::Aad<[u8; 13]>> {
        let mut aad = [0u8; 13];
        let fields = self
            .seq
            .to_be_bytes()
            .into_iter()
            .chain([kind])
            .chain(version)
            .chain(u16::try_from(len).ok()?.to_be_bytes());
        for (to, from) in aad.iter_mut().zip(fields) {
            *to = from;
        }
        Some(aead::Aad::from(aad))
    }

    fn seal(&mut self, kind: u8, version: u16, data: &[u8]) -> Option<Vec<u8>> {
        let version_bytes = version.to_be_bytes();
        let explicit = self.seq.to_be_bytes();
        let explicit = explicit.get(..self.explicit_len())?;
        let mut body = data.to_vec();
        self.key
            .seal_in_place_append_tag(
                self.nonce(explicit)?,
                self.aad(kind, version_bytes, data.len())?,
                &mut body,
            )
            .ok()?;
        self.seq = self.seq.checked_add(1)?;
        Some(wire::record(kind, version, &[explicit, &body].concat()))
    }

    fn open(&mut self, kind: u8, version: u16, body: &[u8]) -> Option<Vec<u8>> {
        let (explicit, sealed) = body.split_at_checked(self.explicit_len())?;
        let len = sealed.len().checked_sub(self.key.algorithm().tag_len())?;
        let mut data = sealed.to_vec();
        self.key
            .open_in_place(
                self.nonce(explicit)?,
                self.aad(kind, version.to_be_bytes(), len)?,
                &mut data,
            )
            .ok()?;
        data.truncate(len);
        self.seq = self.seq.checked_add(1)?;
        Some(data)
    }
}

async fn open12(p: &Prober) -> Result<Option<Old>, LabError> {
    let profile = TlsClientProfile {
        versions: vec!["1.2".into()],
        alpn: Vec::new(),
        ..TlsClientProfile::default()
    };
    let mut config = (*client_config(&profile)?).clone();
    config.enable_secret_extraction = true;
    let name = ServerName::try_from(p.sni.clone())
        .map_err(|e| LabError::Invalid(format!("server name {:?}: {e}", p.sni)))?;
    let tcp = wire::connect(p.addr, p.waits).await?;
    let connector = TlsConnector::from(std::sync::Arc::new(config));
    let Ok(Ok(stream)) = tokio::time::timeout(p.waits.timeout, connector.connect(name, tcp)).await
    else {
        return Ok(None);
    };
    let (stream, connection) = stream.into_inner();
    let Ok(secrets) = connection.dangerous_extract_secrets() else {
        return Ok(None);
    };
    let (Some(write), Some(read)) = (Direction::new(secrets.tx), Direction::new(secrets.rx)) else {
        return Ok(None);
    };
    Ok(Some(Old {
        stream,
        write,
        read,
    }))
}

/// One record sent after a complete TLS 1.2 handshake, its header naming `version`.
async fn after12(
    p: &Prober,
    kind: u8,
    version: u16,
    data: &[u8],
) -> Result<Option<Reply>, LabError> {
    let Some(mut old) = open12(p).await? else {
        return Ok(None);
    };
    let Some(record) = old.write.seal(kind, version, data) else {
        return Ok(None);
    };
    let _ = old.stream.write_all(&record).await;
    let (answer, closed) = drain(&mut old.stream, p, p.waits.timeout).await;
    let mut records = Vec::new();
    for (kind, version, body) in wire::records(&answer) {
        let Some(data) = old.read.open(kind, version, body) else {
            break;
        };
        records.push((kind, data));
    }
    Ok(Some(answered(&records, closed)))
}

/// Every probe of this module, added to `out.replies`.
pub(super) async fn observe(p: &Prober, seen: &Seen<'_>, out: &mut Strict) -> Result<(), LabError> {
    if seen.has13 {
        tls13(p, seen, out).await?;
    }
    if seen.tls12 {
        for (name, kind, version, data) in [
            (NO_RENEGOTIATION, ALERT, 0x0303, &[1u8, 100][..]),
            (RECORD_VERSION, APPLICATION_DATA, 0x0301, b"\r\n"),
        ] {
            if let Some(reply) = after12(p, kind, version, data).await? {
                out.replies.insert(name.to_owned(), reply);
            }
        }
    }
    Ok(())
}
