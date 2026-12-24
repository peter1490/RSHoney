//! A scripted TLS client for the scenario tests: it does what no stock client can be made to
//! do (tampered tickets and binders, missing renegotiation bindings, early data, unread
//! floods). It is built from this crate's own primitives, so it proves nothing about their
//! correctness: that is what the interoperability and known-answer tests are for. It does not
//! check certificates or server signatures.

use std::collections::VecDeque;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::codec::{Reader, Writer, handshake_message};
use crate::codes::{content, ext, hs};
use crate::crypto::{EnvRng, HashAlg, derive_secret, hkdf_expand_label, hkdf_extract, hmac, prf};
use crate::kx::{self, DhKey, DhParams, Ephemeral};
use crate::persona::TlsPersona;
use crate::record::DirState;
use crate::suites::{self, Kx};
use crate::tls12::key_states;
use crate::tls13::{HRR_RANDOM, app_secrets, finished_verify_data, traffic_state};

/// Why a handshake or a read ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The server sent this alert (level, description).
    Alert(u8, u8),
    /// The server closed the connection.
    Eof,
    /// Something the client cannot follow.
    Protocol(String),
}

fn broken(what: &str) -> End {
    End::Protocol(what.to_owned())
}

// ----- ClientHello -----

/// A ClientHello to be encoded.
#[derive(Clone, Debug)]
pub(crate) struct Hello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

pub(crate) fn vec16(body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        w.bytes(body);
    });
    w.finish().expect("fits")
}

pub(crate) fn vec8(body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec8(|w| {
        w.bytes(body);
    });
    w.finish().expect("fits")
}

pub(crate) fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

pub(crate) fn sni(name: &str) -> (u16, Vec<u8>) {
    let mut entry = vec![0];
    entry.extend(vec16(name.as_bytes()));
    (ext::SERVER_NAME, vec16(&entry))
}

pub(crate) fn alpn(protocols: &[&str]) -> (u16, Vec<u8>) {
    let list: Vec<u8> = protocols.iter().flat_map(|p| vec8(p.as_bytes())).collect();
    (ext::ALPN, vec16(&list))
}

pub(crate) fn supported_groups(groups: &[u16]) -> (u16, Vec<u8>) {
    (ext::SUPPORTED_GROUPS, vec16(&u16s(groups)))
}

pub(crate) fn key_share(shares: &[(u16, &[u8])]) -> (u16, Vec<u8>) {
    let mut list = Vec::new();
    for (group, share) in shares {
        list.extend_from_slice(&group.to_be_bytes());
        list.extend(vec16(share));
    }
    (ext::KEY_SHARE, vec16(&list))
}

const SCHEMES: &[u16] = &[0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0201];

fn sig_algs() -> (u16, Vec<u8>) {
    (ext::SIGNATURE_ALGORITHMS, vec16(&u16s(SCHEMES)))
}

impl Hello {
    /// A TLS 1.2 hello for `localhost` with ECDHE groups, signature algorithms, extended
    /// master secret, an empty renegotiation_info and an empty session ticket.
    pub(crate) fn tls12(suites: &[u16]) -> Self {
        Self {
            legacy_version: 0x0303,
            random: rand(),
            session_id: Vec::new(),
            suites: suites.to_vec(),
            compression: vec![0],
            extensions: vec![
                sni("localhost"),
                supported_groups(&[29, 23]),
                (ext::EC_POINT_FORMATS, vec![1, 0]),
                sig_algs(),
                (ext::EXTENDED_MASTER_SECRET, Vec::new()),
                (ext::RENEGOTIATION_INFO, vec![0]),
                (ext::SESSION_TICKET, Vec::new()),
            ],
        }
    }

    /// A TLS 1.3 hello for `localhost` with the given key shares.
    pub(crate) fn tls13(suites: &[u16], shares: &[(u16, &[u8])]) -> Self {
        Self {
            legacy_version: 0x0303,
            random: rand(),
            session_id: rand().to_vec(),
            suites: suites.to_vec(),
            compression: vec![0],
            extensions: vec![
                sni("localhost"),
                supported_groups(&[29, 23]),
                sig_algs(),
                (ext::SUPPORTED_VERSIONS, vec8(&u16s(&[0x0304]))),
                key_share(shares),
                (ext::PSK_KEY_EXCHANGE_MODES, vec8(&[1])),
            ],
        }
    }

    /// Replaces the extension of this type, or appends it.
    pub(crate) fn set(mut self, extension: (u16, Vec<u8>)) -> Self {
        match self.extensions.iter_mut().find(|e| e.0 == extension.0) {
            Some(e) => e.1 = extension.1,
            None => self.extensions.push(extension),
        }
        self
    }

    pub(crate) fn without(mut self, ext_type: u16) -> Self {
        self.extensions.retain(|e| e.0 != ext_type);
        self
    }

    /// The handshake message, header included.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.legacy_version).bytes(&self.random).vec8(|w| {
            w.bytes(&self.session_id);
        });
        w.vec16(|w| {
            w.bytes(&u16s(&self.suites));
        });
        w.vec8(|w| {
            w.bytes(&self.compression);
        });
        w.vec16(|w| {
            for (t, body) in &self.extensions {
                w.u16(*t).vec16(|w| {
                    w.bytes(body);
                });
            }
        });
        handshake_message(hs::CLIENT_HELLO, &w.finish().expect("fits")).expect("fits")
    }

    /// [`Hello::encode`] as one plaintext record.
    pub(crate) fn record(&self) -> Vec<u8> {
        record(content::HANDSHAKE, 0x0301, &self.encode())
    }
}

/// A plaintext record.
pub(crate) fn record(ctype: u8, version: u16, body: &[u8]) -> Vec<u8> {
    let mut r = vec![ctype];
    r.extend_from_slice(&version.to_be_bytes());
    r.extend(vec16(body));
    r
}

pub(crate) fn rand() -> [u8; 32] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut out = [0u8; 32];
    out.copy_from_slice(&HashAlg::Sha256.hash(&n.to_be_bytes()));
    out
}

// ----- The connection -----

/// The parsed parts of a ServerHello.
#[derive(Clone, Debug)]
pub(crate) struct ServerHello {
    pub version: u16,
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ServerHello {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let version = r.u16()?;
        let random = r.take(32)?.to_vec();
        let session_id = r.vec8()?.to_vec();
        let suite = r.u16()?;
        r.u8()?;
        let mut extensions = Vec::new();
        if !r.is_empty() {
            let mut list = Reader::new(r.vec16()?);
            while !list.is_empty() {
                let t = list.u16()?;
                extensions.push((t, list.vec16()?.to_vec()));
            }
        }
        Some(Self {
            version,
            random,
            session_id,
            suite,
            extensions,
        })
    }

    pub(crate) fn extension(&self, t: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|e| e.0 == t)
            .map(|e| e.1.as_slice())
    }
}

/// A resumable TLS ≤ 1.2 session, as a client keeps it.
#[derive(Clone, Debug)]
pub(crate) struct Session12 {
    pub master: Vec<u8>,
    pub session_id: Vec<u8>,
    pub ticket: Option<Vec<u8>>,
}

/// A completed TLS ≤ 1.2 handshake.
#[derive(Clone, Debug)]
pub(crate) struct Done12 {
    pub server_hello: ServerHello,
    pub resumed: bool,
    pub session: Session12,
    pub client_verify: Vec<u8>,
    pub server_verify: Vec<u8>,
    /// The DHE prime.
    pub dh_prime: Option<Vec<u8>>,
}

/// A TLS 1.3 ticket, as a client keeps it.
#[derive(Clone, Debug)]
pub(crate) struct Ticket13 {
    pub identity: Vec<u8>,
    pub psk: Vec<u8>,
    pub age_add: u32,
    pub lifetime: u32,
    pub suite: u16,
}

/// A completed TLS 1.3 handshake.
#[derive(Debug)]
pub(crate) struct Done13 {
    pub server_hello: ServerHello,
    /// The server accepted a PSK.
    pub resumed: bool,
    pub hello_retry: bool,
    pub certificate_sent: bool,
    /// The EncryptedExtensions message.
    pub encrypted_extensions: Vec<u8>,
    pub suite: u16,
    /// Resumption master secret: what tickets derive their PSK from.
    pub resumption: Vec<u8>,
}

/// The client's end of a connection.
pub(crate) struct Peer<S> {
    pub io: S,
    pub read: DirState,
    pub write: DirState,
    pub version: u16,
    rbuf: Vec<u8>,
    hs: Vec<u8>,
    /// Application data received while waiting for something else.
    pub data: Vec<u8>,
    /// Post-handshake NewSessionTicket bodies.
    pub tickets: VecDeque<Vec<u8>>,
    /// The server's RSA key, needed only for static-RSA key exchange.
    pub rsa_key: Option<rsa::PublicKey>,
    /// Faults for the next TLS 1.3 handshake.
    pub faults: Faults13,
    /// Faults for the next TLS ≤ 1.2 handshake.
    pub faults12: Faults12,
    /// An SSL 2.0-compatible ClientHello message to send instead of the next hello's
    /// encoding; the hello passed with it must describe the same offer.
    pub sslv2: Option<Vec<u8>>,
    /// The application traffic secrets of a TLS 1.3 connection, the client's first.
    app13: Option<(u16, Vec<u8>, Vec<u8>)>,
}

/// What a TLS 1.3 handshake does wrong, for the record-boundary and key tests.
#[derive(Default)]
pub(crate) struct Faults13 {
    /// Bytes sharing a record with the second ClientHello.
    pub after_hello2: Vec<u8>,
    /// Records sent right after the second ClientHello.
    pub records_after_hello2: Vec<Vec<u8>>,
    /// Bytes sharing a record with the Finished.
    pub after_finished: Vec<u8>,
    /// Flip a bit of the Finished.
    pub bad_finished: bool,
    /// Raw records sent right before the flight with the Finished.
    pub raw_before_finished: Vec<Vec<u8>>,
    /// Records under the handshake keys right before the Finished: (content type, body).
    pub sealed_before_finished: Vec<(u8, Vec<u8>)>,
    /// Bytes added to (positive) or cut off (negative) the Finished's verify_data.
    pub finished_len_delta: i8,
    /// Send the Finished in two records, with one of this type and content between them.
    pub split_finished: Option<(u8, Vec<u8>)>,
}

/// What a TLS ≤ 1.2 handshake does wrong around its ChangeCipherSpec and Finished.
#[derive(Default)]
pub(crate) struct Faults12 {
    /// Send the ClientKeyExchange in two records with this record between them.
    pub split_cke: Option<(u8, Vec<u8>)>,
    /// Raw records sent after the ClientKeyExchange, before the ChangeCipherSpec.
    pub before_ccs: Vec<Vec<u8>>,
    /// Body of the ChangeCipherSpec (unset: `01`).
    pub ccs_body: Option<Vec<u8>>,
    /// Send the ChangeCipherSpec twice.
    pub ccs_twice: bool,
    /// Raw (plaintext) records between the ChangeCipherSpec and the Finished.
    pub plain_after_ccs: Vec<Vec<u8>>,
    /// Records under the new keys before the Finished: (content type, body).
    pub sealed_before_finished: Vec<(u8, Vec<u8>)>,
    /// Bytes added to (positive) or cut off (negative) the Finished's verify_data.
    pub finished_len_delta: i8,
}

/// The next thing of interest on a connection.
#[derive(Debug)]
pub(crate) enum Item {
    Handshake(u8, Vec<u8>),
    Ccs,
    Data(Vec<u8>),
    Other(u8),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    pub(crate) fn new(io: S) -> Self {
        Self {
            io,
            read: DirState::default(),
            write: DirState::default(),
            version: 0x0301,
            rbuf: Vec::new(),
            hs: Vec::new(),
            data: Vec::new(),
            tickets: VecDeque::new(),
            rsa_key: None,
            faults: Faults13::default(),
            faults12: Faults12::default(),
            sslv2: None,
            app13: None,
        }
    }

    /// Moves the client's write keys (or its read keys) on, as a `KeyUpdate` does.
    pub(crate) fn update_keys(&mut self, write: bool) {
        let (suite, client, server) = self.app13.as_mut().expect("a TLS 1.3 connection");
        let info = suites::lookup(*suite).expect("suite");
        let secret = if write { client } else { server };
        let len = info.prf.output_len();
        *secret = hkdf_expand_label(info.prf, secret, b"traffic upd", &[], len);
        let state = traffic_state(info.prf, info.bulk, secret).expect("keys");
        if write {
            self.write = state;
        } else {
            self.read = state;
        }
    }

    /// Ends this side's output; what the server still writes can be read.
    pub(crate) async fn close_write(&mut self) {
        let _ = self.io.shutdown().await;
    }

    /// Bytes received and not yet processed.
    pub(crate) fn buffered(&self) -> usize {
        self.rbuf.len()
    }

    /// Protects `data` as one record of type `ctype` without sending it.
    pub(crate) fn seal(&mut self, ctype: u8, data: &[u8]) -> Vec<u8> {
        let mut rng = |b: &mut [u8]| b.fill(0x5a);
        self.write
            .seal_record(ctype, self.version, data, &mut rng)
            .expect("seal")
    }

    pub(crate) async fn send(&mut self, ctype: u8, data: &[u8]) -> Result<(), End> {
        let record = self.seal(ctype, data);
        self.raw(&record).await
    }

    /// Writes `bytes`. A server that has answered and closed may refuse them: that is not an
    /// error here, since what it sent is still to be read and says why.
    pub(crate) async fn raw(&mut self, bytes: &[u8]) -> Result<(), End> {
        let _ = self.io.write_all(bytes).await;
        let _ = self.io.flush().await;
        Ok(())
    }

    async fn record(&mut self) -> Result<(u8, Vec<u8>), End> {
        loop {
            if let Some(&[ctype, a, b, c, d]) = self.rbuf.get(..5) {
                let len = usize::from(u16::from_be_bytes([c, d]));
                if self.rbuf.len() >= 5 + len {
                    let body: Vec<u8> = self.rbuf.drain(..5 + len).skip(5).collect();
                    // TLS 1.3 compatibility CCS records are never protected.
                    if ctype == content::CHANGE_CIPHER_SPEC && self.read.is_tls13() {
                        return Ok((ctype, body));
                    }
                    let version = u16::from_be_bytes([a, b]);
                    return self
                        .read
                        .open_record(ctype, version, &body)
                        .map_err(|e| End::Protocol(format!("record: {e:?}")));
                }
            }
            let mut tmp = [0u8; 8192];
            match self.io.read(&mut tmp).await {
                Ok(0) | Err(_) => return Err(End::Eof),
                Ok(n) => self.rbuf.extend_from_slice(&tmp[..n]),
            }
        }
    }

    pub(crate) async fn next(&mut self) -> Result<Item, End> {
        loop {
            if let Some(&[t, a, b, c]) = self.hs.get(..4) {
                let len = u32::from_be_bytes([0, a, b, c]) as usize;
                if self.hs.len() >= 4 + len {
                    let raw: Vec<u8> = self.hs.drain(..4 + len).collect();
                    return Ok(Item::Handshake(t, raw));
                }
            }
            let (ctype, data) = self.record().await?;
            match ctype {
                content::HANDSHAKE => self.hs.extend_from_slice(&data),
                content::ALERT if data.len() == 2 => return Err(End::Alert(data[0], data[1])),
                content::CHANGE_CIPHER_SPEC => return Ok(Item::Ccs),
                content::APPLICATION_DATA => return Ok(Item::Data(data)),
                other => return Ok(Item::Other(other)),
            }
        }
    }

    /// The next handshake message of type `want` (anything else is an error).
    async fn expect(&mut self, want: u8) -> Result<Vec<u8>, End> {
        loop {
            match self.next().await? {
                Item::Handshake(t, raw) if t == want => return Ok(raw),
                Item::Data(d) => self.data.extend(d),
                other => return Err(End::Protocol(format!("wanted {want}, got {other:?}"))),
            }
        }
    }

    /// Application data, at least `len` bytes of it.
    pub(crate) async fn receive(&mut self, len: usize) -> Result<Vec<u8>, End> {
        while self.data.len() < len {
            match self.next().await? {
                Item::Data(d) => self.data.extend(d),
                Item::Handshake(t, raw) if t == hs::NEW_SESSION_TICKET => {
                    self.tickets.push_back(raw[4..].to_vec());
                }
                Item::Handshake(t, raw) if t == hs::KEY_UPDATE => {
                    return Err(End::Protocol(format!("key update {raw:?}")));
                }
                Item::Ccs => {}
                other => return Err(End::Protocol(format!("unexpected {other:?}"))),
            }
        }
        Ok(self.data.drain(..len).collect())
    }

    /// Sends `ping` and waits for the echo.
    pub(crate) async fn echo(&mut self, message: &[u8]) -> Result<(), End> {
        self.send(content::APPLICATION_DATA, message).await?;
        let back = self.receive(message.len()).await?;
        if back == message {
            Ok(())
        } else {
            Err(broken("echo mismatch"))
        }
    }

    // ----- TLS 1.0–1.2 -----

    /// A full or abbreviated handshake (also a renegotiation when called again). `resume`
    /// is the session the hello offers.
    pub(crate) async fn handshake12(
        &mut self,
        hello: &Hello,
        resume: Option<&Session12>,
    ) -> Result<Done12, End> {
        let renegotiating = self.read.is_protected();
        let ch = match self.sslv2.take() {
            Some(message) => {
                let length = u16::try_from(message.len()).expect("short") | 0x8000;
                let record = [&length.to_be_bytes()[..], &message].concat();
                self.raw(&record).await?;
                message
            }
            None => {
                let ch = hello.encode();
                self.send(content::HANDSHAKE, &ch).await?;
                ch
            }
        };
        let sh_raw = self.expect(hs::SERVER_HELLO).await?;
        let sh = ServerHello::parse(&sh_raw[4..]).ok_or_else(|| broken("ServerHello"))?;
        if !renegotiating {
            self.version = sh.version;
        }
        let suite = suites::lookup(sh.suite).ok_or_else(|| broken("suite"))?;
        let alg = if sh.version >= 0x0303 {
            suite.prf
        } else {
            HashAlg::Md5Sha1
        };
        let ems = sh.extension(ext::EXTENDED_MASTER_SECRET).is_some();
        let mut transcript = [ch.as_slice(), &sh_raw].concat();
        let keys = |master: &[u8]| {
            key_states(
                sh.version,
                suite,
                master,
                &hello.random,
                &sh.random,
                &TlsPersona::minimal("client"),
                sh.extension(ext::ENCRYPT_THEN_MAC).is_some(),
            )
            .ok_or_else(|| broken("keys"))
        };
        let finished = |master: &[u8], label: &[u8], transcript: &[u8]| {
            prf(
                sh.version,
                suite.prf,
                master,
                label,
                &alg.hash(transcript),
                12,
            )
        };

        // What follows the ServerHello tells a full handshake from an abbreviated one.
        let mut new_ticket = None;
        let mut prime = None;
        let mut certified = None;
        let mut server_key_exchange = None;
        let resumed = loop {
            match self.next().await? {
                Item::Handshake(hs::CERTIFICATE, raw) => {
                    certified = rsa_key_in(&raw);
                    transcript.extend(raw);
                    break false;
                }
                Item::Handshake(hs::NEW_SESSION_TICKET, raw) => {
                    new_ticket = Some(raw[10..].to_vec());
                    transcript.extend(raw);
                }
                Item::Ccs => break true,
                Item::Data(d) => self.data.extend(d),
                other => return Err(End::Protocol(format!("after ServerHello: {other:?}"))),
            }
        };

        let (master, client_verify, server_verify);
        if resumed {
            let session = resume.ok_or_else(|| broken("resumed without offering a session"))?;
            master = session.master.clone();
            let (write, read) = keys(&master)?;
            self.read = read;
            let fin = self.expect(hs::FINISHED).await?;
            server_verify = finished(&master, b"server finished", &transcript);
            if fin[4..] != server_verify {
                return Err(broken("server Finished"));
            }
            transcript.extend(fin);
            client_verify = finished(&master, b"client finished", &transcript);
            self.finish12(write, &client_verify).await?;
        } else {
            loop {
                match self.next().await? {
                    Item::Handshake(hs::SERVER_KEY_EXCHANGE, raw) => {
                        server_key_exchange = Some(raw[4..].to_vec());
                        transcript.extend(raw);
                    }
                    Item::Handshake(hs::CERTIFICATE_STATUS, raw) => transcript.extend(raw),
                    Item::Handshake(hs::SERVER_HELLO_DONE, raw) => {
                        transcript.extend(raw);
                        break;
                    }
                    Item::Data(d) => self.data.extend(d),
                    other => return Err(End::Protocol(format!("server flight: {other:?}"))),
                }
            }
            // Static RSA has none; the others fail to parse an empty one.
            let ske = server_key_exchange.unwrap_or_default();
            let mut r = Reader::new(&ske);
            let (premaster, cke) = match suite.kx {
                Kx::Ecdhe => {
                    r.u8();
                    let g = r.u16().ok_or_else(|| broken("group"))?;
                    let public = r.vec8().ok_or_else(|| broken("point"))?;
                    let env = rsh_base::TestEnv::new(0, u64::from(hello.random[0]) + 40);
                    let ours = Ephemeral::generate(g, &env).ok_or_else(|| broken("group"))?;
                    let secret = ours.agree(public).map_err(|_| broken("agree"))?;
                    (secret, vec8(&ours.public))
                }
                Kx::Dhe => {
                    let p = r.vec16().ok_or_else(|| broken("p"))?.to_vec();
                    let g = r.vec16().ok_or_else(|| broken("g"))?.to_vec();
                    let ys = r.vec16().ok_or_else(|| broken("Ys"))?;
                    prime = Some(p.clone());
                    let env = rsh_base::TestEnv::new(0, u64::from(hello.random[0]) + 41);
                    let params = DhParams { p, g, group: None };
                    let ours = DhKey::generate(params, 0, &env).map_err(|_| broken("dh"))?;
                    let z = ours.agree(ys).map_err(|_| broken("agree"))?;
                    (kx::strip_premaster(&z), vec16(&ours.public))
                }
                Kx::Rsa => {
                    let key = self
                        .rsa_key
                        .as_ref()
                        .or(certified.as_ref())
                        .ok_or_else(|| broken("no RSA key"))?;
                    // The offered version, then 46 bytes (RFC 5246 §7.4.7.1).
                    let mut premaster = hello.legacy_version.to_be_bytes().to_vec();
                    premaster.resize(48, 0x42);
                    let env = rsh_base::TestEnv::new(0, u64::from(hello.random[0]) + 42);
                    let encrypted = key
                        .encrypt(&mut EnvRng(&env), rsa::Pkcs1v15Encrypt, &premaster)
                        .map_err(|_| broken("encrypt"))?;
                    (premaster, vec16(&encrypted))
                }
                Kx::Tls13 => return Err(broken("key exchange not scripted")),
            };
            let cke = handshake_message(hs::CLIENT_KEY_EXCHANGE, &cke).expect("fits");
            match self.faults12.split_cke.take() {
                Some((ctype, body)) => {
                    let (head, tail) = cke.split_at(cke.len() / 2);
                    self.send(content::HANDSHAKE, head).await?;
                    self.send(ctype, &body).await?;
                    self.send(content::HANDSHAKE, tail).await?;
                }
                None => self.send(content::HANDSHAKE, &cke).await?,
            }
            transcript.extend(&cke);
            master = if ems {
                let hash = alg.hash(&transcript);
                prf(
                    sh.version,
                    suite.prf,
                    &premaster,
                    b"extended master secret",
                    &hash,
                    48,
                )
            } else {
                let seed = [&hello.random[..], &sh.random].concat();
                prf(
                    sh.version,
                    suite.prf,
                    &premaster,
                    b"master secret",
                    &seed,
                    48,
                )
            };
            let (write, read) = keys(&master)?;
            client_verify = finished(&master, b"client finished", &transcript);
            let fin = self.finish12(write, &client_verify).await?;
            transcript.extend(fin);
            loop {
                match self.next().await? {
                    Item::Handshake(hs::NEW_SESSION_TICKET, raw) => {
                        new_ticket = Some(raw[10..].to_vec());
                        transcript.extend(raw);
                    }
                    Item::Ccs => break,
                    Item::Data(d) => self.data.extend(d),
                    other => return Err(End::Protocol(format!("server Finished: {other:?}"))),
                }
            }
            self.read = read;
            let fin = self.expect(hs::FINISHED).await?;
            server_verify = finished(&master, b"server finished", &transcript);
            if fin[4..] != server_verify {
                return Err(broken("server Finished"));
            }
        }
        let ticket = new_ticket.or_else(|| {
            resume
                .filter(|_| resumed)
                .and_then(|session| session.ticket.clone())
        });
        Ok(Done12 {
            resumed,
            session: Session12 {
                master,
                session_id: sh.session_id.clone(),
                ticket,
            },
            client_verify,
            server_verify,
            dh_prime: prime,
            server_hello: sh,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    /// ChangeCipherSpec and Finished, as [`Peer::faults12`] would have them. Returns the
    /// Finished a well-behaved client would have sent.
    async fn finish12(&mut self, write: DirState, verify: &[u8]) -> Result<Vec<u8>, End> {
        let faults = std::mem::take(&mut self.faults12);
        for record in &faults.before_ccs {
            self.raw(record).await?;
        }
        let ccs = faults.ccs_body.unwrap_or_else(|| vec![1]);
        self.send(content::CHANGE_CIPHER_SPEC, &ccs).await?;
        if faults.ccs_twice {
            self.send(content::CHANGE_CIPHER_SPEC, &ccs).await?;
        }
        for record in &faults.plain_after_ccs {
            self.raw(record).await?;
        }
        self.write = write;
        for (ctype, body) in &faults.sealed_before_finished {
            self.send(*ctype, body).await?;
        }
        let fin = handshake_message(hs::FINISHED, verify).expect("fits");
        let wire = resized(verify, faults.finished_len_delta);
        let wire = handshake_message(hs::FINISHED, &wire).expect("fits");
        self.send(content::HANDSHAKE, &wire).await?;
        Ok(fin)
    }
}

/// The RSA public key of the first certificate in a Certificate message, found by trying
/// every SEQUENCE in it as a SubjectPublicKeyInfo.
fn rsa_key_in(message: &[u8]) -> Option<rsa::PublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    (0..message.len().min(4096)).find_map(|at| {
        let [0x30, 0x82, high, low, ..] = message.get(at..)? else {
            return None;
        };
        let end = at + 4 + usize::from(u16::from_be_bytes([*high, *low]));
        rsa::PublicKey::from_public_key_der(message.get(at..end)?).ok()
    })
}

/// `verify` with `delta` bytes added or removed.
fn resized(verify: &[u8], delta: i8) -> Vec<u8> {
    let len = verify.len().saturating_add_signed(isize::from(delta));
    let mut out = verify.to_vec();
    out.resize(len, 0x77);
    out
}

// ----- TLS 1.3 -----

/// What a TLS 1.3 handshake needs besides the hello.
pub(crate) struct Offer13<'a> {
    pub hello: Hello,
    /// The hello to send after a HelloRetryRequest.
    pub retry: Option<Hello>,
    /// The server's group and our private key for it.
    pub key: &'a Ephemeral,
    /// PSK behind the first identity of the `pre_shared_key` extension, when offered.
    pub psk: Option<PskOffer>,
    /// Records sent after the first hello (0-RTT data, or what pretends to be).
    pub early_records: Vec<Vec<u8>>,
}

/// A `pre_shared_key` extension to append (RFC 8446 §4.2.11).
#[derive(Clone)]
pub(crate) struct PskOffer {
    pub identity: Vec<u8>,
    pub obfuscated_age: u32,
    pub psk: Vec<u8>,
    pub hash: HashAlg,
    /// Flip a bit of the binder.
    pub tamper_binder: bool,
    /// Identities offered ahead of ours, with meaningless binders.
    pub before: Vec<Vec<u8>>,
}

impl PskOffer {
    pub(crate) fn from_ticket(t: &Ticket13, age_ms: u32) -> Self {
        Self {
            identity: t.identity.clone(),
            obfuscated_age: age_ms.wrapping_add(t.age_add),
            psk: t.psk.clone(),
            hash: suites::lookup(t.suite).expect("suite").prf,
            tamper_binder: false,
            before: Vec::new(),
        }
    }

    /// `hello` encoded with this PSK and its binder, computed over `before` (the earlier
    /// handshake messages) and the truncated hello.
    pub(crate) fn encode(&self, hello: &Hello, before: &[u8]) -> Vec<u8> {
        let len = self.hash.output_len();
        let mut identities = Vec::new();
        let mut list = Vec::new();
        for identity in &self.before {
            identities.extend(vec16(identity));
            identities.extend_from_slice(&[0; 4]);
            list.extend(vec8(&[0; 32]));
        }
        identities.extend(vec16(&self.identity));
        identities.extend_from_slice(&self.obfuscated_age.to_be_bytes());
        // Ours last, so that its bytes are the end of the message.
        list.extend(vec8(&vec![0u8; len]));
        let mut body = vec16(&identities);
        let binders = vec16(&list);
        body.extend_from_slice(&binders);
        let mut full = hello.clone();
        full.extensions.push((ext::PRE_SHARED_KEY, body));
        let mut message = full.encode();
        let cut = message.len() - binders.len();
        let early = hkdf_extract(self.hash, &[], &self.psk);
        let empty = self.hash.hash(&[]);
        let binder_key = derive_secret(self.hash, &early, b"res binder", &empty);
        let finished_key = hkdf_expand_label(self.hash, &binder_key, b"finished", &[], len);
        let transcript = [before, &message[..cut]].concat();
        let mut binder = hmac(self.hash, &finished_key, &[&self.hash.hash(&transcript)]);
        if self.tamper_binder {
            binder[0] ^= 1;
        }
        let at = message.len() - len;
        message[at..].copy_from_slice(&binder);
        message
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    pub(crate) async fn handshake13(&mut self, offer: &Offer13<'_>) -> Result<Done13, End> {
        let encode = |hello: &Hello, before: &[u8]| match &offer.psk {
            Some(psk) => psk.encode(hello, before),
            None => hello.encode(),
        };
        let mut hello = offer.hello.clone();
        let ch = encode(&hello, &[]);
        self.send(content::HANDSHAKE, &ch).await?;
        for early in &offer.early_records {
            self.raw(early).await?;
        }
        let mut transcript = ch.clone();
        let mut sh_raw = self.server_hello13().await?;
        let mut sh = ServerHello::parse(&sh_raw[4..]).ok_or_else(|| broken("ServerHello"))?;
        let mut hello_retry = false;
        if sh.random == HRR_RANDOM {
            hello_retry = true;
            let suite = suites::lookup(sh.suite).ok_or_else(|| broken("suite"))?;
            let h1 = suite.prf.hash(&ch);
            transcript = vec![hs::MESSAGE_HASH, 0, 0, h1.len() as u8];
            transcript.extend(h1);
            transcript.extend(&sh_raw);
            hello = offer
                .retry
                .clone()
                .ok_or_else(|| broken("unexpected retry"))?;
            if let Some(cookie) = sh.extension(ext::COOKIE) {
                hello = hello.set((ext::COOKIE, cookie.to_vec()));
            }
            let ch2 = encode(&hello, &transcript);
            let flight = [ch2.as_slice(), &self.faults.after_hello2].concat();
            let mut records = self.seal(content::HANDSHAKE, &flight);
            records.extend(std::mem::take(&mut self.faults.records_after_hello2).concat());
            self.raw(&records).await?;
            transcript.extend(ch2);
            sh_raw = self.server_hello13().await?;
            sh = ServerHello::parse(&sh_raw[4..]).ok_or_else(|| broken("ServerHello"))?;
        }
        transcript.extend(&sh_raw);
        let suite = suites::lookup(sh.suite).ok_or_else(|| broken("suite"))?;
        let hash = suite.prf;
        let share = sh
            .extension(ext::KEY_SHARE)
            .ok_or_else(|| broken("no key_share"))?;
        let shared = offer
            .key
            .agree(share.get(4..).unwrap_or(&[]))
            .map_err(|_| broken("agree"))?;
        let resumed = sh.extension(ext::PRE_SHARED_KEY).is_some();
        let zeros = vec![0u8; hash.output_len()];
        let ikm = match (&offer.psk, resumed) {
            (Some(p), true) => p.psk.clone(),
            _ => zeros,
        };
        let early = hkdf_extract(hash, &[], &ikm);
        let derived = derive_secret(hash, &early, b"derived", &hash.hash(&[]));
        let hs_secret = hkdf_extract(hash, &derived, &shared);
        let th = hash.hash(&transcript);
        let c_hs = derive_secret(hash, &hs_secret, b"c hs traffic", &th);
        let s_hs = derive_secret(hash, &hs_secret, b"s hs traffic", &th);
        let state =
            |secret: &[u8]| traffic_state(hash, suite.bulk, secret).ok_or_else(|| broken("keys"));
        self.read = state(&s_hs)?;
        self.version = 0x0303;

        let mut certificate_sent = false;
        let mut encrypted_extensions = Vec::new();
        let server_finished = loop {
            match self.next().await? {
                Item::Handshake(hs::FINISHED, raw) => break raw,
                Item::Handshake(t, raw) => {
                    certificate_sent |= t == hs::CERTIFICATE;
                    if t == hs::ENCRYPTED_EXTENSIONS {
                        encrypted_extensions = raw.clone();
                    }
                    transcript.extend(raw);
                }
                Item::Ccs => {}
                other => return Err(End::Protocol(format!("server flight: {other:?}"))),
            }
        };
        if server_finished[4..] != finished_verify_data(hash, &s_hs, &hash.hash(&transcript)) {
            return Err(broken("server Finished"));
        }
        transcript.extend(&server_finished);
        let app = app_secrets(hash, &hs_secret, &hash.hash(&transcript));
        let verify = finished_verify_data(hash, &c_hs, &hash.hash(&transcript));
        let fin = handshake_message(hs::FINISHED, &verify).expect("fits");
        for record in std::mem::take(&mut self.faults.raw_before_finished) {
            self.raw(&record).await?;
        }
        self.write = state(&c_hs)?;
        for (ctype, body) in std::mem::take(&mut self.faults.sealed_before_finished) {
            self.send(ctype, &body).await?;
        }
        let wire = resized(&verify, self.faults.finished_len_delta);
        let mut flight = handshake_message(hs::FINISHED, &wire).expect("fits");
        if self.faults.bad_finished {
            flight[4] ^= 1;
        }
        flight.extend_from_slice(&self.faults.after_finished);
        match self.faults.split_finished.take() {
            Some((ctype, data)) => {
                let (head, tail) = flight.split_at(flight.len() / 2);
                let mut records = self.seal(content::HANDSHAKE, head);
                records.extend(self.seal(ctype, &data));
                records.extend(self.seal(content::HANDSHAKE, tail));
                self.raw(&records).await?;
            }
            None => self.send(content::HANDSHAKE, &flight).await?,
        }
        transcript.extend(&fin);
        self.write = state(&app.client)?;
        self.read = state(&app.server)?;
        self.app13 = Some((suite.code, app.client.clone(), app.server.clone()));
        // Resumption master secret (RFC 8446 §7.1).
        let derived = derive_secret(hash, &hs_secret, b"derived", &hash.hash(&[]));
        let master = hkdf_extract(hash, &derived, &vec![0u8; hash.output_len()]);
        let resumption = derive_secret(hash, &master, b"res master", &hash.hash(&transcript));
        Ok(Done13 {
            server_hello: sh,
            resumed,
            hello_retry,
            certificate_sent,
            encrypted_extensions,
            suite: suite.code,
            resumption,
        })
    }

    async fn server_hello13(&mut self) -> Result<Vec<u8>, End> {
        loop {
            match self.next().await? {
                Item::Handshake(hs::SERVER_HELLO, raw) => return Ok(raw),
                Item::Ccs => {}
                other => return Err(End::Protocol(format!("wanted ServerHello: {other:?}"))),
            }
        }
    }

    /// The tickets received so far (read them with an [`Peer::echo`] first: they precede it).
    pub(crate) fn take_tickets(&mut self, done: &Done13) -> Vec<Ticket13> {
        let hash = suites::lookup(done.suite).expect("suite").prf;
        self.tickets
            .drain(..)
            .map(|body| {
                let mut r = Reader::new(&body);
                let mut word =
                    || u32::from_be_bytes(r.take(4).expect("u32").try_into().expect("u32"));
                let (lifetime, age_add) = (word(), word());
                let nonce = r.vec8().expect("nonce");
                let identity = r.vec16().expect("ticket").to_vec();
                Ticket13 {
                    psk: hkdf_expand_label(
                        hash,
                        &done.resumption,
                        b"resumption",
                        nonce,
                        hash.output_len(),
                    ),
                    identity,
                    age_add,
                    lifetime,
                    suite: done.suite,
                }
            })
            .collect()
    }
}
