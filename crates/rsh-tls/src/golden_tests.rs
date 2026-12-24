//! The bytes this server puts on the wire, pinned. Each persona is driven through fixed client
//! scripts with a fixed clock and seed, and the length and SHA-256 of everything the server
//! sent in each script are recorded in `tests/golden/server-bytes.txt`. A change of any byte of
//! any script fails here, so a new persona field can be shown to keep the old behaviour.
//!
//! * `RSH_TLS_GOLDEN_WRITE=1` rewrites the file: after an intended change, or after a dependency
//!   update that changes how keys or signatures come out. Review the diff.
//! * `RSH_TLS_GOLDEN_PERSONAS=<dir>` also runs every `*.yaml` under `<dir>` and writes their
//!   lines to `$RSH_TLS_GOLDEN_OUT`, to compare two builds on other personas.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rsh_base::TestEnv;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

use crate::codes::{content, ext};
use crate::identity::ServerIdentity;
use crate::keys::PrivateKey;
use crate::kx::Ephemeral;
use crate::persona::{
    DhParamsRule, DheRules, HelloRequestRule, NoCommonFfdhe, RenegotiationPolicy, TlsPersona,
};
use crate::probe::{build_client_hello, jarm_style_probes};
use crate::server::{AcceptOptions, accept_with};
use crate::session::SessionCache;
use crate::testclient::*;
use crate::{NamedGroup, cert};

const T0: u64 = 1_767_225_600;
const GOLDEN: &str = include_str!("../tests/golden/server-bytes.txt");

fn yaml<T: serde::de::DeserializeOwned>(text: &str) -> T {
    serde_yaml_ng::from_str(text).expect("yaml")
}

pub(crate) fn identity() -> Arc<ServerIdentity> {
    static ID: OnceLock<Arc<ServerIdentity>> = OnceLock::new();
    ID.get_or_init(|| {
        let env = TestEnv::new(T0, 1);
        let keys = [
            include_str!("../tests/fixtures/illustrative-chain-ecdsa.yaml"),
            include_str!("../tests/fixtures/illustrative-chain-rsa.yaml"),
        ]
        .iter()
        .map(|text| {
            cert::generate(&yaml(text), &env)
                .expect("chain")
                .certified_key()
                .expect("key")
        })
        .collect();
        Arc::new(ServerIdentity::multi(keys))
    })
    .clone()
}

/// The personas of the golden file: the fixtures, and variants that reach more of the engine.
fn personas() -> Vec<(String, TlsPersona)> {
    let modern: TlsPersona = yaml(include_str!("../tests/fixtures/illustrative-modern.yaml"));
    let legacy: TlsPersona = yaml(include_str!(
        "../tests/fixtures/illustrative-legacy-appliance.yaml"
    ));
    let interop: TlsPersona = yaml(include_str!("../tests/fixtures/illustrative-interop.yaml"));

    let mut resume = interop.clone();
    resume.sessions.tls12_ticket_resumption = true;
    resume.sessions.tls12_session_id_resumption = true;
    resume.sessions.tls12_renew_ticket_on_resumption = true;
    resume.sessions.tls12_session_lifetime = 300;
    resume.sessions.tls13_psk_resumption = true;
    resume
        .server_hello
        .tls13_extensions
        .push(yaml("{ type: pre_shared_key }"));
    resume.dhe = Some(DheRules {
        params: DhParamsRule::Named {
            group: NamedGroup(256),
        },
        negotiate_ffdhe: false,
        on_no_common_ffdhe: NoCommonFfdhe::SkipDhe,
        pad_public_value: true,
        exponent_bits: 0,
        anonymous: Vec::new(),
    });
    resume.cipher_suites.extend([
        crate::CipherSuite(0x009e),
        crate::CipherSuite(0x0033),
        crate::CipherSuite(0x0016),
    ]);

    let mut reneg = interop.clone();
    reneg.post_handshake.client_renegotiation = RenegotiationPolicy::Any;
    reneg.post_handshake.hello_request = Some(HelloRequestRule {
        after_client_bytes: 4,
    });

    vec![
        ("modern".to_owned(), modern),
        ("legacy".to_owned(), legacy),
        ("interop".to_owned(), interop),
        ("interop+resume".to_owned(), resume),
        ("interop+reneg".to_owned(), reneg),
    ]
}

// ----- Recording the server's bytes -----

struct Tap {
    io: DuplexStream,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let out = Pin::new(&mut self.io).poll_read(cx, buf);
        if out.is_ready() {
            let new = buf.filled().get(before..).unwrap_or(&[]).to_vec();
            self.seen.lock().expect("lock").extend(new);
        }
        out
    }
}

impl AsyncWrite for Tap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// One server: its environment and cache live for one script, over all of its connections.
struct Server {
    persona: Arc<TlsPersona>,
    env: Arc<TestEnv>,
    cache: Arc<SessionCache>,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl Server {
    fn new(persona: &TlsPersona) -> Self {
        Self {
            persona: Arc::new(persona.clone()),
            env: Arc::new(TestEnv::new(T0, 7)),
            cache: Arc::new(SessionCache::new(64)),
            seen: Arc::default(),
        }
    }

    /// A connection: the scripted client, and the task serving it.
    fn connect(&self) -> (Peer<Tap>, tokio::task::JoinHandle<()>) {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let (persona, env, cache) = (self.persona.clone(), self.env.clone(), self.cache.clone());
        let task = tokio::spawn(async move {
            let options = AcceptOptions::new().with_session_cache(cache);
            let Ok((mut tls, _)) =
                accept_with(theirs, &persona, &identity(), env.as_ref(), &options).await
            else {
                return;
            };
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = tls.read(&mut buf).await {
                if tls.write_all(&buf[..n]).await.is_err() || tls.flush().await.is_err() {
                    break;
                }
            }
            let _ = tls.shutdown().await;
        });
        let mut peer = Peer::new(Tap {
            io: ours,
            seen: self.seen.clone(),
        });
        peer.rsa_key = identity()
            .entries
            .iter()
            .flat_map(|e| &e.keys)
            .find_map(|k| match &k.key {
                PrivateKey::Rsa(key) => Some(key.to_public_key()),
                _ => None,
            });
        (peer, task)
    }

    /// Closes the client's side, reads what is left and waits for the server.
    async fn end(&self, mut peer: Peer<Tap>, task: tokio::task::JoinHandle<()>) {
        let _ = peer.io.shutdown().await;
        let mut rest = Vec::new();
        let _ = peer.io.read_to_end(&mut rest).await;
        task.await.expect("server task");
    }

    fn line(&self) -> String {
        let seen = self.seen.lock().expect("lock");
        format!("{} {}", seen.len(), hex::encode(Sha256::digest(&*seen)))
    }
}

// ----- Scripts -----

fn fixed(mut hello: Hello, fill: u8) -> Hello {
    hello.random = [fill; 32];
    if !hello.session_id.is_empty() {
        hello.session_id = vec![fill; 32];
    }
    hello
}

fn tls12(suites: &[u16]) -> Hello {
    fixed(Hello::tls12(suites), 3)
}

fn share_key(group: u16) -> Ephemeral {
    Ephemeral::generate(group, &TestEnv::new(T0, 5)).expect("group")
}

fn tls13(shares: &[(u16, &[u8])]) -> Hello {
    fixed(Hello::tls13(&[0x1301, 0x1302], shares), 4)
}

/// A hello without the extensions block at all, or with an empty one.
fn bare(block: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([5u8; 32]);
    body.extend([0, 0, 4, 0xc0, 0x2f, 0x00, 0x2f, 1, 0]);
    if block {
        body.extend([0, 0]);
    }
    let mut message = vec![1, 0, 0, u8::try_from(body.len()).expect("short")];
    message.extend(body);
    record(content::HANDSHAKE, 0x0301, &message)
}

fn raw_scripts() -> Vec<(String, Vec<u8>)> {
    let env = TestEnv::new(T0, 1);
    let mut out: Vec<(String, Vec<u8>)> = jarm_style_probes()
        .into_iter()
        .map(|s| {
            (
                format!("jarm-{}", s.name),
                build_client_hello(&s, "localhost", &env),
            )
        })
        .collect();
    let hello = tls12(&[0xc02b, 0xc02f, 0x002f]);
    let good = hello.record();
    let after = |extra: Vec<u8>| [good.as_slice(), &extra].concat();
    let before = |extra: Vec<u8>| [extra.as_slice(), &good].concat();
    let mut sslv2 = vec![0x80, 0x2e, 1, 3, 1, 0, 0x15, 0, 0, 0, 0x10];
    for suite in [
        [0u8, 0, 0x2f],
        [0, 0, 0x35],
        [0, 0xc0, 0x2f],
        [0, 0xc0, 0x30],
        [0, 0, 0x9c],
        [0, 0, 0x0a],
        [1, 0, 0x80],
    ] {
        sslv2.extend_from_slice(&suite);
    }
    sslv2.extend_from_slice(&[7u8; 16]);
    let mut ssl2only = sslv2.clone();
    ssl2only[3] = 0;
    ssl2only[4] = 2;
    let no_shares: &[(u16, &[u8])] = &[];
    let mut finished = vec![20, 0, 0, 12];
    finished.extend_from_slice(&[0u8; 12]);
    let mut no_null = hello.encode();
    // session_id is empty: header 4, version 2, random 32, id 1, suites 2 + 6, then
    // the compression list's one method.
    no_null[4 + 2 + 32 + 1 + 8 + 1] = 1;
    let mut sigs = tls13(no_shares);
    sigs = sigs.set((ext::SIGNATURE_ALGORITHMS, vec16(&u16s(&[0x2a2a]))));
    let key = share_key(29);
    let groups = tls13(no_shares).set(supported_groups(&[0x2a2a]));
    out.extend(
        [
            ("http", b"GET / HTTP/1.0\r\n\r\n".to_vec()),
            ("http11", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()),
            ("ssh", b"SSH-2.0-x\r\n".to_vec()),
            ("short", b"GET ".to_vec()),
            ("empty", Vec::new()),
            ("sslv2", sslv2),
            ("sslv2-only", ssl2only),
            (
                "malformed",
                record(content::HANDSHAKE, 0x0301, &[1, 0, 0, 4, 3, 3, 0, 0]),
            ),
            ("no-cipher", tls12(&[0xfefe]).record()),
            ("no-group", groups.record()),
            (
                "no-signature",
                sigs.set(key_share(&[(29, &key.public)])).record(),
            ),
            ("no-null", record(content::HANDSHAKE, 0x0301, &no_null)),
            (
                "first-finished",
                record(content::HANDSHAKE, 0x0301, &finished),
            ),
            (
                "overflow",
                record(content::HANDSHAKE, 0x0301, &vec![0u8; 18_688]),
            ),
            ("type99", record(99, 0x0301, &[0u8; 8])),
            ("type99-after-hello", after(record(99, 0x0301, &[0u8; 8]))),
            (
                "missing-extension",
                tls13(&[(29, &key.public)])
                    .without(ext::SIGNATURE_ALGORITHMS)
                    .record(),
            ),
            ("bare", bare(false)),
            ("empty-block", bare(true)),
            (
                "warning-first",
                before(record(content::ALERT, 0x0301, &[1, 90])),
            ),
            (
                "heartbeat-first",
                before(record(content::HEARTBEAT, 0x0301, &[1, 0, 0])),
            ),
            (
                "ccs-first",
                before(record(content::CHANGE_CIPHER_SPEC, 0x0301, &[1])),
            ),
            (
                "empty-handshake-first",
                before(record(content::HANDSHAKE, 0x0301, &[])),
            ),
            (
                "empty-data-first",
                before(record(content::APPLICATION_DATA, 0x0301, &[])),
            ),
            (
                "close-notify-first",
                record(content::ALERT, 0x0301, &[1, 0]),
            ),
            (
                "hello-heartbeat",
                after(record(content::HEARTBEAT, 0x0303, &[1, 0, 0])),
            ),
            (
                "hello-empty-handshake",
                after(record(content::HANDSHAKE, 0x0303, &[])),
            ),
            (
                "hello-user-canceled",
                after(record(content::ALERT, 0x0303, &[1, 90])),
            ),
            (
                "hello-ccs",
                after(record(content::CHANGE_CIPHER_SPEC, 0x0303, &[1])),
            ),
            (
                "hello-ccs-2",
                after(record(content::CHANGE_CIPHER_SPEC, 0x0303, &[2])),
            ),
        ]
        .map(|(n, b)| (n.to_owned(), b)),
    );
    out
}

const SCRIPTS: &[&str] = &[
    "12-gcm",
    "12-chacha",
    "12-cbc-sha2",
    "12-cbc",
    "11-cbc",
    "10-cbc",
    "12-dhe",
    "12-rsa",
    "12-3des",
    "12-ticket",
    "12-id",
    "12-reneg",
    "12-heartbeat-before-ccs",
    "12-heartbeat-before-finished",
    "12-empty-handshake",
    "12-user-canceled",
    "12-ccs-twice",
    "12-ccs-2",
    "12-finished-short",
    "12-finished-long",
    "12-plain-after-ccs",
    "13",
    "13-p256",
    "13-retry",
    "13-resume",
    "13-heartbeat",
    "13-ccs",
    "13-ccs-twice",
    "13-ccs-2",
    "13-finished-short",
    "13-finished-long",
    "13-plain-after-keys",
    "13-empty-handshake",
    "13-user-canceled",
];

async fn script(server: &Server, name: &str) {
    let version = match &name[..2] {
        "10" => 0x0301,
        "11" => 0x0302,
        _ => 0x0303,
    };
    if name.starts_with("13") {
        script13(server, name).await;
        return;
    }
    let suites: &[u16] = match name {
        "12-chacha" => &[0xcca9, 0xcca8],
        "12-cbc-sha2" => &[0xc023, 0xc027, 0xc024, 0xc028],
        "12-cbc" | "11-cbc" | "10-cbc" => &[0xc009, 0xc013, 0x002f],
        "12-dhe" => &[0x009e, 0x0033],
        "12-rsa" => &[0x009c, 0x002f],
        "12-3des" => &[0x000a, 0xc008],
        _ => &[0xc02b, 0xc02f, 0xc009, 0x002f],
    };
    let mut hello = tls12(suites);
    hello.legacy_version = version;
    let (mut peer, task) = server.connect();
    let beat = record(content::HEARTBEAT, 0x0303, &[1, 0, 0]);
    let faults = &mut peer.faults12;
    match name {
        "12-heartbeat-before-ccs" => faults.before_ccs = vec![beat],
        "12-heartbeat-before-finished" => {
            faults.sealed_before_finished = vec![(content::HEARTBEAT, vec![1, 0, 0])];
        }
        "12-empty-handshake" => {
            faults.sealed_before_finished = vec![(content::HANDSHAKE, Vec::new())];
        }
        "12-user-canceled" => faults.before_ccs = vec![record(content::ALERT, 0x0303, &[1, 90])],
        "12-ccs-twice" => faults.ccs_twice = true,
        "12-ccs-2" => faults.ccs_body = Some(vec![2]),
        "12-finished-short" => faults.finished_len_delta = -1,
        "12-finished-long" => faults.finished_len_delta = 1,
        "12-plain-after-ccs" => {
            faults.plain_after_ccs = vec![record(content::HANDSHAKE, 0x0303, &[0, 0, 0, 0])];
        }
        _ => {}
    }
    let Ok(done) = peer.handshake12(&hello, None).await else {
        server.end(peer, task).await;
        return;
    };
    let _ = peer.echo(b"ping").await;
    match name {
        "12-ticket" | "12-id" => {
            server.end(peer, task).await;
            let mut again = hello.clone();
            if name == "12-ticket" {
                again.session_id = vec![7; 32];
                let ticket = done.session.ticket.clone().unwrap_or_default();
                again = again.set((ext::SESSION_TICKET, ticket));
            } else {
                again.session_id = done.session.session_id.clone();
                again = again.without(ext::SESSION_TICKET);
            }
            let (mut peer, task) = server.connect();
            if peer.handshake12(&again, Some(&done.session)).await.is_ok() {
                let _ = peer.echo(b"pong").await;
            }
            server.end(peer, task).await;
        }
        "12-reneg" => {
            let mut again = hello.clone();
            again.random = [8; 32];
            let again = again.set((ext::RENEGOTIATION_INFO, vec8(&done.client_verify)));
            if peer.handshake12(&again, None).await.is_ok() {
                let _ = peer.echo(b"again").await;
            }
            server.end(peer, task).await;
        }
        _ => {
            let _ = peer.send(content::ALERT, &[1, 0]).await;
            server.end(peer, task).await;
        }
    }
}

async fn script13(server: &Server, name: &str) {
    let group = if name == "13-p256" { 23 } else { 29 };
    let key = share_key(group);
    let shares: &[(u16, &[u8])] = &[(group, &key.public)];
    let hello = if name == "13-retry" {
        tls13(&[])
    } else {
        tls13(shares)
    };
    let (mut peer, task) = server.connect();
    let ccs = |v: u8| record(content::CHANGE_CIPHER_SPEC, 0x0303, &[v]);
    let faults = &mut peer.faults;
    match name {
        "13-heartbeat" => {
            faults.sealed_before_finished = vec![(content::HEARTBEAT, vec![1, 0, 0])];
        }
        "13-ccs" => faults.raw_before_finished = vec![ccs(1)],
        "13-ccs-twice" => faults.raw_before_finished = vec![ccs(1), ccs(1)],
        "13-ccs-2" => faults.raw_before_finished = vec![ccs(2)],
        "13-finished-short" => faults.finished_len_delta = -1,
        "13-finished-long" => faults.finished_len_delta = 1,
        "13-plain-after-keys" => {
            faults.raw_before_finished = vec![record(content::HANDSHAKE, 0x0303, &[0, 0, 0, 0])];
        }
        "13-empty-handshake" => {
            faults.sealed_before_finished = vec![(content::HANDSHAKE, Vec::new())];
        }
        "13-user-canceled" => faults.sealed_before_finished = vec![(content::ALERT, vec![1, 90])],
        _ => {}
    }
    let offer = Offer13 {
        hello,
        retry: Some(tls13(shares)),
        key: &key,
        psk: None,
        early_records: Vec::new(),
    };
    let Ok(done) = peer.handshake13(&offer).await else {
        server.end(peer, task).await;
        return;
    };
    let _ = peer.echo(b"ping").await;
    let tickets = if done.resumption.is_empty() {
        Vec::new()
    } else {
        peer.take_tickets(&done)
    };
    let _ = peer.send(content::ALERT, &[1, 0]).await;
    server.end(peer, task).await;
    if name == "13-resume"
        && let Some(ticket) = tickets.first()
    {
        let offer = Offer13 {
            psk: Some(PskOffer::from_ticket(ticket, 0)),
            ..offer
        };
        let (mut peer, task) = server.connect();
        if peer.handshake13(&offer).await.is_ok() {
            let _ = peer.echo(b"pong").await;
        }
        server.end(peer, task).await;
    }
}

/// `persona/script length sha256` for every script.
async fn lines(name: &str, persona: &TlsPersona) -> Vec<String> {
    let mut out = Vec::new();
    for (script_name, bytes) in raw_scripts() {
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        let _ = peer.raw(&bytes).await;
        server.end(peer, task).await;
        out.push(format!("{name}/{script_name} {}", server.line()));
    }
    for script_name in SCRIPTS {
        let server = Server::new(persona);
        let done =
            tokio::time::timeout(Duration::from_secs(60), script(&server, script_name)).await;
        assert!(done.is_ok(), "{name}/{script_name} hangs");
        out.push(format!("{name}/{script_name} {}", server.line()));
    }
    out
}

fn yaml_files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            yaml_files(&path, found);
        } else if path.extension().is_some_and(|e| e == "yaml") {
            found.push(path);
        }
    }
    found.sort();
}

#[tokio::test(start_paused = true)]
async fn the_server_bytes_are_those_of_the_golden_file() {
    if let Ok(dir) = std::env::var("RSH_TLS_GOLDEN_PERSONAS") {
        let mut files = Vec::new();
        yaml_files(std::path::Path::new(&dir), &mut files);
        let mut out = String::new();
        for file in files {
            let text = std::fs::read_to_string(&file).expect("read persona");
            let Ok(persona) = serde_yaml_ng::from_str::<TlsPersona>(&text) else {
                continue;
            };
            for line in lines(&persona.name.clone(), &persona).await {
                out.push_str(&line);
                out.push('\n');
            }
        }
        let target = std::env::var("RSH_TLS_GOLDEN_OUT").expect("RSH_TLS_GOLDEN_OUT");
        std::fs::write(target, out).expect("write");
    }
    let mut got = Vec::new();
    for (name, persona) in personas() {
        got.extend(lines(&name, &persona).await);
    }
    if std::env::var_os("RSH_TLS_GOLDEN_WRITE").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/server-bytes.txt");
        std::fs::write(path, got.join("\n") + "\n").expect("write golden");
        return;
    }
    let want: BTreeMap<&str, &str> = GOLDEN.lines().filter_map(|l| l.split_once(' ')).collect();
    let differ: Vec<String> = got
        .iter()
        .filter(|l| {
            l.split_once(' ')
                .is_none_or(|(k, v)| want.get(k) != Some(&v))
        })
        .cloned()
        .collect();
    assert!(
        differ.is_empty(),
        "server bytes changed in {} of {} scripts:\n{}",
        differ.len(),
        got.len(),
        differ.join("\n")
    );
    assert_eq!(got.len(), want.len(), "scripts and golden lines");
}
