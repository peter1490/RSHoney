//! The SASL security layer after a GSS-SPNEGO bind: what the client seals or signs is read,
//! recorded and answered like any other request. The exchange is the real NTLM one of
//! `rsh-proto-ntlm`; the client side uses its test client and its message protection.
//! `impacket_sealed_and_signed_sessions` checks the same against impacket in a container.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
    MessageProtection, SecurityContext, TestEnv,
};
use rsh_proto_ldap::msg::{BindAuth, BindRequest, decode_message, encode_minimal};
use rsh_proto_ldap::{
    AnomalyKind, BasicHandler, LdapEvent, LdapHandler, LdapMessage, Octets, ProtocolOp,
    serve_connection,
};
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use rsh_proto_ntlm::spnego::{
    encode_mech_type_list, encode_neg_token_init, encode_neg_token_resp, oids, parse_token,
};
use rsh_proto_ntlm::{
    NegTokenResp, NegotiateFlags, NegotiationToken, NtlmFactory, NtlmPersona, Oid, Protection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const NTLM_PERSONA: &str =
    include_str!("../../rsh-proto-ntlm/tests/fixtures/illustrative-domain-member.yaml");
/// NEGOTIATE flags of a client that asks for neither signing nor sealing, and the two bits.
const PLAIN_FLAGS: u32 = 0xe208_8287;
const SIGN: u32 = 0x10;
const SEAL: u32 = 0x20;

/// The honey accounts of the illustrative directory, as the NTLM exchange asks for them.
struct Honey(Passwords);

impl AuthPolicy for Honey {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let principal = credential.username.clone().unwrap_or_default();
        Box::pin(async move { AuthDecision::Accept { principal } })
    }

    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        self.0.known_password(service, user, domain)
    }
}

fn handler(s: &Setup) -> Arc<dyn LdapHandler> {
    let persona: NtlmPersona = serde_yaml_ng::from_str(NTLM_PERSONA).expect("persona");
    let env: Arc<TestEnv> = env();
    let factory = NtlmFactory::new(Arc::new(persona), Arc::new(Honey(Passwords::new())), env)
        .expect("factory");
    let mut h = BasicHandler::new(Arc::clone(&s.directory), Arc::new(Passwords::new()))
        .with_sink(s.recorder.sink())
        .with_token_exchange(Arc::new(factory));
    if let Some(o) = &s.overlay {
        h = h.with_overlay(Arc::clone(o));
    }
    Arc::new(h)
}

/// A client that protects what it writes once it has bound.
struct Wire {
    io: DuplexStream,
    layer: Option<Protection>,
    next_id: i64,
    /// Octets read and not yet consumed.
    read: Vec<u8>,
    /// Unwrapped octets not yet decoded.
    plain: Vec<u8>,
    /// Whether the last message read came inside a buffer.
    wrapped: bool,
}

fn start(s: &Setup) -> Wire {
    let (a, b) = tokio::io::duplex(1 << 18);
    let (p, h) = (Arc::clone(&s.persona), handler(s));
    let env: Arc<dyn Env> = s.env.clone();
    let conn = s.conn.clone();
    tokio::spawn(async move { serve_connection(b, conn, p, h, env).await });
    Wire {
        io: a,
        layer: None,
        next_id: 1,
        read: Vec::new(),
        plain: Vec::new(),
        wrapped: false,
    }
}

impl Wire {
    fn message(&mut self, op: ProtocolOp) -> Vec<u8> {
        let id = self.next_id;
        self.next_id += 1;
        encode_minimal(&LdapMessage::new(id, op))
    }

    /// `messages` as one buffer of the current layer.
    fn buffer(&mut self, messages: &[u8]) -> Vec<u8> {
        let Some(layer) = self.layer.as_mut() else {
            return messages.to_vec();
        };
        let token = layer.wrap(messages).expect("wrap");
        let mut out = u32::try_from(token.len()).unwrap().to_be_bytes().to_vec();
        out.extend(token);
        out
    }

    async fn write(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("write");
    }

    async fn send(&mut self, op: ProtocolOp) {
        let message = self.message(op);
        let buffer = self.buffer(&message);
        self.write(&buffer).await;
    }

    async fn more(&mut self) -> bool {
        let mut tmp = [0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(10), self.io.read(&mut tmp))
            .await
            .expect("timely")
            .unwrap_or(0);
        self.read.extend_from_slice(&tmp[..n]);
        n > 0
    }

    /// The next message, unwrapped when it came in a buffer; `None` when the server closed.
    async fn recv(&mut self) -> Option<ProtocolOp> {
        loop {
            let ctx = lenient();
            if let Ok(Some(n)) = rsh_proto_ldap::ber::frame_len(&self.plain, &ctx) {
                let frame: Vec<u8> = self.plain.drain(..n).collect();
                let d = decode_message(&frame, Default::default(), ctx.tolerance).expect("valid");
                return Some(d.message.op);
            }
            match self.read.first() {
                Some(0x30) => {
                    if let Ok(Some(n)) = rsh_proto_ldap::ber::frame_len(&self.read, &ctx) {
                        let frame: Vec<u8> = self.read.drain(..n).collect();
                        self.wrapped = false;
                        self.plain = frame;
                        continue;
                    }
                }
                Some(_) if self.read.len() >= 4 => {
                    let n = u32::from_be_bytes(self.read[..4].try_into().unwrap()) as usize;
                    if self.read.len() >= 4 + n {
                        let token: Vec<u8> = self.read.drain(..4 + n).skip(4).collect();
                        let layer = self.layer.as_mut().expect("a layer");
                        self.plain.extend(layer.unwrap(&token).expect("our layer"));
                        self.wrapped = true;
                        continue;
                    }
                }
                _ => {}
            }
            if !self.more().await {
                return None;
            }
        }
    }

    /// Entry names and the result code of a search.
    async fn results(&mut self) -> (Vec<String>, i64) {
        let mut names = Vec::new();
        loop {
            match self.recv().await.expect("an answer") {
                ProtocolOp::SearchResultEntry(e) => {
                    names.push(String::from_utf8_lossy(&e.dn).into_owned());
                }
                ProtocolOp::SearchResultDone(r) => return (names, r.code),
                ProtocolOp::SearchResultReference(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    /// Binds by GSS-SPNEGO; the layer it negotiated replaces the current one once the
    /// server has answered. Returns the result code.
    async fn bind(&mut self, user: &str, password: &str, flags: u32) -> i64 {
        let ntlm = Oid::from_dotted(oids::NTLMSSP).unwrap();
        let mut c = NtlmClient::new(
            user,
            "CORP",
            password,
            ClientMode::NtlmV2,
            NegotiateFlags(flags),
        );
        c.send_mic = true;
        let init = encode_neg_token_init(std::slice::from_ref(&ntlm), Some(&c.negotiate()), None);
        let (code, challenge) = self.sasl(init).await;
        assert_eq!(code, 14, "bind in progress");
        let NegotiationToken::Resp(r) = parse_token(&challenge, 32, &mut Vec::new()).unwrap()
        else {
            panic!("NegTokenResp expected");
        };
        let auth = c.authenticate(&r.response_token.unwrap()).unwrap();
        let mic = c
            .session_security()
            .unwrap()
            .sign(&encode_mech_type_list(&[ntlm]));
        let second = encode_neg_token_resp(&NegTokenResp {
            response_token: Some(auth),
            mech_list_mic: Some(mic.to_vec()),
            ..NegTokenResp::default()
        });
        let (code, _) = self.sasl(second).await;
        if code == 0 {
            let session = c.session_security().unwrap().after(1, 1);
            if let Some(p) = Protection::negotiated(session) {
                self.layer = Some(p);
            }
        }
        code
    }

    async fn sasl(&mut self, token: Vec<u8>) -> (i64, Vec<u8>) {
        self.send(ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::default(),
            auth: BindAuth::Sasl {
                mechanism: Octets::from("GSS-SPNEGO"),
                credentials: Some(Octets(token)),
            },
        }))
        .await;
        match self.recv().await.expect("a bind response") {
            ProtocolOp::BindResponse {
                result,
                server_sasl_creds,
            } => (
                result.code,
                server_sasl_creds.map(|c| c.0).unwrap_or_default(),
            ),
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn find_alice() -> ProtocolOp {
    search(BASE, 2, "(uid=alice)", &["cn"])
}

fn anomalies(s: &Setup) -> Vec<(AnomalyKind, Vec<u8>)> {
    s.recorder
        .events()
        .into_iter()
        .filter_map(|e| match e {
            LdapEvent::Anomaly { kind, raw, .. } => Some((kind, raw.0)),
            _ => None,
        })
        .collect()
}

fn filters(s: &Setup) -> Vec<String> {
    s.recorder
        .searches()
        .into_iter()
        .map(|e| e.filter)
        .collect()
}

#[tokio::test]
async fn sealed_and_signed_requests_are_served_and_recorded() {
    for flags in [PLAIN_FLAGS | SIGN | SEAL, PLAIN_FLAGS | SIGN, PLAIN_FLAGS] {
        let s = Setup::new("alpha");
        let mut w = start(&s);
        assert_eq!(w.bind("alice", "Alice-Pass-1", flags).await, 0);
        assert_eq!(w.layer.is_some(), flags != PLAIN_FLAGS);
        w.send(find_alice()).await;
        let (names, code) = w.results().await;
        assert_eq!((names.as_slice(), code), (&[ALICE.to_owned()][..], 0));
        assert_eq!(w.wrapped, flags != PLAIN_FLAGS, "answered as it was asked");

        // Two messages in one buffer, then one message over two buffers.
        let mut two = w.message(find_alice());
        two.extend(w.message(search(BASE, 2, "(uid=bob)", &["cn"])));
        let buffer = w.buffer(&two);
        w.write(&buffer).await;
        assert_eq!(w.results().await.0.len(), 1);
        assert_eq!(w.results().await.0.len(), 1);
        let split = w.message(search(BASE, 2, "(uid=carol)", &["cn"]));
        let (head, tail) = split.split_at(split.len() / 2);
        let mut bytes = w.buffer(head);
        bytes.extend(w.buffer(tail));
        // The buffers themselves arrive in pieces.
        for piece in bytes.chunks(7) {
            w.write(piece).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(w.results().await.0.len(), 1);
        assert_eq!(
            filters(&s),
            ["(uid=alice)", "(uid=alice)", "(uid=bob)", "(uid=carol)"]
        );
        assert!(anomalies(&s).is_empty(), "{:?}", anomalies(&s));
    }
}

#[tokio::test]
async fn a_layer_survives_a_rebind_and_a_failed_bind() {
    let s = Setup::new("alpha");
    let mut w = start(&s);
    let flags = PLAIN_FLAGS | SIGN | SEAL;
    assert_eq!(w.bind("alice", "Alice-Pass-1", flags).await, 0);
    w.send(find_alice()).await;
    w.results().await;
    // A failed bind is answered inside the layer, which stays.
    w.send(simple_bind(ALICE, "wrong")).await;
    let Some(ProtocolOp::BindResponse { result, .. }) = w.recv().await else {
        panic!("bind response");
    };
    assert_eq!((result.code, w.wrapped), (49, true));
    // The persona refuses an anonymous search, and says so inside the layer.
    w.send(find_alice()).await;
    assert_eq!((w.results().await.1, w.wrapped), (1, true));
    // A second exchange runs inside the old layer; the new one starts after its success.
    assert_eq!(w.bind("judy", "Judy-Pass-1", flags).await, 0);
    w.send(find_alice()).await;
    assert_eq!(w.results().await.0.len(), 1);
    assert!(w.wrapped);
    assert!(anomalies(&s).is_empty(), "{:?}", anomalies(&s));
}

#[tokio::test]
async fn plain_requests_before_the_first_buffer_are_served_plain() {
    let s = Setup::new("alpha");
    let mut w = start(&s);
    assert_eq!(w.bind("alice", "Alice-Pass-1", PLAIN_FLAGS | SIGN).await, 0);
    let layer = w.layer.take();
    w.send(find_alice()).await;
    assert_eq!(w.results().await.1, 0);
    assert!(!w.wrapped);
    w.layer = layer;
    w.send(find_alice()).await;
    assert_eq!(w.results().await.1, 0);
    assert!(w.wrapped);
}

/// Behind a layer too, what was sent is recorded when a request ends the connection, and
/// when it ends inside one.
#[tokio::test]
async fn passwords_behind_the_end_of_a_layered_connection_are_recorded() {
    for cut in [false, true] {
        let s = Setup::new("alpha");
        let mut w = start(&s);
        assert_eq!(
            w.bind("alice", "Alice-Pass-1", PLAIN_FLAGS | SIGN | SEAL)
                .await,
            0
        );
        let mut both = w.message(ProtocolOp::UnbindRequest);
        both.extend(w.message(simple_bind(ALICE, "Zq9xK4wVu7Rn2TbE")));
        let mut last = w.message(simple_bind(ALICE, "Mh3pY8dLs5Cj1Gf6"));
        // Cut short: the last byte of the password is never sent.
        if cut {
            last.pop();
        }
        // Two requests in one buffer, one in the next.
        let mut bytes = w.buffer(&both);
        bytes.extend(w.buffer(&last));
        w.write(&bytes).await;
        while w.more().await {}

        let events = s.recorder.events();
        for secret in ["Zq9xK4wVu7Rn2TbE", "Mh3pY8dLs5Cj1Gf"] {
            let holding = events
                .iter()
                .filter_map(|e| match e {
                    LdapEvent::Bind(b) => b.credential.as_ref(),
                    LdapEvent::PasswordWrite { credential, .. } => Some(credential),
                    _ => None,
                })
                .filter(|c| {
                    let bytes: &[u8] = match &c.secret {
                        CapturedSecret::Plaintext { password } => password.as_bytes(),
                        CapturedSecret::PlaintextBytes { password } => password,
                        _ => &[],
                    };
                    bytes.windows(secret.len()).any(|w| w == secret.as_bytes())
                })
                .count();
            assert_eq!(holding, 1, "cut {cut}: {secret} in {events:?}");
        }
        for (_, raw) in anomalies(&s) {
            for start in [b"Zq9xK4wV", b"Mh3pY8dL"] {
                assert!(!raw.windows(8).any(|w| w == start), "cut {cut}");
            }
        }
    }
}

#[tokio::test]
async fn a_token_that_does_not_verify_ends_the_connection() {
    for damage in [
        // One bit of the sealed message.
        |b: &mut Vec<u8>| *b.last_mut().unwrap() ^= 1,
        // A length beyond any message.
        |b: &mut Vec<u8>| b[..4].copy_from_slice(&0x7fff_ffff_u32.to_be_bytes()),
        |b: &mut Vec<u8>| b[..4].copy_from_slice(&0_u32.to_be_bytes()),
    ] {
        let s = Setup::new("alpha");
        let mut w = start(&s);
        assert_eq!(
            w.bind("alice", "Alice-Pass-1", PLAIN_FLAGS | SIGN | SEAL)
                .await,
            0
        );
        let message = w.message(find_alice());
        let mut buffer = w.buffer(&message);
        damage(&mut buffer);
        w.write(&buffer).await;
        // The persona closes; no search is run.
        while w.more().await {}
        assert!(filters(&s).is_empty());
        let seen = anomalies(&s);
        assert!(
            matches!(seen.as_slice(), [(AnomalyKind::SaslWrappedTraffic, raw)] if *raw == buffer),
            "{seen:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, failure_persistence: None, ..ProptestConfig::default() })]

    /// Anything after the bind, framed or not: no panic, and the connection ends or answers.
    #[test]
    fn hostile_buffers_do_no_harm(
        tail in proptest::collection::vec(any::<u8>(), 0..400),
        sealed in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..80), 0..4),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let s = Setup::new("alpha");
            let mut w = start(&s);
            assert_eq!(w.bind("alice", "Alice-Pass-1", PLAIN_FLAGS | SIGN | SEAL).await, 0);
            // Properly sealed rubbish first, then raw rubbish.
            let mut bytes = Vec::new();
            for plain in &sealed {
                bytes.extend(w.buffer(plain));
            }
            bytes.extend(&tail);
            let _ = w.io.write_all(&bytes).await;
            let _ = w.io.shutdown().await;
            let mut sink = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), w.io.read_to_end(&mut sink))
                .await
                .expect("the server ends")
                .ok();
        });
    }
}

// ---------------------------------------------------------------------------------------------
// impacket
// ---------------------------------------------------------------------------------------------

const IMAGE: &str = "rsh-proto-ldap-impacket:1";

/// Binds by GSS-SPNEGO with impacket's defaults (signed and sealed) and searches. impacket
/// sends a search again when an answer reaches it in pieces, so the exact count of searches
/// seen is the proof that each was answered whole.
const CLIENT: &str = r#"
import socket, sys
port = int(sys.argv[1])
real = socket.getaddrinfo
socket.getaddrinfo = lambda h, p, *a, **k: real(h, port if p == 389 else p, *a, **k)
from impacket.ldap import ldap, ldapasn1
c = ldap.LDAPConnection(sys.argv[2], "dc=corp,dc=example")
c.login("alice", "Alice-Pass-1", "CORP")
print("bound")
for f in ("(uid=bob)", "(&(objectClass=*)(uid=carol))", "(|(uid=bob)(uid=carol))"):
    found = [str(e['objectName']) for e in c.search(searchFilter=f, attributes=['cn'])
             if isinstance(e, ldapasn1.SearchResultEntry)]
    print("found", found)
c.close()
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn impacket_sealed_and_signed_sessions() {
    let present = tokio::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !present {
        eprintln!("SKIP: Docker or the image {IMAGE} is not available");
        return;
    }
    let s = Setup::new("alpha");
    let h = handler(&s);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind port 0");
    let port = listener.local_addr().expect("addr").port().to_string();
    let (persona, env) = (Arc::clone(&s.persona), s.env.clone());
    let server = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let conn = ConnInfo {
                peer,
                ..ConnInfo::for_test()
            };
            let (p, h) = (Arc::clone(&persona), Arc::clone(&h));
            let env: Arc<dyn Env> = env.clone();
            tokio::spawn(async move { serve_connection(stream, conn, p, h, env).await });
        }
    });
    let name = format!("rsh-proto-ldap-impacket-sasl-{}", std::process::id());
    let run = tokio::process::Command::new("docker")
        .args(["run", "--rm", "--name", &name])
        .args(DOCKER_NET)
        .args(["--memory", "256m", IMAGE, "-c", CLIENT, &port])
        .arg(format!("ldap://{DOCKER_HOST}"))
        .kill_on_drop(true)
        .output();
    let Ok(out) = tokio::time::timeout(Duration::from_secs(60), run).await else {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &name])
            .status();
        panic!("impacket did not finish");
    };
    server.abort();
    let out = out.expect("docker run");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}");
    let bob = "'uid=bob,ou=people,dc=corp,dc=example'";
    let carol = "'uid=carol,ou=people,dc=corp,dc=example'";
    let want = format!("bound\nfound [{bob}]\nfound [{carol}]\nfound [{bob}, {carol}]\n");
    assert!(text.contains(&want), "{text}");
    assert_eq!(filters(&s).len(), 3, "{:?}", filters(&s));
    assert!(anomalies(&s).is_empty(), "{:?}", anomalies(&s));
}

/// Binds with the vendor choices of the persona (tags 10 and 11, raw NTLM).
async fn vendor_bind(w: &mut Wire, flags: u32) -> i64 {
    let mut c = NtlmClient::new(
        "alice",
        "CORP",
        "Alice-Pass-1",
        ClientMode::NtlmV2,
        NegotiateFlags(flags),
    );
    c.send_mic = true;
    let choice = |tag: u32, content: Vec<u8>| {
        ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::from("NTLM"),
            auth: BindAuth::Other {
                tag,
                constructed: false,
                content: Octets(content),
                raw: Octets::default(),
            },
        })
    };
    w.send(choice(10, c.negotiate())).await;
    let Some(ProtocolOp::BindResponse { result, .. }) = w.recv().await else {
        panic!("challenge expected");
    };
    let auth = c.authenticate(&result.matched_dn).unwrap();
    w.send(choice(11, auth)).await;
    let Some(ProtocolOp::BindResponse { result, .. }) = w.recv().await else {
        panic!("bind response expected");
    };
    w.layer = Protection::negotiated(c.session_security().unwrap());
    result.code
}

#[tokio::test]
async fn a_vendor_bind_negotiates_a_layer_too() {
    for flags in [PLAIN_FLAGS | SIGN, PLAIN_FLAGS | SIGN | SEAL] {
        let s = Setup::new("alpha");
        let mut w = start(&s);
        assert_eq!(vendor_bind(&mut w, flags).await, 0);
        w.send(find_alice()).await;
        assert_eq!(w.results().await, (vec![ALICE.to_owned()], 0));
        assert!(w.wrapped);
        assert!(anomalies(&s).is_empty());
        let layer = s.recorder.binds().last().and_then(|b| b.layer);
        let sealed = flags & SEAL != 0;
        assert_eq!(
            layer,
            Some(if sealed {
                MessageProtection::Seal
            } else {
                MessageProtection::Sign
            })
        );
    }
}

/// StartTLS is refused under a security layer, not after every SASL bind.
#[tokio::test]
async fn start_tls_is_refused_under_a_layer_only() {
    for (flags, refused) in [(PLAIN_FLAGS, false), (PLAIN_FLAGS | SIGN | SEAL, true)] {
        let s = Setup::new("alpha");
        assert!(s.persona.start_tls.allowed_after_bind);
        let mut w = start(&s);
        assert_eq!(w.bind("alice", "Alice-Pass-1", flags).await, 0);
        w.send(ProtocolOp::ExtendedRequest {
            name: Octets::from(STARTTLS_OID),
            value: None,
        })
        .await;
        let Some(ProtocolOp::ExtendedResponse { result, .. }) = w.recv().await else {
            panic!("extended response expected");
        };
        // This handler has no certificate: 52 is the answer of a server that would.
        assert_eq!(result.code, if refused { 53 } else { 52 });
    }
}

/// `response_buffer_bytes` bounds what is held back: a buffer carries at most that much and
/// the message that passes it.
#[tokio::test]
async fn an_answer_is_gathered_up_to_the_configured_size() {
    let longest = 700;
    for room in [0usize, 400, 2000] {
        let mut s = Setup::new("alpha");
        let mut p = (*s.persona).clone();
        p.sasl.response_buffer_bytes = room;
        s.persona = Arc::new(p);
        let mut w = start(&s);
        let sealed = PLAIN_FLAGS | SIGN | SEAL;
        assert_eq!(w.bind("alice", "Alice-Pass-1", sealed).await, 0);
        w.send(search(BASE, 2, "(objectClass=*)", &["*", "+"]))
            .await;
        let mut sizes = Vec::new();
        // The message that ends the search has the application tag 5.
        let mut done = false;
        while !done {
            while w.read.len() < 4
                || w.read.len() < 4 + u32::from_be_bytes(w.read[..4].try_into().unwrap()) as usize
            {
                assert!(w.more().await);
            }
            let n = u32::from_be_bytes(w.read[..4].try_into().unwrap()) as usize;
            let token: Vec<u8> = w.read.drain(..4 + n).skip(4).collect();
            let plain = w.layer.as_mut().unwrap().unwrap(&token).expect("our layer");
            sizes.push(plain.len());
            w.plain.extend(plain);
            while let Ok(Some(n)) = rsh_proto_ldap::ber::frame_len(&w.plain, &lenient()) {
                let frame: Vec<u8> = w.plain.drain(..n).collect();
                let d = decode_message(&frame, Default::default(), lenient().tolerance).unwrap();
                done |= matches!(d.message.op, ProtocolOp::SearchResultDone(_));
            }
        }
        assert!(sizes.len() > 2, "{sizes:?}");
        assert!(
            sizes.iter().all(|n| *n < room + longest),
            "{room} {sizes:?}"
        );
    }
}

/// After the client's first buffer a plain message is not one any more.
#[tokio::test]
async fn a_plain_message_after_the_first_buffer_ends_the_connection() {
    let s = Setup::new("alpha");
    let mut w = start(&s);
    let sealed = PLAIN_FLAGS | SIGN | SEAL;
    assert_eq!(w.bind("alice", "Alice-Pass-1", sealed).await, 0);
    w.send(find_alice()).await;
    assert_eq!(w.results().await.1, 0);
    let plain = w.message(find_alice());
    w.write(&plain).await;
    while w.more().await {}
    assert_eq!(filters(&s).len(), 1);
    let seen = anomalies(&s);
    assert!(
        matches!(seen.as_slice(), [(AnomalyKind::SaslWrappedTraffic, raw)] if *raw == plain),
        "{seen:?}"
    );
}

/// What a persistent search reports is not held back for an answer that never ends.
#[tokio::test]
async fn notifications_are_not_held_back() {
    use rsh_proto_ldap::msg::{Change, Control, ModifyRequest, PartialAttribute};
    const PSEARCH: &str = "2.16.840.1.113730.3.4.3";
    let mut s = Setup::new("alpha");
    let mut p = (*s.persona).clone();
    p.controls.retain(|c| c.oid != PSEARCH);
    p.controls.push(rsh_proto_ldap::persona::ControlSpec::new(
        PSEARCH,
        rsh_proto_ldap::persona::ControlKind::PersistentSearch {
            ecn_oid: None,
            max_per_connection: 1,
        },
    ));
    s.persona = Arc::new(p);
    let mut w = start(&s);
    let sealed = PLAIN_FLAGS | SIGN | SEAL;
    assert_eq!(w.bind("alice", "Alice-Pass-1", sealed).await, 0);
    // changeTypes 15, changesOnly, no entry change notification.
    let value = tlv(0x30, &cat(&[&[2, 1, 15], &[1, 1, 0xff], &[1, 1, 0]]));
    let mut m = LdapMessage::new(77, search(BASE, 2, "(uid=bob)", &["description"]));
    m.controls = Some(vec![Control {
        oid: Octets::from(PSEARCH),
        criticality: Some(true),
        value: Some(Octets(value)),
    }]);
    let buffer = w.buffer(&encode_minimal(&m));
    w.write(&buffer).await;
    w.send(ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from("uid=bob,ou=people,dc=corp,dc=example"),
        changes: vec![Change {
            operation: 2,
            modification: PartialAttribute {
                name: Octets::from("description"),
                values: vec![Octets::from("seen")],
            },
        }],
    }))
    .await;
    let mut answers = Vec::new();
    for _ in 0..2 {
        answers.push(match w.recv().await.expect("an answer") {
            ProtocolOp::ModifyResponse(r) => format!("modified {}", r.code),
            ProtocolOp::SearchResultEntry(e) => String::from_utf8_lossy(&e.dn).into_owned(),
            other => panic!("unexpected {other:?}"),
        });
    }
    answers.sort();
    assert_eq!(
        answers,
        ["modified 0", "uid=bob,ou=people,dc=corp,dc=example"]
    );
}

/// A persona may hold the client to the layer from the bind on.
#[tokio::test]
async fn a_strict_persona_takes_no_plain_message_after_the_bind() {
    let mut s = Setup::new("alpha");
    let mut p = (*s.persona).clone();
    assert!(p.sasl.plain_until_first_buffer, "the default");
    p.sasl.plain_until_first_buffer = false;
    s.persona = Arc::new(p);
    let sealed = PLAIN_FLAGS | SIGN | SEAL;
    let mut w = start(&s);
    assert_eq!(w.bind("alice", "Alice-Pass-1", sealed).await, 0);
    let plain = w.message(find_alice());
    w.write(&plain).await;
    while w.more().await {}
    assert!(filters(&s).is_empty());
    assert_eq!(anomalies(&s).len(), 1);
    // Without a layer nothing changes, and with one buffers are served.
    for flags in [PLAIN_FLAGS, sealed] {
        let mut w = start(&s);
        assert_eq!(w.bind("alice", "Alice-Pass-1", flags).await, 0);
        w.send(find_alice()).await;
        assert_eq!(w.results().await, (vec![ALICE.to_owned()], 0));
    }
}
