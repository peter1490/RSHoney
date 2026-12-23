//! The acceptor against independent implementations: Samba's NTLMSSP and SPNEGO client
//! (`ntlm_auth`), impacket's NTLM client with its own channel-binding computation, and
//! Samba's decoder for NTLM messages (`ndrdump`). The tokens travel over the client's
//! standard input and output: the containers have no network.
//!
//! Skips when Docker or the image is missing:
//! `docker build -t rsh-proto-ntlm-ref:1 crates/rsh-proto-ntlm/tests/docker/ref`.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use common::{FixedEnv, HoneyPolicy, negoex, persona};
use rsh_base::{AuthDecision, ConnInfo, Mechanism, TokenExchange, TokenExchangeFactory, TokenStep};
use rsh_proto_ntlm::{
    AnomalyKind, ChallengeHeader, ChannelBindingEnforcement, ChannelBindingSource,
    ChannelBindingStatus, ChannelBindings, ConnectionlessPolicy, Limits, MicStatus, NegoExBody,
    NegotiateFlags, NtlmEvent, NtlmFactory, NtlmObserver, NtlmPersona, Role, Verification,
    VerifyFailure, VersionField, build_challenge, build_connectionless_challenge, parse_negoex,
};

const IMAGE: &str = "rsh-proto-ntlm-ref:1";
const USER: &str = "bob";
const PASSWORD: &str = "Winter2026!";
const NOW: u64 = 1_767_225_600;

/// One container at a time.
static CONTAINER: Mutex<()> = Mutex::new(());

fn image_ready() -> bool {
    let ready = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ready {
        eprintln!("skipped: docker or the image {IMAGE} is missing (see the module docs)");
    }
    ready
}

/// A client program in a container, spoken to line by line.
struct Peer {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    _one_at_a_time: MutexGuard<'static, ()>,
}

impl Peer {
    fn start(name: &str, script: &str) -> Self {
        let guard = CONTAINER.lock().unwrap_or_else(PoisonError::into_inner);
        let mut child = Command::new("docker")
            .args(["run", "-i", "--rm", "--network", "none", "--memory", "256m"])
            .arg("--name")
            .arg(format!("rsh-proto-ntlm-{name}-{}", std::process::id()))
            .arg(IMAGE)
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("docker run");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            _one_at_a_time: guard,
        }
    }

    fn send(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("write to the client");
        self.stdin.flush().expect("flush");
    }

    fn recv(&mut self) -> String {
        self.lines
            .recv_timeout(Duration::from_secs(60))
            .expect("the client answers")
    }

    /// Reads a helper-protocol reply `KEY base64` and returns key and bytes.
    fn reply(&mut self) -> (String, Vec<u8>) {
        let line = self.recv();
        let (key, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        (key.to_owned(), B64.decode(rest).unwrap_or_default())
    }

    fn finish(mut self) {
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct Recorder(Mutex<Vec<NtlmEvent>>);

impl NtlmObserver for Recorder {
    fn on_event(&self, _conn: &ConnInfo, _service: &str, event: &NtlmEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

impl Recorder {
    fn verification(&self) -> Verification {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find_map(|e| match e {
                NtlmEvent::Verification { verification } => Some(*verification),
                _ => None,
            })
            .expect("a verification event")
    }

    fn binding_status(&self) -> ChannelBindingStatus {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find_map(|e| match e {
                NtlmEvent::ChannelBinding { report } => Some(report.status),
                _ => None,
            })
            .expect("a channel-binding event")
    }
}

fn factory(p: NtlmPersona) -> (NtlmFactory, Arc<Recorder>) {
    p.validate().expect("persona valid");
    let recorder = Arc::new(Recorder::default());
    let f = NtlmFactory::new(
        Arc::new(p),
        Arc::new(HoneyPolicy::new(&[(USER, PASSWORD)], true)),
        Arc::new(FixedEnv::new(&[0x42, 0x17, 0x99, 0x08, 0xc3], NOW)),
    )
    .unwrap()
    .with_observer(recorder.clone());
    (f, recorder)
}

fn ntlm_auth(protocol: &str, password: &str, options: &str) -> String {
    format!(
        "exec ntlm_auth --helper-protocol={protocol} --username={USER} --domain=CORP \
         --workstation=KALI --password='{password}' {options}"
    )
}

fn context_persona() -> NtlmPersona {
    let mut p = persona("illustrative-domain-member.yaml");
    p.layout.header = ChallengeHeader::Context;
    p.layout.version_field = VersionField::Omit;
    p
}

#[test]
fn samba_ntlmssp_client_authenticates_and_agrees_on_the_session_key() {
    if !image_ready() {
        return;
    }
    // This helper mode never adds a MIC.
    // The 40-byte header has no target information, which this client requires for
    // NTLMv2: with it turned off the client answers with NTLMv1.
    let v1 = "--option='client ntlmv2 auth=no'";
    for (name, p, options) in [
        ("member", persona("illustrative-domain-member.yaml"), ""),
        (
            "standalone",
            persona("illustrative-standalone-server.yaml"),
            "",
        ),
        ("context", context_persona(), v1),
    ] {
        for (password, good) in [(PASSWORD, true), ("Winter2025!", false)] {
            let (f, events) = factory(p.clone());
            let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
            let mut peer = Peer::start(name, &ntlm_auth("ntlmssp-client-1", password, options));
            peer.send("YR");
            let (key, negotiate) = peer.reply();
            assert_eq!(key, "YR");
            let TokenStep::Continue(challenge) = ex.step(&negotiate) else {
                panic!("{name}: no challenge");
            };
            peer.send(&format!("TT {}", B64.encode(&challenge)));
            let (key, authenticate) = peer.reply();
            assert!(key == "AF" || key == "KK", "{name}: client said {key}");
            let TokenStep::Complete { session_key, .. } = ex.step(&authenticate) else {
                panic!("{name}: not complete");
            };
            if good {
                let mic = MicStatus::NotPresent;
                assert_eq!(
                    events.verification(),
                    Verification::Verified { mic },
                    "{name}"
                );
                peer.send("GK");
                let (key, clients) = peer.reply();
                assert_eq!(key, "GK");
                assert_eq!(session_key.as_deref(), Some(clients.as_slice()), "{name}");
            } else {
                assert_eq!(
                    events.verification(),
                    Verification::Failed {
                        reason: VerifyFailure::WrongPassword
                    }
                );
                assert_eq!(session_key, None);
            }
            peer.finish();
        }
    }
}

/// Samba's GENSEC client over standard input and output, asking for the given features.
struct Gensec(Peer);

impl Gensec {
    fn start(name: &str, mechanism: &str, features: &str) -> Self {
        let script = format!(
            "cat > /tmp/peer.py <<'EOF'\n{}\nEOF\nexec python3 /tmp/peer.py",
            include_str!("docker/ref/gensec_peer.py")
        );
        let mut peer = Peer::start(name, &script);
        peer.send(&format!("{mechanism} {features}"));
        Self(peer)
    }

    /// The reply to one command; `Err` carries what the library said.
    fn ask(&mut self, command: &str) -> Result<String, String> {
        self.0.send(command);
        let line = self.0.recv();
        match line.strip_prefix("ERR ") {
            Some(e) => Err(e.to_owned()),
            None => Ok(line),
        }
    }

    /// Feeds a token; returns whether the client is done and the token it has to send.
    fn update(&mut self, token: &[u8]) -> Result<(bool, Vec<u8>), String> {
        let token = if token.is_empty() {
            "-".to_owned()
        } else {
            B64.encode(token)
        };
        let line = self.ask(&format!("update {token}"))?;
        let (done, out) = line.split_once(' ').expect("done and token");
        Ok((done == "1", B64.decode(out).unwrap_or_default()))
    }

    fn key(&mut self) -> Vec<u8> {
        let line = self.ask("key").expect("session key");
        line.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn sign(&mut self, data: &[u8]) -> Vec<u8> {
        let line = self
            .ask(&format!("sign {}", B64.encode(data)))
            .expect("signature");
        B64.decode(line).expect("base64")
    }

    fn check(&mut self, data: &[u8], signature: &[u8]) -> Result<(), String> {
        self.ask(&format!(
            "check {} {}",
            B64.encode(data),
            B64.encode(signature)
        ))
        .map(|_| ())
    }
}

#[test]
fn samba_gensec_signs_with_the_session_it_negotiated() {
    if !image_ready() {
        return;
    }
    for (name, persona_file) in [
        ("sign-member", "illustrative-domain-member.yaml"),
        ("sign-standalone", "illustrative-standalone-server.yaml"),
    ] {
        let (f, events) = factory(persona(persona_file));
        let mut ex = f.start_ntlm("ldap", &ConnInfo::for_test());
        let mut peer = Gensec::start(name, "ntlmssp", "sign");
        let (_, negotiate) = peer.update(&[]).unwrap();
        let TokenStep::Continue(challenge) = ex.step(&negotiate) else {
            panic!("{name}: no challenge");
        };
        let (_, authenticate) = peer.update(&challenge).unwrap();
        let TokenStep::Complete { session_key, .. } = ex.step(&authenticate) else {
            panic!("{name}: not complete");
        };
        assert!(matches!(
            events.verification(),
            Verification::Verified { .. }
        ));
        assert_eq!(session_key, Some(peer.key()), "{name}");
        let mut security = ex
            .session_keys()
            .expect("keys")
            .session_security(Role::Server);
        // Two messages each way: the sequence number advances.
        for message in [&b"search"[..], b"modify"] {
            let signature = peer.sign(message);
            security.verify(message, &signature).unwrap();
            let signature = security.sign(message);
            peer.check(message, &signature).unwrap();
        }
        let signature = security.sign(b"result");
        assert!(peer.check(b"forged", &signature).is_err(), "{name}");
        peer.0.finish();
    }
}

#[test]
fn samba_gensec_spnego_exchanges_mech_list_mics() {
    if !image_ready() {
        return;
    }
    // `corrupt` flips one bit of the server's mechListMIC: the negative control showing
    // that the client really checks it.
    for (name, persona_file, corrupt) in [
        ("spnego", "illustrative-domain-member.yaml", false),
        (
            "spnego-standalone",
            "illustrative-standalone-server.yaml",
            false,
        ),
        ("spnego-corrupt", "illustrative-domain-member.yaml", true),
    ] {
        let (f, events) = factory(persona(persona_file));
        let mut ex = f.start_spnego("http", &ConnInfo::for_test());
        let mut peer = Gensec::start(name, "spnego", "sign");
        let (_, init) = peer.update(&[]).unwrap();
        let TokenStep::Continue(mut server_token) = ex.step(&init) else {
            panic!("{name}: no challenge");
        };
        let (mut accept, session_key) = loop {
            let (_, client_token) = peer.update(&server_token).unwrap();
            match ex.step(&client_token) {
                TokenStep::Continue(t) => server_token = t,
                TokenStep::Complete {
                    output,
                    decision,
                    session_key,
                    ..
                } => {
                    assert!(matches!(decision, AuthDecision::Accept { .. }), "{name}");
                    break (output.expect("accept-completed token"), session_key);
                }
                other => panic!("{name}: {other:?}"),
            }
        };
        // This client adds its own mechListMIC when the CHALLENGE carried a timestamp
        // (and then an NTLM MIC); it verified: no anomaly about it.
        let timestamped = persona_file == "illustrative-domain-member.yaml";
        let seen = events.0.lock().unwrap().clone();
        assert_eq!(
            seen.iter().any(|e| matches!(
                e,
                NtlmEvent::SpnegoResp { token } if token.mech_list_mic.is_some()
            )),
            timestamped,
            "{name}"
        );
        let mic = if timestamped {
            MicStatus::Valid
        } else {
            MicStatus::NotPresent
        };
        assert_eq!(events.verification(), Verification::Verified { mic });
        assert!(!seen.iter().any(|e| matches!(
            e,
            NtlmEvent::Anomaly { anomaly } if anomaly.kind == AnomalyKind::MechListMicInvalid
        )));
        if corrupt {
            // The token ends with the mechListMIC: version, checksum, sequence number.
            let at = accept.len() - 6;
            accept[at] ^= 1;
            assert!(peer.update(&accept).is_err(), "{name}");
        } else {
            let (done, rest) = peer.update(&accept).unwrap();
            assert!(done && rest.is_empty(), "{name}");
            assert_eq!(session_key, Some(peer.key()), "{name}");
            // Signing after the exchange continues where the client is.
            let mut security = ex.session_security().expect("session security");
            for message in [&b"search"[..], b"modify"] {
                let signature = peer.sign(message);
                security.verify(message, &signature).expect(name);
                let signature = security.sign(message);
                peer.check(message, &signature).expect(name);
            }
        }
        peer.0.finish();
    }
}

/// impacket's client over standard input and output. The channel-binding value is computed by
/// the statements impacket's own LDAP client runs after its TLS handshake, lifted from its
/// source and given the certificate hash in place of a socket.
const IMPACKET: &str = r#"cat > /tmp/peer.py <<'EOF'
import base64, inspect, sys, textwrap
from impacket import ntlm
from impacket.ldap import ldap

def cbt(certificate_sha256):
    lines = inspect.getsource(ldap.LDAPConnection.__init__).splitlines()
    first = next(i for i, l in enumerate(lines) if l.strip() == 'from hashlib import md5')
    last = next(i for i, l in enumerate(lines) if 'self.channel_binding_value = md5(' in l)
    class Certificate:
        def digest(self, name):
            return certificate_sha256.hex(':').encode()
    class Socket:
        def get_peer_certificate(self):
            return Certificate()
    class Connection:
        _socket = Socket()
    scope = {'self': Connection()}
    exec(textwrap.dedent('\n'.join(lines[first:last + 1])), scope)
    return scope['self'].channel_binding_value

mode = sys.stdin.readline().strip()
value = b'' if mode == 'none' else cbt(bytes.fromhex(mode))
type1 = ntlm.getNTLMSSPType1('KALI', 'CORP', use_ntlmv2=True)
print(base64.b64encode(type1.getData()).decode(), flush=True)
type2 = base64.b64decode(sys.stdin.readline())
type3, key = ntlm.getNTLMSSPType3(type1, type2, 'bob', 'Winter2026!', 'CORP',
                                  channel_binding_value=value)
print(base64.b64encode(type3.getData()).decode(), flush=True)
print(key.hex(), flush=True)
EOF
exec python3 /tmp/peer.py"#;

#[test]
fn impacket_channel_bindings_match_only_the_certificate_they_were_made_for() {
    if !image_ready() {
        return;
    }
    struct Certificate([u8; 32]);
    impl ChannelBindingSource for Certificate {
        fn channel_bindings(&self, _: &ConnInfo, _: &str) -> Option<ChannelBindings> {
            Some(ChannelBindings::tls_server_end_point(&self.0))
        }
    }
    let ours = [0x5a; 32];
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    for (name, sent, status, failure) in [
        ("cbt-match", hex(&ours), ChannelBindingStatus::Match, None),
        (
            "cbt-relayed",
            hex(&[0x11; 32]),
            ChannelBindingStatus::Mismatch,
            Some(VerifyFailure::ChannelBindingMismatch),
        ),
        (
            "cbt-none",
            "none".to_owned(),
            ChannelBindingStatus::Absent,
            Some(VerifyFailure::ChannelBindingMissing),
        ),
    ] {
        let mut p = persona("illustrative-domain-member.yaml");
        p.checks.channel_bindings.enforcement = ChannelBindingEnforcement::Required;
        let (f, events) = factory(p);
        let f = f.with_channel_bindings(Arc::new(Certificate(ours)));
        let mut ex = f.start(Mechanism::Ntlm, "ldap", &ConnInfo::for_test());
        let mut peer = Peer::start(name, IMPACKET);
        peer.send(&sent);
        let negotiate = B64.decode(peer.recv()).expect("base64");
        let TokenStep::Continue(challenge) = ex.step(&negotiate) else {
            panic!("{name}: no challenge");
        };
        peer.send(&B64.encode(&challenge));
        let authenticate = B64.decode(peer.recv()).expect("base64");
        let TokenStep::Complete { session_key, .. } = ex.step(&authenticate) else {
            panic!("{name}: not complete");
        };
        let clients_key = peer.recv();
        assert_eq!(events.binding_status(), status, "{name}");
        match failure {
            None => assert_eq!(session_key.map(|k| hex(&k)), Some(clients_key), "{name}"),
            Some(reason) => {
                assert_eq!(
                    events.verification(),
                    Verification::Failed { reason },
                    "{name}"
                );
                assert_eq!(session_key, None);
            }
        }
        peer.finish();
    }
}

/// Runs `ndrdump` over each message and returns what it printed for each.
fn ndrdump(pipe: &str, structure: &str, messages: &[Vec<u8>]) -> Vec<String> {
    let script = messages
        .iter()
        .map(|m| {
            format!(
                "echo ----; ndrdump --base64-input --input={} {pipe} {structure} struct 2>&1",
                B64.encode(m)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let guard = CONTAINER.lock().unwrap_or_else(PoisonError::into_inner);
    let out = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--memory",
            "256m",
            "--name",
        ])
        .arg(format!("rsh-proto-ntlm-ndr-{}", std::process::id()))
        .arg(IMAGE)
        .arg(script)
        .output()
        .expect("docker run");
    drop(guard);
    String::from_utf8_lossy(&out.stdout)
        .split("----\n")
        .skip(1)
        .map(str::to_owned)
        .collect()
}

#[test]
fn samba_decodes_the_challenges_we_build() {
    if !image_ready() {
        return;
    }
    let challenge = [1, 2, 3, 4, 5, 6, 7, 8];
    let now = std::time::UNIX_EPOCH + Duration::from_secs(NOW);
    let client = NegotiateFlags(0xe208_8297);
    let mut connectionless = persona("illustrative-domain-member.yaml");
    connectionless.connectionless = Some(ConnectionlessPolicy {
        flags: NegotiateFlags(0x00a8_8255 | 0x40),
    });
    let built = [
        build_challenge(
            &persona("illustrative-domain-member.yaml"),
            client,
            challenge,
            now,
        ),
        build_challenge(
            &persona("illustrative-standalone-server.yaml"),
            client,
            challenge,
            now,
        ),
        build_connectionless_challenge(&connectionless, challenge, now),
    ]
    .map(|b| b.unwrap().bytes);
    let dumps = ndrdump("ntlmssp", "CHALLENGE_MESSAGE", &built);
    assert_eq!(dumps.len(), 3);
    for dump in &dumps {
        assert!(dump.contains("dump OK"), "{dump}");
        assert!(dump.contains("0102030405060708"), "{dump}");
    }
    for (dump, expected) in dumps.iter().zip([
        [
            "'CORP'",
            "'EXCH01'",
            "'exch01.corp.example.com'",
            "MsvAvTimestamp",
        ],
        ["'FILESRV'", "'WORKGROUP'", "'filesrv'", "MsvAvFlags"],
        [
            "'CORP'",
            "'EXCH01'",
            "'corp.example.com'",
            "NTLMSSP_NEGOTIATE_DATAGRAM",
        ],
    ]) {
        for text in expected {
            assert!(dump.contains(text), "{text} missing from\n{dump}");
        }
    }
}

#[test]
fn samba_reads_the_negoex_messages_as_we_do() {
    if !image_ready() {
        return;
    }
    let messages = [
        negoex::nego(0),
        negoex::meta_data(1),
        negoex::verify(2),
        negoex::alert(3),
    ];
    let dumps = ndrdump("negoex", "negoex_MESSAGE", &messages);
    let ours = parse_negoex(&messages.concat(), &Limits::default()).unwrap();
    assert!(ours.complete);
    assert_eq!(dumps.len(), ours.messages.len());
    for (dump, m) in dumps.iter().zip(&ours.messages) {
        assert!(dump.contains("dump OK"), "{dump}");
        // ndrdump prints `name : value`, numbers in hexadecimal and decimal.
        let field = |name: &str| {
            dump.lines()
                .filter_map(|l| l.split_once(':'))
                .filter(|(k, _)| k.trim() == name)
                .map(|(_, v)| v.trim().to_owned())
                .collect::<Vec<_>>()
        };
        let number = |v: u32| format!("0x{v:08x} ({v})");
        assert!(field("type")[0].ends_with(&format!("({})", m.message_type)));
        assert_eq!(field("sequence_number"), [number(m.sequence)]);
        assert_eq!(field("header_length")[0], number(m.header_len));
        assert_eq!(field("message_length"), [number(m.message_len)]);
        assert_eq!(
            field("conversation_id"),
            std::slice::from_ref(&m.conversation_id)
        );
        match &m.body {
            NegoExBody::Nego {
                auth_schemes,
                extensions,
                ..
            } => {
                assert_eq!(&field("guid"), auth_schemes);
                assert!(dump.contains(&format!("length={}", extensions[0].len)));
            }
            NegoExBody::Exchange { auth_scheme, len } => {
                assert_eq!(field("guid"), std::slice::from_ref(auth_scheme));
                assert!(dump.contains(&format!("length={len}")), "{dump}");
            }
            NegoExBody::Verify {
                auth_scheme,
                checksum_type,
                len,
                ..
            } => {
                assert_eq!(field("guid"), std::slice::from_ref(auth_scheme));
                assert_eq!(field("type")[1], number(*checksum_type));
                assert!(dump.contains(&format!("length={len}")), "{dump}");
            }
            NegoExBody::Alert {
                auth_scheme,
                error_code,
                alerts,
            } => {
                assert_eq!(field("guid"), std::slice::from_ref(auth_scheme));
                assert_eq!(*error_code, 0xc000_006d);
                assert_eq!(field("status"), ["NT_STATUS_LOGON_FAILURE"]);
                assert_eq!(alerts, &[1]);
                assert!(dump.contains("NEGOEX_ALERT_TYPE_PULSE (1)"), "{dump}");
            }
            NegoExBody::Unparsed => panic!("unparsed"),
        }
    }
}
