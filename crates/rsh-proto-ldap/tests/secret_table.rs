//! Every form in which a client can send a secret, in every state of a connection, with
//! every way the connection can end, in one packet or step by step: the secret is in
//! exactly one credential event, and in no other field of any event.

mod common;

use std::collections::{HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use rsh_base::{
    BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env, TlsSummary, TlsUpgrader,
    UpgradeError,
};
use rsh_proto_ldap::filter::Ava;
use rsh_proto_ldap::msg::{
    AddRequest, BindAuth, BindRequest, Change, CompareRequest, Control, LdapMessage, ModifyRequest,
    PartialAttribute, encode_minimal,
};
use rsh_proto_ldap::{
    BasicHandler, CldapAction, CldapResponder, EnumerationShapes, LdapEvent, LdapHandler,
    LdapPersona, LdapSummary, MemDirectory, Octets, ProtocolOp, WriteOverlay, serve_connection,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The secret of every form, and the second one of the forms that carry two.
const SECRET: &str = "Zq9xK4wVu7Rn2TbE";
const OTHER: &str = "Mh3pY8dLs5Cj1Gf6";

const ASSERTION: &str = "1.3.6.1.1.12";
/// The length of a piece.
const PIECE: usize = 7;
/// Enough bytes of a secret to tell that a part of it leaked.
const WINDOW: usize = 8;

// ---------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------

enum Step {
    Data(Vec<u8>),
    /// Nothing to read for a moment: the client waits.
    Pause,
}

/// A client that sends `steps`, then closes or stays silent, and takes `writes` answers.
struct Script {
    steps: VecDeque<Step>,
    silent: bool,
    writes: usize,
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.steps.pop_front() {
            Some(Step::Data(mut chunk)) => {
                if chunk.len() > buf.remaining() {
                    let rest = chunk.split_off(buf.remaining());
                    self.steps.push_front(Step::Data(rest));
                }
                buf.put_slice(&chunk);
                Poll::Ready(Ok(()))
            }
            Some(Step::Pause) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            None if self.silent => Poll::Pending,
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.writes == 0 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.writes -= 1;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A handshake that changes nothing, so that the test reads what follows StartTLS.
struct PassThrough;

impl TlsUpgrader for PassThrough {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let summary = TlsSummary {
                version: "none".into(),
                cipher_suite: "none".into(),
                sni: None,
                alpn: None,
            };
            Ok((io, summary))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Forms
// ---------------------------------------------------------------------------------------------

struct Form {
    name: &'static str,
    requests: Vec<(ProtocolOp, Vec<Control>)>,
    /// The secrets, as their bytes travel.
    secrets: Vec<Vec<u8>>,
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn attribute(name: &str, values: &[&[u8]]) -> PartialAttribute {
    PartialAttribute {
        name: Octets::from(name),
        values: values.iter().map(|v| Octets(v.to_vec())).collect(),
    }
}

fn modify(changes: Vec<(i64, PartialAttribute)>) -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(ALICE),
        changes: changes
            .into_iter()
            .map(|(operation, modification)| Change {
                operation,
                modification,
            })
            .collect(),
    })
}

fn other_bind(tag: u32, content: &[u8]) -> ProtocolOp {
    ProtocolOp::BindRequest(BindRequest {
        version: 3,
        name: Octets::from(""),
        auth: BindAuth::Other {
            tag,
            constructed: false,
            content: Octets(content.to_vec()),
            raw: Octets::default(),
        },
    })
}

fn password_modify(old: Option<&str>, new: &str) -> ProtocolOp {
    let mut parts = tlv(0x80, ALICE.as_bytes());
    if let Some(old) = old {
        parts.extend(tlv(0x81, old.as_bytes()));
    }
    parts.extend(tlv(0x82, new.as_bytes()));
    ProtocolOp::ExtendedRequest {
        name: Octets::from(PASSWD_OID),
        value: Some(Octets(tlv(0x30, &parts))),
    }
}

fn control(oid: &str, value: &[u8]) -> Control {
    Control {
        oid: Octets::from(oid),
        criticality: None,
        value: Some(Octets(value.to_vec())),
    }
}

fn forms() -> Vec<Form> {
    let secret = SECRET.as_bytes();
    let other = OTHER.as_bytes();
    let plain = cat(&[b"\0alice\0", secret]);
    let one = |name, op: ProtocolOp, secrets: Vec<&[u8]>| Form {
        name,
        requests: vec![(op, Vec::new())],
        secrets: secrets.into_iter().map(<[u8]>::to_vec).collect(),
    };
    let quoted = utf16(&format!("\"{SECRET}\""));
    let assertion = tlv(
        0xa3,
        &cat(&[&tlv(0x04, b"userPassword"), &tlv(0x04, secret)]),
    );
    let mut forms = vec![
        one("simple bind", simple_bind(ALICE, SECRET), vec![secret]),
        one("SASL PLAIN", sasl_bind("PLAIN", Some(&plain)), vec![secret]),
        one(
            "SASL PLAIN, malformed",
            sasl_bind("PLAIN", Some(secret)),
            vec![secret],
        ),
        one(
            "SASL unknown mechanism",
            sasl_bind("X-UNKNOWN", Some(&plain)),
            vec![secret],
        ),
        one(
            "SASL refused mechanism",
            sasl_bind("X-ILLUSTRATIVE-REFUSED", Some(&plain)),
            vec![secret],
        ),
        one("other bind choice", other_bind(14, &plain), vec![secret]),
        one(
            "password modify, old and new",
            password_modify(Some(OTHER), SECRET),
            vec![secret, other],
        ),
        one(
            "password modify, new only",
            password_modify(None, SECRET),
            vec![secret],
        ),
        one(
            "modify replace",
            modify(vec![(2, attribute("userPassword", &[secret]))]),
            vec![secret],
        ),
        one(
            "modify add",
            modify(vec![(0, attribute("userPassword", &[secret]))]),
            vec![secret],
        ),
        one(
            "modify delete",
            modify(vec![(1, attribute("userPassword", &[secret]))]),
            vec![secret],
        ),
        one(
            "modify delete old, add new",
            modify(vec![
                (1, attribute("userPassword", &[other])),
                (0, attribute("userPassword", &[secret])),
            ]),
            vec![secret, other],
        ),
        one(
            "modify unicodePwd",
            modify(vec![(2, attribute("unicodePwd", &[&quoted]))]),
            vec![&utf16(SECRET)],
        ),
        one(
            "add",
            ProtocolOp::AddRequest(AddRequest {
                dn: Octets::from("uid=new,ou=people,dc=corp,dc=example"),
                attributes: vec![
                    attribute("objectClass", &[b"person"]),
                    attribute("userPassword", &[secret]),
                ],
            }),
            vec![secret],
        ),
        one(
            "compare",
            ProtocolOp::CompareRequest(CompareRequest {
                dn: Octets::from(ALICE),
                ava: Ava {
                    attribute: Octets::from("userPassword"),
                    value: Octets::from(SECRET),
                },
            }),
            vec![secret],
        ),
        one(
            "search filter",
            search(BASE, 2, &format!("(userPassword={SECRET})"), &[]),
            vec![secret],
        ),
        one(
            "search filter, substrings",
            search(
                BASE,
                2,
                &format!("(&(objectClass=*)(userPassword=*{SECRET}*))"),
                &[],
            ),
            vec![secret],
        ),
    ];
    forms.push(Form {
        name: "assertion control",
        requests: vec![(
            search(BASE, 0, "(objectClass=*)", &[]),
            vec![control(ASSERTION, &assertion)],
        )],
        secrets: vec![secret.to_vec()],
    });
    forms.push(Form {
        name: "token exchange, second leg",
        requests: vec![
            (sasl_bind("GSS-SPNEGO", Some(b"hello")), Vec::new()),
            (sasl_bind("GSS-SPNEGO", Some(secret)), Vec::new()),
        ],
        secrets: vec![secret.to_vec()],
    });
    forms
}

// ---------------------------------------------------------------------------------------------
// States and ends
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Fresh,
    Bound,
    BindRefused,
    ExchangePending,
    OverTls,
    BehindStartTls,
    BehindStartTlsAndSearches,
    BehindStreamingSearch,
    BehindZeroLength,
    BehindUnknownOperation,
    BehindEmptyBind,
    BehindAResponse,
    BehindGarbage,
    BehindOversized,
    BehindAWrongLength,
    BehindUnbind,
    BehindTheOperationLimit,
}

const STATES: [State; 17] = [
    State::Fresh,
    State::Bound,
    State::BindRefused,
    State::ExchangePending,
    State::OverTls,
    State::BehindStartTls,
    State::BehindStartTlsAndSearches,
    State::BehindStreamingSearch,
    State::BehindZeroLength,
    State::BehindUnknownOperation,
    State::BehindEmptyBind,
    State::BehindAResponse,
    State::BehindGarbage,
    State::BehindOversized,
    State::BehindAWrongLength,
    State::BehindUnbind,
    State::BehindTheOperationLimit,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Close,
    Unbind,
    Silence,
    Garbage,
    ZeroLength,
    CutNextThenClose,
    CutNextThenSilence,
    CutItselfThenClose,
    CutItselfThenSilence,
    TakesNothing,
    TakesOneAnswer,
}

const ENDS: [End; 11] = [
    End::Close,
    End::Unbind,
    End::Silence,
    End::Garbage,
    End::ZeroLength,
    End::CutNextThenClose,
    End::CutNextThenSilence,
    End::CutItselfThenClose,
    End::CutItselfThenSilence,
    End::TakesNothing,
    End::TakesOneAnswer,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Packets {
    One,
    Each,
    Pieces,
    PiecesEach,
}

const PACKETS: [Packets; 4] = [
    Packets::One,
    Packets::Each,
    Packets::Pieces,
    Packets::PiecesEach,
];

/// A request with an identifier of its own and a control behind everything it says, so
/// that it can be cut without cutting that.
fn encoded(id: i64, op: ProtocolOp, mut controls: Vec<Control>) -> Vec<u8> {
    controls.push(control("1.2.3.4", b"tail"));
    let mut message = LdapMessage::new(id, op);
    message.controls = Some(controls);
    encode_minimal(&message)
}

fn message(id: i64, op: ProtocolOp) -> Vec<u8> {
    encode_minimal(&LdapMessage::new(id, op))
}

fn start_tls() -> ProtocolOp {
    ProtocolOp::ExtendedRequest {
        name: Octets::from(STARTTLS_OID),
        value: None,
    }
}

/// What precedes the secret.
fn before(state: State) -> Vec<Vec<u8>> {
    match state {
        State::Fresh => Vec::new(),
        State::Bound => vec![message(100, simple_bind(ALICE, "Alice-Pass-1"))],
        State::BindRefused => vec![message(100, simple_bind(ALICE, "nothing"))],
        State::ExchangePending => vec![message(100, sasl_bind("GSS-SPNEGO", Some(b"hello")))],
        State::OverTls | State::BehindStartTls => vec![message(100, start_tls())],
        State::BehindStartTlsAndSearches => {
            let mut all = vec![message(100, start_tls())];
            all.extend((0..200).map(|i| message(101 + i, search("", 0, "(objectClass=*)", &[]))));
            all
        }
        State::BehindStreamingSearch => vec![
            message(100, simple_bind(ALICE, "Alice-Pass-1")),
            message(101, search(BASE, 2, "(objectClass=*)", &[])),
        ],
        State::BehindZeroLength => vec![vec![0x30, 0x00]],
        State::BehindUnknownOperation => vec![vec![0x30, 0x05, 0x02, 0x01, 0x64, 0x5e, 0x00]],
        State::BehindEmptyBind => vec![vec![0x30, 0x05, 0x02, 0x01, 0x64, 0x60, 0x00]],
        State::BehindAResponse => vec![vec![
            0x30, 0x0c, 0x02, 0x01, 0x64, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ]],
        State::BehindGarbage => vec![b"GET / HTTP/1.1\r\n\r\n".to_vec()],
        State::BehindOversized => vec![vec![
            0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x02, 0x01, 0x64, 0x63,
        ]],
        // A search that says it is longer than it is, and takes in what follows.
        State::BehindAWrongLength => {
            let mut cut = message(100, search("", 0, "(objectClass=*)", &[]));
            cut[1] += 60;
            vec![cut]
        }
        State::BehindUnbind => vec![message(100, ProtocolOp::UnbindRequest)],
        State::BehindTheOperationLimit => {
            vec![message(100, search("", 0, "(objectClass=*)", &[]))]
        }
    }
}

/// What is sent, and what the client does afterwards.
struct Plan {
    steps: VecDeque<Step>,
    /// The bytes of every step, in order.
    stream: Vec<u8>,
    silent: bool,
    writes: usize,
}

fn plan(form: &Form, state: State, end: End, packets: Packets) -> Plan {
    // A pending exchange is already at its second leg.
    let begun = usize::from(state == State::ExchangePending && form.requests.len() > 1);
    let mut secret: Vec<Vec<u8>> = form
        .requests
        .iter()
        .skip(begun)
        .zip(1..)
        .map(|((op, controls), id)| encoded(id, op.clone(), controls.clone()))
        .collect();
    let mut after: Vec<Vec<u8>> = Vec::new();
    match end {
        End::Unbind => after.push(message(90, ProtocolOp::UnbindRequest)),
        End::Garbage => after.push(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        End::ZeroLength => after.push(vec![0x30, 0x00]),
        End::CutNextThenClose | End::CutNextThenSilence => {
            let mut next = message(90, search(BASE, 2, "(objectClass=*)", &[]));
            next.truncate(9);
            after.push(next);
        }
        End::CutItselfThenClose | End::CutItselfThenSilence => {
            if let Some(last) = secret.last_mut() {
                last.truncate(last.len() - 4);
            }
        }
        End::Close | End::Silence | End::TakesNothing | End::TakesOneAnswer => {}
    }
    let mut messages = before(state);
    let first_of_the_rest = messages.len();
    messages.extend(secret);
    messages.extend(after);

    // What may travel together: over TLS, nothing travels with the StartTLS request.
    let boundary = (state == State::OverTls).then_some(first_of_the_rest);
    let mut flights: Vec<Vec<u8>> = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        let alone = matches!(packets, Packets::Each | Packets::PiecesEach);
        match flights.last_mut() {
            Some(flight) if !alone && boundary != Some(i) => flight.extend_from_slice(m),
            _ => flights.push(m.clone()),
        }
    }
    let mut steps = VecDeque::new();
    let mut stream = Vec::new();
    for (i, flight) in flights.into_iter().enumerate() {
        if i > 0 {
            steps.push_back(Step::Pause);
        }
        stream.extend_from_slice(&flight);
        match packets {
            Packets::One | Packets::Each => steps.push_back(Step::Data(flight)),
            Packets::Pieces | Packets::PiecesEach => {
                steps.extend(flight.chunks(PIECE).map(|c| Step::Data(c.to_vec())))
            }
        }
    }
    Plan {
        steps,
        stream,
        silent: matches!(
            end,
            End::Silence
                | End::CutNextThenSilence
                | End::CutItselfThenSilence
                | End::TakesOneAnswer
        ),
        writes: match end {
            End::TakesNothing => 0,
            End::TakesOneAnswer => 1,
            _ => usize::MAX,
        },
    }
}

// ---------------------------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------------------------

struct Server {
    persona: Arc<LdapPersona>,
    limited: Arc<LdapPersona>,
    directory: Arc<MemDirectory>,
    shapes: Arc<EnumerationShapes>,
}

impl Server {
    fn new() -> Self {
        let mut persona = (*persona("alpha")).clone();
        persona.connection.max_operations = 100_000;
        let mut limited = persona.clone();
        limited.connection.max_operations = 1;
        Self {
            persona: Arc::new(persona),
            limited: Arc::new(limited),
            directory: directory(),
            shapes: Arc::new(EnumerationShapes::heuristic_defaults().expect("shapes")),
        }
    }

    async fn serve(&self, state: State, script: Script) -> (Vec<LdapEvent>, LdapSummary) {
        let recorder = Recorder::default();
        let handler: Arc<dyn LdapHandler> = Arc::new(
            BasicHandler::new(self.directory.clone(), Arc::new(Passwords::new()))
                .with_sink(recorder.sink())
                .with_shapes(Arc::clone(&self.shapes))
                .with_tls(Arc::new(PassThrough))
                .with_token_exchange(Arc::new(Scripted::new()))
                .with_overlay(Arc::new(WriteOverlay::new())),
        );
        let persona = match state {
            State::BehindTheOperationLimit => &self.limited,
            _ => &self.persona,
        };
        let env: Arc<dyn Env> = env();
        let summary = serve_connection(
            script,
            ConnInfo::for_test(),
            Arc::clone(persona),
            handler,
            env,
        )
        .await
        .expect("persona valid");
        (recorder.events(), summary)
    }
}

// ---------------------------------------------------------------------------------------------
// What must hold
// ---------------------------------------------------------------------------------------------

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Every run of [`WINDOW`] bytes that would show a part of `secret`, whatever its case.
fn traces(secret: &[u8]) -> HashSet<Vec<u8>> {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let mut forms = vec![secret.to_vec(), hex.into_bytes()];
    // Base64 at each of the three alignments, without the characters shared with others.
    for shift in 0..3 {
        let mut shifted = vec![0u8; shift];
        shifted.extend_from_slice(secret);
        let coded = STANDARD.encode(shifted).into_bytes();
        forms.push(coded[4..coded.len() - 4].to_vec());
    }
    forms
        .iter()
        .flat_map(|f| f.windows(WINDOW).map(<[u8]>::to_ascii_lowercase))
        .collect()
}

/// Every string and every byte string of `value`, each followed by a separator.
fn flatten(value: &serde_json::Value, out: &mut Vec<u8>) {
    use serde_json::Value;
    match value {
        Value::String(s) => {
            out.extend_from_slice(s.as_bytes());
            out.push(b'\n');
        }
        Value::Array(items) => {
            let bytes: Option<Vec<u8>> = items
                .iter()
                .map(|i| i.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            match bytes {
                Some(bytes) => {
                    out.extend(bytes);
                    out.push(b'\n');
                }
                None => items.iter().for_each(|i| flatten(i, out)),
            }
        }
        Value::Object(map) => map.values().for_each(|v| flatten(v, out)),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn credential_mut(event: &mut LdapEvent) -> Option<&mut CapturedCredential> {
    match event {
        LdapEvent::Bind(b) => b.credential.as_mut(),
        LdapEvent::PasswordModify { credential, .. }
        | LdapEvent::PasswordWrite { credential, .. } => Some(credential),
        _ => None,
    }
}

fn secret_bytes(secret: &CapturedSecret) -> &[u8] {
    match secret {
        CapturedSecret::Plaintext { password } => password.as_bytes(),
        CapturedSecret::PlaintextBytes { password } => password,
        CapturedSecret::ChallengeResponse { response, .. } => response,
        _ => &[],
    }
}

/// What is wrong with the events of one connection, if anything.
fn fault(
    form: &Form,
    state: State,
    stream: &[u8],
    events: &[LdapEvent],
    summary: &LdapSummary,
) -> Option<String> {
    let mut credentials = Vec::new();
    let mut elsewhere = Vec::new();
    for event in events {
        let mut event = event.clone();
        if let Some(c) = credential_mut(&mut event) {
            let secret = std::mem::replace(&mut c.secret, CapturedSecret::None);
            credentials.push(secret);
        }
        flatten(
            &serde_json::to_value(&event).expect("an event serialises"),
            &mut elsewhere,
        );
    }
    let elsewhere = elsewhere.to_ascii_lowercase();
    for secret in &form.secrets {
        // A password sent as UTF-16 is captured as text.
        let text: Vec<u8> = if secret.get(1) == Some(&0) {
            secret.iter().step_by(2).copied().collect()
        } else {
            secret.clone()
        };
        let holding = credentials
            .iter()
            .filter(|c| {
                let bytes = secret_bytes(c);
                find(bytes, &text).is_some() || find(bytes, secret).is_some()
            })
            .count();
        let received =
            find(stream, secret).is_some_and(|at| summary.bytes_in >= (at + secret.len()) as u64);
        // A wrong length cuts the stream elsewhere than the client did, and the secret
        // can stand on the cut.
        let expected = received && state != State::BehindAWrongLength;
        if holding > 1 || (expected && holding != 1) {
            return Some(format!(
                "{holding} credential events hold {:?} (received: {received}, {:?})",
                String::from_utf8_lossy(&text),
                summary.end,
            ));
        }
        for form_of_it in [secret.clone(), text] {
            let traces = traces(&form_of_it);
            if let Some(w) = elsewhere.windows(WINDOW).find(|w| traces.contains(*w)) {
                return Some(format!(
                    "{:?} of the secret is outside the credential",
                    String::from_utf8_lossy(w)
                ));
            }
        }
    }
    None
}

#[tokio::test(start_paused = true)]
async fn a_secret_is_in_one_credential_event_and_nowhere_else() {
    let server = Server::new();
    let mut faults = Vec::new();
    let mut connections = 0u32;
    let mut delivered = 0u32;
    for form in forms() {
        for state in STATES {
            for end in ENDS {
                for packets in PACKETS {
                    // With a handshake that changes nothing, what a piece leaves of the
                    // pipelined bytes would be read as requests after it.
                    let pipelined = matches!(
                        state,
                        State::BehindStartTls | State::BehindStartTlsAndSearches
                    );
                    if pipelined && packets != Packets::One {
                        continue;
                    }
                    let plan = plan(&form, state, end, packets);
                    let script = Script {
                        steps: plan.steps,
                        silent: plan.silent,
                        writes: plan.writes,
                    };
                    let (events, summary) = server.serve(state, script).await;
                    connections += 1;
                    if find(&plan.stream, &form.secrets[0])
                        .is_some_and(|at| summary.bytes_in > at as u64)
                    {
                        delivered += 1;
                    }
                    if let Some(f) = fault(&form, state, &plan.stream, &events, &summary) {
                        faults.push(format!(
                            "{} / {state:?} / {end:?} / {packets:?}: {f}",
                            form.name
                        ));
                    }
                }
            }
        }
    }
    let shown: Vec<&String> = faults.iter().step_by(faults.len() / 40 + 1).collect();
    assert!(
        faults.is_empty(),
        "{} of {connections} connections: {shown:#?}",
        faults.len()
    );
    // The table tests something: most of what was sent reached the server.
    assert!(delivered > connections / 2, "{delivered} of {connections}");
}

#[test]
fn a_secret_in_a_datagram_is_in_one_credential_event_and_nowhere_else() {
    let mut responder = CldapResponder::new(persona("alpha"), directory()).expect("cldap");
    let peer = "192.0.2.1:389".parse().expect("address");
    let filter = format!("(userPassword={SECRET})");
    let asked = message(1, search("", 0, &filter, &[]));
    let mut cut = asked.clone();
    cut.truncate(asked.len() - 1);
    let datagrams = [
        ("search filter", asked),
        ("search filter, cut", cut),
        ("simple bind", message(1, simple_bind(ALICE, SECRET))),
        ("compare", {
            let ava = Ava {
                attribute: Octets::from("userPassword"),
                value: Octets::from(SECRET),
            };
            let dn = Octets::from(ALICE);
            message(1, ProtocolOp::CompareRequest(CompareRequest { dn, ava }))
        }),
        (
            "modify",
            message(
                1,
                modify(vec![(2, attribute("userPassword", &[SECRET.as_bytes()]))]),
            ),
        ),
        ("password modify", message(1, password_modify(None, SECRET))),
    ];
    for (i, (name, datagram)) in datagrams.into_iter().enumerate() {
        let now = UNIX_EPOCH + Duration::from_secs(START + 60 * i as u64);
        let events: Vec<LdapEvent> = responder
            .handle_datagram(now, peer, &datagram)
            .into_iter()
            .filter_map(|a| match a {
                CldapAction::Event(e) => Some(*e),
                CldapAction::Reply { .. } => None,
            })
            .collect();
        let form = Form {
            name,
            requests: Vec::new(),
            secrets: vec![SECRET.as_bytes().to_vec()],
        };
        let summary = LdapSummary {
            bytes_in: datagram.len() as u64,
            ..LdapSummary::default()
        };
        let f = fault(&form, State::Fresh, &datagram, &events, &summary);
        assert!(f.is_none(), "{}: {f:?} in {events:?}", form.name);
    }
}
