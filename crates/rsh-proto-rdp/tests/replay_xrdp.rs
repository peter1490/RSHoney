//! Replays the conversations captured from xrdp 0.10.1 (`lab/refs/xrdp-0.10.1`) against the
//! engine with the personas compiled from them, and compares every byte the server sent.
//!
//! What is normalised, and nothing else:
//!
//! - TLS is not replayed: the captures hold the plaintext inside the tunnel, so the handler
//!   upgrades to the same stream (after one stand-in byte for the `ClientHello`, which the
//!   engine looks at).
//! - Under standard RDP security the server random is the captured one, so that the session
//!   keys, and with them every ciphertext and MAC, are the captured ones.
//! - What xrdp draws after the finalisation (its login window) is not produced by the engine
//!   and not kept in `transcripts.json`.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use common::{StandInTls, persona};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
    TestEnv, TlsUpgrader, TokenExchangeFactory,
};
use rsh_proto_rdp::persona::ServerActivationPdu;
use rsh_proto_rdp::{
    CredentialSource, RdpEvent, RdpExtensionEvent, RdpHandler, RdpPersona, serve_connection,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const DIR: &str = "tests/fixtures/captured-xrdp-0.10.1";

/// Refuses every password, as the captured server's session manager did not come into play.
struct Refuse;

impl AuthPolicy for Refuse {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async { AuthDecision::Reject })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

#[derive(Default)]
struct Events {
    events: Mutex<Vec<RdpEvent>>,
    extensions: Mutex<Vec<RdpExtensionEvent>>,
}

impl RdpHandler for Events {
    fn on_event(&self, _conn: &ConnInfo, event: RdpEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn on_extension_event(&self, _conn: &ConnInfo, event: RdpExtensionEvent) {
        self.extensions.lock().unwrap().push(event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        Some(Arc::new(StandInTls))
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        None
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(Refuse)
    }
    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        None
    }
}

/// Hands out the captured server random.
struct ReplayEnv {
    server_random: Option<Vec<u8>>,
    inner: TestEnv,
}

impl Env for ReplayEnv {
    fn now(&self) -> SystemTime {
        self.inner.now()
    }
    fn monotonic(&self) -> Duration {
        self.inner.monotonic()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        match &self.server_random {
            Some(r) if r.len() == buf.len() => buf.copy_from_slice(r),
            _ => self.inner.fill_random(buf),
        }
    }
}

fn persona_for(target: &str) -> RdpPersona {
    let name = match target {
        "xrdp" => "persona",
        "xrdp-tls" => "persona-tls",
        "xrdp-tls-nokey" => "persona-tls-nokey",
        "xrdp-rdp" | "xrdp-sysv" => "persona-rdp",
        other => panic!("unknown capture target {other}"),
    };
    persona(&format!("captured-xrdp-0.10.1/{name}"))
}

/// `serverRandom` of the `SC_SECURITY` block in a captured Connect Response.
fn captured_server_random(log: &[Value]) -> Option<Vec<u8>> {
    log.iter().find_map(|e| {
        let pdu = hex::decode(e.get("s")?.as_str()?).ok()?;
        let at = pdu.windows(4).position(|w| w[..2] == [0x02, 0x0c])?;
        let block = pdu.get(at..)?;
        // encryptionMethod != 0, then encryptionLevel, serverRandomLen = 32.
        if block.get(4..8)? == [0, 0, 0, 0] || block.get(12..16)? != [32, 0, 0, 0] {
            return None;
        }
        Some(block.get(20..52)?.to_vec())
    })
}

/// Reads exactly `n` bytes, or what arrived before a second of silence or the close.
async fn read_up_to(client: &mut DuplexStream, n: usize) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 4096];
    while got.len() < n {
        let want = (n - got.len()).min(buf.len());
        match tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf[..want])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => got.extend_from_slice(&buf[..read]),
        }
    }
    got
}

fn short(bytes: &[u8]) -> String {
    let h = hex::encode(bytes);
    if h.len() > 160 {
        format!("{}.. ({} bytes)", &h[..160], bytes.len())
    } else {
        h
    }
}

fn difference(expected: &[u8], got: &[u8]) -> String {
    let at = expected
        .iter()
        .zip(got)
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| expected.len().min(got.len()));
    let from = at.saturating_sub(8);
    format!(
        "first difference at byte {at}\n    expected {}\n    got      {}\n    around: expected {} got {}",
        short(expected),
        short(got),
        short(&expected[from..expected.len().min(at + 24)]),
        short(&got[from..got.len().min(at + 24)]),
    )
}

/// Replays one scenario with the persona of its target; returns the number of server
/// messages compared and what the engine reported.
async fn replay(scenario: &Value) -> Result<(usize, Arc<Events>), String> {
    let persona = persona_for(scenario["target"].as_str().unwrap());
    replay_as(scenario, persona).await
}

async fn replay_as(scenario: &Value, persona: RdpPersona) -> Result<(usize, Arc<Events>), String> {
    let log = scenario["log"].as_array().unwrap();
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let events = Arc::new(Events::default());
    let env = ReplayEnv {
        server_random: captured_server_random(log),
        inner: TestEnv::default(),
    };
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        events.clone(),
        Arc::new(env),
    ));
    let mut compared = 0;
    let mut graphics = false;
    let mut closed = false;
    for (index, entry) in log.iter().enumerate() {
        if let Some(c) = entry.get("c") {
            // The server may have closed already: the captured client did not know either.
            let _ = client
                .write_all(&hex::decode(c.as_str().unwrap()).unwrap())
                .await;
        } else if let Some(head) = entry.get("s_head") {
            // Encrypted after graphics that are not replayed: headers and length only.
            let head = hex::decode(head.as_str().unwrap()).unwrap();
            let length = entry["length"].as_u64().unwrap() as usize;
            let got = read_up_to(&mut client, length).await;
            if got.len() != length || !got.starts_with(&head) {
                return Err(format!("entry {index}: {}", difference(&head, &got)));
            }
            compared += 1;
        } else if let Some(s) = entry.get("s") {
            let expected = hex::decode(s.as_str().unwrap()).unwrap();
            if expected.starts_with(&[0x16, 0x03]) {
                // A ServerHello sent in the clear part of the record: the engine must have
                // handed the stream to TLS at this point.
                tokio::time::sleep(Duration::from_millis(1)).await;
                let upgraded = events
                    .events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|e| matches!(e, RdpEvent::TlsEstablished { .. }));
                if !upgraded {
                    return Err(format!("entry {index}: the engine did not start TLS"));
                }
                compared += 1;
                closed = true;
                break;
            }
            let got = read_up_to(&mut client, expected.len()).await;
            if got != expected {
                return Err(format!("entry {index}: {}", difference(&expected, &got)));
            }
            compared += 1;
        } else if entry.get("tls").is_some() {
            let _ = client.write_all(&[0x16]).await;
        } else if entry.get("eof").is_some() {
            let mut rest = Vec::new();
            let read = tokio::time::timeout(Duration::from_secs(30), client.read_to_end(&mut rest));
            if read.await.is_err() {
                return Err(format!("entry {index}: the server did not close"));
            }
            if !rest.is_empty() {
                return Err(format!(
                    "entry {index}: unexpected {} before the close",
                    short(&rest)
                ));
            }
            compared += 1;
            closed = true;
        } else if entry.get("graphics").is_some() {
            graphics = true;
        }
    }
    if !closed {
        // The captured server said nothing more and kept the connection.
        let mut byte = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte)).await {
            Err(_) => {}
            Ok(Ok(0)) if graphics => {}
            Ok(Ok(0)) => return Err("the server closed, the reference did not".to_owned()),
            Ok(Ok(n)) => return Err(format!("extra output {}", short(&byte[..n]))),
            Ok(Err(e)) => return Err(e.to_string()),
        }
    }
    drop(client);
    task.await
        .map_err(|e| format!("engine task failed: {e}"))?
        .map_err(|e| format!("engine error: {e}"))?;
    Ok((compared, events))
}

fn scenarios() -> Vec<Value> {
    let path = format!("{}/{DIR}/transcripts.json", env!("CARGO_MANIFEST_DIR"));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["scenarios"].as_array().unwrap().clone()
}

/// Scenarios that cannot be replayed, and why. Every entry is a stated gap.
const NOT_REPLAYED: &[(&str, &str)] = &[
    ("tls-1.1-only", "the TLS alert is the TLS library's"),
    ("tls-1.0-only", "the TLS alert is the TLS library's"),
];

#[tokio::test(start_paused = true)]
async fn replays_every_captured_conversation() {
    let all = scenarios();
    let mut failures = Vec::new();
    let mut compared = 0;
    let mut replayed = 0;
    for scenario in &all {
        let id = scenario["id"].as_str().unwrap();
        if NOT_REPLAYED.iter().any(|(skip, _)| *skip == id) {
            continue;
        }
        replayed += 1;
        match replay(scenario).await {
            Ok((n, _)) => compared += n,
            Err(e) => failures.push(format!("{id}: {e}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {replayed} conversations differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
    println!("replayed {replayed} conversations, {compared} server messages compared");
    assert!(replayed >= 640, "replayed only {replayed}");
    assert!(compared >= 5000, "compared only {compared}");
}

fn scenario(all: &[Value], id: &str) -> Value {
    all.iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("no scenario {id}"))
        .clone()
}

/// `(source, user, domain, password)` of every credential reported while replaying `id`.
async fn credentials(all: &[Value], id: &str) -> Vec<(CredentialSource, String, String, String)> {
    let (_, events) = replay(&scenario(all, id)).await.unwrap();
    let events = events.events.lock().unwrap();
    events
        .iter()
        .filter_map(|e| match e {
            RdpEvent::Credential {
                source, credential, ..
            } => Some((
                *source,
                credential.username.clone().unwrap_or_default(),
                credential.domain.clone().unwrap_or_default(),
                match &credential.secret {
                    CapturedSecret::Plaintext { password } => password.clone(),
                    CapturedSecret::None => String::new(),
                    other => format!("{other:?}"),
                },
            )),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn reports_the_credentials_the_captured_client_sent() {
    let all = scenarios();
    let info = |user: &str, domain: &str, password: &str| {
        (
            CredentialSource::ClientInfo,
            user.to_owned(),
            domain.to_owned(),
            password.to_owned(),
        )
    };
    let typed = |user: &str, password: &str| {
        (
            CredentialSource::LoginWindow,
            user.to_owned(),
            String::new(),
            password.to_owned(),
        )
    };
    let has = |got: &[(CredentialSource, String, String, String)], want| {
        assert!(got.contains(&want), "{want:?} not in {got:?}");
    };
    has(
        &credentials(&all, "logon-autologon-wrong").await,
        info("jsmith", "", "Summer2026!"),
    );
    // rdesktop's Erect Domain Request, which is not two PER integers.
    has(
        &credentials(&all, "dom-tls-erect-rdesktop-logon").await,
        info("jsmith", "", "Summer2026!"),
    );
    // The server refuses the packet after its five strings: they are reported all the same.
    for id in [
        "logon-tls-info-winkey-no-extended",
        "logon-rdp-info-winkey-no-extended",
        "logon-tls-info-bad-terminator",
    ] {
        has(
            &credentials(&all, id).await,
            info("jsmith", "", "Summer2026!"),
        );
    }
    has(
        &credentials(&all, "logon-autologon-domain").await,
        info("jsmith", "NWT", "Summer2026!"),
    );
    // Refused by the server, reported all the same.
    has(
        &credentials(&all, "logon-long-password").await,
        info("jsmith", "", &"p".repeat(600)),
    );
    // Typed at the login window, slow path and fast path (the capture's scancodes are
    // unshifted).
    has(
        &credentials(&all, "act-typing").await,
        typed("jsmith", "summer1"),
    );
    has(
        &credentials(&all, "act-typing-fastpath").await,
        typed("js", "a"),
    );
}

/// Wherever the reference takes the Client Info PDU, the credential in it is reported; so is
/// that of a further one.
#[tokio::test(start_paused = true)]
async fn reports_the_credentials_of_client_info_in_every_place() {
    let all = scenarios();
    let sent = (
        CredentialSource::ClientInfo,
        "jsmith".to_owned(),
        String::new(),
        "Summer2026!".to_owned(),
    );
    let mut before = 0;
    for s in &all {
        let id = s["id"].as_str().unwrap();
        // The other probes of the phase send no Client Info that can be read.
        let unreadable = [
            "ci-tls-share-header-short",
            "ci-rdp-share-header-short",
            "ci-tls-share-length-long",
            "ci-rdp-share-length-long",
            "ci-tls-after-dpum",
            "ci-rdp-after-dpum",
            "ci-tls-short",
            "ci-rdp-short",
            "ci-tls-short-on-channel",
            "ci-rdp-short-on-channel",
            "ci-tls-after-bad-info-fields",
            "ci-rdp-after-bad-info-fields",
            "ci-tls-short-info-on-channel",
            "ci-rdp-short-info-on-channel",
            "ci-tls-huge-before-info",
            "ci-rdp-huge-before-info",
            "ci-tls-exchange-40",
            "ci-tls-exchange-cut",
        ];
        if !id.starts_with("ci-") || unreadable.contains(&id) {
            continue;
        }
        before += 1;
        let got = credentials(&all, id).await;
        assert!(got.contains(&sent), "{id}: {got:?}");
    }
    assert!(
        before >= 40,
        "only {before} conversations before Client Info"
    );
    for id in [
        "act-tls-info-again",
        "act-tls-info-again-early",
        "act-rdp-info-again",
        "act-rdp-info-again-early",
    ] {
        let got = credentials(&all, id).await;
        let second = (
            CredentialSource::ClientInfo,
            "second".to_owned(),
            String::new(),
            "Second1".to_owned(),
        );
        assert!(got.contains(&second), "{id}: {got:?}");
    }
    let got = credentials(&all, "act-rdp-info-again-on-channel").await;
    for n in 0..3 {
        let again = (
            CredentialSource::ClientInfo,
            "jsmith".to_owned(),
            String::new(),
            format!("Again{n}"),
        );
        assert!(got.contains(&again), "{got:?}");
    }
}

/// Further Client Info PDUs are answered, and reported, only so often.
#[tokio::test(start_paused = true)]
async fn repeated_client_info_is_bounded() {
    let all = scenarios();
    let s = scenario(&all, "act-rdp-info-again-on-channel");
    let mut persona = persona_for("xrdp");
    persona.limits.max_repeated_client_info = 2;
    // The third repetition of the capture is refused: the engine closes early.
    let error = replay_as(&s, persona).await.map(|_| ()).unwrap_err();
    assert!(error.contains("entry"), "{error}");
}

/// A client that types a name and a password for ever does not grow the report for ever.
#[tokio::test(start_paused = true)]
async fn typed_credentials_are_bounded() {
    let all = scenarios();
    let mut s = scenario(&all, "act-typing-fastpath");
    // Fast-path input of four events: "a" pressed and released, ENTER pressed and released.
    let pdu = json!({ "c": "100a001e011e001c011c" });
    let log = s["log"].as_array_mut().unwrap();
    log.extend(std::iter::repeat_n(pdu, 200));
    let persona = persona_for("xrdp");
    let most = persona.limits.max_typed_credentials as usize;
    let (_, events) = replay_as(&s, persona).await.unwrap();
    let events = events.events.lock().unwrap();
    let typed = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                RdpEvent::Credential {
                    source: CredentialSource::LoginWindow,
                    ..
                }
            )
        })
        .count();
    assert_eq!(typed, most);
    let notices = events
        .iter()
        .filter(
            |e| matches!(e, RdpEvent::Anomaly { kind, .. } if kind == "typed_credentials_limit"),
        )
        .count();
    assert_eq!(notices, 1);
}

/// A scenario, what the change breaks, and the change.
type Change = (&'static str, &'static str, fn(&mut RdpPersona));

/// The replay is only worth something if a wrong persona fails it.
#[tokio::test(start_paused = true)]
async fn a_wrong_persona_fails_the_replay() {
    let all = scenarios();
    let changes: &[Change] = &[
        ("caps-tls-1024x768x16", "selected flags", |p| {
            p.negotiation.response_flags = 0x1f;
        }),
        ("caps-tls-800x600x16", "a capability patch", |p| {
            let a = p.activation.as_mut().unwrap();
            for c in &mut a.capability_sets {
                c.patches.clear();
            }
        }),
        ("caps-tls-1024x768x16", "the sender of indications", |p| {
            p.mcs.indications_from_user_channel = false;
        }),
        ("act-client-dpum-3", "the answer to a disconnect", |p| {
            p.client_disconnect_reply = None;
        }),
        ("short-tls-no-core", "the deferred length check", |p| {
            p.mcs.client_data.min_length_after_domain = 0;
        }),
        (
            "dom-tls-erect-rdesktop-logon",
            "erect domain decoding",
            |p| {
                p.mcs.reading.opaque_erect_domain = false;
            },
        ),
        ("dom-tls-erect-option-bit", "client-chosen user id", |p| {
            p.mcs.reading.option_octets_set_user_id = false;
        }),
        ("dom-tls-eot-zero", "EOT reading", |p| {
            p.mcs.reading.ignore_x224_eot = false;
        }),
        (
            "mcs-tls-read-params-empty",
            "domain parameter reading",
            |p| {
                p.mcs.reading.skip_domain_parameters = false;
            },
        ),
        ("mcs-tls-read-userdata-18k", "userData limit", |p| {
            p.mcs.reading.max_user_data_len = None;
        }),
        ("mcs-tls-read-net-twice", "client data reading", |p| {
            p.mcs.client_data.by_offset = None;
        }),
        ("caps-tls-monitor-layout", "monitor layout PDU", |p| {
            p.activation.as_mut().unwrap().monitor_layout = None;
        }),
        ("caps-tls-monitors-above-left", "monitor rules", |p| {
            let rules = p.mcs.client_data.by_offset.as_mut().unwrap();
            rules.monitors = None;
        }),
        (
            "logon-tls-info-winkey-no-extended",
            "extended info flag",
            |p| {
                p.client_info.as_mut().unwrap().extended = None;
            },
        ),
        ("logon-tls-info-utf8-overflow", "string checks", |p| {
            p.client_info.as_mut().unwrap().strings = None;
        }),
        ("act-tls-drdynvc", "channel capability request", |p| {
            let a = p.activation.as_mut().unwrap();
            a.finalisation
                .retain(|s| !matches!(s.send, ServerActivationPdu::StaticChannel { .. }));
        }),
        ("act-tls-compression", "compression octet", |p| {
            p.activation.as_mut().unwrap().fast_path_compression_flag = None;
        }),
        (
            "odd-tls-after-unassigned-channel",
            "unknown channel rule",
            |p| {
                let a = p.activation.as_mut().unwrap();
                a.reading.ignore_unknown_channels = false;
            },
        ),
        ("odd-tls-after-two-share-pdus", "share PDU reading", |p| {
            p.activation.as_mut().unwrap().reading.several_share_pdus = false;
        }),
        ("odd-tls-after-font-list-flags-6", "font list values", |p| {
            let a = p.activation.as_mut().unwrap();
            a.reading.font_list_values.clear();
        }),
        ("odd-tls-before-compressed-type", "deafness", |p| {
            let a = p.activation.as_mut().unwrap();
            a.reading.deaf_after_bad_pdu_before_activation = false;
        }),
        (
            "odd-tls-before-tpkt-version-4",
            "short fast-path rule",
            |p| {
                let a = p.activation.as_mut().unwrap();
                a.reading.fast_path_min_len_before_activation = 0;
            },
        ),
        (
            "full-rdp-no-neg-request",
            "server core without a negotiation",
            |p| {
                p.mcs.core.echo_only_if_negotiated = false;
            },
        ),
        (
            "logon-send-data-wrong-length",
            "send data length rule",
            |p| {
                p.mcs.reading.ignore_send_data_length = false;
            },
        ),
        (
            "odd-tls-before-fast-path-no-events",
            "empty fast-path rule",
            |p| {
                let a = p.activation.as_mut().unwrap();
                a.reading.zero_events_min_len = 0;
            },
        ),
        ("odd-tls-after-control-cut", "bad PDU rule", |p| {
            p.activation.as_mut().unwrap().reading.ignore_bad_pdus = false;
        }),
        // Before the Client Info PDU.
        (
            "ci-tls-on-static-channel",
            "receive loop before Client Info",
            |p| {
                p.before_client_info = None;
            },
        ),
        ("ci-tls-exchange-72", "ignored exchange lengths", |p| {
            let b = p.before_client_info.as_mut().unwrap();
            b.ignored_exchange_lengths.clear();
        }),
        ("ci-tls-encrypt-flag", "encrypt flag rule", |p| {
            p.before_client_info.as_mut().unwrap().ignore_encrypt_flag = false;
        }),
        // Dynamic virtual channels.
        ("dvc-tls-create-ok", "dynamic channels", |p| {
            p.activation.as_mut().unwrap().dynamic_channels = None;
        }),
        ("dvc-tls-gfx-32", "graphics channel condition", |p| {
            let a = p.activation.as_mut().unwrap();
            let d = a.dynamic_channels.as_mut().unwrap();
            d.channels.remove(0);
        }),
        ("dvc-tls-caps-1", "capability versions", |p| {
            let a = p.activation.as_mut().unwrap();
            a.dynamic_channels.as_mut().unwrap().capability_versions = vec![1, 2, 3];
        }),
        // Capability sets.
        ("caps-count-low", "capability reading", |p| {
            p.activation.as_mut().unwrap().reading.capability_reading = None;
        }),
        ("caps-slow-then-fast", "capability reading", |p| {
            p.activation.as_mut().unwrap().reading.capability_reading = None;
        }),
        ("caps-order-cut", "capability minimums", |p| {
            let a = p.activation.as_mut().unwrap();
            a.reading
                .capability_reading
                .as_mut()
                .unwrap()
                .minimum_data
                .clear();
        }),
        ("dom-tls-join-trailing", "join length", |p| {
            p.mcs.domain_sequence.exact_join_length = false;
        }),
        ("huge-tls-after-32769", "silent length limit", |p| {
            let rsh_proto_rdp::persona::Framing::FirstByte {
                silent_once_active, ..
            } = &mut p.framing
            else {
                panic!("the persona frames by the first byte");
            };
            *silent_once_active = false;
        }),
        (
            "act-rdp-info-again-on-channel",
            "repeated Client Info",
            |p| {
                p.activation.as_mut().unwrap().repeated_client_info = None;
            },
        ),
        ("act-rdp-info-again", "end after the Font List", |p| {
            let a = p.activation.as_mut().unwrap();
            a.repeated_client_info.as_mut().unwrap().end_after_font_list = None;
        }),
        ("act-tls-channel-zero", "channel zero", |p| {
            p.activation.as_mut().unwrap().reading.channel_zero_is_io = false;
        }),
        ("key-esc-fast", "Escape", |p| {
            p.activation
                .as_mut()
                .unwrap()
                .hold
                .as_mut()
                .unwrap()
                .end_key = None;
        }),
        ("key-esc-after-enter", "Escape after ENTER", |p| {
            let hold = p.activation.as_mut().unwrap().hold.as_mut().unwrap();
            hold.end_key.as_mut().unwrap().inert_after_enter = false;
        }),
        ("key-esc-autologon-wrong", "Escape with autologon", |p| {
            let hold = p.activation.as_mut().unwrap().hold.as_mut().unwrap();
            hold.end_key.as_mut().unwrap().inert_with_info_flags = 0;
        }),
    ];
    for (id, what, apply) in changes {
        let s = scenario(&all, id);
        assert!(replay(&s).await.is_ok(), "{id}");
        let mut wrong = persona_for(s["target"].as_str().unwrap());
        apply(&mut wrong);
        assert!(
            replay_as(&s, wrong).await.is_err(),
            "{id} still passes with another {what}"
        );
    }
}
