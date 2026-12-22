//! The control-plane documents: the format `rsh-api` serves, its refusals, what a document may
//! change, the copy kept across restarts, and the pull with the node credential.

mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use proptest::prelude::*;
use rsh_edge::config::{ClaimConfig, ControlConfig, FarmNode, SensorConfig};
use rsh_edge::control::{
    Change, ControlError, Controller, DESIRED_STATE_KIND, Initial, SignedDocument, read_token,
    sign_document,
};
use rsh_edge::event::EdgeEvent;
use rsh_edge::keys::{PrivateKey, PublicKey};
use rsh_edge::sensor::CaptureOutcome;
use serde_json::{Value, json};

const OWN_KEY: PublicKey = PublicKey([9u8; 32]);

/// The key id, the public key and the document of the fixture.
fn fixture() -> (String, String, Vec<u8>) {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/illustrative-desired-state.txt"
    ))
    .unwrap();
    let mut lines = text.lines().filter(|l| !l.starts_with('#'));
    let (id, key) = lines.next().unwrap().split_once(' ').unwrap();
    (
        id.to_owned(),
        key.to_owned(),
        lines.next().unwrap().as_bytes().to_vec(),
    )
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn control(state_file: Option<PathBuf>) -> ControlConfig {
    let (id, key, _) = fixture();
    ControlConfig {
        url: "https://control.example/api/v1/nodes/desired-state".to_owned(),
        trusted_keys: BTreeMap::from([(id, key)]),
        token_file: PathBuf::from("/run/rsh/node-token"),
        state_file,
        max_age_secs: 0,
        max_clock_skew_secs: 300,
        ca_file: None,
        interval_secs: 60,
        timeout_secs: 5,
        max_document_bytes: 64 * 1024,
        apply_grace_secs: 60,
        kill_url: None,
        kill_state_file: None,
        kill_interval_secs: 15,
        kill_max_age_secs: 300,
        kill_warn_secs: 300,
        kill_current_secs: 300,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn nets(list: &[&str]) -> Vec<IpNet> {
    let mut v: Vec<IpNet> = list.iter().map(|n| n.parse().unwrap()).collect();
    v.sort();
    v
}

fn farm_node(name: &str, endpoint: &str, key: [u8; 32]) -> FarmNode {
    FarmNode {
        name: name.to_owned(),
        endpoint: endpoint.parse().unwrap(),
        public_key: PublicKey(key),
        preshared_key_file: None,
    }
}

/// The local file: everything this sensor may do.
fn local() -> SensorConfig {
    let mut cfg = sensor_config(&PrivateKey::from_bytes([3u8; 32]));
    cfg.decoys = nets(&[
        "198.51.100.20/32",
        "198.51.100.66/32",
        "198.51.100.99/32",
        "2001:db8::20/128",
    ]);
    cfg.farm_nodes
        .push(farm_node("farm-b", "192.0.2.11:51820", [4; 32]));
    cfg.claim = Some(ClaimConfig {
        addresses: vec![ip("198.51.100.20"), ip("198.51.100.99")],
        probe_count: 1,
        probe_interval_ms: 100,
        probe_wait_ms: 300,
        announce: true,
    });
    cfg.validate().unwrap();
    cfg
}

fn controller(control: &ControlConfig) -> Controller {
    Controller::new(control, local(), OWN_KEY).unwrap()
}

fn payload(document: &[u8]) -> Value {
    let doc: SignedDocument = serde_json::from_slice(document).unwrap();
    serde_json::from_str(&doc.payload).unwrap()
}

/// The fixture's state, edited and signed again with the fixture's key.
fn signed(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let (id, _, document) = fixture();
    let mut state = payload(&document);
    edit(&mut state);
    sign_document(DESIRED_STATE_KIND, state.to_string(), &signing_key(), &id)
}

fn generation(n: u64) -> Vec<u8> {
    signed(|s| s["generation"] = json!(n))
}

fn accept(c: &Controller, document: &[u8], running: &SensorConfig, at: u64) -> Change {
    c.accept(document, running, at, now())
        .unwrap()
        .expect("a change")
}

#[test]
fn the_document_the_control_plane_signs_is_accepted() {
    let (id, _, document) = fixture();
    // This crate builds the signed message as the control plane does: the same key over the
    // same payload gives the same document.
    let doc: SignedDocument = serde_json::from_slice(&document).unwrap();
    let again = sign_document(&doc.kind, doc.payload.clone(), &signing_key(), &id);
    assert_eq!(
        serde_json::from_slice::<SignedDocument>(&again).unwrap(),
        doc
    );

    let c = controller(&control(None));
    let change = accept(&c, &document, &local(), 0);
    assert_eq!(change.generation, 7);
    // Exposed decoys of this sensor's group, at this sensor's addresses: not .21 (another
    // sensor's), not .99 (paused here, active only in another group).
    assert_eq!(
        change.candidate.decoys,
        nets(&["198.51.100.20/32", "198.51.100.66/32", "2001:db8::20/128"])
    );
    let names: Vec<&str> = change
        .candidate
        .farm_nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names, vec!["farm-a"], "farm-b is down");
    assert_eq!(
        change.candidate.claim.as_ref().map(|c| c.addresses.clone()),
        Some(vec![ip("198.51.100.20")])
    );
    assert!(!change.widens, "a subset of the local file");
    assert!(change.notes.is_empty(), "{:?}", change.notes);
    // Nothing else of the local file is the document's to change.
    let mut rest = change.candidate.clone();
    rest.decoys = local().decoys;
    rest.farm_nodes = local().farm_nodes;
    rest.claim = local().claim;
    assert_eq!(rest, local());
}

#[test]
fn anything_but_a_correctly_signed_document_is_refused() {
    let (id, key, document) = fixture();
    let c = controller(&control(None));
    let refuse = |bytes: &[u8]| c.accept(bytes, &local(), 0, now()).unwrap_err();
    let doc: SignedDocument = serde_json::from_slice(&document).unwrap();
    let with = |edit: &dyn Fn(&mut SignedDocument)| {
        let mut d = doc.clone();
        edit(&mut d);
        serde_json::to_vec(&d).unwrap()
    };

    assert_eq!(
        refuse(&with(&|d| d.payload = d.payload.replace(".66", ".67"))),
        ControlError::BadSignature
    );
    assert_eq!(
        refuse(&with(&|d| d.key_id = "0000000000000000".into())),
        ControlError::UnknownKey("0000000000000000".into())
    );
    for bad in ["", "zz", &"0".repeat(128), &doc.signature[..126]] {
        assert_eq!(
            refuse(&with(&|d| d.signature = bad.to_owned())),
            ControlError::BadSignature
        );
    }
    let other = SigningKey::from_bytes(&[8u8; 32]);
    assert_eq!(
        refuse(&sign_document(
            DESIRED_STATE_KIND,
            doc.payload.clone(),
            &other,
            &id
        )),
        ControlError::BadSignature
    );
    // A kill-switch list is signed with the same key: its signature is good for nothing here.
    let kill = sign_document(
        "rshoney.kill-switches.v1",
        doc.payload.clone(),
        &signing_key(),
        &id,
    );
    assert!(matches!(refuse(&kill), ControlError::Kind(_)));
    let mut relabelled: SignedDocument = serde_json::from_slice(&kill).unwrap();
    relabelled.kind = DESIRED_STATE_KIND.to_owned();
    assert_eq!(
        refuse(&serde_json::to_vec(&relabelled).unwrap()),
        ControlError::BadSignature
    );
    assert!(matches!(
        refuse(&document[..document.len() - 2]),
        ControlError::Envelope(_)
    ));
    assert!(matches!(
        refuse(&vec![b' '; 64 * 1024 + 1]),
        ControlError::TooLarge(_)
    ));
    let not_a_state = sign_document(DESIRED_STATE_KIND, "[]".into(), &signing_key(), &id);
    assert!(matches!(refuse(&not_a_state), ControlError::Payload(_)));
    assert!(matches!(
        refuse(&signed(|s| s["issued_at"] = json!("yesterday"))),
        ControlError::Payload(_)
    ));

    // A key that is not one is a configuration error.
    let mut bad = control(None);
    bad.trusted_keys = BTreeMap::from([(id.clone(), key[..62].to_owned())]);
    assert!(matches!(
        Controller::new(&bad, local(), OWN_KEY),
        Err(ControlError::Key(_))
    ));
    let mut cfg = local();
    cfg.control = Some(bad);
    assert!(cfg.validate().is_err());
    cfg.control = Some(ControlConfig {
        trusted_keys: BTreeMap::new(),
        ..control(None)
    });
    assert!(cfg.validate().is_err());
    cfg.control = Some(control(Some("/var/lib/rsh-edge/desired.json".into())));
    cfg.validate().unwrap();
    // Without a state file a restart forgets what was withdrawn.
    cfg.control = Some(control(None));
    let errors = cfg.validate().unwrap_err();
    assert!(
        errors.iter().any(|e| e.contains("state_file")),
        "{errors:?}"
    );
}

#[test]
fn a_document_dated_ahead_or_too_old_is_refused() {
    let at = |when: &str| signed(|s| s["issued_at"] = json!(when));
    let mut cfg = control(None);
    cfg.max_age_secs = 3600;
    let c = controller(&cfg);
    // The sensor's clock reads 2027-01-15T08:00:00Z.
    assert!(c.verify(&at("2027-01-15T08:04:00Z"), now()).is_ok());
    assert!(matches!(
        c.verify(&at("2027-01-15T08:06:00Z"), now()),
        Err(ControlError::FromTheFuture(_))
    ));
    assert!(c.verify(&at("2027-01-15T07:01:00Z"), now()).is_ok());
    assert!(matches!(
        c.verify(&at("2027-01-15T06:59:00Z"), now()),
        Err(ControlError::TooOld(_))
    ));
    // Without a limit a document stays good however old.
    let c = controller(&control(None));
    assert!(c.verify(&at("2001-01-01T00:00:00.5+01:00"), now()).is_ok());
}

#[test]
fn generations_only_move_forward() {
    let mut c = controller(&control(None));
    let running = local();
    assert!(
        c.accept(&generation(7), &running, 7, now())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        c.accept(&generation(6), &running, 7, now()).unwrap_err(),
        ControlError::Stale {
            got: 6,
            accepted: 7
        }
    );
    c.applied(7, &generation(7)).unwrap();
    // After a rollback the sensor runs an older configuration. The newest document may be
    // applied again, an older one may not.
    assert!(
        c.accept(&generation(7), &running, 0, now())
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        c.accept(&generation(6), &running, 0, now()),
        Err(ControlError::Stale { .. })
    ));
}

#[test]
fn a_sensor_that_is_down_retired_or_paused_captures_nothing() {
    let c = controller(&control(None));
    let cases: [(&str, Vec<u8>); 4] = [
        ("down", signed(|s| s["sensors"][0]["state"] = json!("down"))),
        (
            "not listed",
            signed(|s| {
                s["sensors"].as_array_mut().unwrap().remove(0);
            }),
        ),
        (
            "all paused",
            signed(|s| {
                for d in s["decoys"].as_array_mut().unwrap() {
                    d["lifecycle"] = json!("paused");
                }
            }),
        ),
        (
            "unknown lifecycle",
            signed(|s| {
                for d in s["decoys"].as_array_mut().unwrap() {
                    d["lifecycle"] = json!("something-new");
                }
            }),
        ),
    ];
    for (name, document) in cases {
        let change = accept(&c, &document, &local(), 0);
        assert!(change.candidate.decoys.is_empty(), "{name}");
        assert!(change.candidate.claim.is_none(), "{name}");
        assert!(!change.widens, "{name}");

        let mut w = World::new(LinkProfile::clean());
        w.establish();
        let p = ipv4(ATTACKER4, DECOY4, 6, 64, 1, 0, &[], &tcp_syn(1, 2));
        assert!(matches!(w.capture(&p), CaptureOutcome::Forwarded { .. }));
        let mut candidate = w.sensor.config().clone();
        candidate.decoys = change.candidate.decoys.clone();
        // The ordinary apply still refuses an empty set; only a control change may withdraw.
        assert!(
            w.sensor
                .apply(
                    candidate.clone(),
                    7,
                    rsh_edge::event::ConfigSource::ControlPlane,
                    None
                )
                .is_err()
        );
        w.sensor.apply_change(candidate, 7, None).expect(name);
        assert_eq!(w.capture(&p), CaptureOutcome::NotDecoy, "{name}");
        // A reply for the withdrawn address is not injected any more.
        let injected = w.s_io.injected.len();
        let _ = w.hub_send(&swap_addresses(&p));
        assert_eq!(w.s_io.injected.len(), injected, "{name}");
    }
}

#[test]
fn an_applied_document_runs_and_a_narrowing_one_is_never_rolled_back() {
    let mut w = World::new(LinkProfile::clean());
    w.establish();
    let mut narrowed = w.sensor.config().clone();
    narrowed.decoys = nets(&["198.51.100.20/32"]);
    w.sensor.apply_change(narrowed.clone(), 8, None).unwrap();
    // The farm goes away, handshakes and all: nothing restores what was withdrawn.
    w.link.mtu = 0;
    w.link.fragments = false;
    for _ in 0..1500 {
        w.step(Duration::from_millis(100));
    }
    assert_ne!(w.sensor.nodes()[0].state, rsh_edge::tunnel::TunnelState::Up);
    assert_eq!(w.sensor.config().decoys, narrowed.decoys);
    assert_eq!(w.sensor.config_version(), 8);
    assert!(
        !w.s_obs
            .events()
            .iter()
            .any(|e| matches!(e, EdgeEvent::ConfigRolledBack { .. }))
    );
}

#[test]
fn a_document_cannot_make_a_farm_node_or_a_reserved_address_a_decoy() {
    let c = controller(&control(None));
    let document = signed(|s| {
        let both = json!(["198.51.100.20", "127.0.0.1", "192.0.2.10"]);
        s["decoys"][0]["addresses"] = both.clone();
        s["sensors"][0]["addresses"] = both;
        s["farm_nodes"][0]["state"] = json!("down");
        s["farm_nodes"][1]["state"] = json!("down");
    });
    let change = accept(&c, &document, &local(), 0);
    // The rest of the document applies.
    assert_eq!(change.candidate.decoys, nets(&["198.51.100.20/32"]));
    assert_eq!(change.candidate.farm_nodes, local().farm_nodes);
    assert_eq!(change.notes.len(), 3, "{:?}", change.notes);
    assert!(change.candidate.validate().is_ok());
    // Addresses the running configuration does not capture make the change one that can be
    // rolled back.
    let mut running = local();
    running.decoys = nets(&["203.0.113.5/32"]);
    assert!(accept(&c, &document, &running, 0).widens);
}

#[test]
fn the_accepted_document_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let stored = dir.path().join("desired-state.json");
    let cfg = control(Some(stored.clone()));
    let mut c = controller(&cfg);
    let Initial::Waiting(change) = c.initial(now()) else {
        panic!("nothing is stored yet");
    };
    assert!(change.candidate.decoys.is_empty() && change.candidate.claim.is_none());
    let (_, _, document) = fixture();
    c.applied(7, &document).unwrap();

    let mut restarted = controller(&cfg);
    let Initial::Restored(change, bytes) = restarted.initial(now()) else {
        panic!("not restored");
    };
    assert_eq!((change.generation, bytes), (7, document.clone()));
    assert_eq!(change.candidate.decoys.len(), 3);
    // The floor came back with it.
    assert!(matches!(
        restarted.accept(&generation(6), &local(), 0, now()),
        Err(ControlError::Stale { .. })
    ));
}

#[test]
fn a_stored_document_that_cannot_be_used_means_capture_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let stored = dir.path().join("desired-state.json");
    let cfg = control(Some(stored.clone()));
    let (id, _, document) = fixture();
    let forged = sign_document(
        DESIRED_STATE_KIND,
        "{}".into(),
        &SigningKey::from_bytes(&[8u8; 32]),
        &id,
    );
    let mut bad: Vec<Vec<u8>> = vec![Vec::new(), document[..100].to_vec(), forged];
    bad.push(vec![b'x'; 70 * 1024]);
    let withdrawn = |name: &str| {
        let mut c = controller(&cfg);
        let Initial::Withdrawn(change, error) = c.initial(now()) else {
            panic!("{name}: not withdrawn");
        };
        assert!(change.candidate.decoys.is_empty(), "{name}: {error}");
        assert!(change.candidate.claim.is_none());
        assert_eq!(change.generation, 0);
        // Any good document brings it back.
        assert!(
            c.accept(&document, &change.candidate, 0, now())
                .unwrap()
                .is_some()
        );
    };
    for bytes in bad {
        std::fs::write(&stored, &bytes).unwrap();
        withdrawn(&format!("{} bytes", bytes.len()));
    }
    std::fs::remove_file(&stored).unwrap();
    std::fs::create_dir(&stored).unwrap();
    withdrawn("a directory");
}

#[test]
fn the_node_credential_is_one_line_of_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    assert!(read_token(&path).is_err(), "missing");
    std::fs::write(&path, "rshn_abc_def\n").unwrap();
    assert_eq!(read_token(&path).unwrap().as_str(), "rshn_abc_def");
    for bad in [
        &b""[..],
        b"\n\n",
        b"two words",
        b"rshn_a\nrshn_b\n",
        b"tok\0en",
        b"\xff\xfe",
        &[b'a'; 5000],
    ] {
        std::fs::write(&path, bad).unwrap();
        assert!(read_token(&path).is_err(), "{bad:?}");
    }
    assert!(read_token(dir.path()).is_err(), "a directory");
    assert!(read_token(Path::new("/nonexistent/token")).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_documents_never_panic_and_never_verify(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let c = controller(&control(None));
        prop_assert!(c.verify(&bytes, now()).is_err());
    }

    #[test]
    fn a_changed_byte_never_verifies_as_another_state(at in any::<prop::sample::Index>(), with in any::<u8>()) {
        let (_, _, document) = fixture();
        let c = controller(&control(None));
        let good = c.verify(&document, now()).unwrap();
        let mut bytes = document.clone();
        let at = at.index(bytes.len());
        bytes[at] = with;
        if let Ok(state) = c.verify(&bytes, now()) {
            prop_assert_eq!(state, good);
        }
    }
}

#[cfg(feature = "control-pull")]
mod pull {
    use std::sync::Arc;

    use rsh_edge::control::fetch::Fetcher;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls;

    use super::*;

    /// A TLS server answering every request with `response`, reporting what it was sent.
    async fn server(
        dir: &Path,
        response: Vec<u8>,
    ) -> (ControlConfig, tokio::sync::mpsc::UnboundedReceiver<String>) {
        server_writing(dir, response, false).await
    }

    /// `drip`: the answer comes a byte at a time and does not end.
    async fn server_writing(
        dir: &Path,
        response: Vec<u8>,
        drip: bool,
    ) -> (ControlConfig, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, cert.cert.pem()).unwrap();
        // The workspace's provider (see the fetcher).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = seen.send(String::from_utf8_lossy(&request).into_owned());
                let _ = s.write_all(&response).await;
                if drip {
                    while s.write_all(b"x").await.is_ok() && s.flush().await.is_ok() {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
                let _ = s.shutdown().await;
            }
        });
        let token = dir.join("token");
        std::fs::write(&token, "rshn_first\n").unwrap();
        let cfg = ControlConfig {
            url: format!("https://{address}/api/v1/nodes/desired-state"),
            ca_file: Some(ca),
            token_file: token,
            ..control(None)
        };
        (cfg, requests)
    }

    fn response(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    #[tokio::test]
    async fn the_pull_presents_the_node_credential_read_at_each_time() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, document) = fixture();
        let (cfg, mut requests) = server(dir.path(), response("200 OK", "", &document)).await;
        let fetcher = Fetcher::new(&cfg).unwrap();
        assert_eq!(fetcher.fetch().await.unwrap(), document);
        let request = requests.recv().await.unwrap();
        assert!(
            request.starts_with("GET /api/v1/nodes/desired-state HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains("authorization: Bearer rshn_first\r\n"),
            "{request}"
        );
        // Rotated: the next pull uses the new one.
        std::fs::write(&cfg.token_file, "rshn_second\n").unwrap();
        fetcher.fetch().await.unwrap();
        assert!(
            requests
                .recv()
                .await
                .unwrap()
                .contains("authorization: Bearer rshn_second\r\n")
        );
        // Without a usable credential nothing is sent at all.
        std::fs::remove_file(&cfg.token_file).unwrap();
        assert!(matches!(fetcher.fetch().await, Err(ControlError::Token(_))));
        assert!(requests.try_recv().is_err());
        assert!(Fetcher::new(&cfg).is_err());
    }

    /// A kill is asked for again within 60 s, whatever the last answer was like and however
    /// long the desired state may take.
    #[tokio::test]
    async fn an_answer_that_does_not_end_is_given_up() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let endless = b"HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n".to_vec();
        let (mut cfg, mut requests) = server_writing(dir.path(), endless, true).await;
        // The clock stands still and jumps to the next timer whenever nothing else is left to
        // do: this one keeps the jumps short.
        tokio::time::pause();
        tokio::spawn(async {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        for (timeout, most) in [(5, 5), (600, 25)] {
            cfg.timeout_secs = timeout;
            let fetcher = Fetcher::kill_list(&cfg).unwrap();
            let start = tokio::time::Instant::now();
            assert!(fetcher.fetch().await.is_err());
            assert!(requests.recv().await.is_some(), "it was answered");
            let took = start.elapsed();
            assert!(took <= Duration::from_secs(most + 1), "{timeout}: {took:?}");
        }
    }

    #[tokio::test]
    async fn refusals_redirects_oversize_and_strangers_give_no_document() {
        let dir = tempfile::tempdir().unwrap();
        let big = vec![b'x'; 70 * 1024];
        for (status, extra, body) in [
            ("401 Unauthorized", "", &b"{}"[..]),
            ("304 Not Modified", "", b""),
            ("302 Found", "Location: https://127.0.0.1:1/\r\n", b""),
            ("200 OK", "", &big),
        ] {
            let (cfg, mut requests) = server(dir.path(), response(status, extra, body)).await;
            assert!(
                Fetcher::new(&cfg).unwrap().fetch().await.is_err(),
                "{status}"
            );
            assert!(requests.recv().await.is_some());
            assert!(requests.try_recv().is_err(), "{status}: followed");
        }
        // A certificate the sensor does not trust: the credential never leaves.
        let (mut cfg, mut requests) = server(dir.path(), response("200 OK", "", b"{}")).await;
        let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        std::fs::write(cfg.ca_file.as_ref().unwrap(), other.cert.pem()).unwrap();
        assert!(Fetcher::new(&cfg).unwrap().fetch().await.is_err());
        assert!(requests.try_recv().is_err());
        // Never over plain HTTP.
        cfg.url = cfg.url.replace("https://", "http://");
        assert!(Fetcher::new(&cfg).unwrap().fetch().await.is_err());
    }
}
