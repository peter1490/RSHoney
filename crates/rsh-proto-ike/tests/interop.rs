//! Interoperability with a real initiator: strongSwan (charon + swanctl) in a container
//! negotiates with the responder on a loopback UDP socket using a pre-shared key, and must
//! accept the persona's encrypted AUTHENTICATION_FAILED refusal.
//!
//! - IKEv2: IKE_SA_INIT then IKE_AUTH. Checks the Diffie-Hellman groups, the key derivation,
//!   SK decryption and integrity, the AUTH computation captures are verified with, and the
//!   encryption of the refusal.
//! - IKEv1 aggressive mode: strongSwan verifies the responder's HASH_R (the value the
//!   crackable capture is built on) before it sends HASH_I, which the responder verifies.
//! - IKEv1 main mode: SKEYID and key derivation, phase-1 IV and CBC of the identity message,
//!   and the encrypted informational refusal with its HASH(1).
//!
//! Runs only when the image `rsh-proto-ike-strongswan:1` already exists (build it by hand
//! with `docker build -t rsh-proto-ike-strongswan:1 tests/interop`); the test never pulls or
//! builds images, and skips cleanly without Docker or when the container cannot reach the
//! host loopback.

mod support;

#[path = "../examples/support/driver.rs"]
mod driver;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{CapturedSecret, Env, RejectAll, SystemEnv};
use rsh_proto_ike::crypto::{HashAlg, ikev1, ikev2};
use rsh_proto_ike::event::{AnomalyDetail, ProtocolAnomaly};
use rsh_proto_ike::persona::{SecretValue, V1Payload, V2Payload};
use rsh_proto_ike::{CollectingObserver, IkeEvent, Limits, Responder, ResponderConfig};
use support::*;
use tokio::process::Command;

const IMAGE: &str = "rsh-proto-ike-strongswan:1";
const IDENTITY: &str = "alice@example.test";
/// The key persona A holds for [`IDENTITY`] (illustrative fixture).
const PERSONA_KEY: &str = "illustrative-a-v2-key";
/// The aggressive-mode identity of persona A and its key (illustrative fixture).
const AM_IDENTITY: &str = "vpn-a.example.test";
const AM_KEY: &str = "illustrative-a-key";
/// Main mode chooses the key by peer address, which depends on how Docker forwards the
/// container's traffic: the test persona gets this key as its default.
const MM_KEY: &str = "illustrative-main-mode-key";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    V2,
    V1Main,
    V1Aggressive,
}

struct Case {
    mode: Mode,
    proposals: &'static str,
    identity: &'static str,
    key: &'static str,
    /// The key the responder holds for that identity.
    persona_key: &'static str,
}

const CASES: &[Case] = &[
    // Persona A, first proposal: AES-CBC-256, HMAC-SHA2-256-128, PRF-SHA2-256, ECP-256.
    Case {
        mode: Mode::V2,
        proposals: "aes256-sha256-ecp256",
        identity: IDENTITY,
        key: PERSONA_KEY,
        persona_key: PERSONA_KEY,
    },
    // Persona A, second proposal: AES-GCM-16-256, PRF-SHA2-256, Curve25519.
    Case {
        mode: Mode::V2,
        proposals: "aes256gcm16-prfsha256-x25519",
        identity: IDENTITY,
        key: PERSONA_KEY,
        persona_key: PERSONA_KEY,
    },
    // Persona A, first proposal with its second choices: AES-CBC-128, SHA1, MODP-2048.
    Case {
        mode: Mode::V2,
        proposals: "aes128-sha1-modp2048",
        identity: IDENTITY,
        key: PERSONA_KEY,
        persona_key: PERSONA_KEY,
    },
    // A wrong key: still decrypted and captured, flagged as not matching.
    Case {
        mode: Mode::V2,
        proposals: "aes256-sha256-ecp256",
        identity: IDENTITY,
        key: "not-the-persona-key",
        persona_key: PERSONA_KEY,
    },
    // IKEv1 aggressive mode, AES-256 / SHA2-256 / MODP-2048.
    Case {
        mode: Mode::V1Aggressive,
        proposals: "aes256-sha256-modp2048",
        identity: AM_IDENTITY,
        key: AM_KEY,
        persona_key: AM_KEY,
    },
    // IKEv1 main mode, AES-128 / SHA1 / MODP-2048.
    Case {
        mode: Mode::V1Main,
        proposals: "aes128-sha1-modp2048",
        identity: "client-main.example.test",
        key: MM_KEY,
        persona_key: MM_KEY,
    },
    // IKEv1 main mode, persona A's second transform: 3DES / SHA1 / MODP-1024.
    Case {
        mode: Mode::V1Main,
        proposals: "3des-sha1-modp1024",
        identity: "client-main.example.test",
        key: MM_KEY,
        persona_key: MM_KEY,
    },
];

fn image_present() -> bool {
    std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn swanctl_conf(port: u16, case: &Case) -> String {
    format!(
        r#"connections {{
  rsh {{
    version = {version}{aggressive}
    remote_addrs = host.docker.internal
    remote_port = {port}
    proposals = {proposals}
    mobike = no
    local {{
      auth = psk
      id = {identity}
    }}
    remote {{
      auth = psk
      id = %any
    }}
    children {{
      rsh {{
        remote_ts = 10.99.0.0/24
        esp_proposals = {esp}
      }}
    }}
  }}
}}
secrets {{
  ike-rsh {{
    id = {identity}
    secret = "{key}"
  }}
}}
"#,
        version = if case.mode == Mode::V2 { 2 } else { 1 },
        aggressive = if case.mode == Mode::V1Aggressive {
            "\n    aggressive = yes"
        } else {
            ""
        },
        proposals = case.proposals,
        identity = case.identity,
        key = case.key,
        esp = if case.mode == Mode::V2 {
            "aes128gcm16"
        } else {
            "aes128-sha1"
        },
    )
}

/// Runs one strongSwan initiation against a fresh responder. `None` when the container could
/// not reach the responder at all.
async fn run_case(n: usize, case: &Case) -> Option<(String, Vec<IkeEvent>)> {
    let (ike, natt) = driver::bind(addr("127.0.0.1:0"), addr("127.0.0.1:0"))
        .await
        .unwrap();
    let ike_addr = ike.local_addr().unwrap();
    let natt_addr = natt.local_addr().unwrap();
    // Without NAT detection payloads (and, for IKEv1, without the NAT-T vendor ID) in the
    // answers strongSwan sees no NAT and stays on the ephemeral port instead of floating to
    // 4500, which a test may not bind.
    let mut p = persona("gateway-a");
    if let Some(v1) = p.ikev1.as_mut() {
        for t in [
            &mut v1.main_sa_response,
            &mut v1.main_ke_response,
            &mut v1.aggressive_response,
        ] {
            t.payloads
                .retain(|e| !matches!(e.payload, V1Payload::NatD(_) | V1Payload::NatTVendorId));
        }
        v1.psk.default = Some(SecretValue::Text(MM_KEY.into()));
    }
    if let Some(v2) = p.ikev2.as_mut() {
        v2.sa_init_response.payloads.retain(|e| {
            !matches!(
                e.payload,
                V2Payload::Notify {
                    notify_type: 16388 | 16389,
                    ..
                }
            )
        });
    }
    let config = ResponderConfig {
        decoy_id: "interop".into(),
        nat_t_ports: vec![natt_addr.port()],
        limits: Limits::default(),
        vendor_ids: vendor_table(),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let obs = Arc::new(CollectingObserver::new());
    let responder = Responder::new(
        Arc::new(p),
        config,
        Arc::clone(&env),
        Arc::new(RejectAll),
        obs.clone(),
    )
    .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(driver::run(
        responder,
        Arc::new(RejectAll),
        env,
        ike,
        natt,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let name = format!("rsh-proto-ike-interop-{}-{n}", std::process::id());
    let run = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--name",
            &name,
            "--cap-add",
            "NET_ADMIN",
            "--add-host",
            "host.docker.internal:host-gateway",
            "-e",
            &format!("SWANCTL_CONF={}", swanctl_conf(ike_addr.port(), case)),
            IMAGE,
        ])
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(90), run).await;
    let _ = Command::new("docker")
        .args(["rm", "-f", &name])
        .output()
        .await;
    let _ = stop_tx.send(());
    let _ = task.await;
    let out = out.expect("strongSwan finished in time").unwrap();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let events = obs.take();
    if events.is_empty() {
        eprintln!(
            "skipping: the container did not reach the responder on the host loopback\n{log}"
        );
        return None;
    }
    Some((log, events))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strongswan_initiators_against_persona_a() {
    if !image_present() {
        eprintln!("skipping: docker or image {IMAGE} not available");
        return;
    }
    for (n, case) in CASES.iter().enumerate() {
        let Some((log, events)) = run_case(n, case).await else {
            return;
        };
        let label = format!("{:?} {} / key {}", case.mode, case.proposals, case.key);
        for line in log.lines().filter(|l| {
            l.contains("selected proposal")
                || l.contains("AUTHENTICATION_FAILED")
                || l.contains("parsed ")
                || l.contains("established")
                || l.contains("does not match")
        }) {
            eprintln!("[{label}] {}", line.trim());
        }
        // strongSwan accepted the persona's answers and decrypted its refusal.
        let refusal = if case.mode == Mode::V2 {
            "received AUTHENTICATION_FAILED notify error"
        } else {
            "received AUTHENTICATION_FAILED error notify"
        };
        assert!(
            log.contains(refusal),
            "{label}: strongSwan did not decrypt the refusal\n{log}"
        );
        for bad in [
            "integrity check failed",
            "does not match",
            "verification failed",
            "invalid HASH",
            "could not decrypt",
        ] {
            assert!(!log.contains(bad), "{label}: {bad}\n{log}");
        }
        let creds = credentials(&events);
        let expect_match = case.key == case.persona_key;
        // IKEv1 initiators re-establish phase 1 when their Quick Mode goes unanswered, so a
        // mechanism may be captured more than once; every capture must be consistent.
        let all = |wanted: &str| {
            let found: Vec<_> = creds
                .iter()
                .filter(|c| {
                    matches!(&c.credential.secret,
                        CapturedSecret::ChallengeResponse { scheme, .. } if scheme == wanted)
                })
                .cloned()
                .collect();
            assert!(!found.is_empty(), "{label}: {wanted}: {creds:?}\n{log}");
            if case.mode == Mode::V2 {
                assert_eq!(found.len(), 1, "{label}: {wanted}");
            }
            for c in &found {
                assert_eq!(
                    c.credential.username.as_deref(),
                    Some(case.identity),
                    "{label}"
                );
            }
            found
        };
        match case.mode {
            Mode::V2 => {
                // The responder decrypted IKE_AUTH and captured the attempt; the audit line
                // verifies with the key strongSwan used, and only with it.
                let c = &all("ikev2-psk")[0];
                assert_eq!(c.matches_persona_key, Some(expect_match), "{label}");
                let line = crackable(c);
                assert_eq!(
                    ikev2::check_psk_line(&line, case.key.as_bytes()),
                    Some(true),
                    "{label}"
                );
                assert_eq!(
                    ikev2::check_psk_line(&line, b"some other key"),
                    Some(false),
                    "{label}"
                );
            }
            Mode::V1Aggressive => {
                // strongSwan verified HASH_R and established phase 1 (it then sent HASH_I).
                assert!(log.contains("established"), "{label}\n{log}");
                // The captures of the first message: each line verifies with the persona key.
                for c in all("ike-aggressive-psk") {
                    let line = crackable(&c);
                    let key = case.persona_key.as_bytes();
                    assert_eq!(
                        ikev1::check_psk_crack_line(&line, HashAlg::Sha256, key),
                        Some(true),
                        "{label}"
                    );
                    assert_eq!(
                        ikev1::check_psk_crack_line(&line, HashAlg::Sha256, b"some other key"),
                        Some(false),
                        "{label}"
                    );
                }
                // strongSwan's HASH_I verified with the persona key.
                for c in all("ike-aggressive-psk-initiator") {
                    assert_eq!(c.matches_persona_key, Some(true), "{label}");
                }
            }
            Mode::V1Main => {
                // The identity message decrypted with the derived keys and its HASH_I verified.
                for c in all("ike-main-psk") {
                    assert_eq!(c.matches_persona_key, Some(true), "{label}");
                }
            }
        }
        // No anomaly from a conforming initiator, except, for IKEv1, its Quick Mode
        // retransmission arriving after the refusal closed phase 1 (an SA no longer known).
        let anomalies: Vec<_> = events
            .iter()
            .filter(|e| match e {
                IkeEvent::Anomaly(a) => {
                    !(case.mode != Mode::V2
                        && a.detail
                            == AnomalyDetail::Protocol {
                                anomaly: ProtocolAnomaly::UnknownSa,
                            })
                }
                _ => false,
            })
            .collect();
        assert!(anomalies.is_empty(), "{label}: {anomalies:?}");
    }
}
