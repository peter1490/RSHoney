//! Interoperability with Node's TLS client, whose bundled OpenSSL (3.5 and later) speaks the
//! ML-KEM hybrid groups. Each test skips (passes with a note) without a suitable Node.

mod common;

use common::peers::node_client;
use common::{After, Outcome, Server, persona, pki, with_psk_resumption};
use rsh_tls::codes::{NamedGroup, ProtocolVersion};
use rsh_tls::persona::{HelloRequestRule, RenegotiationPolicy};
use rsh_tls::{HandshakeInfo, RenegotiationOutcome, TlsPersona};
use serde_json::{Value, json};

const X25519_MLKEM768: u16 = 0x11ec;
const SECP256R1_MLKEM768: u16 = 0x11eb;
const SECP384R1_MLKEM1024: u16 = 0x11ed;

fn interop() -> TlsPersona {
    persona("illustrative-interop.yaml")
}

/// Runs Node against `server`; `None` when the test is to be skipped.
async fn node(server: &Server, need: (u32, u32), config: Value) -> Option<Vec<Value>> {
    let port = server.port();
    match tokio::task::spawn_blocking(move || node_client(port, need, config)).await {
        Ok(r) => r,
        Err(e) => panic!("node thread: {e}"),
    }
}

/// The server's view of one connection that Node reported as successful.
async fn served(server: &mut Server, report: &Value) -> (HandshakeInfo, Outcome) {
    assert_eq!(report["echoed"], true, "{report}");
    let o = server.next(&report.to_string()).await;
    let info = match &o.result {
        Ok(i) => i.clone(),
        Err(e) => panic!("server: {:?}; node: {report}", e.kind),
    };
    (info, o)
}

#[tokio::test]
async fn ml_kem_hybrid_groups() {
    for (name, code, share_len) in [
        ("X25519MLKEM768", X25519_MLKEM768, 1184 + 32),
        ("SecP256r1MLKEM768", SECP256R1_MLKEM768, 65 + 1184),
        ("SecP384r1MLKEM1024", SECP384R1_MLKEM1024, 97 + 1568),
    ] {
        let mut p = interop();
        p.groups = vec![NamedGroup(code)];
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let Some(report) = node(&server, (3, 5), json!({ "groups": name })).await else {
            return;
        };
        // Data came back, so both sides derived the same secret.
        let (info, _) = served(&mut server, &report[0]).await;
        assert_eq!(info.version, ProtocolVersion::TLS13);
        assert_eq!(info.group, Some(NamedGroup(code)), "{name}");
        assert!(!info.hello_retry, "{name}");
        let share = &info.client_hello.key_shares[0];
        assert_eq!(share.group, NamedGroup(code));
        assert_eq!(share.key_exchange.len(), share_len, "{name}");
    }
}

#[tokio::test]
async fn hello_retry_to_an_ml_kem_hybrid() {
    for (offered, code) in [
        ("X25519:SecP256r1MLKEM768", SECP256R1_MLKEM768),
        ("P-256:SecP384r1MLKEM1024", SECP384R1_MLKEM1024),
        ("P-384:X25519MLKEM768", X25519_MLKEM768),
    ] {
        let mut p = interop();
        p.groups = vec![NamedGroup(code)];
        p.hello_retry.cookie_len = 24;
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let Some(report) = node(&server, (3, 5), json!({ "groups": offered })).await else {
            return;
        };
        let (info, _) = served(&mut server, &report[0]).await;
        assert!(info.hello_retry, "{offered}");
        assert_eq!(info.group, Some(NamedGroup(code)), "{offered}");
    }
}

#[tokio::test]
async fn tls12_resumption_and_renegotiation() {
    let mut p = interop();
    p.sessions.tls12_tickets = true;
    p.sessions.tls12_ticket_resumption = true;
    p.sessions.tls12_renew_ticket_on_resumption = true;
    p.post_handshake.client_renegotiation = RenegotiationPolicy::Secure;
    let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
    let config = json!({ "maxVersion": "TLSv1.2", "connections": 3, "renegotiate": 2 });
    let Some(report) = node(&server, (3, 0), config).await else {
        return;
    };
    assert_eq!(report.len(), 3);
    for (i, r) in report.iter().enumerate() {
        assert_eq!(r["reused"], i > 0, "connection {i}: {r}");
        assert_eq!(r["renegotiations"], 2, "{r}");
        let (info, o) = served(&mut server, r).await;
        assert_eq!(info.resumed, i > 0, "connection {i}");
        assert_eq!(o.renegotiations.len(), 2);
        assert_eq!(o.received, b"ping\nping\nping\n");
    }
}

#[tokio::test]
async fn tls12_renegotiation_the_server_asks_for() {
    for after_client_bytes in [0, 5] {
        let mut p = interop();
        p.post_handshake.hello_request = Some(HelloRequestRule { after_client_bytes });
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let config = json!({ "maxVersion": "TLSv1.2", "awaitRequest": true });
        let Some(report) = node(&server, (3, 0), config).await else {
            return;
        };
        assert_eq!(report[0]["renegotiations"], 1, "{}", report[0]);
        let (_, o) = served(&mut server, &report[0]).await;
        assert_eq!(o.renegotiations.len(), 1);
        assert!(o.renegotiations[0].server_requested);
        assert!(
            matches!(
                o.renegotiations[0].outcome,
                RenegotiationOutcome::Completed { secure: true, .. }
            ),
            "{:?}",
            o.renegotiations
        );
        assert_eq!(o.received, b"ping\nping\n");
    }
}

#[tokio::test]
async fn tls13_resumption_with_classic_and_hybrid_groups() {
    for (name, code) in [("X25519", 29), ("X25519MLKEM768", X25519_MLKEM768)] {
        let mut p = with_psk_resumption(interop());
        p.groups = vec![NamedGroup(code)];
        let mut server = Server::start(p, pki().identity.clone(), After::Echo).await;
        let config = json!({ "groups": name, "minVersion": "TLSv1.3", "connections": 3 });
        let Some(reports) = node(&server, (3, 5), config).await else {
            return;
        };
        for (i, report) in reports.iter().enumerate() {
            let (info, _) = served(&mut server, report).await;
            assert_eq!(report["reused"], i > 0, "{name}: {report}");
            assert_eq!(info.resumed, i > 0, "{name}");
            assert_eq!(info.group, Some(NamedGroup(code)), "{name}");
        }
        assert_eq!(reports.len(), 3);
    }
}
