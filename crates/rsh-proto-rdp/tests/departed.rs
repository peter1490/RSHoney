//! A client that sends everything and leaves: what it had sent is read and recorded, not
//! answered, and its password is not put to the policy.

mod common;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_rdp::{CredentialSource, DisconnectReason, RdpEvent, RdpSummary};

const TLS: &str = "illustrative-windows-server-tls";

/// Everything a client sends from the MCS connect to its Client Info PDU.
fn login(password: &str) -> Vec<u8> {
    let mut script = connect_initial(1);
    script.extend(erect_domain());
    script.extend(attach_user());
    for channel in [1007u16, 1003, 1004, 1005, 1006] {
        script.extend(channel_join(1007, channel));
    }
    script.extend(send_data_request(
        1007,
        1003,
        &client_info_pdu("CORP", HONEY_USER, password),
    ));
    script
}

/// Sends the connection request, reads its answer, writes `script` in one go and leaves.
async fn leave(
    persona: rsh_proto_rdp::persona::RdpPersona,
    script: &[u8],
) -> (Vec<RdpEvent>, RdpSummary) {
    let rec = Recorder::new();
    let (mut c, server) = start(persona, rec.clone());
    c.send(&connection_request(Some("alice"), Some(0x01))).await;
    c.read_tpkt().await;
    c.send(script).await;
    drop(c);
    let summary = server.await.expect("task").expect("session");
    (rec.events(), summary)
}

#[tokio::test]
async fn the_client_info_of_a_client_that_left_is_recorded_without_a_decision() {
    let (events, summary) = leave(persona(TLS), &login(HONEY_PASSWORD)).await;
    let creds: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            RdpEvent::Credential {
                source: CredentialSource::ClientInfo,
                credential,
                decision,
            } => Some((credential.clone(), decision.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(creds.len(), 1, "{events:?}");
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::Plaintext {
            password: HONEY_PASSWORD.to_owned()
        }
    );
    // The reply to the first PDU found the client gone: the policy was not asked.
    assert_eq!(creds[0].1, None);
    assert_eq!(summary.authenticated_principal, None);
    assert!(
        matches!(summary.disconnect, DisconnectReason::Io { .. }),
        "{:?}",
        summary.disconnect
    );
    let lost = events
        .iter()
        .position(|e| matches!(e, RdpEvent::Unanswered { .. }))
        .expect("an Unanswered event");
    let info = events
        .iter()
        .position(|e| matches!(e, RdpEvent::ClientInfo { .. }))
        .expect("a ClientInfo event");
    assert!(lost < info);
}

#[tokio::test]
async fn a_pdu_cut_off_by_the_close_is_reported() {
    let mut script = connect_initial(1);
    let tail = attach_user();
    script.extend_from_slice(&tail[..tail.len() - 2]);
    let (events, _) = leave(persona(TLS), &script).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            RdpEvent::Anomaly { kind, .. } if kind == "truncated_pdu"
        )),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_persona_without_close_grace_reads_nothing_more() {
    let mut p = persona(TLS);
    p.limits.close_grace_ms = 0;
    let (events, summary) = leave(p, &login(HONEY_PASSWORD)).await;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RdpEvent::Unanswered { .. } | RdpEvent::ClientInfo { .. })),
        "{events:?}"
    );
    assert!(matches!(summary.disconnect, DisconnectReason::Io { .. }));
}

#[tokio::test]
async fn the_byte_budget_bounds_what_is_read_from_a_client_that_left() {
    let mut p = persona(TLS);
    p.limits.close_grace_bytes = 16;
    let (events, _) = leave(p, &login(HONEY_PASSWORD)).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Unanswered { .. })),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RdpEvent::ClientInfo { .. })),
        "{events:?}"
    );
}
