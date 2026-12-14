//! Real TLS 1.3 (rustls): the key log reaches the recorder, the wire capture holds encrypted
//! records with the secrets embedded, the clear-text capture holds the application bytes.

mod common;
mod tls_support;

use common::*;
use rsh_recorder::pcapng::SECRETS_TYPE_TLS_KEY_LOG;
use rsh_recorder::*;

#[tokio::test]
async fn real_tls_session_is_captured_in_both_layers() {
    let (rec, sink, _obs, _env) = recorder();
    let request = b"GET /owa/auth/logon.aspx HTTP/1.1\r\nHost: decoy.example.test\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let run = tls_support::run_tls_session(&rec, request, response).await;
    let m = &run.done.manifest;
    // TLS 1.3 logs at least the four traffic secrets.
    assert!(run.key_lines_accepted >= 4, "{}", run.key_lines_accepted);
    assert_eq!(m.key_log_lines_rejected, 0);
    let keylog = artifact_bytes(&sink, m, "keylog.txt").unwrap();
    let text = String::from_utf8(keylog.clone()).unwrap();
    assert!(text.contains("CLIENT_HANDSHAKE_TRAFFIC_SECRET "));
    assert!(text.contains("SERVER_TRAFFIC_SECRET_0 "));

    let wire = parse_pcapng(&artifact_bytes(&sink, m, "wire.pcapng").unwrap());
    assert_eq!(wire.secrets, vec![(SECRETS_TYPE_TLS_KEY_LOG, keylog)]);
    let wc = tcp_conversations(&wire).into_values().next().unwrap();
    assert_eq!(
        wc.c2s[0], 0x16,
        "wire stream starts with a TLS handshake record"
    );
    assert!(!wc.c2s.windows(request.len()).any(|w| w == request));
    assert!(wc.holes.is_empty());

    let plain = parse_pcapng(&artifact_bytes(&sink, m, "plaintext.pcapng").unwrap());
    let pc = tcp_conversations(&plain).into_values().next().unwrap();
    assert_eq!(pc.c2s, request);
    assert_eq!(pc.s2c, response);

    assert_eq!(m.streams[1].parent, Some(m.streams[0].id));
    assert_eq!(m.streams[1].layer, Layer::Plaintext);
    let checks = verify_artifacts(m, &sink).await.unwrap();
    assert!(checks.iter().all(|c| c.status == ArtifactStatus::Intact));
}
