//! The identification line and the KEXINIT sent are exactly the persona's, for two
//! different illustrative personas.

mod common;

use std::sync::Arc;
use std::time::Duration;

use rsh_proto_ssh::SshPersona;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// Independent encoding of the KEXINIT fields after the cookie.
fn expected_kexinit_tail(p: &SshPersona) -> Vec<u8> {
    let k = &p.kexinit;
    let mut out = Vec::new();
    for list in [
        &k.kex_algorithms,
        &k.server_host_key_algorithms,
        &k.encryption_client_to_server,
        &k.encryption_server_to_client,
        &k.mac_client_to_server,
        &k.mac_server_to_client,
        &k.compression_client_to_server,
        &k.compression_server_to_client,
        &k.languages_client_to_server,
        &k.languages_server_to_client,
    ] {
        let joined = list.join(",");
        out.extend_from_slice(&(joined.len() as u32).to_be_bytes());
        out.extend_from_slice(joined.as_bytes());
    }
    out.push(u8::from(k.first_kex_packet_follows));
    out.extend_from_slice(&k.reserved.to_be_bytes());
    out
}

/// A plaintext binary packet with zero padding.
fn plain_packet(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - (payload.len() + 5) % 8;
    if pad < 4 {
        pad += 8;
    }
    let len = (payload.len() + pad + 1) as u32;
    let mut out = len.to_be_bytes().to_vec();
    out.push(pad as u8);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

fn client_kexinit() -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend_from_slice(&[7u8; 16]);
    for list in [
        "curve25519-sha256",
        "ssh-ed25519",
        "aes128-ctr",
        "aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        p.extend_from_slice(&(list.len() as u32).to_be_bytes());
        p.extend_from_slice(list.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&0u32.to_be_bytes());
    p
}

async fn read_exact_timeout(io: &mut DuplexStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut buf))
        .await
        .expect("server answered in time")
        .expect("read");
    buf
}

async fn read_line(io: &mut DuplexStream) -> Vec<u8> {
    let mut line = Vec::new();
    loop {
        let b = read_exact_timeout(io, 1).await;
        line.push(b[0]);
        if b[0] == b'\n' {
            return line;
        }
    }
}

/// Connects, sends the client identification (and a client KEXINIT first when
/// `send_kexinit`), and returns `(lines before the packet, KEXINIT packet bytes, payload)`.
async fn capture(persona: SshPersona, send_kexinit: bool) -> (Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let handler = common::TestHandler::new(common::host_keys());
    let task = tokio::spawn(rsh_proto_ssh::serve_connection(
        server,
        rsh_base::ConnInfo::for_test(),
        Arc::new(persona),
        handler,
        Arc::new(rsh_base::TestEnv::default()),
    ));
    client
        .write_all(b"SSH-2.0-KexinitProbe_1.0\r\n")
        .await
        .expect("write");
    if send_kexinit {
        client
            .write_all(&plain_packet(&client_kexinit()))
            .await
            .expect("write");
    }
    let mut lines = Vec::new();
    loop {
        let line = read_line(&mut client).await;
        let is_id = line.starts_with(b"SSH-");
        lines.push(line);
        if is_id {
            break;
        }
    }
    let len_bytes = read_exact_timeout(&mut client, 4).await;
    let len = u32::from_be_bytes(len_bytes.clone().try_into().expect("4 bytes")) as usize;
    let body = read_exact_timeout(&mut client, len).await;
    let pad = body[0] as usize;
    let payload = body[1..len - pad].to_vec();
    let mut packet = len_bytes;
    packet.extend_from_slice(&body);
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    (lines, packet, payload)
}

#[tokio::test]
async fn modern_persona_kexinit_is_exact() {
    let persona = common::fixture("illustrative-modern.yaml");
    let (lines, _packet, payload) = capture(persona.clone(), false).await;
    assert_eq!(
        lines,
        vec![b"SSH-2.0-ExampleSSH_9.0 Illustrative-1\r\n".to_vec()]
    );
    assert_eq!(payload[0], 20, "first packet is KEXINIT");
    assert_eq!(payload[17..], expected_kexinit_tail(&persona)[..]);
}

#[tokio::test]
async fn legacy_persona_kexinit_is_exact_and_waits_for_client() {
    let persona = common::fixture("illustrative-legacy-appliance.yaml");
    let (lines, packet, payload) = capture(persona.clone(), true).await;
    assert_eq!(
        lines,
        vec![
            b"Example appliance management interface (illustrative)\r\n".to_vec(),
            b"SSH-2.0-ExampleAppliance_7.1\r\n".to_vec(),
        ]
    );
    assert_eq!(payload[0], 20);
    assert_eq!(payload[17..], expected_kexinit_tail(&persona)[..]);
    // Persona asks for zero padding before encryption.
    let pad = packet[4] as usize;
    assert!(packet[packet.len() - pad..].iter().all(|b| *b == 0));
    // Two different personas really produce different proposals.
    let modern = common::fixture("illustrative-modern.yaml");
    assert_ne!(
        expected_kexinit_tail(&modern),
        expected_kexinit_tail(&persona)
    );
}

#[tokio::test]
async fn legacy_persona_sends_nothing_binary_before_client_kexinit() {
    let persona = common::fixture("illustrative-legacy-appliance.yaml");
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let handler = common::TestHandler::new(common::host_keys());
    let _task = tokio::spawn(rsh_proto_ssh::serve_connection(
        server,
        rsh_base::ConnInfo::for_test(),
        Arc::new(persona),
        handler,
        Arc::new(rsh_base::TestEnv::default()),
    ));
    client.write_all(b"SSH-2.0-Probe\r\n").await.expect("write");
    let _ = read_line(&mut client).await;
    let _ = read_line(&mut client).await;
    let mut b = [0u8; 1];
    let more = tokio::time::timeout(Duration::from_millis(300), client.read(&mut b)).await;
    assert!(more.is_err(), "server must wait for the client's KEXINIT");
}

#[tokio::test]
async fn invalid_client_line_gets_persona_text() {
    let persona = common::fixture("illustrative-modern.yaml");
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let handler = common::TestHandler::new(common::host_keys());
    let task = tokio::spawn(rsh_proto_ssh::serve_connection(
        server,
        rsh_base::ConnInfo::for_test(),
        Arc::new(persona),
        handler.clone(),
        Arc::new(rsh_base::TestEnv::default()),
    ));
    client
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .await
        .expect("write");
    let mut all = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut all)).await;
    let text = String::from_utf8_lossy(&all);
    assert!(text.starts_with("SSH-2.0-ExampleSSH_9.0 Illustrative-1\r\n"));
    assert!(
        text.ends_with("Invalid SSH identification string (illustrative)\r\n"),
        "{text}"
    );
    let summary = task.await.expect("join").expect("ok");
    assert!(matches!(
        summary.end,
        Some(rsh_proto_ssh::EndReason::ServerClosed { .. })
    ));
    assert!(handler.events().iter().any(|e| matches!(
        e,
        rsh_proto_ssh::SshEvent::Anomaly {
            kind: rsh_proto_ssh::AnomalyKind::BadIdentification,
            ..
        }
    )));
}
