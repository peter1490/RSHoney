//! Persona options that make the server refuse, split or choose as a stricter stack does:
//! record sizes after `max_fragment_length`, group tuples, anonymous suites, hello oddities and
//! plain requests. What each option reproduces was measured against the lab's references; these
//! tests pin what the engine does with the option, not what a product does.

use std::process::Stdio;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::codes::{NamedGroup, ProtocolVersion};
use crate::codes::{content, ext, hs};
use crate::persona::{
    ExtensionRule, FirstByteRule, HttpMethodRules, Preference, PrefixedReaction, Reaction,
    TlsPersona,
};
use crate::scenario_tests::*;
use crate::testclient::*;

/// Everything the server writes in answer to `bytes`, until it closes.
async fn answer(server: &Server, bytes: &[u8]) -> Vec<u8> {
    let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = server.start(theirs);
    let mut out = Vec::new();
    within("answer", async {
        let _ = ours.write_all(bytes).await;
        let _ = ours.shutdown().await;
        let _ = ours.read_to_end(&mut out).await;
    })
    .await;
    drop(ours);
    within("server", task).await.expect("server task");
    out
}

/// `(type, version, length)` of each record.
fn records(mut bytes: &[u8]) -> Vec<(u8, u16, usize)> {
    let mut out = Vec::new();
    while let Some((head, rest)) = bytes.split_first_chunk::<5>() {
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        out.push((head[0], u16::from_be_bytes([head[1], head[2]]), len));
        bytes = rest.get(len..).unwrap_or(&[]);
    }
    out
}

fn alert_of(bytes: &[u8]) -> Option<(u16, u8, u8)> {
    match bytes {
        [content::ALERT, a, b, 0, 2, level, description] => {
            Some((u16::from_be_bytes([*a, *b]), *level, *description))
        }
        _ => None,
    }
}

fn acknowledging_fragments() -> TlsPersona {
    let mut persona = interop();
    let rule = ExtensionRule::new(ext::MAX_FRAGMENT_LENGTH);
    persona.server_hello.tls12_extensions.push(rule.clone());
    persona.encrypted_extensions.insert(1, rule);
    persona
}

fn with_fragment(hello: Hello, code: u8) -> Hello {
    hello.set((ext::MAX_FRAGMENT_LENGTH, vec![code]))
}

#[tokio::test]
async fn an_acknowledged_max_fragment_length_splits_the_handshake_too() {
    let client = Client13::new();
    let server = Server::new(acknowledging_fragments());
    for (hello, most) in [
        (with_fragment(Hello::tls12(&[SUITE]), 1), 512),
        (with_fragment(client.hello(), 1), 512 + 17),
        (with_fragment(client.hello(), 2), 1024 + 17),
    ] {
        let flight = records(&answer(&server, &hello.record()).await);
        let largest = flight.iter().map(|r| r.2).max().unwrap_or(0);
        assert_eq!(largest, most, "{flight:?}");
    }
    // A server that does not acknowledge the extension keeps its own sizes.
    let server = Server::new(interop());
    let hello = with_fragment(Hello::tls12(&[SUITE]), 1);
    let flight = records(&answer(&server, &hello.record()).await);
    assert!(flight.iter().any(|r| r.2 > 512), "{flight:?}");
}

/// A client that asks for small fragments gets a flight it can take.
#[tokio::test]
async fn openssl_completes_a_handshake_in_small_fragments() {
    let Some((tool, _)) = crate::openssl_tests::openssl() else {
        eprintln!("SKIP: no OpenSSL 3.0 or 3.5 command line");
        return;
    };
    let server = Server::new(acknowledging_fragments());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    for version in ["-tls1_2", "-tls1_3"] {
        let mut child = tokio::process::Command::new(&tool)
            .args(["s_client", version, "-maxfraglen", "512", "-brief"])
            .args(["-servername", "localhost", "-connect"])
            .arg(format!("127.0.0.1:{port}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("s_client");
        let (stream, _) = within("accept", listener.accept()).await.expect("accept");
        let task = server.start(stream);
        let mut stdin = child.stdin.take().expect("stdin");
        let _ = stdin.write_all(b"ping\n").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        drop(stdin);
        let out = within("s_client", child.wait_with_output())
            .await
            .expect("output");
        let served = within("server", task).await.expect("server task");
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(
            served.handshake.is_ok(),
            "{version}: {:?}\n{log}",
            served.handshake.err().map(|e| e.kind)
        );
        assert!(log.contains("CONNECTION ESTABLISHED"), "{version}: {log}");
        assert_eq!(served.received, b"ping\n", "{version}: {log}");
    }
}

#[tokio::test]
async fn an_invalid_fragment_code_is_refused_only_when_the_persona_says() {
    let hello = with_fragment(Hello::tls12(&[SUITE]), 5).record();
    let mut persona = acknowledging_fragments();
    let out = answer(&Server::new(persona.clone()), &hello).await;
    assert_eq!(out.first(), Some(&content::HANDSHAKE));
    persona.reactions.invalid_max_fragment_length = Some(Reaction::alert(47));
    let out = answer(&Server::new(persona), &hello).await;
    assert_eq!(alert_of(&out).map(|a| a.2), Some(47), "{out:02x?}");
}

/// The group of the first ServerHello or HelloRetryRequest answering `hello`, and whether it
/// asks for a retry.
async fn selected(server: &Server, hello: &Hello) -> (u16, bool) {
    let out = answer(server, &hello.record()).await;
    let body = out.get(9..).expect("a hello");
    let retry = body.get(2..34) == Some(&crate::tls13::HRR_RANDOM[..]);
    let session = usize::from(body[34]);
    let mut at = 35 + session + 3;
    let total = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    let end = at + 2 + total;
    at += 2;
    while at + 4 <= end {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        if kind == ext::KEY_SHARE {
            return (u16::from_be_bytes([body[at + 4], body[at + 5]]), retry);
        }
        at += 4 + len;
    }
    panic!("no key_share in {body:02x?}");
}

fn offering(groups: &[u16], shared: &[u16]) -> Hello {
    let share = [9u8; 32];
    let p256 = crate::kx::Ephemeral::generate(23, &rsh_base::TestEnv::new(T0, 3))
        .expect("p256")
        .public;
    let p384 = crate::kx::Ephemeral::generate(24, &rsh_base::TestEnv::new(T0, 4))
        .expect("p384")
        .public;
    let shares: Vec<(u16, &[u8])> = shared
        .iter()
        .map(|g| match g {
            23 => (*g, p256.as_slice()),
            24 => (*g, p384.as_slice()),
            _ => (*g, &share[..]),
        })
        .collect();
    Hello::tls13(&[SUITE13], &shares).set(supported_groups(groups))
}

#[tokio::test]
async fn group_tuples_decide_between_a_share_and_a_retry() {
    let mut persona = interop();
    persona.groups = vec![NamedGroup(29), NamedGroup(23), NamedGroup(24)];
    persona.group_preference = Preference::Server;
    persona.group_tuples = vec![vec![NamedGroup(29), NamedGroup(23)], vec![NamedGroup(24)]];
    persona.equal_group_preference = Some(Preference::Client);
    persona.hello_retry.prefer_server_group = true;
    let server = Server::new(persona.clone());
    // A share of the best tuple is used although it is not the first group.
    assert_eq!(
        selected(&server, &offering(&[29, 23], &[23])).await,
        (23, false)
    );
    // Within the tuple the client's share order counts.
    assert_eq!(
        selected(&server, &offering(&[29, 23], &[23, 29])).await,
        (23, false)
    );
    // A share of a lower tuple does not spare the retry, which asks for the client's first.
    assert_eq!(
        selected(&server, &offering(&[23, 29, 24], &[24])).await,
        (23, true)
    );
    // A client without any group of the best tuple is served from the next.
    assert_eq!(
        selected(&server, &offering(&[24], &[24])).await,
        (24, false)
    );

    persona.equal_group_preference = None;
    let server = Server::new(persona.clone());
    assert_eq!(
        selected(&server, &offering(&[23, 29], &[23, 29])).await,
        (29, false)
    );
    assert_eq!(
        selected(&server, &offering(&[23, 29, 24], &[24])).await,
        (29, true)
    );

    persona.group_tuples.push(vec![NamedGroup(30)]);
    assert!(persona.validate().is_err(), "a group that is not listed");
}

#[tokio::test]
async fn supported_groups_can_be_left_out_for_the_preferred_group() {
    let mut persona = interop();
    persona.groups = vec![NamedGroup(29), NamedGroup(23)];
    persona.omit_supported_groups_if_preferred = true;
    let client = Client13::new();
    let server = Server::new(persona.clone());
    let preferred = run13(&server, &client.offer(client.hello(), None)).await;
    // The message: header, block length, then `type, length, body` for each extension.
    let groups = |run: &Run13| {
        let mut block = run.done().encrypted_extensions.get(6..).unwrap_or(&[]);
        while let Some((head, rest)) = block.split_first_chunk::<4>() {
            if u16::from_be_bytes([head[0], head[1]]) == ext::SUPPORTED_GROUPS {
                return true;
            }
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            block = rest.get(len..).unwrap_or(&[]);
        }
        false
    };
    assert!(!groups(&preferred));
    persona.groups = vec![NamedGroup(23), NamedGroup(29)];
    persona.hello_retry.prefer_server_group = false;
    let server = Server::new(persona);
    let other = run13(&server, &client.offer(client.hello(), None)).await;
    assert!(groups(&other));
}

#[tokio::test]
async fn an_anonymous_suite_sends_no_certificate_and_signs_nothing() {
    for suite in [0x0034u16, 0x00a6, 0xc018, 0xc019] {
        let mut persona = interop();
        persona.cipher_suites.push(crate::codes::CipherSuite(suite));
        persona.dhe = Some(yaml("{ params: { mode: named, group: ffdhe2048 } }"));
        let out = answer(&Server::new(persona), &Hello::tls12(&[suite]).record()).await;
        let flight: Vec<u8> = {
            let mut handshake = Vec::new();
            let mut rest = out.as_slice();
            while let Some((head, tail)) = rest.split_first_chunk::<5>() {
                let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
                handshake.extend_from_slice(&tail[..len]);
                rest = &tail[len..];
            }
            handshake
        };
        let mut types = Vec::new();
        let mut messages = flight.as_slice();
        while let Some((head, tail)) = messages.split_first_chunk::<4>() {
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            types.push((head[0], tail[..len].to_vec()));
            messages = &tail[len..];
        }
        let kinds: Vec<u8> = types.iter().map(|t| t.0).collect();
        assert_eq!(
            kinds,
            [
                hs::SERVER_HELLO,
                hs::SERVER_KEY_EXCHANGE,
                hs::SERVER_HELLO_DONE
            ],
            "{suite:04x}"
        );
        // ECDH parameters alone: curve type, curve and point, no signature after them.
        if suite >= 0xc000 {
            let body = &types[1].1;
            assert_eq!(body.len(), 4 + usize::from(body[3]), "{suite:04x}");
        }
    }
}

#[tokio::test]
async fn a_certificate_without_a_usable_signature_can_serve_no_suite() {
    let mut persona = interop();
    persona.signature_schemes = vec![yaml("rsa_pss_rsae_sha256")];
    persona.versions = vec![ProtocolVersion(0x0303)];
    persona.cipher_suites = vec![crate::codes::CipherSuite(0x009c)];
    let hello = Hello::tls12(&[0x009c])
        .set((ext::SIGNATURE_ALGORITHMS, vec16(&u16s(&[0x0403]))))
        .record();
    let out = answer(&Server::new(persona.clone()), &hello).await;
    assert_eq!(out.first(), Some(&content::HANDSHAKE));
    persona.tls12_certificate_needs_signature = true;
    let out = answer(&Server::new(persona), &hello).await;
    assert_eq!(alert_of(&out).map(|a| a.2), Some(40), "{out:02x?}");
}

#[tokio::test]
async fn hello_oddities_are_refused_only_when_the_persona_says() {
    let twice = |t: u16| {
        let mut hello = Hello::tls12(&[SUITE]).without(t);
        hello.extensions.push((t, Vec::new()));
        hello.extensions.push((t, Vec::new()));
        hello
    };
    let entry = |kind: u8, name: &[u8]| [&[kind][..], &vec16(name)].concat();
    let sni_list = |entries: &[Vec<u8>]| (ext::SERVER_NAME, vec16(&entries.concat()));
    let mut trailing = Hello::tls12(&[SUITE]).encode();
    trailing.extend_from_slice(b"zz");
    let length = trailing.len() - 4;
    trailing[1..4].copy_from_slice(&u32::try_from(length).expect("short").to_be_bytes()[1..]);
    let tls12 = || Hello::tls12(&[SUITE]);
    // (hello, rule to set, the alert it then draws)
    type Set = fn(&mut TlsPersona, Reaction);
    let cases: Vec<(Vec<u8>, Set, u8)> = vec![
        (
            twice(ext::EXTENDED_MASTER_SECRET).record(),
            |p, r| p.reactions.duplicate_extension = Some(r),
            47,
        ),
        (
            record(content::HANDSHAKE, 0x0301, &trailing),
            |p, r| p.reactions.trailing_hello_bytes = Some(r),
            50,
        ),
        (
            tls12().set(supported_groups(&[])).record(),
            |p, r| p.reactions.empty_extension_list = Some(r),
            50,
        ),
        (
            tls12().set(sni_list(&[entry(1, b"abc")])).record(),
            |p, r| p.reactions.server_name_list = Some(r),
            50,
        ),
        (
            tls12()
                .set(sni_list(&[entry(0, b"abc"), entry(0, b"abc")]))
                .record(),
            |p, r| p.reactions.server_name_list = Some(r),
            50,
        ),
        (
            tls12().set(sni_list(&[entry(0, b"a\0b")])).record(),
            |p, r| p.reactions.server_name_value = Some(r),
            112,
        ),
        (
            tls12().set(sni_list(&[entry(0, &[b'a'; 300])])).record(),
            |p, r| p.reactions.server_name_value = Some(r),
            112,
        ),
        (
            record(content::HANDSHAKE, 0x0301, &[1, 0xff, 0xff, 0xff, 0]),
            |p, r| p.reactions.oversized_message = Some(r),
            47,
        ),
    ];
    for (n, (hello, set, description)) in cases.into_iter().enumerate() {
        let mut persona = interop();
        set(&mut persona, Reaction::alert(description));
        let out = answer(&Server::new(persona), &hello).await;
        assert_eq!(alert_of(&out).map(|a| a.2), Some(description), "case {n}");
    }
    // An unknown type sent twice is accepted when the persona says so.
    let unknown = twice(0x7777).record();
    let mut persona = interop();
    let out = answer(&Server::new(persona.clone()), &unknown).await;
    assert_eq!(alert_of(&out).map(|a| a.2), Some(50));
    persona.reactions.duplicate_unknown_extension = Some(Reaction::Continue);
    let out = answer(&Server::new(persona.clone()), &unknown).await;
    assert_eq!(out.first(), Some(&content::HANDSHAKE), "{out:02x?}");
    // A known type sent twice stays refused.
    let out = answer(
        &Server::new(persona),
        &twice(ext::EXTENDED_MASTER_SECRET).record(),
    )
    .await;
    assert_eq!(out.first(), Some(&content::ALERT));
}

#[tokio::test]
async fn alerts_after_the_hello_and_changed_record_versions_can_be_answered() {
    let mut persona = interop();
    persona.reactions.malformed_alert = Some(Reaction::alert(10));
    persona.reactions.unknown_alert_level = Some(Reaction::alert(47));
    persona.reactions.record_version_change = Some(Reaction::alert(70));
    let server = Server::new(persona);
    let hello = Hello::tls12(&[SUITE]).record();
    for (second, description) in [
        (record(content::ALERT, 0x0303, &[2]), 10),
        (record(content::ALERT, 0x0303, &[]), 10),
        (record(content::ALERT, 0x0303, &[3, 112]), 47),
        (record(content::HANDSHAKE, 0x0301, &[16, 0, 0, 1, 0]), 70),
    ] {
        let out = answer(&server, &[hello.clone(), second].concat()).await;
        let last = records(&out).pop().expect("records");
        assert_eq!(last, (content::ALERT, 0x0303, 2), "{description}");
        assert_eq!(out.last(), Some(&description));
    }
}

/// The record version of the alert that answers a first record, by its type and version.
#[tokio::test]
async fn an_alert_answering_a_first_record_carries_its_version() {
    let mut persona = interop();
    let server = Server::new(persona.clone());
    for (ctype, version, want) in [
        (content::APPLICATION_DATA, 0x0302, 0x0302),
        (content::APPLICATION_DATA, 0x0304, 0x0303),
        (content::CHANGE_CIPHER_SPEC, 0x0301, 0x0301),
    ] {
        let out = answer(&server, &record(ctype, version, &[1])).await;
        assert_eq!(
            alert_of(&out).map(|a| a.0),
            Some(want),
            "{ctype} {version:04x}"
        );
    }
    // A handshake header refused before any hello is read.
    persona.records.initial_record_version = crate::persona::RecordVersionRule::ClientHello;
    let huge = record(content::HANDSHAKE, 0x0301, &[1, 0xff, 0xff, 0xff, 0]);
    let out = answer(&Server::new(persona.clone()), &huge).await;
    assert_eq!(alert_of(&out).map(|a| a.0), Some(0x0301));
    persona.records.unread_hello_alert_version = Some(ProtocolVersion(0x0303));
    let out = answer(&Server::new(persona.clone()), &huge).await;
    assert_eq!(alert_of(&out).map(|a| a.0), Some(0x0303));
    persona.records.first_ccs_alert_version = Some(ProtocolVersion(0x0303));
    let server = Server::new(persona);
    let out = answer(&server, &record(content::CHANGE_CIPHER_SPEC, 0x0301, &[1])).await;
    assert_eq!(alert_of(&out).map(|a| a.0), Some(0x0303));
}

fn respond(text: &str) -> Reaction {
    Reaction::Respond {
        data: None,
        text: Some(text.to_owned()),
        linger_ms: 0,
    }
}

#[tokio::test]
async fn the_first_byte_decides_between_a_plain_request_and_the_library() {
    let mut persona = interop();
    persona.reactions.not_tls = respond("generic");
    persona.reactions.not_tls_prefixed = vec![PrefixedReaction {
        prefixes: vec!["GET ".to_owned()],
        reaction: respond("plain"),
    }];
    persona.reactions.first_byte = Some(FirstByteRule {
        tls: vec![content::HANDSHAKE],
        tls_high_bit: true,
        not_a_record: Reaction::Close,
        high_bit: Some(respond("high")),
    });
    persona.reactions.http_methods = Some(HttpMethodRules {
        named: Vec::new(),
        prefixed: vec![PrefixedReaction {
            prefixes: vec!["TRACE".to_owned()],
            reaction: respond("405"),
        }],
        any: Some(respond("method")),
    });
    let server = Server::new(persona);
    for (sent, want) in [
        (&b"GET / HTTP/1.0\r\n\r\n"[..], &b"plain"[..]),
        (b"TRACE / HTTP/1.1\r\n\r\n", b"405"),
        (b"PUT /x HTTP/1.1\r\n\r\n", b"method"),
        (b"PROPFIND / HTTP/1.1\r\n\r\n", b"method"),
        (b"M-SEARCH /x HTTP/1.1\r\n\r\n", b"method"),
        (b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", b"method"),
        (b"EHLO client.example\r\n", b"generic"),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", b"generic"),
        (b"Put / HTTP/1.1\r\n\r\n", b"generic"),
        (b"PROPFIND\r\n\r\n", b"generic"),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ / x\r\n",
            b"generic",
        ),
        // Types 20, 23 and 24 are records, but not ones this server hands to its library.
        (&[20, 3, 3, 0, 1, 1], b"generic"),
        (&[23, 3, 3, 0, 1, 0], b"generic"),
        // Handshake and high-bit beginnings that are no record.
        (&[22, 4, 0, 0, 1, 0], b""),
        (&[22, 0, 0, 0, 1, 0], b""),
        (&[0xff; 8], b"high"),
    ] {
        let out = answer(&server, sent).await;
        assert_eq!(out, want, "{:?}", String::from_utf8_lossy(sent));
    }
    // A handshake record is still served.
    let out = answer(&server, &Hello::tls12(&[SUITE]).record()).await;
    assert_eq!(out.first(), Some(&content::HANDSHAKE));
}

#[test]
fn new_options_stay_out_of_a_persona_that_does_not_set_them() {
    let text = serde_json::to_value(interop()).expect("serialise");
    for field in [
        "group_tuples",
        "equal_group_preference",
        "tls12_certificate_needs_signature",
        "omit_supported_groups_if_preferred",
    ] {
        assert!(text.get(field).is_none(), "{field}");
    }
    for field in [
        "first_byte",
        "http_methods",
        "duplicate_extension",
        "malformed_alert",
    ] {
        assert!(text["reactions"].get(field).is_none(), "{field}");
    }
    assert!(text["records"].get("first_ccs_alert_version").is_none());
}

/// What [`crate::probe`] reads of a flight is what this server put in it.
#[tokio::test]
async fn a_first_flight_is_read_back_with_a_share_of_each_kind() {
    let mut persona = interop();
    persona.groups = vec![NamedGroup(0x11ec), NamedGroup(29)];
    persona.omit_supported_groups_if_preferred = true;
    let server = Server::new(persona);
    let env = rsh_base::TestEnv::new(T0, 9);
    for (group, listed) in [(0x11ecu16, false), (29, true)] {
        let share = crate::probe::ClientShare::generate(group, &env).expect("implemented");
        let hello = Hello::tls13(&[SUITE13], &[(group, share.public())])
            .set(supported_groups(&[0x11ec, 29]))
            .encode();
        let out = answer(&server, &record(content::HANDSHAKE, 0x0301, &hello)).await;
        let flight = crate::probe::read_first_flight(&hello, &share, &out).expect("flight");
        assert_eq!(flight.group, group);
        assert!(!flight.certificate_requested);
        assert!(!flight.record_sizes.is_empty());
        let has = |t: u16| flight.encrypted_extensions.iter().any(|e| e.0 == t);
        assert_eq!(has(ext::SUPPORTED_GROUPS), listed, "{group:04x}");
        for cut in (0..out.len()).step_by(97) {
            assert!(crate::probe::read_first_flight(&hello, &share, &out[..cut]).is_none());
        }
    }
}

proptest::proptest! {
    #[test]
    fn reading_a_flight_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..400)) {
        let env = rsh_base::TestEnv::new(T0, 9);
        let share = crate::probe::ClientShare::generate(29, &env).expect("x25519");
        let _ = crate::probe::read_first_flight(&bytes, &share, &bytes);
    }
}

#[tokio::test]
async fn an_empty_name_and_a_version_below_ssl3_are_treated_as_the_persona_says() {
    let mut persona = interop();
    let named = |out: &[u8]| {
        // The ServerHello's extension block names server_name (type 0, no body).
        let hello = &out[9..];
        let at = 35 + usize::from(hello[34]) + 3;
        hello[at + 2..].starts_with(&[0, 0, 0, 0])
            || hello[at..].windows(4).any(|w| w == [0, 0, 0, 0])
    };
    let empty = Hello::tls12(&[SUITE])
        .set((ext::SERVER_NAME, vec16(&[0, 0, 0])))
        .record();
    persona.sni.ack = crate::persona::SniAck::Any;
    let out = answer(&Server::new(persona.clone()), &empty).await;
    assert!(!named(&out[..out.len().min(120)]), "{out:02x?}");
    persona.sni.ack_empty_name = true;
    let out = answer(&Server::new(persona.clone()), &empty).await;
    assert!(named(&out[..out.len().min(120)]), "{out:02x?}");

    let mut ancient = Hello::tls12(&[SUITE]);
    ancient.legacy_version = 0x0200;
    let ancient = ancient.record();
    persona.reactions.unsupported_version = Reaction::alert(40);
    let out = answer(&Server::new(persona.clone()), &ancient).await;
    assert_eq!(alert_of(&out).map(|a| a.2), Some(40));
    persona.reactions.pre_ssl3_hello = Some(Reaction::alert(70));
    let out = answer(&Server::new(persona), &ancient).await;
    assert_eq!(alert_of(&out).map(|a| a.2), Some(70));
}

/// A pre-shared key offered without its mode, or not last, is refused before any
/// HelloRetryRequest.
#[tokio::test]
async fn a_malformed_pre_shared_key_offer_is_refused_before_a_retry() {
    let server = Server::new(psk_persona());
    let psk = (ext::PRE_SHARED_KEY, vec![0u8; 16]);
    let mut without_mode = Hello::tls13(&[SUITE13], &[]).set(psk.clone());
    without_mode
        .extensions
        .retain(|e| e.0 != ext::PSK_KEY_EXCHANGE_MODES);
    let not_last = Hello::tls13(&[SUITE13], &[])
        .set(psk)
        .set((0x7777, Vec::new()));
    for (hello, description) in [(without_mode, 109), (not_last, 47)] {
        let out = answer(&server, &hello.record()).await;
        assert_eq!(alert_of(&out).map(|a| a.2), Some(description), "{out:02x?}");
    }
}

#[tokio::test]
async fn a_record_of_another_major_version_after_the_flight_is_a_version_change() {
    let mut persona = interop();
    persona.reactions.record_version_change = Some(Reaction::alert(70));
    let hello = Hello::tls12(&[SUITE]).record();
    let second = record(content::HANDSHAKE, 0x0400, &[16, 0, 0, 1, 0]);
    let out = answer(&Server::new(persona), &[hello, second].concat()).await;
    assert_eq!(out.last(), Some(&70));
}

#[tokio::test]
async fn a_client_that_offers_only_sha224_is_signed_for_with_it() {
    // ECDHE_ECDSA with ecdsa_sha224, ECDHE_RSA with rsa_pkcs1_sha224.
    for (suite, scheme) in [(SUITE, 0x0303u16), (0xc02f, 0x0301)] {
        let mut persona = interop();
        persona
            .signature_schemes
            .push(crate::codes::SignatureScheme(scheme));
        let hello = Hello::tls12(&[suite])
            .set((ext::SIGNATURE_ALGORITHMS, vec16(&scheme.to_be_bytes())))
            .record();
        let out = answer(&Server::new(persona.clone()), &hello).await;
        let (mut messages, mut rest) = (Vec::new(), &out[..]);
        while rest.len() >= 5 {
            let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            if rest[0] == content::HANDSHAKE {
                messages.extend_from_slice(&rest[5..5 + length]);
            }
            rest = &rest[5 + length..];
        }
        let mut rest = &messages[..];
        while rest.len() >= 4 && rest[0] != 12 {
            let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
            rest = &rest[4 + length..];
        }
        assert!(rest.len() > 7, "{out:02x?}");
        // ServerKeyExchange: header, curve type and group, then the point and the scheme.
        let at = 4 + 3 + 1 + usize::from(rest[7]);
        assert_eq!(rest[at..at + 2], scheme.to_be_bytes());
        assert!(
            persona.validate().expect("valid").is_empty(),
            "the engine signs with it"
        );
    }
}

/// An independent client checks the SHA-224 signatures.
#[tokio::test]
async fn openssl_accepts_a_sha224_signature() {
    let Some((tool, _)) = crate::openssl_tests::openssl() else {
        eprintln!("SKIP: no OpenSSL 3.0 or 3.5 command line");
        return;
    };
    let mut persona = interop();
    persona
        .signature_schemes
        .extend([0x0303, 0x0301].map(crate::codes::SignatureScheme));
    let server = Server::new(persona);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    for sigalgs in ["ECDSA+SHA224", "RSA+SHA224"] {
        let mut child = tokio::process::Command::new(&tool)
            .args(["s_client", "-tls1_2", "-sigalgs", sigalgs, "-brief"])
            .args(["-servername", "localhost", "-connect"])
            .arg(format!("127.0.0.1:{port}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("s_client");
        let (stream, _) = within("accept", listener.accept()).await.expect("accept");
        let task = server.start(stream);
        let mut stdin = child.stdin.take().expect("stdin");
        let _ = stdin.write_all(b"ping\n").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        drop(stdin);
        let out = within("s_client", child.wait_with_output())
            .await
            .expect("output");
        let served = within("server", task).await.expect("server task");
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(log.contains("Hash used: SHA224"), "{sigalgs}: {log}");
        assert_eq!(served.received, b"ping\n", "{sigalgs}: {log}");
    }
}
