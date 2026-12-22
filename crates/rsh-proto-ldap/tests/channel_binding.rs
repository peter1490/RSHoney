//! Channel-binding tokens: what the engine reads in a bind token and reports.
//!
//! The NTLM messages built here follow the layout of MS-NLMP 2.2.1.3; the client of
//! `impacket_bindings_are_read_and_judged` (in a container) is the independent check of the
//! layout and of the expected value. That test is skipped (passing, with a note) without
//! Docker or the image:
//!
//! ```text
//! docker build -t rsh-proto-ldap-impacket:1 tests/docker/impacket
//! ```

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism, TlsSummary,
    TlsUpgrader, TokenExchange, TokenExchangeFactory, TokenStep,
};
use rsh_proto_ldap::binding::{self, expected_ntlm_value};
use rsh_proto_ldap::{BasicHandler, ChannelBinding, LdapHandler, Octets, serve_connection};
use sha2::{Digest, Sha256};
use tokio::process::Command;

const SPN: &str = "ldap/dc01.corp.example";

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn av(id: u16, value: &[u8]) -> Vec<u8> {
    let mut out = id.to_le_bytes().to_vec();
    out.extend((value.len() as u16).to_le_bytes());
    out.extend(value);
    out
}

/// An NTLMv2 response carrying `pairs`.
fn v2_response(pairs: &[u8]) -> Vec<u8> {
    let mut r = vec![0x55; 16];
    r.extend([1, 1, 0, 0, 0, 0, 0, 0]);
    r.extend([0x66; 16]);
    r.extend([0; 4]);
    r.extend(pairs);
    r.extend(av(0, b""));
    r.extend([0; 4]);
    r
}

/// An AUTHENTICATE message whose NtChallengeResponse is `response`.
fn authenticate(response: &[u8]) -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend(3u32.to_le_bytes());
    m.resize(20, 0);
    m.extend((response.len() as u16).to_le_bytes());
    m.extend((response.len() as u16).to_le_bytes());
    m.extend(64u32.to_le_bytes());
    m.resize(64, 0);
    m.extend(response);
    m
}

fn bound(value: &[u8]) -> Vec<u8> {
    let pairs = [av(9, &utf16(SPN)), av(10, value)].concat();
    authenticate(&v2_response(&pairs))
}

fn ntlm(value: Option<&[u8]>, target: Option<&str>, matches: Option<bool>) -> ChannelBinding {
    ChannelBinding::Ntlm {
        value: value.map(|v| Octets(v.to_vec())),
        target_name: target.map(str::to_owned),
        matches,
    }
}

#[test]
fn ntlm_pairs_are_read_and_judged() {
    let hash = [7u8; 32];
    let value = expected_ntlm_value(&hash);
    let token = bound(&value);
    let got = |hash: Option<&[u8]>| binding::inspect(Some("GSS-SPNEGO"), &token, hash);
    assert_eq!(got(None), Some(ntlm(Some(&value), Some(SPN), None)));
    assert_eq!(
        got(Some(&hash)),
        Some(ntlm(Some(&value), Some(SPN), Some(true)))
    );
    assert_eq!(
        got(Some(&[8u8; 32])),
        Some(ntlm(Some(&value), Some(SPN), Some(false)))
    );
    // Found behind whatever wraps it, and with whatever follows.
    let wrapped = cat(&[b"\x60\x82\x01\x00NTLMSSP\0junk", &token, b"\xa3\x12mic"]);
    assert_eq!(
        binding::inspect(None, &wrapped, Some(&hash)),
        Some(ntlm(Some(&value), Some(SPN), Some(true)))
    );
    // A client that had no binding sends zeros: present, and not the certificate's.
    assert_eq!(
        binding::inspect(None, &bound(&[0; 16]), Some(&hash)),
        Some(ntlm(Some(&[0; 16]), Some(SPN), Some(false)))
    );
    // No pair, an NTLMv1 response, an anonymous one.
    for response in [v2_response(&av(2, &utf16("CORP"))), vec![9; 24], Vec::new()] {
        assert_eq!(
            binding::inspect(None, &authenticate(&response), Some(&hash)),
            Some(ntlm(None, None, None)),
            "{response:02x?}"
        );
    }
    // Nothing to report: another message type, no NTLM at all, a response out of bounds.
    let mut negotiate = token.clone();
    negotiate[8] = 1;
    let mut outside = token.clone();
    outside[24] = 0xff;
    for t in [&negotiate[..], b"SRV-TOKEN", &outside, &token[..22]] {
        assert_eq!(binding::inspect(None, t, Some(&hash)), None, "{t:02x?}");
    }
}

#[test]
fn gs2_headers_are_read_for_gs2_mechanisms_only() {
    let flag = |f: &str| Some(ChannelBinding::Gs2 { flag: f.to_owned() });
    for (mechanism, token, want) in [
        ("SCRAM-SHA-256", &b"n,,n=judy,r=abc"[..], flag("n")),
        ("scram-sha-1", b"y,,n=judy,r=abc", flag("y")),
        (
            "SCRAM-SHA-256-PLUS",
            b"p=tls-server-end-point,,n=judy,r=abc",
            flag("p=tls-server-end-point"),
        ),
        (
            "GS2-KRB5-PLUS",
            b"F,p=tls-exporter,a=x,",
            flag("p=tls-exporter"),
        ),
        ("OAUTHBEARER", b"n,,\x01auth=Bearer x\x01\x01", flag("n")),
        ("SCRAM-SHA-256", b"p=two words,,", None),
        ("SCRAM-SHA-256", b"p=unterminated", None),
        ("SCRAM-SHA-256", b"p=,,", None),
        ("SCRAM-SHA-256", b"", None),
        ("PLAIN", b"n,,n=judy,r=abc", None),
        ("GSSAPI", b"n,,n=judy,r=abc", None),
    ] {
        assert_eq!(
            binding::inspect(Some(mechanism), token, None),
            want,
            "{mechanism} {token:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn inspecting_never_panics(
        mechanism in proptest::option::of("[A-Za-z0-9-]{0,24}"),
        token in proptest::collection::vec(any::<u8>(), 0..300),
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
    ) {
        let _ = binding::inspect(mechanism.as_deref(), &token, Some(&[1; 32]));
        let mut near = bound(&[3; 16]);
        for (at, value) in edits {
            let at = at % near.len();
            near[at] = value;
        }
        near.extend(&token);
        if let Some(ChannelBinding::Ntlm { value, target_name, .. }) =
            binding::inspect(mechanism.as_deref(), &near, None)
        {
            prop_assert!(value.is_none_or(|v| v.len() <= 512));
            prop_assert!(target_name.is_none_or(|t| t.len() <= 3 * 512));
        }
    }
}

fn handler(
    s: &Setup,
    factory: Arc<dyn TokenExchangeFactory>,
    hash: Vec<u8>,
) -> Arc<dyn LdapHandler> {
    let h = BasicHandler::new(Arc::clone(&s.directory), Arc::new(Passwords::new()))
        .with_sink(s.recorder.sink())
        .with_token_exchange(factory)
        .with_tls_server_end_point(hash);
    Arc::new(h)
}

#[tokio::test]
async fn bind_events_carry_what_the_token_says() {
    let hash = vec![7u8; 32];
    let value = expected_ntlm_value(&hash);
    for tls in [true, false] {
        let mut s = Setup::new("alpha");
        if tls {
            s.conn.tls = Some(TlsSummary::default());
        }
        let h = handler(&s, Arc::new(Scripted::new()), hash.clone());
        let (a, b) = tokio::io::duplex(1 << 16);
        let env: Arc<dyn Env> = s.env.clone();
        let task = tokio::spawn(serve_connection(
            b,
            s.conn.clone(),
            Arc::clone(&s.persona),
            h,
            env,
        ));
        let mut c = Client::new(a);
        c.request(sasl_bind("GSS-SPNEGO", Some(&bound(&value))), None)
            .await;
        c.request(
            sasl_bind("SCRAM-SHA-256-PLUS", Some(b"p=tls-server-end-point,,n=j")),
            None,
        )
        .await;
        c.bind("", "").await;
        drop(c);
        let _ = task.await;
        let seen: Vec<_> = s
            .recorder
            .binds()
            .into_iter()
            .map(|b| b.channel_binding)
            .collect();
        assert_eq!(
            seen,
            vec![
                // Judged only on TLS: the same value in clear is worth nothing.
                Some(ntlm(Some(&value), Some(SPN), tls.then_some(true))),
                Some(ChannelBinding::Gs2 {
                    flag: "p=tls-server-end-point".into()
                }),
                None,
            ],
            "tls {tls}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// impacket
// ---------------------------------------------------------------------------------------------

const IMAGE: &str = "rsh-proto-ldap-impacket:1";

/// Offers a CHALLENGE message an NTLM client can answer (bare, or inside SPNEGO for a
/// client that sent SPNEGO) and refuses whatever it answers.
struct Challenger;

struct Challenge {
    leg: u32,
}

/// MS-NLMP 2.2.1.2, with the target information a client needs to build its response.
fn challenge_message() -> Vec<u8> {
    let target = utf16("CORP");
    let info = [
        av(2, &utf16("CORP")),
        av(1, &utf16("DC01")),
        av(4, &utf16("corp.example")),
        av(3, &utf16("dc01.corp.example")),
        av(0, b""),
    ]
    .concat();
    let fields = |len: usize, offset: usize| {
        let mut f = (len as u16).to_le_bytes().to_vec();
        f.extend((len as u16).to_le_bytes());
        f.extend((offset as u32).to_le_bytes());
        f
    };
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend(2u32.to_le_bytes());
    m.extend(fields(target.len(), 48));
    // UNICODE, REQUEST_TARGET, NTLM, ALWAYS_SIGN, TARGET_TYPE_DOMAIN,
    // EXTENDED_SESSIONSECURITY, TARGET_INFO, 128, 56.
    m.extend(0xa089_8205_u32.to_le_bytes());
    m.extend([1, 2, 3, 4, 5, 6, 7, 8]);
    m.extend([0; 8]);
    m.extend(fields(info.len(), 48 + target.len()));
    m.extend(target);
    m.extend(info);
    m
}

/// `negTokenResp { accept-incomplete, NTLMSSP, responseToken }` (RFC 4178).
fn spnego_challenge() -> Vec<u8> {
    let ntlmssp: [u8; 10] = [0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];
    let body = cat(&[
        &tlv(0xa0, &tlv(0x0a, &[1])),
        &tlv(0xa1, &tlv(0x06, &ntlmssp)),
        &tlv(0xa2, &tlv(0x04, &challenge_message())),
    ]);
    tlv(0xa1, &tlv(0x30, &body))
}

impl TokenExchange for Challenge {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.leg += 1;
        if self.leg == 1 {
            return TokenStep::Continue(if token.starts_with(b"NTLMSSP\0") {
                challenge_message()
            } else {
                spnego_challenge()
            });
        }
        TokenStep::Complete {
            output: None,
            credential: CapturedCredential {
                mechanism: "ntlm".into(),
                username: Some("judy".into()),
                domain: Some("CORP".into()),
                workstation: None,
                secret: CapturedSecret::None,
            },
            decision: AuthDecision::Reject,
            session_key: None,
        }
    }
}

impl TokenExchangeFactory for Challenger {
    fn start(&self, _m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(Challenge { leg: 0 })
    }
}

/// Binds by Sicily and by GSS-SPNEGO against the URL in argv[2], whatever port it names
/// replaced by argv[1] (impacket only takes the well-known ones).
const CLIENT: &str = r#"
import socket, sys
port = int(sys.argv[1])
real = socket.getaddrinfo
socket.getaddrinfo = lambda h, p, *a, **k: real(h, port if p in (389, 636) else p, *a, **k)
from impacket.ldap import ldap
for choice in ("sicilyNegotiate", "sasl"):
    c = ldap.LDAPConnection(sys.argv[2], "dc=corp,dc=example", signing=False)
    try:
        c.login("judy", "Judy-Pass-1", "CORP", authenticationChoice=choice)
        print("bound", choice)
    except ldap.LDAPSessionError as e:
        print("refused", choice, e)
    c.close()
"#;

async fn impacket(url: &str, port: u16) -> String {
    let name = format!("rsh-proto-ldap-impacket-{}", std::process::id());
    let port = port.to_string();
    let run = Command::new("docker")
        .args(["run", "--rm", "--name", &name])
        .args(DOCKER_NET)
        .args(["--memory", "256m", IMAGE, "-c", CLIENT, &port, url])
        .kill_on_drop(true)
        .output();
    let Ok(o) = tokio::time::timeout(Duration::from_secs(60), run).await else {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &name])
            .status();
        panic!("impacket did not finish");
    };
    let o = o.expect("docker run");
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{text}");
    text
}

#[tokio::test]
async fn impacket_bindings_are_read_and_judged() {
    let present = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !present {
        eprintln!("SKIP: Docker or the image {IMAGE} is not available");
        return;
    }
    let tls = Arc::new(RustlsTls::new());
    let right = Sha256::digest(&tls.certificate).to_vec();
    // (URL scheme, hash the handler was given, whether the binding is the certificate's)
    for (scheme, hash, want) in [
        ("ldaps", right.clone(), Some(true)),
        ("ldaps", vec![0; 32], Some(false)),
        ("ldap", right.clone(), None),
    ] {
        let s = Setup::new("alpha");
        let h = handler(&s, Arc::new(Challenger), hash);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind port 0");
        let addr = listener.local_addr().expect("addr");
        let (persona, env, tls) = (Arc::clone(&s.persona), s.env.clone(), Arc::clone(&tls));
        let implicit = scheme == "ldaps";
        let server = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let mut conn = ConnInfo {
                    peer,
                    local: addr,
                    ..ConnInfo::for_test()
                };
                let (p, h, tls) = (Arc::clone(&persona), Arc::clone(&h), Arc::clone(&tls));
                let env: Arc<dyn Env> = env.clone();
                tokio::spawn(async move {
                    let io: rsh_base::BoxedIo = Box::new(stream);
                    let io = if implicit {
                        let (io, summary) = tls.upgrade(io, &conn).await.expect("handshake");
                        conn.tls = Some(summary);
                        io
                    } else {
                        io
                    };
                    let _ = serve_connection(io, conn, p, h, env).await;
                });
            }
        });
        let out = impacket(&format!("{scheme}://{DOCKER_HOST}"), addr.port()).await;
        server.abort();
        assert!(out.contains("refused sicilyNegotiate"), "{out}");
        assert!(out.contains("refused sasl"), "{out}");
        // The requests that carried an AUTHENTICATE message.
        let seen: Vec<_> = s
            .recorder
            .binds()
            .into_iter()
            .filter_map(|b| Some((b.method, b.channel_binding?)))
            .collect();
        assert_eq!(seen.len(), 2, "{seen:?}\n{out}");
        for ((method, b), want_method) in seen.iter().zip(["other", "sasl"]) {
            assert_eq!(method, want_method);
            let ChannelBinding::Ntlm {
                value,
                target_name,
                matches,
            } = b
            else {
                panic!("{b:?}");
            };
            assert_eq!(value.is_some(), implicit, "{scheme} {method}: {b:?}");
            assert_eq!(*matches, want, "{scheme} {method}: {b:?}");
            // impacket names the service only on the GSS-SPNEGO path.
            if method == "sasl" {
                assert_eq!(
                    target_name.as_deref().map(str::to_ascii_lowercase),
                    Some(SPN.to_owned()),
                    "{b:?}"
                );
            }
        }
    }
}
