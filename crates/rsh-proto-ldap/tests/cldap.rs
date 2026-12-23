//! Connectionless root query: answers, ping attributes, amplification bound, rate limit,
//! refusals and malformed datagrams.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_ldap::msg::{LdapMessage, decode_message, encode_minimal};
use rsh_proto_ldap::{CldapAction, CldapResponder, LdapEvent, ProtocolOp};

fn peer(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)), 389)
}

fn t(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(START + s)
}

fn responder() -> CldapResponder {
    CldapResponder::new(persona("alpha"), directory()).expect("cldap persona")
}

fn outcome(actions: &[CldapAction]) -> String {
    actions
        .iter()
        .find_map(|a| match a {
            CldapAction::Event(e) => match e.as_ref() {
                LdapEvent::Cldap { outcome, .. } => Some(outcome.clone()),
                _ => None,
            },
            _ => None,
        })
        .unwrap_or_default()
}

fn replies(actions: &[CldapAction]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            CldapAction::Reply { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .collect()
}

fn request(filter: &str, attrs: &[&str]) -> Vec<u8> {
    encode_minimal(&LdapMessage::new(7, search("", 0, filter, attrs)))
}

#[test]
fn answers_with_ping_attribute_in_one_datagram() {
    let mut r = responder();
    let req = request(
        "(&(clientTag=abc)(dnsDomain=corp.example))",
        &["serverPing"],
    );
    let actions = r.handle_datagram(t(0), peer(1), &req);
    assert_eq!(outcome(&actions), "answered");
    let out = replies(&actions);
    assert_eq!(out.len(), 1);
    let payload = &out[0];
    // Entry then done, concatenated.
    let ctx = lenient();
    let n = rsh_proto_ldap::ber::frame_len(payload, &ctx)
        .unwrap()
        .unwrap();
    let (first, second) = payload.split_at(n);
    let lim = rsh_proto_ldap::ber::DecodeLimits::default();
    let tol = rsh_proto_ldap::ber::Tolerance::default();
    let entry = decode_message(first, lim, tol).unwrap().message;
    let done = decode_message(second, lim, tol).unwrap().message;
    assert_eq!(entry.message_id, 7);
    match entry.op {
        ProtocolOp::SearchResultEntry(e) => {
            assert!(e.dn.is_empty());
            assert_eq!(e.attributes.len(), 1);
            assert_eq!(&e.attributes[0].name[..], b"serverPing");
            let mut want = vec![0x17, 0, 0, 0];
            want.extend_from_slice(b"abc-alpha");
            assert_eq!(&e.attributes[0].values[0][..], &want[..]);
        }
        o => panic!("{o:?}"),
    }
    assert!(matches!(done.op, ProtocolOp::SearchResultDone(r) if r.code == 0));
    assert!(payload.len() <= req.len() * 4);
}

#[test]
fn amplification_is_bounded() {
    let mut r = responder();
    // A tiny request for the whole root entry would need more than 4× its size.
    let req = request("(objectClass=*)", &[]);
    let actions = r.handle_datagram(t(0), peer(2), &req);
    assert_eq!(outcome(&actions), "amplification_bounded");
    assert!(replies(&actions).is_empty());
}

#[test]
fn rate_limit_per_source_and_bounded_peer_table() {
    let mut r = responder();
    let req = request("(clientTag=x)", &["serverPing"]);
    let got: Vec<String> = (0..4)
        .map(|_| outcome(&r.handle_datagram(t(0), peer(3), &req)))
        .collect();
    assert_eq!(got, ["answered", "answered", "answered", "rate_limited"]);
    // One token per second refills.
    assert_eq!(outcome(&r.handle_datagram(t(1), peer(3), &req)), "answered");
    assert_eq!(
        outcome(&r.handle_datagram(t(1), peer(3), &req)),
        "rate_limited"
    );
    // Another source is independent.
    assert_eq!(outcome(&r.handle_datagram(t(1), peer(4), &req)), "answered");
    for i in 0..200u8 {
        let p = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), 1);
        r.handle_datagram(t(2), p, &req);
    }
    assert!(r.tracked_peers() <= 64);
}

#[test]
fn refusals_and_malformed() {
    let mut r = responder();
    let other_base = encode_minimal(&LdapMessage::new(
        1,
        search(BASE, 0, "(objectClass=*)", &[]),
    ));
    let a = r.handle_datagram(t(0), peer(5), &other_base);
    assert_eq!(outcome(&a), "refused");
    assert!(replies(&a).is_empty());
    let a = r.handle_datagram(t(0), peer(6), &[0x30, 0x03, 0x02, 0x01]);
    assert_eq!(outcome(&a), "malformed");
    let a = r.handle_datagram(t(0), peer(7), &vec![0x30; 4096]);
    assert_eq!(outcome(&a), "refused");
    // A persona without a cldap section cannot build a responder.
    assert!(CldapResponder::new(persona("beta"), directory()).is_err());
}

/// A password sent over UDP is recorded as a credential, and only there.
#[test]
fn a_password_in_a_datagram_is_a_credential_and_never_an_anomaly() {
    let mut r = responder();
    let bind = encode_minimal(&LdapMessage::new(
        3,
        simple_bind("cn=alice,dc=corp,dc=example", "Wrong-Pass-9"),
    ));
    let actions = r.handle_datagram(t(0), peer(1), &bind);
    assert_eq!(outcome(&actions), "refused");
    assert!(replies(&actions).is_empty());
    let kept: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            CldapAction::Event(e) => match e.as_ref() {
                LdapEvent::Bind(b) => b.credential.clone(),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(kept.len(), 1, "{actions:?}");
    assert_eq!(
        kept[0].secret,
        CapturedSecret::Plaintext {
            password: "Wrong-Pass-9".into()
        }
    );

    // The same bind, cut short: its bytes are kept, and the anomaly names their number.
    let cut = &bind[..bind.len() - 1];
    let actions = r.handle_datagram(t(10), peer(1), cut);
    assert_eq!(outcome(&actions), "malformed");
    let mut secrets = 0;
    for a in &actions {
        let CldapAction::Event(e) = a else { continue };
        match e.as_ref() {
            LdapEvent::Anomaly { detail, raw, .. } => {
                assert!(raw.0.is_empty() && detail.contains("withheld"), "{detail}");
            }
            LdapEvent::Bind(b) => {
                let secret = &b.credential.as_ref().expect("credential").secret;
                assert_eq!(
                    secret,
                    &CapturedSecret::PlaintextBytes {
                        password: cut.to_vec()
                    }
                );
                secrets += 1;
            }
            _ => {}
        }
    }
    assert_eq!(secrets, 1, "{actions:?}");
}
