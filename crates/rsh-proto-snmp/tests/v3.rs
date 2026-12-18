//! SNMPv3 / USM behaviour: discovery, every report, authentication and privacy per user,
//! access control and credential telemetry.

mod common;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_snmp::event::Outcome;
use rsh_proto_snmp::stats::{DropReason, StatCounter};
use rsh_proto_snmp::usm::{AuthProtocol, PrivProtocol};
use rsh_proto_snmp::{SnmpEvent, Value};
use sha2::Digest;

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
const IF_DESCR_1: &str = "1.3.6.1.2.1.2.2.1.2.1";

fn get_pdu(rid: i32, oids: &[&str]) -> Vec<u8> {
    let vbs: Vec<_> = oids.iter().map(|o| (oid(o), Value::Null)).collect();
    pdu(0xA0, rid, 0, 0, &vbs)
}

fn report_counter(r: &V3Reply) -> (String, Value) {
    assert_eq!(r.pdu.pdu_type.tag(), 0xA8, "expected a report");
    assert_eq!(r.pdu.varbinds.len(), 1);
    let vb = &r.pdu.varbinds[0];
    (vb.name.to_string(), vb.value.clone())
}

/// One request/response exchange.
fn exchange(h: &mut Harness, m: &mut Manager, pdu: &[u8], flags: u8) -> V3Reply {
    let req = m.request(pdu, flags);
    let resp = h.ask(&req).expect("a response");
    m.parse(&resp)
}

/// Runs discovery and adopts the engine parameters.
fn discover(h: &mut Harness, m: &mut Manager) -> V3Reply {
    let req = m.discovery();
    let resp = h.ask(&req).expect("discovery report");
    let r = m.parse(&resp);
    m.learn(&r);
    r
}

fn credentials(h: &Harness) -> Vec<rsh_proto_snmp::event::CredentialEvent> {
    h.obs
        .take()
        .into_iter()
        .filter_map(|e| match e {
            SnmpEvent::Credential(c) => Some(*c),
            _ => None,
        })
        .collect()
}

#[test]
fn discovery_reports_engine_id_boots_time_and_counter() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("");
    let r = discover(&mut h, &mut m);
    assert_eq!(r.flags & 3, 0, "discovery report is noAuthNoPriv");
    let (name, value) = report_counter(&r);
    assert_eq!(name, "1.3.6.1.6.3.15.1.1.4.0");
    // stats_initial seeds usmStatsUnknownEngineIDs at 12.
    assert_eq!(value, Value::Counter32(13));
    // Derived engine id = prefix ‖ SHA-256("rsh-proto-snmp/engine-id" ‖ serial)[..8].
    let mut d = sha2::Sha256::new();
    d.update(b"rsh-proto-snmp/engine-id");
    d.update(b"EXA-0000-TEST-0001");
    let digest = d.finalize();
    let mut want = hex::decode("80007ed905").unwrap();
    want.extend_from_slice(&digest[..8]);
    assert_eq!(r.usm.engine_id.to_vec(), want);
    assert_eq!(h.agent.engine_id(), Some(&want[..]));
    assert_eq!(r.usm.boots, 7);
    // Agent clock booted at 1766000030; TestEnv starts at 1767225600.
    assert_eq!(r.usm.time, 1_767_225_600 - 1_766_000_030);
    // The discovery scoped PDU is plaintext, so its request id is echoed (the persona's
    // request_id_when_unknown applies only when the PDU could not be read).
    assert_eq!(r.pdu.request_id, 1);
    // An anonymous discovery is not a credential.
    assert!(credentials(&h).is_empty());
}

#[test]
fn engine_time_advances_with_env() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("");
    let t0 = discover(&mut h, &mut m).usm.time;
    h.env.advance(std::time::Duration::from_secs(90));
    let t1 = discover(&mut h, &mut m).usm.time;
    assert_eq!(t1 - t0, 90);
}

#[test]
fn auth_priv_get_for_each_user() {
    let cases = [
        (
            "legacy",
            AuthProtocol::HmacMd5,
            "legacy-pass-1",
            PrivProtocol::Des,
            "legacy-priv-1",
        ),
        (
            "monitor",
            AuthProtocol::HmacSha1,
            "monitor-pass-1",
            PrivProtocol::Aes128,
            "monitor-priv-1",
        ),
        (
            "modern",
            AuthProtocol::HmacSha256,
            "modern-pass-1",
            PrivProtocol::Aes256,
            "modern-priv-1",
        ),
    ];
    for (user, ap, apw, pp, ppw) in cases {
        let mut h = Harness::new("edge-router");
        let mut m = Manager::new(user).auth(ap, apw).privacy(pp, ppw);
        discover(&mut h, &mut m);
        let req = m.request(&get_pdu(77, &[SYS_DESCR]), 3);
        let resp = h.ask(&req).unwrap_or_else(|| panic!("{user}: no response"));
        let r = m.parse(&resp);
        assert_eq!(r.flags & 3, 3, "{user}: response at authPriv");
        assert_eq!(r.digest_ok, Some(true), "{user}: response digest");
        assert_eq!(r.usm.user.as_ref(), user.as_bytes());
        assert_eq!(r.pdu.pdu_type.tag(), 0xA2);
        assert_eq!(r.pdu.request_id, 77);
        assert_eq!(r.pdu.error_status, 0);
        assert_eq!(names(&r.pdu), vec![SYS_DESCR]);
        assert!(
            matches!(&r.pdu.varbinds[0].value, Value::OctetString(_)),
            "{user}"
        );
        assert_eq!(r.context_engine_id, m.engine_id);
        let creds = credentials(&h);
        let c = creds.last().expect("credential");
        assert!(matches!(&c.decision, AuthDecision::Accept { principal } if principal == user));
        assert_eq!(c.credential.username.as_deref(), Some(user));
        match &c.credential.secret {
            CapturedSecret::ChallengeResponse {
                crackable: Some(line),
                response,
                ..
            } => {
                let t = match ap {
                    AuthProtocol::HmacMd5 => 1,
                    AuthProtocol::HmacSha1 => 2,
                    _ => 4,
                };
                assert!(line.starts_with(&format!("$SNMPv3${t}$")), "{line}");
                assert!(line.ends_with(&hex::encode(response)), "{line}");
                assert!(line.contains(&hex::encode(&m.engine_id)));
            }
            other => panic!("{user}: unexpected secret {other:?}"),
        }
    }
}

#[test]
fn auth_no_priv_for_legacy_and_access_denied_for_monitor() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("legacy").auth(AuthProtocol::HmacMd5, "legacy-pass-1");
    discover(&mut h, &mut m);
    let r = exchange(&mut h, &mut m, &get_pdu(5, &[SYS_DESCR]), 1);
    assert_eq!(r.flags & 3, 1);
    assert_eq!(r.digest_ok, Some(true));
    assert_eq!(r.pdu.error_status, 0);

    // monitor requires authPriv: authNoPriv gets the persona's access-denied answer (16).
    let mut m = Manager::new("monitor")
        .auth(AuthProtocol::HmacSha1, "monitor-pass-1")
        .privacy(PrivProtocol::Aes128, "monitor-priv-1");
    discover(&mut h, &mut m);
    let r = exchange(&mut h, &mut m, &get_pdu(6, &[SYS_DESCR]), 1);
    assert_eq!(r.pdu.pdu_type.tag(), 0xA2);
    assert_eq!(r.pdu.error_status, 16);
    assert_eq!(r.pdu.error_index, 0);
    assert_eq!(names(&r.pdu), vec![SYS_DESCR]);
}

#[test]
fn views_per_user() {
    let mut h = Harness::new("edge-router");
    // modern reads view "restricted" (mib-2 without interfaces).
    let mut m = Manager::new("modern")
        .auth(AuthProtocol::HmacSha256, "modern-pass-1")
        .privacy(PrivProtocol::Aes256, "modern-priv-1");
    discover(&mut h, &mut m);
    let r = exchange(&mut h, &mut m, &get_pdu(9, &[SYS_DESCR, IF_DESCR_1]), 3);
    assert!(matches!(r.pdu.varbinds[0].value, Value::OctetString(_)));
    assert_eq!(r.pdu.varbinds[1].value, Value::NoSuchObject);
    // noauth reads view "system" at noAuthNoPriv.
    let mut m = Manager::new("noauth");
    discover(&mut h, &mut m);
    let r = exchange(&mut h, &mut m, &get_pdu(10, &[SYS_DESCR, IF_DESCR_1]), 0);
    assert_eq!(r.flags & 3, 0);
    assert!(matches!(r.pdu.varbinds[0].value, Value::OctetString(_)));
    assert_eq!(r.pdu.varbinds[1].value, Value::NoSuchObject);
    let creds = credentials(&h);
    let c = creds.last().unwrap();
    assert!(matches!(&c.decision, AuthDecision::Accept { principal } if principal == "noauth"));
    assert!(matches!(c.credential.secret, CapturedSecret::None));
}

#[test]
fn unknown_user_report_and_credential() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("admin").auth(AuthProtocol::HmacSha1, "guess-1");
    discover(&mut h, &mut m);
    h.obs.take();
    let r = exchange(&mut h, &mut m, &get_pdu(3, &[SYS_DESCR]), 1);
    assert_eq!(r.flags & 3, 0, "report sent noAuthNoPriv");
    let (name, value) = report_counter(&r);
    assert_eq!(name, "1.3.6.1.6.3.15.1.1.3.0");
    assert_eq!(value, Value::Counter32(1));
    let creds = credentials(&h);
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].decision, AuthDecision::Reject);
    assert_eq!(creds[0].reason.as_deref(), Some("unknown_user"));
    // 12-octet MAC with an unknown user: MD5 or SHA-1 ambiguity, type 0.
    match &creds[0].credential.secret {
        CapturedSecret::ChallengeResponse {
            crackable: Some(line),
            ..
        } => {
            assert!(line.starts_with("$SNMPv3$0$"), "{line}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn wrong_digest_report() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("legacy").auth(AuthProtocol::HmacMd5, "not-the-password");
    discover(&mut h, &mut m);
    h.obs.take();
    let r = exchange(&mut h, &mut m, &get_pdu(3, &[SYS_DESCR]), 1);
    let (name, value) = report_counter(&r);
    assert_eq!(name, "1.3.6.1.6.3.15.1.1.5.0");
    assert_eq!(value, Value::Counter32(1));
    let creds = credentials(&h);
    assert_eq!(creds[0].reason.as_deref(), Some("wrong_digest"));
    assert_eq!(h.agent.stats().get(StatCounter::UsmStatsWrongDigests), 1);
}

#[test]
fn unsupported_security_level_report() {
    let mut h = Harness::new("edge-router");
    // noauth has no keys: an authenticated request is an unsupported level.
    let mut m = Manager::new("noauth").auth(AuthProtocol::HmacSha1, "whatever-1");
    discover(&mut h, &mut m);
    let r = exchange(&mut h, &mut m, &get_pdu(3, &[SYS_DESCR]), 1);
    let (name, _) = report_counter(&r);
    assert_eq!(name, "1.3.6.1.6.3.15.1.1.1.0");
}

#[test]
fn not_in_time_window_report_is_authenticated() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("legacy").auth(AuthProtocol::HmacMd5, "legacy-pass-1");
    discover(&mut h, &mut m);
    m.time -= 1000;
    let r = exchange(&mut h, &mut m, &get_pdu(4, &[SYS_DESCR]), 1);
    let (name, _) = report_counter(&r);
    assert_eq!(name, "1.3.6.1.6.3.15.1.1.2.0");
    assert_eq!(r.flags & 3, 1, "not_in_time_window_level: auth_no_priv");
    assert_eq!(r.digest_ok, Some(true));
    // The report carries the agent's real boots and time for resynchronisation.
    assert_eq!(r.usm.boots, 7);
    assert_eq!(r.usm.time, m.time + 1000);
    // Wrong boots is also out of window.
    m.learn(&r);
    m.boots = 6;
    let r = exchange(&mut h, &mut m, &get_pdu(4, &[SYS_DESCR]), 1);
    assert_eq!(report_counter(&r).0, "1.3.6.1.6.3.15.1.1.2.0");
}

#[test]
fn decryption_error_report() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("monitor")
        .auth(AuthProtocol::HmacSha1, "monitor-pass-1")
        .privacy(PrivProtocol::Aes128, "wrong-priv-pass");
    discover(&mut h, &mut m);
    let r = exchange(&mut h, &mut m, &get_pdu(4, &[SYS_DESCR]), 3);
    assert_eq!(report_counter(&r).0, "1.3.6.1.6.3.15.1.1.6.0");
}

#[test]
fn unknown_context_reports() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("noauth");
    discover(&mut h, &mut m);
    // Wrong context engine id: snmpUnknownPDUHandlers.
    let mut bad = m.engine_id.clone();
    bad[0] ^= 1;
    m.context_engine = Some(bad);
    let r = exchange(&mut h, &mut m, &get_pdu(8, &[SYS_DESCR]), 0);
    assert_eq!(report_counter(&r).0, "1.3.6.1.6.3.11.2.1.3.0");
    assert_eq!(r.pdu.request_id, 8);
    // Unknown context name: snmpUnknownContexts.
    m.context_engine = None;
    m.context_name = b"vlan-1".to_vec();
    let r = exchange(&mut h, &mut m, &get_pdu(9, &[SYS_DESCR]), 0);
    assert_eq!(report_counter(&r).0, "1.3.6.1.6.3.12.1.5.0");
    // Control: the default context answers.
    m.context_name.clear();
    let r = exchange(&mut h, &mut m, &get_pdu(10, &[SYS_DESCR]), 0);
    assert_eq!(r.pdu.pdu_type.tag(), 0xA2);
}

#[test]
fn reports_never_answer_responses_or_unreportable() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("");
    // A Response PDU with an unknown engine id: counted, never reported.
    let req = m.request(&pdu(0xA2, 1, 0, 0, &[]), 0);
    assert!(h.ask(&req).is_none());
    // A report on reportable=0 is suppressed: craft by clearing the reportable flag.
    let mut req = m.discovery();
    // msgFlags is the single-octet OCTET STRING 04 01 xx inside the header; find it.
    let pos = req
        .windows(3)
        .position(|w| w == [0x04, 0x01, 0x04])
        .expect("flags");
    req[pos + 2] = 0;
    assert!(h.ask(&req).is_none());
    // The Response was dropped before security processing; the unreportable discovery
    // was counted (12 initial + 1) but not answered.
    assert_eq!(
        h.agent.stats().get(StatCounter::UsmStatsUnknownEngineIds),
        13
    );
    assert_eq!(h.agent.drops().get(DropReason::UnexpectedPdu), 1);
    assert_eq!(h.agent.drops().get(DropReason::ReportSuppressed), 1);
}

#[test]
fn v3_disabled_on_printer_is_silent() {
    let mut h = Harness::new("printer");
    let mut m = Manager::new("");
    assert!(h.ask_any(&m.discovery()).is_none());
}

#[test]
fn every_report_fits_the_amplification_cap() {
    let mut h = Harness::new("edge-router");
    let mut m = Manager::new("");
    let req = m.discovery();
    let resp = h.ask(&req).unwrap();
    // max_factor 3.0, allowance 512.
    assert!(resp.len() <= (req.len() * 3).max(512));
    let outcome = h
        .obs
        .take()
        .into_iter()
        .find_map(|e| match e {
            SnmpEvent::Request(r) => Some(r.outcome),
            _ => None,
        })
        .unwrap();
    assert!(matches!(
        outcome,
        Outcome::Report {
            counter: StatCounter::UsmStatsUnknownEngineIds,
            ..
        }
    ));
}
