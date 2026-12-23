#![cfg(feature = "svc-datagram")]
//! End-to-end tests of the SNMP and IKE services on a farm node: real UDP sockets for the
//! protocol behaviour, the in-memory frontend for spoofed floods and arbitrary input.

use crate::common;
use crate::svc_datagram_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_proto_ike::codec::{Body, Payload, pt};
use rsh_proto_ike::crypto::{HashAlg, ikev1};
use rsh_proto_snmp::Value;
use rsh_proto_snmp::usm::AuthProtocol;
use sha2::Digest;
use svc_datagram_support::ike_client::{self as ike, V1Client, V2Client, V2Session};
use svc_datagram_support::snmp_client::{self as snmp, Manager};
use svc_datagram_support::*;

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const IF_DESCR_1: &str = "1.3.6.1.2.1.2.2.1.2.1";
const USM_WRONG_DIGESTS: &str = "1.3.6.1.6.3.15.1.1.5.0";
const USM_UNKNOWN_USERS: &str = "1.3.6.1.6.3.15.1.1.3.0";
const RFC3947_VID: &str = "4a131c81070358455c5728f20e95452f";
/// The vendor identifier the illustrative IKE persona sends.
const PERSONA_VID: &str = "a6b0ec4271dc31432abe2e2339ad105b";

fn octets(s: &str) -> Value {
    Value::OctetString(Bytes::copy_from_slice(s.as_bytes()))
}

fn get_pdu(rid: i32, oids: &[&str]) -> Vec<u8> {
    let vbs: Vec<_> = oids.iter().map(|o| (snmp::oid(o), Value::Null)).collect();
    snmp::pdu(0xA0, rid, 0, 0, &vbs)
}

/// The system group of rsh-proto-snmp's illustrative tree, in order.
fn system_group() -> Vec<String> {
    let text = std::fs::read_to_string(
        crate_dir().join("../rsh-proto-snmp/tests/fixtures/illustrative-device.tree.yaml"),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("- { oid: "))
        .filter_map(|l| l.split(',').next())
        .filter(|o| o.starts_with("1.3.6.1.2.1.1."))
        .map(str::to_owned)
        .collect()
}

/// The engine identifier the persona's own serial would give (the descriptor replaces the
/// serial with a per-decoy kept value).
fn persona_engine_id() -> Vec<u8> {
    let mut d = sha2::Sha256::new();
    d.update(b"rsh-proto-snmp/engine-id");
    d.update(b"EXA-0000-TEST-0001");
    let digest = d.finalize();
    let mut want = hex::decode("80007ed905").unwrap_or_default();
    want.extend_from_slice(digest.get(..8).unwrap_or_default());
    want
}

fn vid(h: &str) -> Payload {
    Payload::new(
        pt::V1_VID,
        0,
        Body::VendorId {
            data: hex::decode(h).unwrap_or_default(),
        },
    )
}

fn result_of(e: &serde_json::Value) -> Option<&str> {
    str_at(e, "/rshoney/credential/result")
}

fn bool_at(e: &serde_json::Value, p: &str) -> Option<bool> {
    e.pointer(p).and_then(serde_json::Value::as_bool)
}

fn u64_at(e: &serde_json::Value, p: &str) -> u64 {
    e.pointer(p)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

/// Waits until the node has closed every session it opened (no new close summary for a
/// while).
async fn quiet(farm: &Farm) -> Vec<serde_json::Value> {
    let mut last = usize::MAX;
    let mut stable = 0;
    for _ in 0..200 {
        let v = farm.event_values();
        let n = summaries(&v).len();
        if n == last {
            stable += 1;
            if stable >= 3 {
                return v;
            }
        } else {
            stable = 0;
            last = n;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    farm.event_values()
}

// ---------------------------------------------------------------------------------------------
// SNMP
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snmp_communities_users_walk_and_events() {
    let mut f = DatagramFarm::start(DatagramOpts::default()).await;
    let to = f.udp_addr(SNMP);
    let c = Udp::new().await;

    // A community of the persona's table, answered after the persona's 20 ms delay (folded
    // into the reply by the node).
    let r = c
        .ask(to, &snmp::get(1, "public", 11, &[SYS_DESCR, SYS_NAME]))
        .await
        .unwrap_or_else(|| panic!("public is answered"));
    let p = snmp::response_pdu(&r);
    assert_eq!(p.request_id, 11);
    assert_eq!(
        p.varbinds.first().map(|v| v.value.clone()),
        Some(octets("Illustrative Router OS 1.2.3 (build 42)"))
    );
    // sysName = ${sysName}.${domain}, sysName taken from the decoy's facts.
    assert_eq!(
        p.varbinds.get(1).map(|v| v.value.clone()),
        Some(octets("vpn-gw-01.corp.example"))
    );

    // An unknown community: the persona says silence.
    assert!(
        c.silent(
            to,
            &snmp::get(1, "nope", 12, &[SYS_DESCR]),
            Duration::from_millis(400)
        )
        .await
    );

    // A community that is the password of a honey account: policy_access (view "system").
    let r = c
        .ask(
            to,
            &snmp::get(1, HONEY_COMMUNITY, 13, &[SYS_DESCR, IF_DESCR_1]),
        )
        .await
        .unwrap_or_else(|| panic!("honey community is answered"));
    let p = snmp::response_pdu(&r);
    assert!(matches!(
        p.varbinds.first().map(|v| &v.value),
        Some(Value::OctetString(_))
    ));
    assert_eq!(
        p.varbinds.get(1).map(|v| v.value.clone()),
        Some(Value::NoSuchObject)
    );

    // A walk returns the descriptor's tree.
    let mut cur = "1.3.6.1.2.1.1".to_owned();
    let mut walked = Vec::new();
    for rid in 100..200 {
        let r = c
            .ask(to, &snmp::get_next(1, "public", rid, &[cur.as_str()]))
            .await
            .unwrap_or_else(|| panic!("get-next answered"));
        let p = snmp::response_pdu(&r);
        let name = p
            .varbinds
            .first()
            .map(|v| v.name.to_string())
            .unwrap_or_default();
        if !name.starts_with("1.3.6.1.2.1.1.") {
            break;
        }
        walked.push(name.clone());
        cur = name;
    }
    assert_eq!(walked, system_group());

    // SNMPv3: the user whose pass phrase is the persona account's password.
    let mut m = Manager::new(USM_USER.0).auth(AuthProtocol::HmacSha1, USM_USER.1);
    let d = m.discovery();
    let rep = m.parse(&c.ask(to, &d).await.unwrap_or_else(|| panic!("discovery")));
    m.learn(&rep);
    assert!(m.engine_id.starts_with(&[0x80, 0x00, 0x7e, 0xd9, 0x05]));
    assert_ne!(m.engine_id, persona_engine_id(), "per-decoy engine id");
    let req = m.request(&get_pdu(21, &[SYS_DESCR]), 1);
    let r = m.parse(&c.ask(to, &req).await.unwrap_or_else(|| panic!("usm get")));
    assert_eq!(r.digest_ok, Some(true));
    assert_eq!(r.pdu.pdu_type.tag(), 0xA2);
    assert!(matches!(
        r.pdu.varbinds.first().map(|v| &v.value),
        Some(Value::OctetString(_))
    ));

    // A wrong pass phrase and an unknown user get the persona's reports.
    let mut wrong = Manager::new(USM_USER.0).auth(AuthProtocol::HmacSha1, "wrong-pass-9");
    (wrong.engine_id, wrong.boots, wrong.time) = (m.engine_id.clone(), m.boots, m.time);
    let req = wrong.request(&get_pdu(22, &[SYS_DESCR]), 1);
    let r = wrong.parse(&c.ask(to, &req).await.unwrap_or_else(|| panic!("report")));
    assert_eq!(r.pdu.pdu_type.tag(), 0xA8);
    assert_eq!(snmp::names(&r.pdu), vec![USM_WRONG_DIGESTS]);
    let mut mallory = Manager::new("mallory");
    (mallory.engine_id, mallory.boots, mallory.time) = (m.engine_id.clone(), m.boots, m.time);
    let req = mallory.request(&get_pdu(23, &[SYS_DESCR]), 0);
    let r = mallory.parse(&c.ask(to, &req).await.unwrap_or_else(|| panic!("report")));
    assert_eq!(snmp::names(&r.pdu), vec![USM_UNKNOWN_USERS]);

    // Windows last one second here: the next datagram after that closes the window and the
    // node publishes its summary. The answer delays alone take about that long, so the
    // conversation may span two windows: count over all of them.
    const LEAST: u64 = 20;
    let summed = |v: &[serde_json::Value], field: &str| -> u64 {
        actions(v, "rshoney.snmp", "datagram-summary")
            .iter()
            .map(|s| u64_at(s, &format!("/rshoney/snmp/aggregate/{field}")))
            .sum()
    };
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let _ = c
        .ask(to, &snmp::get(1, "public", 30, &[SYS_DESCR]))
        .await
        .unwrap_or_else(|| panic!("answered"));
    let events = f
        .farm
        .wait_for("snmp window summaries", |v| summed(v, "replies") >= LEAST)
        .await;
    assert_events_valid(&events);

    let creds = credentials(&events, "snmp");
    let community = |result: &str, honey: bool| {
        creds.iter().any(|e| {
            str_at(e, "/rshoney/credential/mechanism") == Some("community")
                && result_of(e) == Some(result)
                && bool_at(e, "/rshoney/credential/honey_account").unwrap_or(false) == honey
        })
    };
    assert!(community("accepted", false), "public: {creds:?}");
    assert!(community("rejected", false), "nope: {creds:?}");
    let honey = creds
        .iter()
        .find(|e| bool_at(e, "/rshoney/credential/honey_account") == Some(true))
        .unwrap_or_else(|| panic!("honey community: {creds:?}"));
    assert_eq!(result_of(honey), Some("accepted"));
    assert_eq!(
        str_at(honey, "/rshoney/credential/principal"),
        Some("snmp-ro")
    );
    let usm: Vec<_> = creds
        .iter()
        .filter(|e| str_at(e, "/rshoney/credential/mechanism") == Some("usm"))
        .collect();
    let ops_ok = usm
        .iter()
        .find(|e| result_of(e) == Some("accepted"))
        .unwrap_or_else(|| panic!("usm accepted: {usm:?}"));
    assert_eq!(str_at(ops_ok, "/user/name"), Some(USM_USER.0));
    assert!(
        find_str(ops_ok, "crackable").is_some_and(|l| l.starts_with("$SNMPv3$")),
        "{ops_ok}"
    );
    assert!(
        usm.iter()
            .any(|e| result_of(e) == Some("rejected") && find_str(e, "crackable").is_some()),
        "{usm:?}"
    );

    // Requests: published once per kind and window, the rest counted in the summary.
    let requests = actions(&events, "rshoney.snmp", "snmp-request");
    assert!(
        requests
            .iter()
            .any(|e| str_at(e, "/rshoney/snmp/pdu") == Some("getnext")),
        "{requests:?}"
    );
    assert!(
        requests.len() < 20,
        "a walk is not one event per datagram: {}",
        requests.len()
    );
    assert!(
        requests
            .iter()
            .any(|e| str_at(e, "/rshoney/response/basis") == Some("synthetic"))
    );
    for (field, least) in [("datagrams", LEAST), ("repeats", 10), ("replies", LEAST)] {
        let n = summed(&events, field);
        assert!(n >= least, "{field}: {n}");
    }

    // Secrets only ever appear in credential events.
    for e in &events {
        if dataset(e) != "rshoney.credential" {
            let s = e.to_string();
            for secret in [HONEY_COMMUNITY, USM_USER.1, "\"public\"", "\"nope\""] {
                assert!(!s.contains(secret), "{secret} in {e}");
            }
        }
    }

    // The persona's answer delay was folded, not dropped.
    let inst = f.snmp.instances();
    assert_eq!(inst.len(), 1);
    let st = inst[0].state();
    assert!(st.driver.folded >= 20, "{st:?}");
    assert_eq!(st.driver.fold_expired, 0, "{st:?}");
    assert_eq!(st.waiting, 0);
    f.farm.stop().await;
}

/// No honey password (a community that is an account's password, a USM pass phrase, an IKE
/// pre-shared key) reaches a published event or a TRACE log line, even when the attacker
/// sends it in the clear: as a community (alone or inside a longer guess), a SET value, a
/// USM user name, an IKE identity.
#[test]
fn honey_passwords_never_reach_an_event_or_a_log_line() {
    traced_test(|| async {
        let logs = TraceLogs::start();
        let mut f = DatagramFarm::start(DatagramOpts::default()).await;
        let to = f.udp_addr(SNMP);
        let ike_to = f.udp_addr(IKE);
        let c = Udp::new().await;
        let wait = Duration::from_millis(300);

        // Communities: the honey one, a guess that contains it, and SET values that carry the
        // USM pass phrase and the IKE key.
        let _ = c
            .ask(to, &snmp::get(1, HONEY_COMMUNITY, 1, &[SYS_DESCR]))
            .await;
        let guess = format!("old-{HONEY_COMMUNITY}");
        let _ = c
            .silent(to, &snmp::get(1, &guess, 2, &[SYS_DESCR]), wait)
            .await;
        let vbs = [
            (snmp::oid(SYS_NAME), octets(USM_USER.1)),
            (snmp::oid(SYS_DESCR), octets(IKE_IDENTITY.1)),
        ];
        let _ = c.silent(to, &snmp::set(1, "public", 3, &vbs), wait).await;
        let _ = c
            .silent(to, &snmp::set(1, HONEY_COMMUNITY, 4, &vbs), wait)
            .await;

        // SNMPv3: the honey user with its pass phrase, then the pass phrase as a user name.
        let mut m = Manager::new(USM_USER.0).auth(AuthProtocol::HmacSha1, USM_USER.1);
        let d = m.discovery();
        let rep = m.parse(&c.ask(to, &d).await.unwrap_or_else(|| panic!("discovery")));
        m.learn(&rep);
        let req = m.request(&get_pdu(5, &[SYS_DESCR]), 1);
        let _ = c.ask(to, &req).await;
        let mut named = Manager::new(USM_USER.1);
        (named.engine_id, named.boots, named.time) = (m.engine_id.clone(), m.boots, m.time);
        let req = named.request(&get_pdu(6, &[SYS_DESCR]), 0);
        let _ = c.silent(to, &req, wait).await;

        // IKE: the key as an aggressive-mode identity, then IKEv2 with the honey identity and
        // its key.
        let ca = Udp::new().await;
        let mut am = V1Client::new(81, &[ike::V1_AES128_SHA1_PSK_G2]);
        am.idii.data = IKE_IDENTITY.1.as_bytes().to_vec();
        let _ = ca.silent(ike_to, &am.am1(), wait).await;
        let c2 = Udp::new().await;
        let mut v2 = V2Client::new(23, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19);
        if let Some(r) = c2.ask(ike_to, &v2.sa_init()).await {
            let mut s = v2.session(&r);
            let idi = V2Session::idi(2, IKE_IDENTITY.0.as_bytes());
            let msg = s.sealed(35, s.auth_payloads(&idi, IKE_IDENTITY.1.as_bytes()));
            let _ = c2.silent(ike_to, &msg, wait).await;
        }

        // Windows last one second: the next datagrams close them and publish the summaries.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let _ = c.ask(to, &snmp::get(1, "public", 7, &[SYS_DESCR])).await;
        let _ = ca.silent(ike_to, &am.am1(), wait).await;
        let _ = f
            .farm
            .wait_for("snmp window summary", |v| {
                !actions(v, "rshoney.snmp", "datagram-summary").is_empty()
                    && credentials(v, "ike").len() >= 2
            })
            .await;
        f.farm.stop().await;
        assert!(
            published_contains(&f.farm, "[redacted]"),
            "nothing was redacted"
        );
        assert_secrets_absent(
            &f.farm,
            &logs,
            &[HONEY_COMMUNITY, USM_USER.1, IKE_IDENTITY.1],
        );
    });
}

/// Runs a net-snmp tool with an isolated configuration directory.
async fn net_snmp(tool: std::path::PathBuf, args: Vec<String>) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let conf = dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(tool)
            .args(&args)
            .env("SNMPCONFPATH", &conf)
            .env("SNMP_PERSISTENT_DIR", &conf)
            .env("MIBS", "")
            .output()
    })
    .await
    .unwrap_or_else(|e| panic!("{e}"))
    .unwrap_or_else(|e| panic!("{e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snmp_answers_net_snmp_tools() {
    let (Some(get), Some(walk)) = (find_tool("snmpget"), find_tool("snmpwalk")) else {
        eprintln!("skipped: net-snmp's snmpget/snmpwalk not installed");
        return;
    };
    let mut f = DatagramFarm::start(DatagramOpts::default()).await;
    let to = f.udp_addr(SNMP);
    let host = format!("udp:127.0.0.1:{}", to.port());
    let common = |v: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = ["-On", "-t", "2", "-r", "0"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        a.extend(v.iter().map(|s| (*s).to_owned()));
        a
    };

    let (ok, out) = net_snmp(
        get.clone(),
        common(&["-v2c", "-c", "public", &host, SYS_DESCR]),
    )
    .await;
    assert!(ok, "{out}");
    assert!(
        out.contains("Illustrative Router OS 1.2.3 (build 42)"),
        "{out}"
    );

    let (ok, out) = net_snmp(
        walk,
        common(&["-v2c", "-c", HONEY_COMMUNITY, &host, "1.3.6.1.2.1.1"]),
    )
    .await;
    assert!(ok, "{out}");
    // The honey community's view is the system group: the walk ends there.
    let lines = out
        .lines()
        .filter(|l| l.starts_with(".1.3.6.1.2.1.1.") && !l.contains("No more variables"))
        .count();
    assert_eq!(lines, system_group().len(), "{out}");
    assert!(
        out.contains("No more variables left in this MIB View"),
        "{out}"
    );

    let (ok, out) = net_snmp(
        get.clone(),
        common(&[
            "-v3",
            "-l",
            "authNoPriv",
            "-u",
            USM_USER.0,
            "-a",
            "SHA",
            "-A",
            USM_USER.1,
            &host,
            SYS_NAME,
        ]),
    )
    .await;
    assert!(ok, "{out}");
    assert!(out.contains("vpn-gw-01.corp.example"), "{out}");

    let (ok, out) = net_snmp(get, common(&["-v2c", "-c", "nope", &host, SYS_DESCR])).await;
    assert!(!ok, "{out}");
    assert!(out.contains("Timeout"), "{out}");
    f.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snmp_tree_imported_from_a_walk() {
    let mut f = DatagramFarm::start(DatagramOpts {
        tree: SnmpTree::Walk,
        ..DatagramOpts::default()
    })
    .await;
    let to = f.udp_addr(SNMP);
    let c = Udp::new().await;
    let r = c
        .ask(to, &snmp::get(1, "public", 1, &[SYS_DESCR, SYS_NAME]))
        .await
        .unwrap_or_else(|| panic!("answered"));
    let p = snmp::response_pdu(&r);
    assert_eq!(
        p.varbinds.first().map(|v| v.value.clone()),
        Some(octets("Illustrative Switch OS 9.9 \"lab\" build"))
    );
    assert_eq!(
        p.varbinds.get(1).map(|v| v.value.clone()),
        Some(octets("sw-lab-01"))
    );
    let inst = f.snmp.instances();
    assert_eq!(inst.len(), 1);
    let warnings = rsh_farm::services::ServiceInstance::warnings(inst[0].as_ref());
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("snmp-walk/illustrative-walk")),
        "{warnings:?}"
    );
    f.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// IKE
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ike_first_exchanges_credentials_and_nat_t() {
    let mut f = DatagramFarm::start(DatagramOpts::default()).await;
    let to = f.udp_addr(IKE);
    let to_natt = f.udp_addr(IKE_NATT);

    // IKEv1 main mode, first exchange: the persona's exact answer.
    let c1 = Udp::new().await;
    let mut v1 = V1Client::new(1, &[ike::V1_AES128_SHA1_PSK_G2]);
    v1.vids = vec![hex::decode(RFC3947_VID).unwrap_or_default()];
    let r = c1.ask(to, &v1.mm1()).await.unwrap_or_else(|| panic!("MM2"));
    let m = ike::parse(&r);
    let r_spi = m.header.responder_spi;
    assert_eq!(r_spi[0], 0xa1, "persona's SPI prefix");
    let expected = ike::message(
        ike::v1_header(v1.i_spi, r_spi, 2, 0, 0),
        vec![
            Payload::new(pt::V1_SA, 0, Body::SaV1(v1.sa.clone())),
            vid(PERSONA_VID),
            vid(RFC3947_VID),
        ],
    );
    assert_eq!(hex::encode(&r), hex::encode(&expected));

    // IKEv1 aggressive mode with the honey identity: HASH_R is computed with the honey
    // account's password, so the crackable line is real.
    let ca = Udp::new().await;
    let mut am = V1Client::new(80, &[ike::V1_AES128_SHA1_PSK_G2]);
    am.idii.data = IKE_IDENTITY.0.as_bytes().to_vec();
    let am2 = ca.ask(to, &am.am1()).await.unwrap_or_else(|| panic!("AM2"));
    let _ = am.read_am2(&am2);

    // IKEv2: IKE_SA_INIT, then IKE_AUTH with the honey identity's key (accepted as the honey
    // account) and with a guess (rejected). The persona answers AUTHENTICATION_FAILED to both.
    let c2 = Udp::new().await;
    let mut v2 = V2Client::new(21, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19);
    let r = c2
        .ask(to, &v2.sa_init())
        .await
        .unwrap_or_else(|| panic!("IKE_SA_INIT answer"));
    let m = ike::parse(&r);
    assert_eq!(m.header.exchange_type, 34);
    assert_eq!(m.header.responder_spi[0], 0xa1);
    let mut s = v2.session(&r);
    let idi = V2Session::idi(2, IKE_IDENTITY.0.as_bytes());
    let msg = s.sealed(35, s.auth_payloads(&idi, IKE_IDENTITY.1.as_bytes()));
    let a = c2
        .ask(to, &msg)
        .await
        .unwrap_or_else(|| panic!("IKE_AUTH answer"));
    let (_, payloads) = s.open(&a);
    assert_eq!(ike::notify_types(&payloads), vec![24]);

    let c3 = Udp::new().await;
    let mut v2b = V2Client::new(22, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19);
    let r = c3
        .ask(to, &v2b.sa_init())
        .await
        .unwrap_or_else(|| panic!("IKE_SA_INIT answer"));
    let mut sb = v2b.session(&r);
    let msg = sb.sealed(35, sb.auth_payloads(&idi, b"guess-1"));
    let a = c3
        .ask(to, &msg)
        .await
        .unwrap_or_else(|| panic!("IKE_AUTH answer"));
    let (_, payloads) = sb.open(&a);
    assert_eq!(ike::notify_types(&payloads), vec![24]);

    // NAT traversal: IKE_SA_INIT on 500 behind a (claimed) NAT, IKE_AUTH floated to 4500
    // with the non-ESP marker from another port: the same responder continues the exchange.
    let c4 = Udp::new().await;
    let c4f = Udp::new().await;
    let mut v2n = V2Client::new(29, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19)
        .with_natd(ike::addr("10.0.0.2:500"), decoy_addr(DECOY_IP, IKE));
    let r = c4
        .ask(to, &v2n.sa_init())
        .await
        .unwrap_or_else(|| panic!("IKE_SA_INIT answer"));
    let mut sn = v2n.session(&r);
    let alice = V2Session::idi(3, b"alice@example.test");
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(sn.sealed(35, sn.auth_payloads(&alice, b"k")));
    let out = c4f
        .ask(to_natt, &wire)
        .await
        .unwrap_or_else(|| panic!("answer on 4500"));
    assert_eq!(out.get(..4), Some(&[0u8, 0, 0, 0][..]), "non-ESP marker");
    let (_, payloads) = sn.open(out.get(4..).unwrap_or_default());
    assert_eq!(ike::notify_types(&payloads), vec![24]);
    // Keepalives on 4500 are never answered.
    assert!(
        c4f.silent(to_natt, &[0xff], Duration::from_millis(300))
            .await
    );

    let events = f
        .farm
        .wait_for("ike credentials", |v| credentials(v, "ike").len() >= 4)
        .await;
    assert_events_valid(&events);
    let creds = credentials(&events, "ike");
    let honey = creds
        .iter()
        .find(|e| {
            str_at(e, "/rshoney/credential/mechanism") == Some("ikev2-psk")
                && result_of(e) == Some("accepted")
        })
        .unwrap_or_else(|| panic!("accepted ikev2-psk: {creds:?}"));
    assert_eq!(str_at(honey, "/user/name"), Some(IKE_IDENTITY.0));
    assert_eq!(
        bool_at(honey, "/rshoney/credential/honey_account"),
        Some(true)
    );
    assert_eq!(
        str_at(honey, "/rshoney/credential/principal"),
        Some(IKE_IDENTITY.0)
    );
    assert_eq!(
        bool_at(honey, "/rshoney/credential/matches_persona_key"),
        Some(true)
    );
    assert!(
        find_str(honey, "crackable").is_some_and(|l| l.starts_with("$ikev2-psk$")),
        "{honey}"
    );
    assert!(
        creds.iter().any(|e| {
            str_at(e, "/rshoney/credential/mechanism") == Some("ikev2-psk")
                && result_of(e) == Some("rejected")
                && str_at(e, "/user/name") == Some(IKE_IDENTITY.0)
        }),
        "{creds:?}"
    );
    // The aggressive-mode line verifies against the honey password.
    let line = creds
        .iter()
        .filter_map(|e| find_str(e, "crackable"))
        .find(|l| {
            ikev1::check_psk_crack_line(l, HashAlg::Sha1, IKE_IDENTITY.1.as_bytes()).is_some()
        })
        .unwrap_or_else(|| panic!("aggressive-mode line: {creds:?}"));
    assert_eq!(
        ikev1::check_psk_crack_line(line, HashAlg::Sha1, IKE_IDENTITY.1.as_bytes()),
        Some(true)
    );

    // Client fingerprint material.
    let offers = actions(&events, "rshoney.ike", "ike-client-offer");
    assert!(
        offers.iter().any(|e| {
            e.pointer("/rshoney/ike/vendor_ids")
                .and_then(|v| v.as_array())
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(RFC3947_VID)))
        }),
        "{offers:?}"
    );
    assert!(
        offers
            .iter()
            .all(|e| str_at(e, "/rshoney/ike/fingerprint/hash").is_some()),
        "{offers:?}"
    );
    let exchanges = actions(&events, "rshoney.ike", "ike-exchange");
    assert!(
        exchanges
            .iter()
            .any(|e| str_at(e, "/rshoney/ike/exchange") == Some("ike_sa_init")),
        "{exchanges:?}"
    );
    assert!(
        exchanges
            .iter()
            .any(|e| str_at(e, "/rshoney/ike/exchange") == Some("main")),
        "{exchanges:?}"
    );
    for e in &events {
        if dataset(e) != "rshoney.credential" {
            assert!(!e.to_string().contains(IKE_IDENTITY.1), "{e}");
        }
    }

    // One responder serves both IKE surfaces.
    assert_eq!(f.ike.instances().len(), 1);
    f.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// State expiry
// ---------------------------------------------------------------------------------------------

/// The SNMP and IKE events of a first exchange fit in a small part of a stack.
#[test]
fn snmp_and_ike_fit_in_a_small_part_of_a_worker_stack() {
    // Tighter than the sessions' guard: these paths are short, and 768 KiB hid large mappers.
    on_worker_stacks(SMALL_STACK - 128 * 1024, async {
        let mut f = DatagramFarm::start(DatagramOpts::default()).await;
        let c = Udp::new().await;
        let get = snmp::get(1, "public", 11, &[SYS_DESCR]);
        assert!(c.ask(f.udp_addr(SNMP), &get).await.is_some(), "SNMP");
        let v1 = V1Client::new(1, &[ike::V1_AES128_SHA1_PSK_G2]);
        assert!(c.ask(f.udp_addr(IKE), &v1.mm1()).await.is_some(), "IKE");
        f.farm
            .wait_for("snmp and ike events", |v| {
                !of_dataset(v, "rshoney.snmp").is_empty()
                    && !of_dataset(v, "rshoney.ike").is_empty()
            })
            .await;
        f.farm.stop().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timers_run_on_ticks_retransmit_and_expire_state() {
    let mut f = DatagramFarm::start(DatagramOpts::default()).await;
    let ike_to = f.udp_addr(IKE);
    let snmp_to = f.udp_addr(SNMP);
    let c = Udp::new().await;
    // An IKEv1 main-mode exchange (the persona retransmits IKEv1 answers) and an IKEv2 one.
    let v1 = V1Client::new(5, &[ike::V1_AES128_SHA1_PSK_G2]);
    let first = c
        .ask(ike_to, &v1.mm1())
        .await
        .unwrap_or_else(|| panic!("mm2"));
    let mut v2 = V2Client::new(5, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19);
    let v2c = Udp::new().await;
    assert!(v2c.ask(ike_to, &v2.sa_init()).await.is_some());
    let s = Udp::new().await;
    assert!(
        s.ask(snmp_to, &snmp::get(1, "public", 1, &[SYS_DESCR]))
            .await
            .is_some()
    );
    let ike_i = f.ike.instances().pop().unwrap_or_else(|| panic!("ike"));
    let snmp_i = f.snmp.instances().pop().unwrap_or_else(|| panic!("snmp"));
    let before = ike_i.state();
    assert_eq!(before.half_open, 2, "{before:?}");
    assert!(before.timers >= 1, "{before:?}");
    assert_eq!(snmp_i.state().tracked_sources, 1);

    // The node ticks the instance: the persona's first IKEv1 retransmission (due after
    // 300 ms) reaches the initiator, the same bytes as the first answer, with no datagram
    // needed to fire it; it went through the node's guard (the initiator sent recently).
    let again = c
        .recv(Duration::from_secs(3))
        .await
        .unwrap_or_else(|| panic!("no retransmission"));
    assert_eq!(again, first, "a retransmission repeats the answer");
    until("retransmission handed to the node", 5, || {
        let s = ike_i.state();
        s.engine_retransmissions >= 1 && s.driver.unsolicited_handed >= 1
    })
    .await;
    assert!(metric_value(&f.farm.node().metrics_text(), "unsolicited_sent") >= 1);

    // Half-open lifetime 1.5 s, source idling 1 s: both expire on time, without traffic.
    until("expiry", 6, || {
        ike_i.state().half_open == 0 && snmp_i.state().tracked_sources == 0
    })
    .await;
    let after = ike_i.state();
    assert_eq!(after.half_open, 0, "{after:?}");
    assert_eq!(after.waiting, 0);
    assert_eq!(after.timers, 0, "{after:?}");
    let ws = rsh_farm::services::ServiceInstance::warnings(ike_i.as_ref());
    assert!(
        !ws.iter().any(|w| w.contains("retransmi")),
        "no retransmission warning any more: {ws:?}"
    );
    f.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Safety
// ---------------------------------------------------------------------------------------------

fn spoofed(base: [u8; 4], i: u32) -> SocketAddr {
    let ip = Ipv4Addr::from(u32::from(Ipv4Addr::from(base)).wrapping_add(i));
    SocketAddr::new(
        IpAddr::V4(ip),
        u16::try_from(1024 + i % 60_000).unwrap_or(1024),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spoofed_flood_stays_within_budgets() {
    let mut f = DatagramFarm::start(DatagramOpts {
        channel: true,
        ..DatagramOpts::default()
    })
    .await;
    let n: u32 = 600;
    let started = Instant::now();

    // SNMP: the most amplifying request there is (get-bulk over everything).
    // Bursts of 100 datagrams every 50 ms (the node's own per-decoy session cap would
    // otherwise refuse most of them before they reach a service).
    let bulk = snmp::get_bulk("public", 7, 0, 100, &["1.3.6.1"]);
    for i in 0..n {
        assert!(f.inject(spoofed([198, 51, 100, 0], i), SNMP, &bulk).await);
        if i % 100 == 99 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let _ = quiet(&f.farm).await;
    // IKE: IKE_SA_INIT with a distinct initiator SPI from every source.
    let init = V2Client::new(40, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19).sa_init();
    for i in 0..n {
        let mut m = init.clone();
        if let Some(spi) = m.get_mut(..8) {
            spi.copy_from_slice(&(u64::from(i) + 1).to_be_bytes());
        }
        assert!(f.inject(spoofed([203, 0, 113, 0], i), IKE, &m).await);
        if i % 100 == 99 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let events = quiet(&f.farm).await;
    let elapsed = started.elapsed().as_secs_f64();
    let replies = f
        .channel
        .as_ref()
        .map(|c| c.replies().take())
        .unwrap_or_default();
    let (snmp_r, ike_r): (Vec<_>, Vec<_>) = replies
        .iter()
        .partition(|(p, _)| matches!(p.ip(), IpAddr::V4(v) if v.octets()[0] == 198));

    // SNMP: no reply above max(allowance 512, 3 × request); replies within the persona's
    // global rate (burst 300, 50 per second).
    let cap = 512usize.max(bulk.len() * 3);
    assert!(!snmp_r.is_empty());
    assert!(snmp_r.iter().all(|(_, b)| b.len() <= cap), "cap {cap}");
    let snmp_budget = 300.0 + 50.0 * (elapsed + 1.0);
    assert!(
        (snmp_r.len() as f64) <= snmp_budget,
        "{} SNMP replies in {elapsed:.1} s",
        snmp_r.len()
    );
    let snmp_bytes: usize = snmp_r.iter().map(|(_, b)| b.len()).sum();
    assert!(snmp_r.len() < n as usize, "the persona's rate budget bites");
    assert!(snmp_bytes <= snmp_r.len() * cap);
    let s = f
        .snmp
        .instances()
        .pop()
        .unwrap_or_else(|| panic!("snmp"))
        .state();
    assert!(s.tracked_sources <= 128, "{s:?}");
    assert!(s.telemetry.suppressed > 0, "{s:?}");

    // IKE: replies within the persona's amplification factor (6×), state within the
    // engine's limits.
    assert!(!ike_r.is_empty());
    assert!(
        ike_r.iter().all(|(_, b)| b.len() <= init.len() * 6),
        "request {} bytes",
        init.len()
    );
    // One answer per request, plus the persona's IKEv2 retransmissions (2) for the
    // exchanges it keeps (at most 64 half-open): timers now send them, through the node's
    // guard, to sources that sent recently.
    assert!(
        ike_r.len() <= n as usize + 64 * 2,
        "{} IKE datagrams",
        ike_r.len()
    );
    // Per source, replies and retransmissions together stay within the node's
    // amplification guard (defaults: 4096 bytes + 12 × bytes received).
    let guard = rsh_farm::config::DatagramLimits::default();
    let mut per_source: std::collections::HashMap<IpAddr, usize> = Default::default();
    for (p, b) in &ike_r {
        *per_source.entry(p.ip()).or_default() += b.len();
    }
    let ceiling =
        guard.amplification_allowance_bytes as f64 + guard.amplification_ratio * init.len() as f64;
    assert!(
        per_source.values().all(|b| *b as f64 <= ceiling),
        "a source got more than {ceiling} bytes"
    );
    // Past the persona's threshold (64 half-open exchanges) the answer is a cookie demand:
    // no Diffie-Hellman work and no state for spoofed sources.
    let cookies = ike_r
        .iter()
        .filter(|(_, b)| ike::notify_types(&ike::parse(b).payloads).contains(&16390))
        .count();
    // Under load some of the flood never arrives: the sources that were answered are what
    // counts.
    let answered = per_source.len();
    assert!(answered > 64, "only {answered} sources answered");
    assert!(
        cookies >= answered - 64,
        "{cookies} cookie demands for {answered} sources"
    );
    let st = f
        .ike
        .instances()
        .pop()
        .unwrap_or_else(|| panic!("ike"))
        .state();
    assert!(st.half_open <= 64, "{st:?}");
    assert!(st.tracked_sources <= 4096, "{st:?}");
    assert!(st.pending_sends <= 2048, "{st:?}");
    assert_eq!(st.waiting, 0, "{st:?}");

    // Events: within the two aggregators' budgets (burst 400, 50 per second each).
    let service_events = events
        .iter()
        .filter(|e| {
            matches!(
                dataset(e),
                "rshoney.snmp" | "rshoney.ike" | "rshoney.credential" | "rshoney.anomaly"
            )
        })
        .count();
    let event_budget = 2.0 * (400.0 + 50.0 * (elapsed + 1.0));
    assert!(
        (service_events as f64) <= event_budget,
        "{service_events} events in {elapsed:.1} s"
    );
    assert!(service_events < 2 * n as usize, "{service_events}");
    f.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Arbitrary input
// ---------------------------------------------------------------------------------------------

fn datagram_input(snmp_seed: Vec<u8>, ike_seed: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    let mutate = |seed: Vec<u8>| {
        (
            prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
            0..=seed.len(),
        )
            .prop_map(move |(flips, cut)| {
                let mut v = seed.clone();
                for (i, b) in flips {
                    if !v.is_empty() {
                        let at = i.index(v.len());
                        if let Some(x) = v.get_mut(at) {
                            *x = b;
                        }
                    }
                }
                v.truncate(cut.max(1));
                v
            })
    };
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..1500),
        mutate(snmp_seed),
        mutate(ike_seed.clone()),
        mutate(ike_seed).prop_map(|m| {
            let mut v = vec![0, 0, 0, 0];
            v.extend(m);
            v
        }),
    ]
}

#[test]
fn arbitrary_datagrams_never_panic_the_node() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let f = rt.block_on(DatagramFarm::start(DatagramOpts {
        channel: true,
        ..DatagramOpts::default()
    }));
    let snmp_seed = snmp::get_bulk("public", 3, 1, 10, &[SYS_DESCR, "1.3.6.1.2.1.2"]);
    let mut m = Manager::new(USM_USER.0).auth(AuthProtocol::HmacSha1, USM_USER.1);
    let v3_seed = m.discovery();
    let ike_seed = V2Client::new(60, ike::v2_sa(vec![ike::v2_cbc_proposal(19)]), 19).sa_init();
    let am_seed = V1Client::new(61, &[ike::V1_AES128_SHA1_PSK_G2]).am1();
    let ports = [SNMP, IKE, IKE_NATT];
    let counter = AtomicU32::new(1);
    let sent = AtomicU32::new(0);
    let mut runner = TestRunner::new(Config {
        cases: 160,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        prop_oneof![
            datagram_input(snmp_seed.clone(), ike_seed.clone()),
            datagram_input(v3_seed, am_seed),
        ],
        0..ports.len(),
    );
    let result = runner.run(&strategy, |(bytes, which)| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = spoofed([10, 0, 0, 0], n);
        let port = ports[which];
        rt.block_on(async {
            prop_assert!(f.inject(peer, port, &bytes).await);
            Ok(())
        })?;
        sent.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let expected = sent.load(Ordering::SeqCst) as usize;
    let events = rt.block_on(async {
        until("every datagram's session closed", 30, || {
            summaries(&f.farm.event_values()).len() >= expected
        })
        .await;
        f.farm.event_values()
    });
    assert_events_valid(&events);
    let metrics = f.farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut f = f;
    rt.block_on(f.farm.stop());
}
