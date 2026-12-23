#![cfg(feature = "svc-directory")]
//! The directory services (`ldap`, CLDAP, `kerberos`) end to end: real sockets and the
//! in-memory frontend, the svc-directory fixtures, the engines' own test clients, and the
//! system `ldapsearch` when installed.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_base::SystemEnv;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_proto_ldap::filter::Ava;
use rsh_proto_ldap::msg::{Change, CompareRequest, Control, ModifyRequest, PartialAttribute};
use rsh_proto_ldap::{Octets, ProtocolOp};
use rsh_proto_ntlm::NegotiateFlags;
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;
use crate::svc_directory_support::*;

fn people(uid: &str) -> String {
    format!("uid={uid},ou=people,{BASE_DN}")
}

// ---------------------------------------------------------------------------------------------
// LDAP over TCP: binds, searches, telemetry
// ---------------------------------------------------------------------------------------------

/// Passwords a client writes, changes or sends in a faulty message are in credential events
/// only: not in the write event's values, not in the extended operation's, not in the bytes an
/// anomaly shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passwords_written_or_changed_are_in_credential_events_only() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    assert_eq!(c.bind(&people(ALICE.0), ALICE.1).await.code, 0);
    let change = |operation: i64, value: &str| Change {
        operation,
        modification: PartialAttribute {
            name: Octets(b"userPassword".to_vec()),
            values: vec![Octets(value.as_bytes().to_vec())],
        },
    };
    c.send(ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets(people(ALICE.0).into_bytes()),
        changes: vec![change(1, "Atk-Deleted-1"), change(0, "Atk-Added-2")],
    }))
    .await;
    let _ = c.recv().await;
    // PasswordModifyRequestValue: [1] oldPasswd, [2] newPasswd.
    let mut body = Vec::new();
    for (tag, value) in [(0x81u8, "Atk-Former-3"), (0x82, "Atk-Chosen-4")] {
        body.extend([tag, value.len() as u8]);
        body.extend(value.as_bytes());
    }
    let mut value = vec![0x30, body.len() as u8];
    value.extend(body);
    let _ = c.extended("1.3.6.1.4.1.4203.1.11.1", Some(value)).await;
    // A simple bind whose length is written the long way: tolerated, and reported.
    let password = "Atk-Bytes-5";
    let mut bind = vec![
        0x02,
        0x01,
        0x03,
        0x04,
        0x01,
        b'x',
        0x80,
        password.len() as u8,
    ];
    bind.extend(password.as_bytes());
    let mut message = vec![0x02, 0x01, 0x09, 0x60, 0x81, bind.len() as u8];
    message.extend(bind);
    let mut frame = vec![0x30, message.len() as u8];
    frame.extend(message);
    c.send_raw(&frame).await;
    let _ = c.recv().await;
    drop(c);
    let events = d.farm.wait_summaries(1).await;
    d.farm.stop().await;
    assert_events_valid(&events);

    let (credentials, outside): (Vec<String>, Vec<String>) = d
        .farm
        .publisher
        .messages()
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .partition(|p| p.contains("\"rshoney.credential\""));
    assert!(
        outside.iter().any(|p| p.contains("\"rshoney.anomaly\"")),
        "no anomaly: {outside:?}"
    );
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    for secret in [
        "Atk-Deleted-1",
        "Atk-Added-2",
        "Atk-Former-3",
        "Atk-Chosen-4",
        "Atk-Bytes-5",
    ] {
        assert!(
            credentials.iter().any(|p| p.contains(secret)),
            "no credential for {secret}: {credentials:?}"
        );
        for p in &outside {
            assert!(
                !p.contains(secret) && !p.contains(&hex(secret)),
                "{secret}: {p}"
            );
        }
    }
}

/// A request that deletes many password values loses none of them: each is in one credential
/// event, and in no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_deleted_password_value_is_reported() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    assert_eq!(c.bind(&people(ALICE.0), ALICE.1).await.code, 0);
    let deleted: Vec<String> = (1..=20).map(|i| format!("Atk-Value-{i:02}")).collect();
    c.send(ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets(people(ALICE.0).into_bytes()),
        changes: vec![Change {
            operation: 1,
            modification: PartialAttribute {
                name: Octets(b"userPassword".to_vec()),
                values: deleted
                    .iter()
                    .map(|v| Octets(v.as_bytes().to_vec()))
                    .collect(),
            },
        }],
    }))
    .await;
    assert!(c.recv().await.is_some());
    c.unbind().await;
    let v = d.farm.wait_summaries(1).await;
    d.farm.stop().await;
    let creds = credentials(&v, "ldap");
    for secret in &deleted {
        let holding: Vec<&Value> = v
            .iter()
            .filter(|e| e.to_string().contains(secret))
            .collect();
        assert_eq!(holding.len(), 1, "{secret}: {holding:#?}");
        assert!(creds.iter().any(|c| *c == holding[0]), "{}", holding[0]);
    }
}

/// The LDAP events of a bind, a search and a CLDAP query fit in a small part of a stack.
#[test]
fn ldap_sessions_fit_in_a_small_part_of_a_worker_stack() {
    on_worker_stacks(SMALL_STACK, async {
        let mut d = DirFarm::start(DirOpts::ldap()).await;
        let mut c = Ldap::tcp(d.tcp(LDAP)).await;
        assert_eq!(c.bind(&people(ALICE.0), ALICE.1).await.code, 0);
        assert_eq!(c.search(BASE_DN, 2, "(objectClass=*)", &[]).await.code(), 0);
        drop(c);
        let udp = Udp::new().await;
        let query = cldap_query(
            7,
            "(&(clientTag=abc)(dnsDomain=corp.example))",
            &["serverPing"],
        );
        assert!(
            udp.ask(d.udp(LDAP), &query).await.is_some(),
            "no CLDAP reply"
        );
        let v = d
            .farm
            .wait_for("ldap events", |v| {
                !ldap_ops(v, "search").is_empty() && !ldap_ops(v, "cldap").is_empty()
            })
            .await;
        assert!(!of_dataset(&v, "rshoney.credential").is_empty(), "{v:?}");
        d.farm.stop().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ldap_binds_searches_and_reconnaissance_telemetry() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;

    // The root entry names the decoy's naming context (a fact of the decoy, not code).
    let root = c
        .search("", 0, "(objectClass=*)", &["namingContexts", "vendorName"])
        .await;
    assert_eq!(root.code(), 0, "{root:?}");
    assert_eq!(root.values("", "namingContexts"), vec![BASE_DN.to_owned()]);

    // Anonymous searches are refused by the alpha persona.
    let anon = c.search(BASE_DN, 2, "(uid=*)", &[]).await;
    assert_ne!(anon.code(), 0, "{anon:?}");

    // A wrong password, then the right one, by DN.
    let r = c.bind(&people(ALICE.0), "not-the-password").await;
    assert_eq!(r.code, 49, "{r:?}");
    let r = c.bind(&people(ALICE.0), ALICE.1).await;
    assert_eq!(r.code, 0, "{r:?}");

    // SPN enumeration asking for password attributes.
    let spn = c
        .search(
            BASE_DN,
            2,
            "(&(servicePrincipal=*)(!(objectClass=computer)))",
            &["servicePrincipal", "userPassword", "cn"],
        )
        .await;
    assert_eq!(spn.code(), 0, "{spn:?}");
    let svc = format!("cn=svc-backup,ou=services,{BASE_DN}");
    assert_eq!(spn.dns(), vec![svc.clone()], "{spn:?}");
    assert_eq!(
        spn.values(&svc, "servicePrincipal"),
        vec![format!("backup/files01.{DNS_DOMAIN}")]
    );
    // Never returned, whoever asks.
    assert!(spn.values(&svc, "userPassword").is_empty());

    // A directory dump.
    let all = c.search(BASE_DN, 2, "(objectClass=*)", &["*"]).await;
    assert_eq!(all.code(), 0, "{all:?}");
    assert!(all.entries.len() >= 12, "{}", all.entries.len());
    assert!(
        all.dns()
            .iter()
            .any(|dn| dn == &format!("cn=dc01,ou=computers,{BASE_DN}")),
        "{:?}",
        all.dns()
    );
    c.unbind().await;
    assert!(c.closed_within(Duration::from_secs(10)).await);

    let v = d.farm.wait_summaries(1).await;
    // Every bind attempt is a credential event, decided by the persona's accounts.
    let creds = credentials(&v, "ldap");
    assert_eq!(creds.len(), 2, "{creds:?}");
    assert_eq!(
        str_at(creds[0], "/rshoney/credential/result"),
        Some("rejected"),
        "{}",
        creds[0]
    );
    assert_eq!(
        str_at(creds[1], "/rshoney/credential/result"),
        Some("accepted"),
        "{}",
        creds[1]
    );
    for c in &creds {
        assert_eq!(
            c.pointer("/rshoney/credential/honey_account"),
            Some(&Value::Bool(true)),
            "{c}"
        );
        assert_eq!(
            str_at(c, "/rshoney/credential/account"),
            Some(ALICE.0),
            "{c}"
        );
    }
    // Searches carry base, scope, filter, attributes and the reconnaissance flags.
    let searches = ldap_ops(&v, "search");
    assert_eq!(searches.len(), 4, "{searches:?}");
    let s = searches[2];
    assert_eq!(str_at(s, "/rshoney/ldap/base_dn"), Some(BASE_DN));
    assert_eq!(str_at(s, "/rshoney/ldap/scope"), Some("sub"));
    assert!(
        str_at(s, "/rshoney/ldap/filter").is_some_and(|f| f.contains("servicePrincipal=*")),
        "{s}"
    );
    assert_eq!(
        s.pointer("/rshoney/ldap/requested_password_attributes"),
        Some(&serde_json::json!(["userPassword"])),
        "{s}"
    );
    assert!(
        s.pointer("/rshoney/ldap/filter_sensitive")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|x| x == "servicePrincipal")),
        "{s}"
    );
    assert_eq!(
        s.pointer("/rshoney/ldap/entries_returned"),
        Some(&serde_json::json!(1))
    );
    assert_eq!(
        str_at(s, "/rshoney/response/basis"),
        Some("synthetic"),
        "{s}"
    );
    // The SPN and the description of the service account are honeytokens: handed out.
    let emitted = honeytokens(&v, "emitted");
    assert!(
        emitted
            .iter()
            .any(|e| str_at(e, "/rshoney/honeytoken/planted_in")
                .is_some_and(|p| p.contains("svc-backup") && p.contains("servicePrincipal"))),
        "{emitted:?}"
    );
    assert_events_valid(&v);
    d.farm.stop().await;
}

/// A password sent outside a bind is in one credential event, and in no other event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ldap_passwords_outside_a_bind_are_one_credential_each() {
    const PASSWD: &str = "1.3.6.1.4.1.4203.1.11.1";
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
        out.extend_from_slice(content);
        out
    }
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    let me = people(ALICE.0);
    assert_eq!(c.bind(&me, ALICE.1).await.code, 0);
    let password = |value: &str| (Octets::from("userPassword"), Octets::from(value));

    let (attribute, value) = password("Compared-4411");
    c.send(ProtocolOp::CompareRequest(CompareRequest {
        dn: Octets::from(me.as_str()),
        ava: Ava { attribute, value },
    }))
    .await;
    assert!(c.recv().await.is_some());
    c.search(BASE_DN, 2, "(userPassword=Asserted-5522)", &["cn"])
        .await;
    let change = |operation, value: &str| {
        let (name, value) = password(value);
        Change {
            operation,
            modification: PartialAttribute {
                name,
                values: vec![value],
            },
        }
    };
    c.send(ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(me.as_str()),
        changes: vec![change(1, "Deleted-6633"), change(0, "Written-7744")],
    }))
    .await;
    assert!(c.recv().await.is_some());
    let modify = [tlv(0x80, me.as_bytes()), tlv(0x82, b"Changed-8855")].concat();
    c.extended(PASSWD, Some(tlv(0x30, &modify))).await;
    let generate = tlv(0x30, &tlv(0x80, me.as_bytes()));
    let answered = c.extended(PASSWD, Some(generate)).await;
    c.unbind().await;

    let v = d.farm.wait_summaries(1).await;
    let creds = credentials(&v, "ldap");
    for (mechanism, secret) in [
        ("ldap-password-compare", "Compared-4411"),
        ("ldap-password-filter", "Asserted-5522"),
        ("ldap-password-delete", "Deleted-6633"),
        ("ldap-password-write", "Written-7744"),
        ("ldap-password-write", "Changed-8855"),
    ] {
        let holding: Vec<&Value> = v
            .iter()
            .filter(|e| e.to_string().contains(secret))
            .collect();
        assert_eq!(holding.len(), 1, "{secret}: {holding:#?}");
        assert!(creds.iter().any(|c| *c == holding[0]), "{}", holding[0]);
        assert!(
            holding[0].to_string().contains(mechanism),
            "{mechanism}: {}",
            holding[0]
        );
    }
    let modifies = ldap_ops(&v, "password_modify");
    let given: Vec<_> = modifies
        .iter()
        .map(|e| e.pointer("/rshoney/ldap/new_password_given"))
        .collect();
    assert_eq!(
        given,
        [Some(&Value::Bool(true)), Some(&Value::Bool(false))],
        "{modifies:#?}"
    );
    // Only the password the server generated is on the operation's own credential.
    let generated: Vec<_> = creds
        .iter()
        .filter_map(|c| str_at(c, "/rshoney/credential/new_password"))
        .collect();
    assert_eq!(answered.code, 0, "{answered:?}");
    assert_eq!(generated.len(), 1, "{creds:#?}");
    assert!(!generated[0].contains('*'), "{generated:?}");
    assert_events_valid(&v);
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ldap_bind_names_map_to_the_persona_accounts() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    let cases = [
        (format!("{NETBIOS}\\{}", ALICE.0), ALICE.1, 0),
        (format!("{}@{DNS_DOMAIN}", ALICE.0), ALICE.1, 0),
        (ALICE.0.to_owned(), ALICE.1, 0),
        (format!("OTHER\\{}", ALICE.0), ALICE.1, 49),
        (people(BOB.0), BOB.1, 0),
        (
            "uid=nobody,ou=people,dc=corp,dc=example".to_owned(),
            "x",
            49,
        ),
    ];
    for (name, pw, code) in &cases {
        let r = c.bind(name, pw).await;
        assert_eq!(r.code, *code, "{name}: {r:?}");
    }
    c.unbind().await;
    let v = d.farm.wait_summaries(1).await;
    let creds = credentials(&v, "ldap");
    assert_eq!(creds.len(), cases.len(), "{creds:?}");
    // Bob is an ordinary account: accepted, not a honey account.
    let bob = creds[4];
    assert_eq!(
        bob.pointer("/rshoney/credential/honey_account"),
        Some(&Value::Bool(false))
    );
    assert_eq!(str_at(bob, "/rshoney/credential/result"), Some("accepted"));
    assert_events_valid(&v);
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_as_a_honeytoken_entry_trips_it() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    let r = c.bind(&people("heidi"), "guess").await;
    assert_eq!(r.code, 49, "{r:?}");
    c.unbind().await;
    let v = d.farm.wait_summaries(1).await;
    let tripped = honeytokens(&v, "tripped");
    assert_eq!(tripped.len(), 1, "{tripped:?}");
    assert!(
        str_at(tripped[0], "/rshoney/honeytoken/planted_in").is_some_and(|p| p.contains("heidi")),
        "{}",
        tripped[0]
    );
    assert_events_valid(&v);
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ldap_starttls_and_ldaps_serve_the_descriptor_tls() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    // StartTLS, then a bind inside TLS.
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    let r = c.start_tls().await;
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(c.bind(&people(ALICE.0), ALICE.1).await.code, 0);
    c.unbind().await;
    // LDAPS from the first byte.
    let mut s = Ldap::tls(d.tcp(LDAPS)).await;
    let root = s
        .search("", 0, "(objectClass=*)", &["namingContexts"])
        .await;
    assert_eq!(root.values("", "namingContexts"), vec![BASE_DN.to_owned()]);
    assert_eq!(s.bind(&people(ALICE.0), "wrong").await.code, 49);
    s.unbind().await;
    let v = d.farm.wait_summaries(2).await;
    assert_eq!(of_dataset(&v, "rshoney.tls").len(), 2, "{v:?}");
    assert_eq!(ldap_ops(&v, "start_tls").len(), 1);
    let tls_bind = credentials(&v, "ldap");
    assert_eq!(tls_bind.len(), 2);
    assert!(
        summaries(&v).iter().all(|s| s.pointer("/tls").is_some()),
        "{v:?}"
    );
    assert_events_valid(&v);
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ntlm_sasl_bind_goes_through_the_catalogue_persona() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    for (password, want) in [(ALICE.1, 0), ("wrong-password", 49)] {
        let mut c = Ldap::tcp(d.tcp(LDAP)).await;
        let mut client = NtlmClient::new(
            ALICE.0,
            NETBIOS,
            password,
            ClientMode::NtlmV2,
            NegotiateFlags(0xe208_8297),
        );
        let (r1, challenge) = c
            .sasl("X-ILLUSTRATIVE-NTLM", Some(client.negotiate()))
            .await;
        assert_eq!(r1.code, 14, "{r1:?}");
        let challenge = challenge.unwrap_or_else(|| panic!("no challenge"));
        let auth = client
            .authenticate(&challenge)
            .unwrap_or_else(|e| panic!("{e}"));
        let (r2, _) = c.sasl("X-ILLUSTRATIVE-NTLM", Some(auth)).await;
        assert_eq!(r2.code, want, "{password}: {r2:?}");
        c.unbind().await;
    }
    let v = d.farm.wait_summaries(2).await;
    let creds = credentials(&v, "ldap");
    assert_eq!(creds.len(), 2, "{creds:?}");
    assert_eq!(
        str_at(creds[0], "/rshoney/credential/secret_scheme"),
        Some("ntlmv2")
    );
    assert_eq!(
        str_at(creds[0], "/rshoney/credential/result"),
        Some("accepted")
    );
    assert_eq!(
        str_at(creds[1], "/rshoney/credential/result"),
        Some("rejected")
    );
    // The challenge–response never carries the password.
    let text = all_text(&v);
    assert!(!text.contains(ALICE.1), "honey password in events");
    assert_events_valid(&v);
    d.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Rule R1: descriptors decide what a client sees
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_descriptors_answer_differently_on_the_wire() {
    async fn probe(descriptor: &str) -> (Vec<String>, i64, String) {
        let mut opts = DirOpts::beta();
        opts.ldap = Some(fixtures().join(descriptor));
        let mut d = DirFarm::start(opts).await;
        let mut c = Ldap::tcp(d.tcp(LDAP)).await;
        let root = c
            .search("", 0, "(objectClass=*)", &["supportedSASLMechanisms"])
            .await;
        let r = c.bind(&people(ALICE.0), "wrong").await;
        c.unbind().await;
        d.farm.stop().await;
        (
            root.values("", "supportedSASLMechanisms"),
            r.code,
            r.message.lossy().into_owned(),
        )
    }
    let a = probe("illustrative-ldap-service.yaml").await;
    let b = probe("illustrative-ldap-service-beta.yaml").await;
    assert_ne!(a.0, b.0, "root entries");
    // Alpha refuses the wrong password; beta refuses simple binds in clear text.
    assert_eq!(a.1, 49, "{a:?}");
    assert_eq!(b.1, 13, "{b:?}");
    assert_ne!(a.2, b.2);
}

/// `by_port` serves another persona on another port of the same decoy (a global catalogue on
/// 3268, here the beta persona) while the standard port keeps the descriptor's own: the two
/// ports differ on the wire exactly as the two personas do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_port_serves_a_global_catalogue_persona_on_its_own_port() {
    const GC: u16 = 3268;
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let base = std::fs::read_to_string(fixtures().join("illustrative-ldap-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"));
    // The beta persona's referrals name a host: one more fact for the catalogue's persona.
    let base = base.replacen(
        "facts:\n",
        "facts:\n  referral_host: { value: gc-referral.example }\n",
        1,
    );
    let text = format!("{base}\nby_port:\n  {GC}: {{ persona: illustrative-farm-dc-beta }}\n");
    let mut opts = DirOpts::ldap();
    opts.ldap = Some(write_descriptor(dir.path(), "ldap-gc.yaml", &text));
    opts.surfaces = vec![
        surface(LDAP, rsh_base::Transport::Tcp, "ldap"),
        surface(GC, rsh_base::Transport::Tcp, "ldap"),
    ];
    let mut d = DirFarm::start(opts).await;
    let probe = async |port: u16| {
        let mut c = Ldap::tcp(d.tcp(port)).await;
        let root = c
            .search("", 0, "(objectClass=*)", &["supportedSASLMechanisms"])
            .await;
        let r = c.bind(&people(ALICE.0), "wrong").await;
        c.unbind().await;
        (
            root.values("", "supportedSASLMechanisms"),
            r.code,
            r.message.lossy().into_owned(),
        )
    };
    let standard = probe(LDAP).await;
    let gc = probe(GC).await;
    // The standard port answers as alpha (as `two_descriptors_answer_differently_on_the_wire`
    // shows), the catalogue port as beta.
    assert_ne!(standard.0, gc.0, "root entries");
    assert_eq!(standard.1, 49, "{standard:?}");
    assert_eq!(gc.1, 13, "{gc:?}");
    assert_ne!(standard.2, gc.2);
    let v = d
        .farm
        .wait_for("two ldap sessions", |v| summaries(v).len() >= 2)
        .await;
    assert_events_valid(&v);
    d.farm.stop().await;
}

async fn check_with(
    opts: DirOpts,
    edit: impl FnOnce(&mut NodeConfig),
) -> rsh_farm::check::CheckReport {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let mut config = base_config(dir.path(), &fleet);
    configure_directory(&mut config, &opts);
    edit(&mut config);
    let decoy = fleet.decoy_with(&fleet.decoy, DECOY_IP, opts.surfaces.clone());
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![decoy]),
    );
    rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await
}

fn detail(r: &rsh_farm::check::CheckReport) -> String {
    r.decoys
        .first()
        .and_then(|d| d.detail.clone())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ldap_build_checks_name_what_is_missing() {
    let ok = check_with(DirOpts::ldap(), |_| {}).await;
    assert!(ok.ok, "{ok:#?}");
    assert_eq!(ok.decoys[0].endpoints.len(), 3, "{ok:#?}");
    let r = check_with(DirOpts::beta(), |_| {}).await;
    assert!(r.ok, "{}", detail(&r));
    // A CLDAP surface whose persona has no CLDAP section is a build error.
    let mut beta = DirOpts::ldap();
    beta.ldap = Some(fixtures().join("illustrative-ldap-service-beta.yaml"));
    let r = check_with(beta, |_| {}).await;
    assert!(
        !r.ok && detail(&r).contains("no cldap section"),
        "{}",
        detail(&r)
    );

    let r = check_with(DirOpts::ldap(), |c| {
        c.catalog.descriptors.remove("ldap");
    })
    .await;
    assert!(!r.ok);
    let d = detail(&r);
    assert!(
        d.contains("ldap") && d.contains("illustrative-gateway"),
        "{d}"
    );

    let r = check_with(DirOpts::ldap(), |c| {
        c.catalog.ntlm_personas.clear();
    })
    .await;
    assert!(
        !r.ok && detail(&r).contains("illustrative-domain-member"),
        "{}",
        detail(&r)
    );

    let r = check_with(DirOpts::ldap(), |c| {
        if let Some(m) = c.catalog.descriptors.get_mut("ldap-directory") {
            m.clear();
        }
    })
    .await;
    assert!(
        !r.ok && detail(&r).contains("ldap-directory/illustrative-farm-directory"),
        "{}",
        detail(&r)
    );

    // A placeholder without a fact.
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-ldap-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace("  host_short: { decoy_fact: host.hostname }\n", "");
    let p = write_descriptor(dir.path(), "no-host.yaml", &text);
    let mut opts = DirOpts::ldap();
    opts.ldap = Some(p);
    let r = check_with(opts, |_| {}).await;
    assert!(!r.ok && detail(&r).contains("host_short"), "{}", detail(&r));

    // A decoy fact the persona does not have.
    let text = std::fs::read_to_string(fixtures().join("illustrative-ldap-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace("decoy_fact: host.hostname", "decoy_fact: host.site_code");
    let p = write_descriptor(dir.path(), "bad-fact.yaml", &text);
    let mut opts = DirOpts::ldap();
    opts.ldap = Some(p);
    let r = check_with(opts, |_| {}).await;
    assert!(
        !r.ok && detail(&r).contains("host.site_code"),
        "{}",
        detail(&r)
    );
}

// ---------------------------------------------------------------------------------------------
// Referrals are text: never followed
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ldap_referrals_are_never_followed() {
    let watch = Watch::start().await;
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-ldap-service-beta.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace(
            "referral_host: { value: elsewhere.example }",
            &format!("referral_host: {{ value: \"{}\" }}", watch.addr),
        );
    let p = write_descriptor(dir.path(), "beta-watch.yaml", &text);
    let mut opts = DirOpts::beta();
    opts.ldap = Some(p);
    let mut d = DirFarm::start(opts).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    // Outside the naming context: a referral to the watched address.
    let out = c
        .search("dc=elsewhere,dc=example", 2, "(objectClass=*)", &[])
        .await;
    assert_eq!(out.code(), 10, "{out:?}");
    let urls: Vec<String> = out
        .done
        .as_ref()
        .and_then(|r| r.referral.clone())
        .unwrap_or_default()
        .iter()
        .map(|u| u.lossy().into_owned())
        .collect();
    assert!(
        urls.iter().any(|u| u.contains(&watch.addr.to_string())),
        "{urls:?}"
    );
    // A subtree search over the naming context: a continuation (next-server hint) to the
    // watched address.
    let out = c.search(BASE_DN, 2, "(cn=no-such-entry)", &["cn"]).await;
    assert_eq!(out.code(), 0, "{out:?}");
    assert!(
        out.references
            .iter()
            .flatten()
            .any(|u| u.contains(&watch.addr.to_string())),
        "{:?}",
        out.references
    );
    c.unbind().await;
    d.farm.wait_summaries(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(watch.hits(), 0, "the decoy connected to a referral target");
    let v = d.farm.event_values();
    assert!(of_dataset(&v, "rshoney.outbound").is_empty());
    d.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_decoy_ends_ldap_sessions() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut plain = Ldap::tcp(d.tcp(LDAP)).await;
    assert_eq!(plain.bind(&people(ALICE.0), ALICE.1).await.code, 0);
    let mut tls = Ldap::tls(d.tcp(LDAPS)).await;
    let _ = tls.search("", 0, "(objectClass=*)", &[]).await;
    let decoy = d.farm.fleet.decoy.to_string();
    d.farm.node().safety().kill_decoy(&decoy, "test");
    d.farm.node().sync_safety();
    assert!(
        plain.closed_within(Duration::from_secs(10)).await,
        "ldap survived"
    );
    assert!(
        tls.closed_within(Duration::from_secs(10)).await,
        "ldaps survived"
    );
    let v = d.farm.wait_summaries(2).await;
    for s in summaries(&v) {
        assert_eq!(
            str_at(s, "/rshoney/connection/close_reason"),
            Some("cancelled"),
            "{s}"
        );
    }
    d.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Paging and limits from the persona
// ---------------------------------------------------------------------------------------------

fn paged(size: u32, cookie: &[u8]) -> Vec<Control> {
    // pagedResultsControl value: SEQUENCE { size INTEGER, cookie OCTET STRING }.
    let mut int = Vec::new();
    let b = size.to_be_bytes();
    let first = b.iter().position(|x| *x != 0).unwrap_or(3);
    int.extend_from_slice(&b[first..]);
    if int.first().is_some_and(|x| x & 0x80 != 0) {
        int.insert(0, 0);
    }
    let mut seq = vec![0x02, int.len() as u8];
    seq.extend_from_slice(&int);
    seq.push(0x04);
    seq.push(cookie.len() as u8);
    seq.extend_from_slice(cookie);
    let mut value = vec![0x30, seq.len() as u8];
    value.extend_from_slice(&seq);
    vec![Control {
        oid: Octets(PAGED_OID.as_bytes().to_vec()),
        criticality: Some(true),
        value: Some(Octets(value)),
    }]
}

/// Session limits are the persona's: beta closes after 100 operations, alpha (10000) does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operation_limits_come_from_the_persona() {
    async fn answered(opts: DirOpts) -> (usize, Option<String>) {
        let mut d = DirFarm::start(opts).await;
        let mut c = Ldap::tcp(d.tcp(LDAP)).await;
        let mut n = 0;
        for _ in 0..105 {
            let out = c
                .search("", 0, "(objectClass=*)", &["namingContexts"])
                .await;
            if out.done.is_none() {
                break;
            }
            n += 1;
        }
        if n == 105 {
            c.unbind().await;
        }
        let v = d.farm.wait_summaries(1).await;
        let reason = str_at(summaries(&v)[0], "/rshoney/connection/close_reason").map(String::from);
        d.farm.stop().await;
        (n, reason)
    }
    let (beta, reason) = answered(DirOpts::beta()).await;
    assert_eq!(beta, 100, "{reason:?}");
    let (alpha, _) = answered(DirOpts::ldap()).await;
    assert_eq!(alpha, 105);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paging_follows_the_persona() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    assert_eq!(c.bind(&people(ALICE.0), ALICE.1).await.code, 0);
    let first = c
        .search_with(
            BASE_DN,
            2,
            "(objectClass=person)",
            &["cn"],
            0,
            Some(paged(2, b"")),
        )
        .await;
    assert_eq!(first.code(), 0, "{first:?}");
    assert_eq!(first.entries.len(), 2, "{first:?}");
    assert!(!first.controls.is_empty(), "no paging cookie");
    c.unbind().await;
    let v = d.farm.wait_summaries(1).await;
    let s = ldap_ops(&v, "search");
    assert_eq!(
        s[0].pointer("/rshoney/ldap/page_size"),
        Some(&serde_json::json!(2))
    );
    assert_eq!(
        s[0].pointer("/rshoney/ldap/more_pages"),
        Some(&Value::Bool(true))
    );
    d.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Real client
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ldapsearch_reads_the_root_entry_and_binds() {
    let Some(tool) = find_tool("ldapsearch") else {
        eprintln!("skipped: ldapsearch not installed");
        return;
    };
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let addr = d.tcp(LDAP);
    let url = format!("ldap://{addr}");
    let root = tokio::process::Command::new(&tool)
        .args([
            "-x",
            "-H",
            &url,
            "-b",
            "",
            "-s",
            "base",
            "(objectClass=*)",
            "namingContexts",
        ])
        .output()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let out = String::from_utf8_lossy(&root.stdout);
    assert!(
        root.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&root.stderr)
    );
    assert!(out.contains(&format!("namingContexts: {BASE_DN}")), "{out}");
    let dn = people(ALICE.0);
    let found = tokio::process::Command::new(&tool)
        .args([
            "-x",
            "-H",
            &url,
            "-D",
            &dn,
            "-w",
            ALICE.1,
            "-b",
            BASE_DN,
            "(uid=bob)",
            "cn",
        ])
        .output()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let out = String::from_utf8_lossy(&found.stdout);
    assert!(
        found.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&found.stderr)
    );
    assert!(out.contains("cn: Bob Example"), "{out}");
    let v = d.farm.wait_summaries(2).await;
    assert_eq!(credentials(&v, "ldap").len(), 1);
    assert_events_valid(&v);
    d.farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------------------------

fn hostile_ldap() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..2048),
        // Valid envelopes with garbage operations.
        (any::<u8>(), proptest::collection::vec(any::<u8>(), 0..512)).prop_map(|(tag, body)| {
            let mut op = vec![tag, 0x82];
            op.extend_from_slice(&(body.len() as u16).to_be_bytes());
            op.extend_from_slice(&body);
            let mut m = vec![0x02, 0x01, 0x01];
            m.extend_from_slice(&op);
            let mut v = vec![0x30, 0x82];
            v.extend_from_slice(&(m.len() as u16).to_be_bytes());
            v.extend_from_slice(&m);
            v
        }),
        // Huge declared lengths.
        proptest::collection::vec(any::<u8>(), 0..64).prop_map(|tail| {
            let mut v = vec![0x30, 0x84, 0x7f, 0xff, 0xff, 0xff];
            v.extend_from_slice(&tail);
            v
        }),
    ]
}

#[test]
fn arbitrary_bytes_on_directory_streams_never_panic() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let mut opts = DirOpts::all();
    opts.channel = true;
    let front_opts = opts.clone();
    let d = rt.block_on(async move {
        let channel = Arc::new(rsh_farm::frontend::channel::ChannelFrontend::new(64));
        let surfaces = front_opts.surfaces.clone();
        let farm = Farm::start(FarmOpts {
            frontend: Some(channel.clone()),
            configure: Some(Box::new(move |c: &mut NodeConfig, _| {
                configure_directory(c, &front_opts);
                c.limits.max_session_ms = 5_000;
            })),
            decoys_from: Some(Box::new(move |f: &Fleet| {
                vec![f.decoy_with(&f.decoy, DECOY_IP, surfaces)]
            })),
            ..FarmOpts::default()
        })
        .await;
        DirFarm {
            farm,
            channel: Some(channel),
        }
    });
    let front = d.channel.clone().unwrap_or_else(|| panic!("channel"));
    let ports = [LDAP, LDAPS, KDC];
    let counter = AtomicU32::new(1);
    let mut runner = TestRunner::new(Config {
        cases: 48,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&(hostile_ldap(), 0..ports.len()), |(bytes, which)| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a20_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        let port = ports[which];
        let ep = Endpoint::tcp(decoy_addr(DECOY_IP, port));
        rt.block_on(async {
            let mut io = front
                .connect(peer, ep, 64 * 1024)
                .await
                .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
            let _ = io.write_all(&bytes).await;
            let _ = io.shutdown().await;
            let mut buf = [0u8; 4096];
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                let mut total = 0usize;
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break total,
                        Ok(k) => total = total.saturating_add(k),
                    }
                }
            })
            .await;
            prop_assert!(
                ended.is_ok(),
                "session on {port} did not end for {:?}",
                bytes
            );
            if let Ok(total) = ended {
                prop_assert!(total < 1 << 20, "{total} bytes of replies on {port}");
            }
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = d.farm.event_values();
                if summaries(&v)
                    .iter()
                    .any(|e| e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str()))
                {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} on {port}");
            Ok(())
        })
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let events = d.farm.event_values();
    assert_events_valid(&events);
    let metrics = d.farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut farm = d.farm;
    let report = rt.block_on(farm.stop());
    assert!(report.drained, "{report:?}");
}

/// The directory services never open connections, files or processes on the host (their
/// shipped code names no socket, file or process API).
#[test]
fn directory_sources_open_nothing_on_the_host() {
    let forbidden = [
        "TcpStream",
        "TcpSocket",
        "UdpSocket",
        "tokio::net",
        "std::net::Tcp",
        "reqwest",
        "std::process",
        "tokio::process",
        "Command::new",
        "std::fs",
        "tokio::fs",
        "File::open",
        "File::create",
    ];
    let mut scanned = 0;
    // The family's own modules, then the shared helpers it is built from.
    let files = service_sources(
        &["ldap", "kerberos"],
        &[
            "window.rs",
            "env.rs",
            "descriptor.rs",
            "facts.rs",
            "pump.rs",
            "tls.rs",
            "credentials.rs",
            "text.rs",
            "auth.rs",
        ],
    );
    for path in files {
        scanned += 1;
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        for (n, line) in text
            .lines()
            .take_while(|l| !l.contains("#[cfg(test)]"))
            .enumerate()
        {
            let code = line.split("//").next().unwrap_or("");
            for f in forbidden {
                assert!(!code.contains(f), "{}:{}: {f}", rel(&path), n + 1);
            }
        }
    }
    assert!(scanned >= 6, "{scanned}");
}

fn rel(p: &Path) -> String {
    p.strip_prefix(crate_dir())
        .unwrap_or(p)
        .display()
        .to_string()
}

// ---------------------------------------------------------------------------------------------
// CLDAP
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cldap_answers_the_root_query_within_the_budget() {
    let mut d = DirFarm::start(DirOpts::ldap()).await;
    let udp = Udp::new().await;
    let q = cldap_query(
        7,
        "(&(clientTag=abc)(dnsDomain=corp.example))",
        &["serverPing"],
    );
    let reply = udp
        .ask(d.udp(LDAP), &q)
        .await
        .unwrap_or_else(|| panic!("no CLDAP reply"));
    assert!(
        reply.len() <= q.len() * 4,
        "{} > 4 x {}",
        reply.len(),
        q.len()
    );
    // serverPing: 17000000 ‖ assertion ‖ "-alpha" (persona ping attribute).
    let tail = b"abc-alpha";
    assert!(reply.windows(tail.len()).any(|w| w == tail), "{reply:02x?}");
    // A request for the whole root entry is larger than 4 x a small query: not answered.
    let big = cldap_query(8, "(objectClass=*)", &[]);
    assert!(udp.ask(d.udp(LDAP), &big).await.is_none());
    // Not the root entry: refused, recorded.
    let other = encode_other_base();
    assert!(udp.ask(d.udp(LDAP), &other).await.is_none());
    let v = d
        .farm
        .wait_for("cldap events", |v| ldap_ops(v, "cldap").len() >= 3)
        .await;
    let outcomes: Vec<&str> = ldap_ops(&v, "cldap")
        .iter()
        .filter_map(|e| str_at(e, "/rshoney/ldap/outcome"))
        .collect();
    assert!(outcomes.contains(&"answered"), "{outcomes:?}");
    assert!(outcomes.contains(&"amplification_bounded"), "{outcomes:?}");
    assert!(outcomes.contains(&"refused"), "{outcomes:?}");
    assert_events_valid(&v);
    d.farm.stop().await;
}

/// Delivers `payload` from `peer` and reports whether a reply came back within `wait`.
async fn answered_within(
    d: &DirFarm,
    front: &ChannelFrontend,
    peer: SocketAddr,
    port: u16,
    payload: &[u8],
    wait: Duration,
) -> bool {
    let _ = front.replies().take();
    assert!(
        d.inject(peer, port, payload).await,
        "port {port} not served"
    );
    let deadline = std::time::Instant::now() + wait;
    loop {
        if front.replies().take().iter().any(|(to, _)| *to == peer) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Answers to `count` datagrams from `peer`, one after the other, and how long it took.
async fn burst(
    d: &DirFarm,
    front: &ChannelFrontend,
    peer: SocketAddr,
    port: u16,
    payload: &[u8],
    count: usize,
) -> (usize, Duration) {
    let started = std::time::Instant::now();
    let mut n = 0;
    for _ in 0..count {
        if answered_within(d, front, peer, port, payload, Duration::from_millis(150)).await {
            n += 1;
        }
    }
    (n, started.elapsed())
}

/// The engines' per-source datagram budgets hold over time through the node (spoofed sources
/// on the in-memory frontend). CLDAP (persona alpha: burst 3, 1 per second) and the KDC over
/// UDP (persona A: burst 20, 10 per second, silence over budget) answer a source's burst and
/// then only what its tokens refill; another source is answered meanwhile; after a pause the
/// first source is answered again; the refusals are recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cldap_and_kdc_budgets_hold_per_source_over_time() {
    let mut opts = DirOpts::all();
    opts.channel = true;
    let mut d = DirFarm::start(opts).await;
    let front = d.channel.clone().unwrap_or_else(|| panic!("channel"));
    let source = |last: u8| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), 40_000);
    // At most `burst + rate × elapsed` answers (plus the token being refilled).
    let ceiling = |burst: f64, rate: f64, took: Duration| {
        (burst + rate * took.as_secs_f64()).floor() as usize + 1
    };

    // CLDAP.
    let ping = cldap_query(
        7,
        "(&(clientTag=abc)(dnsDomain=corp.example))",
        &["serverPing"],
    );
    let (n, took) = burst(&d, &front, source(1), LDAP, &ping, 8).await;
    assert!(n >= 3, "the burst is answered: {n}");
    assert!(n <= ceiling(3.0, 1.0, took), "{n} answers in {took:?}");
    assert!(
        answered_within(&d, &front, source(2), LDAP, &ping, Duration::from_secs(2)).await,
        "another source has its own budget"
    );
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert!(
        answered_within(&d, &front, source(1), LDAP, &ping, Duration::from_secs(2)).await,
        "a token came back after a second"
    );

    // Kerberos over UDP: AS-REQs without pre-authentication (each answered with an error).
    let as_req = as_req(ALICE.0, &[18]).encode();
    let (n, took) = burst(&d, &front, source(3), KDC, &as_req, 30).await;
    assert!(n >= 20, "the burst is answered: {n}");
    assert!(n <= ceiling(20.0, 10.0, took), "{n} answers in {took:?}");
    assert!(n < 30, "the budget refused some: {n} in {took:?}");
    assert!(
        answered_within(&d, &front, source(4), KDC, &as_req, Duration::from_secs(2)).await,
        "another source has its own budget"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (n, took) = burst(&d, &front, source(3), KDC, &as_req, 4).await;
    assert!(n >= 4, "tokens came back: {n} in {took:?}");

    let v = d
        .farm
        .wait_for("rate-limited outcomes", |v| {
            ldap_ops(v, "cldap")
                .iter()
                .any(|e| str_at(e, "/rshoney/ldap/outcome") == Some("rate_limited"))
                && of_dataset(v, "rshoney.line").iter().any(|l| {
                    str_at(l, "/rshoney/line/protocol") == Some("kerberos")
                        && l.pointer("/rshoney/line/rate_limited").is_some()
                })
        })
        .await;
    assert_events_valid(&v);
    d.farm.stop().await;
}

fn encode_other_base() -> Vec<u8> {
    use rsh_proto_ldap::msg::{LdapMessage, SearchRequest, encode_minimal};
    encode_minimal(&LdapMessage::new(
        9,
        ProtocolOp::SearchRequest(SearchRequest {
            base: Octets(BASE_DN.as_bytes().to_vec()),
            scope: 2,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: rsh_proto_ldap::Filter::parse_str("(objectClass=*)")
                .unwrap_or_else(|e| panic!("{e:?}")),
            attributes: Vec::new(),
        }),
    ))
}

fn hostile_datagram() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..1500),
        // Well-formed CLDAP root queries with arbitrary attribute lists.
        (
            any::<u16>(),
            proptest::collection::vec("[a-zA-Z]{1,24}", 0..40)
        )
            .prop_map(|(id, attrs)| {
                let a: Vec<&str> = attrs.iter().map(String::as_str).collect();
                cldap_query(i64::from(id), "(objectClass=*)", &a)
            }),
        // AS-REQs for arbitrary names with arbitrary etype lists.
        ("[a-z.]{1,40}", proptest::collection::vec(-5i32..30, 0..16))
            .prop_map(|(user, etypes)| as_req(&user, &etypes).encode()),
    ]
}

/// Every datagram to CLDAP or the KDC: no panic, and the replies to a source never exceed
/// the node's amplification ratio of what it sent (nor the per-datagram bound).
#[test]
fn arbitrary_datagrams_stay_within_the_amplification_budget() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let mut opts = DirOpts::all();
    opts.channel = true;
    let d = rt.block_on(DirFarm::start(opts));
    let ratio = 12usize;
    let front = d.channel.clone().unwrap_or_else(|| panic!("channel"));
    let ports = [LDAP, KDC];
    let counter = AtomicU32::new(1);
    let sent_by = std::sync::Mutex::new(HashMap::<SocketAddr, (usize, usize)>::new());
    let got_by = std::sync::Mutex::new(HashMap::<SocketAddr, (usize, usize)>::new());
    let collect = |front: &ChannelFrontend| {
        let mut got = got_by.lock().unwrap_or_else(|e| e.into_inner());
        for (peer, payload) in front.replies().take() {
            let entry = got.entry(peer).or_default();
            entry.0 += payload.len();
            entry.1 += 1;
        }
    };
    let check = || -> Result<(), String> {
        let sent = sent_by.lock().unwrap_or_else(|e| e.into_inner());
        let got = got_by.lock().unwrap_or_else(|e| e.into_inner());
        for (peer, (bytes, count)) in got.iter() {
            let Some((s_bytes, s_count)) = sent.get(peer) else {
                return Err(format!("a reply to {peer}, which sent nothing"));
            };
            if *bytes > ratio * s_bytes {
                return Err(format!("{bytes} bytes back to {peer} for {s_bytes} sent"));
            }
            if *count > 2 * s_count {
                return Err(format!("{count} replies to {peer} for {s_count} datagrams"));
            }
        }
        Ok(())
    };
    let mut runner = TestRunner::new(Config {
        cases: 96,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(
        &(
            proptest::collection::vec(hostile_datagram(), 1..6),
            0..ports.len(),
        ),
        |(datagrams, which)| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let peer = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(0x0a30_0000 + n)),
                u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
            );
            let port = ports[which];
            rt.block_on(async {
                for g in &datagrams {
                    {
                        let mut sent = sent_by.lock().unwrap_or_else(|e| e.into_inner());
                        let entry = sent.entry(peer).or_default();
                        entry.0 += g.len();
                        entry.1 += 1;
                    }
                    let _ = d.inject(peer, port, g).await;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            });
            collect(&front);
            prop_assert!(check().is_ok(), "{:?}", check());
            Ok(())
        },
    );
    if let Err(e) = result {
        panic!("{e}");
    }
    // Late replies count too.
    rt.block_on(async { tokio::time::sleep(Duration::from_millis(1500)).await });
    collect(&front);
    if let Err(e) = check() {
        panic!("{e}");
    }
    let answered = got_by.lock().map(|g| g.len()).unwrap_or(0);
    assert!(answered > 0, "nothing was ever answered");
    let metrics = d.farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    assert_events_valid(&d.farm.event_values());
    let mut farm = d.farm;
    rt.block_on(farm.stop());
}

// ---------------------------------------------------------------------------------------------
// Kerberos
// ---------------------------------------------------------------------------------------------

use rsh_proto_kerberos::crypto::Etype;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kerberos_as_exchange_with_preauthentication_over_udp_and_tcp() {
    let mut d = DirFarm::start(DirOpts::kerberos()).await;
    let udp = Udp::new().await;
    let kdc = d.udp(KDC);
    let e = Etype::Aes256Sha1;
    // No pre-authentication: required.
    let r = parse(
        &udp.ask(kdc, &as_req(ALICE.0, &[18]).encode())
            .await
            .unwrap_or_default(),
    );
    assert_eq!(r.error_code(), Some(25));
    // A wrong password: refused.
    let r = parse(
        &udp.ask(kdc, &as_req_preauth(ALICE.0, "wrong", e))
            .await
            .unwrap_or_default(),
    );
    assert_eq!(r.error_code(), Some(24));
    // The honey password: a TGT whose reply opens with it.
    let creds = tgt(&udp, kdc, ALICE.0, ALICE.1).await;
    assert_eq!(creds.crealm, REALM);
    // Unknown names are distinguishable with persona A.
    let r = parse(
        &udp.ask(kdc, &as_req("nobody", &[18]).encode())
            .await
            .unwrap_or_default(),
    );
    assert_eq!(r.error_code(), Some(6));
    // Over TCP.
    let tcp = d.tcp(KDC);
    let reply = krb_tcp(tcp, &as_req_preauth(ALICE.0, ALICE.1, e))
        .await
        .unwrap_or_else(|| panic!("no TCP reply"));
    let rep = parse(&reply).rep();
    assert!(decrypt_part(&rep, &key(e, ALICE.0, ALICE.1), 3).is_some());

    let v = d
        .farm
        .wait_for("kerberos credentials", |v| {
            credentials(v, "kerberos").len() >= 5
        })
        .await;
    let all = credentials(&v, "kerberos");
    // Requests without pre-authentication are attempts too (no secret).
    let probes: Vec<&&Value> = all
        .iter()
        .filter(|c| str_at(c, "/rshoney/credential/mechanism") == Some("kerberos-as-req"))
        .collect();
    assert_eq!(probes.len(), 2, "{all:?}");
    assert!(
        probes
            .iter()
            .all(|c| str_at(c, "/rshoney/credential/secret_kind") == Some("none"))
    );
    let creds: Vec<&&Value> = all
        .iter()
        .filter(|c| str_at(c, "/rshoney/credential/mechanism") == Some("kerberos-pa-enc-timestamp"))
        .collect();
    let results: Vec<&str> = creds
        .iter()
        .filter_map(|c| str_at(c, "/rshoney/credential/result"))
        .collect();
    assert_eq!(
        results,
        vec!["rejected", "accepted", "accepted"],
        "{creds:?}"
    );
    for c in &creds {
        assert_eq!(
            c.pointer("/rshoney/credential/honey_account"),
            Some(&Value::Bool(true))
        );
        assert!(
            str_at(c, "/rshoney/credential/secret_scheme")
                .is_some_and(|s| s.starts_with("kerberos-pa-enc-timestamp-")),
            "{c}"
        );
    }
    // Using the honey password is a trip of its token.
    let tripped = honeytokens(&v, "tripped");
    assert!(
        tripped.iter().any(|t| str_at(t, "/rshoney/honeytoken/planted_in")
            == Some("kerberos/password/alice")),
        "{tripped:?}"
    );
    let as_lines = krb_lines(&v, "AS-REQ");
    assert!(as_lines.len() >= 4, "{as_lines:?}");
    assert!(
        as_lines
            .iter()
            .any(|l| l.pointer("/rshoney/line/reply_code") == Some(&serde_json::json!(25)))
    );
    assert!(anomalies(&v, "verdict_mismatch").is_empty(), "{v:?}");
    // What can be cracked is in its credential event only; the rest of the request stays.
    let responses: Vec<String> = v
        .iter()
        .filter_map(|e| {
            let bytes = e
                .pointer("/rshoney/credential/secret/value/response")?
                .as_array()?;
            let bytes: Option<Vec<u8>> = bytes
                .iter()
                .map(|b| u8::try_from(b.as_u64()?).ok())
                .collect();
            Some(hex::encode(bytes?))
        })
        .collect();
    assert_eq!(responses.len(), 3, "{v:?}");
    let mut cut = 0;
    for line in &as_lines {
        let raw = line
            .pointer("/rshoney/line/raw_hex")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("{line}"));
        assert!(!raw.is_empty());
        assert!(
            responses.iter().all(|r| !raw.contains(r.as_str())),
            "{line}"
        );
        cut += usize::from(raw.contains(&hex::encode("[redacted]")));
    }
    assert_eq!(cut, 3, "{as_lines:?}");
    assert_events_valid(&v);
    d.farm.stop().await;
}

/// A kpasswd request (RFC 3244 framing) around an AP-REQ that presents `creds`' ticket with
/// an authenticator that does not open (the client does not prove it holds the session key).
fn kpasswd_request(creds: &Creds) -> Vec<u8> {
    use rsh_proto_kerberos::msg::{ApReq, EncryptedData, KerberosFlags};
    let ap = ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: KerberosFlags::from_u32(0),
        ticket: creds.ticket.clone(),
        authenticator: EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![0; 64],
            extra: Vec::new(),
        },
        extra: Vec::new(),
    };
    // The body is a KRB-PRIV shell: the new password never travels in the clear.
    rsh_proto_kerberos::msg::kpasswd::frame_request(1, &ap.encode(), &[0x75, 0x00])
        .unwrap_or_else(|| panic!("kpasswd framing"))
}

/// The result code of a kpasswd reply that carries a KRB-ERROR (persona A's framing).
fn kpasswd_result(reply: &[u8]) -> (u16, i32, Option<String>, Option<Vec<u8>>) {
    let f = rsh_proto_kerberos::msg::kpasswd::parse(reply).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(f.ap_req.len(), 0, "a refusal carries no AP-REP");
    let err = parse(&f.body).err();
    let text = err
        .e_text
        .as_ref()
        .map(|t| String::from_utf8_lossy(&t.bytes).into_owned());
    (f.version, err.error_code, text, err.e_data.clone())
}

/// Password change (kpasswd on port 464) end to end, over UDP and TCP: a request that
/// presents a TGT this decoy issued is recorded (the ticket verifies against the decoy's
/// keys, the authenticator does not) and refused with persona A's authentication-error
/// result; undecodable bytes get its malformed result. Every request is a `KPASSWD` line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kpasswd_requests_are_recorded_and_refused_over_udp_and_tcp() {
    let mut opts = DirOpts::kerberos();
    opts.surfaces.extend([
        surface(KPASSWD, rsh_base::Transport::Udp, "kpasswd"),
        surface(KPASSWD, rsh_base::Transport::Tcp, "kpasswd"),
    ]);
    let mut d = DirFarm::start(opts).await;
    let udp = Udp::new().await;
    let creds = tgt(&udp, d.udp(KDC), ALICE.0, ALICE.1).await;
    let request = kpasswd_request(&creds);

    // UDP: persona A's reply version, error code and text; result 3 (authentication error).
    let reply = udp
        .ask(d.udp(KPASSWD), &request)
        .await
        .unwrap_or_else(|| panic!("no kpasswd reply over UDP"));
    let (version, code, text, data) = kpasswd_result(&reply);
    assert_eq!((version, code), (1, 60));
    assert_eq!(text.as_deref(), Some("A: password change refused"));
    assert_eq!(
        data.as_deref().and_then(|e| e.get(..2)),
        Some(&[0u8, 3][..])
    );

    // TCP: the same answer, then the malformed result for bytes that do not decode.
    let mut tcp = TcpStream::connect(d.tcp(KPASSWD))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let reply = krb_tcp_on(&mut tcp, &request)
        .await
        .unwrap_or_else(|| panic!("no kpasswd reply over TCP"));
    let (_, code, _, data) = kpasswd_result(&reply);
    assert_eq!(code, 60);
    assert_eq!(
        data.as_deref().and_then(|e| e.get(..2)),
        Some(&[0u8, 3][..])
    );
    let reply = krb_tcp_on(&mut tcp, &[1, 2, 3])
        .await
        .unwrap_or_else(|| panic!("no kpasswd reply to garbage"));
    let (_, _, _, data) = kpasswd_result(&reply);
    assert_eq!(
        data.as_deref().and_then(|e| e.get(..2)),
        Some(&[0u8, 1][..])
    );
    drop(tcp);

    let v = d
        .farm
        .wait_for("kpasswd lines", |v| {
            krb_lines(v, "KPASSWD").len() >= 3 && !anomalies(v, "kpasswd_framing").is_empty()
        })
        .await;
    assert_events_valid(&v);
    let lines = krb_lines(&v, "KPASSWD");
    let records: Vec<&Value> = v
        .iter()
        .filter(|e| str_at(e, "/rshoney/line/protocol") == Some("kerberos"))
        .filter_map(|e| e.pointer("/rshoney/line/kpasswd/0"))
        .collect();
    assert!(
        records
            .iter()
            .any(|k| k.pointer("/verified") == Some(&Value::Bool(true))
                && k.pointer("/result_code") == Some(&serde_json::json!(3))),
        "{records:?}"
    );
    assert!(
        records
            .iter()
            .any(|k| k.pointer("/result_code") == Some(&serde_json::json!(1))),
        "{records:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| str_at(l, "/rshoney/line/transport") == Some("udp")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .all(|l| l.pointer("/rshoney/line/reply_code") == Some(&serde_json::json!(60))),
        "{lines:?}"
    );
    // The ticket's client is the honey account: the password itself never appears.
    for e in &v {
        let text = e.to_string();
        for secret in HONEY_PASSWORDS {
            assert!(!text.contains(secret), "{secret} in {e}");
        }
    }
    d.farm.stop().await;
}

fn anomalies<'a>(v: &'a [Value], code: &str) -> Vec<&'a Value> {
    of_dataset(v, "rshoney.anomaly")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/anomaly/code") == Some(code))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roasting_bait_is_handed_out_under_honey_keys_and_tripped_later() {
    let mut d = DirFarm::start(DirOpts::all()).await;
    let udp = Udp::new().await;
    let kdc = d.udp(KDC);
    // AS-REP roasting: no pre-authentication, the reply opens with the honey password.
    let reply = udp
        .ask(kdc, &as_req(LEGACY.0, &[23]).encode())
        .await
        .unwrap_or_else(|| panic!("no reply"));
    let rep = parse(&reply).rep();
    assert!(decrypt_part(&rep, &key(Etype::Rc4Hmac, LEGACY.0, LEGACY.1), 3).is_some());
    // Kerberoasting: a service ticket for the honey SPN, under svc-backup's key.
    let creds = tgt(&udp, kdc, ALICE.0, ALICE.1).await;
    let spn = name(2, &["backup", &format!("files01.{DNS_DOMAIN}")]);
    let reply = udp
        .ask(kdc, &tgs_req(&creds, spn, &[23]))
        .await
        .unwrap_or_else(|| panic!("no TGS reply"));
    let rep = parse(&reply).rep();
    let svc_key = key(Etype::Rc4Hmac, SVC_BACKUP.0, SVC_BACKUP.1);
    assert!(
        decrypt_ticket(&rep.ticket, &svc_key).is_some(),
        "ticket not under the honey key"
    );
    // The cracked password used later over LDAP: the same token, tripped.
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    assert_eq!(
        c.bind(&format!("{NETBIOS}\\{}", SVC_BACKUP.0), SVC_BACKUP.1)
            .await
            .code,
        0
    );
    c.unbind().await;
    let v = d
        .farm
        .wait_for("honeytokens", |v| honeytokens(v, "tripped").len() >= 2)
        .await;
    let emitted = honeytokens(&v, "emitted");
    let asrep = emitted
        .iter()
        .find(|e| {
            str_at(e, "/rshoney/honeytoken/planted_in") == Some("kerberos/as-rep/legacy.scanner")
        })
        .unwrap_or_else(|| panic!("{emitted:?}"));
    let tgsrep = emitted
        .iter()
        .find(|e| {
            str_at(e, "/rshoney/honeytoken/planted_in") == Some("kerberos/tgs-rep/svc-backup")
        })
        .unwrap_or_else(|| panic!("{emitted:?}"));
    assert_ne!(
        str_at(asrep, "/rshoney/honeytoken/value_hash"),
        str_at(tgsrep, "/rshoney/honeytoken/value_hash")
    );
    let tripped = honeytokens(&v, "tripped");
    let ldap_trip = tripped
        .iter()
        .find(|e| {
            str_at(e, "/rshoney/honeytoken/planted_in")
                .is_some_and(|p| p.starts_with("ldap/bind/account/"))
        })
        .unwrap_or_else(|| panic!("{tripped:?}"));
    assert_eq!(
        str_at(ldap_trip, "/rshoney/honeytoken/value_hash"),
        str_at(tgsrep, "/rshoney/honeytoken/value_hash"),
        "the trip does not name the emitted token"
    );
    let tgs = krb_lines(&v, "TGS-REQ");
    assert!(!tgs.is_empty());
    assert_events_valid(&v);
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_replies_over_the_persona_limit_answer_response_too_big() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-kerberos-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace(
            "udp_max_reply: { value: \"1400\" }",
            "udp_max_reply: { value: \"300\" }",
        );
    let mut opts = DirOpts::kerberos();
    opts.kerberos = Some(write_descriptor(dir.path(), "small-udp.yaml", &text));
    let mut d = DirFarm::start(opts).await;
    let udp = Udp::new().await;
    let e = Etype::Aes256Sha1;
    let reply = udp
        .ask(d.udp(KDC), &as_req_preauth(ALICE.0, ALICE.1, e))
        .await
        .unwrap_or_else(|| panic!("no reply"));
    assert_eq!(parse(&reply).error_code(), Some(52));
    // The same request over TCP is answered.
    let reply = krb_tcp(d.tcp(KDC), &as_req_preauth(ALICE.0, ALICE.1, e))
        .await
        .unwrap_or_else(|| panic!("no TCP reply"));
    assert!(parse(&reply).error_code().is_none());
    let v = d
        .farm
        .wait_for("too big", |v| {
            krb_lines(v, "AS-REQ")
                .iter()
                .any(|l| l.pointer("/rshoney/line/too_big") == Some(&Value::Bool(true)))
        })
        .await;
    assert_events_valid(&v);
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kerberos_referrals_and_cross_realm_names_are_never_followed() {
    let watch = Watch::start().await;
    let target = watch.addr.to_string();
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-kerberos-service.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace(
            "partner_realm: { value: PARTNER.EXAMPLE }",
            &format!("partner_realm: {{ value: \"{target}\" }}"),
        );
    let mut opts = DirOpts::kerberos();
    opts.kerberos = Some(write_descriptor(dir.path(), "watched-partner.yaml", &text));
    let mut d = DirFarm::start(opts).await;
    let udp = Udp::new().await;
    let kdc = d.udp(KDC);
    // A client of the partner realm: referred by name.
    let mut r = as_req(ALICE.0, &[18]);
    r.realm = target.clone();
    let reply = udp
        .ask(kdc, &r.encode())
        .await
        .unwrap_or_else(|| panic!("no reply"));
    let err = parse(&reply).err();
    assert_eq!(err.error_code, 68, "{err:?}");
    // A ticket for another realm's ticket-granting service.
    let creds = tgt(&udp, kdc, ALICE.0, ALICE.1).await;
    let reply = udp
        .ask(kdc, &tgs_req(&creds, name(2, &["krbtgt", &target]), &[18]))
        .await
        .unwrap_or_else(|| panic!("no reply"));
    assert!(parse(&reply).error_code().is_some());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(watch.hits(), 0, "the decoy connected to a referral target");
    assert!(of_dataset(&d.farm.event_values(), "rshoney.outbound").is_empty());
    d.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_kerberos_descriptors_answer_differently_on_the_wire() {
    async fn probe(descriptor: &str) -> Vec<u8> {
        let mut opts = DirOpts::kerberos();
        opts.kerberos = Some(fixtures().join(descriptor));
        let mut d = DirFarm::start(opts).await;
        let udp = Udp::new().await;
        let reply = udp
            .ask(d.udp(KDC), &as_req("nobody", &[18]).encode())
            .await
            .unwrap_or_default();
        d.farm.stop().await;
        reply
    }
    let a = probe("illustrative-kerberos-service.yaml").await;
    let b = probe("illustrative-kerberos-service-b.yaml").await;
    assert!(!a.is_empty() && !b.is_empty());
    assert_ne!(a, b);
    assert_ne!(parse(&a).error_code(), parse(&b).error_code());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kerberos_build_checks_refuse_written_passwords_and_name_what_is_missing() {
    let ok = check_with(DirOpts::all(), |_| {}).await;
    assert!(ok.ok, "{ok:#?}");
    assert_eq!(ok.decoys[0].endpoints.len(), 5, "{ok:#?}");

    let r = check_with(DirOpts::kerberos(), |c| {
        c.catalog.descriptors.remove("kerberos");
    })
    .await;
    assert!(
        !r.ok && detail(&r).contains("kerberos/illustrative-gateway"),
        "{}",
        detail(&r)
    );

    // A bait password written in the directory is refused.
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(fixtures().join("illustrative-kerberos-directory.yaml"))
        .unwrap_or_else(|e| panic!("{e}"))
        .replace(
            "honeytoken_id: ht-krb-alice, password_from_auth_policy: true",
            "honeytoken_id: ht-krb-alice, password: Written-In-Clear-1",
        );
    let p = write_descriptor(dir.path(), "written.yaml", &text);
    let r = check_with(DirOpts::kerberos(), move |c| {
        c.catalog
            .descriptors
            .entry("kerberos-directory".into())
            .or_default()
            .insert("illustrative-farm-principals".into(), p);
    })
    .await;
    let dt = detail(&r);
    assert!(!r.ok && dt.contains("password_from_auth_policy"), "{dt}");
    assert!(
        !dt.contains("Written-In-Clear-1"),
        "the password is in the error: {dt}"
    );
}

// ---------------------------------------------------------------------------------------------
// The honey passwords never leave the account table
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn honey_passwords_never_appear_in_events_or_logs() {
    let logs = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    keep_tracing_general();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mut d = DirFarm::start(DirOpts::all()).await;
    let udp = Udp::new().await;
    let kdc = d.udp(KDC);
    // Kerberos: pre-authentication (right and wrong), AS-REP roasting, kerberoasting.
    let creds = tgt(&udp, kdc, ALICE.0, ALICE.1).await;
    let _ = udp
        .ask(kdc, &as_req_preauth(ALICE.0, "wrong", Etype::Aes128Sha1))
        .await;
    let _ = udp.ask(kdc, &as_req(LEGACY.0, &[23, 18]).encode()).await;
    let spn = name(2, &["backup", &format!("files01.{DNS_DOMAIN}")]);
    let _ = udp.ask(kdc, &tgs_req(&creds, spn, &[23, 18])).await;
    let _ = krb_tcp(
        d.tcp(KDC),
        &as_req_preauth(SVC_BACKUP.0, SVC_BACKUP.1, Etype::Aes256Sha1),
    )
    .await;
    // LDAP: NTLM with the right password, a wrong simple bind, CLDAP.
    let mut c = Ldap::tcp(d.tcp(LDAP)).await;
    let mut client = NtlmClient::new(
        SVC_BACKUP.0,
        NETBIOS,
        SVC_BACKUP.1,
        ClientMode::NtlmV2,
        NegotiateFlags(0xe208_8297),
    );
    let (_, ch) = c
        .sasl("X-ILLUSTRATIVE-NTLM", Some(client.negotiate()))
        .await;
    let auth = client
        .authenticate(&ch.unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}"));
    let (r, _) = c.sasl("X-ILLUSTRATIVE-NTLM", Some(auth)).await;
    assert_eq!(r.code, 0);
    assert_eq!(c.bind(&people(BOB.0), "not-bob").await.code, 49);
    c.unbind().await;
    let _ = udp
        .ask(
            d.udp(LDAP),
            &cldap_query(3, "(objectClass=*)", &["serverPing"]),
        )
        .await;
    let v = d
        .farm
        .wait_for("credentials", |v| credentials(v, "kerberos").len() >= 3)
        .await;
    d.farm.stop().await;
    let events = all_text(&d.farm.event_values());
    let log = logs.text();
    for pw in HONEY_PASSWORDS {
        assert!(!events.contains(pw), "a honey password is in the events");
        assert!(!log.contains(pw), "a honey password is in the logs");
    }
    assert!(!v.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Kerberos streams: cancellation and hostile input
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_decoy_ends_kerberos_sessions() {
    let mut d = DirFarm::start(DirOpts::kerberos()).await;
    let mut s = TcpStream::connect(d.tcp(KDC))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let r = krb_tcp_on(&mut s, &as_req(ALICE.0, &[18]).encode()).await;
    assert!(r.is_some());
    let decoy = d.farm.fleet.decoy.to_string();
    d.farm.node().safety().kill_decoy(&decoy, "test");
    d.farm.node().sync_safety();
    let mut buf = [0u8; 64];
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the KDC session survived the cancellation");
    let v = d.farm.wait_summaries(1).await;
    assert_eq!(
        str_at(summaries(&v)[0], "/rshoney/connection/close_reason"),
        Some("cancelled")
    );
    d.farm.stop().await;
}
