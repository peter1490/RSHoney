//! The cost of one write request on the Samba AD persona: it grows with the size of the
//! request, not with the product of two counts the sender chooses. Every answer has to come
//! within the client's 10 s; work of the product's size takes minutes in a test build.

#![allow(dead_code)]

mod common;
#[path = "parity/engine.rs"]
mod engine;
#[path = "samba_ad/fixture.rs"]
mod fixture;
#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tlsclient.rs"]
mod tlsclient;

use std::sync::Arc;

use common::*;
use rsh_proto_ldap::msg::{AddRequest, Change, ModifyRequest, PartialAttribute};
use rsh_proto_ldap::{DirectoryStore, Octets, ProtocolOp};

const DOMAIN: &str = "DC=northwind-trading,DC=example";
const ZONE: &str = "DC=northwind-trading.example,CN=MicrosoftDNS,DC=DomainDnsZones";

type Connection = Client<scenario::BoxStream>;

/// An LDAPS connection bound as `user`, and the fixture it is served from. The bound on the
/// bytes one account may write is raised: these tests are about counts.
async fn connected(user: &str, password: &str) -> (Connection, engine::Fixture) {
    let mut fx = fixture::load();
    Arc::make_mut(&mut fx.persona)
        .writes
        .max_bytes_per_principal = 4 << 20;
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let (handler, tls) = fixture::handler(&fx, env.clone());
    let (client, server) = tokio::io::duplex(1 << 20);
    let served = fx.clone();
    // On its own thread: a server that is stuck must not stop the client's timer.
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(engine::serve(
                Box::new(server),
                true,
                &served,
                handler,
                tls,
                env,
            ));
    });
    let io = tlsclient::handshake(Box::new(client), "nwt-dc01.northwind-trading.example")
        .await
        .expect("tls");
    let mut client = Client::new(io);
    let name = format!("{user}@northwind-trading.example");
    assert_eq!(client.bind(&name, password).await.code, 0);
    (client, fx)
}

fn attribute(name: &str, values: impl IntoIterator<Item = impl AsRef<str>>) -> PartialAttribute {
    PartialAttribute {
        name: Octets::from(name),
        values: values
            .into_iter()
            .map(|v| Octets::from(v.as_ref()))
            .collect(),
    }
}

fn change(operation: i64, name: &str, values: impl IntoIterator<Item = impl AsRef<str>>) -> Change {
    Change {
        operation,
        modification: attribute(name, values),
    }
}

/// The result code of the one answer to a write.
async fn written(client: &mut Connection, op: ProtocolOp) -> i64 {
    let answers = client.request(op, None).await;
    match answers.last().map(|m| &m.op) {
        Some(ProtocolOp::AddResponse(r) | ProtocolOp::ModifyResponse(r)) => r.code,
        other => panic!("a write response was expected, got {other:?}"),
    }
}

fn add(dn: &str, attributes: Vec<PartialAttribute>) -> ProtocolOp {
    ProtocolOp::AddRequest(AddRequest {
        dn: Octets::from(dn),
        attributes,
    })
}

fn modify(dn: &str, changes: Vec<Change>) -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(dn),
        changes,
    })
}

/// A DNS record of the ordinary user's own: any account may add one and then change it.
async fn own_record(client: &mut Connection, name: &str) -> String {
    let dn = format!("DC={name},{ZONE},{DOMAIN}");
    let op = add(&dn, vec![attribute("objectClass", ["top", "dnsNode"])]);
    assert_eq!(written(client, op).await, 0);
    dn
}

/// Three-letter names, all different.
fn words(n: usize) -> Vec<String> {
    let letter = |i: usize| char::from(b'a' + u8::try_from(i % 26).unwrap_or(0));
    (0..n)
        .map(|i| {
            [letter(i / 676), letter(i / 26), letter(i)]
                .iter()
                .collect()
        })
        .collect()
}

#[tokio::test]
async fn many_class_changes_each_of_many_values() {
    let (mut client, _) = connected("mlopez", "Welcome123").await;
    let dn = own_record(&mut client, "evil2").await;
    // Each of the 1502 changes of objectClass used to replay all of them, and each delete
    // compared every class so far with every value it named.
    let names = words(9000);
    let mut changes = vec![
        change(0, "objectClass", &names),
        change(1, "objectClass", &names),
    ];
    changes.extend((0..1500).map(|_| change(0, "objectClass", ["top"])));
    assert_ne!(written(&mut client, modify(&dn, changes)).await, 0);
}

#[tokio::test]
async fn an_add_with_the_class_given_many_times() {
    let (mut client, _) = connected("mlopez", "Welcome123").await;
    // Each objectClass attribute used to gather the names of all attributes again.
    let mut attributes: Vec<PartialAttribute> = (0..2040)
        .map(|_| attribute("objectClass", ["top"]))
        .collect();
    attributes.push(attribute("objectClass", ["dnsNode"]));
    let dn = format!("DC=evil3,{ZONE},{DOMAIN}");
    written(&mut client, add(&dn, attributes)).await;
}

// Each change of `member` used to normalise all the values gathered so far, and then all
// of them again to put them in the form of the entries they name.
#[tokio::test]
async fn many_changes_each_adding_one_member() {
    let (mut client, fx) = connected("administrator", "LabAdmin-2026!").await;
    let directory = &fx.directory;
    let mut ids = Vec::new();
    for nc in directory.naming_contexts() {
        if let Some(root) = directory.lookup(nc) {
            directory.subtree(root, &mut ids);
        }
    }
    let schema = format!(",CN=Schema,CN=Configuration,{DOMAIN}");
    let members: Vec<String> = ids
        .into_iter()
        .filter_map(|i| directory.entry(i))
        .map(|e| e.dn.to_string())
        .filter(|dn| dn.ends_with(&schema) && dn.len() < 110)
        .take(1500)
        .collect();
    assert_eq!(members.len(), 1500);
    let dn = format!("CN=bulk,CN=Users,{DOMAIN}");
    let group = add(
        &dn,
        vec![
            attribute("objectClass", ["group"]),
            attribute("sAMAccountName", ["bulk"]),
        ],
    );
    assert_eq!(written(&mut client, group).await, 0);
    let changes = members.iter().map(|m| change(0, "member", [m])).collect();
    assert_eq!(written(&mut client, modify(&dn, changes)).await, 0);
}

#[tokio::test]
async fn changes_that_read_a_large_attribute_over_and_over_are_refused() {
    let (mut client, _) = connected("mlopez", "Welcome123").await;
    let dn = own_record(&mut client, "evil4").await;
    let values = words(6000);
    let filled = modify(&dn, vec![change(2, "dnsRecord", &values)]);
    assert_eq!(written(&mut client, filled).await, 0);
    // One value out and in again, 1020 times: each change reads the 6000 values.
    let changes = (0..2040)
        .map(|i| change(if i % 2 == 0 { 1 } else { 0 }, "dnsRecord", ["aaa"]))
        .collect();
    let refused = written(&mut client, modify(&dn, changes)).await;
    assert_eq!(refused, 51, "the persona's answer for a full overlay");
    // The same changes, few enough, are carried out.
    let changes = (0..20)
        .map(|i| change(if i % 2 == 0 { 1 } else { 0 }, "dnsRecord", ["aaa"]))
        .collect();
    assert_eq!(written(&mut client, modify(&dn, changes)).await, 0);
}

#[tokio::test]
async fn a_long_attribute_name_with_many_values() {
    let (mut client, _) = connected("mlopez", "Welcome123").await;
    let dn = own_record(&mut client, "evil5").await;
    let name = "a".repeat(150_000);
    let changes = vec![change(0, &name, words(9000))];
    assert_eq!(written(&mut client, modify(&dn, changes)).await, 16);
}
