//! A search whose filter is long, on an entry of many values or on many entries, lets other
//! connections run while it is evaluated. The tests run on one thread: the second connection
//! is answered before the long search only if the long one gives way. What cannot give way
//! (matched values, an assertion on a write, a datagram) has a small bound of its own.

#![allow(dead_code)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_proto_ldap::ber::LengthForm;
use rsh_proto_ldap::eval::{EntryView, Evaluator};
use rsh_proto_ldap::filter::{Ava, encode_filter};
use rsh_proto_ldap::msg::{
    CompareRequest, Control, LdapMessage, ProtocolOp, SearchRequest, encode_minimal,
};
use rsh_proto_ldap::persona::CldapDirectory;
use rsh_proto_ldap::schema::{
    AttributeTypeDef, MatchingRuleDef, RuleKind, Schema, SchemaDescriptor, Syntax,
};
use rsh_proto_ldap::{
    CldapAction, CldapResponder, DirectoryStore, LdapPersona, MemDirectory, MemDirectoryBuilder,
    Octets, decode_message,
};
use tokio::io::DuplexStream;

const BIG: &str = "cn=big,dc=corp,dc=example";
const ASSERTION: &str = "1.3.6.1.1.12";
const MATCHED_VALUES: &str = "1.2.826.0.1.3344810.2.3";
const SERVER_SORT: &str = "1.2.840.113556.1.4.473";
const IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// The captured OpenLDAP persona over 2000 users and a group of them all.
fn setup() -> Setup {
    let mut s = Setup::new("alpha");
    let mut persona =
        LdapPersona::from_yaml(&fixture("captured-openldap-2.6.10/persona.yaml")).expect("persona");
    if let Some(p) = persona.paging.as_mut() {
        p.report_total = true;
    }
    s.persona = Arc::new(persona);
    s.directory = Arc::new(generated(1000, 1000));
    s
}

/// `n` items that no value of `attribute` satisfies, then `last`, in an OR.
fn long_filter(attribute: &str, n: usize, last: &str) -> String {
    let mut f = String::from("(|");
    for i in 0..n {
        f.push_str(&match attribute {
            "member" => format!("(member=uid=z{i},ou=people,dc=corp,dc=example)"),
            "employeeNumber" => format!("(employeeNumber={})", 900_000 + i),
            _ => format!("({attribute}=z{i})"),
        });
    }
    f.push_str(last);
    f.push(')');
    f
}

fn control(oid: &str, value: Vec<u8>) -> Control {
    Control {
        oid: Octets::from(oid),
        criticality: Some(true),
        value: Some(Octets(value)),
    }
}

/// The BER of a filter, as a control carries it.
fn filter_value(filter: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode_filter(
        &mut out,
        &search_req("", 0, filter, &[]).filter,
        LengthForm::Minimal,
    );
    out
}

fn completed(recorder: &Recorder, base: &str) -> bool {
    recorder
        .searches()
        .iter()
        .any(|s| &*s.base == base.as_bytes())
}

/// Sends `request` on one connection, then a root DSE search on another, which must be
/// answered while the first is still being worked on. Returns the first one's answers.
async fn overtaken(s: &Setup, request: SearchRequest, controls: Vec<Control>) -> Vec<LdapMessage> {
    let base = String::from_utf8_lossy(&request.base).into_owned();
    let (mut long, _server) = s.start();
    let (mut quick, _other) = s.start();
    let id = long
        .send(
            ProtocolOp::SearchRequest(request),
            (!controls.is_empty()).then_some(controls),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    let out = quick
        .search(search("", 0, "(objectClass=*)", &["1.1"]), None)
        .await;
    assert_eq!(out.code(), 0);
    assert!(
        !completed(&s.recorder, &base),
        "the second connection waited for the whole of the long search"
    );
    let mut answers = Vec::new();
    loop {
        let m = long.recv().await.expect("an answer");
        let done = matches!(m.op, ProtocolOp::SearchResultDone(_));
        assert_eq!(m.message_id, id);
        answers.push(m);
        if done {
            return answers;
        }
    }
}

fn result(answers: &[LdapMessage]) -> i64 {
    match answers.last().map(|m| &m.op) {
        Some(ProtocolOp::SearchResultDone(r)) => r.code,
        other => panic!("a result was expected, got {other:?}"),
    }
}

#[tokio::test]
async fn one_entry_of_many_values_gives_way() {
    let s = setup();
    let filter = long_filter("member", 200, "");
    let answers = overtaken(&s, search_req(BIG, 0, &filter, &["1.1"]), Vec::new()).await;
    assert_eq!(result(&answers), 0);
    assert_eq!(answers.len(), 1);
}

#[tokio::test]
async fn one_entry_of_many_values_gives_way_inside_nested_items() {
    let s = setup();
    let inner = long_filter("member", 200, "");
    let filter = format!("(&(objectClass=*)(!{inner}))");
    let answers = overtaken(&s, search_req(BIG, 0, &filter, &["1.1"]), Vec::new()).await;
    assert_eq!(result(&answers), 0);
    // None of the items holds, so the negation does: the entry is found.
    assert_eq!(answers.len(), 2);
}

#[tokio::test]
async fn a_sorted_search_gives_way_inside_one_entry() {
    // The persona that sorts, with anonymous search.
    let mut s = setup();
    let mut sorting = (*persona("alpha")).clone();
    sorting.access.anonymous.search = true;
    s.persona = Arc::new(sorting);
    let key = tlv(0x30, &tlv(0x04, b"cn"));
    let sort = control(SERVER_SORT, tlv(0x30, &key));
    let filter = long_filter("member", 200, "(cn=big)");
    let answers = overtaken(&s, search_req(BIG, 0, &filter, &["1.1"]), vec![sort]).await;
    assert_eq!(answers.len(), 2);
}

#[tokio::test]
async fn an_assertion_on_the_base_entry_gives_way() {
    let s = setup();
    let assertion = control(ASSERTION, filter_value(&long_filter("member", 200, "")));
    let answers = overtaken(
        &s,
        search_req(BIG, 0, "(objectClass=*)", &["1.1"]),
        vec![assertion],
    )
    .await;
    assert_eq!(result(&answers), 122);
}

#[tokio::test]
async fn the_count_of_a_paged_search_gives_way() {
    let s = setup();
    // The first page is full after two entries; counting the rest goes through them all.
    // No index serves the attribute, so every entry is examined.
    let filter = long_filter(
        "employeeNumber",
        300,
        "(employeeNumber=0)(employeeNumber=1)",
    );
    let base = "ou=people,dc=corp,dc=example";
    let answers = overtaken(
        &s,
        search_req(base, 2, &filter, &["1.1"]),
        vec![paged(1, b"")],
    )
    .await;
    assert_eq!(result(&answers), 0);
    let controls = answers
        .last()
        .and_then(|m| m.controls.clone())
        .unwrap_or_default();
    assert_eq!(paged_response(&controls).map(|p| p.0), Some(2));
}

async fn matched(client: &mut Client<DuplexStream>, items: usize) -> SearchOut {
    let mut value = Vec::new();
    for i in 0..items {
        value.extend(filter_value(&format!(
            "(member=uid=user{i:06},ou=people,dc=corp,dc=example)"
        )));
    }
    client
        .search(
            search(BIG, 0, "(objectClass=*)", &["member"]),
            Some(vec![control(MATCHED_VALUES, tlv(0x30, &value))]),
        )
        .await
}

/// The values of a matched values search are picked as the entry is written, which cannot
/// give way: items times values has a bound.
#[tokio::test]
async fn matched_values_has_a_bound_on_items_times_values() {
    let s = setup();
    let (mut client, _server) = s.start();
    let out = matched(&mut client, 3).await;
    assert_eq!(out.code(), 0);
    assert_eq!(out.values(0, "member").len(), 3);
    // 100 items on 1000 values.
    let out = matched(&mut client, 100).await;
    assert_eq!(out.code(), 11);
    assert!(out.entries.is_empty());
    // One long item costs its length on every value.
    let long = format!("(member=uid={},dc=corp,dc=example)", "z".repeat(30_000));
    let value = tlv(0x30, &filter_value(&long));
    let out = client
        .search(
            search(BIG, 0, "(objectClass=*)", &["member"]),
            Some(vec![control(MATCHED_VALUES, value)]),
        )
        .await;
    assert_eq!(out.code(), 11);
}

/// A long value costs its length for every item.
#[tokio::test]
async fn matched_values_counts_the_length_of_a_value() {
    let mut s = setup();
    let base = "dc=corp,dc=example";
    let descriptor = SchemaDescriptor {
        attributes: ["objectClass", "description"]
            .map(AttributeTypeDef::named)
            .to_vec(),
        ..SchemaDescriptor::new(Syntax::CaseIgnore)
    };
    let schema = Schema::from_descriptor(&descriptor).expect("schema");
    let mut b = MemDirectoryBuilder::new(schema, &[base.to_owned()]).expect("builder");
    b.add(
        base,
        vec![
            ("objectClass", vec![b"top".as_slice()]),
            ("description", vec!["d".repeat(200_000).as_bytes()]),
        ],
    )
    .expect("entry");
    s.directory = Arc::new(b.build().expect("build"));
    let (mut client, _server) = s.start();
    for (items, expected) in [(3, 0), (1000, 11)] {
        let mut value = Vec::new();
        for i in 0..items {
            value.extend(filter_value(&format!("(description=x{i})")));
        }
        let out = client
            .search(
                search(base, 0, "(objectClass=*)", &["description"]),
                Some(vec![control(MATCHED_VALUES, tlv(0x30, &value))]),
            )
            .await;
        assert_eq!(out.code(), expected, "{items}");
    }
}

/// Requests sent in one go are not all served before another connection has its turn.
#[tokio::test]
async fn a_pipeline_of_requests_gives_way() {
    let s = setup();
    let (mut long, _server) = s.start();
    let (mut quick, _other) = s.start();
    const REQUESTS: usize = 12;
    let assertion = filter_value(&long_filter("member", 100, "(cn=big)"));
    let compare = ProtocolOp::CompareRequest(CompareRequest {
        dn: Octets::from(BIG),
        ava: Ava {
            attribute: Octets::from("cn"),
            value: Octets::from("big"),
        },
    });
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = done.clone();
    let reader = tokio::spawn(async move {
        for _ in 0..REQUESTS {
            let controls = vec![control(ASSERTION, assertion.clone())];
            long.send(compare.clone(), Some(controls)).await;
        }
        for _ in 0..REQUESTS {
            let m = long.recv().await.expect("an answer");
            assert!(matches!(m.op, ProtocolOp::CompareResponse(_)));
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let out = quick
        .search(search("", 0, "(objectClass=*)", &["1.1"]), None)
        .await;
    assert_eq!(out.code(), 0);
    let served = done.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        served < REQUESTS / 2,
        "the second connection waited for {served} requests of the first"
    );
    reader.await.expect("the pipeline is answered");
}

/// One entry with `n` values of `cn`.
fn many_names(n: usize) -> MemDirectory {
    let attributes = ["objectClass", "cn"].map(AttributeTypeDef::named).to_vec();
    let descriptor = SchemaDescriptor {
        attributes,
        matching_rules: vec![MatchingRuleDef {
            oid: IN_CHAIN.to_owned(),
            names: Vec::new(),
            kind: RuleKind::InChain,
            ia5: None,
        }],
        ..SchemaDescriptor::new(Syntax::CaseIgnore)
    };
    let schema = Schema::from_descriptor(&descriptor).expect("schema");
    let base = "dc=corp,dc=example";
    let mut b = MemDirectoryBuilder::new(schema, &[base.to_owned()]).expect("builder");
    // Each of them reads as a DN too, for the chain rule.
    let names: Vec<String> = (0..n).map(|i| format!("o=name{i}")).collect();
    b.add(
        base,
        vec![
            ("objectClass", vec![b"top".as_slice()]),
            ("cn", names.iter().map(String::as_bytes).collect()),
        ],
    )
    .expect("entry");
    b.build().expect("build")
}

/// What a long assertion costs is its length, not its length times the values it is tried
/// on: searching for it, or reading it, once a value would be 2 GB of work here.
async fn long_assertion_on_many_values(filter: &str) {
    let mut s = setup();
    s.directory = Arc::new(many_names(10_000));
    let (mut client, _server) = s.start();
    let started = std::time::Instant::now();
    let out = client
        .search(search("dc=corp,dc=example", 0, filter, &["1.1"]), None)
        .await;
    assert_eq!(out.code(), 0);
    assert!(out.entries.is_empty());
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "took {took:?}");
}

#[tokio::test]
async fn a_substring_piece_longer_than_the_values_costs_nothing_per_value() {
    let piece = "z".repeat(200_000);
    long_assertion_on_many_values(&format!("(cn=*{piece}*)")).await;
}

#[tokio::test]
async fn a_long_approximate_assertion_is_read_once() {
    let word = "z".repeat(200_000);
    long_assertion_on_many_values(&format!("(cn~={word})")).await;
}

/// A compare is judged inside the operation: its assertion has a small budget, past which it
/// does not hold, even where a later item would.
#[tokio::test]
async fn the_assertion_of_a_compare_has_a_small_budget() {
    let s = setup();
    let (mut client, _server) = s.start();
    for (items, expected) in [(3, 6), (100, 122)] {
        let assertion = control(
            ASSERTION,
            filter_value(&long_filter("member", items, "(cn=big)")),
        );
        let compare = ProtocolOp::CompareRequest(CompareRequest {
            dn: Octets::from(BIG),
            ava: Ava {
                attribute: Octets::from("cn"),
                value: Octets::from("big"),
            },
        });
        let answers = client.request(compare, Some(vec![assertion])).await;
        match answers.last().map(|m| &m.op) {
            Some(ProtocolOp::CompareResponse(r)) => assert_eq!(r.code, expected, "{items}"),
            other => panic!("a compare response was expected, got {other:?}"),
        }
    }
}

/// Items that compare nothing still list an attribute's values: they pay for them, so that
/// their work stays within the budget and gives way like any other.
#[test]
fn presence_and_chain_items_pay_for_the_values_they_list() {
    let directory = many_names(10_000);
    let persona = setup().persona;
    let id = directory.lookup("dc=corp,dc=example").expect("entry");
    let entry = directory.entry(id).expect("entry");
    let hidden = |_: &str| false;
    for (filter, least) in [
        ("(cn=*)", 10_000 / 16),
        // The first value is the one sought: nothing else is looked at.
        (&*format!("(cn:{IN_CHAIN}:=o=name0)"), 10_000),
    ] {
        let evaluator = Evaluator::new(
            &directory,
            &persona.matching,
            &hidden,
            std::time::SystemTime::UNIX_EPOCH,
            u64::MAX,
        );
        let view = EntryView {
            entry,
            id: Some(id),
        };
        let parsed = search_req("", 0, filter, &[]).filter;
        evaluator.eval(&parsed, view).expect("within budget");
        let steps = evaluator.steps();
        assert!(steps >= least, "{filter}: {steps}");
    }
}

/// A datagram's search of the directory is answered in one go, so its budget is smaller than
/// that of a search over a stream.
#[test]
fn a_datagram_search_of_the_directory_has_a_small_budget() {
    let mut persona = (*persona("alpha")).clone();
    persona.access.anonymous.search = true;
    if let Some(c) = persona.cldap.as_mut() {
        c.max_request_bytes = 4096;
        c.directory = Some(CldapDirectory {
            max_entries: 1,
            max_scope: 2,
        });
    }
    let mut responder = CldapResponder::new(Arc::new(persona), Arc::new(generated(3000, 1)))
        .expect("cldap persona");
    let mut code = |items: usize, peer: u16| {
        let filter = long_filter("uid", items, "");
        let request = encode_minimal(&LdapMessage::new(
            1,
            search("dc=corp,dc=example", 2, &filter, &["1.1"]),
        ));
        let from = std::net::SocketAddr::from(([192, 0, 2, 1], peer));
        let actions = responder.handle_datagram(std::time::SystemTime::UNIX_EPOCH, from, &request);
        let reply = actions.iter().find_map(|a| match a {
            CldapAction::Reply { payload, .. } => Some(payload.clone()),
            _ => None,
        });
        let reply = reply.unwrap_or_else(|| panic!("no reply: {actions:?}"));
        let ctx = lenient();
        let done = decode_message(&reply, ctx.limits, ctx.tolerance).expect("a message");
        match done.message.op {
            ProtocolOp::SearchResultDone(r) => r.code,
            other => panic!("a result was expected, got {other:?}"),
        }
    };
    assert_eq!(code(2, 1000), 0);
    // 100 items on 3000 entries: within the budget of a search over a stream.
    assert_ne!(code(100, 1001), 0);
}
