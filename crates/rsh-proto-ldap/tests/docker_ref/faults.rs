//! Requests a client gets wrong, or is not allowed to make, sent raw to slapd and to the
//! engine as root, as an ordinary user and without a bind: result codes, matched DNs,
//! diagnostic texts, returned entries and controls are compared.

use std::net::SocketAddr;

use rsh_proto_ldap::filter::{Ava, Filter, Substrings};
use rsh_proto_ldap::msg::{
    AddRequest, Change, CompareRequest, Control, ModifyDnRequest, ModifyRequest, PartialAttribute,
    SearchResultEntry, decode_message,
};
use rsh_proto_ldap::{LdapMessage, Octets, ProtocolOp};
use tokio::net::TcpStream;

use super::common::*;
use super::{BASE_DN, ROOT};

const PAGED: &str = "1.2.840.113556.1.4.319";
const SORT: &str = "1.2.840.113556.1.4.473";
const MANAGE: &str = "2.16.840.1.113730.3.4.2";
const PRE_READ: &str = "1.3.6.1.1.13.1";
const POST_READ: &str = "1.3.6.1.1.13.2";
const CANCEL: &str = "1.3.6.1.1.8";

/// Values that differ between two servers by nature.
const VOLATILE: &[&str] = &[
    "entryUUID",
    "entryCSN",
    "createTimestamp",
    "modifyTimestamp",
];

#[derive(Clone, Copy)]
enum Who {
    Anonymous,
    Root,
    User,
}

type Step = (ProtocolOp, Vec<Control>);

struct Case {
    id: &'static str,
    who: Who,
    steps: Vec<Step>,
}

fn case(id: &'static str, who: Who, ops: Vec<ProtocolOp>) -> Case {
    Case {
        id,
        who,
        steps: ops.into_iter().map(|op| (op, Vec::new())).collect(),
    }
}

fn controlled(id: &'static str, who: Who, steps: Vec<Step>) -> Case {
    Case { id, who, steps }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn control(oid: &str, critical: bool, value: Option<Vec<u8>>) -> Control {
    Control {
        oid: Octets::from(oid),
        criticality: Some(critical),
        value: value.map(Octets),
    }
}

fn selection(attrs: &[&str]) -> Vec<u8> {
    let list: Vec<u8> = attrs.iter().flat_map(|a| tlv(0x04, a.as_bytes())).collect();
    tlv(0x30, &list)
}

fn sort_key(attr: &str) -> Control {
    let key = tlv(0x30, &tlv(0x04, attr.as_bytes()));
    control(SORT, true, Some(tlv(0x30, &key)))
}

fn entry(e: &SearchResultEntry) -> String {
    let mut attrs: Vec<String> = e
        .attributes
        .iter()
        .map(|a| {
            let name = text(&a.name);
            let mut values: Vec<String> = a.values.iter().map(|v| text(v)).collect();
            values.sort();
            if VOLATILE.contains(&name.as_str()) {
                format!("{name}=*")
            } else {
                format!("{name}={}", values.join("|"))
            }
        })
        .collect();
    attrs.sort();
    format!("{} {{{}}}", text(&e.dn), attrs.join("; "))
}

fn response_control(c: &Control) -> String {
    let oid = text(&c.oid);
    let value = c.value.as_ref().map(|v| v.0.clone()).unwrap_or_default();
    match oid.as_str() {
        PRE_READ | POST_READ => {
            let mut message = tlv(0x02, &[1]);
            message.extend_from_slice(&value);
            let decoded = decode_message(
                &tlv(0x30, &message),
                rsh_proto_ldap::ber::DecodeLimits::default(),
                rsh_proto_ldap::ber::Tolerance::lenient(),
            );
            match decoded.map(|d| d.message.op) {
                Ok(ProtocolOp::SearchResultEntry(e)) => format!("{oid}: {}", entry(&e)),
                other => format!("{oid}: not an entry: {other:?}"),
            }
        }
        // The cookie is the server's own; whether there is one more page is not.
        PAGED => format!("{oid}: more={}", value.len() > 8),
        _ => format!("{oid}: {value:02x?}"),
    }
}

fn describe(m: &LdapMessage) -> String {
    let result = |name: &str, r: &rsh_proto_ldap::msg::LdapResult| {
        format!(
            "{name} {} matched={:?} text={:?}",
            r.code,
            text(&r.matched_dn),
            text(&r.message)
        )
    };
    let mut out = match &m.op {
        ProtocolOp::SearchResultEntry(e) => format!("entry {}", entry(e)),
        ProtocolOp::SearchResultDone(r) => result("done", r),
        ProtocolOp::ModifyResponse(r)
        | ProtocolOp::AddResponse(r)
        | ProtocolOp::DelResponse(r)
        | ProtocolOp::ModifyDnResponse(r)
        | ProtocolOp::CompareResponse(r) => result("result", r),
        ProtocolOp::BindResponse { result: r, .. } => result("bind", r),
        ProtocolOp::ExtendedResponse {
            result: r, value, ..
        } => format!(
            "{} value={}",
            result("extended", r),
            value.as_ref().is_some_and(|v| !v.is_empty())
        ),
        other => other.name().to_owned(),
    };
    for c in m.controls.iter().flatten() {
        out.push_str(" [");
        out.push_str(&response_control(c));
        out.push(']');
    }
    out
}

fn pa(name: &str, values: &[&str]) -> PartialAttribute {
    PartialAttribute {
        name: Octets::from(name),
        values: values.iter().map(|v| Octets::from(*v)).collect(),
    }
}

fn dn(rdn: &str) -> String {
    format!("{rdn},ou=people,{BASE_DN}")
}

fn add(dn: &str, attrs: Vec<PartialAttribute>) -> ProtocolOp {
    ProtocolOp::AddRequest(AddRequest {
        dn: Octets::from(dn),
        attributes: attrs,
    })
}

/// An add of `uid=name` under the people, with `extra` attributes.
fn person(name: &str, extra: Vec<PartialAttribute>) -> ProtocolOp {
    let mut attrs = vec![
        pa("objectClass", &["inetOrgPerson"]),
        pa("uid", &[name]),
        pa("cn", &["F F"]),
        pa("sn", &["F"]),
    ];
    attrs.extend(extra);
    add(&dn(&format!("uid={name}")), attrs)
}

fn modify(dn: &str, operation: i64, attr: &str, values: &[&str]) -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(dn),
        changes: vec![Change {
            operation,
            modification: pa(attr, values),
        }],
    })
}

fn delete(dn: &str) -> ProtocolOp {
    ProtocolOp::DelRequest(Octets::from(dn))
}

fn rename(dn: &str, rdn: &str, superior: Option<&str>) -> ProtocolOp {
    ProtocolOp::ModifyDnRequest(ModifyDnRequest {
        dn: Octets::from(dn),
        new_rdn: Octets::from(rdn),
        delete_old_rdn: true,
        new_superior: superior.map(Octets::from),
    })
}

fn compare_op(dn: &str, attr: &str, value: &str) -> ProtocolOp {
    ProtocolOp::CompareRequest(CompareRequest {
        dn: Octets::from(dn),
        ava: Ava {
            attribute: Octets::from(attr),
            value: Octets::from(value),
        },
    })
}

fn extended_op(oid: &str, value: Option<Vec<u8>>) -> ProtocolOp {
    ProtocolOp::ExtendedRequest {
        name: Octets::from(oid),
        value: value.map(Octets),
    }
}

fn password(user: Option<&str>, new: Option<&str>) -> ProtocolOp {
    let mut fields = Vec::new();
    if let Some(u) = user {
        fields.extend(tlv(0x80, u.as_bytes()));
    }
    if let Some(n) = new {
        fields.extend(tlv(0x82, n.as_bytes()));
    }
    extended_op(PASSWD_OID, Some(tlv(0x30, &fields)))
}

/// A subtree search of the naming context.
fn found(filter: Filter, attrs: &[&str]) -> ProtocolOp {
    let mut request = search_req(BASE_DN, 2, "(objectClass=*)", attrs);
    request.filter = filter;
    ProtocolOp::SearchRequest(request)
}

fn f(filter: &str) -> Filter {
    Filter::parse_str(filter).expect("filter")
}

fn equals(attribute: &str, value: &str) -> Filter {
    Filter::Equality(Ava {
        attribute: Octets::from(attribute),
        value: Octets::from(value),
    })
}

fn search_cases() -> Vec<Case> {
    use Who::{Anonymous, Root};
    let alice = dn("uid=alice");
    let one = |attrs: &[&str]| search(&dn("uid=alice"), 0, "(objectClass=*)", attrs);
    let people = || {
        search(
            &format!("ou=people,{BASE_DN}"),
            1,
            "(objectClass=*)",
            &["1.1"],
        )
    };
    let filtered = |id, filter| case(id, Anonymous, vec![found(filter, &["1.1"])]);
    let with = |id, controls: Vec<Control>| controlled(id, Root, vec![(people(), controls)]);
    let paged_control = |size: i64, cookie: &[u8]| paged(size, cookie);
    let mut late = search_req(&alice, 0, "(objectClass=*)", &["1.1"]);
    late.time_limit = -1;
    vec![
        filtered("superclass", f("(objectClass=person)")),
        filtered("superclass-in-or", f("(|(objectClass=person)(sn=zzz))")),
        filtered("superclass-top", f("(objectClass=top)")),
        filtered("class-by-oid", f("(objectClass=2.5.6.6)")),
        filtered("unknown-class-negated", f("(!(objectClass=zork))")),
        filtered("supertype", f("(name=Anders)")),
        filtered("tagged-filter", equals("cn;lang-en", "Alice Example")),
        filtered("bad-description", equals("c n", "x")),
        filtered("empty-description", equals("", "x")),
        filtered(
            "empty-substrings",
            Filter::Substrings(Substrings {
                attribute: Octets::from("cn"),
                parts: Vec::new(),
            }),
        ),
        case("supertype-selected", Anonymous, vec![one(&["name"])]),
        // As root: this persona hides userPassword from anonymous, this slapd does not.
        case("class-selected", Root, vec![one(&["@person"])]),
        case("tagged-selected", Anonymous, vec![one(&["cn;lang-en"])]),
        case(
            "unknown-type-in-base",
            Anonymous,
            vec![search(
                &format!("zork=1,{BASE_DN}"),
                0,
                "(objectClass=*)",
                &[],
            )],
        ),
        case(
            "negative-time-limit",
            Anonymous,
            vec![ProtocolOp::SearchRequest(late)],
        ),
        with(
            "paged-twice",
            vec![paged_control(2, b""), paged_control(3, b"")],
        ),
        with("paged-negative", vec![paged_control(-1, b"")]),
        with("paged-no-value", vec![control(PAGED, true, None)]),
        with("paged-zero-cookie", vec![paged_control(2, &[0; 8])]),
        with("paged-high-cookie", vec![paged_control(2, &[0xff; 8])]),
        with(
            "manage-twice",
            vec![control(MANAGE, true, None), control(MANAGE, true, None)],
        ),
        with(
            "manage-with-value",
            vec![control(MANAGE, true, Some(b"x".to_vec()))],
        ),
        with(
            "preread-on-search",
            vec![control(PRE_READ, true, Some(selection(&["cn"])))],
        ),
        with("sort-unorderable", vec![sort_key("uid")]),
        with("sort-unknown", vec![sort_key("zork")]),
        with(
            "sort-garbage",
            vec![control(SORT, true, Some(b"zz".to_vec()))],
        ),
        controlled(
            "bind-with-paged",
            Anonymous,
            vec![(
                simple_bind(&alice, "Alice-Pass-1"),
                vec![paged_control(1, b"")],
            )],
        ),
        case(
            "cancel-garbage",
            Root,
            vec![extended_op(CANCEL, Some(b"zz".to_vec()))],
        ),
        case(
            "cancel-unknown",
            Root,
            vec![extended_op(CANCEL, Some(tlv(0x30, &tlv(0x02, &[99]))))],
        ),
        case(
            "compare-tagged",
            Anonymous,
            vec![compare_op(&alice, "sn;lang-en", "Anders")],
        ),
        case(
            "compare-empty",
            Anonymous,
            vec![compare_op(&alice, "sn", "")],
        ),
        case(
            "compare-dn-attribute",
            Anonymous,
            vec![compare_op(&alice, "entryDN", &alice)],
        ),
        case(
            "compare-class-by-oid",
            Anonymous,
            vec![compare_op(&alice, "objectClass", "2.5.6.6")],
        ),
        case(
            "compare-unknown-class",
            Anonymous,
            vec![compare_op(&alice, "objectClass", "zork")],
        ),
        case(
            "compare-supertype",
            Anonymous,
            vec![compare_op(&alice, "name", "Anders")],
        ),
    ]
}

/// What an ordinary user may not do, and what is wrong with root's password changes.
fn access_cases() -> Vec<Case> {
    use Who::{Root, User};
    let alice = dn("uid=alice");
    let bob = dn("uid=bob");
    vec![
        case("user-add", User, vec![person("u1", Vec::new())]),
        case(
            "user-modify-other",
            User,
            vec![modify(&bob, 2, "sn", &["x"])],
        ),
        case(
            "user-modify-self",
            User,
            vec![modify(&alice, 2, "sn", &["x"])],
        ),
        case("user-delete", User, vec![delete(&bob)]),
        case("user-rename", User, vec![rename(&bob, "uid=b2", None)]),
        case(
            "user-modify-missing",
            User,
            vec![modify(&dn("uid=zz"), 2, "sn", &["x"])],
        ),
        case("user-password", User, vec![password(None, Some("n"))]),
        case(
            "user-password-other",
            User,
            vec![password(Some(&bob), Some("n"))],
        ),
        case(
            "root-password-missing",
            Root,
            vec![password(Some(&dn("uid=zz")), Some("n"))],
        ),
        case(
            "root-password-bad-name",
            Root,
            vec![password(Some("zork"), Some("n"))],
        ),
        case(
            "root-password-empty",
            Root,
            vec![password(Some(&bob), Some(""))],
        ),
    ]
}

/// Faulty writes by root. Each works on an entry of its own and removes it.
fn write_cases() -> Vec<Case> {
    use Who::Root;
    let subschema = "cn=Subschema";
    // An entry, the faulty request, what is left of the entry, and its removal.
    let on = |id, name: &str, faulty: Box<dyn Fn(&str) -> ProtocolOp>| {
        let target = dn(&format!("uid={name}"));
        case(
            id,
            Root,
            vec![
                person(name, vec![pa("mail", &["f@example.org"])]),
                faulty(&target),
                search(&target, 0, "(objectClass=*)", &["*"]),
                delete(&target),
            ],
        )
    };
    let change = |operation, attr: &'static str, values: &'static [&'static str]| {
        Box::new(move |t: &str| modify(t, operation, attr, values))
            as Box<dyn Fn(&str) -> ProtocolOp>
    };
    vec![
        on(
            "add-existing-value",
            "f1",
            change(0, "mail", &["x", "F@example.org"]),
        ),
        on("add-value-twice", "f2", change(0, "cn", &["b", "B"])),
        on(
            "delete-missing-attribute",
            "f3",
            change(1, "description", &[]),
        ),
        on("delete-missing-value", "f4", change(1, "mail", &["none"])),
        on("modify-undefined-type", "f5", change(2, "zork", &["1"])),
        on("delete-required", "f6", change(1, "sn", &[])),
        on("modify-not-allowed", "f7", change(0, "dc", &["x"])),
        on("add-without-values", "f8", change(0, "mail", &[])),
        on("increment-text", "f9", change(3, "cn", &["1"])),
        on("modify-bad-syntax", "f10", change(2, "manager", &["x"])),
        on(
            "modify-single-valued",
            "f11",
            change(0, "employeeNumber", &["1", "2"]),
        ),
        on(
            "modify-server-attribute",
            "f12",
            change(2, "createTimestamp", &["20200101000000Z"]),
        ),
        on("modify-empty-value", "f13", change(2, "description", &[""])),
        on("modify-drop-naming", "f14", change(1, "uid", &[])),
        on(
            "rename-bad-rdn",
            "f15",
            Box::new(|t: &str| rename(t, "zork", None)),
        ),
        on(
            "rename-to-missing-superior",
            "f16",
            Box::new(|t: &str| rename(t, "uid=f16", Some(&format!("ou=none,{BASE_DN}")))),
        ),
        on(
            "rename-below-itself",
            "f17",
            Box::new(|t: &str| rename(t, "uid=f17", Some(t))),
        ),
        case(
            "add-unknown-class",
            Root,
            vec![add(&dn("uid=g1"), vec![pa("objectClass", &["zork"])])],
        ),
        case(
            "add-without-class",
            Root,
            vec![add(&dn("uid=g2"), vec![pa("uid", &["g2"])])],
        ),
        case(
            "add-without-attributes",
            Root,
            vec![add(&dn("uid=g3"), Vec::new())],
        ),
        case(
            "add-type-without-values",
            Root,
            vec![person("g4", vec![pa("description", &[])])],
        ),
        case(
            "add-type-twice",
            Root,
            vec![person("g5", vec![pa("cn", &["two"])])],
        ),
        case("add-root-dse", Root, vec![add("", vec![pa("cn", &["x"])])]),
        case("delete-root-dse", Root, vec![delete("")]),
        case("modify-root-dse", Root, vec![modify("", 2, "cn", &["x"])]),
        case("delete-subschema", Root, vec![delete(subschema)]),
        case(
            "modify-subschema",
            Root,
            vec![modify(subschema, 2, "cn", &["x"])],
        ),
        case(
            "add-outside",
            Root,
            vec![add(
                "o=elsewhere",
                vec![
                    pa("objectClass", &["organization"]),
                    pa("o", &["elsewhere"]),
                ],
            )],
        ),
        case("delete-bad-name", Root, vec![delete("zork")]),
        case(
            "delete-non-leaf",
            Root,
            vec![delete(&format!("ou=people,{BASE_DN}"))],
        ),
    ]
}

/// The server's own attributes and the read controls, on writes that work.
fn read_control_cases() -> Vec<Case> {
    use Who::Root;
    let target = dn("uid=r1");
    let read =
        |oid: &str, critical: bool, attrs: &[&str]| control(oid, critical, Some(selection(attrs)));
    vec![controlled(
        "read-controls",
        Root,
        vec![
            (
                person("r1", Vec::new()),
                vec![read(POST_READ, true, &["*", "+"])],
            ),
            (
                modify(&target, 2, "description", &["d"]),
                vec![
                    read(PRE_READ, true, &["description", "cn"]),
                    read(POST_READ, false, &["description", "modifiersName"]),
                ],
            ),
            (
                rename(&target, "uid=r2", None),
                vec![read(POST_READ, true, &["uid"])],
            ),
            (
                search(&dn("uid=r2"), 0, "(objectClass=*)", &["*", "+"]),
                Vec::new(),
            ),
            (
                person("r3", Vec::new()),
                vec![read(PRE_READ, true, &["cn"])],
            ),
            (
                delete(&dn("uid=r2")),
                vec![read(PRE_READ, true, &["uid", "cn"])],
            ),
            (
                modify(&dn("uid=r3"), 2, "description", &["d"]),
                vec![control(PRE_READ, true, Some(b"zz".to_vec()))],
            ),
            (
                modify(&dn("uid=r3"), 2, "description", &["d"]),
                vec![control(POST_READ, true, Some(b"zz".to_vec()))],
            ),
            (delete(&dn("uid=r3")), Vec::new()),
        ],
    )]
}

async fn answers(addr: SocketAddr, c: &Case) -> Vec<String> {
    let mut client = Client::new(TcpStream::connect(addr).await.expect("connect"));
    let bind = match c.who {
        Who::Anonymous => None,
        Who::Root => Some((ROOT.to_owned(), "Admin-Pass-1")),
        Who::User => Some((dn("uid=alice"), "Alice-Pass-1")),
    };
    if let Some((name, pw)) = bind {
        assert_eq!(client.bind(&name, pw).await.code, 0, "{}: bind", c.id);
    }
    let mut out = Vec::new();
    for (op, controls) in &c.steps {
        let controls = (!controls.is_empty()).then(|| controls.clone());
        let responses = client.request(op.clone(), controls).await;
        out.extend(responses.iter().map(describe));
    }
    out
}

/// Sends every case to both servers; returns how many requests were compared.
pub async fn compare(
    slapd: SocketAddr,
    engine: SocketAddr,
    differences: &mut Vec<(String, String)>,
) -> usize {
    let mut cases = search_cases();
    cases.extend(access_cases());
    cases.extend(write_cases());
    cases.extend(read_control_cases());
    let mut total = 0;
    for c in &cases {
        let reference = answers(slapd, c).await;
        let ours = answers(engine, c).await;
        total += c.steps.len();
        if reference != ours {
            differences.push((
                c.id.to_owned(),
                format!(
                    "slapd  {}\n  engine {}",
                    reference.join("\n         "),
                    ours.join("\n         ")
                ),
            ));
        }
    }
    total
}
