//! The same raw requests sent to slapd and to the engine: server-side sort, virtual list
//! view, content synchronisation and cancel, with their controls decoded by the small
//! reader below (not by the code under test).

use std::net::SocketAddr;
use std::time::Duration;

use rsh_proto_ldap::msg::{Change, Control, ModifyRequest, PartialAttribute};
use rsh_proto_ldap::{LdapMessage, Octets, ProtocolOp};
use tokio::net::TcpStream;

use super::common::*;
use super::{BASE_DN, ROOT};

pub const SORT: &str = "1.2.840.113556.1.4.473";
pub const VLV: &str = "2.16.840.1.113730.3.4.9";
pub const VLV_RESPONSE: &str = "2.16.840.1.113730.3.4.10";
pub const SYNC: &str = "1.3.6.1.4.1.4203.1.9.1.1";
pub const SYNC_STATE: &str = "1.3.6.1.4.1.4203.1.9.1.2";
pub const SYNC_DONE: &str = "1.3.6.1.4.1.4203.1.9.1.3";
pub const CANCEL: &str = "1.3.6.1.1.8";

/// The (tag, content) elements of `b`; stops at the first malformed one.
pub fn elements(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while let [tag, len, rest @ ..] = b {
        let (n, rest) = if *len < 0x80 {
            (usize::from(*len), rest)
        } else {
            let k = usize::from(*len & 0x7f);
            let Some(octets) = rest.get(..k) else { break };
            let n = octets
                .iter()
                .fold(0usize, |a, x| (a << 8) | usize::from(*x));
            (n, &rest[k..])
        };
        let Some(content) = rest.get(..n) else { break };
        out.push((*tag, content.to_vec()));
        b = &rest[n..];
    }
    out
}

pub fn number(b: &[u8]) -> i64 {
    let mut v = b.first().map_or(0, |x| if *x >= 0x80 { -1 } else { 0 });
    for x in b {
        v = (v << 8) | i64::from(*x);
    }
    v
}

/// The elements of the one SEQUENCE in `value`.
pub fn sequence(value: &[u8]) -> Vec<(u8, Vec<u8>)> {
    match elements(value).first() {
        Some((0x30, inner)) => elements(inner),
        _ => Vec::new(),
    }
}

fn control(oid: &str, critical: bool, value: Vec<u8>) -> Control {
    Control {
        oid: Octets::from(oid),
        criticality: Some(critical),
        value: Some(Octets(value)),
    }
}

fn value_of<'a>(controls: &'a [Control], oid: &str) -> Option<&'a [u8]> {
    controls
        .iter()
        .find(|c| c.oid.0 == oid.as_bytes())
        .and_then(|c| c.value.as_ref())
        .map(|v| v.0.as_slice())
}

pub fn sort(attr: &str, rule: Option<&str>, reverse: bool, critical: bool) -> Control {
    let mut key = tlv(0x04, attr.as_bytes());
    if let Some(r) = rule {
        key.extend(tlv(0x80, r.as_bytes()));
    }
    if reverse {
        key.extend(tlv(0x81, &[0xff]));
    }
    control(SORT, critical, tlv(0x30, &tlv(0x30, &key)))
}

pub enum Target {
    Offset(i64, i64),
    Value(&'static str),
}

pub fn vlv(before: i64, after: i64, target: &Target) -> Control {
    let mut v = [tlv(0x02, &int(before)), tlv(0x02, &int(after))].concat();
    match target {
        Target::Offset(o, c) => v.extend(tlv(
            0xa0,
            &[tlv(0x02, &int(*o)), tlv(0x02, &int(*c))].concat(),
        )),
        Target::Value(x) => v.extend(tlv(0x81, x.as_bytes())),
    }
    control(VLV, true, tlv(0x30, &v))
}

/// `(position, count, result)` of a view response control.
fn view_response(controls: &[Control]) -> Option<(i64, i64, i64)> {
    let e = sequence(value_of(controls, VLV_RESPONSE)?);
    Some((
        number(&e.first()?.1),
        number(&e.get(1)?.1),
        number(&e.get(2)?.1),
    ))
}

async fn connect(addr: SocketAddr) -> Client<TcpStream> {
    let mut c = Client::new(TcpStream::connect(addr).await.expect("connect"));
    let r = c.bind(ROOT, "Admin-Pass-1").await;
    assert_eq!(r.code, 0, "root bind at {addr}");
    c
}

fn short(dn: &[u8]) -> String {
    String::from_utf8_lossy(dn)
        .split(',')
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// Result code, entries in order, and the view response of one search.
async fn outcome(c: &mut Client<TcpStream>, controls: Vec<Control>) -> String {
    let op = search(BASE_DN, 2, "(uid=*)", &["1.1"]);
    let out = c.search(op, Some(controls)).await;
    let names: Vec<String> = out.entries.iter().map(|e| short(&e.dn)).collect();
    format!(
        "code {} entries {names:?} view {:?}",
        out.code(),
        view_response(&out.controls)
    )
}

fn view_cases() -> Vec<(String, Vec<Control>)> {
    let by_sn = || sort("sn", Some("2.5.13.3"), false, true);
    let mut out: Vec<(String, Vec<Control>)> = Vec::new();
    for (before, after, offset, count) in [
        (0, 1, 2, 0),
        (1, 1, 3, 5),
        (1, 1, 5, 5),
        (1, 1, 9, 5),
        (1, 1, 1, 0),
        (0, 0, 0, 0),
        (2, 2, 1, 7),
        (1, 1, 7, 7),
        (1, 1, 8, 7),
        (0, 0, 3, 100),
        (0, 0, 50, 100),
        (0, 0, 100, 100),
        (0, 0, 7, 14),
        (100, 100, 4, 7),
        (0, 0, 8, 0),
        (-1, 0, 1, 0),
        (0, 0, -3, 7),
        (0, 0, 2, 1),
    ] {
        let t = Target::Offset(offset, count);
        out.push((
            format!("view {before}/{after}/{offset}/{count}"),
            vec![by_sn(), vlv(before, after, &t)],
        ));
    }
    for v in ["Meyer", "C", "zzz", "a", ""] {
        out.push((
            format!("view value {v:?}"),
            vec![by_sn(), vlv(1, 1, &Target::Value(v))],
        ));
    }
    out.push((
        "view reverse value".into(),
        vec![
            sort("sn", Some("2.5.13.3"), true, true),
            vlv(1, 1, &Target::Value("Meyer")),
        ],
    ));
    out.push((
        "view without sort".into(),
        vec![vlv(0, 1, &Target::Offset(1, 0))],
    ));
    out.push((
        "view after paging".into(),
        vec![by_sn(), vlv(0, 1, &Target::Offset(1, 0)), paged(2, b"")],
    ));
    out
}

/// What a synchronising search sends for one message: the operation, the entry, its sync
/// state and UUID, and whether cookies are present.
fn sync_message(m: &LdapMessage) -> String {
    let controls = m.controls.clone().unwrap_or_default();
    match &m.op {
        ProtocolOp::SearchResultEntry(e) => {
            let name = short(&e.dn);
            let state = value_of(&controls, SYNC_STATE).map(|v| {
                let s = sequence(v);
                // The UUID of an entry added during the test is the server's own choice.
                let uuid = (name != "uid=zed").then(|| s.get(1).map(|x| x.1.clone()));
                format!(
                    "state {} uuid {:02x?}",
                    s.first().map_or(-1, |x| number(&x.1)),
                    uuid.flatten()
                )
            });
            format!("entry {name} {}", state.unwrap_or_default())
        }
        ProtocolOp::SearchResultDone(r) => {
            let done = value_of(&controls, SYNC_DONE).map(|v| {
                let s = sequence(v);
                format!(
                    "cookie {} deletes {}",
                    s.iter().any(|x| x.0 == 0x04),
                    s.iter().any(|x| x.0 == 0x01 && x.1 != [0])
                )
            });
            format!("done {} {}", r.code, done.unwrap_or_default())
        }
        ProtocolOp::IntermediateResponse { value, .. } => {
            let kind = value
                .as_ref()
                .and_then(|v| elements(v).first().cloned())
                .map(|(tag, inner)| {
                    let fields: Vec<u8> = elements(&inner).iter().map(|x| x.0).collect();
                    format!("choice {tag:#04x} fields {fields:02x?}")
                });
            format!("info {}", kind.unwrap_or_default())
        }
        ProtocolOp::ExtendedResponse { result, .. } => format!("extended {}", result.code),
        ProtocolOp::ModifyResponse(r) => format!("modify {}", r.code),
        other => other.name().to_string(),
    }
}

/// Messages until none arrives for a while.
async fn until_quiet(c: &mut Client<TcpStream>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(700), c.recv()).await {
        out.push(sync_message(&m));
    }
    out
}

fn sync_request(mode: i64, cookie: Option<&[u8]>, reload_hint: bool) -> Control {
    let mut v = tlv(0x0a, &int(mode));
    if let Some(c) = cookie {
        v.extend(tlv(0x04, c));
    }
    if reload_hint {
        v.extend(tlv(0x01, &[0xff]));
    }
    control(SYNC, true, tlv(0x30, &v))
}

fn cancel(id: i64) -> ProtocolOp {
    ProtocolOp::ExtendedRequest {
        name: Octets::from(CANCEL),
        value: Some(Octets(tlv(0x30, &tlv(0x02, &int(id))))),
    }
}

fn replace(dn: &str, attr: &str, value: &str) -> ProtocolOp {
    ProtocolOp::ModifyRequest(ModifyRequest {
        dn: Octets::from(dn),
        changes: vec![Change {
            operation: 2,
            modification: PartialAttribute {
                name: Octets::from(attr),
                values: vec![Octets::from(value)],
            },
        }],
    })
}

/// A refresh-only synchronisation, then a persistent one during which another connection
/// changes entries, then its cancellation.
async fn synchronise(addr: SocketAddr) -> Vec<(&'static str, Vec<String>)> {
    let people = format!("ou=people,{BASE_DN}");
    let request = || search(&people, 2, "(uid=*)", &["uid"]);
    let mut out = Vec::new();

    let mut a = connect(addr).await;
    a.send(request(), Some(vec![sync_request(1, None, false)]))
        .await;
    let mut first = until_quiet(&mut a).await;
    first.sort();
    out.push(("sync refresh only", first));

    let id = a
        .send(request(), Some(vec![sync_request(3, None, false)]))
        .await;
    let mut initial = until_quiet(&mut a).await;
    initial.sort();
    out.push(("sync persist refresh", initial));

    let mut b = connect(addr).await;
    let dn = format!("uid=dave,{people}");
    let changes: [(&'static str, ProtocolOp); 4] = [
        ("sync after modify", replace(&dn, "description", "changed")),
        (
            "sync after add",
            ProtocolOp::AddRequest(rsh_proto_ldap::msg::AddRequest {
                dn: Octets::from(format!("uid=zed,{people}")),
                attributes: [
                    ("objectClass", "inetOrgPerson"),
                    ("uid", "zed"),
                    ("cn", "zed"),
                    ("sn", "zed"),
                    ("entryUUID", ""),
                ]
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(n, v)| PartialAttribute {
                    name: Octets::from(*n),
                    values: vec![Octets::from(*v)],
                })
                .collect(),
            }),
        ),
        (
            "sync after delete",
            ProtocolOp::DelRequest(Octets::from(format!("uid=erin,{people}"))),
        ),
        (
            "sync after change outside the filter",
            replace(&format!("cn=team,ou=groups,{BASE_DN}"), "description", "x"),
        ),
    ];
    for (name, op) in changes {
        let r = b.request(op, None).await;
        assert!(!r.is_empty());
        let seen = until_quiet(&mut a).await;
        out.push((name, seen));
    }

    let c = a.send(cancel(id), None).await;
    assert!(c > id);
    out.push(("cancel of the synchronisation", until_quiet(&mut a).await));
    a.send(cancel(id), None).await;
    out.push(("cancel again", until_quiet(&mut a).await));
    b.request(replace(&dn, "description", "after cancel"), None)
        .await;
    out.push(("sync after cancel", until_quiet(&mut a).await));
    for (name, reload_hint) in [
        ("sync with a foreign cookie", false),
        ("sync with a foreign cookie and reloadHint", true),
    ] {
        let control = sync_request(1, Some(b"not a cookie"), reload_hint);
        a.send(request(), Some(vec![control])).await;
        let mut seen = until_quiet(&mut a).await;
        seen.sort();
        out.push((name, seen));
    }
    out
}

/// Runs both halves against both servers; returns the number of comparisons.
pub async fn compare(
    slapd: SocketAddr,
    engine: SocketAddr,
    differences: &mut Vec<(String, String)>,
) -> usize {
    let mut total = 0;
    for (name, controls) in view_cases() {
        total += 1;
        // A connection each: slapd limits the views one connection holds.
        let mut r = connect(slapd).await;
        let mut e = connect(engine).await;
        let reference = outcome(&mut r, controls.clone()).await;
        let ours = outcome(&mut e, controls).await;
        if reference != ours {
            differences.push((name, format!("slapd  {reference}\n  engine {ours}")));
        }
    }
    let reference = synchronise(slapd).await;
    let ours = synchronise(engine).await;
    for ((name, r), (_, e)) in reference.into_iter().zip(ours) {
        total += 1;
        if r != e {
            differences.push((name.to_owned(), format!("slapd  {r:?}\n  engine {e:?}")));
        }
    }
    total
}
