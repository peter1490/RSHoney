#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use rsh_base::{Env, TestEnv};
use rsh_core::ids::{Id, kind};
use rsh_core::{Severity, Timestamp};

use super::*;
use crate::config::QueryLimits;
use crate::events::MemoryEventStore;
use crate::jobs::notation::*;
use crate::jobs::{Buckets, ErasureReport};
use crate::retention::RetentionPolicy;
use crate::state::model::{
    AlertStatus, Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest, ErasureStatus,
};
use crate::state::{MemoryStateStore, StateLimits, VisitRow};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn redacted(s: &str, n: &str) -> String {
    redact_addresses(s, &net(n)).unwrap_or_else(|| s.to_owned())
}

#[test]
fn other_notations_of_an_address_are_erased() {
    for (text, expected) in [
        ("from 203.000.113.005 twice", "from [erased] twice"),
        ("0203.0.0113.5.", "[erased]."),
        ("203.000.113.005:8080", "[erased]:8080"),
        ("::ffff:203.0.113.5", "[erased]"),
        ("::FFFF:CB00:7105!", "[erased]!"),
        ("0:0:0:0:0:ffff:cb00:7105", "[erased]"),
        // The embedded number is not a valid IPv6 tail when padded: the address still goes.
        ("::ffff:203.000.113.005", "::ffff:[erased]"),
        (
            "url=http%3A%2F%2F203.0.113.5%2Fa",
            "url=http%3A%2F%2F[erased]%2Fa",
        ),
        ("203%2E0%2e113%2E5", "[erased]"),
        ("x=%32%30%33.0.113.5&y", "x=[erased]&y"),
        ("203%252E0%252E113%252E5", "[erased]"),
        ("%3A%3Affff%3A203.0.113.5", "[erased]"),
        ("added:203.0.113.5", "added:[erased]"),
        ("cafe:203.0.113.005:22", "cafe:[erased]:22"),
        // As written it is five numbers; decoded, an address follows a control byte.
        ("host%10.203.0.113.5", "host%10.[erased]"),
        (
            "%2010.0.0.1 and %20203.0.113.5",
            "%2010.0.0.1 and %20[erased]",
        ),
    ] {
        assert_eq!(redacted(text, "203.0.113.5/32"), expected, "{text}");
    }
    for (text, expected) in [
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "[erased]"),
        ("[2001%3Adb8%3A%3A1]:443", "[[erased]]:443"),
        ("2001:db8::0001 and 2001:db8::2", "[erased] and 2001:db8::2"),
    ] {
        assert_eq!(redacted(text, "2001:db8::1/128"), expected, "{text}");
    }
}

/// A label before an address may read as its first group.
#[test]
fn addresses_behind_a_hexadecimal_looking_label_are_erased() {
    for (text, expected) in [
        ("source:2001:db8::5", "source:[erased]"),
        ("src:2001:db8::5 seen", "src:[erased] seen"),
        ("added:2001:db8::5", "added:[erased]"),
        ("feed:2001:db8::5.", "feed:[erased]."),
        ("decoy-a:2001:db8::5", "decoy-a:[erased]"),
        ("source:2001:db8::5.443", "source:[erased].443"),
        ("ip6%3A2001%3Adb8%3A%3A5", "ip6%3A[erased]"),
    ] {
        assert_eq!(redacted(text, "2001:db8::5/128"), expected, "{text}");
    }
    for (text, expected) in [
        ("source::ffff:203.0.113.5", "source[erased]"),
        ("cafe203.0.113.5", "cafe[erased]"),
    ] {
        assert_eq!(redacted(text, "203.0.113.5/32"), expected, "{text}");
    }
    for text in ["source:2001:db8::55", "2001:db8::2001:db8:5"] {
        assert_eq!(redacted(text, "2001:db8::5/128"), text);
    }
}

/// An encoded hexadecimal letter holds no `%3`: the row was never listed (the seed that
/// failed: 122.160.160.0).
#[test]
fn encoded_hexadecimal_letters_are_probed() {
    let n = "122.160.160.0/32";
    for text in [
        "seen (::FFFF:7A%410:%41000) here",
        "seen (::ffff:7%61%610:%61000) here",
        "seen (::FFFF:7A%25410:%2541000) here",
    ] {
        assert_eq!(redacted(text, n), "seen ([erased]) here", "{text}");
        assert!(probed("122.160.160.0", text), "{text}");
    }
}

#[test]
fn a_mapped_subject_is_the_ipv4_network() {
    for (subject, expected) in [
        ("::ffff:203.0.113.5/128", "203.0.113.5/32"),
        ("::ffff:203.0.113.77/120", "203.0.113.0/24"),
        ("203.0.113.5/32", "203.0.113.5/32"),
        ("2001:db8::1/64", "2001:db8::/64"),
        ("::ffff:0:0/80", "::/80"),
    ] {
        assert_eq!(canonical_network(net(subject)), net(expected), "{subject}");
    }
}

#[test]
fn keys_of_json_objects_are_redacted() {
    let mut v = serde_json::json!({
        "203.0.113.5": { "hits": 1 },
        "source:203.0.113.5": [ "203.0.113.5", "x" ],
        "[erased]": "kept",
        "nested": { "by 203.0.113.5": "203.0.113.9", "other": 2 },
    });
    assert!(redact_json(&mut v, &net("203.0.113.5/32")));
    let text = v.to_string();
    assert!(!text.contains("203.0.113.5"), "{text}");
    assert_eq!(v.as_object().unwrap().len(), 4, "{text}");
    assert_eq!(v["nested"]["by [erased]"], "203.0.113.9", "{text}");
    assert!(!redact_json(&mut v, &net("203.0.113.5/32")), "{text}");
}

/// The stores of an erasure, with pages of two rows.
struct World {
    env: Arc<TestEnv>,
    events: MemoryEventStore,
    state: MemoryStateStore,
    policy: RetentionPolicy,
}

impl World {
    fn new() -> Self {
        let env = Arc::new(TestEnv::default());
        let dyn_env: Arc<dyn Env> = env.clone();
        let limits = StateLimits {
            max_list_rows: 2,
            ..StateLimits::default()
        };
        Self {
            events: MemoryEventStore::new(dyn_env.clone(), QueryLimits::default(), 1_000),
            state: MemoryStateStore::with_limits(dyn_env, limits),
            policy: RetentionPolicy::default(),
            env,
        }
    }

    fn jobs(&self) -> Jobs<'_> {
        Jobs {
            events: &self.events,
            state: &self.state,
            objects: Buckets::new(),
            policy: &self.policy,
            actor: "system:retention",
        }
    }

    async fn alert(&self, title: &str) -> Id<kind::Alert> {
        let now = Timestamp::now(self.env.as_ref());
        let alert = Alert {
            id: Id::generate(self.env.as_ref()),
            rule: "r".into(),
            severity: Severity::Medium,
            status: AlertStatus::Open,
            title: title.into(),
            summary: None,
            source_ip: None,
            session_id: None,
            actor_id: None,
            case_id: None,
            first_seen: now,
            last_seen: now,
            occurrences: 1,
            assignee: None,
        };
        self.state.create("a", &alert).await.unwrap();
        alert.id
    }

    async fn link(&self, from: &str) -> Id<<SourceLinkRow as Entity>::Kind> {
        self.link_to(from, "source:198.51.100.200").await
    }

    async fn link_to(&self, from: &str, to: &str) -> Id<<SourceLinkRow as Entity>::Kind> {
        let link = SourceLinkRow {
            id: Id::generate(self.env.as_ref()),
            record_key: format!("{from} {to}"),
            link_type: "credential".into(),
            from_ref: from.into(),
            to_ref: to.into(),
            strength: 0.5,
            evidence: Vec::new(),
            linked_at: Timestamp::now(self.env.as_ref()),
        };
        self.state.create("a", &link).await.unwrap();
        link.id
    }

    /// A visit of 203.0.113.5 holding `session`.
    async fn visit(&self, key: &str, session: &str) -> Id<<VisitRow as Entity>::Kind> {
        let now = Timestamp::now(self.env.as_ref());
        let visit = VisitRow {
            id: Id::generate(self.env.as_ref()),
            visit_key: key.into(),
            version: 1,
            closed: true,
            close_reason: None,
            source_ip: Some("203.0.113.5".parse().unwrap()),
            first_seen: now,
            last_seen: now,
            sessions: vec![session.into()],
            session_count: 1,
            decoys: Vec::new(),
            decoy_count: 0,
            protocols: Vec::new(),
        };
        self.state.create("a", &visit).await.unwrap();
        visit.id
    }

    async fn title(&self, id: Id<kind::Alert>) -> String {
        let row = self.state.get::<Alert>(id).await.unwrap().unwrap();
        row.record.title
    }

    async fn request(&self, subject: &str) -> Id<<ErasureRequest as Entity>::Kind> {
        let request = ErasureRequest {
            id: Id::generate(self.env.as_ref()),
            subject: net(subject),
            requested_by: None,
            reason: "data subject request".into(),
            status: ErasureStatus::Pending,
            report: serde_json::json!({}),
            completed_at: None,
        };
        self.state.create("a", &request).await.unwrap();
        request.id
    }

    /// Runs the request `bound` rows at a time until it completes.
    async fn finish(
        &self,
        id: Id<<ErasureRequest as Entity>::Kind>,
        bound: usize,
    ) -> Vec<ErasureReport> {
        let mut runs = Vec::new();
        loop {
            let report = self.jobs().erase_source_bounded(id, bound).await.unwrap();
            let more = report.more;
            runs.push(report);
            let stored = self
                .state
                .get::<ErasureRequest>(id)
                .await
                .unwrap()
                .unwrap()
                .record;
            assert_eq!(stored.status == ErasureStatus::Completed, !more);
            assert_eq!(stored.report.get("resume").is_some(), more);
            if !more {
                return runs;
            }
            assert!(runs.len() < 200, "the request does not end: {runs:?}");
        }
    }
}

/// Probes list far more rows than name the address: every run goes on where the last one
/// stopped, so the rows behind them are reached.
#[tokio::test]
async fn a_request_ends_however_many_rows_its_probes_list() {
    let w = World::new();
    let mut unrelated = Vec::new();
    for i in 0..30 {
        // Holds "10" and "1", the probes of 10.1.1.5.
        unrelated.push(w.alert(&format!("port 10{i:02} of 1")).await);
    }
    let last = w.alert("scan from 10.1.1.5").await;
    let request = w.request("10.1.1.5/32").await;
    let runs = w.finish(request, 6).await;
    assert!(runs.len() > 4, "{}", runs.len());
    assert_eq!(runs.iter().map(|r| r.alerts_rewritten).sum::<u64>(), 1);
    assert_eq!(w.title(last).await, "scan from [erased]");
    assert_eq!(w.title(unrelated[0]).await, "port 1000 of 1");
    // The stored positions name rows, never the address.
    for r in &runs {
        let resume = serde_json::to_string(&r.resume).unwrap();
        assert!(!resume.contains("10.1.1.5"), "{resume}");
    }
}

/// A large network examines every alert and every source link, across runs; an address no
/// event names any more is found all the same.
#[tokio::test]
async fn a_large_network_is_examined_row_by_row() {
    let w = World::new();
    let mut other = Vec::new();
    for i in 0..12 {
        w.alert(&format!("quiet {i}")).await;
        other.push(w.link(&format!("source:192.0.2.{i}")).await);
    }
    let gone = w.link("source:10.200.3.4").await;
    let named = w.alert("callback ::ffff:0ac8:0304").await;
    let request = w.request("10.0.0.0/8").await;
    let runs = w.finish(request, 4).await;
    assert!(runs.len() > 2, "{}", runs.len());
    assert_eq!(runs.iter().map(|r| r.source_links_deleted).sum::<u64>(), 1);
    assert_eq!(runs.iter().map(|r| r.alerts_rewritten).sum::<u64>(), 1);
    assert_eq!(w.title(named).await, "callback [erased]");
    assert!(w.state.get::<SourceLinkRow>(gone).await.unwrap().is_none());
    assert!(
        w.state
            .get::<SourceLinkRow>(other[11])
            .await
            .unwrap()
            .is_some()
    );
}

/// Rows a legal hold keeps do not stop a run from reaching the rows behind them: each run
/// goes on where the last one stopped, and the report counts them all.
#[tokio::test]
async fn held_rows_are_passed_once_however_many_there_are() {
    let w = World::new();
    let case = Case {
        id: Id::generate(w.env.as_ref()),
        title: "incident".into(),
        status: CaseStatus::Open,
        severity: Severity::High,
        summary: None,
        assignee: None,
        legal_hold: true,
        closed_at: None,
        retain_until: None,
    };
    w.state.create("a", &case).await.unwrap();
    let item = CaseItem {
        id: Id::generate(w.env.as_ref()),
        case_id: case.id,
        item_kind: CaseItemKind::Session,
        item_ref: "ses-held".into(),
        note: None,
        sha256: None,
        added_by: None,
    };
    w.state.create("a", &item).await.unwrap();
    // Listed by identifier: the held ones first.
    let mut held = Vec::new();
    for i in 0..5 {
        w.env.advance(Duration::from_millis(2));
        held.push(w.visit(&format!("held-{i}"), "ses-held").await);
    }
    let mut free = Vec::new();
    for i in 0..3 {
        w.env.advance(Duration::from_millis(2));
        free.push(w.visit(&format!("free-{i}"), "ses-free").await);
    }
    let request = w.request("203.0.113.5/32").await;
    let runs = w.finish(request, 2).await;
    assert!(runs.len() >= 4, "{}", runs.len());
    assert_eq!(runs.iter().map(|r| r.visits_deleted).sum::<u64>(), 3);
    assert_eq!(runs.last().unwrap().visits_held, 5);
    for (ids, stays) in [(held, true), (free, false)] {
        for id in ids {
            let row = w.state.get::<VisitRow>(id).await.unwrap();
            assert_eq!(row.is_some(), stays);
        }
    }
}

/// The probes of one address: a link names it at either end.
#[tokio::test]
async fn a_link_goes_whichever_end_names_the_subject() {
    let w = World::new();
    let from = w.link("source:203.0.113.5").await;
    let to = w.link_to("session:ses-1", "source:203.0.113.5").await;
    let other = w.link_to("session:ses-2", "source:203.0.113.50").await;
    let request = w.request("203.0.113.5/32").await;
    let runs = w.finish(request, 1).await;
    assert_eq!(runs.iter().map(|r| r.source_links_deleted).sum::<u64>(), 2);
    for (id, stays) in [(from, false), (to, false), (other, true)] {
        let row = w.state.get::<SourceLinkRow>(id).await.unwrap();
        assert_eq!(row.is_some(), stays);
    }
}

#[tokio::test]
async fn a_mapped_subject_rewrites_its_alerts() {
    let w = World::new();
    let named = w.alert("scan from 203.0.113.5").await;
    let request = w.request("::ffff:203.0.113.5/128").await;
    let report = w.jobs().erase_source(request).await.unwrap();
    assert_eq!(report.subject, "203.0.113.5/32");
    assert_eq!(report.alerts_rewritten, 1, "{report:?}");
    assert_eq!(w.title(named).await, "scan from [erased]");
}

#[test]
fn what_is_not_the_address_stays() {
    for text in [
        "203.0.113.50",
        "203.0.113.006",
        "1203.0.113.5",
        "version 1.203.0.113.5",
        "203.0.113.5.6",
        "203.0.113",
        "203%2E0%2E113%2E6",
        "::ffff:cb00:7106",
        "50% of %% and %zz, %2",
    ] {
        assert_eq!(redacted(text, "203.0.113.5/32"), text);
    }
}

/// Several addresses joined by colons in one run (`ip:port:ip:port`, `ip:ip`): all of them go.
#[test]
fn every_address_of_a_colon_joined_run_is_erased() {
    for (text, expected) in [
        (
            "flow 203.0.113.5:43210:203.0.113.5:22 and 203.0.113.5:203.0.113.5",
            "flow [erased]:43210:[erased]:22 and [erased]:[erased]",
        ),
        (
            "203.0.113.5:203.0.113.5:203.0.113.5",
            "[erased]:[erased]:[erased]",
        ),
        ("203.0.113.5:203.000.113.005:80", "[erased]:[erased]:80"),
    ] {
        assert_eq!(redacted(text, "203.0.113.5/32"), expected, "{text}");
    }
    assert_eq!(
        redacted("peers 203.0.113.7:203.0.113.8 seen", "203.0.113.0/24"),
        "peers [erased]:[erased] seen"
    );
    for (text, expected) in [
        ("2001:db8::5:2001:db8::7", "[erased]:2001:db8::7"),
        ("2001:db8::7:2001:db8::5", "2001:db8::7:[erased]"),
        ("2001:db8::5:2001:db8::5", "[erased]:[erased]"),
        ("src:2001:db8::5:43210", "src:[erased]:43210"),
        // One address, which begins like the erased one: left as it is.
        ("src:2001:db8::5:1", "src:2001:db8::5:1"),
        ("2001:db8::5:1", "2001:db8::5:1"),
    ] {
        assert_eq!(redacted(text, "2001:db8::5/128"), expected, "{text}");
    }
    // A run far longer than any one address, with the erased one at both ends.
    let long = format!("203.0.113.5{}:203.0.113.5", ":ab".repeat(100));
    let out = redacted(&long, "203.0.113.5/32");
    assert!(!out.contains("203.0.113.5"), "{out}");
    let long = format!("2001:db8::5{}:2001:db8::5", ":abcd".repeat(100));
    let out = redacted(&long, "2001:db8::5/128");
    assert!(!out.contains("2001:db8::5:"), "{out}");
    assert!(!out.ends_with("2001:db8::5"), "{out}");
}

/// Taking an address away can leave the one glued behind it readable: it goes too.
#[test]
fn an_address_uncovered_by_the_rewrite_goes_too() {
    assert_eq!(
        redacted("::ffff:203.0.113.5.3405803781", "203.0.113.5/32"),
        "[erased].[erased]"
    );
}

/// Inside a text a zero-padded number is read both as decimal and as octal; a whole value is
/// read as decimal where that makes an address. Dots escaped as in a regular expression are
/// read.
#[test]
fn padded_numbers_and_escaped_dots_are_read() {
    for n in ["8.0.0.0/24", "10.0.0.0/24"] {
        assert_eq!(redacted("010.0.0.5", n), ERASED, "{n}");
    }
    assert!(names_network(&net("10.0.0.0/24"), "010.0.0.5"));
    assert!(!names_network(&net("8.0.0.0/24"), "010.0.0.5"));
    assert_eq!(
        redacted(r"curl .*203\.0\.113\.5", "203.0.113.5/32"),
        "curl .*[erased]"
    );
    assert!(names_network(&net("203.0.113.5/32"), r"203\.0\.113\.5"));
    assert!(probed_by_any("203.0.113.5", r"203\.0\.113\.5"));
}

/// Octal, hexadecimal, integer and short forms, addresses inside IPv6 ones, defanged ones.
#[test]
fn numbers_and_embedded_forms_are_erased() {
    for (text, expected) in [
        ("0313.0.0161.05", "[erased]"),
        ("00313.00000.00161.00005:80", "[erased]:80"),
        ("0xcb.0x0.0x71.0x5", "[erased]"),
        ("0XCB.0.113.0x05!", "[erased]!"),
        ("203.0.28933", "[erased]"),
        ("203.0x7105 and 0313.28933", "[erased] and [erased]"),
        ("3405803781", "[erased]"),
        ("http://3405803781/x", "http://[erased]/x"),
        ("ip=0xCB007105,", "ip=[erased],"),
        ("031300070405.", "[erased]."),
        ("::203.0.113.5", "[erased]"),
        ("::cb00:7105", "[erased]"),
        ("::ffff:0:cb00:7105", "[erased]"),
        ("64:ff9b::cb00:7105", "[erased]"),
        ("64:ff9b:1::203.0.113.5", "[erased]"),
        ("2002:cb00:7105::1", "[erased]"),
        ("2002:cb00:7105::", "[erased]"),
        ("2002:cb00:7105::.", "[erased]."),
        // Teredo: the client's address inverted, then the server's.
        ("2001:0:c633:6401:0:f227:34ff:8efa", "[erased]"),
        ("2001:0:cb00:7105:0:f227:39cc:9bfb", "[erased]"),
        ("fe80::5efe:203.0.113.5%eth0", "[erased]%eth0"),
        ("2001:db8::200:5efe:cb00:7105", "[erased]"),
        // A dotted tail under a prefix that means nothing: the tail alone.
        ("2001:db8::203.0.113.5", "2001:db8::[erased]"),
        ("via:2001:db8::203.0.113.5.", "via:2001:db8::[erased]."),
        ("203[.]0[.]113[.]5", "[erased]"),
        ("203.0.113(.)5:22", "[erased]:22"),
        ("203[dot]0[DOT]113{.}5", "[erased]"),
        ("%30%333405803781", "%30%333405803781"),
        ("q=%33405803781", "q=[erased]"),
    ] {
        assert_eq!(redacted(text, "203.0.113.5/32"), expected, "{text}");
    }
    for (text, expected) in [
        ("2001:db8:: seen", "[erased] seen"),
        ("to 2001[:]db8[:][:]", "to [erased]"),
    ] {
        assert_eq!(redacted(text, "2001:db8::/128"), expected, "{text}");
    }
}

/// Numbers that are not the address, and numbers a wide network does not take for one (one
/// number and short forms count from /24 on).
#[test]
fn other_numbers_stay() {
    for text in [
        "203.0.113",
        "203.0.113.0x6",
        "3405803782",
        "34058037810",
        "x3405803781",
        "3405803781_2",
        "0xcb00",
        "0313.0.0161",
        "2002:cb00:7106::1",
        "64:ff9b::cb00:7106",
        "2001:db8::cb00:7105",
        "20[.]3.0.113.5",
    ] {
        assert_eq!(redacted(text, "203.0.113.5/32"), text, "{text}");
    }
    // Version strings and counters inside a wide network: not addresses.
    for text in ["10.0.19041", "167772161", "0x0a000001", "10.1"] {
        for wide in ["10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/23"] {
            assert_eq!(redacted(text, wide), text, "{text} {wide}");
        }
    }
    assert_eq!(redacted("167772161", "10.0.0.0/24"), ERASED);
    assert_eq!(redacted("012.0.0.1", "10.0.0.0/8"), ERASED);
    for s in [
        "3405803781",
        "0xcb007105",
        "source:2002:cb00:7105::1",
        "203[.]0[.]113[.]5",
    ] {
        assert!(names_network(&net("203.0.113.5/32"), s), "{s}");
    }
    assert!(!names_network(&net("10.0.0.0/8"), "167772161"));
}

/// The probes of a /24, common and rare notations together, stay a short list: one query.
#[test]
fn the_rare_notations_add_a_bounded_number_of_probes() {
    let (all, _) = probe_addresses(&net("203.0.113.0/24"), &Known::default());
    let mut probes = text_probes(&all);
    probes.extend(rare_probes(&all));
    probes.sort();
    probes.dedup();
    assert!(probes.len() <= FRAGMENT_PROBE_CHUNK / 2, "{probes:?}");
}

/// The probes of the job, common and rare, find `text`.
fn probed_by_any(address: &str, text: &str) -> bool {
    let lower = text.to_lowercase();
    let address = [address.to_owned()];
    text_probes(&address)
        .iter()
        .chain(rare_probes(&address).iter())
        .any(|f| f.iter().all(|p| lower.contains(p)))
}

/// A number as `inet_aton` reads it: decimal, hexadecimal or octal, with leading zeros.
fn written(value: u32, radix: u8, zeros: usize) -> String {
    match radix {
        0 => value.to_string(),
        1 => format!("0x{}{value:x}", "0".repeat(zeros)),
        2 => format!("0X{value:X}"),
        _ => format!("0{}{value:o}", "0".repeat(zeros)),
    }
}

#[test]
fn whole_values_in_other_notations_name_the_network() {
    let n = net("203.0.113.0/28");
    for s in [
        "203.000.113.005",
        "source:203.0.113.005",
        "source%3A203.0.113.5",
        "%3A%3Affff%3Acb00%3A7105",
        " ::ffff:203.0.113.5 ",
        "203.0.113.0/30",
    ] {
        assert!(names_network(&n, s), "{s}");
    }
    for s in ["203.0.113.016", "203.0.113.5x", "%", "source:", ""] {
        assert!(!names_network(&n, s), "{s}");
    }
}

/// The probes of `address` find `text`: some list has all its strings in it.
fn probed(address: &str, text: &str) -> bool {
    let lower = text.to_lowercase();
    text_probes(&[address.to_owned()])
        .iter()
        .any(|f| f.iter().all(|p| lower.contains(p)))
}

/// Percent-encodes the bytes of `s` that `pick` selects.
fn encode(s: &str, pick: u64) -> String {
    s.bytes()
        .enumerate()
        .map(|(i, b)| {
            if pick >> (i % 64) & 1 == 1 {
                format!("%{b:02X}")
            } else {
                char::from(b).to_string()
            }
        })
        .collect()
}

fn padded(v4: Ipv4Addr, widths: [usize; 4]) -> String {
    let o = v4.octets();
    let parts: Vec<String> = (0..4)
        .map(|i| format!("{:0w$}", o[i], w = widths[i]))
        .collect();
    parts.join(".")
}

#[test]
fn a_small_network_needs_few_probes() {
    let (all, exact) = probe_addresses(&net("203.0.113.0/24"), &Known::default());
    assert!(exact);
    assert!(text_probes(&all).len() <= 3, "{:?}", text_probes(&all));
}

proptest! {
    /// Any notation of an IPv4 address is found by the probes and erased, leaving no
    /// notation behind.
    #[test]
    fn every_notation_of_v4_is_probed_and_erased(
        bits in any::<u32>(),
        widths in prop::array::uniform4(1usize..6),
        form in 0u8..3,
        pick in prop_oneof![Just(0u64), any::<u64>()],
        again in prop_oneof![3 => Just(0u64), 1 => any::<u64>()],
    ) {
        let v4 = Ipv4Addr::from(bits);
        let [a, b, c, d] = v4.octets();
        let plain = match form {
            0 => padded(v4, widths),
            1 => format!("::ffff:{}", v4),
            _ => format!(
                "::FFFF:{:X}:{:X}",
                u16::from_be_bytes([a, b]),
                u16::from_be_bytes([c, d])
            ),
        };
        let text = format!("seen ({}) here", encode(&encode(&plain, pick), again));
        let n = IpNet::from(IpAddr::V4(v4));
        let out = redact_addresses(&text, &n);
        prop_assert_eq!(out.as_deref(), Some("seen ([erased]) here"), "{}", text);
        prop_assert!(probed(&v4.to_string(), &text), "{}", text);
    }

    /// The numbers and the IPv6 forms of an IPv4 address are found by the probes and erased.
    #[test]
    fn every_numeric_and_embedded_form_is_probed_and_erased(
        bits in 0x0100_0000_u32..,
        form in 0u8..13,
        radix in prop::array::uniform4(0u8..4),
        zeros in 0usize..3,
        other in any::<u32>(),
        pick in prop_oneof![3 => Just(0u64), 1 => any::<u64>()],
    ) {
        let v4 = Ipv4Addr::from(bits);
        let [a, b, c, d] = v4.octets();
        let group = |x: u8, y: u8| u16::from_be_bytes([x, y]);
        let (hi, lo) = (group(a, b), group(c, d));
        let [e, f, g, h] = other.to_be_bytes();
        let (x, y) = (group(e, f), group(g, h));
        let part = |i: usize, v: u32| written(v, radix[i], zeros);
        let mut before = String::new();
        let plain = match form {
            // Four numbers, each in its own radix.
            0 => [a, b, c, d]
                .iter()
                .enumerate()
                .map(|(i, v)| part(i, u32::from(*v)))
                .collect::<Vec<_>>()
                .join("."),
            // Two and three numbers, the first hexadecimal so that the form is not decimal.
            1 => format!("{}.{}", written(a.into(), 1, zeros), part(1, bits & 0x00ff_ffff)),
            2 => format!(
                "{}.{}.{}",
                written(a.into(), 1, zeros),
                part(1, b.into()),
                part(2, bits & 0xffff)
            ),
            // One number.
            3 => part(0, bits),
            4 => format!("2002:{hi:x}:{lo:x}::{x:x}"),
            5 => format!("64:ff9b::{hi:x}:{lo:x}"),
            6 => format!("::{v4}"),
            7 => format!("::FFFF:0:{hi:04X}:{lo:04X}"),
            8 => format!("2001:0:{x:x}:{y:x}:0:f227:{:x}:{:x}", !hi, !lo),
            9 => format!("2001:0:{hi:x}:{lo:x}:0:f227:{x:x}:{y:x}"),
            10 => format!("fe80::5efe:{hi:x}:{lo:x}"),
            11 => {
                before = "2001:db8::".to_owned();
                v4.to_string()
            }
            _ => {
                let dot = ["[.]", "(.)", "{.}", "[dot]", "(dot)"][usize::from(radix[0])];
                format!("{a}{dot}{b}{dot}{c}{dot}{d}")
            }
        };
        // One number counts for values from 2^24 up, IPv4-compatible forms for a first
        // octet that is not zero: the range of `bits`.
        let text = format!("seen ({before}{}) here", encode(&plain, pick));
        let expected = format!("seen ({before}[erased]) here");
        let n = IpNet::from(IpAddr::V4(v4));
        let out = redact_addresses(&text, &n);
        prop_assert_eq!(out, Some(expected), "{}", text);
        prop_assert!(probed_by_any(&v4.to_string(), &text), "{}", text);
        prop_assert!(!names_network(&n, "seen"), "{}", text);
    }

    #[test]
    fn every_notation_of_v6_is_probed_and_erased(
        segments in prop::array::uniform8(prop_oneof![Just(0u16), any::<u16>()]),
        upper in any::<bool>(),
        pick in prop_oneof![Just(0u64), any::<u64>()],
        label in prop_oneof![Just(""), Just("source:"), Just("src:"), Just("added:"), Just("cafe:")],
    ) {
        let v6 = Ipv6Addr::from(segments);
        // Mapped addresses are IPv4; `::` alone has no group to probe for.
        prop_assume!(v6.to_ipv4_mapped().is_none() && !v6.is_unspecified());
        let full: Vec<String> = segments.iter().map(|g| format!("{g:04x}")).collect();
        let mut plain = full.join(":");
        if upper {
            plain = plain.to_uppercase();
        }
        let text = format!("<{label}{}>", encode(&plain, pick));
        let n = IpNet::from(IpAddr::V6(v6));
        let out = redact_addresses(&text, &n);
        prop_assert_eq!(out, Some(format!("<{label}[erased]>")), "{}", text);
        prop_assert!(probed(&v6.to_string(), &text), "{}", text);
    }

    /// What is left after a rewrite names the network no more.
    #[test]
    fn a_rewrite_leaves_nothing_to_rewrite(
        pieces in prop::collection::vec(
            prop_oneof![
                Just("203.0.113.5".to_owned()),
                Just("203.000.113.005".to_owned()),
                Just("3405803781".to_owned()),
                Just("2001:db8::5".to_owned()),
                Just("::ffff:203.0.113.5".to_owned()),
                Just("203[.]0.113.5".to_owned()),
                Just("43210".to_owned()),
                Just("22".to_owned()),
                Just("cafe".to_owned()),
                Just("source".to_owned()),
                Just("%3A".to_owned()),
                Just("::".to_owned()),
                prop::sample::select(vec![":", ".", " ", "-", "_", "x", "a", "/", "(", "["])
                    .prop_map(str::to_owned),
            ],
            0..10,
        ),
        which in 0usize..4,
    ) {
        let n = net(["203.0.113.5/32", "203.0.113.0/24", "2001:db8::5/128", "2001:db8::/32"][which]);
        let text = pieces.concat();
        if let Some(out) = redact_addresses(&text, &n) {
            prop_assert_eq!(redact_addresses(&out, &n), None, "{} -> {}", text, out);
        }
    }

    #[test]
    fn arbitrary_text_does_not_panic(s in "\\PC{0,200}|[0-9a-f.:%]{0,200}", bits in any::<u32>()) {
        let n = IpNet::from(IpAddr::V4(Ipv4Addr::from(bits)));
        let wide = net("0.0.0.0/0");
        let _ = redact_addresses(&s, &n);
        let _ = names_network(&n, &s);
        if let Some(out) = redact_addresses(&s, &wide) {
            prop_assert!(out.contains(ERASED));
        }
    }
}
