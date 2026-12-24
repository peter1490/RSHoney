//! The strongSwan 6.0.1 persona replayed against the captures of the pinned reference
//! (tests/fixtures/captured-strongswan-6.0.1/PROVENANCE.md): what the engine sends for each
//! captured client datagram has the reference's header, payload order, lengths and bytes,
//! except for what no two runs share (SPIs, nonces, key-exchange values, cookies, hashes).

mod support;

#[path = "captured_strongswan/keyed.rs"]
mod keyed;
#[path = "captured_strongswan/keyed_v1.rs"]
mod keyed_v1;
#[path = "captured_strongswan/replay.rs"]
mod replay;
#[path = "captured_strongswan/transcript.rs"]
mod transcript;

use proptest::collection::vec;
use proptest::prelude::*;
use replay::{Engine, feed_changed, persona_for, replay, replay_on};
use transcript::{head, load, payloads};

/// Scenarios of one group whose client datagrams need no key of this run.
fn replay_group(group: &str, skip: &[&str]) {
    let mut problems = Vec::new();
    let mut ran = 0;
    for (i, s) in load(group).iter().enumerate() {
        if skip.contains(&s.id.as_str()) {
            continue;
        }
        ran += 1;
        problems.extend(replay(s, 0x5157_414e + i as u64));
    }
    assert!(ran > 0, "{group}: nothing replayed");
    assert!(
        problems.is_empty(),
        "{group}: {} differences in {ran} scenarios\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// Algorithms the reference accepts and the engine cannot compute: groups 30 and 32, AES-CCM,
/// AES-GCM with 8- and 12-byte tags, Camellia.
const NOT_COMPUTED: [&str; 10] = [
    "dh-30",
    "dh-32",
    "encr-ccm8-128",
    "encr-ccm12-128",
    "encr-ccm16-128",
    "encr-gcm8-128",
    "encr-gcm12-128",
    "encr-camellia-cbc128",
    "encr-camellia-cbc256",
    "encr-camellia-ctr128",
];

#[test]
fn ike_sa_init_offers() {
    replay_group("v2-init", &NOT_COMPUTED);
}

/// The gap, stated so that closing it fails this test: the engine refuses what it cannot
/// compute where the reference answers with an SA.
#[test]
fn offers_of_uncomputed_algorithms_are_refused() {
    let mut seen = 0;
    for s in load("v2-init") {
        if !NOT_COMPUTED.contains(&s.id.as_str()) {
            continue;
        }
        seen += 1;
        let mut engine = Engine::new(persona_for(&s.target), 7);
        engine.send(&s.steps[0], &s.target, 40_000, &s.steps[0].bytes);
        let reply = engine.out.pop_front().expect("a refusal");
        let h = head(&reply.bytes).expect("header");
        assert_eq!(
            payloads(h.next, &reply.bytes[28..]),
            vec![(41, 0, vec![0, 0, 0, 14])],
            "{}",
            s.id
        );
        let reference = head(&s.steps[1].bytes).expect("header");
        assert_eq!(reference.next, 33, "{}: the reference accepted", s.id);
    }
    assert_eq!(seen, 10);
}

#[test]
fn ikev2_nat_traversal_port() {
    // `float` authenticates: tests/captured_strongswan/keyed.rs.
    replay_group("v2-natt", &["float"]);
}

/// Aggressive-mode exchanges whose third message is made with the keys of the run are in
/// tests/captured_strongswan/keyed.rs.
const AGGRESSIVE_WITH_KEYS: [&str; 5] = ["ok", "ok-clear-am3", "wrong-key", "wrong-hash", "sha256"];

#[test]
fn ikev1_aggressive_mode_first_messages() {
    replay_group("v1-aggr", &AGGRESSIVE_WITH_KEYS);
    replay_group("v1-aggr-noaggr", &[]);
}

#[test]
fn ikev2_errors() {
    replay_group("v2-errors", &[]);
}

#[test]
fn ikev2_retransmission_and_late_duplicate() {
    // The two half-open lifetime scenarios send IKE_AUTH: tests/captured_strongswan/keyed.rs.
    replay_group("v2-timers", &["half-open-25s", "half-open-35s"]);
}

#[test]
fn ikev2_duplicates() {
    replay_group("v2-duplicate", &[]);
}

#[test]
fn ikev2_cookies_and_half_open_limits() {
    replay_group("v2-cookie", &[]);
    replay_group("v2-cookie-rules", &[]);
}

/// Every IKEv2 payload type in IKE_SA_INIT, well-formed and not, and unusual counts, sizes
/// and numbers in a first request.
#[test]
fn ikev2_first_request_variations() {
    replay_group("v2-stray", &[]);
    replay_group("v2-first", &[]);
}

/// Proposals out of order or too many, key lengths where none belong, and the largest message
/// taken.
#[test]
fn ikev2_proposal_order_and_message_size() {
    replay_group("v2-more-init", &[]);
}

#[test]
fn ikev2_cookies_stay_demanded_for_a_while() {
    replay_group("v2-cookie-hold", &[]);
}

/// Authentication methods, payloads that do not belong, and odd SA payloads of IKEv1.
#[test]
fn ikev1_message_variations() {
    replay_group("v1-followup", &[]);
}

/// Delete payloads in phase-1 messages, and the numbers and SPIs of the chosen proposal.
#[test]
fn ikev1_delete_payloads_and_proposal_numbers() {
    replay_group("v1-edges", &[]);
}

#[test]
fn ikev1_main_mode_offers() {
    // Camellia is not computed (see `NOT_COMPUTED`).
    replay_group("v1-main", &["enc-camellia128"]);
}

/// Far more proposals, transforms and attributes than a client sends.
#[test]
fn ikev1_large_offers() {
    replay_group("v1-large", &[]);
}

#[test]
fn identifiers_versions_and_stray_payloads() {
    replay_group("probes", &[]);
}

#[test]
fn ikev1_half_open_limit_and_timers() {
    // One daemon saw both: the second scenario follows the first after its one-second wait.
    let flood = load("v1-flood");
    let mut engine = Engine::new(persona_for(&flood[0].target), 0x666c_6f6f);
    let mut problems = replay_on(&mut engine, &flood[0], 0.0);
    let after = flood[0].steps.last().expect("steps").t_ms + 1000.0;
    problems.extend(replay_on(&mut engine, &flood[1], after));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    replay_group("v1-timers", &[]);
    replay_group("v1-timers-mm4", &[]);
    replay_group("v1-timers-am", &[]);
}

/// Every captured conversation, the DPD one included.
fn conversations() -> &'static [transcript::Scenario] {
    static ALL: std::sync::OnceLock<Vec<transcript::Scenario>> = std::sync::OnceLock::new();
    ALL.get_or_init(|| {
        [
            "dpd",
            "probes",
            "v1-aggr",
            "v1-aggr-noaggr",
            "v1-edges",
            "v1-established",
            "v1-flood",
            "v1-followup",
            "v1-large",
            "v1-main",
            "v1-main-full",
            "v1-odd",
            "v1-quick",
            "v1-timers",
            "v1-timers-am",
            "v1-timers-mm4",
            "v1-timers-xauth",
            "v1-xauth-followup",
            "v2-auth",
            "v2-cookie",
            "v2-cookie-hold",
            "v2-cookie-rules",
            "v2-duplicate",
            "v2-edges",
            "v2-errors",
            "v2-first",
            "v2-followup",
            "v2-init",
            "v2-more",
            "v2-more-init",
            "v2-natt",
            "v2-stray",
            "v2-timers",
        ]
        .iter()
        .flat_map(|g| load(g))
        .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 192, ..ProptestConfig::default() })]

    /// A captured client datagram, changed, reaches the captured persona in the state the
    /// conversation led to: no panic, and nothing half-open is left two minutes later.
    #[test]
    fn changed_captured_conversations_do_not_panic(
        which in any::<prop::sample::Index>(),
        at in any::<prop::sample::Index>(),
        flips in vec((any::<prop::sample::Index>(), 1u8..=255), 1..4),
        cut in proptest::option::weighted(0.25, any::<prop::sample::Index>()),
    ) {
        let all = conversations();
        let s = &all[which.index(all.len())];
        let left = feed_changed(s, 0x6d75, at.index(1024), |mut bytes| {
            for (i, x) in &flips {
                if !bytes.is_empty() {
                    let i = i.index(bytes.len());
                    bytes[i] ^= x;
                }
            }
            if let Some(cut) = cut
                && !bytes.is_empty()
            {
                bytes.truncate(cut.index(bytes.len()));
            }
            bytes
        });
        prop_assert_eq!(left.half_open, 0, "{}/{}", s.group, s.id);
    }
}
