//! Conversations recorded against the Samba 4.22.11 AD domain controller of the lab
//! reference `samba-ad-4.22.11`, replayed against the engine with the captured persona: the
//! client must see the same bytes, up to the normalisation stated at [`normalise`].
//!
//! The recording is taken again with `lab/refs/samba-ad-4.22.11/capture/run.sh`.

#![allow(dead_code)]

#[path = "parity/engine.rs"]
mod engine;
#[path = "samba_ad/fixture.rs"]
mod fixture;
#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tlsclient.rs"]
mod tlsclient;

use std::sync::Arc;

use scenario::{Transcript, Transcripts};

fn read(name: &str) -> String {
    std::fs::read_to_string(fixture::fixture_dir().join(name)).expect("fixture")
}

/// What legitimately differs between two runs of one server is blanked in both transcripts:
/// the digits of generalised times (`currentTime`, `whenChanged` and the like), the value of
/// `highestCommittedUSN` (the database's change counter, which the writes among the
/// scenarios advance), and the server's random NTLM challenge and clock.
fn normalise(t: &Transcript) -> Transcript {
    let mut t = t.clone();
    for o in &mut t.observed {
        for frame in &mut o.frames {
            let mut bytes = hex::decode(frame.as_str()).expect("hex");
            blank_times(&mut bytes);
            blank_usn(&mut bytes);
            blank_ntlm(&mut bytes);
            *frame = hex::encode(bytes);
        }
        o.first_byte_ms = None;
    }
    t
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Sets the digits of every `YYYYMMDDHHMMSS.0Z` to `0`.
fn blank_times(b: &mut [u8]) {
    const LEN: usize = "20260101000000.0Z".len();
    let mut i = 0;
    while i + LEN <= b.len() {
        if b[i..i + 14].iter().all(u8::is_ascii_digit) && &b[i + 14..i + LEN] == b".0Z" {
            b[i..i + 14].fill(b'0');
            i += LEN;
        } else {
            i += 1;
        }
    }
}

/// Sets the digits of the value after the attribute name `highestCommittedUSN` to `0`.
fn blank_usn(b: &mut [u8]) {
    const NAME: &[u8] = b"highestCommittedUSN";
    let Some(at) = find(b, NAME) else {
        return;
    };
    // The name is followed by `SET { OCTET STRING digits }`.
    let value = at + NAME.len() + 4;
    for byte in b.iter_mut().skip(value) {
        if !byte.is_ascii_digit() {
            break;
        }
        *byte = b'0';
    }
}

/// Blanks the server challenge and the timestamp of an NTLM challenge message.
fn blank_ntlm(b: &mut [u8]) {
    let Some(start) = find(b, b"NTLMSSP\0\x02\0\0\0") else {
        return;
    };
    let message = &mut b[start..];
    if let Some(challenge) = message.get_mut(24..32) {
        challenge.fill(0);
    }
    // AV pair 7 (MsvAvTimestamp), eight bytes long.
    if let Some(at) = find(message, &[7, 0, 8, 0])
        && let Some(time) = message.get_mut(at + 4..at + 12)
    {
        time.fill(0);
    }
}

/// Recorded orders the engine does not reproduce: the server sorts by an attribute none of
/// the entries has, and the order of all-equal keys is what its C library's sort leaves.
/// The entries themselves and the result are still compared.
const UNORDERED: [&str; 5] = [
    "search-sort-bad",
    "srt-staff-bad",
    "srt-staff-desc",
    "srt-users-bad",
    "srt-usersu-bad",
];

/// The differences left, with what differs. A listed scenario that stops differing fails
/// the test, so that the list stays true.
const KNOWN: [(&str, &str); 2] = [
    // `(&(objectClass=*)(!(objectClass=zz)))` on an entry the user can only list matches
    // nothing on the reference, although each part matches it alone.
    ("bare-6", "SearchResultEntry"),
    // After an extended DN control of format 2 the reference drops the TLS connection
    // without close_notify; the engine closes it cleanly.
    ("extdn-flag2", "unexpected end of file"),
];

/// The entries of each step in one order (the final message stays last).
fn unordered(t: &Transcript) -> Transcript {
    let mut t = t.clone();
    for o in &mut t.observed {
        let entries = o.frames.len().saturating_sub(1);
        o.frames[..entries].sort();
    }
    t
}

/// Replays one recording and says where the engine differs. `unordered_sets` are compared
/// entry for entry in any order, and `known` names what else is expected to differ; either
/// list fails the test once it stops being true.
async fn replay(
    scenarios: &str,
    recording: &str,
    unordered_sets: &[&str],
    known: &[(&str, &str)],
) -> Vec<String> {
    let fx = Arc::new(fixture::load());
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let (handler, tls) = fixture::handler(&fx, env.clone());
    let scenarios = scenario::parse_scenarios(&read(scenarios)).expect("scenarios");
    let reference: Transcripts = serde_json::from_str(&read(recording)).expect("recording");
    assert_eq!(scenarios.len(), reference.len());
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    let mut running = tokio::task::JoinSet::new();
    for sc in scenarios {
        let (fx, handler, tls, env) = (fx.clone(), handler.clone(), tls.clone(), env.clone());
        // Writes are kept, so the scenarios that write run one at a time.
        let writes = sc.id.starts_with("write-");
        let permit = permits
            .clone()
            .acquire_many_owned(if writes { 16 } else { 1 })
            .await
            .expect("open");
        running.spawn(async move {
            let got = engine::run_in_memory(&sc, &fx, handler, tls, env).await;
            drop(permit);
            (sc.id, got)
        });
    }
    let mut failures = Vec::new();
    let mut compared = 0usize;
    while let Some(done) = running.join_next().await {
        let (id, got) = done.expect("a scenario panicked");
        let want = reference
            .get(&id)
            .unwrap_or_else(|| panic!("{id} is not recorded"));
        let (want, got) = (normalise(want), normalise(&got));
        let strict = scenario::compare(&id, &want, &got);
        compared += 1;
        if unordered_sets.contains(&id.as_str()) {
            if strict.is_empty() {
                failures.push(format!("{id}: listed as unordered, but the order matches"));
            }
            for d in scenario::compare(&id, &unordered(&want), &unordered(&got)) {
                failures.push(format!("{id}: beyond the order: {}", d.detail));
            }
        } else if let Some((_, what)) = known.iter().find(|k| k.0 == id) {
            if !strict.iter().any(|d| d.detail.contains(what)) {
                failures.push(format!("{id}: listed as differing in {what:?}: {strict:?}"));
            }
        } else {
            failures.extend(strict.iter().map(|d| format!("{id}: {}", d.detail)));
        }
    }
    assert_eq!(compared, reference.len());
    failures.sort();
    failures
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_as_the_samba_domain_controller_did() {
    let failures = replay("scenarios.yaml", "reference.json", &UNORDERED, &KNOWN).await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The searches the BloodHound.py collector sends for `-c DCOnly`, read from its source.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_a_collectors_searches_as_the_samba_domain_controller_did() {
    let failures = replay(
        "collector-scenarios.yaml",
        "collector-reference.json",
        &[],
        &[],
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// One probe over CLDAP as recorded: the datagram sent and those received.
#[derive(serde::Deserialize)]
struct Probe {
    request: String,
    responses: Vec<String>,
}

/// The netlogon pings and root DSE reads recorded over UDP, each to a responder of its own
/// (the rate limits are not what is compared), with the normalisation of [`normalise`].
#[test]
fn the_engine_answers_cldap_as_the_samba_domain_controller_did() {
    let fx = fixture::load();
    let probes: std::collections::BTreeMap<String, Probe> =
        serde_json::from_str(&read("cldap.json")).expect("probes");
    let env = rsh_base::SystemEnv::new();
    let peer: std::net::SocketAddr = "10.231.28.2:40000".parse().expect("address");
    let normal = |hexed: &str| {
        let mut bytes = hex::decode(hexed).expect("hex");
        blank_times(&mut bytes);
        blank_usn(&mut bytes);
        hex::encode(bytes)
    };
    let mut failures = Vec::new();
    for (name, probe) in &probes {
        let directory: Arc<dyn rsh_proto_ldap::DirectoryStore> = fx.directory.clone();
        let mut responder =
            rsh_proto_ldap::CldapResponder::new(fx.persona.clone(), directory).expect("cldap");
        let request = hex::decode(&probe.request).expect("hex");
        let got: Vec<String> = responder
            .handle_datagram(rsh_base::Env::now(&env), peer, &request)
            .into_iter()
            .filter_map(|a| match a {
                rsh_proto_ldap::CldapAction::Reply { payload, .. } => Some(hex::encode(payload)),
                rsh_proto_ldap::CldapAction::Event(_) => None,
            })
            .collect();
        // The reference sends an entry and the result in one datagram.
        let want: Vec<String> = probe.responses.iter().map(|r| normal(r)).collect();
        let got: Vec<String> = got.iter().map(|r| normal(r)).collect();
        if want != got {
            failures.push(format!("{name}: reference {want:?}\n    engine {got:?}"));
        }
    }
    assert!(probes.len() > 180);
    assert!(
        failures.is_empty(),
        "{} of {} differ\n{}",
        failures.len(),
        probes.len(),
        failures.join("\n")
    );
}
