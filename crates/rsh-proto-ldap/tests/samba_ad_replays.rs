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

/// The clock of the domain controller when it was recorded, going on from there: the answers
/// depend on it (a password set less than a day before may not be changed).
struct RecordedClock {
    started: std::time::Instant,
    system: rsh_base::SystemEnv,
}

impl RecordedClock {
    /// 2026-12-24 01:30:00 UTC, just after the last change in `directory.yaml`.
    const RECORDED: u64 = 1_798_075_800;

    fn new() -> Self {
        Self {
            started: std::time::Instant::now(),
            system: rsh_base::SystemEnv::new(),
        }
    }
}

impl rsh_base::Env for RecordedClock {
    fn now(&self) -> std::time::SystemTime {
        std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(Self::RECORDED)
            + self.started.elapsed()
    }

    fn monotonic(&self) -> std::time::Duration {
        self.system.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        self.system.fill_random(buf);
    }
}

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
    let env: Arc<dyn rsh_base::Env> = Arc::new(RecordedClock::new());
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

/// What the targeted recordings (`fixes-*`) are still answered differently about.
const FIXES_KNOWN: [(&str, &str); 10] = [
    // `replPropertyMetaData` of a naming context's objects is not generated.
    ("cm/adm-config", "SearchResultEntry"),
    ("cm/ord-cfgnc", "SearchResultEntry"),
    ("cm/ord-config", "SearchResultEntry"),
    // `tokenGroups` of the root DSE is not served.
    ("rtg/rtg-adm", "SearchResultEntry"),
    ("rtg/rtg-anon", "SearchResultEntry"),
    ("rtg/rtg-dp", "SearchResultEntry"),
    ("rtg/rtg-user", "SearchResultEntry"),
    // DirSync answers the changed replicated attributes only; the engine answers the search.
    ("vlv/ds-0-a", "SearchResultEntry"),
    ("vlv/ds-1-a", "SearchResultEntry"),
    ("vlv/ds-1-u", "SearchResultEntry"),
];

/// Netlogon pings over TCP and TLS, constructed attributes, security descriptor views,
/// filters and controls, recorded in one run on a fresh domain controller.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_the_targeted_reads_as_the_samba_domain_controller_did() {
    let failures = replay(
        "fixes-read-scenarios.yaml",
        "fixes-read-reference.json",
        &[],
        &FIXES_KNOWN,
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Attributes that follow from when a run happened, or count its own binds and changes.
const RUN_DEPENDENT: [&str; 12] = [
    "lastLogon",
    "lastLogonTimestamp",
    "logonCount",
    "badPwdCount",
    "badPasswordTime",
    "msDS-LastSuccessfulInteractiveLogonTime",
    "uSNCreated",
    "uSNChanged",
    "whenCreated",
    "whenChanged",
    "createTimeStamp",
    "modifyTimeStamp",
];

/// A frame as text with what each run draws anew taken out: new GUIDs and SIDs, generated
/// account names, the order of linked values (the server orders them by the GUID it drew)
/// and the number of the value an `attribute or value exists` message names.
fn comparable(frame: &str, descriptors: bool) -> String {
    let mut bytes = hex::decode(frame).expect("hex");
    blank_times(&mut bytes);
    let limits = rsh_proto_ldap::ber::DecodeLimits {
        max_message_bytes: 64 * 1024 * 1024,
        ..Default::default()
    };
    let lenient = rsh_proto_ldap::ber::Tolerance::lenient();
    let mut message = rsh_proto_ldap::decode_message(&bytes, limits, lenient)
        .expect("a frame decodes")
        .message;
    match &mut message.op {
        rsh_proto_ldap::ProtocolOp::SearchResultEntry(e) => {
            e.attributes.retain(|a| {
                let names = |n: &str| a.name.0.eq_ignore_ascii_case(n.as_bytes());
                !RUN_DEPENDENT.iter().any(|n| names(n))
                    && (descriptors || !names("nTSecurityDescriptor"))
            });
            for a in &mut e.attributes {
                let name = String::from_utf8_lossy(&a.name.0).into_owned();
                for v in &mut a.values {
                    if matches!(name.as_str(), "objectGUID" | "objectSid") {
                        v.0 = b"#".to_vec();
                    } else if name == "pwdLastSet" && v.0 != b"0" {
                        // When it was set is the run's; that it was set is not.
                        v.0 = b"T".to_vec();
                    } else if name == "sAMAccountName" && v.0.first() == Some(&b'$') {
                        v.0 = b"$#".to_vec();
                    }
                }
                if matches!(name.as_str(), "member" | "tokenGroups") {
                    a.values.sort_by(|x, y| x.0.cmp(&y.0));
                }
            }
        }
        rsh_proto_ldap::ProtocolOp::ModifyResponse(r)
        | rsh_proto_ldap::ProtocolOp::AddResponse(r) => {
            if let Some(at) = r.message.0.windows(7).position(|w| w == b"value #") {
                let digits = r.message.0[at + 7..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                r.message.0.drain(at + 7..at + 7 + digits);
            }
        }
        _ => {}
    }
    format!("{message:?}")
}

/// Replays a recording in file order against one directory, as it was taken on a fresh
/// domain controller, and says where the engine differs. `no_descriptor` scenarios are
/// compared without security descriptors; `known` ones must differ. The entries of a
/// scenario starting with `unordered` are compared as a set (their order on the reference
/// follows the random GUIDs of the objects it made).
async fn replay_in_order(
    scenarios: &str,
    recording: &str,
    no_descriptor: &[&str],
    known: &[&str],
    unordered: &str,
) -> Vec<String> {
    let fx = Arc::new(fixture::load());
    let env: Arc<dyn rsh_base::Env> = Arc::new(RecordedClock::new());
    let (handler, tls) = fixture::handler(&fx, env.clone());
    let scenarios = scenario::parse_scenarios(&read(scenarios)).expect("scenarios");
    let reference: Transcripts = serde_json::from_str(&read(recording)).expect("recording");
    assert_eq!(scenarios.len(), reference.len());
    let told = |t: &Transcript, descriptors: bool, as_set: bool| -> Vec<(String, Vec<String>)> {
        t.observed
            .iter()
            .map(|o| {
                let mut frames: Vec<String> = o
                    .frames
                    .iter()
                    .map(|f| comparable(f, descriptors))
                    .collect();
                if as_set {
                    frames.sort();
                }
                (o.end.clone(), frames)
            })
            .collect()
    };
    let mut failures = Vec::new();
    let mut compared = 0usize;
    for sc in &scenarios {
        let got = engine::run_in_memory(sc, &fx, handler.clone(), tls.clone(), env.clone()).await;
        let want = reference
            .get(&sc.id)
            .unwrap_or_else(|| panic!("{} is not recorded", sc.id));
        compared += 1;
        let descriptors = !no_descriptor.contains(&sc.id.as_str());
        let as_set = !unordered.is_empty() && sc.id.starts_with(unordered);
        let want = told(want, descriptors, as_set);
        let got = told(&got, descriptors, as_set);
        if known.contains(&sc.id.as_str()) {
            if want == got {
                failures.push(format!("{}: listed as differing, but matches", sc.id));
            }
        } else if want != got {
            let first = want
                .iter()
                .zip(&got)
                .find(|(a, b)| a != b)
                .map(|(a, b)| format!("reference {a:.600?}\n    engine {b:.600?}"));
            failures.push(format!("{}: {}", sc.id, first.unwrap_or_default()));
        }
    }
    assert_eq!(compared, reference.len());
    failures
}

/// Writes by administrators and by users about themselves.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_writes_as_the_samba_domain_controller_did() {
    // Reads an entry the scenarios created: the reference gives it a security descriptor
    // built from its parent's, the engine none.
    const NEW_OBJECT_READS: [&str; 1] = ["wadm/adm-add-user"];
    // `tokenGroups` is not recomputed when a user is added to a group.
    const KNOWN: [&str; 1] = ["wadm/adm-add-into-group2"];
    let failures = replay_in_order(
        "fixes-write-scenarios.yaml",
        "fixes-write-reference.json",
        &NEW_OBJECT_READS,
        &KNOWN,
        "",
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Accounts changed over LDAP and then signed in to: added users and computers, enabled,
/// disabled, expired, reset, renamed and deleted ones, and when a password was set.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_signs_in_written_accounts_as_the_samba_domain_controller_did() {
    let failures = replay_in_order(
        "account-scenarios.yaml",
        "account-reference.json",
        &[],
        &[],
        "",
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Request controls on every operation, and page sizes of zero and below.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_takes_controls_as_the_samba_domain_controller_did() {
    // After a negative page size the reference's next paged search on the connection says
    // one entry remains; the engine sends an empty cookie.
    const KNOWN: [&str; 1] = ["paged/neg-sub"];
    let failures = replay_in_order(
        "control-scenarios.yaml",
        "control-reference.json",
        &[],
        &KNOWN,
        "ctl",
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Writes of security descriptors: who may, what is refused, and what is read back.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_writes_security_descriptors_as_the_samba_domain_controller_did() {
    let failures = replay_in_order(
        "descriptor-scenarios.yaml",
        "descriptor-reference.json",
        &[],
        &[],
        "",
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// What an administrator's writes are refused for (values, names, classes, account and group
/// rules), how numbers and times are kept, and password changes by one who gives the old one.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_refuses_writes_as_the_samba_domain_controller_did() {
    // The reference shows an administrator a `userPassword` written before, and refuses a
    // password used earlier; the engine never returns the one and keeps no history.
    const KNOWN: [&str; 2] = ["adm4/admin-read-userpw", "adm5/history"];
    let failures = replay_in_order(
        "admin-scenarios.yaml",
        "admin-reference.json",
        &[],
        &KNOWN,
        "",
    )
    .await;
    assert!(
        failures.is_empty(),
        "{} differences\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Names: escaping in DNs written back, DN forms read and refused, range options, and what
/// follows a rename or delete through linked attributes.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_reads_names_and_ranges_as_the_samba_domain_controller_did() {
    // The reference lists entries in the order of the GUIDs it drew (`set/`).
    let failures = replay_in_order(
        "names-scenarios.yaml",
        "names-reference.json",
        &[],
        &[],
        "set/",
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
    let mut probes: std::collections::BTreeMap<String, Probe> =
        serde_json::from_str(&read("cldap.json")).expect("probes");
    // Other scopes and operations, several messages in a datagram, odd user names.
    let fixes: std::collections::BTreeMap<String, Probe> =
        serde_json::from_str(&read("cldap-fixes.json")).expect("probes");
    probes.extend(fixes);
    let env = RecordedClock::new();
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

/// The entries the engine reads from its store to add the user `counted` with `extra`
/// attributes.
async fn entries_read_by_an_add(extra: &str) -> usize {
    let fx = Arc::new(fixture::load());
    let env: Arc<dyn rsh_base::Env> = Arc::new(RecordedClock::new());
    let store = Arc::new(counting::CountingStore::new(fx.directory.clone()));
    let (handler, tls) = fixture::handler_over(&fx, env.clone(), store.clone());
    let yaml = format!(
        r#"scenarios:
  - id: "count"
    service: ldaps
    steps:
      - send: {{"id": 1, "op": "bind", "name": "Administrator@northwind-trading.example", "password": "LabAdmin-2026!"}}
      - recv: {{}}
      - send: {{"id": 2, "op": "add", "dn": "CN=counted,CN=Users,DC=northwind-trading,DC=example", "attrs": {{"objectClass": ["user"], "sAMAccountName": ["counted"]{extra}}}}}
      - recv: {{"timeout_ms": 20000}}
"#
    );
    let scenario = scenario::parse_scenarios(&yaml)
        .expect("scenario")
        .remove(0);
    let got = engine::run_in_memory(&scenario, &fx, handler, tls, env).await;
    let last = got
        .observed
        .last()
        .and_then(|o| o.frames.last())
        .expect("an answer");
    // AddResponse ([APPLICATION 9]) of message 2, resultCode success.
    assert!(
        last.contains("02010269") && last.contains("0a0100"),
        "add was refused: {last}"
    );
    store.entries_read()
}

/// Whether a value is already in use is looked up in the store's index: names that must be
/// unique do not make an add read the directory through.
#[tokio::test]
async fn values_in_use_are_looked_up_not_searched_for() {
    let spns: Vec<String> = (0..200).map(|i| format!("\"HOST/counted{i}\"")).collect();
    let names = format!(
        r#", "userPrincipalName": ["counted@northwind-trading.example"], "servicePrincipalName": [{}]"#,
        spns.join(", ")
    );
    let without = entries_read_by_an_add("").await;
    let with = entries_read_by_an_add(&names).await;
    assert!(
        with <= without + 50,
        "{with} entries read with the names, {without} without"
    );
}

mod counting {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::SystemTime;

    use rsh_proto_ldap::schema::Schema;
    use rsh_proto_ldap::store::{ConstructedRule, EntryId, IndexQuery};
    use rsh_proto_ldap::{DirectoryStore, Entry, MemDirectory};

    /// The directory, counting the entries read from it.
    pub struct CountingStore {
        inner: Arc<MemDirectory>,
        read: AtomicUsize,
    }

    impl CountingStore {
        pub fn new(inner: Arc<MemDirectory>) -> Self {
            Self {
                inner,
                read: AtomicUsize::new(0),
            }
        }

        pub fn entries_read(&self) -> usize {
            self.read.load(Ordering::Relaxed)
        }
    }

    impl DirectoryStore for CountingStore {
        fn schema(&self) -> &Schema {
            self.inner.schema()
        }
        fn naming_contexts(&self) -> &[String] {
            self.inner.naming_contexts()
        }
        fn lookup(&self, ndn: &str) -> Option<EntryId> {
            self.inner.lookup(ndn)
        }
        fn entry(&self, id: EntryId) -> Option<&Entry> {
            self.read.fetch_add(1, Ordering::Relaxed);
            self.inner.entry(id)
        }
        fn parent(&self, id: EntryId) -> Option<EntryId> {
            self.inner.parent(id)
        }
        fn children(&self, id: EntryId) -> Vec<EntryId> {
            self.inner.children(id)
        }
        fn subtree(&self, id: EntryId, out: &mut Vec<EntryId>) {
            self.inner.subtree(id, out);
        }
        fn index_lookup(&self, key: &str, query: IndexQuery<'_>) -> Option<Vec<EntryId>> {
            self.inner.index_lookup(key, query)
        }
        fn constructed_rules(&self) -> &[ConstructedRule] {
            self.inner.constructed_rules()
        }
        fn constructed_values(&self, id: EntryId, rule: usize, now: SystemTime) -> Vec<Vec<u8>> {
            self.inner.constructed_values(id, rule, now)
        }
        fn len(&self) -> usize {
            self.inner.len()
        }
    }
}
