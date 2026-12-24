//! Conversations recorded against OpenLDAP 2.6.10 (lab `openldap-2.6.10`) beyond the main set
//! of `tests/openldap_parity.rs`, replayed against the engine with the captured persona: the
//! client must see the same bytes.
//!
//! * `malformed-*`: searches, compares and assertion controls that do not read, or read in an
//!   unexpected way.
//! * `approx-*`: `~=` searches.
//! * `visibility-*`: what one session wrote, as others meet it.
//! * `dnoption-*`: attribute options in DNs, and authorization DNs.
//! * `option-*`: an entry holding attributes with options.
//! * `optionwrite-*`: the forms options take on write.
//! * `checks-*`: the `@class` selectors, the DN matching rules, `structuralObjectClass` and
//!   the other made-up attributes in filters, telephone number syntax, and which refusal a
//!   faulty write gets first.
//!
//! Each recording is taken again with `cargo run --example lab_scenarios -- run` and the
//! scenario file beside it.

#![allow(dead_code)]

#[path = "parity/engine.rs"]
mod engine;
#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tlsclient.rs"]
mod tlsclient;

use std::sync::Arc;

use rsh_proto_ldap::MemDirectory;

use scenario::Transcripts;

/// Replays `<set>-scenarios.yaml` and compares every transcript with `<set>-reference.json`.
/// `side_by_side` scenarios only read, so they may run at once; the others are run in order,
/// each on the directory as the ones before left it.
async fn replay(set: &str, count: usize, side_by_side: bool) {
    let dir = engine::fixture_dir();
    replay_with(engine::load(&dir), set, count, side_by_side).await;
}

/// [`replay`] against the fixtures `fx`.
async fn replay_with(fx: engine::Fixture, set: &str, count: usize, side_by_side: bool) {
    let dir = engine::fixture_dir();
    let fx = Arc::new(fx);
    let read = |name: String| std::fs::read_to_string(dir.join(&name)).expect("fixture");
    let scenarios =
        scenario::parse_scenarios(&read(format!("{set}-scenarios.yaml"))).expect("scenarios");
    let reference: Transcripts =
        serde_json::from_str(&read(format!("{set}-reference.json"))).expect("recording");
    let tls = Arc::new(engine::RustlsUpgrader::self_signed());
    let handler = engine::handler(&fx, tls.clone());
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    // Every recorded scenario is replayed and compared, none set aside.
    assert_eq!(scenarios.len(), count);
    assert_eq!(reference.len(), count);
    // Most of the time is spent waiting for a connection to fall quiet.
    let permits = Arc::new(tokio::sync::Semaphore::new(if side_by_side {
        32
    } else {
        1
    }));
    let mut running = tokio::task::JoinSet::new();
    for sc in scenarios {
        let (fx, handler, tls, env) = (fx.clone(), handler.clone(), tls.clone(), env.clone());
        let permit = permits.clone().acquire_owned().await.expect("open");
        running.spawn(async move {
            let got = engine::run_in_memory(&sc, &fx, handler, tls, env).await;
            drop(permit);
            (sc.id, got)
        });
    }
    let mut differences = Vec::new();
    let mut compared = 0;
    while let Some(done) = running.join_next().await {
        let (id, got) = done.expect("a scenario panicked");
        let want = reference
            .get(&id)
            .unwrap_or_else(|| panic!("{id} is not recorded"));
        differences.extend(scenario::compare(&id, want, &got));
        compared += 1;
    }
    assert_eq!(compared, count);
    let shown: Vec<String> = differences
        .iter()
        .take(20)
        .map(|d| format!("{}: {}", d.scenario, d.detail))
        .collect();
    assert!(
        differences.is_empty(),
        "{} differences\n{}",
        differences.len(),
        shown.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_malformed_requests_as_slapd_did() {
    replay("malformed", 778, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_matches_by_sound_as_slapd_did() {
    replay("approx", 144, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_shows_an_actors_writes_to_its_other_sessions() {
    replay("visibility", 21, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_filters_and_refuses_writes_in_the_order_slapd_did() {
    replay("checks", 159, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_reads_attribute_options_in_dns_as_slapd_did() {
    replay("dnoption", 39, false).await;
}

/// The entry the `option-*` reads were recorded on, as a directory descriptor holds it: with
/// the names as the server writes them (options lower-cased and in order).
const OPTION_ENTRY: &str = r#"  - dn: "uid=opt,ou=people,dc=northwind-trading,dc=example"
    attributes:
      objectClass: ["inetOrgPerson"]
      uid: ["opt"]
      cn: ["Opt Ion"]
      sn: ["Ion"]
      description: ["plain words"]
      "description;lang-fr": ["bonjour", "salut"]
      "description;lang-de": ["hallo"]
      "title;lang-fr": ["chef"]
      "givenName;lang-ca;lang-fr": ["Luc"]
"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_descriptors_attributes_with_options_read_as_on_slapd() {
    let dir = engine::fixture_dir();
    let mut fx = engine::load(&dir);
    let text = std::fs::read_to_string(dir.join("directory.yaml")).expect("directory");
    // `entries` is the last section of the descriptor.
    let with_entry = format!("{}\n{OPTION_ENTRY}", text.trim_end());
    fx.directory = Arc::new(MemDirectory::from_yaml(&with_entry).expect("directory"));
    replay_with(fx, "option", 39, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn written_options_take_the_forms_slapd_gives_them() {
    replay("optionwrite", 3, false).await;
}

/// Where the engine stops earlier than slapd: nesting. slapd reads 1000 nested operators
/// (recorded: `tg-depth-999` and `-1000` answer results); the engine's limit is the
/// persona's, at most 256, and beyond it the answer is slapd's for too deep a filter.
#[tokio::test(flavor = "multi_thread")]
async fn nesting_beyond_the_engine_limit_is_answered_as_too_deep() {
    let dir = engine::fixture_dir();
    let fx = engine::load(&dir);
    let tls = Arc::new(engine::RustlsUpgrader::self_signed());
    let handler = engine::handler(&fx, tls.clone());
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    for (depth, deep) in [(256, false), (257, true), (5000, true)] {
        let mut filter = vec![0x87, 0x03, b'u', b'i', b'd'];
        for _ in 0..depth {
            filter = tlv(0xa2, &filter);
        }
        let mut body = tlv(0x04, b"dc=northwind-trading,dc=example");
        body.extend_from_slice(&[0x0a, 1, 2, 0x0a, 1, 0, 2, 1, 0, 2, 1, 0, 1, 1, 0]);
        body.extend_from_slice(&filter);
        body.extend_from_slice(&tlv(0x30, &tlv(0x04, b"1.1")));
        let mut message = tlv(0x02, &[1]);
        message.extend_from_slice(&tlv(0x63, &body));
        let wire = tlv(0x30, &message);
        let hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        let text = format!(
            "scenarios:\n  - id: deep\n    steps:\n      - send_hex: \"{hex}\"\n      - recv: {{until: idle, idle_ms: 300}}\n"
        );
        let sc = scenario::parse_scenarios(&text).expect("scenario");
        let got = engine::run_in_memory(
            sc.first().expect("one"),
            &fx,
            handler.clone(),
            tls.clone(),
            env.clone(),
        )
        .await;
        let observed = got.observed.first().expect("a read");
        let all: String = observed.frames.concat();
        let too_deep: String = b"filter nested too deeply"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(all.contains(&too_deep), deep, "depth {depth}: {observed:?}");
        assert_eq!(observed.end == "eof", deep, "depth {depth}");
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}
