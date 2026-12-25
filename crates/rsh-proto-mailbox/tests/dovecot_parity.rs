//! The captured Dovecot 2.4.1 conversations replayed against the captured persona.
//!
//! Every scenario of `fixtures/captured-dovecot-2.4.1/scenarios.yaml`, of
//! `corpus-scenarios.yaml` (the probes of `lab/corpus/imap` and `lab/corpus/pop3`) and of
//! `variants-scenarios.yaml` (variations recorded after the persona was written) runs, with
//! the runner the capture used, against the engines serving `imap.yaml` / `pop3.yaml` over the
//! seeded store `seed.yaml`; the replies are compared byte for byte with the `transcripts`
//! file of each after the normalisation [`normalise`] documents. The exchanges that differ on purpose are listed in
//! [`KNOWN_DIFFERENCES`], and what the engine cannot do yet in [`GAPS`]; each of them must
//! still differ. Two narrower allowances are
//! listed beside them: [`DIRECTORY_ORDER`] and [`UNSOLICITED_AFTER`].
//!
//! `PARITY_ONLY=<id prefix>` runs a part. `PARITY_SUITE=<scenarios.yaml>:<transcripts.json>`
//! (absolute paths) compares conversations newly recorded from the reference instead, to look
//! for differences nobody has seen yet.

mod common;

#[path = "common/lab.rs"]
mod lab;
#[path = "common/replay.rs"]
mod replay;

use std::collections::BTreeMap;
use std::sync::Arc;

use lab::{LabAccounts, LabEnv, fixture, imap_persona, pop3_persona};
use replay::{Exchange, Scenario, Scenarios, Service, Transcripts};
use rsh_base::{BoxedIo, ConnInfo, Env, TlsUpgrader};
use rsh_proto_mailbox::{
    ImapPersona, MailboxServices, MemoryStore, Pop3Persona, StoreLimits, StoreSeed,
};

/// Exchanges (scenario, exchange number with the greeting as 0) that are known to differ.
const KNOWN_DIFFERENCES: &[(&str, usize, &str)] = &[
    (
        "r2-names",
        17,
        "the reference answers an internal error with its wall-clock time for a name longer \
         than it can handle; the decoy says the mailbox does not exist",
    ),
    ("r3-rename-order", 4, "as r2-names#17, for RENAME"),
    ("r4-long-names", 6, "as r2-names#17, for DELETE"),
    ("r4-long-names", 8, "as r2-names#17, for RENAME"),
    (
        "imap-literal-limits",
        2,
        "the reference takes an APPEND literal of any size; the decoy refuses above append_max",
    ),
    (
        "imap-literal-limits",
        3,
        "follows from #2: the reference is still reading the literal",
    ),
    ("imap-literal-limits", 4, "follows from #2"),
    ("imap-literal-limits", 5, "follows from #2"),
    (
        "imap-enable-selected",
        6,
        "the reference repeats HIGHESTMODSEQ on the first command after ENABLE in a selected \
         mailbox; the engine does not",
    ),
    (
        "corpus-imap-starttls-argument",
        2,
        "the TLS alert for clear text after STARTTLS is the TLS stack's: rustls in this test, \
         OpenSSL on the reference",
    ),
    (
        "variant-append-errors",
        15,
        "after an unreadable literal size in APPEND the reference reads the rest of the line \
         as a new command",
    ),
    (
        "variant-append-errors",
        16,
        "the reference reads a literal announced inside the flag list without a continuation",
    ),
    ("variant-append-errors", 17, "follows from #16"),
    (
        "variant-append-errors2",
        7,
        "an APPEND before the first SELECT changes which message is recent and the order of \
         the keywords on the reference",
    ),
];

/// LIST replies whose untagged lines are compared as a set: the reference lists mailboxes made
/// during a session in the order its file system returns the directory.
const DIRECTORY_ORDER: &[(&str, usize)] = &[
    ("imap-mailbox-management", 10),
    ("imap-mailbox-management", 22),
    ("variant-create-names", 25),
];

/// Replies after whose tagged line the reference sent further untagged lines on its own (the
/// pending NOTIFY statuses); only what comes before them is compared.
const UNSOLICITED_AFTER: &[(&str, usize)] = &[("imap-notify", 6)];

/// Longest difference accepted between the captured and the replayed time to a reply that the
/// server delayed on purpose.
const DELAY_TOLERANCE_MS: u64 = 1_600;

async fn replay_one(
    sc: &Scenario,
    imap: &Arc<ImapPersona>,
    pop3: &Arc<Pop3Persona>,
    seed: &StoreSeed,
    tls: &Arc<dyn TlsUpgrader>,
    captured_at: u64,
) -> Vec<Exchange> {
    let store = Arc::new(MemoryStore::new(seed, StoreLimits::default()).expect("store builds"));
    let services = Arc::new(
        MailboxServices::new(store)
            .with_auth_policy(Arc::new(LabAccounts))
            .with_tls(Arc::clone(tls)),
    );
    let env: Arc<dyn Env> = LabEnv::at(captured_at);
    let mut tasks = Vec::new();
    let connect = async |service: Service| {
        let (client, server) = tokio::io::duplex(1 << 20);
        let mut conn = ConnInfo::for_test();
        conn.peer = "10.231.21.2:40000".parse().expect("address");
        let (imap, pop3, tls) = (Arc::clone(imap), Arc::clone(pop3), Arc::clone(tls));
        let (services, env) = (Arc::clone(&services), Arc::clone(&env));
        tasks.push(tokio::spawn(async move {
            let mut io: BoxedIo = Box::new(server);
            if service.implicit_tls() {
                let (upgraded, summary) = tls.upgrade(io, &conn).await.expect("server handshake");
                io = upgraded;
                conn.tls = Some(summary);
            }
            match service {
                Service::Imap | Service::Imaps => {
                    rsh_proto_mailbox::imap::serve_connection(io, conn, imap, services, env)
                        .await
                        .expect("persona accepted");
                }
                Service::Pop3 | Service::Pop3s => {
                    rsh_proto_mailbox::pop3::serve_connection(io, conn, pop3, services, env)
                        .await
                        .expect("persona accepted");
                }
            }
        }));
        Ok(Box::new(client) as Box<dyn replay::Stream>)
    };
    let transcript = replay::run_scenario(sc, connect)
        .await
        .expect("conversation");
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    transcript.exchanges
}

/// Removes what cannot be the same in two runs:
/// the `(0.002 + 0.000 + 0.001 secs)` times of Dovecot's tagged replies, the time of day in
/// dates of the capture day, and the UIDVALIDITY values of mailboxes created during a
/// conversation (the server takes them from the clock).
fn normalise(recv: &str) -> String {
    let mut out = String::with_capacity(recv.len());
    let mut rest = recv;
    while !rest.is_empty() {
        if let Some(after) = timing_suffix(rest) {
            out.push_str("(T secs)");
            rest = after;
        } else if let Some((day, after)) = capture_day_time(rest) {
            out.push_str(day);
            out.push('T');
            rest = after;
        } else if let Some(after) = fresh_uid_validity(rest) {
            out.push_str("<new>");
            rest = after;
        } else {
            let mut chars = rest.chars();
            if let Some(c) = chars.next() {
                out.push(c);
            }
            rest = chars.as_str();
        }
    }
    out
}

fn seconds(s: &str) -> Option<&str> {
    let whole = s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let s = s.get(whole..).filter(|_| whole > 0)?.strip_prefix('.')?;
    let ms = s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    s.get(ms..).filter(|_| ms == 3)
}

fn timing_suffix(s: &str) -> Option<&str> {
    let mut s = seconds(s.strip_prefix('(')?)?;
    s = seconds(s.strip_prefix(" + ")?)?;
    if let Some(more) = s.strip_prefix(" + ") {
        s = seconds(more)?;
    }
    s.strip_prefix(" secs)")
}

/// A time of day on one of the two capture days: the day as written, and what follows.
fn capture_day_time(s: &str) -> Option<(&str, &str)> {
    let day = ["23-Dec-2026 ", "24-Dec-2026 "]
        .into_iter()
        .find(|d| s.starts_with(d))?;
    let t = s.strip_prefix(day)?;
    let clock = t.get(..8)?;
    let ok = clock.bytes().enumerate().all(|(i, b)| {
        if i == 2 || i == 5 {
            b == b':'
        } else {
            b.is_ascii_digit()
        }
    });
    t.get(8..).filter(|_| ok).map(|after| (day, after))
}

/// UIDVALIDITY of a mailbox created on the capture day (seeded ones are far below).
fn fresh_uid_validity(s: &str) -> Option<&str> {
    let digits = s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let value: u64 = s.get(..digits)?.parse().ok()?;
    s.get(digits..)
        .filter(|_| (1_790_000_000..1_900_000_000).contains(&value))
}

/// The untagged lines sorted, the rest as it is.
fn sorted_lines(recv: &str) -> String {
    let mut lines: Vec<&str> = recv.split_inclusive("\r\n").collect();
    let untagged = lines.iter().take_while(|l| l.starts_with("* ")).count();
    if let Some(head) = lines.get_mut(..untagged) {
        head.sort_unstable();
    }
    lines.concat()
}

/// The reply up to and with its tagged line.
fn up_to_tagged(recv: &str) -> &str {
    let mut end = 0;
    for line in recv.split_inclusive("\r\n") {
        end += line.len();
        if !line.starts_with("* ") && !line.starts_with('+') {
            break;
        }
    }
    recv.get(..end).unwrap_or(recv)
}

/// Why two exchanges differ, if they do.
fn difference(id: &str, n: usize, want: &Exchange, got: &Exchange) -> Option<String> {
    let listed = |l: &[(&str, usize)]| l.contains(&(id, n));
    let (mut a, mut b) = (normalise(&want.recv), normalise(&got.recv));
    if listed(DIRECTORY_ORDER) {
        (a, b) = (sorted_lines(&a), sorted_lines(&b));
    }
    if listed(UNSOLICITED_AFTER) {
        let head = up_to_tagged(&a);
        assert!(
            head.len() < a.len(),
            "{id}#{n}: nothing follows the tagged line"
        );
        a = head.to_owned();
    }
    if a != b {
        return Some(format!(
            "reply\n      captured: {a:?}\n      replayed: {b:?}"
        ));
    }
    if want.eof != got.eof {
        return Some(format!(
            "closed: captured {}, replayed {}",
            want.eof, got.eof
        ));
    }
    // Only delays the server imposes are compared; IDLE keepalives fall where the shift of the
    // client's address puts them.
    if want.recv.starts_with("* OK Still here") {
        return None;
    }
    let late = if want.ms >= 800 {
        want.ms.abs_diff(got.ms) > DELAY_TOLERANCE_MS.max(want.ms / 50)
    } else {
        got.ms >= 800
    };
    late.then(|| format!("time: captured {} ms, replayed {} ms", want.ms, got.ms))
}

/// Where the engine does not do what the reference does: by conversation, the exchanges and
/// what is missing. These are gaps, not choices; each of the exchanges must still differ, so
/// that closing one is noticed.
const GAPS: &[(&str, &[usize], &str)] = &[
    (
        "r2-fetch-repeated",
        &[14],
        "CONDSTORE first enabled on a selected mailbox, as variant-fetch-more",
    ),
    (
        "r2-exp-cached",
        &[9],
        "the reference still serves what its cache holds of an expunged message; the decoy \
         has nothing of it left",
    ),
    (
        "r2-self-rename-list",
        &[4],
        "the reference lists a renamed mailbox in its own place; the decoy lists it last",
    ),
    (
        "variant-list-extended",
        &[10, 12, 13, 14, 22],
        "mailboxes the reference has opened carry \\UnMarked; the engine keeps no such state",
    ),
    ("variant-unmarked", &[4, 7, 10], "\\UnMarked, as above"),
    (
        "variant-fetch-more",
        &[11, 14, 15],
        "CONDSTORE first enabled on a selected mailbox: the reference gives every message the \
         highest mod-sequence",
    ),
    (
        "variant-modseq",
        &[3, 4, 6],
        "mod-sequences, as for variant-fetch-more",
    ),
    (
        "variant-replace-sync",
        &[8],
        "REPLACE in a mailbox opened read-only",
    ),
    (
        "variant-esearch",
        &[3, 4, 5, 6, 7, 9, 11],
        "SEARCH RETURN (CONTEXT|UPDATE|PARTIAL|RELEVANCY), CANCELUPDATE and INTHREAD are not \
         implemented",
    ),
    (
        "variant-catenate",
        &[3, 5, 6, 7, 8, 9],
        "APPEND CATENATE (RFC 4469) is not implemented",
    ),
    (
        "variant-notify",
        &[4],
        "after a refused NOTIFY SET the reference reports the mailboxes again",
    ),
    (
        "fix-condstore-by-fetch",
        &[3],
        "CONDSTORE first enabled on a selected mailbox, as for variant-fetch-more",
    ),
    (
        "fix-idle-condstore",
        &[7],
        "once any session has enabled CONDSTORE, SELECT of the reference reports \\
         HIGHESTMODSEQ to sessions which have not; the store keeps no such state",
    ),
    (
        "fix-idle-qresync",
        &[7],
        "HIGHESTMODSEQ, as for fix-idle-condstore",
    ),
    (
        "fix-unsolicited-commands",
        &[9, 20],
        "the reference searches what the session has been told (flags before the next \\
         update, messages whose EXPUNGE is pending); the engine searches the mailbox as it is",
    ),
    ("fix-unsolicited-commands", &[24], "\\UnMarked, as above"),
    (
        "fix-create-implied-parents",
        &[4, 15],
        "LIST order of mailboxes made during the session: the reference follows the order \\
         of its directory, which the store does not reproduce",
    ),
    ("fix-create-nested-ops", &[18, 20], "LIST order, as above"),
    ("fix-list-inbox-case", &[14], "LIST order, as above"),
    (
        "r4-preview-charsets-4",
        &[13],
        "PREVIEW does not convert UTF-7",
    ),
    (
        "r4-preview-unreadable-4",
        &[9, 10],
        "PREVIEW keeps the blanks at the end of a quoted-printable line, which the reference \
         drops before it converts the text",
    ),
    (
        "r4-preview-unreadable-5",
        &[12],
        "in EUC-KR the reference passes the byte 0x81 on as a control character",
    ),
    (
        "r4-notify-flags",
        &[6],
        "after NOTIFY SET STATUS the reference reports every mailbox once more before the \
         first change it tells",
    ),
    ("r4-notify-status-min", &[6], "as r4-notify-flags#6"),
    ("r4-notify-then-commands", &[3], "as r4-notify-flags#6"),
    ("r4-notify-told-status", &[3], "as r4-notify-flags#6"),
    (
        "r4-notify-flag-change-condstore",
        &[10],
        "APPEND into a mailbox nobody has selected raises the reference's HIGHESTMODSEQ by two",
    ),
    (
        "r4-notify-new-condstore",
        &[7],
        "as r4-notify-flag-change-condstore#10",
    ),
    (
        "r4-notify-flag-change-condstore",
        &[11],
        "the reference tells of the APPEND a second time at the next command",
    ),
    (
        "r4-notify-then-commands",
        &[5],
        "with NOTIFY set and no SELECTED item the reference sends no FETCH line for STORE",
    ),
    (
        "r4-gone-fetch-condstore",
        &[6],
        "HIGHESTMODSEQ, as for fix-idle-condstore",
    ),
    (
        "r4-append-dates",
        &[16],
        "SAVEDATE of an appended message is its INTERNALDATE in the store, the time of the \
         APPEND on the reference",
    ),
];

/// The conversations, what the reference answered, when it was asked (the clock the replay
/// runs on) and, where the persona's does not fit, the SAVEDATE of the messages the
/// reference was seeded with.
const SUITES: &[(&str, &str, u64, Option<&str>)] = &[
    (
        "scenarios.yaml",
        "transcripts.json",
        lab::CAPTURE_TIME,
        None,
    ),
    (
        "corpus-scenarios.yaml",
        "corpus-transcripts.json",
        lab::CAPTURE_TIME,
        None,
    ),
    (
        "variants-scenarios.yaml",
        "variants-transcripts.json",
        lab::CAPTURE_TIME,
        None,
    ),
    (
        "fixes-scenarios.yaml",
        "fixes-transcripts.json",
        lab::SECOND_CAPTURE_TIME,
        None,
    ),
    (
        "round2-scenarios.yaml",
        "round2-transcripts.json",
        lab::THIRD_CAPTURE_TIME,
        Some("24-Dec-2026 11:28:00 +0000"),
    ),
    (
        "round3-scenarios.yaml",
        "round3-transcripts.json",
        lab::THIRD_CAPTURE_TIME,
        Some("24-Dec-2026 11:28:00 +0000"),
    ),
    (
        "round4-scenarios.yaml",
        "round4-transcripts.json",
        lab::FOURTH_CAPTURE_TIME,
        None,
    ),
];

#[tokio::test(start_paused = true)]
async fn captured_conversations_replay() {
    let mut scenarios = Vec::new();
    let mut captured = Transcripts::default();
    let extra = std::env::var("PARITY_SUITE").ok();
    let suites: Vec<(&str, &str, u64, Option<&str>)> = match &extra {
        Some(pair) => {
            let (asked, answered) = pair.split_once(':').expect("PARITY_SUITE is two paths");
            vec![(asked, answered, lab::SECOND_CAPTURE_TIME, None)]
        }
        None => SUITES.to_vec(),
    };
    let imap = imap_persona();
    for (asked, answered, captured_at, saved) in &suites {
        let mut seeded = (*imap).clone();
        if let Some(saved) = saved {
            seeded.fetch.seeded_save_date = Some((*saved).to_owned());
        }
        let seeded = Arc::new(seeded);
        // An absolute path replaces the fixture directory.
        let s: Scenarios = serde_yaml_ng::from_str(&fixture(asked)).expect("scenarios parse");
        let t: Transcripts = serde_json::from_str(&fixture(answered)).expect("transcripts parse");
        assert_eq!(
            s.scenarios.len(),
            t.transcripts.len(),
            "{asked} and {answered}"
        );
        scenarios.extend(
            s.scenarios
                .into_iter()
                .map(|sc| (sc, *captured_at, Arc::clone(&seeded))),
        );
        captured.transcripts.extend(t.transcripts);
    }
    let seed = lab::seed();
    let pop3 = pop3_persona();
    let tls: Arc<dyn TlsUpgrader> = Arc::new(common::RustlsTls::new());
    let only = std::env::var("PARITY_ONLY").ok();

    let mut known: BTreeMap<(&str, usize), &str> = KNOWN_DIFFERENCES
        .iter()
        .map(|&(id, n, why)| ((id, n), why))
        .collect();
    let mut gaps = 0usize;
    for &(id, exchanges, why) in GAPS {
        gaps += exchanges.len();
        known.extend(exchanges.iter().map(|&n| ((id, n), why)));
    }
    let mut failures = Vec::new();
    let mut compared = 0usize;
    for (sc, captured_at, imap) in &scenarios {
        if only.as_deref().is_some_and(|o| !sc.id.starts_with(o)) {
            continue;
        }
        let want = captured
            .get(&sc.id)
            .unwrap_or_else(|| panic!("{}: no captured transcript", sc.id));
        let got = replay_one(sc, imap, &pop3, &seed, &tls, *captured_at).await;
        assert_eq!(got.len(), want.exchanges.len(), "{}: exchange count", sc.id);
        for (n, (w, g)) in want.exchanges.iter().zip(&got).enumerate() {
            compared += 1;
            let expected = known.remove(&(sc.id.as_str(), n));
            match (difference(&sc.id, n, w, g), expected) {
                (Some(d), None) => failures.push(format!(
                    "{}#{n} after {:?}: {d}",
                    sc.id,
                    w.sent.as_deref().unwrap_or("<connect>")
                )),
                (None, Some(why)) => failures.push(format!(
                    "{}#{n}: listed as a known difference ({why}) but equal",
                    sc.id
                )),
                _ => {}
            }
        }
    }
    if only.is_none() && extra.is_none() {
        assert!(
            known.is_empty(),
            "known differences that name no exchange: {known:?}"
        );
        assert!(compared > 4000, "only {compared} exchanges compared");
    }
    println!(
        "{compared} exchanges compared, {} listed differences and {gaps} listed gaps",
        KNOWN_DIFFERENCES.len()
    );
    assert!(
        failures.is_empty(),
        "{} of {compared} exchanges differ:\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}
