//! What survives a crash of the delivery process: the log after a half-written line, the
//! dead-letter journal, and the order of the two. A crash is simulated by leaving the files as
//! a killed process would, or by a log that panics where the process would die.

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{T0, TokioEnv};
use rsh_base::BoxFuture;
use rsh_publish::Severity;
use rsh_publish::delivery::{
    BreakerPolicy, DeadLetter, DeadLetterReason, DeadLetterStore, DeliveryEngine, DeliveryLog,
    DeliveryRecord, DestinationSpec, FileDeadLetterConfig, FileDeadLetters, FileDeliveryLog,
    FileLogConfig, LanePolicy, MemoryDeadLetters, Outcome, RateLimit, RetryPolicy,
};
use rsh_publish::opsec::OpsecPolicy;
use rsh_publish::sink::{
    Batch, DeliveryError, DeliveryItem, ItemKind, Receipt, ResponseClass, Sink,
};
use rsh_publish::timestamp::Timestamp;
use serde_json::json;

fn item(id: &str) -> DeliveryItem {
    DeliveryItem {
        id: id.into(),
        kind: ItemKind::Alert,
        severity: Some(Severity::High),
        body: json!({"alert_id": id}),
    }
}

fn record(batch: &str) -> DeliveryRecord {
    DeliveryRecord {
        at: Timestamp::from_unix_secs(T0),
        destination: "siem".into(),
        batch_id: batch.into(),
        attempt: 1,
        items: vec![format!("item-of-{batch}")],
        class: ResponseClass::Success,
        status: Some(200),
        outcome: Outcome::Delivered,
        detail: "1 request".into(),
    }
}

fn letter(destination: &str, batch: &str, ids: &[&str]) -> DeadLetter {
    DeadLetter {
        destination: destination.into(),
        batch: Batch {
            id: batch.into(),
            destination: destination.into(),
            attempt: 1,
            items: ids.iter().map(|i| item(i)).collect(),
        },
        reason: DeadLetterReason::Permanent,
        error: None,
        at: Timestamp::from_unix_secs(T0),
    }
}

/// What a killed process leaves: the start of a line, without its end.
fn append_raw(path: &Path, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(bytes).unwrap();
}

fn batches(log: &FileDeliveryLog) -> Vec<String> {
    log.read_records(1_000)
        .unwrap()
        .into_iter()
        .map(|r| r.batch_id)
        .collect()
}

fn every_line_is_json(path: &Path) {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.ends_with('\n'), "{text:?}");
    for line in text.lines() {
        serde_json::from_str::<serde_json::Value>(line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    }
}

#[test]
fn a_half_written_log_line_does_not_take_the_next_record_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let open = || FileDeliveryLog::open(FileLogConfig::new(dir.path())).unwrap();
    let path = {
        let log = open();
        log.record(record("bt-1"));
        log.path()
    };
    append_raw(&path, br#"{"at":"2026-01-01T00:00:00Z","destinat"#);

    let log = open();
    log.record(record("bt-2"));
    assert_eq!(batches(&log), ["bt-1", "bt-2"]);
    every_line_is_json(&path);
    drop(log);

    // A record that is complete and only lacks its newline is kept.
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    std::fs::write(&path, &bytes).unwrap();
    let log = open();
    log.record(record("bt-3"));
    assert_eq!(batches(&log), ["bt-1", "bt-2", "bt-3"]);
    every_line_is_json(&path);
    drop(log);

    // A partial line longer than one read of the backwards search.
    append_raw(&path, b"{\"detail\":\"");
    append_raw(&path, &vec![b'x'; 200_000]);
    let log = open();
    log.record(record("bt-4"));
    assert_eq!(batches(&log), ["bt-1", "bt-2", "bt-3", "bt-4"]);
    every_line_is_json(&path);
}

#[test]
fn a_log_holding_only_a_partial_line_is_usable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("delivery.jsonl"), b"{\"at\":").unwrap();
    let log = FileDeliveryLog::open(FileLogConfig::new(dir.path())).unwrap();
    log.record(record("bt-1"));
    assert_eq!(batches(&log), ["bt-1"]);
    every_line_is_json(&log.path());
}

#[test]
fn a_tail_too_long_to_judge_is_terminated_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("delivery.jsonl");
    std::fs::write(&path, vec![b'x'; 5_000]).unwrap();
    let cfg = FileLogConfig {
        max_line_bytes: 1_000,
        ..FileLogConfig::new(dir.path())
    };
    let log = FileDeliveryLog::open(cfg).unwrap();
    log.record(record("bt-1"));
    assert_eq!(batches(&log), ["bt-1"]);
    assert!(std::fs::metadata(&path).unwrap().len() > 5_000);
}

fn journal(dir: &Path) -> FileDeadLetters {
    FileDeadLetters::open(FileDeadLetterConfig::new(dir)).unwrap()
}

fn held(letters: Vec<DeadLetter>) -> Vec<(String, String, Vec<String>)> {
    letters
        .into_iter()
        .map(|l| {
            (
                l.destination,
                l.batch.id,
                l.batch.items.into_iter().map(|i| i.id).collect(),
            )
        })
        .collect()
}

fn entry(destination: &str, batch: &str, ids: &[&str]) -> (String, String, Vec<String>) {
    (
        destination.into(),
        batch.into(),
        ids.iter().map(|i| (*i).to_owned()).collect(),
    )
}

#[test]
fn a_half_written_journal_line_does_not_take_the_next_letter_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = {
        let dead = journal(dir.path());
        dead.put(letter("siem", "bt-1", &["a"]));
        dead.path()
    };
    append_raw(&path, br#"{"op":"put","seq":2,"letter":{"destin"#);
    {
        let dead = journal(dir.path());
        assert_eq!(dead.len(), 1);
        dead.put(letter("siem", "bt-2", &["b"]));
    }
    assert_eq!(
        held(journal(dir.path()).snapshot()),
        [entry("siem", "bt-1", &["a"]), entry("siem", "bt-2", &["b"])]
    );
    every_line_is_json(&path);
}

#[test]
fn compaction_keeps_the_letter_that_triggered_it() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = FileDeadLetterConfig {
        compact_after_bytes: 1,
        ..FileDeadLetterConfig::new(dir.path())
    };
    {
        let dead = FileDeadLetters::open(cfg.clone()).unwrap();
        dead.put(letter("siem", "bt-1", &["a"]));
        assert_eq!(
            held(FileDeadLetters::open(cfg.clone()).unwrap().snapshot()),
            [entry("siem", "bt-1", &["a"])]
        );
    }
    {
        let dead = FileDeadLetters::open(cfg.clone()).unwrap();
        for n in 0..20 {
            dead.put(letter("siem", &format!("bt-n{n}"), &[&format!("n{n}")]));
        }
    }
    assert_eq!(FileDeadLetters::open(cfg).unwrap().len(), 21);
}

/// A long-running process does not let its log grow with every letter it ever held.
#[test]
fn the_log_of_a_running_process_stays_small() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = FileDeadLetterConfig {
        compact_after_bytes: 4_096,
        ..FileDeadLetterConfig::new(dir.path())
    };
    let dead = FileDeadLetters::open(cfg).unwrap();
    for n in 0..500 {
        dead.put(letter("siem", &format!("bt-{n}"), &[&format!("i{n}")]));
        assert_eq!(dead.take(None).len(), 1);
    }
    let bytes: u64 = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().metadata().unwrap().len())
        .sum();
    assert!(bytes < 16_384, "{bytes} bytes for an empty store");
}

fn replay(dead: &dyn DeadLetterStore) {
    dead.put(letter("siem", "bt-1", &["a", "b"]));
    dead.put(letter("siem", "bt-1", &["a", "b"]));
    assert_eq!(dead.len(), 1, "the same letter twice is one letter");
    // Sent again after a restart, under a new batch identifier.
    dead.put(letter("siem", "bt-2", &["a"]));
    // The same item for another destination is another matter.
    dead.put(letter("other", "bt-3", &["a"]));
    assert_eq!(dead.len(), 3);
}

fn after_replay() -> Vec<(String, String, Vec<String>)> {
    vec![
        entry("siem", "bt-1", &["b"]),
        entry("siem", "bt-2", &["a"]),
        entry("other", "bt-3", &["a"]),
    ]
}

#[test]
fn a_replayed_batch_is_held_once() {
    let memory = MemoryDeadLetters::new(100);
    replay(&memory);
    assert_eq!(held(memory.snapshot()), after_replay());

    let dir = tempfile::tempdir().unwrap();
    let durable = journal(dir.path());
    replay(&durable);
    assert_eq!(held(durable.snapshot()), after_replay());
    drop(durable);
    assert_eq!(held(journal(dir.path()).snapshot()), after_replay());

    // Taking everything and storing it again leaves it as it was.
    let durable = journal(dir.path());
    let taken = durable.take(None);
    assert!(durable.is_empty());
    for l in taken.iter().chain(taken.iter()) {
        durable.put(l.clone());
    }
    assert_eq!(held(durable.snapshot()), after_replay());
}

/// A crash after the new letter is journaled and before the older one is rewritten leaves both
/// in the journal. Reading it back keeps the newer one.
#[test]
fn a_crash_between_two_journal_writes_leaves_one_copy() {
    let line = |batch: &str| {
        let dir = tempfile::tempdir().unwrap();
        let dead = journal(dir.path());
        dead.put(letter("siem", batch, &["a"]));
        std::fs::read_to_string(dead.path()).unwrap()
    };
    let older = line("bt-1");
    let newer = line("bt-2").replace("\"seq\":1", "\"seq\":2");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("dead-letters.journal"),
        format!("{older}{newer}"),
    )
    .unwrap();
    assert_eq!(
        held(journal(dir.path()).snapshot()),
        [entry("siem", "bt-2", &["a"])]
    );
}

/// Dies where the process would if it were killed while recording a dead letter.
struct DyingLog;

impl DeliveryLog for DyingLog {
    fn record(&self, record: DeliveryRecord) {
        if matches!(record.outcome, Outcome::DeadLettered { .. }) {
            panic!("simulated crash while recording a dead letter");
        }
    }
}

struct Refusing {
    hang: bool,
}

impl Sink for Refusing {
    fn name(&self) -> &str {
        "siem"
    }
    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(async move {
            if self.hang {
                std::future::pending::<()>().await;
            }
            let _ = batch;
            Err(DeliveryError::Permanent {
                class: ResponseClass::ClientError,
                status: Some(400),
                detail: "destination answered 400".into(),
            })
        })
    }
}

fn policy(queue_capacity: usize) -> LanePolicy {
    LanePolicy {
        queue_capacity,
        batch_max_items: 10,
        batch_linger_ms: 1_000,
        attempt_timeout_ms: 3_600_000,
        retry: RetryPolicy {
            max_attempts: 1,
            initial_delay_ms: 1_000,
            max_delay_ms: 1_000,
            multiplier: 2,
            jitter_percent: 0,
            max_retry_after_ms: 1_000,
        },
        breaker: BreakerPolicy {
            failure_threshold: 100,
            open_for_ms: 5_000,
        },
        rate: RateLimit::default(),
    }
}

fn engine(
    hang: bool,
    queue_capacity: usize,
    log: Arc<dyn DeliveryLog>,
    dead: Arc<dyn DeadLetterStore>,
) -> DeliveryEngine {
    let spec = DestinationSpec {
        sink: Arc::new(Refusing { hang }),
        opsec: OpsecPolicy::none(),
        policy: policy(queue_capacity),
        min_severity: None,
        kinds: None,
    };
    DeliveryEngine::start(vec![spec], TokioEnv::new(), log, dead)
}

fn items_on_disk(dir: &Path) -> Vec<Vec<String>> {
    held(journal(dir).snapshot())
        .into_iter()
        .map(|(_, _, ids)| ids)
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_refused_batch_is_stored_before_it_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(false, 10, Arc::new(DyingLog), Arc::new(journal(dir.path())));
    e.submit(&item("a"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(e);
    assert_eq!(items_on_disk(dir.path()), [["a"]]);
}

#[tokio::test(start_paused = true)]
async fn an_item_that_cannot_be_queued_is_stored_before_it_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(true, 1, Arc::new(DyingLog), Arc::new(journal(dir.path())));
    e.submit(&item("a"));
    let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.submit(&item("b"))));
    assert!(died.is_err());
    drop(e);
    assert_eq!(items_on_disk(dir.path()), [["b"]]);
}

#[tokio::test(start_paused = true)]
async fn work_abandoned_at_shutdown_is_stored_before_it_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(true, 10, Arc::new(DyingLog), Arc::new(journal(dir.path())));
    e.submit(&item("a"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let died = tokio::spawn(e.shutdown(Duration::from_secs(10))).await;
    assert!(died.is_err_and(|j| j.is_panic()));
    assert_eq!(items_on_disk(dir.path()), [["a"]]);
}

#[tokio::test(start_paused = true)]
async fn requeueing_loses_nothing_that_does_not_fit() {
    let dead = Arc::new(MemoryDeadLetters::new(100));
    dead.put(letter("siem", "bt-1", &["a", "b", "c"]));
    dead.put(letter("gone", "bt-2", &["z"]));
    let e = engine(
        true,
        1,
        Arc::new(rsh_publish::delivery::MemoryDeliveryLog::new(10)),
        dead.clone(),
    );
    assert_eq!(e.requeue_dead_letters(Some("gone")), 0);
    assert_eq!(e.requeue_dead_letters(None), 1);
    let mut left = held(dead.snapshot());
    left.sort();
    assert_eq!(
        left,
        [
            entry("gone", "bt-2", &["z"]),
            entry("siem", "bt-1", &["b", "c"])
        ]
    );
    drop(e);
}
