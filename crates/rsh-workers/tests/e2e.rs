//! End to end over rsh-core's sample events.

mod support;

use rsh_workers::harness::Harness;
use rsh_workers::records::DerivedRecord;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_dataset_end_to_end() {
    let samples = support::samples();
    let mut h = Harness::builder().start().await.unwrap();
    for ev in &samples {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let stored = h.stored_events();
    let derived = h.derived();
    let published = h.published();
    let log = h.finish().await.unwrap();
    eprintln!(
        "stored={} derived={} published={} settled={}",
        stored.len(),
        derived.len(),
        published.len(),
        log.len()
    );
    for (n, s) in log.all() {
        if !matches!(s, rsh_workers::source::Settlement::Ack) {
            eprintln!("message {n}: {s:?}");
        }
    }
    assert_eq!(stored.len(), samples.len(), "one stored event per sample");
    let v = support::schema();
    for (k, ev) in &stored {
        let errs = support::schema_errors(&v, ev);
        assert!(errs.is_empty(), "{k}: {errs:?}");
        assert!(
            ev.rshoney.extra.contains_key("pipeline"),
            "{k}: no pipeline block"
        );
        assert!(!ev.has_clear_secret(), "{k}: clear secret");
    }
    let sessions = derived
        .iter()
        .filter(|(_, d)| matches!(d, DerivedRecord::Session(_)))
        .count();
    assert!(sessions >= samples.len(), "sessions: {sessions}");
    let all = serde_json::to_vec(&(stored, derived, published)).unwrap();
    assert!(!support::contains(
        &all,
        support::SAMPLE_PASSWORD.as_bytes()
    ));
}
