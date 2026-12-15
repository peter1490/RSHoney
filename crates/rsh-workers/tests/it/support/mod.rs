//! Shared test support: rsh-core's own sample events (read-only include) and helpers.
#![allow(dead_code)]

#[path = "../../../../rsh-core/tests/common/mod.rs"]
pub mod core_common;
pub mod docker;

use rsh_core::Event;

/// The clear password inside rsh-core's credential sample.
pub const SAMPLE_PASSWORD: &str = "Northwind2023!";

/// rsh-core's sample events, one per dataset.
pub fn samples() -> Vec<Event> {
    core_common::sample_events()
}

/// The JSON schema validator of rsh-core events.
pub fn schema() -> jsonschema::Validator {
    jsonschema::validator_for(&rsh_core::schema::event_schema()).expect("schema compiles")
}

/// Errors of `ev` against the schema.
pub fn schema_errors(v: &jsonschema::Validator, ev: &Event) -> Vec<String> {
    let value = serde_json::to_value(ev).expect("event serialises");
    v.iter_errors(&value)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect()
}

/// Whether `needle` occurs in `hay`.
pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

use std::net::IpAddr;
use std::sync::Arc;

use rsh_base::TestEnv;
use rsh_core::event::SessionBlock;
use rsh_core::ids::{DecoyId, SessionId};
use rsh_core::{Dataset, Timestamp};
use rsh_workers::harness::TEST_START_UNIX_SECS;

/// A deterministic test environment at the harness start time.
pub fn test_env(seed: u64) -> Arc<TestEnv> {
    Arc::new(TestEnv::new(TEST_START_UNIX_SECS, seed))
}

/// A fresh session identifier.
pub fn session_id(env: &TestEnv) -> String {
    SessionId::generate(env).to_string()
}

/// A fresh decoy identifier.
pub fn decoy_id(env: &TestEnv) -> String {
    DecoyId::generate(env).to_string()
}

/// rsh-core's sample of `ds`.
pub fn sample(ds: Dataset) -> Event {
    samples()
        .into_iter()
        .find(|e| e.dataset() == ds)
        .expect("a sample per dataset")
}

/// `secs` after the harness start time.
pub fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(i64::try_from(TEST_START_UNIX_SECS).unwrap() + secs).unwrap()
}

/// `ev` re-addressed: session, source, decoy, time and a unique event id.
pub fn readdress(mut ev: Event, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    ev.rshoney.session = Some(SessionBlock {
        id: Some(sid.to_owned()),
        ..Default::default()
    });
    let src = ev.source.get_or_insert_with(Default::default);
    src.ip = Some(ip.parse::<IpAddr>().unwrap());
    ev.decoy_mut().id = Some(decoy.to_owned());
    ev.timestamp = at(secs);
    ev.event.id = Some(format!("{n:032x}"));
    ev
}

// ---------------------------------------------------------------------------------------------
// Log capture: one process-wide subscriber for the whole test binary
// ---------------------------------------------------------------------------------------------

/// A writer into a shared buffer (at most 64 MiB kept).
#[derive(Clone, Default)]
pub struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);

impl LogBuf {
    /// Everything captured so far.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut g) = self.0.lock()
            && g.len() < 64 * 1024 * 1024
        {
            g.extend_from_slice(b);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every log line of this test binary from now on, debug and above (a process-wide subscriber
/// installed once: a thread-local one misses events while other tests run in parallel).
pub fn logs() -> LogBuf {
    static LOGS: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let buf = LogBuf::default();
        let w = buf.clone();
        // `RSH_WORKERS_TEST_LOG=trace` widens the capture to every level.
        // The binary's filter (its caps included), at the chosen level.
        let level = match std::env::var("RSH_WORKERS_TEST_LOG").as_deref() {
            Ok("trace") => "trace",
            _ => "debug",
        };
        let sub = tracing_subscriber::fmt()
            .with_env_filter(rsh_workers::cli::log_filter(level))
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(sub);
        buf
    })
    .clone()
}
