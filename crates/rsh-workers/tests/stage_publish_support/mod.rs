//! Support for `tests/stage_publish.rs`: a local webhook receiver on an ephemeral port, a
//! test-only stage that puts scripted `Indicator` and `Alert` records on chosen events (the
//! stages that produce them in production are not built with this test's features), and
//! configuration builders.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use parking_lot::Mutex;
use rsh_workers::item::WorkItem;
use rsh_workers::partition::Partition;
use rsh_workers::records::{AlertRecord, DerivedRecord, IndicatorRecord};
use rsh_workers::registry::Registry;
use rsh_workers::stage::{
    FailurePolicy, Stage, StageContext, StageError, StageRegistration, StageSpec,
};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Receiver
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    up: AtomicBool,
    attempts: AtomicUsize,
    bodies: Mutex<Vec<Value>>,
}

/// A webhook endpoint on `127.0.0.1:0` that answers 200 when up and 503 when down.
pub struct Receiver {
    addr: SocketAddr,
    inner: Arc<Inner>,
    task: tokio::task::JoinHandle<()>,
}

async fn handle(State(inner): State<Arc<Inner>>, body: Bytes) -> StatusCode {
    inner.attempts.fetch_add(1, Ordering::SeqCst);
    if !inner.up.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(v) => {
            inner.bodies.lock().push(v);
            StatusCode::OK
        }
        Err(_) => StatusCode::BAD_REQUEST,
    }
}

impl Receiver {
    /// Starts a receiver that is up.
    pub async fn start() -> Self {
        let inner = Arc::new(Inner::default());
        inner.up.store(true, Ordering::SeqCst);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/hook", axum::routing::post(handle))
            .with_state(inner.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, inner, task }
    }

    /// The webhook URL.
    pub fn url(&self) -> String {
        format!("http://{}/hook", self.addr)
    }

    /// Answers 200 (`true`) or 503 (`false`).
    pub fn set_up(&self, up: bool) {
        self.inner.up.store(up, Ordering::SeqCst);
    }

    /// Requests received, accepted or not.
    pub fn attempts(&self) -> usize {
        self.inner.attempts.load(Ordering::SeqCst)
    }

    /// Items of every accepted request, in order.
    pub fn items(&self) -> Vec<Value> {
        self.inner
            .bodies
            .lock()
            .iter()
            .flat_map(|b| b["items"].as_array().cloned().unwrap_or_default())
            .collect()
    }

    /// Publication id of every accepted item (`publication_id` or `alert_id`), in order,
    /// duplicates included.
    pub fn ids(&self) -> Vec<String> {
        self.items()
            .iter()
            .filter_map(|i| {
                i.get("publication_id")
                    .or_else(|| i.get("alert_id"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .collect()
    }

    /// Raw text of every accepted request.
    pub fn text(&self) -> String {
        self.inner
            .bodies
            .lock()
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------------------------
// Injection stage
// ---------------------------------------------------------------------------------------------

/// Records to add, by event id.
pub type Script = Arc<Mutex<BTreeMap<String, Vec<DerivedRecord>>>>;

/// A new, empty script.
pub fn script() -> Script {
    Arc::new(Mutex::new(BTreeMap::new()))
}

const INJECT: StageSpec = StageSpec {
    name: "test-inject",
    description: "test only: adds scripted records to chosen events",
    needs: &[],
    produces: &[],
    after: &["malware"],
    before: &["publish"],
    partition: Partition::Any,
    budget: Duration::from_secs(1),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

struct Inject(Script);

#[async_trait]
impl Stage for Inject {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        let Some(id) = item.event.as_ref().and_then(|e| e.event.id.clone()) else {
            return Ok(());
        };
        let records = self.0.lock().get(&id).cloned().unwrap_or_default();
        for r in records {
            item.derive("test-inject", r, false);
        }
        Ok(())
    }
}

/// The built-in stages plus the injection stage.
pub fn registry(script: Script) -> Registry {
    Registry::builtin().with(StageRegistration::simple(INJECT, move || {
        Inject(script.clone())
    }))
}

/// Event id `readdress` gives to event number `n`.
pub fn event_id(n: u64) -> String {
    format!("{n:032x}")
}

/// An indicator record.
pub fn indicator(t: &str, v: &str, confidence: f64, sessions: &[&str]) -> DerivedRecord {
    DerivedRecord::Indicator(IndicatorRecord {
        indicator_type: t.to_owned(),
        value: v.to_owned(),
        confidence,
        expires_at: None,
        sessions: sessions.iter().map(|s| (*s).to_owned()).collect(),
    })
}

/// An alert record.
pub fn alert(
    rule: &str,
    severity: rsh_core::Severity,
    title: &str,
    dedup: &str,
    sessions: &[&str],
    reasons: &[&str],
) -> DerivedRecord {
    DerivedRecord::Alert(AlertRecord {
        rule: rule.to_owned(),
        severity,
        title: title.to_owned(),
        dedup_key: dedup.to_owned(),
        sessions: sessions.iter().map(|s| (*s).to_owned()).collect(),
        actors: Vec::new(),
        reasons: reasons.iter().map(|s| (*s).to_owned()).collect(),
    })
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// A lane policy for tests: no batching delay (the test clock does not move by itself), short
/// retries, no breaker, one item per batch.
pub fn test_lane() -> Value {
    json!({
        "queue_capacity": 64,
        "batch_max_items": 1,
        "batch_linger_ms": 0,
        "attempt_timeout_ms": 2000,
        "retry": { "max_attempts": 2, "initial_delay_ms": 10, "max_delay_ms": 20,
                   "multiplier": 1, "jitter_percent": 0 },
        "breaker": { "failure_threshold": 0, "open_for_ms": 10 }
    })
}

/// A webhook destination named `name` receiving `items` up to `max_tlp`.
pub fn webhook(name: &str, url: &str, items: &[&str], max_tlp: &str) -> Value {
    json!({
        "sink": { "webhook": {
            "name": name,
            "url": url,
            "url_policy": { "allowed_schemes": ["http"] },
            "http": { "connect_timeout_ms": 500, "request_timeout_ms": 1000 }
        }},
        "items": items,
        "max_tlp": max_tlp,
        "feed": {
            "feed_id": name,
            "name": name,
            "purpose": "indicator_set",
            "kinds": ["address", "url", "domain", "file_hash", "client_fingerprint"],
            "max_ttl_secs": 2592000
        },
        "lane": test_lane()
    })
}

/// A `stages.publish` section with `destinations`, merged with `extra` (top-level keys).
pub fn config(destinations: Vec<Value>, extra: Value) -> Value {
    let mut v = json!({
        "destinations": destinations,
        "delivery": { "drain_grace_ms": 2000, "resubmit_after_ms": 50, "max_resubmits": 50 }
    });
    if let (Some(m), Value::Object(x)) = (v.as_object_mut(), extra) {
        m.extend(x);
    }
    v
}
