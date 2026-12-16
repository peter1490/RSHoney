//! Helpers shared by `tests/mod_*.rs`: an application with an in-memory session store and
//! object store, synthetic sessions, audit lookups.
//!
//! Sessions are synthetic (invented paths, public test addresses); no product behaviour is
//! claimed.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rsh_api::ApiBuilder;
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_base::{ConnInfo, TestEnv};
use rsh_core::event::{Dataset, Event, Url};
use rsh_core::ports::ObjectStore;
use rsh_core::ports::memory::{MemoryObjectStore, ObjectStoreLimits};
use rsh_core::vocab::AttackStage;
use rsh_core::{SessionId, Timestamp, TransactionId};
use serde_json::{Value, json};

use super::common::{Harness, START, relaxed};

/// Decoy identifier the synthetic sessions name (a valid `dcy_` identifier).
pub fn decoy() -> String {
    rsh_core::DecoyId::generate(&TestEnv::new(START, 77)).to_string()
}

pub struct World {
    pub h: Harness,
    pub store: Arc<MemorySessionStore>,
    pub objects: Arc<MemoryObjectStore>,
    ids: TestEnv,
}

/// One synthetic session.
#[derive(Clone, Debug)]
pub struct Spec {
    pub at: i64,
    pub ip: String,
    pub url: Option<String>,
    pub method: Option<String>,
    pub command: Option<String>,
    pub stage: Option<AttackStage>,
    pub decoy: String,
}

impl Spec {
    /// An HTTP request to `url` from `ip`.
    pub fn http(ip: &str, url: &str) -> Spec {
        Spec {
            at: START as i64,
            ip: ip.into(),
            url: Some(url.into()),
            method: Some("GET".into()),
            command: None,
            stage: None,
            decoy: decoy(),
        }
    }

    /// An SSH command from `ip`.
    pub fn ssh(ip: &str, command: &str) -> Spec {
        Spec {
            at: START as i64,
            ip: ip.into(),
            url: None,
            method: None,
            command: Some(command.into()),
            stage: None,
            decoy: decoy(),
        }
    }

    pub fn stage(mut self, s: AttackStage) -> Spec {
        self.stage = Some(s);
        self
    }

    pub fn decoy(mut self, d: &str) -> Spec {
        self.decoy = d.into();
        self
    }
}

fn set(doc: &mut Value, pointer: &str, v: Value) {
    let mut cur = doc;
    let parts: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    for (i, p) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            cur[*p] = v;
            return;
        }
        if !cur[*p].is_object() {
            cur[*p] = json!({});
        }
        cur = &mut cur[*p];
    }
}

impl World {
    /// An application with in-memory stores, plus whatever `f` adds.
    pub async fn new(f: impl FnOnce(ApiBuilder) -> ApiBuilder) -> World {
        let store = Arc::new(MemorySessionStore::default());
        let objects = Arc::new(MemoryObjectStore::new(ObjectStoreLimits::default()));
        let (s, o) = (store.clone(), objects.clone());
        let h = Harness::build(relaxed(), move |b| {
            f(b.with_port::<dyn SessionStore>(s)
                .with_port::<dyn ObjectStore>(o))
        })
        .await;
        World {
            h,
            store,
            objects,
            ids: TestEnv::new(START, 4242),
        }
    }

    /// Adds a session with one transaction.
    pub fn session(&self, spec: Spec) -> SessionId {
        self.session_with(spec, |_| {})
    }

    /// Adds a session; `patch` edits the event JSON before it is stored.
    pub fn session_with(&self, spec: Spec, patch: impl FnOnce(&mut Value)) -> SessionId {
        let sid = SessionId::generate(&self.ids);
        let mut e = Event::new(
            Timestamp::from_unix_seconds(spec.at).unwrap(),
            Dataset::Http,
        );
        let mut conn = ConnInfo::for_test();
        conn.peer = SocketAddr::new(spec.ip.parse::<IpAddr>().unwrap(), 50_000);
        conn.decoy_id = spec.decoy.clone();
        conn.session_id = sid.to_string();
        e.set_conn(&conn);
        if let Some(u) = &spec.url {
            e.url = Some(Url {
                original: Some(u.clone()),
                ..Default::default()
            });
        }
        if let Some(s) = spec.stage {
            e.attribution_mut().stage = Some(Some(s));
        }
        let mut doc = serde_json::to_value(&e).unwrap();
        if let Some(m) = &spec.method {
            set(&mut doc, "/http/request/method", json!(m));
        }
        if let Some(c) = &spec.command {
            set(&mut doc, "/rshoney/ssh/exec/command", json!(c));
        }
        patch(&mut doc);
        let e: Event = serde_json::from_value(doc).expect("event shape");
        let rec = record_from_events(sid, vec![(TransactionId::generate(&self.ids), e)]).unwrap();
        self.store.insert(rec).unwrap();
        sid
    }

    /// Audit records as JSON, oldest first.
    pub fn audit(&self) -> Vec<Value> {
        self.h
            .audit
            .records()
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap())
            .collect()
    }

    /// The successful audit records of `action`.
    pub fn audited(&self, action: &str) -> Vec<Value> {
        self.audit()
            .into_iter()
            .filter(|r| r["action"] == action && r["outcome"] == "success")
            .collect()
    }

    /// The refused (denied) audit records of `action`.
    pub fn denied(&self, action: &str) -> Vec<Value> {
        self.audit()
            .into_iter()
            .filter(|r| r["action"] == action && r["outcome"] == "denied")
            .collect()
    }
}

/// Percent-encodes a query value.
pub fn enc(q: &str) -> String {
    let mut out = String::new();
    for b in q.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Identifiers of a list page.
pub fn ids(r: &super::common::Resp) -> Vec<String> {
    r.json["items"]
        .as_array()
        .unwrap_or_else(|| panic!("no items: {}", r.text()))
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_owned())
        .collect()
}
