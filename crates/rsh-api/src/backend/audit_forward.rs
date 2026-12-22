//! Forwards the hash-chained audit log to the integrations that ask for it (`forward_audit`).
//!
//! * **Destinations.** `https://…` (any kind): the records as `application/x-ndjson`, one JSON
//!   record a line, with `x-audit-first-seq` and `x-audit-last-seq`. The secret
//!   `authorization` is sent as the `Authorization` header, else the secret `token` as
//!   `Bearer`. `tls://host:port` (`siem`): RFC 5424 over TLS, octet-counted, the record as the
//!   message, `seq`, `hash` and `prev_hash` as structured data.
//! * **At least once.** A cursor per integration moves only after the destination took the
//!   records (an HTTPS 2xx; for syslog, which acknowledges nothing, a completed write), so a
//!   restart or a failure sends them again, never skips them. A failure backs off, up to five
//!   minutes.
//! * **From the start.** A new destination gets the whole log, so that it can check the chain
//!   from its first record; the plain setting `start = "now"` begins at the current head.
//! * **The chain.** Records carry `prev_hash` and `hash`. Before each batch the record sent last
//!   must still be in the log with the hash it was sent with, and every new record must follow
//!   the one before. A log that was restored, cut or rewritten stops the destination until an
//!   administrator resets it, which sends the whole log again. The state is served on the
//!   integration.
//! * **A log that is broken itself.** Where a record does not follow the one before, a reset
//!   alone stops at the same place. A reset that accepts the break at that record, with a
//!   reason, sends it and what follows; the record carries `chain_break` (what was expected
//!   there, who accepted it and why), so that the receiver keeps the gap. The acceptance is for
//!   that record as it is: changed again, it stops the destination again.
//! * Addresses are those outbound delivery may reach (`[delivery]`: `allow_networks`,
//!   `deny_networks`, `ca_file`).
//!
//! One process at a time forwards, the holder of the `audit_forward` lease.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::ports::SecretBox;
use rsh_core::{Sha256Digest, Timestamp};
use rsh_publish::egress::{EgressPolicy, GuardedHttps};
use rsh_publish::sink::http::TlsTrust;
use rsh_publish::sink::syslog::{SyslogBody, SyslogConfig, SyslogSink, SyslogTransport};
use rsh_publish::sink::{Batch, DeliveryItem, ItemKind, Sink as _};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::audit::{StateAuditLog, to_api};
use super::lease::{Lease, LeaseRecord};
use crate::app::AppState;
use crate::audit::{AuditRecord, MemoryAuditLog};
use crate::ids::IntegrationId;
use crate::modules::admin::integrations::{AuditForwarder, IntegrationRecord, secret_context};
use crate::store::{Repository, StoreError};

/// Collection of [`AuditCursor`]s, keyed by integration.
pub const CURSORS: &str = "audit_cursor";
/// The lease of the one process that forwards.
pub const LEASE_NAME: &str = "audit_forward";
/// Most integrations looked at.
const MAX_INTEGRATIONS: usize = 1_000;
/// Most records read at once.
const READ: usize = 200;
/// Most batches sent to one destination in a pass: the others get their turn.
const BATCHES_PER_PASS: usize = 20;
/// Largest HTTPS body.
const MAX_BODY_BYTES: usize = 1 << 20;
/// Largest record sent whole; a larger one goes without its `detail` and says so.
const MAX_RECORD_BYTES: usize = 60 * 1024;
/// Largest syslog message.
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Longest pause after failures.
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// How long the lease lasts without being renewed.
const HELD_FOR: Duration = Duration::from_secs(120);

/// Most breaks of one log an administrator can accept.
pub const MAX_ACCEPTED_BREAKS: usize = 100;

/// A record that does not follow the one before it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainBreak {
    /// Its sequence number.
    pub seq: u64,
    /// Its hash, as found.
    pub hash: Sha256Digest,
}

/// A break an administrator let the destination go past.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedBreak {
    /// The record, as it was when accepted.
    pub at: ChainBreak,
    /// Who accepted it.
    pub by: String,
    /// Why.
    pub reason: String,
    /// When.
    pub accepted_at: Timestamp,
}

/// Where a destination stands.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditCursor {
    /// Last record the destination took.
    pub seq: u64,
    /// Its hash.
    pub hash: Sha256Digest,
    /// When it took records last.
    pub sent_at: Option<Timestamp>,
    /// Failures since the last success.
    pub failures: u32,
    /// Not before.
    pub retry_at: Option<Timestamp>,
    /// What went wrong last, or what the chain showed.
    pub problem: Option<String>,
    /// Why nothing more is sent until the destination is reset.
    #[serde(default)]
    pub stopped: Option<String>,
    /// The record it stopped at, when the log itself does not continue there.
    #[serde(default)]
    pub broken: Option<ChainBreak>,
    /// The breaks it goes past.
    #[serde(default)]
    pub accepted: Vec<AcceptedBreak>,
}

/// Longest problem kept: it can quote the destination.
const MAX_PROBLEM: usize = 300;

impl AuditCursor {
    /// A destination that has taken nothing: it gets the log from its first record.
    pub fn beginning() -> Self {
        Self {
            seq: 0,
            hash: Sha256Digest([0; 32]),
            sent_at: None,
            failures: 0,
            retry_at: None,
            problem: None,
            stopped: None,
            broken: None,
            accepted: Vec::new(),
        }
    }
}

/// Reads the chain forward, from where a destination stands.
pub trait AuditTail: Send + Sync + 'static {
    /// At most `limit` records after sequence number `seq`, oldest first.
    fn after(&self, seq: u64, limit: usize) -> BoxFuture<'_, Result<Vec<AuditRecord>, String>>;
    /// Sequence number and hash of the newest record.
    fn head(&self) -> BoxFuture<'_, Result<Option<(u64, Sha256Digest)>, String>>;
}

impl AuditTail for StateAuditLog {
    fn after(&self, seq: u64, limit: usize) -> BoxFuture<'_, Result<Vec<AuditRecord>, String>> {
        Box::pin(async move {
            let after = i64::try_from(seq).map_err(|_| "cursor out of range".to_owned())?;
            let limit = u32::try_from(limit).unwrap_or(u32::MAX);
            let rows = self
                .records_after(after, limit)
                .await
                .map_err(|e| e.to_string())?;
            Ok(rows.iter().map(|r| to_api(r, self.env())).collect())
        })
    }

    fn head(&self) -> BoxFuture<'_, Result<Option<(u64, Sha256Digest)>, String>> {
        Box::pin(async move {
            let tail = self.tail().await.map_err(|e| e.to_string())?;
            if tail < 1 {
                return Ok(None);
            }
            Ok(self
                .records_after(tail.saturating_sub(1), 1)
                .await
                .map_err(|e| e.to_string())?
                .first()
                .map(|r| {
                    let r = to_api(r, self.env());
                    (r.seq, r.hash)
                }))
        })
    }
}

impl AuditTail for MemoryAuditLog {
    fn after(&self, seq: u64, limit: usize) -> BoxFuture<'_, Result<Vec<AuditRecord>, String>> {
        Box::pin(async move {
            Ok(self
                .records()
                .into_iter()
                .filter(|r| r.seq > seq)
                .take(limit)
                .collect())
        })
    }

    fn head(&self) -> BoxFuture<'_, Result<Option<(u64, Sha256Digest)>, String>> {
        Box::pin(async move { Ok(self.records().last().map(|r| (r.seq, r.hash))) })
    }
}

/// How destinations are reached.
pub struct AuditDestinations {
    /// HTTPS client of outbound delivery (it checks the addresses).
    pub https: Arc<GuardedHttps>,
    /// Which addresses syslog may connect to.
    pub policy: EgressPolicy,
    /// Certificate authorities of syslog receivers.
    pub trust: TlsTrust,
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardPass {
    /// Records taken by destinations.
    pub sent: u64,
    /// Destinations that failed.
    pub failed: usize,
}

/// Forwards the audit log to the integrations that ask for it.
pub struct StoreAuditForwarder {
    tail: Arc<dyn AuditTail>,
    out: AuditDestinations,
    env: Arc<dyn Env>,
}

impl AuditForwarder for StoreAuditForwarder {}

/// The ports a pass works on.
struct Ports {
    integrations: Arc<dyn Repository<IntegrationRecord>>,
    cursors: Arc<dyn Repository<AuditCursor>>,
    secrets: Arc<dyn SecretBox>,
}

impl Ports {
    fn of(state: &AppState) -> Option<Self> {
        Some(Self {
            integrations: state.port::<dyn Repository<IntegrationRecord>>()?,
            cursors: state.port::<dyn Repository<AuditCursor>>()?,
            secrets: state.port::<dyn SecretBox>()?,
        })
    }
}

/// The record as sent: whole, or without its `detail` when too large to send.
fn line(r: &AuditRecord) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
    let too_large = serde_json::to_vec(&v).map_or(true, |b| b.len() > MAX_RECORD_BYTES);
    if too_large && let Some(m) = v.as_object_mut() {
        m.remove("detail");
        m.insert("detail_omitted".into(), json!(true));
    }
    v
}

fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64.checked_shl(failures).unwrap_or(u64::MAX)).min(MAX_BACKOFF)
}

/// How many of `records` may be sent after the record `(seq, hash)`, and their lines: each
/// follows the one before, or is a break that was accepted, and says so.
fn sendable(
    records: &[AuditRecord],
    mut after: (u64, Sha256Digest),
    accepted: &[AcceptedBreak],
) -> Vec<Value> {
    let mut lines = Vec::new();
    for r in records {
        let mut v = line(r);
        if r.seq != after.0.saturating_add(1) || r.prev_hash != after.1 {
            let Some(a) = accepted
                .iter()
                .find(|a| a.at.seq == r.seq && a.at.hash == r.hash)
            else {
                break;
            };
            if let Some(m) = v.as_object_mut() {
                m.insert(
                    "chain_break".into(),
                    json!({
                        "expected_seq": after.0.saturating_add(1),
                        "expected_prev_hash": after.1,
                        "accepted_by": a.by,
                        "accepted_at": a.accepted_at,
                        "reason": a.reason,
                    }),
                );
            }
        }
        after = (r.seq, r.hash);
        lines.push(v);
    }
    lines
}

/// `host` and `port` of `tls://host:port`.
fn syslog_target(endpoint: &str) -> Option<(String, u16)> {
    let (host, port) = endpoint.strip_prefix("tls://")?.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some((host.to_owned(), port.parse().ok()?))
}

impl StoreAuditForwarder {
    /// Reads the chain from `tail` and reaches destinations through `out`.
    pub fn new(tail: Arc<dyn AuditTail>, out: AuditDestinations, env: Arc<dyn Env>) -> Self {
        Self { tail, out, env }
    }

    /// One pass over the destinations, under the lease of `owner`.
    pub async fn pass(&self, state: &AppState, owner: &Lease) -> ForwardPass {
        let mut pass = ForwardPass::default();
        let Some(ports) = Ports::of(state) else {
            return pass;
        };
        let all = match ports.integrations.scan(MAX_INTEGRATIONS).await {
            Ok(all) => all,
            Err(e) => {
                tracing::warn!(error = %e, "integrations cannot be read; no audit record sent");
                return pass;
            }
        };
        for (_, v) in all {
            if !v.value.forwarding() {
                continue;
            }
            match self.forward(&ports, &v.value, owner).await {
                Ok(n) => pass.sent = pass.sent.saturating_add(n),
                Err(why) => {
                    pass.failed = pass.failed.saturating_add(1);
                    tracing::warn!(integration = %v.value.id, why, "audit log not forwarded");
                }
            }
        }
        pass
    }

    /// Passes every `every` until `stop` resolves.
    pub async fn run(
        self: Arc<Self>,
        state: AppState,
        every: Duration,
        stop: impl Future<Output = ()> + Send,
    ) {
        let Some(leases) = state.port::<dyn Repository<LeaseRecord>>() else {
            tracing::error!("no lease store: the audit log is not forwarded");
            return;
        };
        let owner = Lease::new(leases, LEASE_NAME, self.env.as_ref());
        let work = async {
            loop {
                self.pass(&state, &owner).await;
                tokio::time::sleep(every).await;
            }
        };
        tokio::select! {
            () = stop => {}
            () = work => {}
        }
        owner.release().await;
    }

    async fn start_of(&self, i: &IntegrationRecord) -> Result<AuditCursor, String> {
        let head = match i.settings.get("start").map(String::as_str) {
            None | Some("beginning") => None,
            Some("now") => self.tail.head().await?,
            Some(_) => return Err("the setting `start` is `beginning` or `now`".to_owned()),
        };
        let mut cursor = AuditCursor::beginning();
        if let Some((seq, hash)) = head {
            (cursor.seq, cursor.hash) = (seq, hash);
        }
        Ok(cursor)
    }

    /// Records that nothing more is sent to the destination of `key`, and why.
    async fn stop(
        &self,
        ports: &Ports,
        key: &str,
        revision: u64,
        mut cursor: AuditCursor,
        why: String,
    ) -> Result<u64, String> {
        tracing::error!(integration = %key, why, "audit forwarding stopped until reset");
        cursor.problem = Some(why.clone());
        cursor.stopped = Some(why.clone());
        ports
            .cursors
            .update(key, revision, cursor)
            .await
            .map_err(|e| e.to_string())?;
        Err(why)
    }

    async fn forward(
        &self,
        ports: &Ports,
        i: &IntegrationRecord,
        owner: &Lease,
    ) -> Result<u64, String> {
        let key = i.id.to_string();
        let text = |e: StoreError| e.to_string();
        let (mut cursor, mut revision) = match ports.cursors.get(&key).await.map_err(text)? {
            Some(v) => (v.value, v.revision),
            None => {
                let fresh = self.start_of(i).await?;
                let v = ports.cursors.insert(&key, fresh).await.map_err(text)?;
                (v.value, v.revision)
            }
        };
        if let Some(why) = cursor.stopped {
            return Err(why);
        }
        let mut sent = 0u64;
        let now = Timestamp::now(self.env.as_ref());
        if cursor.retry_at.is_some_and(|at| at > now) {
            return Ok(0);
        }
        for _ in 0..BATCHES_PER_PASS {
            if !owner
                .hold(Timestamp::now(self.env.as_ref()), HELD_FOR)
                .await
                .map_err(text)?
            {
                return Ok(sent);
            }
            if cursor.seq > 0 {
                let there = self.tail.after(cursor.seq.saturating_sub(1), 1).await?;
                if !there
                    .first()
                    .is_some_and(|r| r.seq == cursor.seq && r.hash == cursor.hash)
                {
                    let why = format!(
                        "record {} that was sent is no longer in the log as it was sent: the log \
                         was restored, cut or rewritten",
                        cursor.seq
                    );
                    return self.stop(ports, &key, revision, cursor, why).await;
                }
            }
            let mut records = self.tail.after(cursor.seq, READ).await?;
            if records.is_empty() {
                break;
            }
            // Only what follows what was sent goes out.
            let lines = sendable(&records, (cursor.seq, cursor.hash), &cursor.accepted);
            if let Some(broken) = records.first().filter(|_| lines.is_empty()) {
                let why = format!(
                    "the chain does not continue at record {}: a reset that accepts the break \
                     there sends it and what follows",
                    broken.seq
                );
                cursor.broken = Some(ChainBreak {
                    seq: broken.seq,
                    hash: broken.hash,
                });
                return self.stop(ports, &key, revision, cursor, why).await;
            }
            records.truncate(lines.len());
            let taken = match i.endpoint.as_deref() {
                Some(e) if e.starts_with("https://") => {
                    self.https(ports, i, e, &records, &lines).await
                }
                Some(e) if e.starts_with("tls://") => self.syslog(i, e, &records, &lines).await,
                _ => Err("the integration has no https:// or tls:// endpoint".to_owned()),
            };
            let now = Timestamp::now(self.env.as_ref());
            let taken = match taken {
                Ok(n) => n,
                Err(why) => {
                    cursor.failures = cursor.failures.saturating_add(1);
                    cursor.retry_at = now.checked_add(backoff(cursor.failures));
                    let stuck = cursor.seq.saturating_add(1);
                    let problem = format!("stuck at record {stuck}: {why}");
                    cursor.problem = Some(problem.chars().take(MAX_PROBLEM).collect());
                    ports
                        .cursors
                        .update(&key, revision, cursor)
                        .await
                        .map_err(text)?;
                    return Err(why);
                }
            };
            records.truncate(taken);
            let Some(last) = records.last() else {
                break;
            };
            cursor.problem = None;
            cursor.seq = last.seq;
            cursor.hash = last.hash;
            cursor.sent_at = Some(now);
            cursor.failures = 0;
            cursor.retry_at = None;
            sent = sent.saturating_add(u64::try_from(taken).unwrap_or(0));
            revision = match ports.cursors.update(&key, revision, cursor.clone()).await {
                Ok(v) => v.revision,
                // Somebody else moved it: theirs stands.
                Err(StoreError::Conflict { .. } | StoreError::NotFound) => return Ok(sent),
                Err(e) => return Err(e.to_string()),
            };
        }
        Ok(sent)
    }

    async fn secret(
        &self,
        ports: &Ports,
        id: IntegrationId,
        i: &IntegrationRecord,
        name: &str,
    ) -> Result<Option<String>, String> {
        let Some(stored) = i.secrets.get(name) else {
            return Ok(None);
        };
        let plain = ports
            .secrets
            .open(&secret_context(id, name), &stored.sealed)
            .await
            .map_err(|_| format!("the secret `{name}` cannot be opened"))?;
        String::from_utf8(plain.to_vec())
            .map(Some)
            .map_err(|_| format!("the secret `{name}` is not text"))
    }

    /// Posts as many of `records` as fit one body; returns how many were taken.
    async fn https(
        &self,
        ports: &Ports,
        i: &IntegrationRecord,
        endpoint: &str,
        records: &[AuditRecord],
        lines: &[Value],
    ) -> Result<usize, String> {
        let mut body = Vec::new();
        let mut taken = 0usize;
        for v in lines {
            let mut one = serde_json::to_vec(v).map_err(|e| e.to_string())?;
            one.push(b'\n');
            if taken > 0 && body.len().saturating_add(one.len()) > MAX_BODY_BYTES {
                break;
            }
            body.append(&mut one);
            taken = taken.saturating_add(1);
        }
        let (Some(first), Some(last)) = (records.first(), records.get(taken.saturating_sub(1)))
        else {
            return Ok(0);
        };
        let mut headers = vec![
            ("content-type".to_owned(), "application/x-ndjson".to_owned()),
            ("x-audit-first-seq".to_owned(), first.seq.to_string()),
            ("x-audit-last-seq".to_owned(), last.seq.to_string()),
        ];
        if let Some(a) = self.secret(ports, i.id, i, "authorization").await? {
            headers.push(("authorization".to_owned(), a));
        } else if let Some(t) = self.secret(ports, i.id, i, "token").await? {
            headers.push(("authorization".to_owned(), format!("Bearer {t}")));
        }
        self.out
            .https
            .post(endpoint, &headers, body)
            .await
            .map_err(|e| e.to_string())?;
        Ok(taken)
    }

    /// The address of a syslog receiver, checked as every address delivery connects to is.
    async fn address(&self, host: &str, port: u16) -> Result<SocketAddr, String> {
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host, port)),
            )
            .await
            .map_err(|_| "the receiver's name does not resolve".to_owned())?
            .map_err(|_| "the receiver's name does not resolve".to_owned())?
            .take(rsh_publish::egress::MAX_ADDRESSES)
            .collect(),
        };
        if !addrs.iter().all(|a| self.out.policy.permits(a.ip())) {
            return Err(
                "the receiver is, or resolves to, an address deliveries are not sent to \
                        ([delivery] allow_networks)"
                    .to_owned(),
            );
        }
        addrs
            .first()
            .copied()
            .ok_or_else(|| "the receiver's name does not resolve".to_owned())
    }

    async fn syslog(
        &self,
        i: &IntegrationRecord,
        endpoint: &str,
        records: &[AuditRecord],
        lines: &[Value],
    ) -> Result<usize, String> {
        let (host, port) = syslog_target(endpoint).ok_or("the endpoint is not tls://host:port")?;
        let addr = self.address(&host, port).await?;
        let setting = |name: &str, or: &str| {
            i.settings
                .get(name)
                .map_or_else(|| or.to_owned(), Clone::clone)
        };
        // 13 is "log audit" (RFC 5424 §6.2.1).
        let facility = setting("facility", "13")
            .parse::<u8>()
            .map_err(|_| "the setting `facility` is a number from 0 to 23")?;
        let param = |name: &str, template: &str| (name.to_owned(), template.to_owned());
        let cfg = SyslogConfig {
            name: i.id.to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            pinned_hosts: None,
            transport: SyslogTransport::Tls {
                server_name: Some(host),
                trust: self.out.trust.clone(),
            },
            facility,
            hostname: setting("hostname", ""),
            app_name: setting("app_name", "audit"),
            msgid: "audit".to_owned(),
            sd_id: setting("sd_id", "audit@32473"),
            sd_params: BTreeMap::from([
                param("id", "{{ item_id }}"),
                param("seq", "{{ item.seq }}"),
                param("hash", "{{ item.hash }}"),
                param("prev_hash", "{{ item.prev_hash }}"),
            ]),
            body: SyslogBody::Json,
            max_message_bytes: MAX_MESSAGE_BYTES,
            connect_timeout_ms: 5_000,
            write_timeout_ms: 10_000,
        };
        let sink = SyslogSink::new(cfg, self.env.clone()).map_err(|e| e.to_string())?;
        let batch = Batch {
            // Unique per attempt: a retry sends every message again.
            id: format!(
                "audit-{}-{}",
                i.id,
                u64::from_le_bytes(rsh_base::random_array(self.env.as_ref()))
            ),
            destination: i.id.to_string(),
            attempt: 1,
            items: records
                .iter()
                .zip(lines)
                .map(|(r, v)| DeliveryItem {
                    id: r.id.to_string(),
                    kind: ItemKind::Other,
                    severity: None,
                    body: v.clone(),
                })
                .collect(),
        };
        sink.deliver(&batch).await.map_err(|e| e.to_string())?;
        Ok(records.len())
    }
}
