//! The append-only audit log and its hash chain.
//!
//! Each record carries the SHA-256 of the previous record (`prev_hash`, 32 zero bytes for the
//! first) and its own hash over a domain tag, `prev_hash`, its sequence number, time and
//! length-prefixed fields. Details are stored as canonical JSON text (sorted keys, no
//! whitespace), so verification re-hashes exactly what is stored. Appends are serialised
//! (advisory lock in PostgreSQL, a mutex in the double), so sequence numbers have no gaps.
//!
//! In PostgreSQL the application role may only `SELECT` and `INSERT` the table, and triggers
//! refuse `UPDATE`, `DELETE` and `TRUNCATE` for everyone; [`verify_chain`] detects any change
//! made by someone who bypassed both.

use rsh_core::Timestamp;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{StoreError, StoreResult};

/// Domain separation tag of the record hash.
pub const AUDIT_HASH_TAG: &[u8] = b"rsh-store/audit/v1";

/// Longest field accepted (actor, action, subject), bytes.
pub const MAX_AUDIT_FIELD: usize = 1024;
/// Longest details document (canonical JSON), bytes.
pub const MAX_AUDIT_DETAILS: usize = 64 * 1024;

/// What to record.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuditInput {
    /// Action (`personas.create`, `approval.decide`, `erasure.run`…).
    pub action: String,
    /// Kind of subject (`Persona`, `User`, `source_address`…).
    pub subject_kind: String,
    /// Subject identifier.
    pub subject_id: String,
    /// Details.
    pub details: serde_json::Value,
}

impl AuditInput {
    /// A record without details.
    pub fn new(
        action: impl Into<String>,
        subject_kind: impl Into<String>,
        subject_id: impl Into<String>,
    ) -> Self {
        Self {
            action: action.into(),
            subject_kind: subject_kind.into(),
            subject_id: subject_id.into(),
            details: serde_json::Value::Null,
        }
    }

    /// With details.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = details;
        self
    }
}

/// A stored record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// Sequence number, from 1, without gaps.
    pub seq: i64,
    /// When (microseconds).
    pub at: Timestamp,
    /// Who (principal).
    pub actor: String,
    /// Action.
    pub action: String,
    /// Kind of subject.
    pub subject_kind: String,
    /// Subject identifier.
    pub subject_id: String,
    /// Canonical JSON details.
    pub details: String,
    /// Hash of the previous record.
    #[serde(with = "hex_bytes")]
    pub prev_hash: [u8; 32],
    /// Hash of this record.
    #[serde(with = "hex_bytes")]
    pub hash: [u8; 32],
}

mod hex_bytes {
    pub fn serialize<S: serde::Serializer>(b: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }
}

/// Canonical JSON: object keys sorted, no insignificant whitespace.
pub fn canonical_json(v: &serde_json::Value) -> String {
    fn write(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::Value::String((*k).clone()).to_string());
                    out.push(':');
                    if let Some(v) = m.get(*k) {
                        write(v, out);
                    }
                }
                out.push('}');
            }
            serde_json::Value::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(v, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut s = String::new();
    write(v, &mut s);
    s
}

/// Checks an input and renders its canonical details.
pub fn prepare(actor: &str, input: &AuditInput) -> StoreResult<String> {
    for (name, v) in [
        ("actor", actor),
        ("action", input.action.as_str()),
        ("subject_kind", input.subject_kind.as_str()),
        ("subject_id", input.subject_id.as_str()),
    ] {
        if v.len() > MAX_AUDIT_FIELD {
            return Err(StoreError::LimitExceeded {
                what: "audit field bytes",
                limit: MAX_AUDIT_FIELD as u64,
            });
        }
        if v.contains('\0') {
            return Err(StoreError::invalid(format!("audit {name} contains NUL")));
        }
    }
    let details = canonical_json(&input.details);
    if details.len() > MAX_AUDIT_DETAILS {
        return Err(StoreError::LimitExceeded {
            what: "audit details bytes",
            limit: MAX_AUDIT_DETAILS as u64,
        });
    }
    if details.contains('\0') {
        return Err(StoreError::invalid("audit details contain NUL"));
    }
    Ok(details)
}

fn field(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

/// Hash of a record.
#[allow(clippy::too_many_arguments)]
pub fn record_hash(
    prev_hash: &[u8; 32],
    seq: i64,
    at: Timestamp,
    actor: &str,
    action: &str,
    subject_kind: &str,
    subject_id: &str,
    details: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(AUDIT_HASH_TAG);
    h.update(prev_hash);
    h.update(seq.to_be_bytes());
    let micros = i64::try_from(at.unix_nanos().div_euclid(1_000)).unwrap_or(i64::MAX);
    h.update(micros.to_be_bytes());
    field(&mut h, actor);
    field(&mut h, action);
    field(&mut h, subject_kind);
    field(&mut h, subject_id);
    field(&mut h, details);
    h.finalize().into()
}

/// The record following `prev` (or the first one).
pub fn next_record(
    prev: Option<(i64, [u8; 32])>,
    at: Timestamp,
    actor: &str,
    input: &AuditInput,
    details: String,
) -> StoreResult<AuditRecord> {
    let (prev_seq, prev_hash) = prev.unwrap_or((0, [0u8; 32]));
    let seq = prev_seq
        .checked_add(1)
        .ok_or_else(|| StoreError::Integrity("audit sequence exhausted".into()))?;
    let at = super::value::micros(at);
    let hash = record_hash(
        &prev_hash,
        seq,
        at,
        actor,
        &input.action,
        &input.subject_kind,
        &input.subject_id,
        &details,
    );
    Ok(AuditRecord {
        seq,
        at,
        actor: actor.to_owned(),
        action: input.action.clone(),
        subject_kind: input.subject_kind.clone(),
        subject_id: input.subject_id.clone(),
        details,
        prev_hash,
        hash,
    })
}

/// Result of a chain verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditVerification {
    /// Records checked.
    pub checked: u64,
    /// Last sequence number checked.
    pub last_seq: i64,
    /// First problem found, if any: sequence number and what is wrong.
    pub broken: Option<(i64, String)>,
}

impl AuditVerification {
    /// Whether the chain is intact.
    pub fn is_intact(&self) -> bool {
        self.broken.is_none()
    }
}

/// Incremental verifier: feed records in sequence order.
#[derive(Clone, Debug)]
pub struct ChainVerifier {
    prev: (i64, [u8; 32]),
    checked: u64,
    broken: Option<(i64, String)>,
}

impl Default for ChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainVerifier {
    /// From the start of the log.
    pub fn new() -> Self {
        Self {
            prev: (0, [0u8; 32]),
            checked: 0,
            broken: None,
        }
    }

    /// Checks the next record; returns false once the chain is broken.
    pub fn push(&mut self, r: &AuditRecord) -> bool {
        if self.broken.is_some() {
            return false;
        }
        let expected_seq = self.prev.0.saturating_add(1);
        let problem = if r.seq != expected_seq {
            Some(format!("expected sequence {expected_seq}, found {}", r.seq))
        } else if r.prev_hash != self.prev.1 {
            Some("previous-hash link does not match".to_string())
        } else {
            let h = record_hash(
                &r.prev_hash,
                r.seq,
                r.at,
                &r.actor,
                &r.action,
                &r.subject_kind,
                &r.subject_id,
                &r.details,
            );
            (h != r.hash).then(|| "record hash does not match its contents".to_string())
        };
        match problem {
            Some(p) => {
                self.broken = Some((expected_seq, p));
                false
            }
            None => {
                self.prev = (r.seq, r.hash);
                self.checked = self.checked.saturating_add(1);
                true
            }
        }
    }

    /// The outcome so far.
    pub fn finish(self) -> AuditVerification {
        AuditVerification {
            checked: self.checked,
            last_seq: self.prev.0,
            broken: self.broken,
        }
    }
}

/// Verifies records given in order.
pub fn verify_chain<'a>(records: impl IntoIterator<Item = &'a AuditRecord>) -> AuditVerification {
    let mut v = ChainVerifier::new();
    for r in records {
        if !v.push(r) {
            break;
        }
    }
    v.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(n: usize) -> Vec<AuditRecord> {
        let mut out: Vec<AuditRecord> = Vec::new();
        for i in 0..n {
            let input = AuditInput::new("x.create", "X", format!("x{i}"))
                .with_details(serde_json::json!({"b": 1, "a": [i]}));
            let details = prepare("usr_1", &input).unwrap();
            let prev = out.last().map(|r| (r.seq, r.hash));
            let at = Timestamp::from_unix_seconds(1_800_000_000 + i as i64).unwrap();
            out.push(next_record(prev, at, "usr_1", &input, details).unwrap());
        }
        out
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let v = serde_json::json!({"b": {"y": 1, "x": [true, null]}, "a": "é\"q"});
        assert_eq!(
            canonical_json(&v),
            r#"{"a":"é\"q","b":{"x":[true,null],"y":1}}"#
        );
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let c = chain(5);
        assert!(verify_chain(&c).is_intact());
        assert_eq!(verify_chain(&c).checked, 5);

        let mut t = c.clone();
        t[2].details = r#"{"a":[2],"b":2}"#.into();
        let v = verify_chain(&t);
        assert_eq!(v.broken.as_ref().map(|b| b.0), Some(3));

        let mut t = c.clone();
        t.remove(1);
        assert_eq!(verify_chain(&t).broken.map(|b| b.0), Some(2));

        let mut t = c;
        t[4].actor = "usr_2".into();
        assert_eq!(verify_chain(&t).broken.map(|b| b.0), Some(5));
    }

    #[test]
    fn limits() {
        let big = AuditInput::new("a".repeat(MAX_AUDIT_FIELD + 1), "k", "i");
        assert!(prepare("u", &big).is_err());
        let nul = AuditInput::new("a", "k", "i\0");
        assert!(prepare("u", &nul).is_err());
    }
}
