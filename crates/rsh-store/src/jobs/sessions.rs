//! The sessions of an alert. Its list is bounded, at each of the places it went through, so a
//! large alert names only some of them. The others are looked up in the events store, where the
//! alert's grouping says which events are its own.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use rsh_core::ids::{Id, kind::Alert as AlertKind, kind::Session};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::Jobs;
use crate::error::StoreResult;
use crate::events::{Filter, TimeRange};
use crate::state::model::Alert;
use crate::state::{AlertDetails, SessionRow, StateStoreExt};

/// Sessions of one alert past which the rest are not looked up.
pub const MAX_ALERT_SESSIONS: usize = 100_000;
/// The length from which a list written before the cut was recorded may be cut: the smallest
/// bound it can have gone through.
pub const UNRECORDED_CUT: usize = 32;
/// Most values of one kind tried as part of a grouping.
const CANDIDATES: usize = 8;

/// The sessions of an alert, as far as they can be known.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AlertSessions {
    /// Those known.
    pub sessions: BTreeSet<String>,
    /// How many the alert has, at least.
    pub total: u64,
    /// `sessions` holds every one of them.
    pub complete: bool,
}

/// The digest a deduplication key carries for the grouping values `parts`
/// (`<rule>/<digest>`, as the alert engine renders it).
pub fn alert_key_digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part.as_bytes());
        h.update([0x1f]);
    }
    let digest = h.finalize();
    hex::encode(digest.get(..12).unwrap_or_default())
}

impl Jobs<'_> {
    /// The sessions of an alert: its list and, when that was cut and the alert's grouping is
    /// by source address or decoy, every session of those events between its first and last
    /// occurrence (which may be more than the alert's own, never fewer).
    pub async fn alert_sessions(&self, id: Id<AlertKind>) -> StoreResult<AlertSessions> {
        let mut out = AlertSessions {
            complete: true,
            ..AlertSessions::default()
        };
        if let Some(a) = self.state.get::<Alert>(id).await? {
            out.sessions.extend(a.record.session_id);
        }
        let Some(details) = self.state.get::<AlertDetails>(id).await? else {
            out.total = u64::try_from(out.sessions.len()).unwrap_or(u64::MAX);
            return Ok(out);
        };
        let d = details.record;
        let cut = d.sessions_cut.unwrap_or(d.sessions.len() >= UNRECORDED_CUT);
        let known = d
            .sessions_total
            .and_then(|t| u64::try_from(t).ok())
            .unwrap_or(0);
        if cut {
            match self.alert_group(&d).await? {
                Some(filter) => {
                    let after = d
                        .last_seen
                        .checked_add(Duration::from_secs(1))
                        .unwrap_or(d.last_seen);
                    let range = TimeRange::new(d.raised_at, after);
                    let (found, more) = self
                        .events
                        .sessions_matching(&range, &filter, MAX_ALERT_SESSIONS)
                        .await?;
                    out.sessions.extend(found);
                    out.complete = !more;
                }
                None => out.complete = false,
            }
        }
        out.sessions.extend(d.sessions);
        let listed = u64::try_from(out.sessions.len()).unwrap_or(u64::MAX);
        out.total = if out.complete && cut {
            listed
        } else {
            listed.max(known)
        };
        Ok(out)
    }

    /// The condition on events that the alert's deduplication key stands for, when its values
    /// are a source address, a decoy or both: found by computing the key's digest from the
    /// values the alert lists, so a grouping by anything else is never mistaken for one.
    async fn alert_group(&self, d: &AlertDetails) -> StoreResult<Option<Filter>> {
        let Some((_, digest)) = d.dedup_key.as_deref().and_then(|k| k.rsplit_once('/')) else {
            return Ok(None);
        };
        let mut sources: BTreeSet<String> = d.source_ip.iter().map(IpAddr::to_string).collect();
        sources.extend(d.sources.iter().take(CANDIDATES).cloned());
        let mut decoys: BTreeSet<String> = d.decoy_id.iter().cloned().collect();
        decoys.extend(d.decoys.iter().take(CANDIDATES).cloned());
        for session in d.sessions.iter().take(CANDIDATES) {
            if let Ok(id) = session.parse::<Id<Session>>()
                && let Some(row) = self.state.get::<SessionRow>(id).await?
            {
                decoys.extend(row.record.decoy_id);
            }
        }
        let source = |s: &str| Filter::eq("source_ip", s);
        let decoy = |d: &str| Filter::eq("rshoney_decoy_id", d);
        let is = |parts: &[&str]| alert_key_digest(parts) == digest;
        for s in &sources {
            if is(&[s]) {
                return Ok(Some(source(s)));
            }
            for x in &decoys {
                if is(&[s, x]) || is(&[x, s]) {
                    return Ok(Some(Filter::and(vec![source(s), decoy(x)])));
                }
            }
        }
        Ok(decoys.iter().find(|x| is(&[x])).map(|x| decoy(x)))
    }
}
