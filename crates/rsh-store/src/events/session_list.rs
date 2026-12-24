//! Session lists read from the daily per-session roll-up ([`Rollup::SessionDaily`]): filters,
//! an order in either direction and keyset pages, answered by
//! [`crate::events::EventStore::session_list`].
//!
//! A row is one session seen at one decoy from one address (the roll-up's dimensions), summed
//! over the days of the range: a session that spans midnight is one row. The range selects
//! whole days, and the figures count those days only. Events that carried no source address
//! count under `::`, without a decoy under an empty text.
//!
//! Pages are cut by position, not by number: a session that gets new events between two pages
//! can move across the cut, as in any list of live data.

use std::cmp::Ordering;
use std::net::IpAddr;

use ipnet::IpNet;
use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::config::QueryLimits;
use crate::error::{StoreError, StoreResult};
use crate::events::columns::{canonical_ip, ip_to_v6};
use crate::events::query::TimeRange;
use crate::events::rollup::{
    DimFilter, DimType, RRollupQuery, SessionOrder, SessionSummary, dim_cmp, validate_rollup,
};

/// Longest text a cursor or a filter value may hold.
const MAX_TEXT: usize = 4096;

/// The least a session must have to be listed (0: no bound).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionMinimums {
    /// Events.
    pub events: u64,
    /// Credential attempts.
    pub credential_attempts: u64,
    /// Commands.
    pub commands: u64,
    /// File events.
    pub files: u64,
    /// Events attributed to a vulnerability.
    pub exploit_events: u64,
}

/// The value a session is ordered by.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKey {
    /// [`SessionOrder::LastSeen`].
    Time(Timestamp),
    /// [`SessionOrder::Events`], [`SessionOrder::CredentialAttempts`] and
    /// [`SessionOrder::Commands`].
    Count(u64),
    /// [`SessionOrder::Novelty`]; a session with no score orders below every score.
    Score(Option<f64>),
}

/// The position after the last session of a page.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCursor {
    /// Its value of the order.
    pub key: SessionKey,
    /// Its session.
    pub session_id: String,
    /// Its decoy.
    pub decoy_id: String,
    /// Its source address.
    pub source_ip: String,
}

/// A page of the sessions active in a range.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListQuery {
    /// Sessions with activity on the days of this range.
    pub range: TimeRange,
    /// Only these sessions (empty: all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    /// Only these decoys (empty: all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoys: Vec<String>,
    /// Only sources of this network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpNet>,
    /// Least activity.
    #[serde(default)]
    pub at_least: SessionMinimums,
    /// Only sessions whose last event (in the range) is before this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_before: Option<Timestamp>,
    /// What the list is ordered by.
    #[serde(default)]
    pub order: SessionOrder,
    /// Smallest first (by default the largest, or latest, comes first). Equal values are
    /// ordered by session, decoy and address, ascending either way.
    #[serde(default)]
    pub ascending: bool,
    /// Go on after this position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<SessionCursor>,
    /// Most sessions of the page (at most the store's `max_result_rows`).
    pub limit: u32,
}

/// One page of [`SessionListQuery`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SessionPage {
    /// The sessions, in order.
    pub items: Vec<SessionSummary>,
    /// Where the next page starts; `None` after the last.
    pub next: Option<SessionCursor>,
}

/// A checked [`SessionListQuery`].
#[derive(Clone, Debug)]
pub(crate) struct RSessionList {
    /// Range and value filters.
    pub rollup: RRollupQuery,
    /// A source network wider than one address.
    pub network: Option<IpNet>,
    pub at_least: SessionMinimums,
    pub active_before: Option<Timestamp>,
    pub order: SessionOrder,
    pub ascending: bool,
    pub after: Option<SessionCursor>,
    pub limit: u32,
}

impl SessionListQuery {
    /// The sessions of `range`, most recently active first, at most `limit`.
    pub fn new(range: TimeRange, limit: u32) -> Self {
        Self {
            range,
            sessions: Vec::new(),
            decoys: Vec::new(),
            source: None,
            at_least: SessionMinimums::default(),
            active_before: None,
            order: SessionOrder::default(),
            ascending: false,
            after: None,
            limit,
        }
    }

    pub(crate) fn validate(&self, limits: &QueryLimits) -> StoreResult<RSessionList> {
        let mut filters = Vec::new();
        for (dim, values) in [
            ("rshoney_session_id", &self.sessions),
            ("rshoney_decoy_id", &self.decoys),
        ] {
            if !values.is_empty() {
                filters.push(DimFilter {
                    dim: dim.into(),
                    values: values.clone(),
                });
            }
        }
        let mut network = None;
        if let Some(source) = self.source {
            let source = source.trunc();
            if source.prefix_len() == source.max_prefix_len() {
                filters.push(DimFilter {
                    dim: "source_ip".into(),
                    values: vec![source.addr().to_string()],
                });
            } else {
                network = Some(source);
            }
        }
        let rollup = validate_rollup(
            &SessionSummary::query(self.range, filters, self.order, self.limit),
            limits.max_result_rows,
            limits.max_list_values,
            limits.max_range_days,
        )?;
        let after = match &self.after {
            None => None,
            Some(c) => Some(checked_cursor(c, self.order)?),
        };
        Ok(RSessionList {
            rollup,
            network,
            at_least: self.at_least,
            active_before: self.active_before,
            order: self.order,
            ascending: self.ascending,
            after,
            limit: self.limit,
        })
    }
}

/// The cursor with its address in canonical form, if it can be one of this order.
fn checked_cursor(c: &SessionCursor, order: SessionOrder) -> StoreResult<SessionCursor> {
    let bad = |what: &str| StoreError::invalid(format!("session cursor: {what}"));
    let fits = matches!(
        (order, c.key),
        (SessionOrder::LastSeen, SessionKey::Time(_))
            | (
                SessionOrder::Events | SessionOrder::CredentialAttempts | SessionOrder::Commands,
                SessionKey::Count(_)
            )
            | (SessionOrder::Novelty, SessionKey::Score(_))
    );
    if !fits {
        return Err(bad("made for another order"));
    }
    if c.session_id.len() > MAX_TEXT || c.decoy_id.len() > MAX_TEXT || c.source_ip.len() > 64 {
        return Err(bad("too long"));
    }
    let ip: IpAddr = c.source_ip.parse().map_err(|_| bad("not an address"))?;
    Ok(SessionCursor {
        source_ip: canonical_ip(ip).to_string(),
        ..c.clone()
    })
}

/// What `s` is ordered by.
pub(crate) fn key_of(s: &SessionSummary, order: SessionOrder) -> SessionKey {
    match order {
        SessionOrder::LastSeen => SessionKey::Time(s.last_seen.unwrap_or(Timestamp::UNIX_EPOCH)),
        SessionOrder::Events => SessionKey::Count(s.events),
        SessionOrder::CredentialAttempts => SessionKey::Count(s.credential_attempts),
        SessionOrder::Commands => SessionKey::Count(s.commands),
        SessionOrder::Novelty => SessionKey::Score(s.max_novelty),
    }
}

/// Where a session stands against a position, in the order of the list.
fn compare(
    key: SessionKey,
    dims: (&str, &str, &str),
    other: SessionKey,
    other_dims: (&str, &str, &str),
    ascending: bool,
) -> Ordering {
    let keys = match (key, other) {
        (SessionKey::Time(a), SessionKey::Time(b)) => a.cmp(&b),
        (SessionKey::Count(a), SessionKey::Count(b)) => a.cmp(&b),
        (SessionKey::Score(a), SessionKey::Score(b)) => a
            .unwrap_or(f64::NEG_INFINITY)
            .total_cmp(&b.unwrap_or(f64::NEG_INFINITY)),
        _ => Ordering::Equal,
    };
    let keys = if ascending { keys } else { keys.reverse() };
    keys.then_with(|| dim_cmp(DimType::Text, dims.0, other_dims.0))
        .then_with(|| dim_cmp(DimType::Text, dims.1, other_dims.1))
        .then_with(|| dim_cmp(DimType::Ip, dims.2, other_dims.2))
}

fn dims(s: &SessionSummary) -> (&str, &str, &str) {
    (&s.session_id, &s.decoy_id, &s.source_ip)
}

impl RSessionList {
    /// Whether a session (already through the roll-up filters) is listed.
    pub(crate) fn admits(&self, s: &SessionSummary) -> bool {
        let m = self.at_least;
        let in_network = self.network.is_none_or(|net| {
            s.source_ip.parse::<IpAddr>().is_ok_and(|ip| {
                let (lo, hi) = (ip_to_v6(net.network()), ip_to_v6(net.broadcast()));
                (lo..=hi).contains(&ip_to_v6(ip))
            })
        });
        in_network
            && s.events >= m.events
            && s.credential_attempts >= m.credential_attempts
            && s.commands >= m.commands
            && s.files >= m.files
            && s.exploit_events >= m.exploit_events
            && self
                .active_before
                .is_none_or(|t| s.last_seen.is_some_and(|seen| seen < t))
    }

    /// Orders, cuts and pages every admitted session of a store that holds them in memory.
    pub(crate) fn page_of(&self, mut all: Vec<SessionSummary>) -> SessionPage {
        all.retain(|s| {
            self.admits(s)
                && self.after.as_ref().is_none_or(|c| {
                    compare(
                        key_of(s, self.order),
                        dims(s),
                        c.key,
                        (&c.session_id, &c.decoy_id, &c.source_ip),
                        self.ascending,
                    ) == Ordering::Greater
                })
        });
        all.sort_by(|a, b| {
            compare(
                key_of(a, self.order),
                dims(a),
                key_of(b, self.order),
                dims(b),
                self.ascending,
            )
        });
        all.truncate(
            usize::try_from(self.limit)
                .unwrap_or(usize::MAX)
                .saturating_add(1),
        );
        self.cut(all)
    }

    /// The page of the ordered sessions that follow the cursor, of which one more than the
    /// limit was read to say whether there is a next page.
    pub(crate) fn cut(&self, mut items: Vec<SessionSummary>) -> SessionPage {
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let more = items.len() > limit;
        items.truncate(limit);
        let next = more.then(|| items.last()).flatten().map(|s| SessionCursor {
            key: key_of(s, self.order),
            session_id: s.session_id.clone(),
            decoy_id: s.decoy_id.clone(),
            source_ip: s.source_ip.clone(),
        });
        SessionPage { items, next }
    }
}
