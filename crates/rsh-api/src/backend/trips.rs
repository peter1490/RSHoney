//! Honeytoken trips on the rows the workers write (`honeytoken_trips`: token, time, source,
//! the event that recorded it and the scanner's detail).
//!
//! Lists whose filter and sort map onto the table's columns (identifier, token, time, source)
//! are paged at the store; others are evaluated in memory over the [`MAX_SCAN`] most recent
//! trips.

use std::net::IpAddr;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::event::HoneytokenKind;
use rsh_core::ids::kind as core;
use rsh_core::{DecoyId, HoneytokenId, SessionId};
use rsh_store::state::model::{
    Honeytoken as TokenRow, TokenState as RowState, TokenTrip as TripRow,
};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    Cond, Entity, ListQuery as StateQuery, RowFilter, RowQuery, RowSort, StateStore, StateStoreExt,
    StoredRow,
};
use serde_json::Value;

use super::rows::{Col, RowMap, id_codec, page};
use super::store_error;
use crate::ids::{PlacementId, TokenTripId};
use crate::list::{ListQuery, PageOut};
use crate::modules::credentials::rows::select_rows;
use crate::modules::honeytokens::model::{
    KeyStanding, ObservedOn, TokenTrip, TripMethod, TripSource, TripStore,
};
use crate::store::StoreError;

/// Most trips a list evaluated in memory scans.
pub const MAX_SCAN: usize = 2_000;

fn map() -> RowMap {
    RowMap {
        table: TripRow::TABLE,
        columns: vec![
            Col::new("id", "id"),
            Col {
                field: "token",
                column: "token_id",
                id: Some(id_codec::<core::Honeytoken>()),
            },
            Col::new("at", "tripped_at"),
            Col::new("source.ip", "source_ip"),
        ],
        free_text: Vec::new(),
        id: id_codec::<crate::ids::kind::TokenTrip>(),
    }
}

fn text(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
}

/// The placement the trip writer named (`placed`, from the token's placements): only when
/// the token was planted in exactly one place.
fn placement_of(detail: &Value) -> Option<PlacementId> {
    let placed = detail.get("placed")?;
    if placed.get("truncated").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    match placed.get("placements")?.as_array()?.as_slice() {
        [one] => text(one, "placement_id")?.parse().ok(),
        _ => None,
    }
}

/// The API's view of a trip row (`None`: not a trip the API can describe).
pub(crate) fn trip_of(r: &TripRow) -> Option<TokenTrip> {
    let d = &r.detail;
    let observed = d.get("observed").cloned().unwrap_or(Value::Null);
    let kind: HoneytokenKind = d
        .get("class")
        .and_then(|c| serde_json::from_value(c.clone()).ok())
        .unwrap_or(HoneytokenKind::Credential);
    let field = text(&observed, "field");
    let decoy_id: Option<DecoyId> = text(&observed, "decoy_id").and_then(|x| x.parse().ok());
    let source_ip: Option<IpAddr> = text(&observed, "source_ip")
        .and_then(|x| x.parse().ok())
        .or_else(|| r.source_ip.map(|n| n.addr()));
    let observed_on = text(d, "observed_on")
        .and_then(|x| x.parse().ok())
        .unwrap_or(ObservedOn::Decoy);
    Some(TokenTrip {
        id: TokenTripId::from_uuid(r.id.uuid()).ok()?,
        token_id: r.token_id,
        kind,
        at: r.tripped_at,
        observed_on,
        observed_system: text(&observed, "system")
            .or_else(|| decoy_id.map(|d| d.to_string()))
            .unwrap_or_default(),
        trip_source: text(d, "trip_source")
            .and_then(|x| x.parse().ok())
            .unwrap_or(if field.as_deref() == Some("credential") {
                TripSource::Credential
            } else {
                TripSource::Decoy
            }),
        method: text(d, "method")
            .and_then(|x| x.parse().ok())
            .unwrap_or(TripMethod::Mac),
        key_standing: text(d, "key_standing").and_then(|x| x.parse::<KeyStanding>().ok()),
        placement_id: placement_of(d),
        session_id: text(&observed, "session_id").and_then(|x| x.parse::<SessionId>().ok()),
        decoy_id,
        source_ip,
        transformations: d
            .get("transformations")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .take(50)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        context: text(d, "context"),
        field,
        alert_id: text(d, "alert_id").and_then(|x| x.parse().ok()),
    })
}

pub(crate) fn decode(row: &StoredRow) -> Result<TripRow, StoreError> {
    let id = rsh_core::ids::Id::from_uuid(row.id)
        .map_err(|e| StoreError::Unavailable(format!("trip id: {e}")))?;
    TripRow::from_row(id, row.values.clone())
        .map_err(|e| StoreError::Unavailable(format!("trip row: {e}")))
}

/// [`TripStore`] on the `honeytoken_trips` table.
pub struct StoreTripStore {
    state: Arc<dyn StateStore>,
    map: RowMap,
    max_scan: usize,
}

impl StoreTripStore {
    /// Over `state`; lists evaluated in memory scan at most `max_scan` rows.
    pub fn new(state: Arc<dyn StateStore>, max_scan: usize) -> Self {
        Self {
            state,
            map: map(),
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }
}

/// The actor of what the intake writes, in the rows' history.
const INTAKE: &str = "honeytoken-intake";

/// The row's detail as [`trip_of`] reads it.
fn detail_of(t: &TokenTrip) -> Value {
    serde_json::json!({
        "class": t.kind.as_str(),
        "observed_on": t.observed_on.as_str(),
        "trip_source": t.trip_source.as_str(),
        "method": t.method.as_str(),
        "key_standing": t.key_standing.map(|k| k.as_str()),
        "transformations": t.transformations,
        "context": t.context,
        "alert_id": t.alert_id.map(|a| a.to_string()),
        "observed": {
            "system": t.observed_system,
            "field": t.field,
            "source_ip": t.source_ip.map(|a| a.to_string()),
        },
    })
}

impl TripStore for StoreTripStore {
    fn record<'a>(&'a self, trip: &'a TokenTrip) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let id = rsh_core::ids::Id::from_uuid(trip.id.uuid())
                .map_err(|e| StoreError::Unavailable(format!("trip id: {e}")))?;
            if self
                .state
                .get::<TripRow>(id)
                .await
                .map_err(store_error)?
                .is_some()
            {
                return Ok(false);
            }
            let row = TripRow {
                id,
                token_id: trip.token_id,
                tripped_at: trip.at,
                source_ip: trip.source_ip.map(ipnet::IpNet::from),
                event_key: None,
                detail: detail_of(trip),
            };
            match self.state.create(INTAKE, &row).await {
                Ok(_) => {}
                // Another caller recorded it in between.
                Err(rsh_store::StoreError::Constraint(_))
                    if self
                        .state
                        .get::<TripRow>(id)
                        .await
                        .map_err(store_error)?
                        .is_some() =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(store_error(e)),
            }
            // Planted → tripped, as the workers do; a retired token stays retired.
            if let Some(mut token) = self
                .state
                .get::<TokenRow>(trip.token_id)
                .await
                .map_err(store_error)?
                && token.record.state == RowState::Planted
            {
                token.record.state = RowState::Tripped;
                // A lost race leaves the state to whoever won it.
                if let Err(e) = self
                    .state
                    .update(INTAKE, &token.record, token.meta.revision)
                    .await
                {
                    tracing::warn!(error = %e, "honeytoken not marked tripped");
                }
            }
            Ok(true)
        })
    }

    fn find(&self, id: TokenTripId) -> BoxFuture<'_, Result<Option<TokenTrip>, StoreError>> {
        Box::pin(async move {
            let id = rsh_core::ids::Id::from_uuid(id.uuid())
                .map_err(|e| StoreError::Unavailable(format!("trip id: {e}")))?;
            let row = self.state.get::<TripRow>(id).await.map_err(store_error)?;
            Ok(row.and_then(|v| trip_of(&v.record)))
        })
    }

    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<TokenTrip>, StoreError>> {
        Box::pin(async move {
            if let Some((rows, next)) =
                page(self.state.as_ref(), &self.map, query, RowFilter::All).await?
            {
                let mut items = Vec::with_capacity(rows.len());
                for r in &rows {
                    if let Some(t) = trip_of(&decode(r)?) {
                        items.push(t);
                    }
                }
                return Ok(PageOut {
                    items,
                    next,
                    total: None,
                });
            }
            let mut rows = Vec::new();
            let mut q = StateQuery::new(u32::try_from(self.max_scan.min(1_000)).unwrap_or(1_000));
            q.descending = true;
            while rows.len() < self.max_scan {
                let page = self.state.list::<TripRow>(&q).await.map_err(store_error)?;
                let n = page.items.len();
                rows.extend(page.items);
                match page.next {
                    Some(after) if n > 0 => q.after = Some(after),
                    _ => break,
                }
            }
            rows.truncate(self.max_scan);
            let items = rows
                .iter()
                .filter_map(|v| trip_of(&v.record))
                .map(|t| (t.id.to_string(), t))
                .collect();
            Ok(select_rows(items, query))
        })
    }

    fn for_token(
        &self,
        token: HoneytokenId,
        limit: usize,
    ) -> BoxFuture<'_, Result<(Vec<TokenTrip>, u64), StoreError>> {
        Box::pin(async move {
            let by_token = Cond::Eq("token_id".into(), SqlValue::Uuid(token.uuid()));
            let total = self
                .state
                .count_rows(TripRow::TABLE, std::slice::from_ref(&by_token), false)
                .await
                .map_err(store_error)?;
            let max = self.state.limits().max_list_rows;
            let mut q = RowQuery::new(u32::try_from(limit.max(1)).unwrap_or(max).min(max));
            q.filter = RowFilter::Cond(by_token);
            q.sort = vec![RowSort::new("tripped_at", true)];
            q.id_descending = true;
            let page = self
                .state
                .query_rows(TripRow::TABLE, &q)
                .await
                .map_err(store_error)?;
            let mut out = Vec::with_capacity(page.rows.len());
            for r in &page.rows {
                if let Some(t) = trip_of(&decode(r)?) {
                    out.push(t);
                }
            }
            out.truncate(limit);
            Ok((out, total))
        })
    }
}
