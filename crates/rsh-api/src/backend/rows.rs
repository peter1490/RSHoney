//! The API's list language on rsh-store's sorted row queries
//! ([`StateStore::query_rows`](rsh_store::state::StateStore::query_rows)).
//!
//! A [`RowMap`] names, for one list, the table column behind each catalogue field. A list
//! request whose every filter term, sort key and cursor maps onto columns is answered by the
//! database: filter, sort, keyset pagination and limit all pushed down, with the same
//! semantics as the in-memory evaluator ([`crate::list::eval`]):
//!
//! * text and keyword tests ignore case (Unicode full lower-casing on both sides);
//! * keyword and text sort keys compare lower-cased, then exactly; enumerations sort in their
//!   declared order; missing values sort last both ways; ties go by identifier in the last
//!   key's direction (identifiers are order-preserving, so string and UUID order agree);
//! * a multi-valued field matches when any element does, and sorts by its first element.
//!
//! A request that does not map ([`plan`] returns `None`) is answered another way by the
//! caller (a bounded scan evaluated in memory).

use std::net::IpAddr;

use ipnet::IpNet;
use rsh_store::state::query::{AggregateValue, RowAggregate};
use rsh_store::state::{
    Cond, RowCursor, RowFilter, RowQuery, RowSort, SortOrder, SqlType, SqlValue, StateStore,
    StoredRow, TableSpec, TextOp,
};
use serde_json::Value;
use uuid::Uuid;

use super::store_error;
use crate::list::filter::{Cmp, Filter, Predicate, parse_date};
use crate::list::{CursorPos, FieldSet, FieldType, ListQuery, SortSpec};
use crate::store::StoreError;

/// Reads and writes identifiers of a uuid column in their API text form.
#[derive(Clone, Copy)]
pub(crate) struct IdCodec {
    /// Text → uuid (`None`: not an identifier of this kind).
    pub parse: fn(&str) -> Option<Uuid>,
    /// Uuid → text.
    pub format: fn(Uuid) -> String,
}

/// The codec of rsh-core identifiers of kind `K`.
pub(crate) fn id_codec<K: rsh_core::ids::IdKind>() -> IdCodec {
    IdCodec {
        parse: |s| {
            s.trim()
                .parse::<rsh_core::ids::Id<K>>()
                .ok()
                .map(|i| i.uuid())
        },
        format: |u| {
            rsh_core::ids::Id::<K>::from_uuid(u)
                .map(|i| i.to_string())
                .unwrap_or_else(|_| u.to_string())
        },
    }
}

/// One catalogue field on one column.
#[derive(Clone, Copy)]
pub(crate) struct Col {
    /// Catalogue field name.
    pub field: &'static str,
    /// Column.
    pub column: &'static str,
    /// For uuid columns: the identifier form.
    pub id: Option<IdCodec>,
}

impl Col {
    /// A field on a column of the same type family.
    pub(crate) const fn new(field: &'static str, column: &'static str) -> Self {
        Self {
            field,
            column,
            id: None,
        }
    }
}

/// The columns of one list.
pub(crate) struct RowMap {
    /// Table.
    pub table: &'static TableSpec,
    /// Field → column.
    pub columns: Vec<Col>,
    /// Free-text pointers → text columns.
    pub free_text: Vec<(&'static str, &'static str)>,
    /// Row identifiers.
    pub id: IdCodec,
}

impl RowMap {
    fn column(&self, field: &str) -> Option<(Col, SqlType)> {
        let c = self.columns.iter().find(|c| c.field == field)?;
        Some((*c, self.table.column_type(c.column)?))
    }
}

const NOTHING: fn() -> RowFilter = || RowFilter::Not(Box::new(RowFilter::All));

fn text_filter(column: &str, ty: SqlType, p: &Predicate) -> Option<RowFilter> {
    if !matches!(ty, SqlType::Text | SqlType::TextArray) {
        return None;
    }
    Some(match p {
        Predicate::Exists if ty == SqlType::Text => RowFilter::and([
            RowFilter::Cond(Cond::NotNull(column.into())),
            RowFilter::Not(Box::new(RowFilter::text(column, TextOp::Equals, ""))),
        ]),
        // Writers keep no empty elements: an element exists.
        Predicate::Exists => RowFilter::text(column, TextOp::Contains, ""),
        Predicate::Equals(v) => RowFilter::text(column, TextOp::Equals, v.clone()),
        Predicate::Contains(v) => RowFilter::text(column, TextOp::Contains, v.clone()),
        Predicate::Glob(g) if g.anchored => {
            RowFilter::text(column, TextOp::Glob, g.pattern.clone())
        }
        Predicate::Glob(g) => RowFilter::text(column, TextOp::Glob, format!("*{}*", g.pattern)),
        Predicate::Ip(ip) => RowFilter::text(column, TextOp::Equals, ip.to_string()),
        _ => return None,
    })
}

fn number(cmp: Cmp, x: f64, column: &str) -> RowFilter {
    let c = column.to_owned();
    let int = |v: f64| -> Option<i64> {
        if v.is_finite() && v.abs() < 9.0e18 {
            #[allow(clippy::cast_possible_truncation)]
            Some(v as i64)
        } else {
            None
        }
    };
    let cond = match cmp {
        Cmp::Eq => {
            if x.fract() != 0.0 {
                return NOTHING();
            }
            int(x).map(|n| Cond::Eq(c, SqlValue::BigInt(n)))
        }
        Cmp::Gt => int(x.floor()).map(|n| Cond::Gt(c, SqlValue::BigInt(n))),
        Cmp::Ge => int(x.ceil()).map(|n| Cond::Ge(c, SqlValue::BigInt(n))),
        Cmp::Lt => int(x.ceil()).map(|n| Cond::Lt(c, SqlValue::BigInt(n))),
        Cmp::Le => int(x.floor()).map(|n| Cond::Le(c, SqlValue::BigInt(n))),
    };
    match cond {
        Some(c) => RowFilter::Cond(c),
        // Out of range: everything or nothing.
        None => {
            let below = x < 0.0;
            let all = matches!(
                (cmp, below),
                (Cmp::Gt | Cmp::Ge, true) | (Cmp::Lt | Cmp::Le, false)
            );
            if all {
                RowFilter::Cond(Cond::NotNull(column.into()))
            } else {
                NOTHING()
            }
        }
    }
}

fn compare(cmp: Cmp, column: &str, v: SqlValue) -> RowFilter {
    let c = column.to_owned();
    RowFilter::Cond(match cmp {
        Cmp::Eq => Cond::Eq(c, v),
        Cmp::Gt => Cond::Gt(c, v),
        Cmp::Ge => Cond::Ge(c, v),
        Cmp::Lt => Cond::Lt(c, v),
        Cmp::Le => Cond::Le(c, v),
    })
}

fn term(map: &RowMap, col: Col, ty: SqlType, p: &Predicate) -> Option<RowFilter> {
    let column = col.column;
    match ty {
        SqlType::Text | SqlType::TextArray => text_filter(column, ty, p),
        SqlType::Uuid => {
            let codec = col.id.unwrap_or(map.id);
            match p {
                Predicate::Exists => Some(RowFilter::Cond(Cond::NotNull(column.into()))),
                Predicate::Equals(v) => Some(match (codec.parse)(v) {
                    Some(u) => RowFilter::Cond(Cond::Eq(column.into(), SqlValue::Uuid(u))),
                    None => NOTHING(),
                }),
                _ => None,
            }
        }
        SqlType::BigInt => match p {
            Predicate::Exists => Some(RowFilter::Cond(Cond::NotNull(column.into()))),
            Predicate::Number(cmp, x) => Some(number(*cmp, *x, column)),
            _ => None,
        },
        SqlType::Double => match p {
            Predicate::Exists => Some(RowFilter::Cond(Cond::NotNull(column.into()))),
            Predicate::Number(cmp, x) if x.is_finite() => {
                Some(compare(*cmp, column, SqlValue::Double(*x)))
            }
            _ => None,
        },
        SqlType::Timestamp => match p {
            Predicate::Exists => Some(RowFilter::Cond(Cond::NotNull(column.into()))),
            Predicate::Date(cmp, t) => Some(compare(*cmp, column, SqlValue::Timestamp(*t))),
            _ => None,
        },
        SqlType::Inet => match p {
            Predicate::Exists => Some(RowFilter::Cond(Cond::NotNull(column.into()))),
            Predicate::Ip(ip) => Some(RowFilter::Cond(Cond::Eq(
                column.into(),
                SqlValue::Inet(IpNet::from(*ip)),
            ))),
            Predicate::Cidr(ip, len) => Some(match IpNet::new(*ip, *len) {
                Ok(n) => RowFilter::Cond(Cond::Within(column.into(), n.trunc())),
                Err(_) => NOTHING(),
            }),
            Predicate::Equals(v) => Some(match v.parse::<IpAddr>() {
                Ok(ip) => RowFilter::Cond(Cond::Eq(column.into(), SqlValue::Inet(IpNet::from(ip)))),
                Err(_) => NOTHING(),
            }),
            _ => None,
        },
        SqlType::Bool => match p {
            Predicate::Exists => Some(RowFilter::Cond(Cond::NotNull(column.into()))),
            Predicate::Bool(b) => {
                Some(RowFilter::Cond(Cond::Eq(column.into(), SqlValue::Bool(*b))))
            }
            _ => None,
        },
        SqlType::Json | SqlType::Bytes => None,
    }
}

/// The filter on the table's columns, or `None` when some term has no column.
pub(crate) fn filter(map: &RowMap, set: &FieldSet, f: &Filter) -> Option<RowFilter> {
    Some(match f {
        Filter::And(v) => RowFilter::And(
            v.iter()
                .map(|x| filter(map, set, x))
                .collect::<Option<Vec<_>>>()?,
        ),
        Filter::Or(v) => RowFilter::Or(
            v.iter()
                .map(|x| filter(map, set, x))
                .collect::<Option<Vec<_>>>()?,
        ),
        Filter::Not(x) => RowFilter::Not(Box::new(filter(map, set, x)?)),
        Filter::Term(t) => match t.field {
            Some(i) => {
                let def = set.at(i)?;
                let (col, ty) = map.column(&def.name)?;
                term(map, col, ty, &t.predicate)?
            }
            None => {
                let mut alts = Vec::new();
                for p in &set.free_text {
                    let (_, column) = map.free_text.iter().find(|(ptr, _)| ptr == p)?;
                    let ty = map.table.column_type(column)?;
                    alts.push(text_filter(column, ty, &t.predicate)?);
                }
                RowFilter::Or(alts)
            }
        },
    })
}

/// The sort keys and the direction of the identifier tie-break.
pub(crate) fn sort(map: &RowMap, set: &FieldSet, s: &SortSpec) -> Option<(Vec<RowSort>, bool)> {
    let mut out = Vec::with_capacity(s.keys.len());
    for k in &s.keys {
        let def = set.at(k.field)?;
        let (col, ty) = map.column(&def.name)?;
        let order = match (&def.values, def.ty, ty) {
            (Some(values), _, SqlType::Text) => SortOrder::Ranked(values.clone()),
            (Some(_), _, _) => return None,
            (None, FieldType::Keyword | FieldType::Text, SqlType::Text | SqlType::TextArray) => {
                SortOrder::CaseInsensitive
            }
            (None, FieldType::Keyword | FieldType::Text, SqlType::Uuid) => SortOrder::Natural,
            (None, FieldType::Keyword | FieldType::Text, _) => return None,
            (None, FieldType::Number, SqlType::BigInt | SqlType::Double)
            | (None, FieldType::Date, SqlType::Timestamp)
            | (None, FieldType::Ip, SqlType::Inet)
            | (None, FieldType::Boolean, SqlType::Bool) => SortOrder::Natural,
            _ => return None,
        };
        out.push(RowSort {
            column: col.column.to_owned(),
            descending: k.descending,
            order,
        });
    }
    let id_desc = s.keys.last().is_some_and(|k| k.descending);
    Some((out, id_desc))
}

fn invalid_cursor() -> StoreError {
    StoreError::InvalidQuery("the cursor does not match this list".into())
}

/// A cursor issued by [`cursor_out`] read back.
pub(crate) fn cursor_in(
    map: &RowMap,
    set: &FieldSet,
    s: &SortSpec,
    pos: &CursorPos,
) -> Result<RowCursor, StoreError> {
    let id = (map.id.parse)(&pos.id).ok_or_else(invalid_cursor)?;
    let mut values = Vec::with_capacity(s.keys.len());
    for (k, v) in s.keys.iter().zip(&pos.keys) {
        let def = set.at(k.field).ok_or_else(invalid_cursor)?;
        let (col, ty) = map.column(&def.name).ok_or_else(invalid_cursor)?;
        let sv = match (ty, v) {
            (_, Value::Null) => SqlValue::Null,
            (SqlType::Text | SqlType::TextArray, Value::String(s)) => SqlValue::Text(s.clone()),
            (SqlType::BigInt, Value::Number(n)) => {
                SqlValue::BigInt(n.as_i64().ok_or_else(invalid_cursor)?)
            }
            (SqlType::Double, Value::Number(n)) => {
                SqlValue::Double(n.as_f64().ok_or_else(invalid_cursor)?)
            }
            (SqlType::Timestamp, Value::String(s)) => {
                SqlValue::Timestamp(parse_date(s).ok_or_else(invalid_cursor)?)
            }
            (SqlType::Inet, Value::String(s)) => {
                let n = s
                    .parse::<IpNet>()
                    .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| invalid_cursor())?;
                SqlValue::Inet(n)
            }
            (SqlType::Bool, Value::Bool(b)) => SqlValue::Bool(*b),
            (SqlType::Uuid, Value::String(s)) => {
                let codec = col.id.unwrap_or(map.id);
                SqlValue::Uuid((codec.parse)(s).ok_or_else(invalid_cursor)?)
            }
            _ => return Err(invalid_cursor()),
        };
        values.push(sv);
    }
    if values.len() != s.keys.len() {
        return Err(invalid_cursor());
    }
    Ok(RowCursor { values, id })
}

/// A store cursor in the API's form.
pub(crate) fn cursor_out(map: &RowMap, set: &FieldSet, s: &SortSpec, c: &RowCursor) -> CursorPos {
    let keys = s
        .keys
        .iter()
        .zip(&c.values)
        .map(|(k, v)| match v {
            SqlValue::Null => Value::Null,
            SqlValue::Text(t) => Value::String(t.clone()),
            SqlValue::BigInt(n) => Value::from(*n),
            SqlValue::Double(f) => {
                serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number)
            }
            SqlValue::Bool(b) => Value::Bool(*b),
            SqlValue::Timestamp(t) => Value::String(t.to_string()),
            SqlValue::Inet(n) => Value::String(n.addr().to_string()),
            SqlValue::Uuid(u) => {
                let codec = set
                    .at(k.field)
                    .and_then(|d| map.column(&d.name))
                    .and_then(|(c, _)| c.id)
                    .unwrap_or(map.id);
                Value::String((codec.format)(*u))
            }
            SqlValue::TextArray(a) => a.first().map_or(Value::Null, |x| Value::String(x.clone())),
            SqlValue::Json(_) | SqlValue::Bytes(_) => Value::Null,
        })
        .collect();
    CursorPos {
        keys,
        id: (map.id.format)(c.id),
    }
}

/// A row query for `query` with `extra` constraints, or `None` when the request does not map.
pub(crate) fn plan(
    map: &RowMap,
    query: &ListQuery,
    extra: RowFilter,
    max_rows: u32,
) -> Result<Option<RowQuery>, StoreError> {
    let set = query.fields;
    let f = match &query.filter {
        None => RowFilter::All,
        Some(f) => match filter(map, set, f) {
            Some(x) => x,
            None => return Ok(None),
        },
    };
    let Some((sort, id_descending)) = sort(map, set, &query.sort) else {
        return Ok(None);
    };
    let after = match &query.after {
        Some(p) => Some(cursor_in(map, set, &query.sort, p)?),
        None => None,
    };
    let limit = u32::try_from(query.limit.max(1))
        .unwrap_or(u32::MAX)
        .min(max_rows);
    Ok(Some(RowQuery {
        filter: RowFilter::and([f, extra]),
        sort,
        id_descending,
        after,
        include_deleted: false,
        limit,
    }))
}

/// How many live rows match `query`: `None` when it does not map onto the table or the store
/// does not count. For tables small enough that counting is cheap.
pub(crate) async fn total(
    state: &dyn StateStore,
    map: &RowMap,
    query: &ListQuery,
    extra: RowFilter,
) -> Result<Option<u64>, StoreError> {
    let Some(q) = plan(map, query, extra, state.limits().max_list_rows)? else {
        return Ok(None);
    };
    match state
        .aggregate_rows(map.table, &q.filter, false, &RowAggregate::Count)
        .await
    {
        Ok(AggregateValue::Count(n)) => Ok(Some(n)),
        Ok(_) => Ok(None),
        Err(e) => {
            tracing::warn!(error = %e, table = map.table.name, "rows not counted");
            Ok(None)
        }
    }
}

/// One page of rows for `query`, or `None` when it does not map onto the table.
pub(crate) async fn page(
    state: &dyn StateStore,
    map: &RowMap,
    query: &ListQuery,
    extra: RowFilter,
) -> Result<Option<(Vec<StoredRow>, Option<CursorPos>)>, StoreError> {
    let max = state.limits().max_list_rows;
    let Some(q) = plan(map, query, extra, max)? else {
        return Ok(None);
    };
    let page = state.query_rows(map.table, &q).await.map_err(store_error)?;
    // A page cut by the store's limit below the requested size still continues.
    let next = page
        .next
        .as_ref()
        .map(|c| cursor_out(map, query.fields, &query.sort, c));
    Ok(Some((page.rows, next)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_store::state::{AlertDetails, Entity};

    fn map() -> RowMap {
        RowMap {
            table: AlertDetails::TABLE,
            columns: vec![
                Col::new("severity", "severity"),
                Col::new("count", "occurrences"),
                Col::new("ip", "source_ip"),
            ],
            free_text: vec![("/title", "title")],
            id: id_codec::<rsh_core::ids::kind::Alert>(),
        }
    }

    #[test]
    fn integer_bounds_follow_the_comparator() {
        let m = map();
        let f = term(
            &m,
            Col::new("count", "occurrences"),
            SqlType::BigInt,
            &Predicate::Number(Cmp::Gt, 2.5),
        );
        assert_eq!(
            f,
            Some(RowFilter::Cond(Cond::Gt(
                "occurrences".into(),
                SqlValue::BigInt(2)
            )))
        );
        let f = term(
            &m,
            Col::new("count", "occurrences"),
            SqlType::BigInt,
            &Predicate::Number(Cmp::Eq, 2.5),
        );
        assert_eq!(f, Some(NOTHING()));
        let f = number(Cmp::Lt, 1e30, "occurrences");
        assert_eq!(f, RowFilter::Cond(Cond::NotNull("occurrences".into())));
        let f = number(Cmp::Gt, 1e30, "occurrences");
        assert_eq!(f, NOTHING());
    }

    #[test]
    fn identifiers_round_trip() {
        let c = id_codec::<rsh_core::ids::kind::Alert>();
        let id = rsh_core::ids::Id::<rsh_core::ids::kind::Alert>::from_uuid(Uuid::from_u128(
            0x0190_0000_0000_7000_8000_0000_0000_0001,
        ))
        .unwrap();
        assert_eq!((c.parse)(&id.to_string()), Some(id.uuid()));
        assert_eq!((c.format)(id.uuid()), id.to_string());
        assert_eq!((c.parse)("' OR 1=1 --"), None);
    }
}
