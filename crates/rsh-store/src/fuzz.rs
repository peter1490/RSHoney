//! Property tests of the crate-private paths that hostile input reaches: filter validation and
//! SQL compilation. Values are bound as parameters, so no input text may reach the SQL text.

use proptest::prelude::*;

use crate::config::QueryLimits;
use crate::events::query::{self, Cursor, Filter, Order, TimeRange, Value};
use crate::events::{columns::ColumnRef, sql};

/// A marker that cannot occur in generated SQL.
const MARK: &str = "\u{1}zq";

const COLUMNS: &[&str] = &[
    "user_name",
    "url_path",
    "url_original",
    "source_ip",
    "source_port",
    "timestamp",
    "event_dataset",
    "related_user",
    "rshoney_novelty",
    "event_json",
    "no_such_column",
    "user_name; DROP TABLE events",
    "",
];

fn value() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<String>().prop_map(|s| Value::String(format!("{MARK}{s}"))),
        any::<bool>().prop_map(Value::Bool),
        any::<u64>().prop_map(Value::from),
        any::<i64>().prop_map(|n| Value::Number(n.into())),
        any::<f64>().prop_map(|f| serde_json::Number::from_f64(f)
            .map_or(Value::Bool(false), Value::Number)),
    ]
}

fn column() -> impl Strategy<Value = String> {
    prop_oneof![
        6 => proptest::sample::select(COLUMNS).prop_map(str::to_owned),
        1 => any::<String>(),
    ]
}

fn leaf() -> impl Strategy<Value = Filter> {
    let text = any::<String>().prop_map(|s| format!("{MARK}{s}"));
    prop_oneof![
        Just(Filter::All),
        (column(), value()).prop_map(|(column, value)| Filter::Eq { column, value }),
        (column(), value()).prop_map(|(column, value)| Filter::Ne { column, value }),
        (column(), value()).prop_map(|(column, value)| Filter::Lt { column, value }),
        (column(), value()).prop_map(|(column, value)| Filter::Ge { column, value }),
        (column(), proptest::collection::vec(value(), 0..4))
            .prop_map(|(column, values)| Filter::In { column, values }),
        column().prop_map(|column| Filter::IsNull { column }),
        (column(), text.clone(), any::<bool>()).prop_map(|(column, value, case_insensitive)| {
            Filter::Contains {
                column,
                value,
                case_insensitive,
            }
        }),
        (column(), text.clone()).prop_map(|(column, value)| Filter::Prefix { column, value }),
        (column(), text.clone()).prop_map(|(column, value)| Filter::Has { column, value }),
        (column(), any::<String>()).prop_map(|(column, value)| Filter::Cidr { column, value }),
        text.prop_map(|value| Filter::Text { value }),
    ]
}

fn filter() -> impl Strategy<Value = Filter> {
    leaf().prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4)
                .prop_map(|filters| Filter::And { filters }),
            proptest::collection::vec(inner.clone(), 0..4)
                .prop_map(|filters| Filter::Or { filters }),
            inner.prop_map(|f| Filter::Not {
                filter: Box::new(f)
            }),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn hostile_filters_never_reach_sql_text(f in filter(), token in any::<String>()) {
        let limits = QueryLimits::default();
        let Ok(resolved) = query::validate_filter(&f, &limits) else { return Ok(()); };
        let range = TimeRange::new(
            rsh_core::Timestamp::from_unix_seconds(1_700_000_000).unwrap_or(rsh_core::Timestamp::UNIX_EPOCH),
            rsh_core::Timestamp::from_unix_seconds(1_700_086_400).unwrap_or(rsh_core::Timestamp::UNIX_EPOCH),
        );
        let after = Cursor::from_token(&token).ok();
        let cols: Vec<ColumnRef> = ColumnRef::event_columns().collect();
        let s = sql::search("events", true, &range, &resolved, &cols, Order::NewestFirst, after.as_ref(), 50);
        prop_assert!(!s.text.contains(MARK), "input reached the SQL text: {}", s.text);
        let d = sql::delete("events", &range, &resolved);
        prop_assert!(!d.text.contains(MARK));
    }

    #[test]
    fn filter_json_from_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(f) = serde_json::from_slice::<Filter>(&bytes) {
            let _ = query::validate_filter(&f, &QueryLimits::default());
        }
    }

    #[test]
    fn deep_filters_are_bounded(depth in 0usize..2_000) {
        let mut f = Filter::All;
        for _ in 0..depth {
            f = Filter::Not { filter: Box::new(f) };
        }
        let r = query::validate_filter(&f, &QueryLimits::default());
        prop_assert!(depth <= QueryLimits::default().max_filter_depth || r.is_err());
    }
}
