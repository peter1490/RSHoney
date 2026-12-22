//! The flat columns of the client SYN, derived from the event document.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../rsh-core/tests/common/mod.rs"]
#[allow(dead_code, clippy::all)]
mod core_samples;
#[path = "common/syn.rs"]
mod syn;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::TestEnv;
use rsh_core::event::{FlatRow, FlatValue};
use rsh_store::config::QueryLimits;
use rsh_store::events::{
    ColumnRef, EventBatch, EventStore, Filter, MemoryEventStore, PreparedEvent, SearchQuery,
    TimeRange,
};

#[test]
fn every_column_reads_its_field() {
    let p = PreparedEvent::prepare(&syn::event(), 1 << 20).unwrap();
    assert_eq!(p.derived.len(), ColumnRef::derived_columns().count());
    let got: Vec<(&str, FlatValue)> = ColumnRef::derived_columns()
        .map(ColumnRef::name)
        .zip(p.derived.clone())
        .collect();
    assert_eq!(got, syn::expected());
    // Each value fits its column, and the event's own columns are as before.
    for (c, v) in ColumnRef::derived_columns().zip(&p.derived) {
        let column = rsh_core::event::Column {
            name: c.name(),
            ty: c.ty(),
            nullable: true,
            low_cardinality: false,
            source: "",
            description: "",
        };
        assert!(v.fits(&column), "{}: {v:?}", c.name());
    }
    assert_eq!(p.row, syn::event().to_flat_row());
}

#[test]
fn events_without_a_readable_syn_have_nulls() {
    let mut without = syn::event();
    without.rshoney.connection.as_mut().unwrap().client_syn = None;
    // The key's name in attacker data is not a SYN.
    without.process = Some(rsh_core::event::Process {
        command_line: Some(r#"echo '"client_syn":{"window":1}'"#.into()),
        ..Default::default()
    });
    let p = PreparedEvent::prepare(&without, 1 << 20).unwrap();
    assert!(p.derived.iter().all(|v| *v == FlatValue::Null), "{p:?}");
    // A row whose document is not an event at all is still stored, with nulls.
    let mut row = syn::event().to_flat_row().0;
    for (name, v) in &mut row {
        if *name == "event_json" {
            *v = FlatValue::String(r#"{"rshoney":{"connection":{"client_syn":7}}}"#.into());
        }
    }
    let p = PreparedEvent::from_row(FlatRow(row), 1 << 20).unwrap();
    assert!(p.derived.iter().all(|v| *v == FlatValue::Null));
}

#[tokio::test]
async fn the_columns_are_searched_and_selected_by_name() {
    let env = Arc::new(TestEnv::default());
    let store = MemoryEventStore::new(env, QueryLimits::default(), 100);
    let with = syn::event();
    let mut without = syn::event();
    without.event.id = Some("no-syn".into());
    without.rshoney.connection.as_mut().unwrap().client_syn = None;
    let (batch, rejected) = EventBatch::from_events(&[with.clone(), without], 1 << 20);
    assert!(rejected.is_empty());
    store.insert(&batch).await.unwrap();
    let range = TimeRange::new(
        with.timestamp.checked_sub(Duration::from_secs(60)).unwrap(),
        with.timestamp.checked_add(Duration::from_secs(60)).unwrap(),
    );

    let q = SearchQuery::new(range, Filter::All, 10);
    let rows = store.search(&q).await.unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| r.row.0.len() == ColumnRef::event_column_count()),
        "the default projection is the event's columns"
    );

    let mut q = SearchQuery::new(
        range,
        Filter::eq("rshoney_connection_client_syn_layout", "M,S,T,N,W"),
        10,
    );
    q.columns = Some(
        syn::expected()
            .iter()
            .map(|(n, _)| (*n).to_owned())
            .collect(),
    );
    let rows = store.search(&q).await.unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].row.0, syn::expected());
}
