//! The flat columns of the client SYN, derived from the event document.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../rsh-core/tests/common/mod.rs"]
#[allow(dead_code, clippy::all)]
mod core_samples;
#[path = "common/syn.rs"]
mod syn;

use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_core::Event;
use rsh_core::event::{ClientSynDetail, FlatRow, FlatValue, SynIpDetail};
use rsh_store::config::QueryLimits;
use rsh_store::events::pivot::layouts_query;
use rsh_store::events::{
    AggregateResult, ColumnRef, EventBatch, EventStore, Filter, MemoryEventStore, PreparedEvent,
    SearchQuery, SynFingerprint, SynMatch, TimeRange, TtlMatch,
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

fn connection(id: &str, change: impl FnOnce(&mut ClientSynDetail)) -> Event {
    let mut e = syn::event();
    e.event.id = Some(id.to_owned());
    let detail = e
        .rshoney
        .connection
        .as_mut()
        .unwrap()
        .client_syn
        .as_mut()
        .unwrap();
    change(detail);
    e
}

async fn memory_with(events: &[Event]) -> (MemoryEventStore, TimeRange) {
    let env = Arc::new(TestEnv::default());
    let store = MemoryEventStore::new(env, QueryLimits::default(), 1000);
    let (batch, rejected) = EventBatch::from_events(events, 1 << 20);
    assert!(rejected.is_empty(), "{rejected:?}");
    store.insert(&batch).await.unwrap();
    let at = events[0].timestamp;
    let range = TimeRange::new(
        at.checked_sub(Duration::from_secs(3600)).unwrap(),
        at.checked_add(Duration::from_secs(3600)).unwrap(),
    );
    (store, range)
}

async fn ids(store: &MemoryEventStore, q: &SearchQuery) -> Vec<String> {
    let mut found: Vec<String> = store
        .search(q)
        .await
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r.key)
        .collect();
    found.sort();
    found
}

fn ttl(value: u8) -> impl FnOnce(&mut ClientSynDetail) {
    move |d| d.ip.as_mut().unwrap().ttl = Some(value)
}

#[tokio::test]
async fn a_pivot_finds_the_same_stack_at_any_distance() {
    let at = |id: &str, t: u8| {
        let mut e = connection(id, ttl(t));
        // What changes from packet to packet takes no part.
        let d = e
            .rshoney
            .connection
            .as_mut()
            .unwrap()
            .client_syn
            .as_mut()
            .unwrap();
        d.seq = Some(u32::from(t));
        d.ip.as_mut().unwrap().id = Some(u16::from(t));
        d.timestamp = Some((u32::from(t), 0));
        e
    };
    let mut none = syn::event();
    none.event.id = Some("no-syn".into());
    none.rshoney.connection.as_mut().unwrap().client_syn = None;
    let events = [
        at("near", 63),
        at("far", 40),
        at("at-the-source", 64),
        at("other-stack-ttl", 127),
        at("bsd", 255),
        connection("other-layout", |d| d.layout = Some("M,N,W".into())),
        connection("other-window", |d| d.window = Some(8192)),
        connection("other-mss", |d| d.mss = Some(1400)),
        connection("no-df", |d| d.ip.as_mut().unwrap().df = Some(false)),
        connection("urgent", |d| d.urgent = Some(0)),
        connection("no-timestamp", |d| d.timestamp = None),
        none,
    ];
    let (store, range) = memory_with(&events).await;
    let near = SynFingerprint::from_event(&events[0]).unwrap();
    assert_eq!(near.initial_ttl(), Some(64));
    assert_eq!(
        near.signature(),
        "4:64:0:1460:65535,255:M,S,T,N,W:df,eol+,rsv,urg+"
    );

    let q = near.events_query(range, SynMatch::default(), 100);
    assert_eq!(
        ids(&store, &q).await,
        ["at-the-source", "far", "near", "no-timestamp"]
    );
    let exact = SynMatch {
        ttl: TtlMatch::Exact,
        ..SynMatch::default()
    };
    assert_eq!(
        ids(&store, &near.events_query(range, exact, 100)).await,
        ["near"]
    );
    let loose = SynMatch {
        ttl: TtlMatch::Any,
        mss: false,
        window: false,
    };
    assert_eq!(
        ids(&store, &near.events_query(range, loose, 100)).await,
        [
            "at-the-source",
            "bsd",
            "far",
            "near",
            "no-timestamp",
            "other-mss",
            "other-stack-ttl",
            "other-window"
        ]
    );
    // The stored row gives the fingerprint the event gave.
    let mut q = near.events_query(range, exact, 1);
    q.columns = Some(SynFingerprint::columns());
    let rows = store.search(&q).await.unwrap().rows;
    assert_eq!(SynFingerprint::from_row(&rows[0].row), Some(near.clone()));

    // Who else sent it, and what there is to start from.
    let sources = store
        .aggregate(&near.sources_query(range, SynMatch::default(), 10))
        .await
        .unwrap();
    let AggregateResult::Terms(terms) = sources else {
        panic!("{sources:?}");
    };
    assert_eq!(terms.iter().map(|t| t.count).sum::<u64>(), 4);
    let layouts = store.aggregate(&layouts_query(range, 10)).await.unwrap();
    let AggregateResult::Terms(terms) = layouts else {
        panic!("{layouts:?}");
    };
    assert_eq!(
        terms
            .iter()
            .map(|t| (t.key.clone(), t.count))
            .collect::<Vec<_>>(),
        [
            (FlatValue::String("M,S,T,N,W".into()), 10),
            (FlatValue::String("M,N,W".into()), 1)
        ]
    );
}

#[test]
fn a_syn_that_says_nothing_has_no_fingerprint() {
    assert_eq!(
        SynFingerprint::from_detail(&ClientSynDetail::default()),
        None
    );
    let mut e = syn::event();
    e.rshoney.connection.as_mut().unwrap().client_syn = None;
    assert_eq!(SynFingerprint::from_event(&e), None);
    assert_eq!(SynFingerprint::from_row(&FlatRow(Vec::new())), None);
}

prop_compose! {
    fn details()(
        ip in proptest::option::of((
            proptest::option::of(any::<u8>()),
            proptest::option::of(any::<u8>()),
            proptest::option::of(any::<bool>()),
            proptest::option::of("\\PC{0,8}"),
        )),
        window in proptest::option::of(any::<u16>()),
        mss in proptest::option::of(any::<u16>()),
        scale in proptest::option::of(any::<u8>()),
        sack in proptest::option::of(any::<bool>()),
        layout in proptest::option::of("\\PC{0,24}"),
        ecn in proptest::option::of(any::<bool>()),
        bad in proptest::option::of(any::<bool>()),
        eol in proptest::option::of(any::<bool>()),
        x2 in proptest::option::of(any::<u8>()),
        urgent in proptest::option::of(any::<u16>()),
    ) -> ClientSynDetail {
        ClientSynDetail {
            ip: ip.map(|(version, ttl, df, options)| SynIpDetail {
                version,
                ttl,
                df,
                options,
                ..Default::default()
            }),
            window,
            mss,
            window_scale: scale,
            sack_permitted: sack,
            layout,
            ecn_setup: ecn,
            options_malformed: bad,
            data_after_eol: eol,
            x2,
            urgent,
            ..Default::default()
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever a sender put in its SYN, its own event is one the pivot finds, and a signature
    /// is made without panicking.
    #[test]
    fn a_fingerprint_finds_its_own_event(
        detail in details(),
        ttl in 0..3_u8,
        mss in any::<bool>(),
        window in any::<bool>(),
    ) {
        let how = SynMatch {
            ttl: [TtlMatch::Initial, TtlMatch::Exact, TtlMatch::Any][usize::from(ttl)],
            mss,
            window,
        };
        let e = connection("own", |d| *d = detail.clone());
        let Some(fingerprint) = SynFingerprint::from_event(&e) else {
            return Ok(());
        };
        let _ = fingerprint.signature();
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let found = runtime.block_on(async {
            let (store, range) = memory_with(std::slice::from_ref(&e)).await;
            ids(&store, &fingerprint.events_query(range, how, 10)).await
        });
        prop_assert_eq!(found, ["own"]);
    }
}
