//! Conformance of [`EventStore`] implementations, with absolute expectations (the ClickHouse
//! integration test additionally compares the two backends on larger generated data).
//!
//! The suite writes 40 events two days before `now`, from source addresses unique to the run
//! (`2001:db8:<nonce>::/64`), and scopes every query to that block, so it can run against a
//! shared database.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use futures::StreamExt;
use rsh_base::Env;
use rsh_core::event::{DecoyBlock, Endpoint, FlatValue, SessionBlock, Url, User};
use rsh_core::{Dataset, Event, Timestamp};

use super::{Failure, Outcome, ctx, ensure};
use crate::error::StoreError;
use crate::events::{
    AggregateQuery, AggregateResult, Aggregation, DeleteRequest, DimFilter, EventBatch, EventStore,
    ExportQuery, Filter, MetricValue, Order, Rollup, RollupQuery, SearchQuery, SessionListQuery,
    SessionMinimums, SessionOrder, TailQuery, TimeRange, Value,
};

const N: usize = 40;
const HOSTILE_PATH: &str = "' OR 1=1 --";
const WILDCARD_PATH: &str = "%_";
/// Upper-case letters outside ASCII, with a final sigma.
const UNICODE_PATH: &str = "/ÉCOLE/ΣΟΦΟΣ";

/// Values that must be harmless in every filter position.
const HOSTILE: &[&str] = &[
    "'",
    "\\",
    "\\'",
    "'; DROP TABLE events; --",
    "{p0:String}",
    "%",
    "_",
    "\t\n",
    "\u{202e}x",
    "\\N",
    "NULL",
    "",
];

struct Run {
    a: u16,
    b: u16,
    base: Timestamp,
    range: TimeRange,
    scope: Filter,
}

impl Run {
    fn ip(&self, n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, self.a, self.b, 0, 0, 0, n))
    }
    fn scoped(&self, f: Filter) -> Filter {
        Filter::and([self.scope.clone(), f])
    }
    fn at(&self, minutes: u64) -> Timestamp {
        self.base
            .checked_add(Duration::from_secs(minutes * 60))
            .unwrap_or(self.base)
    }
}

/// The events of a run. Even indexes are HTTP, odd SSH; `i % 3` picks the user name (root,
/// admin, none); `i % 4` the source address; every tenth event has no id.
fn events(run: &Run, nonce: &str) -> Vec<Event> {
    (0..N)
        .map(|i| {
            let dataset = if i % 2 == 0 {
                Dataset::Http
            } else {
                Dataset::Ssh
            };
            let mut e = Event::new(run.at(i as u64), dataset);
            e.event.id = (i % 10 != 9).then(|| format!("conf-{nonce}-{i:03}"));
            e.source = Some(Endpoint {
                ip: Some(run.ip(u16::try_from(i % 4 + 1).unwrap_or(1))),
                port: Some(u16::try_from(1000 + i).unwrap_or(1000)),
                ..Default::default()
            });
            e.user = match i % 3 {
                0 => Some(User {
                    name: Some("root".into()),
                    ..Default::default()
                }),
                1 => Some(User {
                    name: Some("admin".into()),
                    ..Default::default()
                }),
                _ => None,
            };
            if i % 2 == 0 {
                let path = match i {
                    4 => HOSTILE_PATH.to_owned(),
                    6 => WILDCARD_PATH.to_owned(),
                    8 => UNICODE_PATH.to_owned(),
                    _ => format!("/p{}", i % 5),
                };
                e.url = Some(Url {
                    original: Some(format!("http://decoy.example{path}")),
                    path: Some(path),
                    ..Default::default()
                });
            }
            e
        })
        .collect()
}

/// Runs every check. `now` is the store's current time.
pub async fn run(store: &dyn EventStore, env: &dyn Env, now: Timestamp) -> Outcome {
    let nonce: [u8; 4] = rsh_base::random_array(env);
    let a = u16::from_be_bytes([nonce[0], nonce[1]]);
    let b = u16::from_be_bytes([nonce[2], nonce[3]]);
    let two_days_ago = now
        .checked_sub(Duration::from_secs(2 * 86_400))
        .ok_or_else(|| Failure("now too early".into()))?;
    let hour = two_days_ago.unix_seconds().div_euclid(3_600) * 3_600;
    let base = Timestamp::from_unix_seconds(hour).ok_or_else(|| Failure("base".into()))?;
    let end = base
        .checked_add(Duration::from_secs(3_600))
        .ok_or_else(|| Failure("end".into()))?;
    let run = Run {
        a,
        b,
        base,
        range: TimeRange::new(base, end),
        scope: Filter::Cidr {
            column: "source_ip".into(),
            value: format!("2001:db8:{a:x}:{b:x}::/64"),
        },
    };
    let nonce = hex::encode(nonce);
    let evs = events(&run, &nonce);
    let (batch, rejected) = EventBatch::from_events(&evs, 1 << 20);
    ensure!(rejected.is_empty(), "events rejected: {rejected:?}");
    store.insert(&batch).await.map_err(ctx("insert"))?;
    store.insert(&batch).await.map_err(ctx("insert again"))?;
    // The same events in another batch (different token) are still stored once for reads.
    let (half, _) = EventBatch::from_events(evs.get(..N / 2).unwrap_or_default(), 1 << 20);
    store.insert(&half).await.map_err(ctx("insert subset"))?;

    counts(store, &run).await?;
    paging(store, &run).await?;
    aggregations(store, &run).await?;
    hostile(store, &run).await?;
    invalid(store, &run).await?;
    export_and_tail(store, &run).await?;
    rollups(store, &run).await?;
    deletion(store, &run).await?;
    session_lists(store, &run, &nonce).await?;
    Ok(())
}

/// Sessions of their own block (`…:<b+1>::/64`), listed from the daily roll-up: every order
/// both ways, the filters, and pages of one and two.
async fn session_lists(store: &dyn EventStore, run: &Run, nonce: &str) -> Outcome {
    let other = run.b.wrapping_add(1);
    let ip = |k: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, run.a, other, 0, 0, 0, k));
    let block = format!("2001:db8:{:x}:{other:x}::/64", run.a);
    let session = |k: u16| format!("conf-{nonce}-s{k}");
    // (session, decoy, datasets by minute, score)
    type Planned = (u16, &'static str, &'static [(u64, Dataset)], Option<f64>);
    const H: Dataset = Dataset::Http;
    const C: Dataset = Dataset::Command;
    const P: Dataset = Dataset::Credential;
    let planned: [Planned; 6] = [
        (1, "dcy-a", &[(10, H)], Some(0.9)),
        (2, "dcy-b", &[(20, H), (21, H), (22, C)], Some(0.5)),
        (3, "dcy-a", &[(30, H), (31, P), (32, P)], None),
        (4, "dcy-b", &[(40, H), (41, C)], Some(0.5)),
        (
            5,
            "dcy-a",
            &[(50, H), (51, H), (52, H), (53, H), (54, H)],
            None,
        ),
        (6, "dcy-b", &[(54, H)], Some(0.1)),
    ];
    let mut events = Vec::new();
    for (k, decoy, at, score) in planned {
        for (n, (minute, dataset)) in at.iter().enumerate() {
            let mut e = Event::new(run.at(*minute), *dataset);
            e.event.id = Some(format!("conf-{nonce}-s{k}-{n}"));
            e.source = Some(Endpoint {
                ip: Some(ip(k)),
                ..Default::default()
            });
            e.rshoney.session = Some(SessionBlock {
                id: Some(session(k)),
                ..Default::default()
            });
            e.rshoney.decoy = Some(DecoyBlock {
                id: Some(decoy.into()),
                ..Default::default()
            });
            e.rshoney.novelty = score;
            events.push(e);
        }
    }
    let (batch, rejected) = EventBatch::from_events(&events, 1 << 20);
    ensure!(rejected.is_empty(), "events rejected: {rejected:?}");
    store.insert(&batch).await.map_err(ctx("insert sessions"))?;
    let day = run.base.unix_seconds().div_euclid(86_400) * 86_400;
    let days = TimeRange::new(
        Timestamp::from_unix_seconds(day).ok_or_else(|| Failure("day".into()))?,
        Timestamp::from_unix_seconds(day + 86_400).ok_or_else(|| Failure("day".into()))?,
    );
    store.rebuild_rollups(&days).await.map_err(ctx("rebuild"))?;
    let mut base = SessionListQuery::new(days, 50);
    base.source = Some(block.parse().map_err(|_| Failure("block".into()))?);

    let orders = [
        (SessionOrder::LastSeen, false, [5u16, 6, 4, 3, 2, 1]),
        (SessionOrder::LastSeen, true, [1, 2, 3, 4, 5, 6]),
        (SessionOrder::Events, false, [5, 2, 3, 4, 1, 6]),
        (SessionOrder::Events, true, [1, 6, 4, 2, 3, 5]),
        (SessionOrder::CredentialAttempts, false, [3, 1, 2, 4, 5, 6]),
        (SessionOrder::Commands, false, [2, 4, 1, 3, 5, 6]),
        (SessionOrder::Novelty, false, [1, 2, 4, 6, 3, 5]),
        (SessionOrder::Novelty, true, [3, 5, 6, 2, 4, 1]),
    ];
    for (order, ascending, expected) in orders {
        let mut q = base.clone();
        q.order = order;
        q.ascending = ascending;
        let expected: Vec<String> = expected.iter().map(|k| session(*k)).collect();
        for limit in [1, 2, 50] {
            q.limit = limit;
            let got = listed(store, q.clone()).await?;
            ensure!(
                got == expected,
                "{order:?} ascending={ascending} by {limit}: {got:?}"
            );
        }
    }

    let first = store.session_list(&base).await.map_err(ctx("list"))?;
    let s3 = first
        .items
        .iter()
        .find(|s| s.session_id == session(3))
        .ok_or_else(|| Failure("s3 missing".into()))?;
    ensure!(
        (s3.events, s3.credential_attempts, s3.commands) == (3, 2, 0)
            && s3.decoy_id == "dcy-a"
            && s3.source_ip == ip(3).to_string()
            && s3.first_seen == Some(run.at(30))
            && s3.last_seen == Some(run.at(32))
            && s3.max_novelty.is_none(),
        "figures of a session: {s3:?}"
    );

    let filtered = |change: fn(&mut SessionListQuery)| {
        let mut q = base.clone();
        change(&mut q);
        q
    };
    let commands = filtered(|q| {
        q.at_least = SessionMinimums {
            commands: 1,
            ..SessionMinimums::default()
        }
    });
    let mut before = base.clone();
    before.active_before = Some(run.at(40));
    let mut named = base.clone();
    named.sessions = vec![session(2), session(6)];
    let decoy = filtered(|q| q.decoys = vec!["dcy-a".into()]);
    let mut host = base.clone();
    host.source = Some(ip(4).into());
    let busy = filtered(|q| {
        q.at_least = SessionMinimums {
            events: 3,
            credential_attempts: 1,
            ..SessionMinimums::default()
        }
    });
    for (what, q, expected) in [
        ("commands", commands, vec![4u16, 2]),
        ("before", before, vec![3, 2, 1]),
        ("named", named, vec![6, 2]),
        ("decoy", decoy, vec![5, 3, 1]),
        ("one address", host, vec![4]),
        ("two minimums", busy, vec![3]),
    ] {
        let expected: Vec<String> = expected.iter().map(|k| session(*k)).collect();
        let got = listed(store, q).await?;
        ensure!(got == expected, "filter {what}: {got:?}");
    }

    let mut q = base.clone();
    q.limit = 2;
    let page = store.session_list(&q).await.map_err(ctx("page"))?;
    q.after = page.next;
    q.order = SessionOrder::Events;
    ensure!(
        matches!(store.session_list(&q).await, Err(StoreError::Invalid(_))),
        "a cursor of another order is refused"
    );
    q.after = None;
    q.limit = 0;
    ensure!(store.session_list(&q).await.is_err(), "limit 0");

    store
        .delete(&DeleteRequest {
            range: run.range,
            filter: Filter::Cidr {
                column: "source_ip".into(),
                value: block,
            },
        })
        .await
        .map_err(ctx("cleanup sessions"))?;
    store
        .rebuild_rollups(&days)
        .await
        .map_err(ctx("rebuild after sessions"))?;
    Ok(())
}

/// The session ids of every page of `q`.
async fn listed(store: &dyn EventStore, mut q: SessionListQuery) -> Result<Vec<String>, Failure> {
    let mut out = Vec::new();
    for _ in 0..100 {
        let page = store.session_list(&q).await.map_err(ctx("session list"))?;
        ensure!(
            page.items.len() <= q.limit as usize,
            "a page over its limit"
        );
        out.extend(page.items.into_iter().map(|s| s.session_id));
        match page.next {
            Some(next) => q.after = Some(next),
            None => return Ok(out),
        }
    }
    Err(Failure("the pages do not end".into()))
}

async fn count(store: &dyn EventStore, run: &Run, f: Filter) -> Result<u64, Failure> {
    let q = AggregateQuery {
        range: run.range,
        filter: run.scoped(f),
        aggregation: Aggregation::Count,
    };
    match store.aggregate(&q).await.map_err(ctx("count"))? {
        AggregateResult::Count(n) => Ok(n),
        other => Err(Failure(format!("count returned {other:?}"))),
    }
}

fn s(column: &str, value: &str) -> (String, Value) {
    (column.to_owned(), Value::String(value.to_owned()))
}

async fn counts(store: &dyn EventStore, run: &Run) -> Outcome {
    let n = |x: usize| u64::try_from(x).unwrap_or(0);
    let checks: Vec<(&str, Filter, usize)> = vec![
        ("all, after re-inserts", Filter::All, N),
        (
            "dataset",
            Filter::eq("event_dataset", "rshoney.http"),
            N / 2,
        ),
        ("eq root", Filter::eq("user_name", "root"), 14),
        ("eq admin", Filter::eq("user_name", "admin"), 13),
        (
            "is null",
            Filter::IsNull {
                column: "user_name".into(),
            },
            13,
        ),
        (
            "not null",
            Filter::NotNull {
                column: "user_name".into(),
            },
            27,
        ),
        (
            "not eq matches nulls",
            Filter::negate(Filter::eq("user_name", "root")),
            26,
        ),
        (
            "ne excludes nulls",
            {
                let (column, value) = s("user_name", "root");
                Filter::Ne { column, value }
            },
            13,
        ),
        (
            "in addresses",
            Filter::is_in("source_ip", [run.ip(1).to_string(), run.ip(2).to_string()]),
            20,
        ),
        (
            "ge timestamp",
            Filter::Ge {
                column: "timestamp".into(),
                value: Value::String(run.at(20).to_string()),
            },
            20,
        ),
        (
            "lt port",
            Filter::Lt {
                column: "source_port".into(),
                value: Value::from(1010u64),
            },
            10,
        ),
        (
            "contains, literal quote",
            Filter::Contains {
                column: "url_path".into(),
                value: "OR 1=1".into(),
                case_insensitive: false,
            },
            1,
        ),
        (
            "contains, case-insensitive",
            Filter::Contains {
                column: "url_path".into(),
                value: "or 1=1".into(),
                case_insensitive: true,
            },
            1,
        ),
        (
            "contains, case-insensitive beyond ASCII",
            Filter::Contains {
                column: "url_path".into(),
                value: "école/σοφος".into(),
                case_insensitive: true,
            },
            1,
        ),
        (
            "contains, case-insensitive, upper-case needle beyond ASCII",
            Filter::Contains {
                column: "url_path".into(),
                value: "Éco".into(),
                case_insensitive: true,
            },
            1,
        ),
        (
            "contains, case-sensitive beyond ASCII",
            Filter::Contains {
                column: "url_path".into(),
                value: "école".into(),
                case_insensitive: false,
            },
            0,
        ),
        (
            "contains, wildcards literal",
            Filter::Contains {
                column: "url_path".into(),
                value: "%_".into(),
                case_insensitive: false,
            },
            1,
        ),
        (
            "prefix",
            Filter::Prefix {
                column: "url_path".into(),
                value: "/p1".into(),
            },
            3,
        ),
        (
            "prefix, wildcard literal",
            Filter::Prefix {
                column: "url_path".into(),
                value: "%".into(),
            },
            1,
        ),
        ("free text", Filter::text("DECOY.EXAMPLE' or"), 1),
        (
            "or",
            Filter::or([
                Filter::eq("user_name", "root"),
                Filter::eq("user_name", "admin"),
            ]),
            27,
        ),
        ("empty or", Filter::or([]), 0),
        ("empty and", Filter::and([]), N),
        (
            "cidr of one address",
            Filter::Cidr {
                column: "source_ip".into(),
                value: format!("{}/128", run.ip(3)),
            },
            10,
        ),
    ];
    for (what, f, expected) in checks {
        let got = count(store, run, f).await?;
        ensure!(
            got == n(expected),
            "{what}: {got} rows, expected {expected}"
        );
    }
    Ok(())
}

async fn paging(store: &dyn EventStore, run: &Run) -> Outcome {
    for order in [Order::NewestFirst, Order::OldestFirst] {
        let mut q = SearchQuery::new(run.range, run.scope.clone(), 7);
        q.order = order;
        q.columns = Some(vec!["event_id".into(), "source_ip".into()]);
        let mut keys = Vec::new();
        let mut times = Vec::new();
        for _ in 0..20 {
            let page = store.search(&q).await.map_err(ctx("search"))?;
            ensure!(page.rows.len() <= 7, "page size");
            for r in &page.rows {
                ensure!(
                    r.row.get("event_id").is_some() && r.row.get("url_path").is_none(),
                    "only the requested columns"
                );
                keys.push(r.key.clone());
                times.push(r.timestamp);
            }
            match page.next {
                Some(c) => q.after = Some(c),
                None => break,
            }
        }
        ensure!(keys.len() == N, "{order:?}: {} rows paged", keys.len());
        let mut unique = keys.clone();
        unique.sort();
        unique.dedup();
        ensure!(unique.len() == N, "{order:?}: duplicates across pages");
        let sorted = match order {
            Order::NewestFirst => times.windows(2).all(|w| w[0] >= w[1]),
            Order::OldestFirst => times.windows(2).all(|w| w[0] <= w[1]),
        };
        ensure!(sorted, "{order:?}: rows out of order");
        ensure!(
            keys.iter().filter(|k| k.starts_with("h:")).count() == N / 10,
            "events without id get content keys"
        );
    }
    // Every stored document parses back to the event that was written.
    let q = SearchQuery::new(
        run.range,
        run.scoped(Filter::Prefix {
            column: "url_path".into(),
            value: "' OR".into(),
        }),
        10,
    );
    let page = store.search(&q).await.map_err(ctx("search hostile"))?;
    let row = page
        .rows
        .first()
        .ok_or_else(|| Failure("hostile row missing".into()))?;
    let event = row.event().map_err(ctx("parse event_json"))?;
    ensure!(
        event.url.and_then(|u| u.path).as_deref() == Some(HOSTILE_PATH),
        "hostile path round trip"
    );
    Ok(())
}

async fn aggregations(store: &dyn EventStore, run: &Run) -> Outcome {
    let agg = |aggregation| AggregateQuery {
        range: run.range,
        filter: run.scope.clone(),
        aggregation,
    };
    let r = store
        .aggregate(&agg(Aggregation::CountDistinct {
            column: "source_ip".into(),
        }))
        .await
        .map_err(ctx("distinct"))?;
    ensure!(r == AggregateResult::Distinct(4), "distinct sources: {r:?}");
    let r = store
        .aggregate(&agg(Aggregation::TopN {
            column: "user_name".into(),
            limit: 3,
        }))
        .await
        .map_err(ctx("top"))?;
    let AggregateResult::Terms(terms) = r else {
        return Err(Failure(format!("top returned {r:?}")));
    };
    let got: Vec<(FlatValue, u64)> = terms.into_iter().map(|t| (t.key, t.count)).collect();
    let expected = vec![
        (FlatValue::String("root".into()), 14),
        (FlatValue::String("admin".into()), 13),
        (FlatValue::Null, 13),
    ];
    ensure!(got == expected, "top user names: {got:?}");
    let r = store
        .aggregate(&agg(Aggregation::Histogram {
            interval_seconds: 600,
            split_by: None,
        }))
        .await
        .map_err(ctx("histogram"))?;
    let AggregateResult::Histogram { buckets, truncated } = r else {
        return Err(Failure(format!("histogram returned {r:?}")));
    };
    ensure!(!truncated, "histogram truncated");
    let got: Vec<(Timestamp, u64)> = buckets.iter().map(|b| (b.start, b.count)).collect();
    let expected: Vec<(Timestamp, u64)> = (0..4).map(|k| (run.at(k * 10), 10)).collect();
    ensure!(got == expected, "histogram: {got:?}");
    let r = store
        .aggregate(&agg(Aggregation::Histogram {
            interval_seconds: 1_200,
            split_by: Some("event_dataset".into()),
        }))
        .await
        .map_err(ctx("split histogram"))?;
    let AggregateResult::Histogram { buckets, .. } = r else {
        return Err(Failure(format!("split histogram returned {r:?}")));
    };
    ensure!(
        buckets.len() == 4 && buckets.iter().all(|b| b.count == 10),
        "split histogram: {buckets:?}"
    );
    ensure!(
        buckets.first().and_then(|b| b.key.clone())
            == Some(FlatValue::String("rshoney.http".into())),
        "split values ordered within a bucket"
    );
    Ok(())
}

async fn hostile(store: &dyn EventStore, run: &Run) -> Outcome {
    for h in HOSTILE {
        let filters = [
            Filter::eq("user_name", *h),
            Filter::Contains {
                column: "url_original".into(),
                value: (*h).into(),
                case_insensitive: true,
            },
            Filter::Prefix {
                column: "url_path".into(),
                value: (*h).into(),
            },
            Filter::Has {
                column: "related_user".into(),
                value: (*h).into(),
            },
            Filter::text(*h),
        ];
        for f in filters {
            let n = count(store, run, f.clone()).await?;
            // The data holds the paths "' OR 1=1 --" and "%_" (HTTP events only, which alone
            // have URLs); the empty needle matches every non-null value.
            let expected = match (&f, *h) {
                (Filter::Contains { .. } | Filter::Prefix { .. }, "") => 20,
                (Filter::Text { .. }, "") => 40,
                (Filter::Contains { .. } | Filter::Text { .. }, "'" | "%" | "_") => 1,
                (Filter::Prefix { .. }, "'" | "%") => 1,
                _ => 0,
            };
            let ok = n == expected;
            ensure!(ok, "hostile value {h:?} in {f:?}: {n} rows");
        }
    }
    Ok(())
}

async fn invalid(store: &dyn EventStore, run: &Run) -> Outcome {
    let bad = [
        Filter::eq("no_such_column", "x"),
        Filter::eq("source_port", "not a number"),
        Filter::eq("source_ip", "999.1.1.1"),
        Filter::In {
            column: "user_name".into(),
            values: vec![],
        },
        Filter::Cidr {
            column: "source_ip".into(),
            value: "10.0.0.0/99".into(),
        },
        Filter::IsNull {
            column: "timestamp".into(),
        },
        Filter::eq("user_name; DROP TABLE events", "x"),
    ];
    for f in bad {
        let r = count(store, run, f.clone()).await;
        ensure!(
            matches!(&r, Err(e) if e.0.contains("invalid") || e.0.contains("limit")),
            "invalid filter {f:?} accepted: {r:?}"
        );
    }
    let reversed = AggregateQuery {
        range: TimeRange::new(run.range.to, run.range.from),
        filter: Filter::All,
        aggregation: Aggregation::Count,
    };
    let r = store.aggregate(&reversed).await;
    ensure!(
        matches!(r, Err(StoreError::Invalid(_))),
        "reversed range: {r:?}"
    );
    Ok(())
}

async fn export_and_tail(store: &dyn EventStore, run: &Run) -> Outcome {
    let q = ExportQuery {
        range: run.range,
        filter: run.scope.clone(),
        columns: Some(vec!["event_id".into()]),
        order: Order::OldestFirst,
    };
    let mut stream = store.export(&q).await.map_err(ctx("export"))?;
    let mut n = 0usize;
    let mut last = None;
    while let Some(row) = stream.next().await {
        let row = row.map_err(ctx("export row"))?;
        if let Some(prev) = last {
            ensure!(prev <= row.timestamp, "export order");
        }
        last = Some(row.timestamp);
        n += 1;
    }
    drop(stream);
    ensure!(n == N, "exported {n} rows");
    let q = TailQuery {
        filter: run.scope.clone(),
        after: None,
        limit: 5,
        window_seconds: 4 * 86_400,
        columns: Some(vec!["event_id".into()]),
    };
    let page = store.tail(&q).await.map_err(ctx("tail"))?;
    ensure!(page.rows.len() == 5, "tail: {} rows", page.rows.len());
    let q = TailQuery {
        after: page.cursor,
        ..q
    };
    let next = store.tail(&q).await.map_err(ctx("tail again"))?;
    ensure!(next.rows.is_empty(), "nothing new after the latest rows");
    Ok(())
}

async fn rollups(store: &dyn EventStore, run: &Run) -> Outcome {
    let day = run.base.unix_seconds().div_euclid(86_400) * 86_400;
    let from = Timestamp::from_unix_seconds(day).ok_or_else(|| Failure("day".into()))?;
    let to = Timestamp::from_unix_seconds(day + 86_400).ok_or_else(|| Failure("day".into()))?;
    let days = TimeRange::new(from, to);
    store.rebuild_rollups(&days).await.map_err(ctx("rebuild"))?;
    let q = RollupQuery {
        rollup: Rollup::SourceDaily,
        range: days,
        filters: vec![DimFilter {
            dim: "source_ip".into(),
            values: (1..=4).map(|k| run.ip(k).to_string()).collect(),
        }],
        group_by: vec!["source_ip".into()],
        order_by: None,
        limit: 10,
    };
    let rows = store.rollup(&q).await.map_err(ctx("rollup"))?;
    ensure!(rows.len() == 4, "{} source rows", rows.len());
    for r in &rows {
        ensure!(
            r.metric("events") == Some(MetricValue::Count(10)),
            "events per source: {r:?}"
        );
        ensure!(
            r.metric("first_seen").is_some() && r.metric("last_seen").is_some(),
            "first and last seen: {r:?}"
        );
    }
    Ok(())
}

async fn deletion(store: &dyn EventStore, run: &Run) -> Outcome {
    let one = Filter::eq("source_ip", run.ip(4).to_string());
    let req = DeleteRequest {
        range: run.range,
        filter: run.scoped(one.clone()),
    };
    let n = store.delete(&req).await.map_err(ctx("delete"))?;
    ensure!(n == 10, "delete matched {n}");
    let left = count(store, run, Filter::All).await?;
    ensure!(left == 30, "{left} rows after delete");
    ensure!(count(store, run, one).await? == 0, "deleted rows are gone");
    let n = store.delete(&req).await.map_err(ctx("delete again"))?;
    ensure!(n == 0, "second delete matched {n}");
    // Clean up the rest of the run.
    store
        .delete(&DeleteRequest {
            range: run.range,
            filter: run.scope.clone(),
        })
        .await
        .map_err(ctx("cleanup"))?;
    store
        .rebuild_rollups(&TimeRange::new(
            Timestamp::from_unix_seconds(run.base.unix_seconds().div_euclid(86_400) * 86_400)
                .unwrap_or(run.base),
            Timestamp::from_unix_seconds(
                run.base.unix_seconds().div_euclid(86_400) * 86_400 + 86_400,
            )
            .unwrap_or(run.base),
        ))
        .await
        .map_err(ctx("rebuild after cleanup"))?;
    Ok(())
}
