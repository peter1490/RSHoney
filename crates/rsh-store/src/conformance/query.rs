//! Sorted-query and aggregate conformance ([`StateStore::query_rows`],
//! [`StateStore::aggregate_rows`]) over the `sessions` pipeline table: Unicode case folding,
//! literal glob metacharacters, attacker-shaped strings passed as data, ranked, inet,
//! array and case-insensitive orders, missing values last both ways, keyset paging at every
//! page size, and aggregates.

use std::collections::HashMap;
use std::net::IpAddr;

use rsh_base::Env;
use rsh_core::Severity;
use rsh_core::Timestamp;
use rsh_core::ids::Id;
use uuid::Uuid;

use super::{Failure, Outcome, ctx, ensure};
use crate::state::{
    AggregateValue, Cond, RowAggregate, RowFilter, RowQuery, RowSort, SessionRow, SortOrder,
    SqlValue, StateStore, StateStoreExt, TextOp,
};

const ACTOR: &str = "system:conformance";

/// The `sessions` table spec.
fn table() -> &'static crate::state::TableSpec {
    <SessionRow as crate::state::Entity>::TABLE
}

struct Spec {
    profile: Option<&'static str>,
    ip: Option<&'static str>,
    port: Option<i64>,
    severity: Option<Severity>,
    stage: Option<&'static str>,
    usernames: &'static [&'static str],
    paths: &'static [&'static str],
    novelty: Option<f64>,
    started: i64,
}

const SPECS: [Spec; 6] = [
    Spec {
        profile: Some("Alpha"),
        ip: Some("203.0.113.5"),
        port: Some(22),
        severity: Some(Severity::High),
        stage: Some("exploit"),
        usernames: &["root", "ADMIN"],
        paths: &["/ÉCOLE/ΣΟΦΟΣ"],
        novelty: Some(0.5),
        started: 3,
    },
    Spec {
        profile: Some("alpha"),
        ip: Some("203.0.113.10"),
        port: Some(80),
        severity: Some(Severity::Low),
        stage: Some("recon"),
        usernames: &["Guest"],
        paths: &["/a%b_c"],
        novelty: None,
        started: 1,
    },
    Spec {
        profile: Some("beta"),
        ip: Some("2001:db8::1"),
        port: Some(443),
        severity: None,
        stage: None,
        usernames: &[],
        paths: &["x' OR '1'='1 --", "/*c*/", "'; DROP TABLE sessions; --"],
        novelty: Some(0.9),
        started: 2,
    },
    Spec {
        profile: None,
        ip: None,
        port: None,
        severity: Some(Severity::Critical),
        stage: Some("exploit"),
        usernames: &["root"],
        paths: &[],
        novelty: Some(0.5),
        started: 3,
    },
    Spec {
        profile: Some("Beta"),
        ip: Some("198.51.100.7"),
        port: Some(22),
        severity: Some(Severity::Medium),
        stage: Some("unknown_stage"),
        usernames: &["Σίσυφος"],
        paths: &["/école/σοφος"],
        novelty: Some(0.1),
        started: 5,
    },
    Spec {
        profile: Some("gamma\\"),
        ip: Some("203.0.113.5"),
        port: Some(8080),
        severity: Some(Severity::High),
        stage: Some("delivery"),
        usernames: &["admin"],
        paths: &["$1 \\x00 $$ dollar"],
        novelty: Some(1.0),
        started: 4,
    },
];

fn row(env: &dyn Env, tag: &str, base: i64, s: &Spec) -> Result<SessionRow, Failure> {
    let at = |secs: i64| {
        Timestamp::from_unix_seconds(base + secs).ok_or_else(|| Failure("timestamp".into()))
    };
    let ip = match s.ip {
        Some(a) => Some(a.parse::<IpAddr>().map_err(ctx("address"))?),
        None => None,
    };
    let strings = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    Ok(SessionRow {
        id: Id::generate(env),
        version: 1,
        closed: true,
        close_reason: None,
        started_at: at(s.started)?,
        last_seen: at(s.started + 1)?,
        duration_ms: 1000,
        decoy_id: None,
        sensor_id: None,
        persona: Some(tag.to_owned()),
        profile: s.profile.map(str::to_owned),
        exposure: None,
        source_ip: ip,
        source_port: None,
        asn: None,
        as_org: None,
        country: None,
        destination_ip: None,
        destination_port: s.port,
        transport: Some("tcp".into()),
        protocol: None,
        protocols: Vec::new(),
        event_count: 1,
        transaction_count: 1,
        credential_count: 0,
        credentials_accepted: 0,
        file_count: 0,
        command_count: 0,
        token_trip_count: 0,
        response_sources: Vec::new(),
        stage: s.stage.map(str::to_owned),
        outcome: "probe".into(),
        vulns: Vec::new(),
        techniques: Vec::new(),
        tool: None,
        source_class: None,
        actor_ref: None,
        actor_id: None,
        severity: s.severity,
        novelty_max: s.novelty,
        ja3: None,
        ja4: None,
        hassh: None,
        user_agent: None,
        usernames: strings(s.usernames),
        paths: strings(s.paths),
        file_digests: Vec::new(),
        honey_credential_used: false,
        capture_sha256: None,
        detail: serde_json::json!({}),
    })
}

/// Runs every sorted-query and aggregate check against a store that holds the pipeline
/// tables (migration 3).
pub async fn run(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let tag = format!(
        "conformance-{}",
        hex::encode(rsh_base::random_array::<8>(env))
    );
    let base = 1_700_000_000;
    let mut ids = Vec::new();
    for s in &SPECS {
        let r = row(env, &tag, base, s)?;
        store
            .create(ACTOR, &r)
            .await
            .map_err(ctx("create session row"))?;
        ids.push(r.id.uuid());
    }
    let index: HashMap<Uuid, usize> = ids.iter().enumerate().map(|(i, u)| (*u, i)).collect();
    let mine = RowFilter::Cond(Cond::Eq("persona".into(), SqlValue::Text(tag.clone())));
    let scoped = |f: RowFilter| RowFilter::and([mine.clone(), f]);

    filters(store, &scoped, &index).await?;
    orders(store, &mine, &ids, &index).await?;
    aggregates(store, &mine, base).await?;
    refusals(store).await?;
    Ok(())
}

async fn matching(
    store: &dyn StateStore,
    filter: RowFilter,
    index: &HashMap<Uuid, usize>,
) -> Result<Vec<usize>, Failure> {
    let mut q = RowQuery::new(100);
    q.filter = filter.clone();
    let page = store
        .query_rows(table(), &q)
        .await
        .map_err(ctx("query rows"))?;
    let mut out: Vec<usize> = page
        .rows
        .iter()
        .filter_map(|r| index.get(&r.id).copied())
        .collect();
    out.sort_unstable();
    let counted = store
        .aggregate_rows(table(), &filter, false, &RowAggregate::Count)
        .await
        .map_err(ctx("count rows"))?;
    ensure!(
        counted == AggregateValue::Count(out.len() as u64),
        "count {counted:?} disagrees with the {} rows listed",
        out.len()
    );
    Ok(out)
}

async fn filters(
    store: &dyn StateStore,
    scoped: &dyn Fn(RowFilter) -> RowFilter,
    index: &HashMap<Uuid, usize>,
) -> Outcome {
    let t = RowFilter::text;
    let cases: Vec<(&str, RowFilter, Vec<usize>)> = vec![
        (
            "equals, case ignored",
            t("profile", TextOp::Equals, "ALPHA"),
            vec![0, 1],
        ),
        (
            "contains, Unicode folding (É, final sigma)",
            t("paths", TextOp::Contains, "ÉCOLE/ΣΟΦΟΣ"),
            vec![0, 4],
        ),
        (
            "contains, lower-case needle",
            t("paths", TextOp::Contains, "école/σοφος"),
            vec![0, 4],
        ),
        (
            "prefix on an array",
            t("usernames", TextOp::Prefix, "RO"),
            vec![0, 3],
        ),
        (
            "prefix, Greek",
            t("usernames", TextOp::Prefix, "ΣΊ"),
            vec![4],
        ),
        (
            "glob, literal % and _",
            t("paths", TextOp::Glob, "*%b_*"),
            vec![1],
        ),
        (
            "glob, % is not a wildcard",
            t("paths", TextOp::Glob, "/a%c"),
            vec![],
        ),
        (
            "glob, literal backslash",
            t("profile", TextOp::Glob, "gamma\\"),
            vec![5],
        ),
        ("glob, star", t("profile", TextOp::Glob, "*ta"), vec![2, 4]),
        (
            "quote and comment sequences are data",
            t("paths", TextOp::Contains, "' OR '1'='1 --"),
            vec![2],
        ),
        (
            "comment markers are data",
            t("paths", TextOp::Equals, "/*c*/"),
            vec![2],
        ),
        (
            "statement separators are data",
            t("paths", TextOp::Contains, "'; drop table sessions; --"),
            vec![2],
        ),
        (
            "dollar quoting is data",
            t("paths", TextOp::Contains, "$$ dollar"),
            vec![5],
        ),
        (
            "injection needle matches nothing",
            t("profile", TextOp::Equals, "' OR 1=1 --"),
            vec![],
        ),
        (
            "empty needle contains",
            t("profile", TextOp::Contains, ""),
            vec![0, 1, 2, 4, 5],
        ),
        (
            "not over a missing value holds",
            RowFilter::Not(Box::new(t("profile", TextOp::Equals, "alpha"))),
            vec![2, 3, 4, 5],
        ),
        (
            "or",
            RowFilter::Or(vec![
                RowFilter::Cond(Cond::Eq("destination_port".into(), SqlValue::BigInt(22))),
                t("profile", TextOp::Equals, "beta"),
            ]),
            vec![0, 2, 4],
        ),
        (
            "within a network",
            RowFilter::Cond(Cond::Within(
                "source_ip".into(),
                "203.0.113.0/24".parse().map_err(ctx("network"))?,
            )),
            vec![0, 1, 5],
        ),
        (
            "is null",
            RowFilter::Cond(Cond::IsNull("severity".into())),
            vec![2],
        ),
        (
            "exact array element",
            RowFilter::Cond(Cond::Contains("usernames".into(), "root".into())),
            vec![0, 3],
        ),
        (
            "in",
            RowFilter::Cond(Cond::In(
                "severity".into(),
                vec![
                    SqlValue::Text("high".into()),
                    SqlValue::Text("critical".into()),
                ],
            )),
            vec![0, 3, 5],
        ),
        (
            "not of a comparison over a missing value holds",
            RowFilter::Not(Box::new(RowFilter::Cond(Cond::Gt(
                "novelty_max".into(),
                SqlValue::Double(0.4),
            )))),
            vec![1, 4],
        ),
    ];
    for (what, f, want) in cases {
        let got = matching(store, scoped(f), index).await?;
        ensure!(got == want, "{what}: got rows {got:?}, expected {want:?}");
    }
    Ok(())
}

/// Every row of `sort`, paging `size` rows at a time.
async fn paged(
    store: &dyn StateStore,
    filter: &RowFilter,
    sort: &[RowSort],
    id_descending: bool,
    size: u32,
    index: &HashMap<Uuid, usize>,
) -> Result<Vec<usize>, Failure> {
    let mut q = RowQuery::new(size);
    q.filter = filter.clone();
    q.sort = sort.to_vec();
    q.id_descending = id_descending;
    let mut out = Vec::new();
    for _ in 0..20 {
        let page = store
            .query_rows(table(), &q)
            .await
            .map_err(ctx("query page"))?;
        ensure!(
            page.rows.len() <= size as usize,
            "page of {} rows over the limit {size}",
            page.rows.len()
        );
        out.extend(page.rows.iter().filter_map(|r| index.get(&r.id).copied()));
        match page.next {
            Some(c) => q.after = Some(c),
            None => return Ok(out),
        }
    }
    Err(Failure("paging did not end".into()))
}

/// `a` before `b` when ids ascend (or descend).
fn by_id(ids: &[Uuid], a: usize, b: usize, desc: bool) -> [usize; 2] {
    let first = ids.get(a) < ids.get(b);
    if first != desc { [a, b] } else { [b, a] }
}

async fn orders(
    store: &dyn StateStore,
    mine: &RowFilter,
    ids: &[Uuid],
    index: &HashMap<Uuid, usize>,
) -> Outcome {
    let ci = |c: &str, desc: bool| RowSort {
        column: c.into(),
        descending: desc,
        order: SortOrder::CaseInsensitive,
    };
    let ranked = |c: &str, desc: bool, values: &[&str]| RowSort {
        column: c.into(),
        descending: desc,
        order: SortOrder::Ranked(values.iter().map(|v| (*v).to_owned()).collect()),
    };
    let severities = ["informational", "low", "medium", "high", "critical"];
    let tie = by_id(ids, 0, 3, false);
    let tie_desc = by_id(ids, 0, 3, true);
    let high = by_id(ids, 0, 5, false);
    let cat = |parts: &[&[usize]]| parts.concat();
    let cases: Vec<(&str, Vec<RowSort>, bool, Vec<usize>)> = vec![
        (
            "case-insensitive, upper case first among equals",
            vec![ci("profile", false)],
            false,
            vec![0, 1, 4, 2, 5, 3],
        ),
        (
            "case-insensitive descending, missing last",
            vec![ci("profile", true)],
            false,
            vec![5, 2, 4, 1, 0, 3],
        ),
        (
            "time descending, ties by id",
            vec![RowSort::new("started_at", true)],
            false,
            cat(&[&[4, 5], &tie, &[2, 1]]),
        ),
        (
            "time descending, ties by id descending",
            vec![RowSort::new("started_at", true)],
            true,
            cat(&[&[4, 5], &tie_desc, &[2, 1]]),
        ),
        (
            "ranked descending, missing last",
            vec![ranked("severity", true, &severities)],
            false,
            cat(&[&[3], &high, &[4, 1, 2]]),
        ),
        (
            "ranked, unlisted after listed",
            vec![ranked("stage", false, &["recon", "delivery", "exploit"])],
            false,
            cat(&[&[1, 5], &tie, &[4, 2]]),
        ),
        (
            "addresses, IPv4 first",
            vec![RowSort::new("source_ip", false)],
            false,
            cat(&[&[4], &high, &[1, 2, 3]]),
        ),
        (
            "array by its first element, code-point order",
            vec![RowSort::new("usernames", false)],
            false,
            cat(&[&[1, 5], &tie, &[4, 2]]),
        ),
        (
            "numbers descending, missing last",
            vec![RowSort::new("novelty_max", true)],
            false,
            cat(&[&[5, 2], &tie, &[4, 1]]),
        ),
        (
            "two keys",
            vec![RowSort::new("destination_port", false), ci("profile", true)],
            false,
            vec![4, 0, 1, 2, 5, 3],
        ),
        (
            "text natural order is code-point order",
            vec![RowSort::new("profile", false)],
            false,
            vec![0, 4, 1, 2, 5, 3],
        ),
    ];
    for (what, sort, id_desc, want) in cases {
        for size in [1, 2, 3, 100] {
            let got = paged(store, mine, &sort, id_desc, size, index).await?;
            ensure!(
                got == want,
                "{what} (pages of {size}): got {got:?}, expected {want:?}"
            );
        }
    }
    Ok(())
}

async fn aggregates(store: &dyn StateStore, mine: &RowFilter, base: i64) -> Outcome {
    let agg = |a: RowAggregate| async move {
        store
            .aggregate_rows(table(), mine, false, &a)
            .await
            .map_err(ctx("aggregate"))
    };
    let text = |s: &str| SqlValue::Text(s.to_owned());
    let checks: Vec<(&str, RowAggregate, AggregateValue)> = vec![
        ("count", RowAggregate::Count, AggregateValue::Count(6)),
        (
            "distinct array elements",
            RowAggregate::CountDistinct("usernames".into()),
            AggregateValue::Count(5),
        ),
        (
            "distinct values, missing ignored",
            RowAggregate::CountDistinct("profile".into()),
            AggregateValue::Count(5),
        ),
        (
            "min time",
            RowAggregate::Min("started_at".into()),
            AggregateValue::Value(SqlValue::Timestamp(
                Timestamp::from_unix_seconds(base + 1).ok_or_else(|| Failure("ts".into()))?,
            )),
        ),
        (
            "max number",
            RowAggregate::Max("novelty_max".into()),
            AggregateValue::Value(SqlValue::Double(1.0)),
        ),
        (
            "min text, code-point order",
            RowAggregate::Min("profile".into()),
            AggregateValue::Value(text("Alpha")),
        ),
        (
            "max text, code-point order",
            RowAggregate::Max("profile".into()),
            AggregateValue::Value(text("gamma\\")),
        ),
        (
            "top array elements, ties by value",
            RowAggregate::Top {
                column: "usernames".into(),
                limit: 2,
            },
            AggregateValue::Top(vec![(text("root"), 2), (text("ADMIN"), 1)]),
        ),
        (
            "top values, missing ignored",
            RowAggregate::Top {
                column: "severity".into(),
                limit: 3,
            },
            AggregateValue::Top(vec![
                (text("high"), 2),
                (text("critical"), 1),
                (text("low"), 1),
            ]),
        ),
        (
            "top addresses",
            RowAggregate::Top {
                column: "source_ip".into(),
                limit: 1,
            },
            AggregateValue::Top(vec![(
                SqlValue::Inet("203.0.113.5/32".parse().map_err(ctx("net"))?),
                2,
            )]),
        ),
    ];
    for (what, a, want) in checks {
        let got = agg(a).await?;
        ensure!(got == want, "{what}: got {got:?}, expected {want:?}");
    }
    Ok(())
}

async fn refusals(store: &dyn StateStore) -> Outcome {
    let refused = |q: RowQuery| async move { store.query_rows(table(), &q).await.is_err() };
    let mut q = RowQuery::new(10);
    q.filter = RowFilter::text("no_such_column", TextOp::Equals, "x");
    ensure!(refused(q).await, "unknown column accepted");
    ensure!(refused(RowQuery::new(0)).await, "zero limit accepted");
    let mut q = RowQuery::new(10);
    q.filter = RowFilter::text("profile", TextOp::Equals, "a\0b");
    ensure!(refused(q).await, "NUL accepted");
    let mut q = RowQuery::new(10);
    q.filter = RowFilter::text("destination_port", TextOp::Equals, "22");
    ensure!(refused(q).await, "text test on a number accepted");
    let mut q = RowQuery::new(10);
    q.sort = vec![RowSort {
        column: "destination_port".into(),
        descending: false,
        order: SortOrder::Ranked(vec!["a".into()]),
    }];
    ensure!(refused(q).await, "ranked order on a number accepted");
    let mut q = RowQuery::new(10);
    q.sort = vec![RowSort::new("detail", false)];
    ensure!(refused(q).await, "sort on a document accepted");
    let mut q = RowQuery::new(10);
    q.sort = vec![RowSort::new("started_at", false)];
    q.after = Some(crate::state::RowCursor {
        values: vec![SqlValue::Text("not a time".into())],
        id: Uuid::nil(),
    });
    ensure!(refused(q).await, "cursor of the wrong type accepted");
    let mut deep = RowFilter::All;
    for _ in 0..100 {
        deep = RowFilter::Not(Box::new(deep));
    }
    let mut q = RowQuery::new(10);
    q.filter = deep;
    ensure!(refused(q).await, "filter deeper than the limit accepted");
    let bad = store
        .aggregate_rows(
            table(),
            &RowFilter::All,
            false,
            &RowAggregate::Top {
                column: "profile".into(),
                limit: 0,
            },
        )
        .await;
    ensure!(bad.is_err(), "top of zero groups accepted");
    Ok(())
}
