//! State-store conformance.

use std::time::Duration;

use rsh_base::Env;
use rsh_core::Timestamp;
use rsh_core::ids::Id;
use uuid::Uuid;

use super::{Clock, Failure, Outcome, ctx, ensure};
use crate::error::StoreError;
use crate::state::model::*;
use crate::state::{
    AuditInput, ChangeSet, Cond, Doc, Entity, HistoryOp, ListQuery, Op, OutboxInput, SqlValue,
    StateStore, StateStoreExt,
};

const ACTOR: &str = "system:conformance";

/// Runs every state-store check. `env` must be the store's `Env` (identifiers are generated
/// from it); `clock` advances it.
pub async fn run(store: &dyn StateStore, env: &dyn Env, clock: Clock<'_>) -> Outcome {
    crud(store, env).await?;
    constraints(store, env).await?;
    history_and_approvals(store, env).await?;
    listing(store, env).await?;
    networks(store, env).await?;
    atomicity(store, env).await?;
    audit(store, env).await?;
    outbox(store, clock).await?;
    Ok(())
}

/// `Within` matches addresses inside a network, across families, network included.
async fn networks(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let tag = hex::encode(rsh_base::random_array::<8>(env));
    let addrs = [
        "203.0.113.5/32",
        "203.0.113.200/32",
        "2001:db8::1/128",
        "203.0.113.0/24",
    ];
    let mut shas = Vec::new();
    for (i, a) in addrs.iter().enumerate() {
        let sha = hex::encode(rsh_core::Sha256Digest::of(format!("{tag}{i}").as_bytes()).0);
        let r = ObjectRecord {
            id: Id::generate(env),
            kind: ObjectKind::Capture,
            sha256: sha.clone(),
            size: 1,
            session_id: None,
            severity: None,
            flagged: false,
            legal_hold: false,
            source_ip: Some(a.parse().map_err(ctx("address"))?),
        };
        store
            .create(ACTOR, &r)
            .await
            .map_err(ctx("object record"))?;
        shas.push(SqlValue::Text(sha));
    }
    let mine = Cond::In("sha256".into(), shas);
    let cases = [
        ("203.0.113.0/25", 1),
        ("203.0.113.0/24", 3),
        ("203.0.113.5/32", 1),
        ("2001:db8::/32", 1),
        ("0.0.0.0/0", 3),
        ("198.51.100.0/24", 0),
    ];
    for (net, expected) in cases {
        let q = ListQuery::new(10).when(mine.clone()).when(Cond::Within(
            "source_ip".into(),
            net.parse().map_err(ctx("network"))?,
        ));
        let n = store
            .list::<ObjectRecord>(&q)
            .await
            .map_err(ctx("list within"))?
            .items
            .len();
        ensure!(n == expected, "within {net}: {n} rows, expected {expected}");
    }
    let bad = store
        .list::<ObjectRecord>(&ListQuery::new(10).when(Cond::Within(
            "sha256".into(),
            "10.0.0.0/8".parse().map_err(ctx("network"))?,
        )))
        .await;
    ensure!(
        matches!(bad, Err(StoreError::Invalid(_))),
        "within on a text column: {bad:?}"
    );
    Ok(())
}

fn user(env: &dyn Env, name: &str) -> User {
    User {
        id: Id::generate(env),
        username: name.into(),
        display_name: Some(format!("{name} (test)")),
        email: None,
        disabled: false,
        auth_provider: "local".into(),
        external_id: None,
    }
}

fn is_constraint(e: &StoreError, name: &str) -> bool {
    matches!(e, StoreError::Constraint(m) if m.contains(name))
}

async fn crud(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let u = user(env, "crud-alice");
    let v = store.create(ACTOR, &u).await.map_err(ctx("create"))?;
    ensure!(v.record == u, "created record differs: {:?}", v.record);
    ensure!(v.meta.revision == 1, "revision {}", v.meta.revision);
    ensure!(
        v.meta.created_at == v.meta.updated_at,
        "timestamps differ on insert"
    );
    ensure!(v.meta.deleted_at.is_none(), "deleted on insert");
    ensure!(
        v.meta.created_at.unix_nanos() % 1_000 == 0,
        "timestamps are not truncated to microseconds"
    );

    let got = store.get::<User>(u.id).await.map_err(ctx("get"))?;
    ensure!(got.as_ref() == Some(&v), "get differs: {got:?}");

    let mut u2 = u.clone();
    u2.display_name = None;
    u2.disabled = true;
    let v2 = store.update(ACTOR, &u2, 1).await.map_err(ctx("update"))?;
    ensure!(v2.meta.revision == 2 && v2.record == u2, "update: {v2:?}");
    ensure!(
        v2.meta.created_at == v.meta.created_at,
        "created_at changed"
    );

    match store.update(ACTOR, &u2, 1).await {
        Err(StoreError::Conflict {
            expected: 1,
            actual: Some(2),
            ..
        }) => {}
        other => return Err(Failure(format!("stale update: {other:?}"))),
    }
    let ghost = user(env, "crud-ghost");
    match store.update(ACTOR, &ghost, 1).await {
        Err(StoreError::NotFound { .. }) => {}
        other => return Err(Failure(format!("update of a missing row: {other:?}"))),
    }

    // Soft delete hides the row, keeps it reachable with get_any, and frees unique values.
    let m = store
        .delete::<User>(ACTOR, u.id, 2)
        .await
        .map_err(ctx("delete"))?;
    ensure!(
        m.is_some_and(|m| m.revision == 3 && m.deleted_at.is_some()),
        "soft delete meta {m:?}"
    );
    ensure!(
        store.get::<User>(u.id).await.map_err(ctx("get"))?.is_none(),
        "deleted row still visible"
    );
    ensure!(
        store
            .get_any::<User>(u.id)
            .await
            .map_err(ctx("get_any"))?
            .is_some_and(|v| v.meta.deleted_at.is_some()),
        "deleted row not reachable with get_any"
    );
    match store.delete::<User>(ACTOR, u.id, 3).await {
        Err(StoreError::NotFound { .. }) => {}
        other => return Err(Failure(format!("second delete: {other:?}"))),
    }
    let again = user(env, "crud-alice");
    store
        .create(ACTOR, &again)
        .await
        .map_err(ctx("re-create after soft delete"))?;
    match store.restore::<User>(ACTOR, u.id, 3).await {
        Err(e) if is_constraint(&e, "users_username_key") => {}
        other => return Err(Failure(format!("restore over a live duplicate: {other:?}"))),
    }
    let other = store
        .get::<User>(again.id)
        .await
        .map_err(ctx("get"))?
        .ok_or_else(|| Failure("re-created user missing".into()))?;
    store
        .delete::<User>(ACTOR, again.id, other.meta.revision)
        .await
        .map_err(ctx("delete duplicate"))?;
    let restored = store
        .restore::<User>(ACTOR, u.id, 3)
        .await
        .map_err(ctx("restore"))?;
    ensure!(
        restored.revision == 4 && restored.deleted_at.is_none(),
        "restore meta {restored:?}"
    );
    match store.restore::<User>(ACTOR, u.id, 4).await {
        Err(StoreError::Invalid(_)) => {}
        other => return Err(Failure(format!("restore of a live row: {other:?}"))),
    }

    // Values round-trip with the store's precision.
    let t = Timestamp::from_unix_nanos(1_800_000_000_123_456_789)
        .ok_or_else(|| Failure("timestamp".into()))?;
    let sensor = Sensor {
        id: Id::generate(env),
        name: "crud-sensor".into(),
        site: Some("par-1".into()),
        address: Some("192.0.2.10/32".parse().map_err(ctx("ip"))?),
        status: SensorStatus::Online,
        software_version: None,
        last_seen: Some(t),
        labels: vec!["edge".into(), "日本".into(), String::new()],
    };
    let v = store.create(ACTOR, &sensor).await.map_err(ctx("sensor"))?;
    ensure!(
        v.record.last_seen.map(|t| t.unix_nanos()) == Some(1_800_000_000_123_456_000),
        "timestamp not truncated to microseconds: {:?}",
        v.record.last_seen
    );
    ensure!(
        v.record.labels == sensor.labels,
        "labels {:?}",
        v.record.labels
    );
    ensure!(
        v.record.address == sensor.address,
        "address {:?}",
        v.record.address
    );

    let doc: rsh_core::fleet::DesiredState = serde_json::from_value(serde_json::json!({
        "generation": 1,
        "issued_at": "2026-12-01T00:00:00Z",
    }))
    .map_err(ctx("desired state"))?;
    let d = DesiredStateDoc {
        id: Id::generate(env),
        generation: i64::from(u32::from_be_bytes(rsh_base::random_array(env))),
        status: DesiredStatus::Draft,
        document: Doc(doc),
        approved_by: None,
    };
    let v = store
        .create(ACTOR, &d)
        .await
        .map_err(ctx("desired state"))?;
    ensure!(v.record == d, "document round trip: {:?}", v.record);
    Ok(())
}

async fn constraints(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let u = user(env, "constraints-bob");
    store.create(ACTOR, &u).await.map_err(ctx("user"))?;
    let mut dup = user(env, "constraints-bob");
    dup.auth_provider = "oidc".into();
    match store.create(ACTOR, &dup).await {
        Err(e) if is_constraint(&e, "users_username_key") => {}
        other => return Err(Failure(format!("duplicate username: {other:?}"))),
    }
    let mut same_id = user(env, "constraints-carol");
    same_id.id = u.id;
    match store.create(ACTOR, &same_id).await {
        Err(e) if is_constraint(&e, "users_pkey") => {}
        other => return Err(Failure(format!("duplicate id: {other:?}"))),
    }

    let decoy = Decoy {
        id: Id::generate(env),
        name: "constraints-decoy".into(),
        sensor_id: None,
        persona_id: Id::generate(env),
        profile_version_id: None,
        exposure: rsh_core::ExposureClass::Lab,
        status: DecoyStatus::Draft,
        address: None,
    };
    match store.create(ACTOR, &decoy).await {
        Err(e) if is_constraint(&e, "decoys_persona_id_fkey") => {}
        other => return Err(Failure(format!("dangling reference: {other:?}"))),
    }
    let persona = Persona {
        id: Id::generate(env),
        name: "constraints-persona".into(),
        description: None,
        descriptor: serde_json::json!({"hostname": "fw-edge-02"}),
    };
    store
        .create(ACTOR, &persona)
        .await
        .map_err(ctx("persona"))?;
    let pv = ProfileVersion {
        id: Id::generate(env),
        profile: "constraints-profile".into(),
        version: "1.0".into(),
        bundle_sha256: "00".repeat(32),
        status: ProfileStatus::Draft,
        verified_against: None,
        notes: None,
    };
    store.create(ACTOR, &pv).await.map_err(ctx("profile"))?;
    let decoy = Decoy {
        persona_id: persona.id,
        profile_version_id: Some(pv.id),
        ..decoy
    };
    store.create(ACTOR, &decoy).await.map_err(ctx("decoy"))?;
    match store.delete::<ProfileVersion>(ACTOR, pv.id, 1).await {
        Err(e) if is_constraint(&e, "decoys_profile_version_id_fkey") => {}
        other => return Err(Failure(format!("removing a referenced row: {other:?}"))),
    }
    match store
        .apply(&ChangeSet::new(ACTOR).op(Op::Purge {
            table: ProfileVersion::TABLE,
            id: pv.id.uuid(),
        }))
        .await
    {
        Err(e) if is_constraint(&e, "decoys_profile_version_id_fkey") => {}
        other => return Err(Failure(format!("purging a referenced row: {other:?}"))),
    }
    // A self-link is refused before reaching storage.
    let link = DecoyLink {
        id: Id::generate(env),
        from_decoy: decoy.id,
        to_decoy: decoy.id,
        relation: "breadcrumb".into(),
        note: None,
    };
    match store.create(ACTOR, &link).await {
        Err(StoreError::Invalid(_)) => {}
        other => return Err(Failure(format!("self link: {other:?}"))),
    }
    // Raw rows: vocabulary, NUL, type and arity are checked.
    let mut bad = pv.to_row();
    if let Some(v) = bad.get_mut(3) {
        *v = SqlValue::Text("bogus".into());
    }
    let mut nul = pv.to_row();
    if let Some(v) = nul.get_mut(0) {
        *v = SqlValue::Text("a\0b".into());
    }
    let mut wrong_type = pv.to_row();
    if let Some(v) = wrong_type.get_mut(0) {
        *v = SqlValue::BigInt(1);
    }
    for (what, values) in [
        ("vocabulary", bad),
        ("NUL", nul),
        ("type", wrong_type),
        ("arity", vec![SqlValue::Null]),
    ] {
        let cs = ChangeSet::new(ACTOR).op(Op::Insert {
            table: ProfileVersion::TABLE,
            id: Id::<kind::ProfileVersion>::generate(env).uuid(),
            values,
        });
        match store.apply(&cs).await {
            Err(StoreError::Invalid(_)) => {}
            other => return Err(Failure(format!("{what} not rejected: {other:?}"))),
        }
    }
    let nan = Actor {
        id: Id::generate(env),
        label: "nan".into(),
        summary: None,
        confidence: f64::NAN,
        first_seen: Timestamp::UNIX_EPOCH,
        last_seen: Timestamp::UNIX_EPOCH,
        tags: Vec::new(),
    };
    match store.create(ACTOR, &nan).await {
        Err(StoreError::Invalid(_)) => {}
        other => return Err(Failure(format!("NaN accepted: {other:?}"))),
    }
    Ok(())
}

async fn history_and_approvals(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let now = store.now();
    let alert = Alert {
        id: Id::generate(env),
        rule: "conformance".into(),
        severity: rsh_core::Severity::Medium,
        status: AlertStatus::Open,
        title: "t".into(),
        summary: None,
        source_ip: Some("203.0.113.9/32".parse().map_err(ctx("ip"))?),
        session_id: None,
        actor_id: None,
        case_id: None,
        first_seen: now,
        last_seen: now,
        occurrences: 1,
        assignee: None,
    };
    store.create(ACTOR, &alert).await.map_err(ctx("alert"))?;
    let mut a2 = alert.clone();
    a2.status = AlertStatus::Acknowledged;
    a2.occurrences = 2;
    store
        .update(ACTOR, &a2, 1)
        .await
        .map_err(ctx("alert update"))?;
    let m = store
        .delete::<Alert>(ACTOR, alert.id, 2)
        .await
        .map_err(ctx("alert delete"))?;
    ensure!(m.is_none(), "alerts are removed, not soft-deleted");
    let h = store
        .history(Alert::TABLE, alert.id.uuid())
        .await
        .map_err(ctx("history"))?;
    let ops: Vec<_> = h.iter().map(|e| (e.revision, e.operation)).collect();
    ensure!(
        ops == vec![
            (1, HistoryOp::Insert),
            (2, HistoryOp::Update),
            (3, HistoryOp::Delete)
        ],
        "history {ops:?}"
    );
    ensure!(h.iter().all(|e| e.changed_by == ACTOR), "history actor");
    ensure!(
        h.get(1).and_then(|e| e.snapshot.get("occurrences")) == Some(&serde_json::json!(2)),
        "snapshot {:?}",
        h.get(1).map(|e| &e.snapshot)
    );
    match store.history(User::TABLE, alert.id.uuid()).await {
        Err(StoreError::Invalid(_)) => {}
        other => return Err(Failure(format!("history of a table without: {other:?}"))),
    }
    store
        .apply(&ChangeSet::new(ACTOR).op(Op::Purge {
            table: Alert::TABLE,
            id: alert.id.uuid(),
        }))
        .await
        .map_err(ctx("purge"))?;
    // Purge is idempotent.
    store
        .apply(&ChangeSet::new(ACTOR).op(Op::Purge {
            table: Alert::TABLE,
            id: alert.id.uuid(),
        }))
        .await
        .map_err(ctx("purge again"))?;
    ensure!(
        store
            .history(Alert::TABLE, alert.id.uuid())
            .await
            .map_err(ctx("history"))?
            .is_empty(),
        "purge keeps history"
    );

    // Two-person rule.
    let alice = user(env, "approvals-alice");
    let bob = user(env, "approvals-bob");
    store.create(ACTOR, &alice).await.map_err(ctx("alice"))?;
    store.create(ACTOR, &bob).await.map_err(ctx("bob"))?;
    let req = Approval {
        id: Id::generate(env),
        action: "exposure.change".into(),
        subject: "dcy_x".into(),
        reason: "test".into(),
        requested_by: alice.id,
        status: ApprovalStatus::Pending,
        decided_by: None,
        decided_at: None,
        expires_at: now.checked_add(Duration::from_secs(3_600)).unwrap_or(now),
        payload: serde_json::json!({}),
    };
    store.create(ACTOR, &req).await.map_err(ctx("approval"))?;
    let self_approved = Approval {
        status: ApprovalStatus::Approved,
        decided_by: Some(alice.id),
        decided_at: Some(now),
        ..req.clone()
    };
    match store.update(ACTOR, &self_approved, 1).await {
        Err(StoreError::Invalid(_)) => {}
        other => return Err(Failure(format!("self-approval: {other:?}"))),
    }
    let approved = Approval {
        decided_by: Some(bob.id),
        ..self_approved
    };
    store
        .update(ACTOR, &approved, 1)
        .await
        .map_err(ctx("second-person approval"))?;
    Ok(())
}

async fn listing(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let prefix = format!(
        "list-{}",
        Uuid::from_u128(u128::from_be_bytes(rsh_base::random_array(env))).simple()
    );
    let mut ids = Vec::new();
    for i in 0..25 {
        let s = Setting {
            id: Id::generate(env),
            key: format!("{prefix}-{i:02}"),
            value: serde_json::json!({"i": i}),
        };
        store.create(ACTOR, &s).await.map_err(ctx("setting"))?;
        ids.push(s.id.uuid());
    }
    let keys: Vec<SqlValue> = (0..25)
        .map(|i| SqlValue::Text(format!("{prefix}-{i:02}")))
        .collect();
    let mine = Cond::In("key".into(), keys);
    // Identifiers generated within one millisecond are not ordered by generation.
    let mut sorted = ids.clone();
    sorted.sort();
    for descending in [false, true] {
        let mut q = ListQuery::new(10).when(mine.clone());
        q.descending = descending;
        let mut seen = Vec::new();
        loop {
            let page = store.list::<Setting>(&q).await.map_err(ctx("list"))?;
            ensure!(page.items.len() <= 10, "page larger than the limit");
            seen.extend(page.items.iter().map(|v| v.record.id.uuid()));
            match page.next {
                Some(n) => q.after = Some(n),
                None => break,
            }
        }
        let mut expected = ids.clone();
        expected.sort();
        if descending {
            expected.reverse();
        }
        ensure!(
            seen == expected,
            "pagination order (descending: {descending})"
        );
    }
    let cases: Vec<(Vec<Cond>, u64)> = vec![
        (vec![], 25),
        (
            vec![Cond::Eq(
                "key".into(),
                SqlValue::Text(format!("{prefix}-03")),
            )],
            1,
        ),
        (
            vec![Cond::Ne(
                "key".into(),
                SqlValue::Text(format!("{prefix}-03")),
            )],
            24,
        ),
        (vec![Cond::Ge("revision".into(), SqlValue::BigInt(1))], 25),
        (vec![Cond::Gt("revision".into(), SqlValue::BigInt(1))], 0),
        (
            vec![Cond::Le(
                "created_at".into(),
                SqlValue::Timestamp(store.now()),
            )],
            25,
        ),
        (vec![Cond::Lt("id".into(), SqlValue::Uuid(sorted[5]))], 5),
        (vec![Cond::Ge("id".into(), SqlValue::Uuid(sorted[5]))], 20),
        (vec![Cond::IsNull("deleted_at".into())], 25),
        (
            vec![Cond::Eq("key".into(), SqlValue::Text("' OR 1=1 --".into()))],
            0,
        ),
    ];
    for (conds, want) in cases {
        let mut all = vec![mine.clone()];
        all.extend(conds.iter().cloned());
        let got = store
            .count_rows(Setting::TABLE, &all, false)
            .await
            .map_err(ctx("count"))?;
        ensure!(got == want, "count {conds:?}: {got}, expected {want}");
    }
    let invalid: Vec<Cond> = vec![
        Cond::Eq("nope".into(), SqlValue::Text("x".into())),
        Cond::Eq(
            "key; DROP TABLE settings".into(),
            SqlValue::Text("x".into()),
        ),
        Cond::Lt("key".into(), SqlValue::Text("x".into())),
        Cond::Eq("key".into(), SqlValue::Null),
        Cond::Eq("key".into(), SqlValue::BigInt(1)),
        Cond::Eq("value".into(), SqlValue::Json(serde_json::json!({}))),
        Cond::IsNull("key".into()),
        Cond::In("key".into(), Vec::new()),
        Cond::Contains("key".into(), "x".into()),
        Cond::Eq("key".into(), SqlValue::Text("\0".into())),
    ];
    for c in invalid {
        match store
            .count_rows(Setting::TABLE, std::slice::from_ref(&c), false)
            .await
        {
            Err(StoreError::Invalid(_)) => {}
            other => return Err(Failure(format!("{c:?} accepted: {other:?}"))),
        }
    }
    match store.list::<Setting>(&ListQuery::new(0)).await {
        Err(StoreError::LimitExceeded { .. }) => {}
        other => return Err(Failure(format!("limit 0: {other:?}"))),
    }
    let too_many = store.limits().max_list_rows.saturating_add(1);
    match store.list::<Setting>(&ListQuery::new(too_many)).await {
        Err(StoreError::LimitExceeded { .. }) => {}
        other => return Err(Failure(format!("limit above maximum: {other:?}"))),
    }
    // Array membership.
    let s = Sensor {
        id: Id::generate(env),
        name: format!("{prefix}-sensor"),
        site: None,
        address: None,
        status: SensorStatus::Pending,
        software_version: None,
        last_seen: None,
        labels: vec![prefix.clone()],
    };
    store.create(ACTOR, &s).await.map_err(ctx("sensor"))?;
    let n = store
        .count_rows(
            Sensor::TABLE,
            &[Cond::Contains("labels".into(), prefix.clone())],
            false,
        )
        .await
        .map_err(ctx("contains"))?;
    ensure!(n == 1, "array contains: {n}");
    // Soft-deleted rows are listed only on request.
    store
        .delete::<Sensor>(ACTOR, s.id, 1)
        .await
        .map_err(ctx("delete"))?;
    let live = store
        .count_rows(
            Sensor::TABLE,
            &[Cond::Contains("labels".into(), prefix.clone())],
            false,
        )
        .await
        .map_err(ctx("count"))?;
    let all = store
        .count_rows(
            Sensor::TABLE,
            &[Cond::Contains("labels".into(), prefix)],
            true,
        )
        .await
        .map_err(ctx("count"))?;
    ensure!(
        live == 0 && all == 1,
        "include_deleted: live {live}, all {all}"
    );
    Ok(())
}

async fn atomicity(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let head = store
        .audit_records(0, 10_000)
        .await
        .map_err(ctx("audit"))?
        .len();
    let a = user(env, "atomic-a");
    let b = user(env, "atomic-a"); // same username: the second insert fails
    let cs = ChangeSet::new(ACTOR)
        .op(Op::Insert {
            table: User::TABLE,
            id: a.id.uuid(),
            values: a.to_row(),
        })
        .op(Op::Insert {
            table: User::TABLE,
            id: b.id.uuid(),
            values: b.to_row(),
        })
        .audit(AuditInput::new("users.create", "User", a.id.to_string()))
        .outbox(OutboxInput {
            topic: "conformance.atomic".into(),
            key: "a".into(),
            payload: serde_json::json!({}),
        });
    match store.apply(&cs).await {
        Err(e) if is_constraint(&e, "users_username_key") => {}
        other => return Err(Failure(format!("failing change set: {other:?}"))),
    }
    ensure!(
        store
            .get_row(User::TABLE, a.id.uuid())
            .await
            .map_err(ctx("get"))?
            .is_none(),
        "partial change set persisted"
    );
    let after = store
        .audit_records(0, 10_000)
        .await
        .map_err(ctx("audit"))?
        .len();
    ensure!(after == head, "audit appended by a failed change set");
    Ok(())
}

async fn audit(store: &dyn StateStore, env: &dyn Env) -> Outcome {
    let before = store.audit_records(0, 10_000).await.map_err(ctx("audit"))?;
    ensure!(
        !before.is_empty(),
        "typed writes did not append audit records"
    );
    let last = before.last().map_or(0, |r| r.seq);
    let seq = store
        .append_audit(
            ACTOR,
            AuditInput::new(
                "conformance.check",
                "Test",
                Id::<kind::Setting>::generate(env).to_string(),
            )
            .with_details(serde_json::json!({"b": 1, "a": "x"})),
        )
        .await
        .map_err(ctx("append"))?;
    ensure!(seq == last + 1, "sequence {seq} after {last}");
    let recs = store.audit_records(last, 10).await.map_err(ctx("audit"))?;
    ensure!(
        recs.first().map(|r| r.details.as_str()) == Some(r#"{"a":"x","b":1}"#),
        "details not canonical: {:?}",
        recs.first().map(|r| &r.details)
    );
    let all = store.audit_records(0, 10_000).await.map_err(ctx("audit"))?;
    for (i, r) in all.iter().enumerate() {
        ensure!(r.seq == i as i64 + 1, "gap at {}", r.seq);
    }
    let v = store.verify_audit().await.map_err(ctx("verify"))?;
    ensure!(v.is_intact(), "chain broken: {:?}", v.broken);
    ensure!(v.checked == all.len() as u64, "checked {}", v.checked);
    match store
        .append_audit(ACTOR, AuditInput::new("x", "y", "a".repeat(2_000)))
        .await
    {
        Err(StoreError::LimitExceeded { .. }) => {}
        other => return Err(Failure(format!("oversized audit field: {other:?}"))),
    }
    Ok(())
}

async fn outbox(store: &dyn StateStore, clock: Clock<'_>) -> Outcome {
    // Drain what earlier checks left.
    loop {
        let old = store
            .claim_outbox("drain", 1_000, Duration::from_secs(1))
            .await
            .map_err(ctx("drain"))?;
        if old.is_empty() {
            break;
        }
        let seqs: Vec<i64> = old.iter().map(|m| m.seq).collect();
        store
            .ack_outbox("drain", &seqs)
            .await
            .map_err(ctx("drain ack"))?;
    }
    let cs = ChangeSet::new(ACTOR)
        .outbox(OutboxInput {
            topic: "conformance.one".into(),
            key: "k1".into(),
            payload: serde_json::json!({"n": 1}),
        })
        .outbox(OutboxInput {
            topic: "conformance.two".into(),
            key: "k2".into(),
            payload: serde_json::json!({"n": 2}),
        });
    store.apply(&cs).await.map_err(ctx("outbox write"))?;
    let lease = Duration::from_secs(60);
    let got = store
        .claim_outbox("a", 10, lease)
        .await
        .map_err(ctx("claim"))?;
    ensure!(got.len() == 2, "claimed {}", got.len());
    ensure!(
        got.first().map(|m| m.topic.as_str()) == Some("conformance.one")
            && got.iter().all(|m| m.attempts == 1),
        "claim order/attempts: {got:?}"
    );
    ensure!(
        got.windows(2).all(|w| w[0].seq < w[1].seq),
        "claims not in sequence order"
    );
    let none = store
        .claim_outbox("b", 10, lease)
        .await
        .map_err(ctx("claim"))?;
    ensure!(none.is_empty(), "leased messages handed out twice");
    let seqs: Vec<i64> = got.iter().map(|m| m.seq).collect();
    let first = seqs.first().copied().unwrap_or(0);
    let n = store.ack_outbox("b", &seqs).await.map_err(ctx("ack"))?;
    ensure!(n == 0, "ack by a non-holder counted {n}");
    let n = store.ack_outbox("a", &[first]).await.map_err(ctx("ack"))?;
    ensure!(n == 1, "ack counted {n}");
    clock(Duration::from_secs(61));
    let again = store
        .claim_outbox("b", 10, lease)
        .await
        .map_err(ctx("claim"))?;
    ensure!(
        again.len() == 1 && again.first().map(|m| m.attempts) == Some(2),
        "expired lease: {again:?}"
    );
    let n = store
        .ack_outbox("b", &again.iter().map(|m| m.seq).collect::<Vec<_>>())
        .await
        .map_err(ctx("ack"))?;
    ensure!(n == 1, "ack after re-claim counted {n}");
    clock(Duration::from_secs(61));
    let empty = store
        .claim_outbox("c", 10, lease)
        .await
        .map_err(ctx("claim"))?;
    ensure!(empty.is_empty(), "delivered messages handed out again");
    Ok(())
}
