//! Typed projections of the API's other records that have an `rsh-store` table, kept in step in
//! the same change set as the record itself (see [`super::projections`] for the pattern).
//!
//! | API record | Table | Notes |
//! |---|---|---|
//! | `Case` | `cases`, `case_items` | items follow the record (added and removed); a token-trip item is the `session` item of the trip, else the `event` item that recorded it, else not projected; an artifact item is an `object` item by digest; an unset severity is `informational`; `legal_hold` and `retain_until` follow the record |
//! | `Stored<SavedSearch>` | `saved_searches` | owner = creator; `query` = `{operation_id, q, sort}` |
//! | `Stored<Suppression>` | `suppression_rules` | `matcher` = `{filter, compiled}`, `compiled` being the [`Matcher`](rsh_alert::console::Matcher) the workers apply |
//! | `IntegrationRecord` | `integrations` | `config` = endpoint, audit forwarding, plain settings and the names of the secrets (never the sealed values) |
//! | `Stored<Persona>` | `personas` | `name` = persona slug, `descriptor` = the persona |
//! | `Stored<ProfileVersion>` | `profile_versions` | id derived from the creation time and `name@version`; channel → status (`development` draft, `canary` verified, `fleet` active, `withdrawn` retired); a version a decoy row references is retired rather than removed |
//! | `Stored<Sensor>` | `sensors` | `site` = region, `address` = first address, labels `group:`/`provider:` |
//! | `Stored<Decoy>` | `decoys` | `name` = name or id; first address; first profile binding's version row; projected once its persona row exists |
//! | `Published` | `desired_state_documents` | one row per generation (the farm document), earlier active rows superseded |
//! | `StoredHoneytoken` | `honeytokens` | [`super::projections::HoneytokenProjection`] plus `decoy_id`, the first of its decoys that has a `decoys` row |
//!
//! A row whose unique slot (a name, a generation) is held by another row is not written: the
//! API record stays authoritative and the API write never fails on a projection conflict. API
//! feeds are not projected: the `feeds` table is the publish stage's, which the API serves as
//! the pipeline's feeds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::fleet::{Decoy, LifecycleState, NodeState, Sensor};
use rsh_core::ids::{Id, IdKind};
use rsh_core::persona::Persona;
use rsh_core::vocab::Severity;
use rsh_store::state::model::{
    Case as CaseRow, CaseItem as ItemRow, CaseItemKind as RowItemKind, CaseStatus as RowCase,
    Decoy as DecoyRow, DecoyStatus, DesiredStateDoc, DesiredStatus, Honeytoken as TokenRow,
    Integration as IntegrationRow, Persona as PersonaRow, ProfileStatus,
    ProfileVersion as ProfileRow, RuleKind, SavedSearch as SearchRow, Sensor as SensorRow,
    SensorStatus, SuppressionRule, TokenTrip as TripRow,
};
use rsh_store::state::value::{Doc, SqlValue};
use rsh_store::state::{Cond, Entity, ListQuery as StateQuery, Op, StoredRow, TableSpec};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::clean_text;
use super::docs::{Projection, Projector};
use super::projections::HoneytokenProjection;
use crate::app::Registrar;
use crate::list::filter::FilterLimits;
use crate::modules::admin::integrations::IntegrationRecord;
use crate::modules::cases::model::{Case, CaseItemKind, CaseStatus};
use crate::modules::detection::alerts::{Suppression, SuppressionKind, suppression_matcher};
use crate::modules::fleet::model::{ProfileVersion, Published, ReleaseChannel};
use crate::modules::honeytokens::StoredHoneytoken;
use crate::modules::sessions::SavedSearch;
use crate::modules::shared::Stored;

type R<T> = Result<T, rsh_store::StoreError>;

/// Limits a stored suppression filter is read again with (it was validated when written).
const STORED_FILTER: FilterLimits = FilterLimits {
    max_bytes: 64 << 10,
    max_depth: 64,
    max_terms: 1024,
    max_value_bytes: 4096,
    max_wildcards: 64,
};

/// [`super::projections::HoneytokenProjection`] with the decoy the token is planted on: the
/// row holds one, the first of the token's decoys that has a `decoys` row (the column refers to
/// it). A decoy projected later is named by the token's next change.
pub struct HoneytokenDecoyProjection;

impl Projection<StoredHoneytoken> for HoneytokenDecoyProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a StoredHoneytoken>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let mut ops = HoneytokenProjection.ops(p, key, value).await?;
            let Some(v) = value else {
                return Ok(ops);
            };
            let mut planted = None;
            for decoy in &v.token.decoys {
                let row = current(p, DecoyRow::TABLE, decoy.uuid()).await?;
                if row.is_some_and(|r| r.meta.deleted_at.is_none()) {
                    planted = Some(id_of::<rsh_core::ids::kind::Decoy>(decoy.uuid())?);
                    break;
                }
            }
            if planted.is_none() {
                return Ok(ops);
            }
            for op in &mut ops {
                let (Op::Insert {
                    table, id, values, ..
                }
                | Op::Update {
                    table, id, values, ..
                }) = op
                else {
                    continue;
                };
                if table.name != TokenRow::TABLE.name {
                    continue;
                }
                let mut row = TokenRow::from_row(id_of(*id)?, values.clone()).map_err(integrity)?;
                row.decoy_id = planted;
                *values = row.to_row();
            }
            Ok(ops)
        })
    }
}

/// Registers the repositories of the projected records (before the modules, which then share
/// them), with the capacities their modules use.
pub fn register(r: &mut Registrar) {
    r.repository_with::<Case>("case", 100_000, Some(Arc::new(CaseProjection)));
    r.repository_with::<Stored<SavedSearch>>(
        "saved_search",
        10_000,
        Some(Arc::new(SavedSearchProjection)),
    );
    r.repository_with::<Stored<Suppression>>(
        "suppression",
        10_000,
        Some(Arc::new(SuppressionProjection)),
    );
    r.repository_with::<IntegrationRecord>(
        "integration_record",
        1_000,
        Some(Arc::new(IntegrationProjection)),
    );
    r.repository_with::<Stored<Persona>>("persona", 100_000, Some(Arc::new(PersonaProjection)));
    r.repository_with::<Stored<ProfileVersion>>(
        "profile_version",
        100_000,
        Some(Arc::new(ProfileProjection)),
    );
    r.repository_with::<Stored<Sensor>>("sensor", 10_000, Some(Arc::new(SensorProjection)));
    r.repository_with::<Stored<Decoy>>("decoy", 100_000, Some(Arc::new(DecoyProjection)));
    r.repository_with::<Published>("published", 16, Some(Arc::new(DesiredStateProjection)));
}

fn integrity(e: impl std::fmt::Display) -> rsh_store::StoreError {
    rsh_store::StoreError::Integrity(e.to_string())
}

fn uuid_of<K: IdKind>(key: &str) -> Option<Uuid> {
    key.parse::<Id<K>>().ok().map(|i| i.uuid())
}

fn id_of<K: IdKind>(uuid: Uuid) -> R<Id<K>> {
    Id::from_uuid(uuid).map_err(integrity)
}

/// A version-7 UUID with the time `at_ms` and the other bits from SHA-256 of `key`: the same
/// record always targets the same row.
pub(crate) fn derived_uuid(at_ms: i64, key: &str) -> Uuid {
    let digest = Sha256::digest(key.as_bytes());
    let mut random = [0u8; 10];
    for (r, d) in random.iter_mut().zip(digest.iter()) {
        *r = *d;
    }
    let ms = u64::try_from(at_ms.max(0)).unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    uuid::Builder::from_unix_timestamp_millis(ms, &random).into_uuid()
}

/// The row of `id` (live or soft-deleted).
async fn current(p: &Projector<'_>, table: &'static TableSpec, id: Uuid) -> R<Option<StoredRow>> {
    p.row(table, id).await
}

/// Insert, update or restore-then-update `values` at `id`.
fn write(
    table: &'static TableSpec,
    existing: Option<&StoredRow>,
    id: Uuid,
    values: Vec<SqlValue>,
) -> Vec<Op> {
    match existing {
        None => vec![Op::Insert { table, id, values }],
        Some(row) if row.meta.deleted_at.is_some() => vec![
            Op::Restore {
                table,
                id,
                expected_revision: row.meta.revision,
            },
            Op::Update {
                table,
                id,
                expected_revision: row.meta.revision.saturating_add(1),
                values,
            },
        ],
        Some(row) => {
            if row.values == values {
                Vec::new()
            } else {
                vec![Op::Update {
                    table,
                    id,
                    expected_revision: row.meta.revision,
                    values,
                }]
            }
        }
    }
}

async fn delete_if_live(p: &Projector<'_>, table: &'static TableSpec, id: Uuid) -> R<Vec<Op>> {
    Ok(match current(p, table, id).await? {
        Some(row) if row.meta.deleted_at.is_none() => vec![Op::Delete {
            table,
            id,
            expected_revision: row.meta.revision,
        }],
        _ => Vec::new(),
    })
}

/// Whether no other row (live or deleted) holds the unique slot `conds`.
async fn slot_free(
    p: &Projector<'_>,
    table: &'static TableSpec,
    conds: Vec<Cond>,
    id: Uuid,
) -> R<bool> {
    let mut q = StateQuery::new(2);
    q.include_deleted = true;
    for c in conds {
        q = q.when(c);
    }
    let page = p.state.list_rows(table, &q).await?;
    Ok(page.rows.iter().all(|r| r.id == id))
}

fn text(column: &str, v: &str) -> Cond {
    Cond::Eq(column.into(), SqlValue::Text(v.to_owned()))
}

/// The `users` row of a `user:` principal (others have none), with its creation if new.
async fn user_of(
    p: &Projector<'_>,
    principal: &str,
    ops: &mut Vec<Op>,
) -> R<Option<rsh_store::state::model::UserId>> {
    if !principal.starts_with("user:") {
        return Ok(None);
    }
    let (id, create) = p.user(principal).await?;
    ops.extend(create);
    Ok(Some(id))
}

/// `Case` → `cases` and `case_items`.
pub struct CaseProjection;

fn case_status(s: CaseStatus) -> RowCase {
    match s {
        CaseStatus::Open => RowCase::Open,
        CaseStatus::Investigating => RowCase::Investigating,
        CaseStatus::Closed => RowCase::Closed,
    }
}

fn item_kind(k: CaseItemKind) -> Option<RowItemKind> {
    match k {
        CaseItemKind::Alert => Some(RowItemKind::Alert),
        CaseItemKind::Session => Some(RowItemKind::Session),
        CaseItemKind::Artifact => Some(RowItemKind::Object),
        CaseItemKind::Note => Some(RowItemKind::Note),
        CaseItemKind::TokenTrip => None,
    }
}

/// What a token trip attached to a case is evidence of: its session, else the event that
/// recorded it. `None` when the trip names neither.
async fn trip_evidence(p: &Projector<'_>, trip: &str) -> R<Option<(RowItemKind, String)>> {
    let Some(uuid) = uuid_of::<crate::ids::kind::TokenTrip>(trip) else {
        return Ok(None);
    };
    let Some(row) = current(p, TripRow::TABLE, uuid).await? else {
        return Ok(None);
    };
    // A row that does not read names nothing to keep.
    let Ok(row) = TripRow::from_row(id_of(uuid)?, row.values) else {
        return Ok(None);
    };
    let session = row
        .detail
        .pointer("/observed/session_id")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Ok(session
        .map(|s| (RowItemKind::Session, s))
        .or_else(|| row.event_key.map(|k| (RowItemKind::Event, k))))
}

/// The `case_items` rows of `case`, at most `max`.
async fn case_items(p: &Projector<'_>, case: Uuid, max: usize) -> R<BTreeMap<Uuid, StoredRow>> {
    let page_size = p.state.limits().max_list_rows.clamp(1, 1000);
    let mut out = BTreeMap::new();
    let mut after = None;
    loop {
        let mut q =
            StateQuery::new(page_size).when(Cond::Eq("case_id".into(), SqlValue::Uuid(case)));
        q.after = after;
        let page = p.state.list_rows(ItemRow::TABLE, &q).await?;
        let n = page.rows.len();
        after = page.rows.last().map(|r| r.id);
        for r in page.rows {
            out.insert(r.id, r);
        }
        if n < page_size as usize || out.len() >= max || after.is_none() {
            return Ok(out);
        }
    }
}

impl Projection<Case> for CaseProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Case>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<rsh_core::ids::kind::Case>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, CaseRow::TABLE, uuid).await;
            };
            let id = id_of(uuid)?;
            let existing = current(p, CaseRow::TABLE, uuid).await?;
            let mut ops = Vec::new();
            let assignee = match v.assignee.as_deref() {
                Some(a) => user_of(p, a, &mut ops).await?,
                None => None,
            };
            let row = CaseRow {
                id,
                title: clean_text(&v.title, 512),
                status: case_status(v.status),
                severity: v.severity.unwrap_or(Severity::Informational),
                summary: v.description.as_deref().map(|d| clean_text(d, 4096)),
                assignee,
                legal_hold: v.legal_hold.is_some(),
                closed_at: v.closed_at,
                retain_until: v.retain_until,
            };
            ops.extend(write(CaseRow::TABLE, existing.as_ref(), uuid, row.to_row()));
            let have = case_items(
                p,
                uuid,
                crate::modules::cases::model::MAX_ITEMS.saturating_mul(2),
            )
            .await?;
            let mut wanted = BTreeSet::new();
            for item in &v.items {
                let item_uuid = item.id.uuid();
                wanted.insert(item_uuid);
                if have.contains_key(&item_uuid) {
                    continue;
                }
                let named = item
                    .ref_id
                    .clone()
                    .or_else(|| item.note_id.map(|n| n.to_string()))
                    .unwrap_or_default();
                let (kind, item_ref) = match item_kind(item.kind) {
                    Some(kind) => (kind, named),
                    None => match trip_evidence(p, &named).await? {
                        Some(evidence) => evidence,
                        None => continue,
                    },
                };
                let added_by = user_of(p, &item.added_by, &mut ops).await?;
                let row = ItemRow {
                    id: id_of(item_uuid)?,
                    case_id: id,
                    item_kind: kind,
                    item_ref: clean_text(&item_ref, 256),
                    note: item.text.as_deref().map(|t| clean_text(t, 4096)),
                    sha256: None,
                    added_by,
                };
                ops.push(Op::Insert {
                    table: ItemRow::TABLE,
                    id: item_uuid,
                    values: row.to_row(),
                });
            }
            for (gone, row) in have.iter().filter(|(k, _)| !wanted.contains(*k)) {
                ops.push(Op::Delete {
                    table: ItemRow::TABLE,
                    id: *gone,
                    expected_revision: row.meta.revision,
                });
            }
            Ok(ops)
        })
    }
}

/// `Stored<SavedSearch>` → `saved_searches`.
pub struct SavedSearchProjection;

impl Projection<Stored<SavedSearch>> for SavedSearchProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Stored<SavedSearch>>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<crate::ids::kind::SavedSearch>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, SearchRow::TABLE, uuid).await;
            };
            let mut ops = Vec::new();
            let (owner, create) = p.user(&v.meta.created_by).await?;
            ops.extend(create);
            let name = clean_text(&v.spec.name, 256);
            if !slot_free(
                p,
                SearchRow::TABLE,
                vec![
                    Cond::Eq("owner_id".into(), SqlValue::Uuid(owner.uuid())),
                    text("name", &name),
                ],
                uuid,
            )
            .await?
            {
                return Ok(ops);
            }
            let row = SearchRow {
                id: id_of(uuid)?,
                owner_id: owner,
                name,
                query: json!({
                    "operation_id": v.spec.operation_id,
                    "q": v.spec.q,
                    "sort": v.spec.sort,
                }),
                shared: v.spec.shared,
            };
            let existing = current(p, SearchRow::TABLE, uuid).await?;
            ops.extend(write(
                SearchRow::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ));
            Ok(ops)
        })
    }
}

/// `Stored<Suppression>` → `suppression_rules`.
pub struct SuppressionProjection;

impl Projection<Stored<Suppression>> for SuppressionProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Stored<Suppression>>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<crate::ids::kind::Suppression>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, SuppressionRule::TABLE, uuid).await;
            };
            let mut ops = Vec::new();
            let created_by = user_of(p, &v.meta.created_by, &mut ops).await?;
            let row = SuppressionRule {
                id: id_of(uuid)?,
                kind: match v.spec.kind {
                    SuppressionKind::Suppress => RuleKind::Suppress,
                    SuppressionKind::Mute => RuleKind::Mute,
                },
                name: clean_text(&v.spec.name, 256),
                // The writes are validated with the configured limits, which may be wider
                // than the defaults.
                matcher: json!({
                    "filter": v.spec.filter,
                    "compiled": suppression_matcher(&v.spec.filter, STORED_FILTER).ok(),
                }),
                reason: clean_text(&v.spec.reason, 1024),
                expires_at: Some(v.spec.expires_at),
                created_by,
                enabled: v.spec.enabled,
            };
            let existing = current(p, SuppressionRule::TABLE, uuid).await?;
            ops.extend(write(
                SuppressionRule::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ));
            Ok(ops)
        })
    }
}

/// `IntegrationRecord` → `integrations` (no secret value).
pub struct IntegrationProjection;

impl Projection<IntegrationRecord> for IntegrationProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a IntegrationRecord>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<crate::ids::kind::Integration>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, IntegrationRow::TABLE, uuid).await;
            };
            let name = clean_text(&v.name, 256);
            if !slot_free(p, IntegrationRow::TABLE, vec![text("name", &name)], uuid).await? {
                return Ok(Vec::new());
            }
            let row = IntegrationRow {
                id: id_of(uuid)?,
                kind: v.kind.as_str().to_owned(),
                name,
                config: json!({
                    "endpoint": v.endpoint,
                    "forward_audit": v.forward_audit,
                    "settings": v.settings,
                    "secrets": v.secrets.keys().collect::<Vec<_>>(),
                }),
                secret: None,
                enabled: v.enabled,
            };
            let existing = current(p, IntegrationRow::TABLE, uuid).await?;
            Ok(write(
                IntegrationRow::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ))
        })
    }
}

/// `Stored<Persona>` → `personas`.
pub struct PersonaProjection;

impl Projection<Stored<Persona>> for PersonaProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Stored<Persona>>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<rsh_core::ids::kind::Persona>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, PersonaRow::TABLE, uuid).await;
            };
            let name = clean_text(&v.spec.persona, 256);
            if !slot_free(p, PersonaRow::TABLE, vec![text("name", &name)], uuid).await? {
                return Ok(Vec::new());
            }
            let row = PersonaRow {
                id: id_of(uuid)?,
                name,
                description: None,
                descriptor: serde_json::to_value(&v.spec).map_err(integrity)?,
            };
            let existing = current(p, PersonaRow::TABLE, uuid).await?;
            Ok(write(
                PersonaRow::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ))
        })
    }
}

/// `Stored<ProfileVersion>` → `profile_versions`.
pub struct ProfileProjection;

fn profile_status(c: ReleaseChannel) -> ProfileStatus {
    match c {
        ReleaseChannel::Development => ProfileStatus::Draft,
        ReleaseChannel::Canary => ProfileStatus::Verified,
        ReleaseChannel::Fleet => ProfileStatus::Active,
        ReleaseChannel::Withdrawn => ProfileStatus::Retired,
    }
}

/// The `profile_versions` row of `name@version`, if any.
async fn profile_row(p: &Projector<'_>, name: &str, version: &str) -> R<Option<StoredRow>> {
    let q = StateQuery::new(1)
        .when(text("profile", name))
        .when(text("version", version));
    Ok(p.state
        .list_rows(ProfileRow::TABLE, &q)
        .await?
        .rows
        .into_iter()
        .next())
}

impl Projection<Stored<ProfileVersion>> for ProfileProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Stored<ProfileVersion>>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Ok(profile) = key.parse::<rsh_core::ProfileRef>() else {
                return Ok(Vec::new());
            };
            let name = clean_text(profile.name(), 256);
            let version = clean_text(profile.version(), 128);
            let existing = profile_row(p, &name, &version).await?;
            let Some(v) = value else {
                let Some(row) = existing else {
                    return Ok(Vec::new());
                };
                let q = StateQuery::new(1).when(Cond::Eq(
                    "profile_version_id".into(),
                    SqlValue::Uuid(row.id),
                ));
                let referenced = !p
                    .state
                    .list_rows(
                        DecoyRow::TABLE,
                        &StateQuery {
                            include_deleted: true,
                            ..q
                        },
                    )
                    .await?
                    .rows
                    .is_empty();
                if !referenced {
                    return Ok(vec![Op::Delete {
                        table: ProfileRow::TABLE,
                        id: row.id,
                        expected_revision: row.meta.revision,
                    }]);
                }
                let id = id_of(row.id)?;
                let Ok(mut kept) = ProfileRow::from_row(id, row.values.clone()) else {
                    return Ok(Vec::new());
                };
                kept.status = ProfileStatus::Retired;
                return Ok(write(ProfileRow::TABLE, Some(&row), row.id, kept.to_row()));
            };
            let uuid = existing.as_ref().map(|r| r.id).unwrap_or_else(|| {
                derived_uuid(
                    v.meta.created_at.unix_millis(),
                    &format!("profile_version/{key}"),
                )
            });
            let row = ProfileRow {
                id: id_of(uuid)?,
                profile: name,
                version,
                bundle_sha256: hex::encode(v.spec.bundle_sha256.0),
                status: profile_status(v.spec.channel),
                verified_against: None,
                notes: v.spec.notes.as_deref().map(|n| clean_text(n, 4096)),
            };
            Ok(write(
                ProfileRow::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ))
        })
    }
}

/// `Stored<Sensor>` → `sensors`.
pub struct SensorProjection;

fn sensor_status(s: NodeState) -> SensorStatus {
    match s {
        NodeState::Provisioning => SensorStatus::Pending,
        NodeState::Active | NodeState::Draining => SensorStatus::Online,
        NodeState::Down => SensorStatus::Offline,
        NodeState::Retired => SensorStatus::Retired,
    }
}

impl Projection<Stored<Sensor>> for SensorProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Stored<Sensor>>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<rsh_core::ids::kind::Sensor>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, SensorRow::TABLE, uuid).await;
            };
            let name = clean_text(&v.spec.name, 256);
            if !slot_free(p, SensorRow::TABLE, vec![text("name", &name)], uuid).await? {
                return Ok(Vec::new());
            }
            let existing = current(p, SensorRow::TABLE, uuid).await?;
            let id = id_of(uuid)?;
            let kept = existing
                .as_ref()
                .and_then(|r| SensorRow::from_row(id, r.values.clone()).ok());
            let mut labels = vec![format!("group:{}", clean_text(&v.spec.group, 128))];
            if let Some(provider) = &v.spec.provider {
                labels.push(format!("provider:{}", clean_text(provider, 128)));
            }
            let row = SensorRow {
                id,
                name,
                site: v.spec.region.as_deref().map(|r| clean_text(r, 128)),
                address: v.spec.addresses.first().map(|a| ipnet::IpNet::from(*a)),
                status: sensor_status(v.spec.state),
                software_version: kept.as_ref().and_then(|k| k.software_version.clone()),
                last_seen: kept.and_then(|k| k.last_seen),
                labels,
            };
            Ok(write(
                SensorRow::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ))
        })
    }
}

/// `Stored<Decoy>` → `decoys`.
pub struct DecoyProjection;

fn decoy_status(s: LifecycleState) -> DecoyStatus {
    match s {
        LifecycleState::Draft | LifecycleState::PendingApproval | LifecycleState::Approved => {
            DecoyStatus::Draft
        }
        LifecycleState::Deploying
        | LifecycleState::Active
        | LifecycleState::Burned
        | LifecycleState::Rotating => DecoyStatus::Deployed,
        LifecycleState::Paused => DecoyStatus::Paused,
        LifecycleState::Retiring | LifecycleState::Retired => DecoyStatus::Retired,
    }
}

impl Projection<Stored<Decoy>> for DecoyProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Stored<Decoy>>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<rsh_core::ids::kind::Decoy>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_live(p, DecoyRow::TABLE, uuid).await;
            };
            let d = &v.spec;
            let persona = d.persona.uuid();
            if current(p, PersonaRow::TABLE, persona).await?.is_none() {
                // The foreign key needs the persona row; the next change of the decoy retries.
                return Ok(Vec::new());
            }
            let name = clean_text(d.name.as_deref().unwrap_or(key), 256);
            if !slot_free(p, DecoyRow::TABLE, vec![text("name", &name)], uuid).await? {
                return Ok(Vec::new());
            }
            let profile_version_id = match d.profiles.first() {
                Some(b) => profile_row(p, b.profile.name(), b.profile.version())
                    .await?
                    .map(|r| id_of(r.id))
                    .transpose()?,
                None => None,
            };
            let row = DecoyRow {
                id: id_of(uuid)?,
                name,
                sensor_id: None,
                persona_id: id_of(persona)?,
                profile_version_id,
                exposure: d.exposure,
                status: decoy_status(d.lifecycle),
                address: d.addresses.first().map(|a| ipnet::IpNet::from(*a)),
            };
            let existing = current(p, DecoyRow::TABLE, uuid).await?;
            Ok(write(
                DecoyRow::TABLE,
                existing.as_ref(),
                uuid,
                row.to_row(),
            ))
        })
    }
}

/// `Published` → `desired_state_documents`.
pub struct DesiredStateProjection;

impl Projection<Published> for DesiredStateProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        _key: &'a str,
        value: Option<&'a Published>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(v) = value else {
                return Ok(Vec::new());
            };
            let Ok(generation) = i64::try_from(v.generation) else {
                return Ok(Vec::new());
            };
            let Some(state) = v.documents.get("farm").and_then(|d| {
                serde_json::from_str::<rsh_core::fleet::DesiredState>(&d.payload).ok()
            }) else {
                return Ok(Vec::new());
            };
            let uuid = derived_uuid(
                v.issued_at.unix_millis(),
                &format!("desired_state/{generation}"),
            );
            if !slot_free(
                p,
                DesiredStateDoc::TABLE,
                vec![Cond::Eq("generation".into(), SqlValue::BigInt(generation))],
                uuid,
            )
            .await?
                || current(p, DesiredStateDoc::TABLE, uuid).await?.is_some()
            {
                return Ok(Vec::new());
            }
            let mut ops = Vec::new();
            let q = StateQuery::new(16).when(text("status", DesiredStatus::Active.as_str()));
            for row in p.state.list_rows(DesiredStateDoc::TABLE, &q).await?.rows {
                let id = id_of(row.id)?;
                let Ok(mut old) = DesiredStateDoc::from_row(id, row.values.clone()) else {
                    continue;
                };
                old.status = DesiredStatus::Superseded;
                ops.extend(write(
                    DesiredStateDoc::TABLE,
                    Some(&row),
                    row.id,
                    old.to_row(),
                ));
            }
            let approved_by = user_of(p, &v.issued_by, &mut ops).await?;
            let row = DesiredStateDoc {
                id: id_of(uuid)?,
                generation,
                status: DesiredStatus::Active,
                document: Doc(state),
                approved_by,
            };
            ops.push(Op::Insert {
                table: DesiredStateDoc::TABLE,
                id: uuid,
                values: row.to_row(),
            });
            Ok(ops)
        })
    }
}
