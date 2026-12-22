//! Typed projections: the API's records that have a counterpart table in `rsh-store` keep that
//! table in step, in the same transaction as the record itself. The API reads its own record
//! (lossless, in the generic form); the typed rows are what the rest of the platform reads
//! (retention and erasure jobs, other components, SQL), with foreign keys to `users`.
//!
//! | API record | Table | Notes |
//! |---|---|---|
//! | `ApiKeyRecord` | `api_keys` | `prefix` = key id, `key_hash` = hex SHA-256, `scopes` = roles, owner → `users` |
//! | `Grant` (named grant) | `named_grants` | active grants only (revoked → row removed); one row per (user, permission): a second concurrent grant for the same pair stays in the API record only |
//! | `ApprovalRequest` | `approvals` | `payload` = the full API request; `executing`/`executed`/`failed` are stored as `approved` (the decision), the execution state is in `payload` |
//! | `Placement` | `settings` | one row per token, `placement-of/<token uuid>`: where it was planted, for the pipeline's trip writer (`rsh-workers`, `sinks/store/derived.rs`) |
//!
//! Principals become `users` rows (`username` = principal id, `auth_provider = rsh-api`),
//! created in the same change set the first time they are referenced.

use rsh_base::BoxFuture;
use rsh_core::ids::Id;
use rsh_store::state::model::{
    ApiKey, Approval, ApprovalStatus as SApproval, Honeytoken as TokenRow, NamedGrant, Setting,
    TokenState as STokenState, kind as sk,
};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{Cond, Entity, ListQuery as StateQuery, Op, TableSpec};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::docs::{Projection, Projector, side_row_id};
use super::{clean_json, clean_text};
use crate::auth::apikey::ApiKeyRecord;
use crate::authz::approvals::{ApprovalRequest, ApprovalStatus};
use crate::authz::grants::Grant;
use crate::modules::honeytokens::model::{
    Placement, PlacementMethod, StoredHoneytoken, TokenState,
};

type R<T> = Result<T, rsh_store::StoreError>;

fn upsert<E: Entity>(table: &'static TableSpec, existing: Option<i64>, record: &E) -> Op {
    match existing {
        Some(rev) => Op::Update {
            table,
            id: record.id().uuid(),
            expected_revision: rev,
            values: record.to_row(),
        },
        None => Op::Insert {
            table,
            id: record.id().uuid(),
            values: record.to_row(),
        },
    }
}

async fn delete_if_present(p: &Projector<'_>, table: &'static TableSpec, id: Uuid) -> R<Vec<Op>> {
    Ok(match p.row(table, id).await? {
        Some(row) if row.meta.deleted_at.is_none() => vec![Op::Delete {
            table,
            id,
            expected_revision: row.meta.revision,
        }],
        _ => Vec::new(),
    })
}

fn uuid_of<K: rsh_core::ids::IdKind>(key: &str) -> Option<Uuid> {
    key.parse::<Id<K>>().ok().map(|i| i.uuid())
}

fn integrity(e: impl std::fmt::Display) -> rsh_store::StoreError {
    rsh_store::StoreError::Integrity(e.to_string())
}

/// `ApiKeyRecord` → `api_keys`.
pub struct ApiKeyProjection;

impl Projection<ApiKeyRecord> for ApiKeyProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a ApiKeyRecord>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<crate::ids::kind::ApiKey>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_present(p, ApiKey::TABLE, uuid).await;
            };
            let existing = p.row(ApiKey::TABLE, uuid).await?.map(|r| r.meta.revision);
            let (user, create) = p.user(&v.owner).await?;
            let record = ApiKey {
                id: Id::<sk::ApiKey>::from_uuid(uuid).map_err(integrity)?,
                user_id: user,
                name: clean_text(&v.name, 256),
                prefix: v.id.to_string(),
                key_hash: hex::encode(v.secret_sha256.0),
                scopes: v.roles.iter().map(|r| r.as_str().to_owned()).collect(),
                expires_at: Some(v.expires_at),
                last_used_at: v.last_used_at,
                revoked_at: v.revoked_at,
            };
            let mut ops: Vec<Op> = create.into_iter().collect();
            ops.push(upsert(ApiKey::TABLE, existing, &record));
            Ok(ops)
        })
    }
}

/// `Grant` → `named_grants` (active grants).
pub struct GrantProjection;

impl Projection<Grant> for GrantProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a Grant>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<crate::ids::kind::Grant>(key) else {
                return Ok(Vec::new());
            };
            let v = match value {
                Some(v) if v.revoked_at.is_none() => v,
                _ => return delete_if_present(p, NamedGrant::TABLE, uuid).await,
            };
            let existing = p
                .row(NamedGrant::TABLE, uuid)
                .await?
                .map(|r| r.meta.revision);
            let mut ops = Vec::new();
            let (user, create) = p.user(&v.principal).await?;
            ops.extend(create);
            if existing.is_none() {
                // One row per (user, permission): another active grant keeps the slot.
                let q = StateQuery::new(1)
                    .when(Cond::Eq("user_id".into(), SqlValue::Uuid(user.uuid())))
                    .when(Cond::Eq(
                        "grant_name".into(),
                        SqlValue::Text(v.permission.as_str().into()),
                    ));
                if !p
                    .state
                    .list_rows(NamedGrant::TABLE, &q)
                    .await?
                    .rows
                    .is_empty()
                {
                    return Ok(ops);
                }
            }
            let granted_by = if v.created_by.starts_with("user:") && v.created_by != v.principal {
                let (u, create) = p.user(&v.created_by).await?;
                ops.extend(create);
                Some(u)
            } else {
                None
            };
            let record = NamedGrant {
                id: Id::<sk::NamedGrant>::from_uuid(uuid).map_err(integrity)?,
                user_id: user,
                grant_name: v.permission.as_str().into(),
                granted_by,
                approval_id: None,
                expires_at: Some(v.expires_at),
            };
            ops.push(upsert(NamedGrant::TABLE, existing, &record));
            Ok(ops)
        })
    }
}

/// `ApprovalRequest` → `approvals`.
pub struct ApprovalProjection;

fn status_of(s: ApprovalStatus) -> SApproval {
    match s {
        ApprovalStatus::Pending => SApproval::Pending,
        ApprovalStatus::Rejected => SApproval::Rejected,
        ApprovalStatus::Cancelled => SApproval::Cancelled,
        ApprovalStatus::Expired => SApproval::Expired,
        ApprovalStatus::Approved
        | ApprovalStatus::Executing
        | ApprovalStatus::Executed
        | ApprovalStatus::Failed => SApproval::Approved,
    }
}

impl Projection<ApprovalRequest> for ApprovalProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a ApprovalRequest>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<crate::ids::kind::Approval>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_present(p, Approval::TABLE, uuid).await;
            };
            let existing = p.row(Approval::TABLE, uuid).await?.map(|r| r.meta.revision);
            let mut ops = Vec::new();
            let (requested_by, create) = p.user(&v.requested_by).await?;
            ops.extend(create);
            let decided_by = match &v.decided_by {
                Some(d) => {
                    let (u, create) = p.user(d).await?;
                    ops.extend(create);
                    Some(u)
                }
                None => None,
            };
            let payload = super::clean_json(serde_json::to_value(v).map_err(integrity)?);
            let record = Approval {
                id: Id::<sk::Approval>::from_uuid(uuid).map_err(integrity)?,
                action: v.kind.as_str().into(),
                subject: clean_text(&v.object_id, 512),
                reason: clean_text(&v.reason, 4096),
                requested_by,
                status: status_of(v.status),
                decided_by,
                decided_at: v.decided_at,
                expires_at: v.expires_at,
                payload,
            };
            ops.push(upsert(Approval::TABLE, existing, &record));
            Ok(ops)
        })
    }
}

/// `StoredHoneytoken` → `honeytokens`: the row the workers' trip rows reference and their
/// enrich stage reads. `kind` is the descriptor, `fingerprint` the keyed hash of the value
/// (never the value), `placement` the minter placement; no decoy reference (decoys are API
/// records without a typed row). A token the pipeline marked `tripped` stays so until retired.
pub struct HoneytokenProjection;

impl Projection<StoredHoneytoken> for HoneytokenProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a StoredHoneytoken>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(uuid) = uuid_of::<rsh_core::ids::kind::Honeytoken>(key) else {
                return Ok(Vec::new());
            };
            let Some(v) = value else {
                return delete_if_present(p, TokenRow::TABLE, uuid).await;
            };
            let existing = p.row(TokenRow::TABLE, uuid).await?;
            let id = Id::from_uuid(uuid).map_err(integrity)?;
            let tripped = existing
                .as_ref()
                .and_then(|r| TokenRow::from_row(id, r.values.clone()).ok())
                .is_some_and(|r| r.state == STokenState::Tripped);
            let state = match v.token.state {
                TokenState::Retired => STokenState::Retired,
                TokenState::Active if tripped => STokenState::Tripped,
                TokenState::Active => STokenState::Planted,
            };
            let record = TokenRow {
                id,
                kind: clean_text(&v.token.descriptor, 128),
                label: clean_text(&v.token.name, 256),
                decoy_id: None,
                placement: Some(format!("minter:{}", v.token.minter_placement)),
                fingerprint: clean_text(&v.token.value_hash, 256),
                state,
            };
            let revision = existing
                .as_ref()
                .filter(|r| r.meta.deleted_at.is_none())
                .map(|r| r.meta.revision);
            Ok(vec![upsert(TokenRow::TABLE, revision, &record)])
        })
    }
}

/// Key prefix of the placement index rows: `placement-of/<token uuid>`.
pub const PLACEMENT_INDEX: &str = "placement-of/";
/// Most placements listed for a token in its index row.
pub const MAX_INDEXED_PLACEMENTS: usize = 16;

/// Where a token was planted, as the pipeline reads it.
#[derive(Default, Serialize, Deserialize)]
struct PlacementIndex {
    placements: Vec<IndexedPlacement>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Serialize, Deserialize)]
struct IndexedPlacement {
    placement_id: String,
    decoy_id: Option<String>,
    location: String,
    method: PlacementMethod,
    session_id: Option<String>,
}

/// `Placement` → its token's index row in `settings` (never the token value: a placement
/// holds none). Placements are not deleted, so nothing leaves the index.
pub struct PlacementProjection;

impl Projection<Placement> for PlacementProjection {
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        _key: &'a str,
        value: Option<&'a Placement>,
    ) -> BoxFuture<'a, R<Vec<Op>>> {
        Box::pin(async move {
            let Some(v) = value else {
                return Ok(Vec::new());
            };
            let token = v.token_id.uuid().to_string();
            let uuid = side_row_id("placement-of", &token);
            let id = Id::<sk::Setting>::from_uuid(uuid).map_err(integrity)?;
            let existing = p.row(Setting::TABLE, uuid).await?;
            let mut index: PlacementIndex = existing
                .as_ref()
                .and_then(|r| Setting::from_row(id, r.values.clone()).ok())
                .and_then(|s| serde_json::from_value(s.value).ok())
                .unwrap_or_default();
            let placement_id = v.id.to_string();
            index.placements.retain(|x| x.placement_id != placement_id);
            if index.placements.len() < MAX_INDEXED_PLACEMENTS {
                index.placements.push(IndexedPlacement {
                    placement_id,
                    decoy_id: v.decoy_id.map(|d| d.to_string()),
                    location: clean_text(&v.location, 512),
                    method: v.method,
                    session_id: v.session_id.map(|s| s.to_string()),
                });
            } else {
                index.truncated = true;
            }
            let record = Setting {
                id,
                key: format!("{PLACEMENT_INDEX}{token}"),
                value: clean_json(serde_json::to_value(&index).map_err(integrity)?),
            };
            let revision = existing.map(|r| r.meta.revision);
            Ok(vec![upsert(Setting::TABLE, revision, &record)])
        })
    }
}
