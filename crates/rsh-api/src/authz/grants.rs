//! Named grants: a person may use a ○ permission of the matrix (clear-text passwords) only
//! while holding a grant that names them, the permission, a reason and an expiry. Grants are
//! created and revoked by administrators through the API; a grant never names its creator
//! (nobody grants themselves). Each use of a grant is audited with the grant's identifier.

use std::sync::{Arc, LazyLock};

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::authz::Permission;
use crate::ids::GrantId;
use crate::list::filter::{Cmp, Predicate, Term};
use crate::list::{FieldSet, Filter, ListQuery};
use crate::store::{Repository, StoreError};

/// A named grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Identifier.
    pub id: GrantId,
    /// Principal holding it (`user:<subject>`).
    pub principal: String,
    /// Permission it opens.
    pub permission: Permission,
    /// Why it was granted (ticket, case, investigation).
    pub reason: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Administrator who created it.
    pub created_by: String,
    /// Expiry (mandatory).
    pub expires_at: Timestamp,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// Who revoked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
}

impl Grant {
    /// Active at `now`: not revoked and not expired.
    pub fn active(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// Filterable fields of grants.
pub fn grant_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Grant identifier.")
            .sortable()
            .keyword("principal", "/principal", "Principal holding the grant.")
            .sortable()
            .enumeration(
                "permission",
                "/permission",
                "Permission the grant opens.",
                crate::enum_values!(Permission),
            )
            .text("reason", "/reason", "Reason given.")
            .keyword("created_by", "/created_by", "Administrator who created it.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .date("revoked_at", "/revoked_at", "Revocation time.")
            .free_text("/reason")
            .build()
    });
    &SET
}

/// Looks up the grant a principal holds for a permission.
pub trait GrantStore: Send + Sync + 'static {
    /// An active grant of `permission` held by `principal` at `now`, if any.
    fn active<'a>(
        &'a self,
        principal: &'a str,
        permission: Permission,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<Grant>, StoreError>>;
}

/// [`GrantStore`] over a grant [`Repository`].
pub struct RepoGrantStore {
    repo: Arc<dyn Repository<Grant>>,
}

impl RepoGrantStore {
    /// Grants stored in `repo`.
    pub fn new(repo: Arc<dyn Repository<Grant>>) -> Self {
        Self { repo }
    }
}

fn term(set: &FieldSet, name: &str, predicate: Predicate) -> Option<Filter> {
    set.get(name).map(|(i, _)| {
        Filter::Term(Term {
            field: Some(i),
            predicate,
        })
    })
}

impl GrantStore for RepoGrantStore {
    fn active<'a>(
        &'a self,
        principal: &'a str,
        permission: Permission,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<Grant>, StoreError>> {
        Box::pin(async move {
            let set = grant_fields();
            let exists =
                term(set, "revoked_at", Predicate::Exists).map(|f| Filter::Not(Box::new(f)));
            let query = ListQuery::all(set, 100)
                .and(Filter::field_equals(set, "principal", principal))
                .and(Filter::field_equals(set, "permission", permission.as_str()))
                .and(term(set, "expires_at", Predicate::Date(Cmp::Gt, now)))
                .and(exists);
            let page = self.repo.list(&query).await?;
            // The filter is case-insensitive; identity is not. Re-check exactly.
            Ok(page
                .items
                .into_iter()
                .map(|(_, v)| v.value)
                .filter(|g| g.principal == principal && g.permission == permission && g.active(now))
                .max_by_key(|g| g.expires_at))
        })
    }
}
