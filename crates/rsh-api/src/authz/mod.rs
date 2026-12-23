//! Authorisation: the role matrix of docs/05 §4 as data, named grants, two-person approvals.
//!
//! * [`Role`] — the seven roles. A principal holds roles (from the identity provider's groups
//!   through the configured mapping, or from an API key's scope).
//! * [`Permission`] — one permission per capability row of the matrix.
//! * [`Mode`] — how a role holds a permission: directly (●), with a named grant (○), or only
//!   with a second approver (◐).
//! * [`MATRIX`] — the table itself. [`Authorizer::decide`] is the only place it is read.
//!
//! Deny by default: a permission a role does not list is refused.

pub mod approvals;
pub mod grants;

use std::collections::BTreeSet;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::Serialize;

use crate::auth::{Principal, PrincipalKind};
use crate::error::{ApiError, ErrorCode};
use crate::macros::api_enum;
use grants::{Grant, GrantStore};

api_enum! {
    /// A role of docs/05 §4.
    pub enum Role {
        /// Reads dashboards, sessions and actors.
        Viewer => "viewer",
        /// SOC analyst: triage, cases, blocking feeds, kill switches.
        Analyst => "analyst",
        /// Threat-intelligence analyst: actors, campaigns, reports, feeds.
        Intel => "intel",
        /// Detection engineer: detection rules.
        Detection => "detection",
        /// Deception engineer: personas, profiles, decoys.
        Deception => "deception",
        /// Administrator.
        Admin => "admin",
        /// Auditor: reads the audit log.
        Auditor => "auditor",
    }
}

api_enum! {
    /// One capability row of the role matrix (docs/05 §4).
    pub enum Permission {
        /// Read dashboards, sessions, actors.
        Read => "data.read",
        /// Download captures and artifacts.
        Download => "evidence.download",
        /// See attempted passwords in clear (named grant, every access audited).
        CleartextPasswords => "credentials.cleartext",
        /// Open and edit cases (alert triage included).
        CasesWrite => "cases.write",
        /// Publish to blocking feeds.
        FeedsPublish => "feeds.publish",
        /// Edit actor clusters and reports.
        IntelWrite => "intel.write",
        /// Create and export detection rules (suppressions included).
        DetectionWrite => "detection.write",
        /// Manage personas and profiles; close misses.
        DeceptionManage => "deception.manage",
        /// Deploy internal decoys (and the fleet infrastructure that serves them).
        DeployInternal => "decoys.deploy_internal",
        /// Expose a decoy to the internet (needs a second approver).
        ExposeDecoy => "decoys.expose",
        /// Change egress or twin policy (needs a second approver).
        PolicyChange => "policy.change",
        /// Trigger a kill switch.
        KillSwitch => "killswitch.trigger",
        /// Manage users, integrations, retention.
        AdminManage => "admin.manage",
        /// Read the audit log.
        AuditRead => "audit.read",
    }
}

api_enum! {
    /// How a role holds a permission.
    pub enum Mode {
        /// Allowed (● in the matrix).
        Direct => "direct",
        /// Allowed with a named grant; every access audited (○).
        NamedGrant => "named_grant",
        /// Allowed only with a second approver (◐).
        TwoPerson => "two_person",
    }
}

use Mode::{Direct as D, NamedGrant as G, TwoPerson as T};
use Role::*;

/// The role matrix of docs/05 §4: for each permission, the roles that hold it and how.
pub const MATRIX: &[(Permission, &[(Role, Mode)])] = &[
    (
        Permission::Read,
        &[
            (Viewer, D),
            (Analyst, D),
            (Intel, D),
            (Detection, D),
            (Deception, D),
            (Admin, D),
            (Auditor, D),
        ],
    ),
    (
        Permission::Download,
        &[
            (Analyst, D),
            (Intel, D),
            (Detection, D),
            (Deception, D),
            (Admin, D),
        ],
    ),
    (Permission::CleartextPasswords, &[(Intel, G), (Admin, G)]),
    (
        Permission::CasesWrite,
        &[(Analyst, D), (Intel, D), (Detection, D), (Admin, D)],
    ),
    (
        Permission::FeedsPublish,
        &[(Analyst, D), (Intel, D), (Admin, D)],
    ),
    (Permission::IntelWrite, &[(Intel, D), (Admin, D)]),
    (Permission::DetectionWrite, &[(Detection, D), (Admin, D)]),
    (Permission::DeceptionManage, &[(Deception, D), (Admin, D)]),
    (Permission::DeployInternal, &[(Deception, D), (Admin, D)]),
    (Permission::ExposeDecoy, &[(Deception, T), (Admin, T)]),
    (Permission::PolicyChange, &[(Admin, T)]),
    (
        Permission::KillSwitch,
        &[(Analyst, D), (Deception, D), (Admin, D)],
    ),
    (Permission::AdminManage, &[(Admin, D)]),
    (Permission::AuditRead, &[(Admin, D), (Auditor, D)]),
];

/// The modes under which `role` holds `permission` (at most one).
pub fn mode_of(role: Role, permission: Permission) -> Option<Mode> {
    MATRIX
        .iter()
        .find(|(p, _)| *p == permission)
        .and_then(|(_, roles)| roles.iter().find(|(r, _)| *r == role).map(|(_, m)| *m))
}

/// The strongest mode among `roles` for `permission` (`Direct` > `TwoPerson` > `NamedGrant`).
pub fn best_mode(roles: &BTreeSet<Role>, permission: Permission) -> Option<Mode> {
    let rank = |m: Mode| match m {
        Mode::Direct => 3,
        Mode::TwoPerson => 2,
        Mode::NamedGrant => 1,
    };
    roles
        .iter()
        .filter_map(|r| mode_of(*r, permission))
        .max_by_key(|m| rank(*m))
}

/// True when some role holds `permission` only through a named grant.
pub fn needs_grant_somewhere(permission: Permission) -> bool {
    MATRIX
        .iter()
        .filter(|(p, _)| *p == permission)
        .any(|(_, roles)| roles.iter().any(|(_, m)| *m == Mode::NamedGrant))
}

/// True when some role holds `permission` only with a second approver.
pub fn is_two_person(permission: Permission) -> bool {
    MATRIX
        .iter()
        .filter(|(p, _)| *p == permission)
        .any(|(_, roles)| roles.iter().any(|(_, m)| *m == Mode::TwoPerson))
}

/// What a route requires of its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// No credentials (health, readiness, the contract, sign-in discovery).
    Public,
    /// Any authenticated user or API key, whatever its roles (`whoami`).
    Authenticated,
    /// A node credential (desired-state and kill-switch pull).
    Node,
    /// The key of one feed, and nothing else: only that feed's list. The middleware
    /// authenticates it; no other credential is accepted, and it is accepted nowhere else.
    FeedKey,
    /// The key of a lab worker, and nothing else: only the worker's routes. The middleware
    /// authenticates it; no other credential is accepted, and it is accepted nowhere else.
    Lab,
    /// A permission of the matrix.
    Permission(Permission),
    /// Any of these permissions; the handler refines (approval decisions depend on the kind).
    AnyOf(&'static [Permission]),
}

impl Access {
    /// Permissions named by this access rule.
    pub fn permissions(&self) -> Vec<Permission> {
        match self {
            Access::Permission(p) => vec![*p],
            Access::AnyOf(ps) => ps.to_vec(),
            _ => Vec::new(),
        }
    }

    /// Short wire name of the rule (`x-rsh-access` in the contract).
    pub fn kind_name(&self) -> &'static str {
        match self {
            Access::Public => "public",
            Access::Authenticated => "authenticated",
            Access::Node => "node",
            Access::FeedKey => "feed_key",
            Access::Lab => "lab_worker",
            Access::Permission(_) => "permission",
            Access::AnyOf(_) => "any_of",
        }
    }
}

/// The outcome of an authorisation check.
#[derive(Clone, Debug)]
pub enum Decision {
    /// Public route.
    Public,
    /// Authenticated route without a permission.
    Authenticated,
    /// Node route.
    Node,
    /// The list of a feed, read with that feed's key.
    FeedKey,
    /// A lab worker's route, taken with its key.
    Lab,
    /// Allowed directly.
    Direct(Permission),
    /// Allowed through a named grant (audited with the grant).
    Granted(Permission, Grant),
    /// Allowed to request (or decide) a two-person change.
    TwoPerson(Permission),
}

impl Decision {
    /// The permission the decision was made on.
    pub fn permission(&self) -> Option<Permission> {
        match self {
            Decision::Direct(p) | Decision::Granted(p, _) | Decision::TwoPerson(p) => Some(*p),
            _ => None,
        }
    }

    /// The mode the permission was used under.
    pub fn mode(&self) -> Option<Mode> {
        match self {
            Decision::Direct(_) => Some(Mode::Direct),
            Decision::Granted(..) => Some(Mode::NamedGrant),
            Decision::TwoPerson(_) => Some(Mode::TwoPerson),
            _ => None,
        }
    }

    /// The grant used, if any.
    pub fn grant(&self) -> Option<&Grant> {
        match self {
            Decision::Granted(_, g) => Some(g),
            _ => None,
        }
    }
}

/// Reads the matrix and the grants.
#[derive(Clone)]
pub struct Authorizer {
    grants: Arc<dyn GrantStore>,
}

impl Authorizer {
    /// An authoriser over `grants`.
    pub fn new(grants: Arc<dyn GrantStore>) -> Self {
        Self { grants }
    }

    /// The grant store.
    pub fn grants(&self) -> &Arc<dyn GrantStore> {
        &self.grants
    }

    /// Decides whether `principal` may use a route with `access`.
    pub async fn decide(
        &self,
        principal: &Principal,
        access: Access,
        now: rsh_core::Timestamp,
    ) -> Result<Decision, ApiError> {
        match access {
            Access::Public => Ok(Decision::Public),
            // Never granted to a principal of the ordinary authenticator.
            Access::FeedKey => Err(ApiError::new(ErrorCode::Forbidden)
                .detail("this route accepts the key of its feed only")),
            Access::Lab => Err(ApiError::new(ErrorCode::Forbidden)
                .detail("this route accepts the key of a lab worker only")),
            Access::Authenticated => match principal.kind {
                PrincipalKind::User | PrincipalKind::ApiKey => Ok(Decision::Authenticated),
                _ => Err(ApiError::new(ErrorCode::Forbidden)
                    .detail("node credentials cannot use this route")),
            },
            Access::Node => match principal.kind {
                PrincipalKind::Node => Ok(Decision::Node),
                _ => Err(ApiError::new(ErrorCode::Forbidden)
                    .detail("this route accepts node credentials only")),
            },
            Access::Permission(p) => self.decide_permission(principal, p, now).await,
            Access::AnyOf(ps) => {
                let mut first_err = None;
                for p in ps {
                    match self.decide_permission(principal, *p, now).await {
                        Ok(d) => return Ok(d),
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                Err(first_err.unwrap_or_else(|| ApiError::new(ErrorCode::Forbidden)))
            }
        }
    }

    /// Decides one permission.
    pub async fn decide_permission(
        &self,
        principal: &Principal,
        permission: Permission,
        now: rsh_core::Timestamp,
    ) -> Result<Decision, ApiError> {
        if !matches!(principal.kind, PrincipalKind::User | PrincipalKind::ApiKey) {
            return Err(ApiError::forbidden(permission));
        }
        match best_mode(&principal.roles, permission) {
            None => Err(ApiError::forbidden(permission)),
            Some(Mode::Direct) => Ok(Decision::Direct(permission)),
            Some(Mode::TwoPerson) => Ok(Decision::TwoPerson(permission)),
            Some(Mode::NamedGrant) => {
                if principal.kind != PrincipalKind::User {
                    return Err(ApiError::new(ErrorCode::GrantRequired)
                        .detail("named grants are held by people, not API keys")
                        .permission(permission));
                }
                let grant = self
                    .grants
                    .active(&principal.id, permission, now)
                    .await
                    .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
                match grant {
                    Some(g) => Ok(Decision::Granted(permission, g)),
                    None => Err(ApiError::new(ErrorCode::GrantRequired)
                        .detail("this capability needs an active named grant")
                        .permission(permission)),
                }
            }
        }
    }
}

/// One row of the role matrix, as published by `GET /api/v1/admin/roles`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct MatrixRow {
    /// The permission.
    pub permission: Permission,
    /// The capability it stands for.
    pub capability: String,
    /// Roles holding it, and how.
    pub roles: Vec<RoleMode>,
}

/// A role and the mode under which it holds a permission.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RoleMode {
    /// Role.
    pub role: Role,
    /// Mode.
    pub mode: Mode,
}

/// The matrix as rows.
pub fn matrix_rows() -> Vec<MatrixRow> {
    MATRIX
        .iter()
        .map(|(p, roles)| MatrixRow {
            permission: *p,
            capability: p.describe().to_owned(),
            roles: roles
                .iter()
                .map(|(r, m)| RoleMode { role: *r, mode: *m })
                .collect(),
        })
        .collect()
}

/// Every permission held by `roles` (any mode), for `whoami`.
pub fn effective(roles: &BTreeSet<Role>) -> Vec<PermissionMode> {
    Permission::ALL
        .iter()
        .filter_map(|p| {
            best_mode(roles, *p).map(|m| PermissionMode {
                permission: *p,
                mode: m,
            })
        })
        .collect()
}

/// A permission and the mode under which a principal holds it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PermissionMode {
    /// Permission.
    pub permission: Permission,
    /// Strongest mode among the principal's roles.
    pub mode: Mode,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_permission_has_exactly_one_row() {
        for p in Permission::ALL {
            assert_eq!(MATRIX.iter().filter(|(q, _)| q == p).count(), 1, "{p}");
        }
        assert_eq!(MATRIX.len(), Permission::ALL.len());
    }

    #[test]
    fn matrix_matches_docs_05() {
        // Spot checks of the special cells.
        assert_eq!(
            mode_of(Role::Intel, Permission::CleartextPasswords),
            Some(Mode::NamedGrant)
        );
        assert_eq!(mode_of(Role::Analyst, Permission::CleartextPasswords), None);
        assert_eq!(
            mode_of(Role::Deception, Permission::ExposeDecoy),
            Some(Mode::TwoPerson)
        );
        assert_eq!(mode_of(Role::Deception, Permission::PolicyChange), None);
        assert_eq!(
            mode_of(Role::Admin, Permission::PolicyChange),
            Some(Mode::TwoPerson)
        );
        assert_eq!(
            mode_of(Role::Auditor, Permission::AuditRead),
            Some(Mode::Direct)
        );
        assert_eq!(mode_of(Role::Auditor, Permission::Download), None);
        assert_eq!(mode_of(Role::Viewer, Permission::KillSwitch), None);
        for r in [Role::Analyst, Role::Deception, Role::Admin] {
            assert_eq!(mode_of(r, Permission::KillSwitch), Some(Mode::Direct));
        }
    }
}
