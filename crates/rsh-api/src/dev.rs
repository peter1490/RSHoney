//! Development conveniences, refused outside development.
//!
//! [`mint_dev_key`] mints an API key for local work (the console or a script against a local
//! API) when the server starts with `[dev] api_key_file` set (`RSH_API_DEV_API_KEY_FILE`,
//! `--dev-api-key-file`). It is refused unless the deployment says it is a development one:
//! `[dev] memory_stores` (`--dev-memory-stores`) or `[dev] development` (`RSH_API_DEV=1`).
//!
//! The key is an ordinary API key: stored as a SHA-256 of its secret, with roles and a
//! mandatory expiry, revocable like any other, and its creation is audited (action
//! `mintDevApiKey`, actor `system:dev`). The token exists in one place only: the file, created
//! owner-only (mode 0600) under a temporary name, then renamed over the target. It is never
//! logged, printed or returned.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;

use crate::app::App;
use crate::audit::{AuditActor, AuditEntry, AuditObject, AuditOutcome};
use crate::auth::PrincipalKind;
use crate::auth::apikey::ApiKeyRecord;
use crate::auth::secret::{API_KEY_PREFIX, format_token, hash_secret, new_secret};
use crate::authz::Role;
use crate::ids::{ApiKeyId, AuditRecordId};
use crate::store::Repository;

/// The principal recorded as the key's owner and in the audit record.
pub const DEV_PRINCIPAL: &str = "system:dev";

/// What to mint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevKey {
    /// Where the token goes (its directory must exist).
    pub path: PathBuf,
    /// Roles of the key (names of [`Role`]); at least one.
    pub roles: Vec<String>,
    /// Lifetime (capped by the configured maximum lifetime of API keys).
    pub lifetime: Duration,
}

/// Why no key was minted.
#[derive(Debug, thiserror::Error)]
pub enum DevKeyError {
    /// Neither development flag is set.
    #[error(
        "a development API key is refused outside development: set dev.memory_stores \
         (--dev-memory-stores) or dev.development (RSH_API_DEV=1)"
    )]
    NotDevelopment,
    /// No role, or an unknown one.
    #[error("dev.api_key_roles: {0}")]
    Roles(String),
    /// The application has no API key repository.
    #[error("the API key repository is not available")]
    NoRepository,
    /// The audit log refused the record: nothing was stored.
    #[error("audit log unavailable: {0}")]
    Audit(String),
    /// The key could not be stored.
    #[error("storing the key: {0}")]
    Store(String),
    /// The file could not be written.
    #[error("writing {path}: {reason}")]
    File {
        /// The target.
        path: String,
        /// What failed.
        reason: String,
    },
}

/// Mints a development API key for `app` and writes its token to `key.path`, owner-only.
/// `development` is the deployment's development flag (in-memory stores or development).
/// Returns the key's identifier (never the token).
pub async fn mint_dev_key(
    app: &App,
    development: bool,
    key: &DevKey,
) -> Result<ApiKeyId, DevKeyError> {
    if !development {
        return Err(DevKeyError::NotDevelopment);
    }
    let roles = parse_roles(&key.roles)?;
    let state = app.state();
    let repo = state
        .port::<dyn Repository<ApiKeyRecord>>()
        .ok_or(DevKeyError::NoRepository)?;
    let env = state.env().clone();
    let now = state.now();
    let lifetime = key.lifetime.min(state.config().api_key_max_lifetime);
    let expires_at = now
        .checked_add(lifetime)
        .ok_or_else(|| DevKeyError::Roles("lifetime out of range".into()))?;
    let id = ApiKeyId::generate(env.as_ref());
    let secret = new_secret(env.as_ref());
    let token = format_token(API_KEY_PREFIX, &id.to_string(), &secret);

    // The token goes to a private temporary file first: nothing is stored if it cannot.
    let staged = stage(&key.path, &id, &token)?;
    let rec = ApiKeyRecord {
        id,
        name: "development".into(),
        description: Some("minted at start-up for local development".into()),
        roles: roles.clone(),
        owner: DEV_PRINCIPAL.into(),
        secret_sha256: hash_secret(&secret),
        created_at: now,
        expires_at,
        last_used_at: None,
        last_used_from: None,
        revoked_at: None,
        revoked_by: None,
    };
    let entry = AuditEntry {
        id: AuditRecordId::generate(env.as_ref()),
        at: now,
        request_id: format!("dev-{id}"),
        actor: AuditActor {
            id: DEV_PRINCIPAL.into(),
            kind: PrincipalKind::System,
            name: Some("development start-up".into()),
            roles: BTreeSet::new(),
            api_key: None,
            owner: None,
        },
        source: None,
        action: "mintDevApiKey".into(),
        route: "startup".into(),
        permission: None,
        mode: None,
        grant: None,
        approval: None,
        object: Some(AuditObject {
            kind: "api_key".into(),
            id: id.to_string(),
        }),
        outcome: AuditOutcome::Success,
        status: None,
        error: None,
        before: None,
        after: None,
        detail: Some(json!({
            "name": rec.name,
            "roles": roles.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
            "expires_at": expires_at,
            "file": key.path.display().to_string(),
        })),
    };
    let stored = async {
        state
            .audit_log()
            .append(entry)
            .await
            .map_err(|e| DevKeyError::Audit(e.to_string()))?;
        repo.insert(&id.to_string(), rec)
            .await
            .map_err(|e| DevKeyError::Store(e.to_string()))?;
        Ok::<(), DevKeyError>(())
    }
    .await;
    if let Err(e) = stored {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    std::fs::rename(&staged, &key.path).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        file_error(&key.path, &e)
    })?;
    Ok(id)
}

fn parse_roles(names: &[String]) -> Result<BTreeSet<Role>, DevKeyError> {
    if names.is_empty() {
        return Err(DevKeyError::Roles("at least one role".into()));
    }
    names
        .iter()
        .map(|n| {
            n.trim()
                .parse::<Role>()
                .map_err(|_| DevKeyError::Roles(format!("unknown role {:?}", clip(n))))
        })
        .collect()
}

fn clip(s: &str) -> String {
    s.chars().take(64).collect()
}

fn file_error(path: &Path, e: &std::io::Error) -> DevKeyError {
    DevKeyError::File {
        path: path.display().to_string(),
        reason: e.to_string(),
    }
}

/// Writes `token` to a new owner-only file next to `path`; returns its name.
fn stage(path: &Path, id: &ApiKeyId, token: &str) -> Result<PathBuf, DevKeyError> {
    let name = path
        .file_name()
        .ok_or_else(|| DevKeyError::File {
            path: path.display().to_string(),
            reason: "not a file name".into(),
        })?
        .to_string_lossy()
        .into_owned();
    let staged = path.with_file_name(format!(".{name}.{id}.tmp"));
    let mut f = owner_only(&staged).map_err(|e| file_error(&staged, &e))?;
    let written = f
        .write_all(token.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all());
    if let Err(e) = written {
        let _ = std::fs::remove_file(&staged);
        return Err(file_error(&staged, &e));
    }
    Ok(staged)
}

#[cfg(unix)]
fn owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn owner_only(_: &Path) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "owner-only files need a Unix platform",
    ))
}
