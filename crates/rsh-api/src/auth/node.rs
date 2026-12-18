//! Node credentials: bearer secrets held by sensors and farm nodes to pull their signed desired
//! state and the kill-switch list. Format `rshn_<26>_<43>`, stored hashed like API keys, always
//! expiring, revocable. A node credential is bound to exactly one node and opens node routes
//! only.

use std::sync::Arc;

use rsh_core::SensorId;
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::auth::secret::{NODE_TOKEN_PREFIX, digest_eq, hash_secret, split_token};
use crate::ids::NodeCredentialId;
use crate::store::{Repository, StoreError};

/// The node a credential belongs to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeRef {
    /// A sensor: receives its own group's decoys and sensors.
    Sensor {
        /// Sensor identifier.
        sensor_id: SensorId,
    },
    /// A twin-farm node: receives the twin pools and farm nodes.
    FarmNode {
        /// Farm node name.
        name: String,
    },
}

impl NodeRef {
    /// `sensor:<id>` or `farm_node:<name>`.
    pub fn label(&self) -> String {
        match self {
            NodeRef::Sensor { sensor_id } => format!("sensor:{sensor_id}"),
            NodeRef::FarmNode { name } => format!("farm_node:{name}"),
        }
    }
}

/// A stored node credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCredentialRecord {
    /// Identifier.
    pub id: NodeCredentialId,
    /// Node.
    pub node: NodeRef,
    /// SHA-256 of the secret.
    pub secret_sha256: Sha256Digest,
    /// Creation time.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// The credential that replaced this one (rotation); it stays valid until its own
    /// (shortened) expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<NodeCredentialId>,
}

/// Validates node credentials.
#[derive(Clone)]
pub struct NodeCredentials {
    repo: Arc<dyn Repository<NodeCredentialRecord>>,
    touch_interval: std::time::Duration,
}

/// Why a node credential was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeFailure {
    /// Unknown, wrong, revoked or expired.
    Invalid,
    /// Store unavailable.
    Unavailable,
}

impl NodeCredentials {
    /// Credentials stored in `repo`.
    pub fn new(
        repo: Arc<dyn Repository<NodeCredentialRecord>>,
        touch_interval: std::time::Duration,
    ) -> Self {
        Self {
            repo,
            touch_interval,
        }
    }

    /// The repository.
    pub fn repo(&self) -> &Arc<dyn Repository<NodeCredentialRecord>> {
        &self.repo
    }

    /// Validates `token`.
    pub async fn authenticate(
        &self,
        token: &str,
        now: Timestamp,
    ) -> Result<NodeCredentialRecord, NodeFailure> {
        let (suffix, secret) = split_token(NODE_TOKEN_PREFIX, token).ok_or(NodeFailure::Invalid)?;
        let id: NodeCredentialId = format!("ncr_{suffix}")
            .parse()
            .map_err(|_| NodeFailure::Invalid)?;
        let stored = match self.repo.get(&id.to_string()).await {
            Ok(Some(v)) => v,
            Ok(None) => return Err(NodeFailure::Invalid),
            Err(_) => return Err(NodeFailure::Unavailable),
        };
        if !digest_eq(&stored.value.secret_sha256, &hash_secret(secret))
            || stored.value.revoked_at.is_some()
            || now >= stored.value.expires_at
        {
            return Err(NodeFailure::Invalid);
        }
        let due = stored
            .value
            .last_used_at
            .and_then(|t| now.duration_since(t))
            .is_none_or(|d| d >= self.touch_interval);
        if due {
            let mut next = stored.value.clone();
            next.last_used_at = Some(now);
            match self
                .repo
                .update(&id.to_string(), stored.revision, next)
                .await
            {
                Ok(_) | Err(StoreError::Conflict { .. }) => {}
                Err(e) => tracing::warn!(error = %e, "node credential last-use update failed"),
            }
        }
        Ok(stored.value)
    }
}
