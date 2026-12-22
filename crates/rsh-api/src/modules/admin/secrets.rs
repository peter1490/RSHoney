//! Re-sealing stored secrets after a key rotation: every value the API sealed (honeytoken
//! values, webhook signing secrets, integration secrets) is opened with whichever key it names
//! and sealed again under the current one, so that old keys can leave the key file.
//! Nothing is revealed: no value and no hash of one is in the answer or the audit record.

use std::sync::Arc;

use axum::Json;
use rsh_core::event::SealedSecret;
use rsh_core::ports::SecretBox;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use super::integrations::{IntegrationRecord, secret_context};
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::error::ApiError;
use crate::modules::detection::webhooks::{WebhookRecord, webhook_secret_context};
use crate::modules::honeytokens::model::{
    StoredHoneytoken, TOKEN_VALUE_CONTEXT, token_value_context,
};
use crate::store::{Repository, StoreError};

/// Most records of one kind looked at.
const SCAN: usize = 1_000_000;
/// Most unreadable values named.
const MAX_NAMED: usize = 100;

/// A stored value that did not open.
#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UnreadableSecret {
    /// Kind of object (`honeytoken`, `webhook`, `integration`).
    pub kind: String,
    /// Its identifier.
    pub id: String,
    /// The key it names.
    pub key_id: String,
}

/// What a re-seal did.
#[derive(Debug, Default, Serialize, JsonSchema)]
pub struct ResealReport {
    /// The key that seals now.
    pub sealing_key_id: String,
    /// Values sealed again under it.
    pub resealed: u64,
    /// Values that already were.
    pub current: u64,
    /// Values that changed while being re-sealed: run again.
    pub conflicts: u64,
    /// Values that did not open (their key is not in the key file, or they are damaged).
    pub unreadable_count: u64,
    /// The first of them. Keep their keys in the key file, or replace the secrets.
    pub unreadable: Vec<UnreadableSecret>,
}

struct Pass {
    sbox: Arc<dyn SecretBox>,
    report: ResealReport,
}

impl Pass {
    /// `Some((clear, sealed again))` when `old` needs and allows re-sealing.
    async fn again(
        &mut self,
        kind: &str,
        id: &str,
        context: &str,
        old: &SealedSecret,
    ) -> Result<Option<(Vec<u8>, SealedSecret)>, ApiError> {
        if old.key_id == self.report.sealing_key_id {
            self.report.current = self.report.current.saturating_add(1);
            return Ok(None);
        }
        let Ok(clear) = self.sbox.open(context, old).await else {
            self.report.unreadable_count = self.report.unreadable_count.saturating_add(1);
            if self.report.unreadable.len() < MAX_NAMED {
                self.report.unreadable.push(UnreadableSecret {
                    kind: kind.to_owned(),
                    id: id.to_owned(),
                    key_id: crate::error::clip(&old.key_id, 32),
                });
            }
            return Ok(None);
        };
        let sealed = self
            .sbox
            .seal(context, &clear)
            .await
            .map_err(|e| crate::secrets::open_problem(&e))?;
        Ok(Some((clear, sealed)))
    }

    /// Counts the outcome of writing a record that held `values` re-sealed values.
    fn stored<T>(&mut self, result: Result<T, StoreError>, values: u64) -> Result<(), ApiError> {
        match result {
            Ok(_) => self.report.resealed = self.report.resealed.saturating_add(values),
            Err(StoreError::Conflict { .. }) => {
                self.report.conflicts = self.report.conflicts.saturating_add(values);
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

/// `POST /api/v1/admin/secrets/reseal`.
pub(super) async fn reseal(ctx: Ctx) -> Result<Json<ResealReport>, ApiError> {
    let sbox = ctx.port::<dyn SecretBox>()?;
    // The box does not name its sealing key: what it seals does.
    let probe = sbox
        .seal("rshoney.admin.reseal", b"")
        .await
        .map_err(|e| crate::secrets::open_problem(&e))?;
    ctx.audit(
        AuditEvent::new()
            .action("admin.secrets.reseal")
            .detail(json!({ "sealing_key_id": probe.key_id })),
    )
    .await?;
    let mut pass = Pass {
        sbox: sbox.clone(),
        report: ResealReport {
            sealing_key_id: probe.key_id,
            ..ResealReport::default()
        },
    };

    let tokens = ctx.port::<dyn Repository<StoredHoneytoken>>()?;
    for (key, v) in tokens.scan(SCAN).await? {
        let context = token_value_context(v.value.token.id);
        let found = pass
            .again("honeytoken", &key, &context, &v.value.sealed_value)
            .await?;
        if let Some((clear, sealed)) = found {
            let mut next = v.value.clone();
            next.sealed_value = sealed;
            // The fingerprint follows the sealing key.
            next.token.value_hash = sbox
                .keyed_hash(TOKEN_VALUE_CONTEXT, &clear)
                .await
                .map_err(|e| crate::secrets::open_problem(&e))?;
            pass.stored(tokens.update(&key, v.revision, next).await, 1)?;
        }
    }

    let hooks = ctx.port::<dyn Repository<WebhookRecord>>()?;
    for (key, v) in hooks.scan(SCAN).await? {
        let context = webhook_secret_context(v.value.hook.id);
        let found = pass
            .again("webhook", &key, &context, &v.value.secret)
            .await?;
        if let Some((_, sealed)) = found {
            let mut next = v.value.clone();
            next.secret = sealed;
            pass.stored(hooks.update(&key, v.revision, next).await, 1)?;
        }
    }

    let integrations = ctx.port::<dyn Repository<IntegrationRecord>>()?;
    for (key, v) in integrations.scan(SCAN).await? {
        let mut next = v.value.clone();
        let mut changed = 0u64;
        for (name, secret) in &mut next.secrets {
            let context = secret_context(v.value.id, name);
            if let Some((_, sealed)) = pass
                .again("integration", &key, &context, &secret.sealed)
                .await?
            {
                secret.sealed = sealed;
                changed = changed.saturating_add(1);
            }
        }
        if changed > 0 {
            pass.stored(integrations.update(&key, v.revision, next).await, changed)?;
        }
    }
    Ok(Json(pass.report))
}
