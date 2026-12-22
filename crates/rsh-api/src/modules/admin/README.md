# Module `admin` (docs/05 §2.16, docs/06 §8)

API keys, named grants and the audit log (unchanged), plus integrations, retention, single
sign-on settings, two-person administrative changes, backups and the licence register, which
used to be stubs. Every operation needs `admin.manage`. Status: `complete`.

## Operations added

| Operation | Route | Notes |
|---|---|---|
| `listIntegrations` `createIntegration` `getIntegration` `replaceIntegration` `deleteIntegration` | `/api/v1/admin/integrations[/{id}]` | `secrets` write-only (value sets, `null` removes, omitted keeps); responses show `{set, updated_at, updated_by}` only. `If-Match` on change. |
| `getRetention` `replaceRetention` | `/api/v1/admin/retention` | Fields of `rsh_store::RetentionPolicy`, same validation; revision 0 until first changed. Below a floor → `approval_required`. `last_pass`: what the last expiry pass did or counted. |
| `previewRetention` | `/api/v1/admin/retention/preview` | What a pass would delete now, or under the periods given as query parameters. Stores nothing. |
| `getSsoSettings` | `GET /api/v1/admin/sso` | Issuer, audiences, groups claim, role map (≥ 1 `admin` mapping), client ids, scopes, skew. No client secret. Changed only through the flow below. |
| `requestAdminChange` `listAdminChanges` `getAdminChange` `approveAdminChange` `rejectAdminChange` `cancelAdminChange` `executeAdminChange` | `/api/v1/admin/changes[/{id}[/approve|reject|cancel|execute]]` | Kinds `sso_settings`, `retention`, `audit_forwarding` (`disable_forwarding`, `disable_integration`, `delete`). |
| `listBackups` `startBackup` `getBackup` | `/api/v1/admin/backups[/{id}]` | Scope `full`, `state_store`, `configuration`, `audit_log`; one at a time (`conflict`); progress refreshed from the runner. |
| `listLicences` `addLicence` `getLicence` `replaceLicence` `deleteLicence` | `/api/v1/admin/licences[/{id}]` | Vendor, product, versions, image digests, `entitlement_ref` (never a key), instances, lab-only, expiry. |

## Safety rules (tests in `tests/mod_admin.rs`)

- **Secrets**: sealed at once with `SecretBox` under `rshoney.admin.integration.<id>.<name>`;
  never in responses, audit records (names only) or logs. Endpoints refuse user information,
  query strings and fragments; plain settings whose name denotes a secret are refused. Proptest
  `no_secret_ever_comes_back`.
- **Two people** for any SSO change, retention below the floors (events 90 days hot / 395 in all,
  captures 30, credentials 90) and turning off, disabling, re-pointing or deleting an
  audit-forwarding integration. Requester ≠ approver, people only, execute once (claimed by
  compare-and-set), bound to the object revision (`approval_stale`), expiry from
  `approval_ttl`. Audit retention below 395 days is refused outright.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn SecretBox` | `MemorySecretBox` (random key per process) | KMS-backed secret box of the deployment |
| `dyn RetentionApplier` | `MemoryRetentionApplier` | `backend::retention::StoreRetention` with `[retention] apply` (tier moves, bucket rules, the pass that deletes; see the crate README) |
| `dyn RetentionGuard` | `MemoryRetentionGuard` (nothing to keep or count) | `backend::retention::StoreRetention`, whether or not retention is applied: keeps what cases refer to, counts, serves the last pass |
| `dyn AuditForwarder` | `MemoryAuditForwarder` (forwards nothing) | `backend::audit_forward::StoreAuditForwarder` when `[delivery]` is on (see the crate README) |
| `dyn SsoApplier` | `MemorySsoApplier` | the OIDC verifier configuration and the identity broker (Dex) |
| `dyn BackupRunner` | `MemoryBackupRunner` (succeeds at once) | operations worker (`rsh-workers`) writing to the object store |
| `Repository<IntegrationRecord | RetentionRecord | SsoRecord | AdminChangeRecord | BackupRecord | Stored<Licence>>` | memory | `rsh-store` |

## Assumed, not verified

Floors other than the audit log's 13 months are the docs/06 §8 defaults ("to be set with the
privacy review"); treating them as two-person floors is a design choice.

## Gaps

- Changes run on the framework's approvals (kinds `admin.sso_change`,
  `admin.retention_below_floor`, `admin.audit_forwarding_off`) and show in `/approvals`; the
  `/admin/changes` routes keep their shape over them. `failure` now holds an error code.
- SSO settings are stored here but `ApiConfig` has no OIDC section; the applier port is the seam.
