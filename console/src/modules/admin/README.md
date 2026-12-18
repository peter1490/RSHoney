# Administration module (`/admin`)

The back office of the platform (docs/05-admin-backend.md §2.16, §4, §5, §8) on the real API
contract: API modules `admin` (35 operations) and `approvals` (7 operations). Every operation is
called by a page except the pipeline maintenance (`rebuildRollups`, `listQuarantines`), which the
mock answers but no page shows yet (see Gaps).

## Pages

| Path (`paths.*`)              | Page                                      | Operations                                                                                                    |
| ----------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `/admin`                      | `AdminHomePage`: sections, or the reason  | (access decisions only)                                                                                       |
| `/admin/approvals`            | `ApprovalsPage`: inbox, new request       | `listApprovals`, `createApproval`                                                                             |
| `/admin/approvals/:id`        | `ApprovalPage`: decide, execute, withdraw | `getApproval`, `approveApproval`, `rejectApproval`, `cancelApproval`, `executeApproval`                       |
| `/admin/changes`              | `AdminChangesPage`: list, request SSO     | `listAdminChanges`, `requestAdminChange`                                                                      |
| `/admin/changes/:id`          | `AdminChangePage`: current vs requested   | `getAdminChange`, `approveAdminChange`, `rejectAdminChange`, `cancelAdminChange`, `executeAdminChange`, reads |
| `/admin/api-keys`, `/:id`     | `ApiKeysPage`, `ApiKeyPage`               | `listApiKeys`, `createApiKey` (secret), `getApiKey`, `revokeApiKey`                                           |
| `/admin/audit`, `/:id`        | `AuditLogPage`, `AuditRecordPage`         | `listAuditRecords` (+ CSV/JSONL export), `getAuditRecord`                                                     |
| `/admin/grants`, `/:id`       | `GrantsPage`, `GrantPage`                 | `listGrants`, `createGrant`, `getGrant`, `revokeGrant`                                                        |
| `/admin/integrations`, `/:id` | `IntegrationsPage`, `IntegrationPage`     | `listIntegrations`, `createIntegration`, `getIntegration`, `replaceIntegration`, `deleteIntegration`          |
| `/admin/retention`            | `RetentionPage`                           | `getRetention`, `replaceRetention`, `requestAdminChange`                                                      |
| `/admin/licences`, `/:id`     | `LicencesPage`, `LicencePage`             | `listLicences`, `addLicence`, `getLicence`, `replaceLicence`, `deleteLicence`                                 |
| `/admin/backups`, `/:id`      | `BackupsPage`, `BackupPage`               | `listBackups`, `startBackup` (202), `getBackup`                                                               |
| `/admin/sso`                  | `SsoPage` (read-only)                     | `getSsoSettings`                                                                                              |

Links (`src/app/paths.ts`): other modules open an approval request with `paths.approval(id)`
(e.g. after a 409 `approval_required` carrying `approval_id`) and the inbox with
`paths.approvals(view?)`; they show a change waiting for a second person with
`ApprovalNeeded` / `ApprovalStatus` from `@/components/approval`.

## Rules the pages follow

- Lists keep their filters in the URL (`view`, `status`, `kind`, `q`, `outcome`, `state`, the
  global time range) and table state under a `stateKey`.
- A control the role cannot use is disabled with the reason as `title`; a section the role
  cannot read shows "Not available with your roles".
- Writes on versioned objects send `If-Match`; a 412 reloads the object, closes any edit form
  (its values predate the reload) and says so.
- Destructive or outward actions ask first: revoke key or grant, delete integration or
  licence, shorten retention ("data older than the new periods is deleted"), approve, reject
  (reason required), withdraw, execute.
- Two-person rules come from the API: self-approval is disabled with its reason; a stale
  request answers `approval_stale` and becomes failed; `approval_required` (retention below a
  floor, stopping audit forwarding) offers to file the administrative change.
- The API key token goes through `useSecretMutation` only: shown once, never cached, dropped on
  close or navigation. Integration secrets are write-only (password inputs; only changed values
  are sent; the page lists names with set at/by).
- The audit chain (`hash`, `prev_hash`) is shown as returned; the console does not verify it.

## Mock (`mock.ts`, `approvalsMock.ts`, `adminMock.ts`)

Deterministic from the seed and `ctx.now`; documentation addresses and `.example` names; `HOSTILE`
strings in key names, integration names, reasons, licences, backup notes and audit records. The
mock follows the Rust handlers in `crates/rsh-api/src/modules/admin` and `authz/approvals.rs`
(validation limits, floors, self-approval, staleness, expiry, one backup at a time, endpoint
rules). Illustrative, not captured from a deployment: every seeded record, the SSO settings, the
licence register, backup sizes and locations. The approvals mock keeps its own object revisions
(it cannot read the fleet module's decoys) and accepts any well-formed `dcy_`/`ksw_` id. A queued
backup reads as succeeded on its next read. Pipeline maintenance follows
`crates/rsh-api/src/modules/admin/pipeline.rs`: `rebuildRollups` widens the range to whole UTC days
(at most 31, not in the future, `invalid_time_range` on `to`), audits who and why, and answers at
once; `listQuarantines` lists 30 seeded quarantined events of the ingest stage's reason codes (one
with a `HOSTILE` detail), newest first, filtered by `code`, `limit` 1–500, with counts per code.

## Tests

`approvalsMock.test.ts`, `adminMock.test.ts` (API rules), `approvals.test.tsx`,
`keysAudit.test.tsx`, `settings.test.tsx`, `register.test.tsx` (pages through roles and names).
Run `npm run check:module -- admin`.

## Gaps

- The Rust `ApprovalKind` is gaining eight kinds; the generated contract still has four. The
  labels and permissions of the new kinds are in `ui.tsx` and the mock accepts them, but the
  "New request" form only offers the contract's kinds until the contract is regenerated.
- Re-pointing an audit-forwarding integration has no admin-change operation: the page shows the
  API's `approval_required` and offers the forwarding operations only.
- No page for the pipeline maintenance yet: rebuilding roll-ups and the quarantine view
  (`rebuildRollups`, `listQuarantines`) have mock handlers and tests only.
- The grants catalog has no `state` field: the state filter applies to the loaded rows.
- Approvals filed by other modules link here; a deception engineer holds `decoys.expose`
  (two-person) but not `admin.manage`/`audit.read`, so the registry hides this module from them.
- `ConfirmDialog`, `Facts` (now `KeyValues`), `When`, `LoadMore`, `FieldErrors` and `Gate` moved
  to `src/components/`. `TwoPersonPanel` stays here: it drives the shared approval request
  (approve, reject, withdraw, execute), unlike the sharing module's embedded decision.
