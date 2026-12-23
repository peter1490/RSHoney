# Administration module (`/admin`)

The back office of the platform (docs/05-admin-backend.md §2.16, §4, §5, §8) on the real API
contract: API modules `admin` (36 operations) and `approvals` (7 operations), all called by a
page, and `getRoleMatrix`.

## Pages

| Path (`paths.*`)              | Page                                      | Operations                                                                                                                   |
| ----------------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `/admin`                      | `AdminHomePage`: sections, or the reason  | (access decisions only)                                                                                                      |
| `/admin/approvals`            | `ApprovalsPage`: inbox, new request       | `listApprovals`, `createApproval`                                                                                            |
| `/admin/approvals/:id`        | `ApprovalPage`: decide, execute, withdraw | `getApproval`, `approveApproval`, `rejectApproval`, `cancelApproval`, `executeApproval`                                      |
| `/admin/changes`              | `AdminChangesPage`: list, request SSO     | `listAdminChanges`, `requestAdminChange`                                                                                     |
| `/admin/changes/:id`          | `AdminChangePage`: current vs requested   | `getAdminChange`, `approveAdminChange`, `rejectAdminChange`, `cancelAdminChange`, `executeAdminChange`, reads                |
| `/admin/api-keys`, `/:id`     | `ApiKeysPage`, `ApiKeyPage`               | `listApiKeys`, `createApiKey` (secret), `getApiKey`, `revokeApiKey`                                                          |
| `/admin/audit`, `/:id`        | `AuditLogPage`, `AuditRecordPage`         | `listAuditRecords` (+ CSV/JSONL export), `getAuditRecord`                                                                    |
| `/admin/grants`, `/:id`       | `GrantsPage`, `GrantPage`                 | `listGrants`, `createGrant`, `getGrant`, `revokeGrant`                                                                       |
| `/admin/integrations`, `/:id` | `IntegrationsPage`, `IntegrationPage`     | `listIntegrations`, `createIntegration`, `getIntegration`, `replaceIntegration`, `deleteIntegration`, `resetAuditForwarding` |
| `/admin/retention`            | `RetentionPage`                           | `getRetention`, `replaceRetention`, `previewRetention`, `requestAdminChange`                                                 |
| `/admin/licences`, `/:id`     | `LicencesPage`, `LicencePage`             | `listLicences`, `addLicence`, `getLicence`, `replaceLicence`, `deleteLicence`                                                |
| `/admin/backups`, `/:id`      | `BackupsPage`, `BackupPage`               | `listBackups`, `startBackup` (202), `getBackup`                                                                              |
| `/admin/sso`                  | `SsoPage` (read-only)                     | `getSsoSettings`                                                                                                             |
| `/admin/roles`                | `RoleMatrixPage`                          | `getRoleMatrix`: who holds each permission, and how, as the server answers it                                                |
| `/admin/maintenance`          | `MaintenancePage`                         | `listQuarantines`, `rebuildRollups`, `resealSecrets`                                                                         |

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
  licence, change retention, approve, reject (reason required), withdraw, execute.
- Two-person rules come from the API: self-approval is disabled with its reason; a stale
  request answers `approval_stale` and becomes failed; `approval_required` (retention below a
  floor, stopping audit forwarding) offers to file the administrative change.
- An executed kill-switch release shows the switch itself: its verdict on the nodes, and what
  failed to publish or restore. "Executed" alone says nothing about the nodes. A lost answer or
  a server error on execute is an unknown outcome.
- When the switch says that a request released it and the request on screen does not read
  "executed", the request is read again. Only a fresh read that says `failed`, or `executing`
  since more than 30 s, is shown as a stopped execution.
- While a decision has no answer, the four buttons wait and the page says why; after 35 s it says
  that no answer came.
- The API key token goes through `useSecretMutation` only: shown once, never cached, dropped on
  close or navigation. Integration secrets are write-only (password inputs; only changed values
  are sent; the page lists names with set at/by).
- The audit chain (`hash`, `prev_hash`) is shown as returned; the console does not verify it.
- The inbox filters on every approval kind of the contract. "New request" files the four fleet
  kinds by hand; the others are filed from the page of their object.
- Retention shows `enforced` as the server says it. When false, the page lists only what the
  answer shows (no pass, a pass that only counted, ran before the last change, stopped at a
  limit or met problems, or a server that cannot apply settings) and says that the full reasons
  are in the server's log. A form is disabled only by the capability `retention`, not by
  `enforced`.
- A retention change is counted (`previewRetention`) before it can be confirmed, and again on
  the change request that asks a second administrator. The count takes five periods; it leaves
  out what cases keep, roll-ups and aggregates, and recordings, which do not expire yet.
  A change deletes nothing by itself: a pass under a shorter period only counts, and deletion
  starts one interval later. Only a period below its floor takes two administrators.
- Audit forwarding (`ForwardingCard`): last record taken, when, failures, problem, stopped. A
  state the server did not report is never shown as healthy, and the header says "receives the
  audit log" only where records were taken without a failure. A reset sends the log again from
  its first record. Accepting a break (`accept_break_at`) is offered only where the server names
  `broken_at`, is not preselected, and is worded as accepting that the log was cut or changed.
  The status carries only the record numbers of accepted breaks: who, when and why come from
  the audit records of `integrations.audit_forwarding.reset` (needs `audit.read`).
- Maintenance: quarantined payloads are never served. A rebuild covers at most 31 whole UTC
  days, asks first and shows the days the server rebuilt. Re-sealing asks first; conflicts and
  unreadable values are shown and the run is not called complete.

## Mock (`mock.ts`, `approvalsMock.ts`, `adminMock.ts`)

Deterministic from the seed and `ctx.now`; documentation addresses and `.example` names; `HOSTILE`
strings in key names, integration names, reasons, licences, backup notes and audit records. The
mock follows the Rust handlers in `crates/rsh-api/src/modules/admin` and `authz/approvals.rs`
(validation limits, floors, self-approval, staleness, expiry, one backup at a time, endpoint
rules). Illustrative, not captured from a deployment: every seeded record, the SSO settings, the
licence register, backup sizes and locations. The approvals mock keeps its own object revisions
(it cannot read the fleet module's decoys) and accepts any well-formed `dcy_`/`ksw_` id; executing
a kill-switch release runs the executor the fleet mock registers. A queued
backup reads as succeeded on its next read. Pipeline maintenance follows
`crates/rsh-api/src/modules/admin/pipeline.rs`: `rebuildRollups` widens the range to whole UTC days
(at most 31, not in the future, `invalid_time_range` on `to`), audits who and why, and answers at
once; `resealSecrets` finds every value already current (no key was
rotated); `listQuarantines` lists 30 seeded quarantined events of the ingest stage's reason codes (one
with a `HOSTILE` detail), newest first, filtered by `code`, `limit` 1–500, with counts per code.

## Tests

`approvalsMock.test.ts`, `adminMock.test.ts` (API rules), `approvals.test.tsx`,
`release.test.tsx`, `keysAudit.test.tsx`, `settings.test.tsx`, `register.test.tsx`,
`maintenance.test.tsx` (pages through roles and names).
Run `npm run check:module -- admin`.

## Gaps

- The role matrix sits under Administration: a role with none of the module's permissions finds
  it by its address only.
- Re-pointing an audit-forwarding integration has no admin-change operation: the page shows the
  API's `approval_required` and offers the forwarding operations only.
- The grants catalog has no `state` field: the state filter applies to the loaded rows.
- `ConfirmDialog`, `Facts` (now `KeyValues`), `When`, `LoadMore`, `FieldErrors` and `Gate` moved
  to `src/components/`. `TwoPersonPanel` stays here: it drives the shared approval request
  (approve, reject, withdraw, execute), unlike the sharing module's embedded decision.
