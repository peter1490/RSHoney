# cases

Cases (docs/05 §2.13): a light case object grouping alerts, sessions, artifacts, honeytoken
trips and notes, with a timeline; evidence export with a SHA-256 manifest and a custody
record; two-way synchronisation with the organisation's case tool. Status: `complete`.

## Operations

| Operation | Route | Permission | Answer |
|---|---|---|---|
| `listCases` | `GET /api/v1/cases` | `read` | page of `CaseRow` (no items or timeline; `item_count`) |
| `createCase` | `POST /api/v1/cases` | `cases.write` | 201 `CaseView`, ETag |
| `getCase` | `GET /api/v1/cases/{id}` | `read` | `CaseView` with items and timeline, ETag |
| `updateCase` | `PATCH /api/v1/cases/{id}` | `cases.write`, `If-Match` | `CaseView`; closing needs `resolution`, reopening clears it; `assignee: null` unassigns |
| `addCaseItem` | `POST /api/v1/cases/{id}/items` | `cases.write` | 201 `CaseItemAdded` (item, case revision and ETag); 409 `already_exists` for a duplicate, `conflict` on a closed or full case |
| `exportCaseEvidence` | `POST /api/v1/cases/{id}/evidence-exports` | `download` | 202 `EvidenceExportView` (job reference, manifest once packaged); audited as `cases.evidence.export` |
| `getCaseEvidenceExport` *(new)* | `GET /api/v1/cases/{id}/evidence-exports/{export_id}` | `download`, sensitive read | `EvidenceExportView`; audited as `cases.evidence.read` with the manifest digest |
| `syncCase` | `POST /api/v1/cases/{id}/sync` | `cases.write` | 202 `SyncResult` (case, remote state, fields taken from the tool); audited as `cases.sync` |

Every write is audited with the case before and after (`head`: the case without its items and
timeline, which only grow). Attaching an item audits the item (`cases.item.add`).

## Ports

| Port | In-memory implementation | Should be implemented by |
|---|---|---|
| `Repository<Case>`, `Repository<EvidenceExport>` | `MemoryRepository` | the state store (`rsh-store`, PostgreSQL) |
| `CaseDirectory` (used by detection) | `RepoCaseDirectory` over the case repository (default); `MemoryCaseDirectory` kept for tests | same |
| `ports::CaseToolSync` (`system`, `push`, `pull`) | `MemoryCaseTool` (keys `CASE-000001`…; `edit_remote` simulates a change there) | a case-tool adapter in the integration crate |
| `ports::EvidencePackager` (`enqueue` → job, `status`) | `MemoryEvidencePackager`: `case.json`, `items/NNNN-<kind>.json` (item plus the resolved session summary or alert), `custody.json`, manifest via `sharing::ports::manifest_of` (`rshoney-evidence/1`) | `archive::StoreEvidencePackager` (the store backend): the same files as a tar archive built with `rsh-publish`'s `EvidencePackageBuilder`, written to the captures bucket and registered as a package; `EvidenceJob.archive_sha256` is downloaded through `downloadObject` |

Evidence items are resolved through `SessionStore` (sessions module) and `Repository<Alert>`
(detection module). `redact_internals` scrubs the documents with the operational-security
filter (`sharing::opsec`); the manifest marks scrubbed files `redacted`.

## Assumptions (not verified against a real system)

- Evidence is exported as recorded by default (forensic integrity); redaction is opt-in. The
  export is gated by `download`, the same permission as raw captures.
- Alerts and sessions must exist to be attached; artifacts (`art_…` or a SHA-256) and token
  trips (`trp_…`) are checked for syntax only.
- Sync: when the remote case changed after ours (`updated_at`), its status and assignee win;
  a remote close without resolution gets `Closed in <tool>.`. Otherwise ours is pushed.
- A revision conflict on routes without `If-Match` answers 409 `conflict` (no silent retry, so
  each audit record matches one committed change). The export's timeline entry is
  informational and retried three times.

## Gaps

- Artifacts and token trips are not resolved into the evidence package (no stable port in
  the artifacts and honeytokens modules yet); raw captures are referenced by digest, not
  copied.
- No webhook or polling from the case tool: sync is on request only.
- `sessions` has its own `CaseOpener` port for the "open a case" session action; wiring it to
  this module is an integration task.
