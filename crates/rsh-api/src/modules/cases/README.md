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
| `holdCase` | `POST /api/v1/cases/{id}/legal-hold` | `admin.manage` | `CaseView`, ETag; `reason` required; said again it marks the objects again; works whether or not retention is applied; 501 only on a server with no store to keep anything in |
| `exportCaseEvidence` | `POST /api/v1/cases/{id}/evidence-exports` | `download` | 202 `EvidenceExportView` (job reference, manifest once packaged); audited as `cases.evidence.export` |
| `getCaseEvidenceExport` *(new)* | `GET /api/v1/cases/{id}/evidence-exports/{export_id}` | `download`, sensitive read | `EvidenceExportView`; audited as `cases.evidence.read` with the manifest digest |
| `syncCase` | `POST /api/v1/cases/{id}/sync` | `cases.write` | 202 `SyncResult` (case, remote state, fields taken from the tool); audited as `cases.sync` |

Every write is audited with the case before and after (`head`: the case without its items and
timeline, which only grow). Attaching an item audits the item (`cases.item.add`), a hold
`cases.hold.set`. A hold is lifted only by two administrators: an admin change of kind
`legal_hold_release` (`admin` module), approval kind `admin.legal_hold_release`. While a case
is held, or closed and inside its legal period, its alerts cannot be linked to another case
(`linkAlertToCase`, 409).

## Evidence and retention

While a case is open, on hold or inside its legal period (`retain_until`), retention keeps what
it refers to (crate README, "Retention"): its items, and the alerts linked to it from the alert
page. An alert stands for its sessions, also those it gains later. When it lists only some of
them (`sessions_total` on the item, `evidence_sessions` in the answers of `addCaseItem` and
`linkAlertToCase`), the others are kept too if the alert is grouped by source address or decoy,
and not otherwise (`complete: false`). A token trip stands for the session
of the trip, else the event that recorded it; an artifact for the file and the events about it;
a note for nothing.

An artifact is stored by its SHA-256. An `art_…` identifier, as farm events carry it, is looked
up in the stored file events (within 7 days of the time in the identifier) and stored as that
digest; one that no event names is refused. Items attached with an `art_…` identifier before
this change protect nothing: attach the SHA-256 again.

## Ports

| Port | In-memory implementation | Should be implemented by |
|---|---|---|
| `Repository<Case>`, `Repository<EvidenceExport>` | `MemoryRepository` | the state store (`rsh-store`, PostgreSQL) |
| `CaseDirectory` (used by detection) | `RepoCaseDirectory` over the case repository (default); `MemoryCaseDirectory` kept for tests | same |
| `ports::CaseToolSync` (`system`, `push`, `pull`, `comments`, `comment`) | `MemoryCaseTool` (keys `CASE-000001`…; `edit_remote` simulates a change there) | `connectors::case_tool::HttpCaseTool` (templated HTTPS; crate README), injected with `[case_tool]` |
| `Repository<sync::CaseSyncState>` | `MemoryRepository` | the state store |
| `ports::ArtifactNames` (`digest_of` an `art_…`) | none: digests only | `backend::artifact_names::EventArtifactNames` (the events store) |
| `ports::EvidencePackager` (`enqueue` → job, `status`) | `MemoryEvidencePackager`: `case.json`, `items/NNNN-<kind>.json` (item plus the resolved session summary or alert), `custody.json`, manifest via `sharing::ports::manifest_of` (`rshoney-evidence/1`) | `archive::StoreEvidencePackager` (the store backend): the same files as a tar archive built with `rsh-publish`'s `EvidencePackageBuilder`, written to the captures bucket and registered as a package; `EvidenceJob.archive_sha256` is downloaded through `downloadObject` |

Evidence items are resolved through `SessionStore` (sessions module) and `Repository<Alert>`
(detection module). `redact_internals` scrubs the documents with the operational-security
filter (`sharing::opsec`); the manifest marks scrubbed files `redacted`.

## Assumptions (not verified against a real system)

- Evidence is exported as recorded by default (forensic integrity); redaction is opt-in. The
  export is gated by `download`, the same permission as raw captures.
- Alerts and sessions must exist to be attached; a SHA-256 and a token trip (`trp_…`) are
  checked for syntax only.
- Sync (`sync.rs`): status and assignee are compared with what was last agreed. A field changed
  on one side goes to the other; changed on both (or nothing agreed yet), the later `updated_at`
  wins. A remote close without resolution gets `Closed in <tool>.`. Notes become remote comments,
  once each. If a comment fails the case is synchronised and the call answers 503. A case edited
  while the tool is being asked keeps the edit and still takes what the tool brought (the write is
  retried, at most 5 times); what was agreed is remembered only once the case holds it. One
  process polls at a time: it renews its 600 s lease before each case and stops if it lost it.
- The case's title, description and notes are sent to the tool as they were written. The opsec
  filter of the sharing module does not run on them: decoy addresses, sensor names and internal
  names in them reach the tool.
- A revision conflict on routes without `If-Match` answers 409 `conflict` (no silent retry, so
  each audit record matches one committed change), except the sync above. The export's timeline
  entry is informational and retried three times.

## Gaps

- Artifacts and token trips are not resolved into the evidence package (no stable port in
  the artifacts and honeytokens modules yet); raw captures are referenced by digest, not
  copied.
- No webhook from the case tool: it is polled. Comments written there, attachments and evidence
  are not exchanged.
- `sessions` has its own `CaseOpener` port for the "open a case" session action; wiring it to
  this module is an integration task.
