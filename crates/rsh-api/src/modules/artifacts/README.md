# Module `artifacts` (docs/05 §2.7)

Artifacts captured on decoys (files, scripts, webshells, payloads), with their static analysis,
sandbox result and family. **Artifacts are malware.** Their bytes are never returned raw.

## Operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listArtifacts` | `GET /api/v1/artifacts` | `data.read` | `ListSpec` over `artifact_fields`, default sort `-last_seen`. Metadata only. |
| `getArtifact` | `GET /api/v1/artifacts/{sha256}` | `data.read` | Analysis, sandbox, recent sightings, last 20 archives and shares. ETag follows the catalog revision. |
| `createArtifactArchive` | `POST /api/v1/artifacts/{sha256}/archive` | `evidence.download` | Body `{reason, case_id?, encryption?, password?}`. Audited with requester and reason before the vault is read. Responds 202 with the archive record; the archive is downloaded via `downloadObject` (`href`). |
| `shareArtifact` | `POST /api/v1/artifacts/{sha256}/share` | `feeds.publish` (+ `evidence.download` with `include_sample`) | `If-Match` with the artifact's entity tag. Body `{destination, reason, tlp, include_sample?, case_id?}`. Audited before sending. Responds 202 with the share record. |

A sample that holds, or may hold, a credential (see the sessions module's README) also needs
`credentials.cleartext` for `createArtifactArchive`, for `shareArtifact` with `include_sample`
and to download the archive; each is audited as a reveal (`tests/it/mod_marks.rs`).

## Safety rules (each covered by `tests/mod_artifacts.rs`)

- **Sample bytes live only in `SampleVault`.** The shared `ObjectStore` is a different store, so `downloadObject` cannot serve a raw sample (`GET /api/v1/objects/{sample_sha}` answers 404).
- **The encrypted archive is the only way out.** Default password `infected`. A password chosen by the caller is used but never echoed or audited. As defence in depth, the handler refuses (500) any archive that contains a sample in the clear.
- **Sharing:**
  - Only to a partner listed in `ShareSettings`. docs/07 §6 says "established security partners", and each entry records who approved it and the reference.
  - Only at a TLP marking the partner accepts.
  - Samples go only to partners that accept them, and only as an encrypted archive.
  - The default `CtiSink` (`DisabledCtiSink`) refuses: the answer is 422 "nothing was sent".
- **Audit:** every archive and share is audited before the action. If the audit log is down, the answer is 503 and nothing is read or sent.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn ArtifactCatalog` (search, get with revision) | `MemoryArtifactCatalog` | `rsh-malware` sample records + `AnalysisReport` + detonation status, assembled by `rsh-workers` |
| `dyn SampleVault` (contains, get) | `MemorySampleVault` | `rsh-malware::store::SampleStore` (encrypted at rest) |
| `dyn ArchiveBuilder` (default_encryption, supports, build) | `DevArchiveBuilder`: ZipCrypto, stored entries, `custody.json` | `rsh_malware::export::export_archive` (AES-256 AE-2, custody record, `ExportAudit`) |
| `dyn CtiSink` (send) | `DisabledCtiSink` (sends nothing); `MemoryCtiSink` for tests | CTI connector of the integration layer (MISP, OpenCTI) |
| `ShareSettings` (concrete) | empty partner list | deployment configuration |
| `dyn Repository<ArchiveJob>`, `dyn Repository<ShareRecord>` | `MemoryRepository` | `rsh-store` |
| `dyn ObjectStore` (shared) | `MemoryObjectStore` | `rsh-store` object storage |

Types mirror `rsh-malware`: `Hashes`, `Provenance`/`ArrivalChannel`, `AnalysisReport` (without secrets or excerpts), `DetonationReport`, `ExportRequest`, `CustodyRecord`.

## Assumptions (not verified against a real system)

- The ZipCrypto writer in `zip.rs` was checked with Python `zipfile` and Info-ZIP `unzip`, both with the right and a wrong password. It has not been tested against 7-Zip or Windows Explorer.
- The production builder writes AES-256, so the dev builder refuses `aes256` (422 `validation_failed`).
- The archive is built synchronously, so the 202 carries a `ready` record. `building`/`failed` are reserved for an asynchronous builder.

## Gaps

- No operation yet to list archives or shares on their own, or to revoke an archive. Both are visible on the artifact page.
- `ShareSettings` lives in a port. If the framework's `ApiConfig` gains a sharing section, it should move there.
- The `ash` share id kind is local to this module. It should move to `crate::ids`.
- A partner is the only approval that sharing requires. `ApprovalKind::ArtifactSharing` exists if a two-person approval is wanted. Partners come from `[[sharing.destinations]]` in the deployment configuration.
