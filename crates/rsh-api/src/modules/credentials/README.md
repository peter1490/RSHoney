# Module `credentials` (docs/05 §2.6)

Captured credential attempts, credential-intelligence patterns, attempted names that exist in the corporate directory, honey credentials, and validity checks.

## Operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listCredentialAttempts`, `getCredentialAttempt`, `revealCredentialSecret` | existing | `data.read` / `credentials.cleartext` | unchanged |
| `listCredentialPatterns` | `GET /api/v1/credentials/patterns` | `data.read` | Spraying, brute force, stuffing, defaults, reuse and shared word lists. Secrets appear only as keyed hashes. |
| `listDirectoryMatches` | `GET /api/v1/credentials/directory-matches` | `data.read` | Built from up to 100 000 recent attempts. Names are compared by keyed hash; no secret is read. |
| `listHoneyCredentials` | `GET /api/v1/credentials/honey` | `data.read` | Where each credential was planted and where it was used. Never carries the secret. |
| `checkCredentialValidity` | `POST /api/v1/credentials/attempts/{id}/validity-check` | `credentials.cleartext` (named grant), human | Files a request (202 + ETag). The operation is a write now; `audit_read` was dropped. |
| `listValidityChecks`, `getValidityCheck` | `GET /api/v1/credentials/validity-checks[/{id}]` | `credentials.cleartext` | *Added.* Every read is audited. |
| `approveValidityCheck`, `rejectValidityCheck` | `POST …/validity-checks/{id}/approve\|reject` | `credentials.cleartext`, human, `If-Match` | *Added.* Second person only. |

## Safety rules (covered by `tests/mod_credentials.rs`)

- **Directory matches** use keyed hashes only:
  - `MemoryDirectoryIndex` keeps HMAC-SHA256 hashes of names and the account ids, nothing else.
  - The handler reads names from attempts and never opens a secret. A counting `SecretBox` proves 0 opens.
- **Validity checks:**
  - **Off** unless `ValiditySettings { enabled: true, approval: Some(..) }` is injected (decision D7).
  - Each check needs a named grant and a human.
  - A **second person** holding the grant must approve before the request expires. The requester cannot decide their own request.
  - A request rejected or withdrawn through `/api/v1/approvals` reads `rejected` or `cancelled` from the next read on (settled once, audited by `system:approvals`), and cannot be approved.
  - Approval claims the request with compare-and-swap, so it runs at most once.
  - The default `RefusingValidityChecker` refuses every check: "nothing was checked". No real check exists in this crate.
  - The secret is never opened here. The checker receives an order without it.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn PatternStore` | `MemoryPatternStore` | `rsh-credintel` pattern findings |
| `dyn DirectoryIndex` (classify) | `MemoryDirectoryIndex::empty` | `rsh-credintel` directory snapshot (`DirectoryMatch`) |
| `dyn HoneyCredentialStore` (search, register) | `MemoryHoneyCredentials` (drops the secret) | `rsh-credintel::HoneyRegistry` |
| `ValiditySettings` (concrete) | off, no approval | deployment configuration |
| `dyn ValidityChecker` | `RefusingValidityChecker` | `rsh-credintel::ValidityChecker`, wired only after Legal, the DPO and the identity team approve |
| `dyn Repository<ValidityCheck>` | `MemoryRepository` | `rsh-store` |

## Assumptions

- An attempt can be checked only when `secret_kind == "plaintext"` and its secret is sealed.
- The `vck` id kind is local to the module.
- Directory-match rows are computed when requested, not stored.

## Gaps

- The two-person flow is still local to this module. The framework now has `ApprovalKind::CredentialValidityCheck` and an `authorise` that accepts grant holders; the flow should move onto it.
- `MAX_DIRECTORY_SCAN` bounds the attempts considered; older attempts are not included.
