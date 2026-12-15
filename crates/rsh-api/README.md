# rsh-api — control-plane API

The HTTP API behind the console, the command line, automation and the nodes' desired-state
pull (docs/05). Nothing is console-only. Authorization, audit and input handling are the core.

Status: the framework, authentication, authorization, audit and the contract are complete.
Fleet, sessions and alerts are implemented, and so are the assistant's read-only endpoints. The
other modules are described in the contract and answer `501 not_implemented` with their module
name. See [`MODULES.md`](MODULES.md) for how to complete a module.

## Layout

| Path | What |
|---|---|
| `src/app.rs` | `ApiBuilder` (port injection), `App`, `Registrar`, the per-operation middleware, `Ctx` and the validating extractors (`ApiJson`, `ApiPath`, `ApiQuery`, `ListReq`, `IfMatch`) |
| `src/http.rs` | Edge layer: request ids, URI and header limits, security headers, the access log; the token-bucket `RateLimiter` |
| `src/server.rs` | `serve()`: HTTP/1.1 and HTTP/2, header-read timeout, bounded head buffer, connection cap, graceful shutdown |
| `src/error.rs` | `ErrorCode` (stable codes), `ApiError`, RFC 9457 `Problem` |
| `src/auth/` | OIDC resource server (`oidc.rs`, `jwt.rs`), JWKS fetch (`fetch.rs`), API keys (`apikey.rs`), node credentials (`node.rs`) |
| `src/authz/` | The docs/05 §4 matrix as data (`mod.rs`), named grants (`grants.rs`), two-person approvals (`approvals.rs`) |
| `src/audit.rs` | `AuditLog` port, hash-chained `MemoryAuditLog`, `AuditEvent` |
| `src/list/` | Filter grammar (`filter.rs`), field catalogs (`fields.rs`), evaluation (`eval.rs`), CSV and JSON-lines export (`export.rs`), cursors and sorting (`mod.rs`) |
| `src/contract/` | Operation registry (`Op`), OpenAPI 3.1 rendering (`openapi.rs`) |
| `src/store.rs` | `Repository<V>` port (revisioned, optimistic concurrency) and `MemoryRepository` |
| `src/modules/<name>/` | One directory per module, each with `MODULE` and `register()` |
| `schemas/openapi.json` (repo root) | Generated contract; `RSH_UPDATE_SCHEMAS=1 cargo test --test contract` regenerates it |

## Public API

```rust
let app: App = ApiBuilder::new(env: Arc<dyn Env>, config: ApiConfig)
    .with_oidc(Arc::new(OidcVerifier::new(OidcConfig::new(issuer, "rsh-api"), fetcher, env)))
    .with_port::<dyn SessionStore>(store)          // any port; in-memory defaults otherwise
    .with_module(info, |r: &mut Registrar| { ... }) // deployment-specific operations
    .build()?;
app.router() -> axum::Router                        // all middleware included
app.port::<P>() -> Option<Arc<P>>
rsh_api::server::serve(listener, app.router(), &config, shutdown).await?;
rsh_api::contract::openapi::{document(..), render(&doc)}
```

The binary (`src/main.rs`) reads `RSH_API_LISTEN` (default `127.0.0.1:8081`),
`RSH_OIDC_ISSUER`, `RSH_OIDC_AUDIENCE` (`rsh-api`), `RSH_OIDC_GROUPS_CLAIM`,
`RSH_OIDC_ROLE_MAP`, `RSH_API_CORS_ORIGINS`, `RSH_API_HSTS`, `RSH_API_MAX_BODY_BYTES`,
`RSH_API_REQUEST_TIMEOUT_SECS` and `RSH_LOG_FORMAT`. It runs with in-memory ports and says
so in its log.

### Ports (all with in-memory implementations)

| Port | Owner | Production adapter (not here) |
|---|---|---|
| `AuditLog` | `audit.rs` | Append-only store, hash chain kept |
| `Repository<V>` | `store.rs` | Database table per resource (personas, decoys, sensors, grants, keys, alerts, suppressions, webhooks, saved searches…) |
| `HttpFetcher` | `auth/fetch.rs` | `ReqwestFetcher` (rustls, platform verifier) is provided |
| `SessionStore` | `sessions/model.rs` | Events store (ClickHouse) |
| `rsh_core::ports::ObjectStore` | rsh-core | Object storage, content-addressed |
| `CredentialStore` | `credentials/mod.rs` | Events store |
| `rsh_core::ports::SecretBox` | rsh-core | KMS-backed field encryption |
| `Signer` | `fleet/model.rs` | Signing service holding the fleet key (`LocalSigner` for tests) |
| `KillSwitchNotifier` | `fleet/model.rs` | Paging and chat |
| `WebhookSender` | `detection/webhooks.rs` | Outbound worker with its own egress policy |
| `CaseDirectory` | `cases/mod.rs` | Case tool |
| `LiveHub` (concrete) | `live/mod.rs` | Fed by the event pipeline |

## Behaviour reference

- **Errors.** Every error is `application/problem+json` with a stable `code`, a fixed
  `title`, the `request_id` and curated text only. Causes go to the log under the request
  id. A panic becomes `500 internal` with no detail.
- **Limits** (`ApiConfig`): body 1 MiB, headers 32 KiB and 100 fields, URI 8 KiB, header read
  10 s, request 30 s, 256 concurrent requests (then `503 overloaded`), 1024 connections,
  20 requests/s per principal (burst 200), 5/s per address for unauthenticated calls
  (burst 30, checked before any token work). `429` and `503` carry `Retry-After`.
- **Lists.** The parameters are `q`, `sort`, `cursor`, `limit` (1–500), `from`/`to` and
  `format=json|csv|jsonl`. They are parsed against the operation's field catalog
  (`GET /api/v1/fields/{operationId}`) into a typed tree and never into text. Filter limits:
  4096 bytes, depth 32, 128 terms, 512 bytes per value, 8 wildcards. Cursors are keyset
  positions bound to the query fingerprint. Exports stream every row up to
  `list.max_export_rows`, are audited as `<operationId>.export`, and neutralise spreadsheet
  formulas.
- **Concurrency.** Every editable resource returns an `ETag`. Changes need `If-Match`
  (`428` without it, `412` on mismatch).
- **Authentication.** OIDC bearer tokens, checked for RS256/ES256/EdDSA, `iss`, `aud`, `exp`,
  `nbf`, `iat` and skew. An unknown `kid` triggers a rate-limited refetch, and rotation follows
  the key set. API keys are `rshk_…` (shown once, stored as a keyed hash, role-scoped, expiring,
  last use tracked). Node credentials are `rshn_…` and reach node routes only. There is no
  password login.
- **Authorization.** The matrix is data. Every route declares one `Access`. Denials are
  audited. A named-grant permission needs an active personal grant. Exposure, egress and
  twin policy go through the two-person flow: request, approval by a different human holding
  the role, expiry, single execution. API keys can neither use grants nor approve. Kill
  switches can be engaged by every matrix role.
- **Audit.** Each state change and each sensitive read is written through `AuditLog`
  before the answer. If the write fails, the action fails (`503 audit_unavailable`). A
  success without a record becomes `500 audit_missing`. Each record holds the actor, action,
  route, object, permission and mode, grant or approval, source, request id, outcome, and
  before/after digests. Records are hash-chained.

## Verified vs assumed

Verified in tests:
- the matrix matches the docs/05 §4 table (parsed from the markdown);
- every route answers every role as the matrix says;
- responses validate against the declared schemas;
- the document parses as OpenAPI 3.1 and its schemas meta-validate offline.

Assumed (not checked against a real system):
- Dex's token shape: the `groups` claim and the `rsh-<role>` group names come from
  `deploy/dev/dex/config.yaml`;
- the console's paths, which are themselves marked "ASSUMED" in `console/src/api/http/httpApi.ts`;
- every example value in the contract is invented (documentation addresses, `example.test`).

## Known gaps

- Production adapters for every port. This crate has in-memory ones only.
- Ten modules are contract-only and five are partial (see `MODULES.md`).
- The console calls `/auth/me` and `/search/{dataset}/fields`. This API serves
  `/api/v1/auth/whoami` and `/api/v1/fields/{operationId}`.
- The OIDC group `rsh-grant-cleartext-passwords` in the Dex config is not mapped. Named
  grants are created through `/api/v1/admin/grants`.
- Alerts are raised through the `Repository<Alert>` port (by the detection pipeline). No
  public route creates them.
