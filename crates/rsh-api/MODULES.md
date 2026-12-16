# Modules: how to add or complete one

Each docs/05 §2 module lives in `src/modules/<name>/`. The framework modules (`system`,
`approvals`, `assist`) live there too. A module exposes two things:

```rust
pub const MODULE: ModuleInfo = ModuleInfo { name, title, description, status };
pub fn register(r: &mut Registrar);
```

The registry in `src/modules/mod.rs` is one macro call listing the names. To add a module,
create its directory and add one name to that list. The operations you register are the
router and the contract at the same time: there is no second place to keep in step.

## Registering an operation

```rust
r.add(
    Op::post("/api/v1/things/{id}/archive", "archiveThing", Access::Permission(Permission::X))
        .summary("Archive a thing")
        .path_param::<ThingId>("id", "Thing identifier.")
        .if_match()                       // 412/428 declared; check with `IfMatch`
        .body::<ArchiveThing>()           // JSON body schema; 400/413/415/422 declared
        .ok::<ThingView>(200, "The archived thing.")
        .etag()
        .errors(&[ErrorCode::InUse]),     // any further code you return
    archive_thing,
);
```

- **Access.** Use `Public`, `Authenticated` or `Node`, `Permission(p)`, or `AnyOf(&[..])`.
  Pick a permission from the matrix row that describes the capability (`src/authz/mod.rs`,
  which mirrors docs/05 §4). A new capability needs a new matrix row in docs first. The
  matrix test compares the two tables.
- **Audit.** It is inferred from the method: `GET` and `HEAD` are not audited, every other
  method is a write. Use `.audit_read()` for sensitive reads (clear text, evidence, the audit log) and
  `.no_audit()` only for pure computations that store nothing. Before a repository write, call
  `ctx.audit_write(AuditEvent::object(kind, id).before(&old).after(&new)).await?`: on the
  state store the record commits in the same transaction as the next repository write (on a
  non-transactional log it is written at once). Before an effect outside the state store (a
  message sent, an external engine), call `ctx.audit(..)` (written immediately) or
  `ctx.flush_audit()`. If the handler forgets, the middleware answers `500 audit_missing`; if
  the audit log fails, the operation fails with `503 audit_unavailable`.
- **Lists.** Use `.list::<Row, Extra>(ListSpec { fields, default_sort })` with a `FieldSet`
  whose pointers address the serialized row, then `ctx.list(req, source)` in the handler.
  Filtering, sorting, cursors, the field catalog and CSV/JSONL export come with it.
- **Errors.** Return `ApiError`. Every code you return must be declared on the operation
  (`.error(..)`). The contract tests check real responses against the declared codes and
  schemas.
- **Extractors.** Use `ApiJson<T>` (`deny_unknown_fields` on `T`), `ApiPath<T>`,
  `ApiQuery<T>`, `ListReq`, `IfMatch` and `Ctx` (principal, decision, config, ports, now,
  audit).
- **Ports.** Define a trait in the module (`Send + Sync + 'static`, `BoxFuture` methods)
  with an in-memory implementation. Register the default with `r.port(|| Arc::new(..) as
  Arc<dyn MyPort>)` and read it with `ctx.port::<dyn MyPort>()?`. Deployments override
  defaults with `ApiBuilder::with_port`. For plain revisioned records, use
  `Repository<V>` and the `crud::<R, _>()` helper in `modules/shared.rs` (implement
  `Resource`).
- **Repositories.** `r.repository::<V>("collection", capacity)` returns the repository on the
  configured backend (memory, or `rsh-store` documents); registering the same type twice
  returns the same instance, so two modules can share one (sessions and cases share `case`;
  sessions and sharing share `allow_entry`, `feed` and the publication engine).
  `r.existing::<P>()` reads a port without creating it.
- **Two-person changes.** Add (or reuse) an `ApprovalKind` with its matrix permission,
  implement `ApprovalExecutor` and register it with `r.approval_executor(kind, Arc::new(..))`.
  `Approvals` runs the flow (request, approval by a different person, expiry, single
  execution by the requester or the approver) and calls `prepare` and `execute`; `execute`
  must refuse a stale object (`approval_stale`) and `audit_write` with the approval id.
  A module may keep its own routes and view over the framework's requests, as
  `admin/changes.rs` does. `Approvals::authorise` reuses the route's decision and accepts a
  named-grant decision.

A contract-only operation uses `r.stub(op)` and answers `501 not_implemented` with
`module: <name>` (after authentication). No built-in operation is contract-only now; the unit
test `app::tests::contract_only_operations_answer_501_naming_their_module` keeps the path
exercised. To complete one, change `r.stub(op)` to `r.add(op, handler)`, set `status`,
regenerate the contract (`RSH_UPDATE_SCHEMAS=1 cargo test --test it contract::`), and add a
file under `tests/it/` (declared in `tests/it/main.rs`, at the top level and under `store`)
that runs real calls through `Contract::check`. Run it with `cargo test --test it <file>::`.

Generic types need a schema name per instance (`#[schemars(rename = "{T}Page")]`); the
builder refuses two different types under one schema name.

## Remaining work, by module

Every operation is implemented. What remains is storage depth and library adapters:

| Module | Remaining |
|---|---|
| credentials | Validity checks keep a module-local two-person flow (`ApprovalKind::CredentialValidityCheck` exists) |
| artifacts | Sharing keeps a module-local two-person flow (`ArtifactSharing`); `ArchiveBuilder`/`SampleVault` adapters on rsh-malware |
| profiles | Gate overrides keep a module-local flow (`ProfileGateOverride`) |
| sharing | External feed publication and disclosures keep module-local flows (`ExternalFeedPublication`, `Disclosure`); `PublicationEngine` and `DisclosurePackager` adapters on rsh-publish |
| cases | `EvidencePackager` adapter on rsh-publish; typed rows for cases and items |
| honeytokens | `TokenMinter` adapter on rsh-honeytoken; typed rows for honeytokens and trips |
| world | `WorldChecker` adapter on rsh-world |
| overview, live | Aggregations and tail on `EventStore` (read through the session store today) |
| fleet, detection, sessions, admin | Typed rows where `rsh-store` has tables (decoys, sensors, personas, profile versions, alerts, suppressions, saved searches, integrations) |
