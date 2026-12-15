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
  `.no_audit()` only for pure computations that store nothing. The handler must call
  `ctx.audit(AuditEvent::object(kind, id).before(&old).after(&new)).await?` **before**
  committing. If it forgets, the middleware answers `500 audit_missing`. If the audit log
  fails, `?` turns that into `503 audit_unavailable` and nothing is written.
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
- **Two-person changes.** Implement `ApprovalExecutor` for the change kind and register it
  with `r.approval_executor(kind, Arc::new(..))`.
  The `approvals` module runs the flow (request, approval by someone else, expiry, single
  execution) and calls `prepare` and `execute`.

A contract-only operation uses `r.stub(op)` and answers `501 not_implemented` with
`module: <name>`. To complete it, change `r.stub(op)` to `r.add(op, handler)`, set
`status` to `Partial` or `Complete`, regenerate the contract
(`RSH_UPDATE_SCHEMAS=1 cargo test --test contract`), and add a test file under `tests/`
that runs real calls through `Contract::check`.

## Remaining work, by module

| Module | Status | Not implemented yet (operation ids) | Ports it needs |
|---|---|---|---|
| overview | contract | getOverview, globalSearch | SessionStore aggregations, alert repository, token trips, fleet health, exposure correlation |
| actors | contract | listActors, getActor, updateActor, mergeActors, splitActor, listCampaigns, getCampaign | Actor store (attribution clusters), campaign store, SessionStore |
| exploits | contract | listExploits, getExploit, getExposure, listNoveltyCandidates, triageNoveltyCandidate | Exploit statistics store, exposure correlation (inventory, attack-surface platform, scanner), novelty-candidate store |
| artifacts | contract | listArtifacts, getArtifact, createArtifactArchive, shareArtifact | Artifact store (metadata, analysis), ObjectStore, archive builder, CTI sink |
| honeytokens | contract | listHoneytokens, createHoneytoken, getHoneytoken, getHoneytokenGraph, listTokenTrips | Honeytoken and placement repositories, trip store, SecretBox |
| world | contract | listWorlds, createWorld, getWorld, replaceWorld, checkWorld, generateWorldContent, getPersonaFactSheet | World repository, content-generation job queue, persona repository |
| profiles | contract | listProfiles, getFidelityScorecard, getProfileDiff, listCorpora, listMisses, replayMiss, closeMiss, promoteProfileVersion, setDecoyVulnPacks | Profile registry (bundles, signatures), fidelity-lab port, corpus store, miss store |
| sharing | contract | listFeeds, createFeed, getFeed, listFeedEntries, addFeedEntries, listAllowEntries, createAllowEntry, listDisclosures, createDisclosure | Feed and feed-entry stores, allow-list repository, publication engine, disclosure store |
| reports | contract | listReports, createReport, getReport, listReportSchedules, createReportSchedule | Report store, renderer, schedule repository |
| cases | contract | listCases, createCase, getCase, updateCase, addCaseItem, exportCaseEvidence, syncCase | Case repository, `CaseDirectory` (exists), case-tool sync port, ObjectStore for evidence bundles |
| fleet | partial | rotateDecoy, getFleetHealth, listCampaignTemplates, applyCampaignTemplate | Health telemetry store, rotation scheduler, template repository |
| sessions | partial | runSessionAction, getSessionReplay | Replay store (HTTP exchanges, terminal streams), lab-replay queue, blocking feed |
| detection | partial | rule drafts (list, draft, export, test), known scanners, maintenance windows, notification routes, alert rules | Rule-draft store, rule test runner, scanner list repository, routing repository |
| credentials | partial | listCredentialPatterns, listDirectoryMatches, listHoneyCredentials, checkCredentialValidity | Pattern aggregation over CredentialStore, directory-match port (hashed comparison against the corporate directory), honey-credential repository |
| live | partial | pinForNotification | Pin repository, notifier |
| admin | partial | integrations, retention, licences, backups, SSO settings | Integration repository, retention policy store, backup runner, licence inventory |
