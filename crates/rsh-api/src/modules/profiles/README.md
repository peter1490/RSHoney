# Module `profiles` (docs/05 §2.11)

Profile studio and fidelity lab: the profile list, fidelity scorecards and diffs from the lab,
probe corpora, the miss queue, the release pipeline (`development` → `canary` → `fleet`) and the
vuln packs of a decoy. Status: `complete`.

## Operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listProfiles` | `GET /api/v1/profiles` | `data.read` | One row per name: registered versions (channel) beside registry bundles (signature, gate, digest match), decoys bound, open misses. `ListSpec` over `profile_fields`, default sort `name`. |
| `getFidelityScorecard` | `GET /api/v1/profiles/{name}/scorecard` | `data.read` | `?version=`. Versions most advanced channel first (at most 200): registry gate and signature, the lab's `score@1`-shaped scorecard, miss statistics. |
| `getProfileDiff` | `GET /api/v1/profiles/{name}/diff` | `data.read` | `?version=&probe=&failed_only=&limit=` (1–500, default 100). Default version: most advanced channel. Reference bytes (`expected`) beside decoy bytes (`actual`), `omitted` counts what was filtered out. |
| `listCorpora` | `GET /api/v1/corpora` | `data.read` | `ListSpec` over `corpus_fields`, default sort `set`. |
| `listMisses` | `GET /api/v1/misses` | `data.read` | `ListSpec` over `miss_fields`, default sort `-last_seen`. Each row carries its `etag`. |
| `replayMiss` | `POST /api/v1/misses/{id}/replay` | `deception.manage` | Body `{reference?}` (new). 202 with the queued `LabJob` and the miss. `conflict` when closed or a replay is queued/running; `policy_violation` when the raw request was not kept. |
| `closeMiss` | `POST /api/v1/misses/{id}/close` | `deception.manage` | **`If-Match` (new).** `fixed` needs `fixed_in` (same profile, registered or in the registry, not the version that missed); `duplicate` needs `duplicate_of`. |
| `promoteProfileVersion` | `POST /api/v1/profile-versions/{id}/promote` | `deception.manage` | **`If-Match` (new)** with the profile version's tag. 200 promoted, 202 override requested. See safety rules. A promoted version that a deployed decoy uses goes to the farm nodes at their next pull. |
| `uploadProfileBundle` | `PUT /api/v1/profile-versions/{id}/bundle` | `deception.manage` | The files of a registered version, for the farm nodes (see the `fleet` module). |
| `setDecoyVulnPacks` | `PUT /api/v1/decoys/{id}/vuln-packs` | `deception.manage` | `If-Match` with the decoy's tag. Body `{profiles: [{profile, vuln_packs}], reason?}`; packs must exist in the registry's bundle. Returns `DecoyChange` (decoy + publication). |

Every write is audited before it is committed (`profiles.miss.replay`, `profiles.miss.close`,
`profiles.version.promote`, `profiles.version.override_request`,
`profiles.version.override_execute`, `profiles.version.promote_override`,
`profiles.decoy.vuln_packs`); refusals are audited by the middleware.

## Safety rules (tests in `tests/mod_profiles.rs`)

- **Promotion gate.** Only `development` → `canary` and `canary` → `fleet`. A version whose
  registry gate is not `passed`, whose signature is not `verified`, or which the registry does
  not know is refused (`policy_violation`, one `errors` entry per blocker) unless a gate override
  is used. A `rejected` signature or a registry digest that differs from the registered one is
  never overridable.
- **Two-person override.** Person 1 sends `override.reason` → 202 with a `GateOverride`
  (`apv_…` id, bound to the version revision and a digest of the blockers, expires after
  `approval_ttl`). Person 2 sends `override.request` → promoted. Both human (`human_required`),
  distinct (`self_approval_forbidden`), not expired (`approval_expired`), not executed twice
  (`approval_already_executed`), stale when the version or its blockers changed
  (`approval_stale`). One pending request per promotion (`conflict` with `approval_id`).
- **Vuln packs** go through `fleet::exposure::commit`: for a deployed decoy the world rules and
  the desired-state validation run before anything is written, then a new signed desired state
  is published. A draft is recorded without publication.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn ProfileRegistry` (get, list `BundleRecord`) | `MemoryProfileRegistry` (empty) | `rsh-profile` loader/registry: bundle digest, `SignatureStatus`, `GateStatus`, packs |
| `dyn FidelityLab` (scorecard, diff, enqueue replay) | `MemoryLab` (replays stay queued) | `rsh-lab` as a service: `score@1`, `diff@1`, `build@1`, replay runner |
| `dyn Repository<CorpusSet>` | `MemoryRepository` | `rsh-lab` corpus publisher (`lab/corpus/<set>` format v1) |
| `dyn Repository<Miss>` | `MemoryRepository` | `rsh-workers` miss aggregation from farm `degraded`/`no_route` events |
| `dyn Repository<GateOverride>` | `MemoryRepository` | the API's own store (Postgres) |

## Assumptions

- Record shapes mirror `rsh-profile` (`Bundle`, `SignatureStatus`, `GateStatus`) and `rsh-lab`
  (`score@1` layers, `diff@1` findings) from their READMEs; nothing is captured from a real lab.
- A version unknown to the registry is overridable (gate and signature unknown), not final.
- Vuln-pack changes do not change the exposure class, so they need no two-person request.

## Gaps

- The override flow is still module-local; `ApprovalKind::ProfileGateOverride` exists in the
  framework and the flow should move onto it so overrides show in `/approvals`.
- No `getMiss`; expired overrides are never purged; pack coherence (packs vs. product build)
  is left to the `rsh-profile` runtime.
