# Module `profiles` (docs/05 §2.11)

Profile studio and fidelity lab: the profile list, fidelity scorecards and diffs from the lab,
probe corpora, the miss queue, the release pipeline (`development` → `canary` → `fleet`) and the
vuln packs of a decoy. Status: `complete`.

## Operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listProfiles` | `GET /api/v1/profiles` | `data.read` | One row per name: registered versions (channel) beside registry bundles (signature, gate, digest match), decoys bound, open misses. `ListSpec` over `profile_fields`, default sort `name`. A version with a gate override shows it (`gate_override`). |
| `getFidelityScorecard` | `GET /api/v1/profiles/{name}/scorecard` | `data.read` | `?version=`. Versions most advanced channel first (at most 200): registry gate and signature, the lab's `score@1`-shaped scorecard, the last drift check, the latest gate override, miss statistics. A version the registry does not know has `gate.status: not measured`, never `pass`. |
| `getProfileDiff` | `GET /api/v1/profiles/{name}/diff` | `data.read` | `?version=&probe=&failed_only=&limit=` (1–500, default 100). Default version: most advanced channel. Reference bytes (`expected`) beside decoy bytes (`actual`), `omitted` counts what was filtered out. |
| `listCorpora` | `GET /api/v1/corpora` | `data.read` | `ListSpec` over `corpus_fields`, default sort `set`. |
| `listMisses` | `GET /api/v1/misses` | `data.read` | `ListSpec` over `miss_fields`, default sort `-last_seen`. Each row carries its `etag`. |
| `replayMiss` | `POST /api/v1/misses/{id}/replay` | `deception.manage` | Body `{reference?}` (new). 202 with the queued `LabJob` and the miss. `conflict` when closed or a replay is queued/running; `policy_violation` when the raw request was not kept; `not_configured` while no lab worker has a usable key. |
| `closeMiss` | `POST /api/v1/misses/{id}/close` | `deception.manage` | **`If-Match` (new).** `fixed` needs `fixed_in` (same profile, registered or in the registry, not the version that missed); `duplicate` needs `duplicate_of`. |
| `promoteProfileVersion` | `POST /api/v1/profile-versions/{id}/promote` | `deception.manage` | **`If-Match` (new)** with the profile version's tag. 200 promoted, 202 override requested. See safety rules. |
| `setDecoyVulnPacks` | `PUT /api/v1/decoys/{id}/vuln-packs` | `deception.manage` | `If-Match` with the decoy's tag. Body `{profiles: [{profile, vuln_packs}], reason?}`; packs must exist in the registry's bundle. Returns `DecoyChange` (decoy + publication). |

| `listLabWorkers`, `createLabWorker`, `revokeLabWorker` | `/api/v1/lab/workers[/{id}]` | `admin.manage` (create: a person) | A worker key (`rshl_…`, stored hashed) opens the worker routes and nothing else. |
| `listLabJobs` | `GET /api/v1/lab/jobs` | `data.read` | The queue: kind, state, tries, holder, provenance. |
| `createProfileLabJob` | `POST /api/v1/profiles/{name}/lab-jobs` | `deception.manage` | Body `{version, kind: score|drift, reference?}`. 202. `conflict` while the same measurement is pending; `not_configured` without a worker key. |
| `waitingLabJobs` | `GET /api/v1/lab/worker/waiting` | lab worker key | The kinds a claim would find work for. Changes nothing. |
| `claimLabJob`, `renewLabJob`, `readLabJobInput`, `uploadLabJobArtifact`, `reportLabJob`, `publishLabCorpora` | `POST /api/v1/lab/worker/{claim, jobs/{id}/{heartbeat,inputs,artifacts,result}, corpora}` | lab worker key | What `rsh-lab serve` calls. |

Every write is audited before it is committed (`profiles.miss.replay`, `profiles.miss.close`,
`profiles.version.promote`, `profiles.version.override_request`,
`profiles.version.override_execute`, `profiles.version.promote_override`,
`profiles.decoy.vuln_packs`); refusals are audited by the middleware.

## Lab jobs (`lab/`)

`rsh-lab serve` asks for work; this service never connects to the lab (docs/02).

- A job is held under a **lease** (30–1800 s, 600 by default) and renewed by heartbeat, for at
  most 4 h. A lapsed lease gives the job to the next claim; after 3 tries it has failed. A
  worker holds one job at a time.
- A worker reads only the objects its job names (≤ 64 KiB each), uploads answers of at most
  64 KiB, and reports one result, checked against the job: its transactions, only answers it
  uploaded, bounded texts, and a **provenance** (reference, image, image digest, captures, probe
  sets) on every success.
- At most 500 jobs wait or run; the queue keeps the last 2000.
- Every claim and lease renewal is audited (`lab.job.claim`, `lab.job.renew`). A worker polls
  `waiting` and claims only when it names one of its kinds, so an idle worker leaves no record.
- What a result writes: the miss's job (answer, provenance, detail) and proposed route (always
  `approved: false`); the session's lab evidence; the scorecard and diff; the drift check, with
  an alert (rule `lab.drift`, medium) when answers changed, not raised again for the same ones.
- The verdict of a score is computed here: a missing or unmeasured `bytes`, `timing` or
  `fingerprints` layer makes it `incomplete`, whatever the worker says. The lab measures no
  timing, so a lab score is never a `pass` today.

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
| `dyn FidelityLab` (scorecard, diff, enqueue replay) | `MemoryLab` (replays stay queued) | `backend/lab.rs`: the job queue and results in the state store, worked by `rsh-lab serve` |
| `dyn Repository<CorpusSet>` | `MemoryRepository` | written by `rsh-lab serve` at start (`lab/corpus/<set>`) |
| `dyn Repository<Miss>` | `MemoryRepository` | `rsh-workers` miss aggregation from farm `degraded`/`no_route` events |
| `dyn Repository<GateOverride>` | `MemoryRepository` | the API's own store (Postgres) |

## Assumptions

- Record shapes mirror `rsh-profile` (`Bundle`, `SignatureStatus`, `GateStatus`) and `rsh-lab`
  (`score@1` layers, `diff@1` findings) from their READMEs; nothing is captured from a real lab.
- The lab routes are tested with the real `rsh-lab` worker (`tests/it/lab_worker.rs`); with
  Docker, a miss and a session replayed against nginx 1.30.9. The score and drift run is opt-in
  (`RSH_LAB_E2E_MEASURE=1`, minutes long).
- A version unknown to the registry is overridable (gate and signature unknown), not final.
- Vuln-pack changes do not change the exposure class, so they need no two-person request.

## Gaps

- The override flow is still module-local; `ApprovalKind::ProfileGateOverride` exists in the
  framework and the flow should move onto it so overrides show in `/approvals`.
- Nothing creates `Miss` records from the farm's miss events yet (`rsh-workers`), and the farm
  keeps request bodies only (`request_sha256`): a replay of such a request is refused by the
  lab, which needs the request line.
- No `getMiss`; expired overrides are never purged; pack coherence (packs vs. product build)
  is left to the `rsh-profile` runtime.
