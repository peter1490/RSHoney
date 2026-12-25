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
| `promoteProfileVersion` | `POST /api/v1/profile-versions/{id}/promote` | `deception.manage` | **`If-Match` (new)** with the profile version's tag. 200 promoted, 202 override requested. See safety rules. A promoted version that a deployed decoy uses goes to the farm nodes at their next pull. |
| `uploadProfileBundle` | `PUT /api/v1/profile-versions/{id}/bundle` | `deception.manage` | The files of a registered version, for the farm nodes (see the `fleet` module). |
| `setDecoyVulnPacks` | `PUT /api/v1/decoys/{id}/vuln-packs` | `deception.manage` | `If-Match` with the decoy's tag. Body `{profiles: [{profile, vuln_packs}], reason?}`; packs must exist in the registry's bundle. Returns `DecoyChange` (decoy + publication). |

| `listLabWorkers`, `createLabWorker`, `revokeLabWorker` | `/api/v1/lab/workers[/{id}]` | `admin.manage` (create: a person) | A worker key (`rshl_…`, stored hashed) opens the worker routes and nothing else. |
| `listLabJobs` | `GET /api/v1/lab/jobs` | `data.read` | Open and finished jobs: kind, state, tries, holder, `not_before`, provenance, and `lab.worker_last_seen` (null: never). |
| `cancelLabJob` | `DELETE /api/v1/lab/jobs/{id}` | who may ask for that kind | A job still waiting or held fails as cancelled. A session replay: `deception.manage` or `cases.write`. 204. `conflict` once the worker has reported (the report decides how the job ends), and while a miss replay is still being queued. |
| `deleteCorpusSet` | `DELETE /api/v1/corpora/{set}[?version=]` | `deception.manage` | Removes a published probe set, or one version. 204. `in_use` while a queued or running score or drift check names it. |
| `createProfileLabJob` | `POST /api/v1/profiles/{name}/lab-jobs` | `deception.manage` | Body `{version, kind: score|drift, reference?}`. `reference` is required for `drift` and refused for `score`. 202 with the job and `lab`. `conflict` while the same measurement is pending; `not_configured` without a worker key. |
| `waitingLabJobs` | `GET /api/v1/lab/worker/waiting` | lab worker key | The kinds a claim would find work for. Changes nothing. |
| `claimLabJob`, `renewLabJob`, `readLabJobInput`, `uploadLabJobArtifact`, `reportLabJob`, `publishLabCorpora` | `POST /api/v1/lab/worker/{claim, jobs/{id}/{heartbeat,inputs,artifacts,result}, corpora}` | lab worker key | What `rsh-lab serve` calls. |

Every write is audited before it is committed (`profiles.miss.replay`, `profiles.miss.close`,
`profiles.version.promote`, `profiles.version.override_request`,
`profiles.version.override_execute`, `profiles.version.promote_override`,
`profiles.decoy.vuln_packs`); refusals are audited by the middleware.

## Lab jobs (`lab/`)

`rsh-lab serve` asks for work; this service never connects to the lab (docs/02).

**Lease and retries**

- A job is held under a **lease** (30–1800 s, 600 by default) and renewed by heartbeat, for at
  most 4 h. A worker holds one job at a time, also when it asks twice at once.
- A failed try waits 5 min, then 30 min (`not_before`). After 3 tries the job has failed.
- A lapsed lease gives the job to the next claim. A job nobody finished within 7 days of being
  queued has failed. A sweep in the server (every 30 s) does both while no worker calls, and
  writes it on the miss or the session.
- A lapsed job is shown as waiting. It can be cancelled.
- A cancel and a report cannot both win. From the moment a report is taken, a cancel answers
  `conflict` (the report is being recorded). A cancel that came first makes the report answer
  `conflict` (`this job has ended: cancelled by …`), and nothing of it is written. A worker
  that goes silent after its report loses the job with its lease: the job is then tried again,
  or can be cancelled. Records that report had already written stay until a later result
  replaces them.
- The 202 of a replay or a measurement and the job list say when a worker was last seen, so a
  dead worker shows. Who may ask for a replay may read this.

**Requests cut short**

The queue is the journal (`lab/queue.rs`): a job is queued before any record names it, and
stays open until every record its end changes is written.

- A cancel, or a give-up by a claim or the sweep, ends the job, writes the miss or session,
  then moves the job to the finished ones. Cut or failed in between, the next sweep (or a second
  cancel) writes them.
- A miss replay is queued held back, written on the miss, then released. 60 s later the sweep
  releases a held job its miss lists, and gives up one its miss does not.
- The sweep audits what it gives up (`lab.job.expire`) and what it writes late
  (`lab.job.settle`).

**What a worker sends**

- It reads only the objects its job names (≤ 64 KiB each). It uploads at most one answer per
  request of the job, ≤ 64 KiB each; a score or drift job uploads none. The count is checked
  before anything is stored.
- One report per job. The result is written first, then the job is finished: a request cut
  by a timeout or a crash leaves the job held, and the same report is taken again.
- The report is checked against the job: its transactions, only answers it uploaded, bounded
  texts, and on every success a **provenance** (the job's reference when it names one, image,
  a `sha256:` image digest, captures, probe sets). A score of 0–100, none when no probe was
  compared; ratios that match their counts; counts that add up; a drift check of no probe is
  refused. The probe sets that are not held out add up to the byte counts, and a set is `pass`
  only when it has probes and all are identical.
- What the report noted (`detail`, probes left out) is kept and shown with the result.

**What a result writes**

- The miss's job (answer, provenance, detail) and proposed route (always `approved: false`);
  the session's lab evidence; the scorecard and diff; the drift check, with an alert (rule
  `lab.drift`, medium) when answers changed, one per job. A finished miss or session record is
  never turned back into a failure.
- The verdict of a score is computed here. The bytes layer comes from the byte counts; the
  worker can only lower it. `timing` and `fingerprints` are not measured by the lab, whatever
  it says, and a waiver from the lab is not taken. So a lab score is `fail` or `incomplete`,
  never `pass`. The lab does not move a version through its channels: the promotion gate reads
  the registry only.

**Probe sets**

- Published by a worker that holds a job, after its claim. A published version is never
  written again (the answer lists it in `kept`); a new one is at most 1000 above the newest;
  at most 2000 versions are kept, and what has no room is listed in `not_stored`. The job says
  both (`sets_not_stored`), and the worker sends its sets again with its next job until all
  have room. The console lists no set until a worker has taken a job.
- `deleteCorpusSet` makes room (audited). A deleted version can be published again, with other
  content: results name the digest of each set they were measured with.

**Audit**

- Every claim and lease renewal (`lab.job.claim`, `lab.job.renew`), result, cancel, expiry,
  requeue and late record. A worker polls `waiting` and claims only when it names one of its kinds, so an idle
  worker leaves no record. Use of a revoked key is recorded once an hour per key
  (`lab.worker.revoked_use`).
- At most 500 jobs wait or run; 2000 finished ones are kept, without their request lists.

## A stolen worker key

It opens the worker routes and nothing else: no console route, no other data, no way to
create a job, to approve or to promote.

With it, someone can:

- take the jobs that people asked for, one at a time, and read what those jobs name: the
  requests to replay (attacker bytes) and the decoy's answers to them;
- report false results for those jobs: a wrong reference answer or proposed route (never
  approved), false lab evidence on a session, a score up to `incomplete` with any byte counts,
  a clean drift check that hides a change, or a false drift alert;
- fail those jobs or use up their tries;
- while holding a job, add probe set versions (bounded as above): a thief can fill the 2000,
  and new real versions are then not stored until the false ones are deleted.

So a lab result is only as trustworthy as the lab machine. If a key is lost: revoke it
(`revokeLabWorker`, `DELETE /api/v1/lab/workers/{id}`), make a new one, and ask again for what
it reported. To find that: every job and result carries `worker: {id, name}` (scorecard, diff,
drift check, miss replay, proposed route, session replay) and the job that made it, and the
audit log names the key as `labworker:{id}` on each claim and result. A later result replaces
a scorecard, diff or drift check, so an older one shows only in the audit log. Delete the
probe set versions the key added (`lab.corpora.publish` in the audit log gives the times).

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
  (`approval_stale`). One pending request per promotion (`conflict` with `approval_id`). The
  request is also a platform approval (`profile.gate_override`): rejected or withdrawn through
  `/api/v1/approvals`, it reads `rejected` or `cancelled` from then on (settled at the first read,
  audited by `system:approvals`) and a new one can be requested.
- **Vuln packs** go through `fleet::exposure::commit`: for a deployed decoy the world rules and
  the desired-state validation run before anything is written, then a new signed desired state
  is published. A draft is recorded without publication.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn ProfileRegistry` (get, list `BundleRecord`) | `registry::ReleaseRegistry`: derived from the latest uploaded release of each profile (signature checked against `registry::BundleTrust`) | the same; `MemoryProfileRegistry` in tests |
| `dyn FidelityLab` (scorecard, diff, enqueue replay) | `MemoryLab` (replays stay queued) | `backend/lab.rs`: the job queue and results in the state store, worked by `rsh-lab serve` |
| `dyn Repository<CorpusSet>` | `MemoryRepository` | written by `rsh-lab serve` under a job it holds (`lab/corpus/<set>`) |
| `dyn Repository<Miss>` | `MemoryRepository` | `counted::CountedMisses`: the records `rsh-workers` writes from farm events that carry `rshoney.response.miss`, with their counters (`miss_tally`) |
| `dyn Repository<GateOverride>` | `MemoryRepository` | the API's own store (Postgres) |

## Assumptions

- Record shapes mirror `rsh-profile` (`Bundle`, `SignatureStatus`, `GateStatus`) and `rsh-lab`
  (`score@1` layers, `diff@1` findings) from their READMEs; nothing is captured from a real lab.
- The lab routes are tested by posting to them and with the real `rsh-lab` worker
  (`tests/it/lab_worker.rs`); with Docker, a miss and a session replayed against nginx 1.30.9.
  The score and drift run against httpd 2.4.72 is opt-in (`RSH_LAB_E2E_MEASURE=1`, minutes
  long).
- The waits (5 and 30 min), the 7-day expiry and the hourly revoked-use record are choices,
  not measured needs.
- A version unknown to the registry is overridable (gate and signature unknown), not final.
- Vuln-pack changes do not change the exposure class, so they need no two-person request.

## Gaps

- A drift check needs the request to name the reference: the control plane does not know
  which one a bundle was made from.
- Probe set versions cannot be removed.
- Nothing creates `Miss` records from the farm's miss events yet (`rsh-workers`), and the farm
  keeps request bodies only (`request_sha256`): a replay of such a request is refused by the
  lab, which needs the request line.
- No `getMiss`; expired overrides are never purged; pack coherence (packs vs. product build)
  is left to the `rsh-profile` runtime.
