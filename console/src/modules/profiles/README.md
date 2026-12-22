# Profile studio (`src/modules/profiles`)

The deception engineer's view of profiles (docs/05-admin-backend.md §2.11, W4, W5; fidelity
vocabulary from docs/03-fidelity-engine.md).

## Pages

| Route                                                       | What                                                                                                                                                                                                                                                                                          |
| ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/profiles`                                                 | Registry (`?q=`, sort `p.sort`): versions, channels, gate, signature, decoys, open misses.                                                                                                                                                                                                    |
| `/profiles?view=misses`                                     | Miss queue (`mq`, `ms` state, `miss` open in a side panel): replay in lab (202 record), proposed route, close with a resolution (If-Match), CSV/JSONL export through the API.                                                                                                                 |
| `/profiles?view=corpora`                                    | Probe corpora (`cq`). Delete one version of a set, or every version (`deception.manage`); refused while a queued or running measurement uses it.                                                                                                                                              |
| `/profiles?view=jobs`                                       | The lab's queue (`jq`, `job` open in a side panel): waiting, held (who, until when), done, failed (why), tries, what it was measured against, probe sets not stored, cancel.                                                                                                                  |
| `/profiles?view=workers`                                    | Lab worker keys (`admin.manage`): create (the token is shown once), last call, revoke.                                                                                                                                                                                                        |
| `/profiles/:name`                                           | Tabs (`tab`): **Scorecard** (per version and per layer, `version`), **Differences** (reference bytes beside decoy bytes with `ByteDiffViewer`, plus the escaped text; `version`, `failed`, `probe`), **Release pipeline** (development → canary → fleet), **Vuln packs** (per decoy binding). |
| `/profiles/:name?tab=release&version=…&to=…&override=apv_…` | The second person's view of a pending gate override.                                                                                                                                                                                                                                          |

Links (`src/app/paths.ts`): `paths.profileStudio`, `profileMisses`, `profile`, `profileOverride`,
`labJobs(job?)`.

## Operations

Profiles module: `listProfiles`, `getFidelityScorecard`, `getProfileDiff`, `listCorpora`,
`listMisses` (also read one miss by `id:` — there is no `getMiss`), `replayMiss`, `closeMiss`,
`setDecoyVulnPacks`, `promoteProfileVersion`, `listLabJobs`, `cancelLabJob`,
`createProfileLabJob`, `listLabWorkers`, `createLabWorker`, `revokeLabWorker`,
`deleteCorpusSet`. The seven worker routes (`claimLabJob`, `reportLabJob`, `publishLabCorpora`…)
are `rsh-lab serve`'s: no page calls them. Fleet module (reads only): `getProfileVersion` (the
tag a promotion sends) and `listDecoys` (decoys bound to the profile, with their tags). Core:
`getListFields`.

## Release pipeline and the gate

The gate result (gate status and reasons, signature, digest) is shown before anything is filed.
A rejected signature or a digest mismatch is final: the dialog explains it and offers no
control. A bundle the registry does not know has no signature status: both are unknown, never
"not signed". A gate that has not passed (or an unverified/absent signature, or a bundle the registry
does not know) can only go through the API's two-person gate override: the first person files a
reason (202, a `GateOverride` with a share link), a second person opens the link and executes it
(`override.request`). The API's refusals (`self_approval_forbidden`, `approval_stale`,
`approval_expired`, `approval_already_executed`, 412) are explained in words. No approval of the
admin approvals module applies (the contract's `ApprovalKind` has no profile kind).

## What the lab pages say

- A job nobody has taken is **waiting**, never running; a lease that has lapsed reads as waiting.
  When no worker with a valid key has called, the page says so.
- Asking for a replay, a score or a drift check queues a job (202): the page says nothing is
  measured yet. Without a usable worker key the server answers `not_configured`; the console
  shows its words and offers the action again after a key is created here.
- The lab measures bytes only, so a lab score fails or is incomplete. It moves no channel: the
  promotion gate is the registry's.
- A finished job reads **Reported**, not done: the server ends it when a worker reports, and a
  replay of which nothing could be sent ends there too, marked failed on the miss or session.
- A comparison is green only when probes were compared, none was left out and all matched.
- A drift check says how many compared probes differ, what the lab left out of its report, and
  links its alert.
- A worker key whose creation was cut off may exist: the table is read again, and the page says
  to revoke a key whose token was never shown.
- A version card shows the latest gate override: waiting, expired, failed or used (who asked,
  why, who approved, what it bypassed). The second person reads the reason before approving.
- The session's Lab tab (sessions module) names the worker and what a replay was measured
  against; a transaction with no comparison says so.

## Mock

`mock.ts` answers the sixteen operations above from `fixtures.ts` (per-transport state, derived
from the shared world and the seed; `UNVERIFIED — not captured from a reference system`). The
worker routes are not mocked, so a mock job never moves by itself.
Version labels (`+r0`, `+r2`, `+lab1`, `+r3`), byte excerpts (`X-Mock-Data: illustrative`),
gate reasons and corpora are illustrative; no product banner is used. Entity tags use the fleet
mock's formula (`etagFor('profile_version:<ref>')`, `etagFor('decoy:<id>')`). `testing.ts`
replaces the fleet mock in this module's tests with a stub that serves `getProfileVersion`,
`listDecoys` and `getDecoy` from the same state, so tags and packs agree.

## Gaps

- No operation lists a bundle's vuln packs: the dialog offers the packs other decoys enable
  for the same version, and any other identifier can be typed (the API checks it).
- No operation lists pending gate overrides: the request is shared by link; a second request
  for the same promotion answers 409 with the pending id, which the dialog links to.
- `listProfiles`/`getFidelityScorecard` carry no tag; the promotion reads `getProfileVersion`
  (fleet) just before filing. With the application's fleet mock, versions the fleet mock does
  not register (most `+lab1`/`+r2` labels) answer 404 there.
- Miss queue rows link sessions and decoys; the raw request bytes stay in the session pages.
- Lab jobs and keys are not verified against a real `rsh-lab serve`: states and refusals follow
  `crates/rsh-api/src/modules/profiles/lab`.
- A worker that stopped calling is shown by its last call only; no age makes it "gone".
- A lab replay of a session cannot be cancelled from the session page; cancel it on Lab jobs.
