# Profile studio (`src/modules/profiles`)

The deception engineer's view of profiles (docs/05-admin-backend.md §2.11, W4, W5; fidelity
vocabulary from docs/03-fidelity-engine.md).

## Pages

| Route                                                       | What                                                                                                                                                                                                                                                                                          |
| ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/profiles`                                                 | Registry (`?q=`, sort `p.sort`): versions, channels, gate, signature, decoys, open misses.                                                                                                                                                                                                    |
| `/profiles?view=misses`                                     | Miss queue (`mq`, `ms` state, `miss` open in a side panel): replay in lab (202 record), proposed route, close with a resolution (If-Match), CSV/JSONL export through the API.                                                                                                                 |
| `/profiles?view=corpora`                                    | Probe corpora (read only, `cq`).                                                                                                                                                                                                                                                              |
| `/profiles/:name`                                           | Tabs (`tab`): **Scorecard** (per version and per layer, `version`), **Differences** (reference bytes beside decoy bytes with `ByteDiffViewer`, plus the escaped text; `version`, `failed`, `probe`), **Release pipeline** (development → canary → fleet), **Vuln packs** (per decoy binding). |
| `/profiles/:name?tab=release&version=…&to=…&override=apv_…` | The second person's view of a pending gate override.                                                                                                                                                                                                                                          |

Links (`src/app/paths.ts`): `paths.profileStudio`, `profileMisses`, `profile`, `profileOverride`.

## Operations

Profiles module: `listProfiles`, `getFidelityScorecard`, `getProfileDiff`, `listCorpora`,
`listMisses` (also read one miss by `id:` — there is no `getMiss`), `replayMiss`, `closeMiss`,
`setDecoyVulnPacks`, `promoteProfileVersion`. Fleet module (reads only): `getProfileVersion` (the
tag a promotion sends) and `listDecoys` (decoys bound to the profile, with their tags). Core:
`getListFields`.

## Release pipeline and the gate

The gate result (gate status and reasons, signature, digest) is shown before anything is filed.
A rejected signature or a digest mismatch is final: the dialog explains it and offers no
control. A gate that has not passed (or an unverified/absent signature, or a bundle the registry
does not know) can only go through the API's two-person gate override: the first person files a
reason (202, a `GateOverride` with a share link), a second person opens the link and executes it
(`override.request`). The API's refusals (`self_approval_forbidden`, `approval_stale`,
`approval_expired`, `approval_already_executed`, 412) are explained in words. No approval of the
admin approvals module applies (the contract's `ApprovalKind` has no profile kind).

## Mock

`mock.ts` answers all nine profiles operations from `fixtures.ts` (per-transport state, derived
from the shared world and the seed; `UNVERIFIED — not captured from a reference system`).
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
