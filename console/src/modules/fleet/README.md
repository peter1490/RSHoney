# Fleet module

Deploy, rotate, retire and stop decoys from the console (docs/05 §2.9 and §4, workflows W4 and
W5, rule R2), on the `fleet` API module (49 operations).

## Pages

| Path (`fleetPaths`)             | Page                                        | Operations                                                                                                                                                                                     |
| ------------------------------- | ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/fleet`                        | `DecoysPage`                                | `listDecoys`, `getFleetHealth` (burn column and burn filter), `getListFields`                                                                                                                  |
| `/fleet/decoys/new`             | `DecoyCreatePage` (W4)                      | `listProfileVersions`, `listPersonas`, `checkPersona`, `listSensors`, `listDecoys`, `createDecoy`, `createApproval`, `getFidelityScorecard` (profiles)                                         |
| `/fleet/decoys/:id`             | `DecoyPage`                                 | `getDecoy`, `getPersona`, `getProfileVersion`, `getFleetHealth`, `listKillSwitches`, `listApprovals`, `setDecoyLifecycle`, `rotateDecoy` (W5), `replaceDecoy`, `deleteDecoy`, `createApproval` |
| `/fleet/health`                 | `HealthPage`                                | `getFleetHealth` (tiles, per-zone table, `BarList`, decoy and node tables)                                                                                                                     |
| `/fleet/desired-state`          | `DesiredStatePage`                          | `getPublishedDesiredState`, `previewDesiredState`, `publishDesiredState`, the four node/decoy lists with `from`                                                                                |
| `/fleet/kill-switches[/:id]`    | `KillSwitchesPage`, `KillSwitchPage`        | `listKillSwitches`, `getKillSwitch`, `engageKillSwitch`, `createApproval` (`killswitch.release`)                                                                                               |
| `/fleet/sensors[/:id]`          | `SensorsPage`, `SensorPage`                 | `listSensors`, `getSensor`, `createSensor`, `replaceSensor`, `deleteSensor`, `issueSensorCredential`, `listNodeCredentials`, `revokeNodeCredential`, `rotateNodeCredential`                    |
| `/fleet/farm-nodes[/:id]`       | `FarmNodesPage`, `FarmNodePage`             | `listFarmNodes`, `getFarmNode`, `createFarmNode`, `replaceFarmNode`, `deleteFarmNode`, `issueFarmNodeCredential`, credentials                                                                  |
| `/fleet/twin-pools[/:id]`       | `TwinPoolsPage`, `TwinPoolPage`             | `listTwinPools`, `getTwinPool`, `createTwinPool`, `replaceTwinPool`, `deleteTwinPool`                                                                                                          |
| `/fleet/credentials`            | `CredentialsPage`                           | `listNodeCredentials`, `revokeNodeCredential`, `rotateNodeCredential`                                                                                                                          |
| `/fleet/personas[/:id]`         | `PersonasPage`, `PersonaPage`               | `listPersonas`, `getPersona`, `createPersona`, `replacePersona`, `deletePersona`, `checkPersona`                                                                                               |
| `/fleet/profile-versions[/:id]` | `ProfileVersionsPage`, `ProfileVersionPage` | `listProfileVersions`, `getProfileVersion`, `registerProfileVersion`, `replaceProfileVersion`, `deleteProfileVersion`                                                                          |
| `/fleet/templates[/:id]`        | `TemplatesPage`, `TemplatePage`             | `listCampaignTemplates`, `applyCampaignTemplate`, `createApproval`                                                                                                                             |

Not called by a page:

- `pullDesiredState`, `pullKillSwitches`: node-only (access kind `node`). The mock builds the
  signed documents (`nodeDocuments`) but does not register them: a person is refused 403 before
  any handler, and the shared mock test expects every registered read to answer a person.

## How it behaves

- List state (query, filters, sort) lives in the URL; links keep the global time range.
  Enumeration values read from the URL are checked before they become part of a query.
- Every change of a revisioned object sends `If-Match` with the tag read; a 412 says so and
  offers a reload instead of overwriting.
- Two-person changes: an internet exposure (on the decoy page, in the edit dialog, in the wizard
  and from a template), an egress or twin policy change, and a kill-switch release are filed with
  `createApproval` and shown as pending (`ApprovalStatus` from `@/components/approval`, linking to
  `paths.approval(id)`). The
  wizard creates an internet-facing decoy as a lab draft, then files the request. Filing needs
  the kind's permission (`APPROVAL_KIND_PERMISSION` of `@/components/approval`, repeated from the
  `ApprovalKind` description): `decoys.expose` for exposure and release, `policy.change` (admin only) for
  egress and twin policy; without it the request is disabled with the reason.
- Controls the role cannot use are disabled with the reason in their title; impossible lifecycle
  transitions are disabled with the state-machine reason (`vocab.ts`). The API decides; the
  console only explains.
- Node credentials go through `useSecretMutation`: the token is shown once, kept in the
  component, never in the query or mutation cache, the URL or storage.
- Credential rotation (`rotateNodeCredential`, in every credential list): the dialog states how
  long the old credential keeps working (overlap, default 60 minutes, 0 to 7 days, never past its
  own expiry), then shows the new token once. "Rotate" is disabled with the reason for a revoked,
  expired or already rotated credential and for a role without the permission. The list shows
  `replaced_by`, and `replaces` read from the replaced row, with an "Overlap until" state.
- Attacker-influenced strings (decoy names, labels, persona facts, kill-switch reasons) render as
  text only.

## Files

`data.ts` (hooks), `mock.ts` + `mockStore.ts` (mock, rules from `crates/rsh-api/src/modules/fleet`),
`catalog.ts` (field catalogs), `vocab.ts` (labels, state machine), `placement.ts` (free
addresses, unused personas), `ui.tsx`, `FleetList.tsx`, `FidelityGate.tsx`, `NodeCredentials.tsx`,
pages, tests (`*.test.ts[x]`). Links come from `src/app/paths.ts`.

## Illustrative data

The mock (`mockStore.ts`, marked UNVERIFIED) derives decoys, sensors and sessions from the shared
world. Hosting providers, persona OS names, honey passwords and template contents are
illustrative labels, not captured from a reference system. Sensor addresses use documentation
ranges only. The seed forces one burned and one paused decoy (with an engaged kill switch), a
lab draft, a hostile draft and a retired decoy so that every state is shown.

## Gaps

- No published desired-state content: "changed since the publication" lists objects whose
  `updated_at` is later than the publication (deletions are not shown).
- No template dry run: the template preview is computed in the console.
- Burn status is not a list field: the burn filter turns the health report into an `id` query,
  cut at 100 decoys.
- Decoy and sensor bodies need a client-generated identifier (`newTypedId`).
- `setDecoyVulnPacks` (profiles module) is not used; packs are edited through `replaceDecoy`.
- The permission each approval kind needs is prose in the contract, not data; the console
  repeats it for the four fleet kinds.
- `Stepper`, `KeyValues`, `ChangeError`, `ConfirmDialog` and `LoadMore` moved to
  `src/components/`, `ApprovalRequest`/`ApprovalStatus` to `@/components/approval`.
  `FleetListView` stays (fleet lists read `spec`/`meta` views and their own quick filters).
