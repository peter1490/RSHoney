# Fleet module

Deploy, rotate, retire and stop decoys from the console (docs/05 §2.9 and §4, workflows W4 and
W5, rule R2), on the `fleet` API module (63 operations).

## Pages

| Path (`fleetPaths`)             | Page                                        | Operations                                                                                                                                                                                     |
| ------------------------------- | ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/fleet`                        | `DecoysPage`                                | `listDecoys`, `getFleetHealth` (burn column and burn filter), `getListFields`                                                                                                                  |
| `/fleet/decoys/new`             | `DecoyCreatePage` (W4)                      | `listProfileVersions`, `listPersonas`, `checkPersona`, `listSensors`, `listDecoys`, `createDecoy`, `createApproval`, `getFidelityScorecard` (profiles)                                         |
| `/fleet/decoys/:id`             | `DecoyPage`                                 | `getDecoy`, `getPersona`, `getProfileVersion`, `getFleetHealth`, `listKillSwitches`, `listApprovals`, `setDecoyLifecycle`, `rotateDecoy` (W5), `replaceDecoy`, `deleteDecoy`, `createApproval` |
| `/fleet/health`                 | `HealthPage`                                | `getFleetHealth` (tiles, per-zone table, `BarList`, decoy and node tables)                                                                                                                     |
| `/fleet/desired-state`          | `DesiredStatePage`                          | `getPublishedDesiredState`, `previewDesiredState`, `publishDesiredState`, the four node/decoy lists with `from`                                                                                |
| `/fleet/kill-switches[/:id]`    | `KillSwitchesPage`, `KillSwitchPage`        | `listKillSwitches`, `getKillSwitch`, `engageKillSwitch`, `keepPausedOnRelease`, `createApproval` (`killswitch.release`)                                                                        |
| `/fleet/sensors[/:id]`          | `SensorsPage`, `SensorPage`                 | `listSensors`, `getSensor`, `createSensor`, `replaceSensor`, `deleteSensor`, `issueSensorCredential`, `listNodeCredentials`, `revokeNodeCredential`, `rotateNodeCredential`                    |
| `/fleet/farm-nodes[/:id]`       | `FarmNodesPage`, `FarmNodePage`             | `listFarmNodes`, `getFarmNode`, `createFarmNode`, `replaceFarmNode`, `deleteFarmNode`, `issueFarmNodeCredential`, credentials                                                                  |
| `/fleet/twin-pools[/:id]`       | `TwinPoolsPage`, `TwinPoolPage`             | `listTwinPools`, `getTwinPool`, `createTwinPool`, `replaceTwinPool`, `deleteTwinPool`                                                                                                          |
| `/fleet/credentials`            | `CredentialsPage`                           | `listNodeCredentials`, `revokeNodeCredential`, `rotateNodeCredential`                                                                                                                          |
| `/fleet/personas[/:id]`         | `PersonasPage`, `PersonaPage`               | `listPersonas`, `getPersona`, `createPersona`, `replacePersona`, `deletePersona`, `checkPersona`                                                                                               |
| `/fleet/profile-versions[/:id]` | `ProfileVersionsPage`, `ProfileVersionPage` | `listProfileVersions`, `getProfileVersion`, `registerProfileVersion`, `replaceProfileVersion`, `deleteProfileVersion`                                                                          |
| `/fleet/templates[/:id]`        | `TemplatesPage`, `TemplatePage`             | `listCampaignTemplates`, `getCampaignTemplate`, `createCampaignTemplate`, `replaceCampaignTemplate`, `deleteCampaignTemplate`, `applyCampaignTemplate`, `createApproval`                       |
| `/fleet/internal-ranges`        | `InternalRangesPage`                        | `getInternalRanges`                                                                                                                                                                            |
| `/fleet/honeypot-tags`          | `HoneypotTagsPage`                          | `listHoneypotTags`, `recordHoneypotTag`, `importHoneypotTags`, `clearHoneypotTag`, `getListFields`, `listDecoys` (the decoy picker)                                                            |

Not called by a page:

- `pullDesiredState`, `pullKillSwitches`, `pullNodeCatalogue`, `pullNodeObject`,
  `reportNodeContent`: node-only (access kind `node`). The mock builds the signed documents
  (`nodeDocuments`) but does not register them: a person is refused 403 before any handler, and
  the shared mock test expects every registered read to answer a person.
- `uploadProfileBundle` is on the profile version page ("Release bundle").

## Honeypot tags

A finding that a decoy is publicly called a honeypot, recorded by hand or imported by address.
While it counts, the decoy is burned in the fleet health and rotation is advised (the decoy page
links to its findings). A reference is shown as text and never followed. The import takes the
API's JSON items (at most 1,000 findings, 1 MB of text); the server validates the values.

## What a node holds, and nodes that are leaving

- Fleet health and the farm node page show what a node last reported: whether it applied and
  kept its desired state, catalogue problems, content and build failures, releases by profile
  channel, and how old the report is. Unknown codes are shown as they are. A node that refused
  its document, or could not store what it applied, is a problem, not fine
  (`nodeReport.ts`, `NodeContent.tsx`).
- A deleted or retired node whose machine may still run stays in fleet health and in the kill
  switches' node lists as "Leaving", with what is awaited. Revoking its credential does not stop
  it: it stops everything a day after its last kill list. The server also drops the row of a node
  it can no longer tell anything and has not heard for a day, so a row that went is not a machine
  that stopped. A removal that was not recorded carries one advice, the server's. When health
  cannot be read, a deleted node's page says it is not known whether it still runs.
- A farm node that refuses the kill list, holds none, holds a stale one or could not store it has
  a banner on its page: a content report says nothing of the kill list. A report's age is counted
  from when it was made, so it goes on counting on an open page.
- "Nodes leaving" is counted from the listed rows: above 1,000 the page says there may be more.
- A change that is stored but not published says so: `publication_error`, kept (stale)
  catalogues, and "published with a problem" are told apart. A deleted sensor the nodes were not
  told about says that it is deleted and not published.
- Uploading a bundle checks size and the manifest digest before sending; signatures are checked
  by the nodes, not by the upload, and an unsigned release is refused by farm nodes unless they
  are configured otherwise. Before the upload, the card says what it will do: it is published at
  once when a deployed decoy uses the version, and stored only otherwise.

## Kill switches

The page is read under stress, so it never says more than the nodes said
(`src/domain/killStanding.ts`, `src/investigation/KillSwitchStanding`).

- A switch is in force on the nodes only when every listed node reports `applied` with a list it
  calls applied, and no publication failed. `engaged` on the record says nothing about the nodes.
- A verdict holds only while the reading is current. Switches are read again every 30 s, or
  every 5 s while not confirmed. After three intervals (at least 20 s) without a new reading,
  the page says that what the nodes apply now is not known. A page opened again on such a
  reading says "Reading again…" while the first read is under way.
- A session switch is shown as over after 24 hours: the server no longer sends it to any node,
  and never releases it. Session switches are listed apart from the others, so that they cannot
  push them out of the list, the banners or the release preview. A cut list says so.
- Nodes are listed worst first: `ahead`, `silent`, unknown words (shown as they are), `pending`,
  `applied`. The counts of those not confirmed are in the headline.
- `publication_error`, `not_changed`, `desired_state_error`, `notification_failure` and `notice`
  are shown in the server's words, with what follows from each. A released switch has its own
  text: objects not restored stay stopped.
- Release shows what comes back, what stays stopped and why, and what cannot be told. One person
  can leave decoys paused (`keep-paused`); the release itself needs a second person.
- A switch can be engaged for a session, decoy, sensor, sensor group, twin farm or globally.
- A network error, a time-out, an unreadable success, a server error or a 409 from `engage` can
  come after the switch was recorded: the dialog says that the outcome is unknown.
- Engage sends once, however often Enter is pressed. While it waits, the dialog says that the
  request was sent and may still take effect, and its button reads "Close": nothing cancels it.
  After 35 s it says that no answer came and asks to check the list first.
- Decoy and sensor pages say "covered by an engaged switch", with the switch's verdict, or that
  this is not known when the switches cannot be read.

## Publications, exposure, templates

- A decoy, sensor or template write shows how its publication went: `publication_error`, and the
  objects the publication left out (`left_out`) with the reason. A retired sensor says so.
- Exposure follows the address: a public address outside the internal ranges makes a decoy
  Internet-facing whatever its class says. `addresses.ts` repeats the server's rule to say it
  before the request is sent.
- Campaign templates are created, edited (`If-Match`) and deleted.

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

- Node reports and leaving nodes are not verified against a real farm node: states follow
  `crates/rsh-api/src/modules/fleet`.
- The history table does not say what the nodes apply: the switch page and the cards do.
- "Changed since the publication" compares `updated_at` with the publication time, so it does
  not show deletions.
- The release preview is computed from the fleet the console read. The request the API files
  states it again from what the server holds, and that answer wins.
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
