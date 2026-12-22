# Module `fleet` (docs/05 §2.9)

Decoys, sensors, farm nodes, the twin pool, personas, profile versions, the signed desired state
nodes pull, internet exposure through two-person approval, kill switches; plus rotation, health
and campaign templates. Status: `complete`. This README covers the operations added to the
module (the rest is described in the crate README).

## Added operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `rotateDecoy` | `POST /api/v1/decoys/{id}/rotate` | `decoys.deploy_internal` | `If-Match`. Body `{addresses, persona, sensor_group?, exposure?, reason}` (new). From active, burned, paused or rotating; result `rotating` (paused stays paused); `setDecoyLifecycle active` ends it. Returns `DecoyRotation` (decoy, previous placement, publication). |
| `getFleetHealth` | `GET /api/v1/fleet/health` | `data.read` | Burn status per decoy (`burned`, `suspected`, `quiet`, `ok`, `not_exposed`), node status per sensor and farm node (`down`, `stale`, `lagging`, `unknown`, `ok`), worst first, at most 1000 each, totals. |
| `listCampaignTemplates` | `GET /api/v1/fleet/templates` | `data.read` | Now a `ListSpec` page (was a bare array) over `template_fields`, default sort `name`. |
| `applyCampaignTemplate` | `POST /api/v1/fleet/templates/{id}/apply` | `decoys.deploy_internal` | Body `ApplyTemplate` (new). 201 `AppliedCampaign` (was `Vec<String>`): campaign id, decoys, approvals to file, publication. |
| `createCampaignTemplate` `getCampaignTemplate` `replaceCampaignTemplate` `deleteCampaignTemplate` | `/api/v1/fleet/templates[/{id}]` | write `decoys.deploy_internal`, read `data.read` | Checked before stored (profile version registered, products and addresses within bounds). ETag and `If-Match`; audited `fleet.template.*`. Writing needs no approval: applying an internet-facing template still files one `decoy.exposure` request per decoy. |
| `keepPausedOnRelease` | `POST /api/v1/kill-switches/{id}/keep-paused` | `killswitch.trigger` or `decoys.expose` | Body `{all}` or `{decoys}`; only ever keeps more stopped. |
| `getInternalRanges` | `GET /api/v1/fleet/internal-ranges` | `data.read` | The organisation's own public ranges that count as internal, who asked and who approved. |

Changed: `setDecoyLifecycle` also accepts `rotating` → `active` and applies the world gate on
activation; `replaceDecoy` applies it when a deployed decoy changes persona;
`publishDesiredState` applies it to every deployed decoy. `setDecoyLifecycle` and
`replaceDecoy` publish when the decoy is, or was, in the desired state, and answer
`DecoyWritten` (the decoy's view plus `publication` or `publication_error`). `replaceSensor`
publishes the kill list and the desired state and answers `SensorWritten`; `deleteSensor`
publishes too.

## What farm nodes get (`delivery.rs`; node side in `rsh-farm`)

| Operation | Route | Who | Notes |
|---|---|---|---|
| `pullNodeCatalogue` | `GET /api/v1/nodes/catalogue` | farm node token | The node's signed catalogue of the last publication (`rshoney.node-catalogue.v1`); `404` when none. |
| `pullNodeObject` | `GET /api/v1/nodes/objects/{sha256}` | farm node token | One object the node's published catalogue names, or a file of one of its releases, as published: a persona replaced since is served as it was, until another publication. `no-store`. |
| `reportNodeContent` | `POST /api/v1/nodes/report` | farm node token | Which release each decoy runs, what could not be taken, which decoys are not built. `204`. A report that differs from the node's last one is audited (`nodes.content.report`). Shown as `content` in `getFleetHealth`, with its age; see below. |
| `uploadProfileBundle` | `PUT /api/v1/profile-versions/{id}/bundle` | `deception.manage` | Body `{files: {path: base64}}`. The manifest must be the registered `bundle_sha256`; the bundle is loaded as a node loads it, and must be the version it is uploaded to. Limits: 32 MiB body, 24 MiB of files, 16 MiB a file, 2000 files. Files go to the profiles bucket. |

- A publication signs, for each registered farm node, its desired state (`farm:<node>`) and
  its catalogue (same key, same generation): the decoys that no `rsh.farm-node` label gives to
  another node, their personas, and the releases they bind that have been uploaded. A version
  not uploaded is not in it: nodes read their own files for it. A node registered after a
  publication gets its documents, derived from it, at its first pull. The complete `farm`
  document is no longer served to nodes.
- Replacing a persona that a deployed decoy uses publishes; use is checked again after the
  write. `replacePersona` answers `publication`, and `publication_error` when the nodes do not
  have the change. The publication record keeps the persona documents and release file lists
  its catalogues name (honey passwords included), so what a node was told of stays fetchable.
- A publication that fails, or cannot build a node's catalogue (`stale_catalogues`), is
  flagged (`pending_publication`). A node's next desired-state pull publishes it, at most once
  in 30 s, for whoever made the change. A world generated again is flagged too.
- A persona holds honey passwords. They leave the control plane to farm nodes only, in this
  object, and no answer without `deception.manage`, event or log line carries them.
- A farm node's credentials are revoked when it is deleted or retired (audited
  `node_credential.revoke`): its token gets `401` on every node route, also when a node of the
  same name is registered again. A token whose node is not registered, or is retired, gets
  `403`. A node still running then keeps what it holds, gets no later kill switch, and stops
  everything once its last list is `dark_after_ms` old (a day): set it `down` and let it stop
  before removing it.
- `getFleetHealth` compares a node's report with what that node was published. It is
  `lagging`, with the reason, when it lacks content, did not build a decoy, runs another
  bundle than the published (or registered) one, names a decoy it was not given, or its
  report is 20 minutes old (nodes send an unchanged one every 10).
- A catalogue names releases of `canary` and `fleet` versions: an upload alone reaches no
  node. A `development` version goes only to a farm node whose label
  `rsh.development-releases` gives the reason (1 to 500 characters, audited with the node,
  shown in its health row); a `withdrawn` one to none. The upload says in `publication_error`
  when no node gets it. A change of channel or of that label goes out at a node's next pull.
- A publication never reads the object store, and a catalogue that cannot be built never
  keeps the desired state back: the node's previous catalogue stays (logged). A pause or a
  withdrawal does not wait on content.
- `worlds` lists the generated world of every `world:<id>/…` content root of a delivered
  persona: the frozen bytes the world engine kept, at most 64 MiB, whose size the world engine
  records. A world whose generated content has an error-level finding is not listed. A
  deployment without the world engine lists none.

## Kill switches (FR-51, FR-53; node side in `rsh-farm`)

- **One person engages, two release.** `engageKillSwitch` records the switch with the states it
  is about to change (`previous`), publishes the kill list, changes the records, then
  publishes the desired state. An unknown session, decoy, sensor or group is `404`; a switch
  on something with nothing deployed says so in `notice`. `endSession` engages a session
  switch.
- **Two signed paths.** The kill list (`rshoney.kill-switches.v1`, `rsh_core::fleet::kill`)
  holds the engaged switches and the retired sensors that have not stopped, so it is published
  whatever state the fleet is in. The desired state also carries the effect (paused decoys, `sensors[].killed`, `twins_disabled`).
  A failure of either is in the answer and on the switch (`publication_error`,
  `desired_state_error`) until a later publication carries it. Signing is given up after 10 s.
- **Signing interval, a requirement of the nodes.** Sensors and farm nodes count a list as a
  sign of life only if it is signed anew, release switches only by one signed within 300 s,
  and stop everything after 24 h without one. So the first pull that finds the kill list
  older than **30 s** signs it again, changed or not (next generation), and the desired state
  after **60 s** (same generation). Signing times never go back: a publication is dated later
  than the last one, also after a restart or a failover to an instance whose clock is behind
  (which logs a warning: keep API hosts on NTP). A stored time more than an hour ahead is
  not followed.
- **An invalid object never blocks the rest.** A publication leaves out what does not validate
  (a twin policy or pool costs only the twins) and reports it in `left_out`; of two objects
  that claim one address, the one the nodes already have stays.
- **What each node applied** (`nodes` on `engage`, `get`, `list`): farm nodes and sensors,
  `applied`, `pending`, `silent` (not heard for 90 s) or `ahead`. It rests on the node's own
  request headers; a status word this control plane does not know is kept as `unknown`.
- **Holds** (`holds.rs`). While a switch is engaged a covered sensor keeps its key, addresses
  and group, stays down and cannot be deleted; no other record takes a held key or address; a
  covered decoy keeps its addresses and group (`409`).
- **Scopes.** `session` is only in the kill list, for 24 h. `decoy` pauses the decoy.
  `sensor` sets the sensor `down`; `sensor_group` pauses the group's decoys. Both mark the
  sensors `killed` in the desired state (nodes withdraw their tunnel keys, which being
  `down` does not do), and no decoy on their addresses can be activated. `twin_farm` sets
  `twins_disabled` and leaves farm nodes serving. `global` pauses every decoy, sets every
  farm node `down` and marks every sensor `killed`.
- **Release** restores what the switch changed, where the object is still as the switch left
  it. What another engaged switch covers stays stopped, and that switch takes over restoring
  it. The request's summary lists what comes back; `keep_paused` (in the request, or
  `keepPausedOnRelease` by the requester or approver) leaves decoys paused. What could not be
  restored is in `not_changed`; the publication goes out all the same.
- **Retired and deleted sensors** (`retire.rs`) are named in the kill list and served a state
  with the sensor down and no decoys. Their credential is revoked once they have fetched that
  state and report a list naming them as applied.
- **After a restore from a backup** nodes are `ahead`; a two-person `killswitch.release` on
  object `generation` publishes past what they have (the runbook).

## Safety rules (tests in `tests/it/mod_fleet.rs`, `fleet_kill.rs`, `mod_profiles.rs`, `mod_world.rs`)

- **Signed path only.** `exposure::commit` (rotation, vuln packs) and template activation check
  the world rules and the desired-state validation (`DesiredState::validate`) with the change
  applied before anything is written, audit, write, then publish through `state::publish`
  (sign per audience). A change that touches no deployed decoy is recorded without publication.
  A publication failure after the write is reported in `publication_error`.
- **Exposure follows the address.** A decoy counts as internet-facing when its class says so
  or any address of it is not private, unique-local, loopback, link-local or documentation and
  not in the internal ranges (`ranges.rs`; `decoy.exposure` on object `internal_ranges`,
  change `{ranges}`). Making a decoy internet-facing is `approval_required` (`decoy.exposure`
  two-person request), and so is widening one that stays internet-facing: a new address,
  profile, surface or vulnerability pack, or another sensor group. This holds for
  `replaceDecoy`, `rotateDecoy` (addresses may be replaced, not added) and
  `setDecoyVulnPacks`. The request's `change` takes any of `exposure`, `addresses`,
  `profiles` and `sensor_group`. Narrowing is one person's. An internet-facing template
  yields drafts with a `lab` exposure and lists one `decoy.exposure` request per decoy;
  `activate` is refused.
- **Activation** of an internet-facing decoy needs two recorded exposure approvers, and is
  refused while a kill switch covers the decoy (`conflict`) and while its
  persona's world has an error-level finding (`policy_violation`).

## Ports added (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn FleetTelemetry` (snapshot per decoy and node) | `MemoryTelemetry` (empty) | metrics pipeline + burn monitor (`rsh-workers`), node reports from `rsh-sensor`/`rsh-farm` |
| `HealthPolicy` (thresholds) | 24 h silent, 950 ‰ scanners over ≥ 20 sessions, node stale after 10 min | deployment configuration |
| `dyn Repository<CampaignTemplate>` | `MemoryRepository` (empty) | the state store |
| `dyn Repository<KillSwitch>`, `Repository<Published>`, `Repository<NodeKillReport>`, `Repository<InternalRanges>`, `FleetLocks` | in memory / state store | the state store |

## Assumptions

- Rotation needs a new persona (docs/02: "moving to a new address and persona").
- Campaign decoys use the template's version only on `canary` or `fleet` when activated; drafts
  accept `development`. Each decoy needs its own persona, unused by other decoys.
- Burn heuristics (public honeypot tags, scanner-only share, silence) are thresholds, not
  measured against real traffic.

## Gaps

- Template application writes decoys one by one after full validation: a store failure midway
  leaves a partial campaign (labelled, so it can be found and retired).
- Kill-switch coverage cannot normally be hit on rotation (engaging a switch pauses the decoy,
  and a paused decoy stays paused).
- Switches engaged before `previous` existed restore nothing on release.
- Sensors report the kill list they apply, not the desired state they hold; a retired
  sensor's credential is revoked on "stop state fetched and kill list applied".
- Heartbeat `problems` of nodes are not shown: the hub does not forward them.
- Advancing the generation and changing the internal ranges reuse the approval kinds
  `killswitch.release` and `decoy.exposure` with a special object id.
- The lock that orders a switch against a lifecycle change is per process. With several API
  replicas a change racing a switch could leave the record `active`; the kill list still stops
  the decoy on the nodes.
