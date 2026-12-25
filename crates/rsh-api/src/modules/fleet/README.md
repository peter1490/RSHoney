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
| `listHoneypotTags` `recordHoneypotTag` `importHoneypotTags` `clearHoneypotTag` | `/api/v1/fleet/honeypot-tags[/import\|/{id}/clear]` | read `data.read`; write `cases.write` or `decoys.deploy_internal` | Findings that a decoy is publicly called a honeypot (`tags.rs`). In `getFleetHealth` a row lists them in `honeypot_tags`; while one stands an exposed decoy is `burned` and carries the rotation advice, with the first time it was seen. |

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
| `pullNodeCatalogue` | `GET /api/v1/nodes/catalogue` | farm node token | The node's signed catalogue of the last publication (`rshoney.node-catalogue.v1`); `404` when none. It names its node (`audience`). |
| `pullNodeObject` | `GET /api/v1/nodes/objects/{sha256}` | farm node token | One object the node's published catalogue names, or a file of one of its releases, as published: a persona replaced since is served as it was, until another publication. `no-store`. |
| `reportNodeContent` | `POST /api/v1/nodes/report` | farm node token | Which release each decoy runs, what could not be taken, which decoys are not built. `204`. A report that differs from the node's last one is audited (`nodes.content.report`), at most once a minute per node: the record says how many changes went unrecorded (`unrecorded_changes`), and a change held back is recorded once the minute is over, at the node's next kill-list pull or report. Refused reports are recorded once a minute per node too, with a count (`unrecorded_refusals`); each API instance counts its own. Shown as `content` in `getFleetHealth`, with its age; see below. |
| `uploadProfileBundle` | `PUT /api/v1/profile-versions/{id}/bundle` | `deception.manage` | Body `{files: {path: base64}}`. The manifest must be the registered `bundle_sha256`; the bundle is loaded as a node loads it, and must be the version it is uploaded to. Limits: 32 MiB body, 24 MiB of files, 16 MiB a file, 2000 files. Files go to the profiles bucket. |

- A publication signs, for each registered farm node, its desired state (`farm:<node>`) and
  its catalogue (same key, same generation): the decoys that no `rsh.farm-node` label gives to
  another node, their personas, and the releases they bind that have been uploaded. A version
  not uploaded is not in it: nodes read their own files for it. A node registered after a
  publication gets its documents, derived from it, at its first pull. The complete `farm`
  document is no longer served to nodes.
- Both name the node they are for (`audience`), and the desired state lists no other farm
  node. A node refuses another node's document, and a document without a name once it has
  seen one with it. **Upgrade farm nodes before the control plane**: a node built before
  `audience` existed refuses the new documents and keeps what it holds. A node whose
  `node.name` is not its name here refuses them too (`wrong_node`).
- A node's report says what it applies only when a restart would still know it, and why it
  does not take what it was given (`desired_state_problems`: `wrong_node`, `unnamed`,
  `bad_signature`, `unreadable`, `outdated`, `too_large`, `not_stored`). Fleet health shows
  each with what to do, also on a `leaving` row; a kill list it refuses or could not store
  (`refused`, `unsaved`) too. A row also says `kill_list_status` (the node's word, while
  recent) and `removal_unrecorded`, so that no reader has to match the sentences.
  **After this upgrade**, look at fleet health: a node shown
  refusing was not obeying pauses, withdrawals or stops. A node built before these codes
  says nothing when it refuses, and shows as `unknown` or behind.
- Replacing a persona that a deployed decoy uses publishes; use is checked again after the
  write. `replacePersona` answers `publication`, and `publication_error` when the nodes do not
  have the change. The publication record keeps the persona documents and release file lists
  its catalogues name (honey passwords included), so what a node was told of stays fetchable.
- A publication is flagged (`pending_publication`) before its first signature and cleared
  when it succeeds, and runs in a task of its own: a request that is cut off, a client that
  goes away or a crash leaves it flagged. A node's next desired-state pull publishes it, at
  most once in 30 s, for whoever made the change. A world generated again is flagged too.
  Persona, sensor and farm-node changes are flagged before they are written. At most 16
  publications run or wait at once: one more answers `503`, stays flagged and is published
  at a node's pull.
- When only catalogues could not be built (`stale_catalogues`), they alone are built again,
  for the same generation: after 30 s, then twice as long each time, up to an hour. One audit
  record (`fleet.catalogue.publish`) says when one is built.
- A persona holds honey passwords. They leave the control plane to farm nodes only, in this
  object, and no answer without `deception.manage`, event or log line carries them.
- `getFleetHealth` compares a node's report with what that node was published. It is
  `lagging`, with the reason, when it lacks content, did not build a decoy, runs another
  bundle than the published (or registered) one, runs a withdrawn release (**a node keeps a
  withdrawn release until it restarts or the decoy changes**), names a decoy it was not
  given, or its report is 20 minutes old (nodes send an unchanged one every 10). It also
  says when the node misses a publication of the desired state or the catalogue made two
  minutes ago or more, however many came since (the recent ones are kept with the published
  documents, one for every few seconds), and names the decoys it was given and does not
  report (not when it is stopped, its lists are full, or it serves only labelled decoys). A
  catalogue the API cannot build is said in that node's row.
- A decoy whose `rsh.farm-node` label names no registered node is served nowhere; its health
  row says so.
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

## Removing a farm node (`leaving.rs`)

Deleting or retiring a farm node does not take its token away at once: a node with no token
keeps serving and gets no kill switch.

- Before the change, a **leaving** record binds the node's credential ids (one record per
  machine), and every other credential of the node is revoked. A change that cannot do both is
  refused. Tokens are then revoked even if the change itself is refused.
- A record stops a machine only once the change is stored: the record is marked deleted
  (tried again while the store refuses), or the node's record says `retired`. A refused change,
  and a node table that is lost or restored, stop none. A deletion that could never be marked
  stops nothing either: its row says `its removal was not recorded` (revoke the credential).
- The change is flagged, then published. Any change of a farm node's `state` publishes at once.
- While leaving, the node is given a signed desired state that holds only itself, `down`, and
  an empty catalogue. Objects answer `404`. The kill list and the report are still served.
  Its credential cannot be rotated (`409`). The documents are kept apart (`leaving:<node>`),
  so a new node of the same name is never served them.
- Sensors see it `down`. Health and the node list of a kill switch show it as `leaving`.
- Its credential is revoked once it reports that generation with no release and a kill list
  applied.
- **A node that never answers keeps a valid credential until it expires** (the lifetime it was
  issued with, at most 400 days unless the deployment allows more), or until it is revoked.
  That credential still opens: the desired state with only itself `down`, an empty catalogue,
  the report route, and the kill list, which names the decoys, sensors and sessions under a
  switch and the farm nodes. No object. Its `leaving` row says the date.
- `revokeNodeCredential` is the immediate route, for a dead or captured machine. A node that
  still runs then gets nothing more: it keeps what it holds and stops everything when its last
  kill list is a day old. So its row stays until a day after it was last heard, then goes.
- Credentials never used, or expired for a day, hold nothing: they go at once.
- Bringing a retired node back before it stopped ends the leaving: the same token serves.
- Only a signed document stops a node. A `401`, `403` or `404` stops none.

## Kill switches (FR-51, FR-53; node side in `rsh-farm`)
- The kill list is served to every farm node that holds a credential, registered or not, and
  has its own rate limit per node. It is one signed document for all: every node that pulls
  it sees the ids of the decoys, sensors and sessions under a switch and the names of the
  nodes. The farm desired state still lists all sensors (nodes need them for tunnel keys and
  to resolve switches).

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
| `dyn FleetTelemetry` (snapshot per decoy and node) | `MemoryTelemetry` (empty) | on the stores, `backend::fleet_telemetry` (sessions from the hourly roll-up, node kill-list reports; crate README). Public honeypot tags come from the findings analysts record or import (`tags.rs`); nothing monitors for them |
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
- Neither `rsh-edge` nor `rsh-farm` says which desired state it applies on its pulls (the API
  takes `rsh-desired-generation` and `rsh-active-sessions`); a farm node's generation comes
  from its content report. A retired sensor's credential is revoked on "stop state fetched and
  kill list applied".
- Heartbeat `problems` of nodes are not shown: the hub does not forward them.
- Advancing the generation and changing the internal ranges reuse the approval kinds
  `killswitch.release` and `decoy.exposure` with a special object id.
- The lock that orders a switch against a lifecycle change is per process. With several API
  replicas a change racing a switch could leave the record `active`; the kill list still stops
  the decoy on the nodes.
