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

Changed: `setDecoyLifecycle` also accepts `rotating` → `active` and applies the world gate on
activation; `replaceDecoy` applies it when a deployed decoy changes persona;
`publishDesiredState` applies it to every deployed decoy.

## Safety rules (tests in `tests/mod_fleet.rs`, `tests/mod_profiles.rs`, `tests/mod_world.rs`)

- **Signed path only.** `exposure::commit` (rotation, vuln packs) and template activation check
  the world rules and the desired-state validation (`DesiredState::validate`) with the change
  applied before anything is written, audit, write, then publish through `state::publish`
  (sign per audience). A change that touches no deployed decoy is recorded without publication.
  A publication failure after the write is reported in `publication_error`.
- **Exposure.** Widening to an internet-facing class is `approval_required` (`decoy.exposure`
  two-person request), as for `replaceDecoy`. An internet-facing decoy rotates to at most as
  many addresses as it has. An internet-facing template yields drafts with a `lab` exposure and
  lists one `decoy.exposure` request per decoy; `activate` is refused.
- **Activation** is refused while a kill switch covers the decoy (`conflict`) and while its
  persona's world has an error-level finding (`policy_violation`).

## Ports added (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn FleetTelemetry` (snapshot per decoy and node) | `MemoryTelemetry` (empty) | metrics pipeline + burn monitor (`rsh-workers`), node reports from `rsh-sensor`/`rsh-farm` |
| `HealthPolicy` (thresholds) | 24 h silent, 950 ‰ scanners over ≥ 20 sessions, node stale after 10 min | deployment configuration |
| `dyn Repository<CampaignTemplate>` | `MemoryRepository` (empty) | the state store |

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
