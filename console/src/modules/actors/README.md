# actors

Attribution workbench (docs/05 §2.4, W5): who is behind the traffic, what they use, what they touched,
and the analyst operations that correct the clustering.

## Pages

| Path                    | Page                                                                                                                                                                                                                                      |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/actors`               | Actor list: query bar (`q`), sort and range in the URL, "include merged, split and retired" (`retired=1`), export through the API.                                                                                                        |
| `/actors/:id?tab=`      | Actor page. Tabs: overview (infrastructure, client fingerprints, tools, decoys, products and vulnerabilities, honeytokens taken and reused, campaigns and lineage, linked intel), sources, timeline, ATT&CK, sessions, notes, operations. |
| `/actors/campaigns`     | Campaign list (query, sort and range in the URL, export).                                                                                                                                                                                 |
| `/actors/campaigns/:id` | Campaign page: themes, participants with roles, pauses and resumptions.                                                                                                                                                                   |

Changes (all need `intel.write`, disabled with the reason otherwise; If-Match with the actor's `etag`):
name, annotate, merge (confirmation dialog), split (confirmation dialog, also from a source selection),
pin together or apart, and undo from the operation history (confirmation dialog, reason required).
A 412 shows "Changed by someone else" and reloads; 409 conflicts show the API's detail.

Merge, split and pins may be queued for the clustering engine (202 with a `ClusterOperation`,
PostgreSQL deployments): the page then says "queued", opens the operations tab and follows the
request (`getClusterOperation`, asked again every 5 s while pending; URL `requests=aop_…`, newest
first, 10 at most). The request card shows its status, the engine's own operation
(`engine_operation`), the actors created, the refusal reason and current revision; Undo is
offered once applied and names the request's `id`, as the contract says (the workers resolve it
to `engine_operation`). An undo answered 202 is followed the same way.

Links (`src/app/paths.ts`): `paths.actors`, `paths.actor(id, tab?)`, `paths.campaigns`,
`paths.campaign(id)`.

## Operations used

All eleven: `listActors`, `getActor`, `updateActor`, `mergeActors`, `splitActor`, `pinActorSources`,
`listActorOperations`, `undoActorOperation`, `getClusterOperation`, `listCampaigns`, `getCampaign`.

## Illustrative

`mock.ts` builds actors from `ctx.world` (sources, sessions, token trips) with documentation addresses
and `.example` names. Campaign themes, roles and pauses follow the Rust rules loosely (one campaign per
vulnerability, a pause after 3 days without activity); they are not a copy of the engine. The ATT&CK
tactic and technique names in `attackMatrixOf` (`src/investigation/AttackMatrix/`) come from the public Enterprise matrix; the contract carries
technique ids only.

## Gaps

- The contract lists no queued clustering requests: only those made in this view (kept in the
  URL) are followed. The mock answers merge, split and pins at once (200) and has no
  `getClusterOperation` handler, so the queued path is not exercised in development.

- `ActorDetail.attack` has no tactic or name, so the matrix maps ids locally and puts unknown ids in
  an "Unmapped" column.
- `ReasonDialog` and `useOperation` now live in `src/components/`, `attackMatrixOf` in
  `src/investigation/AttackMatrix/`.
