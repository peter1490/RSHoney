# actors

Attribution clusters ("actors") and campaigns (docs/05 §2.4). Status: `complete`.

## Operations

| Method and path | Operation | Permission | Notes |
|---|---|---|---|
| `GET /api/v1/actors` | `listActors` | `data.read` | `ListSpec` (filter, sort, cursor, export); default sort `-last_seen`; `include_retired=true` also lists merged, split and retired actors |
| `GET /api/v1/actors/{id}` | `getActor` | `data.read` | ETag; profile (sources, infrastructure, fingerprints, tools, decoys, products, ATT&CK, honeytokens, intel refs), notes, lineage, campaigns, timeline, up to 20 recent sessions (the actor's and the actors it absorbed) |
| `PATCH /api/v1/actors/{id}` | `updateActor` | `intel.write` | `If-Match`; `name` (`null` clears it) and/or `note`, `reason` required; each becomes one operation |
| `POST /api/v1/actors/{id}/merge` | `mergeActors` | `intel.write` | `If-Match` on the survivor; it keeps its identifier, the others become `merged` |
| `POST /api/v1/actors/{id}/split` | `splitActor` | `intel.write` | `If-Match`; a proper subset of sources moves to a new actor (`split_from` lineage) |
| `POST /api/v1/actors/{id}/pins` | `pinActorSources` | `intel.write` | **new**; `together` or `apart` for two sources, as rsh-cluster pins |
| `GET /api/v1/actors/{id}/operations` | `listActorOperations` | `data.read` | **new**; the operation log touching the actor; default sort `-at` |
| `POST /api/v1/actor-operations/{op}/undo` | `undoActorOperation` | `intel.write` | **new**; restores what the operation changed |
| `GET /api/v1/campaigns` | `listCampaigns` | `data.read` | `ListSpec`; default sort `-last_seen` |
| `GET /api/v1/campaigns/{id}` | `getCampaign` | `data.read` | participants mapped to current actors; an absorbed campaign carries `merged_into` (read from the tag `merged_into:<survivor campaign name>`, followed through later merges, at most 32 hops) |

Every analyst operation carries its author (the principal) and a reason (1–1000
characters), is audited (object `actor`, before = actor summary, after = planned actions and
reason; undo: object `actor_operation`) and can be undone. Undo is refused (`409 conflict`,
naming the blocking operation) when a later operation still in force touched the same actors,
when the operation was already undone, or when it is itself an undo. A merge across an active
`apart` constraint, or a split across an active `together` constraint, is a `409 conflict`.
Stale `If-Match` gives `412`, a missing one `428`.

## Ports

| Port | Default (in memory) | Who should implement it |
|---|---|---|
| `store::ClusterPort` | `store::MemoryClusterPort` (seeded with `insert_actor`, `insert_campaign`) | an adapter over **rsh-cluster** (`Clusterer`: profiles, `apply(AnalystAction)`, `undo`, op log, campaign detector) in the integration crate |
| `SessionStore` (sessions module) | shared `MemorySessionStore` | the session store (rsh-store) |

The port mirrors rsh-cluster's shapes (analyst actions `merge`, `split`, `pin_together`,
`pin_apart`, `name`, `annotate`, `undo`; op log with author, reason, active/undone; source
facts; campaign participants and resumptions) without depending on it.

## Assumptions

- rsh-cluster identifiers (`act_000003`) are mapped to rsh-core `ActorId`s by the adapter.
- The in-memory port does not re-cluster: a pin moves source `b` only; constraints are
  enforced at merge and split time.
- An operation is audited before it is applied (framework rule). When the port then refuses
  it (conflict, stale revision), the same request also gets a `failed` record.

## Gaps

- No CSV-specific columns beyond the list fields; no actor report export.
- `include_retired` is a boolean; no listing of operations across all actors.
