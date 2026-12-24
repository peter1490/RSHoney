# Module `honeytokens` (docs/05 §2.8)

Honeytokens (credentials, API keys, URLs, DNS names, documents, configuration secrets, session cookies): where each is planted, every trip, and the path from the decoy where a token was taken to where it was used.

## Operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listHoneytokens` | `GET /api/v1/honeytokens` | `data.read` | `ListSpec` over `token_fields`, default sort `-created_at`. Never carries the value; `value_hash` is a keyed hash of it. |
| `createHoneytoken` | `POST /api/v1/honeytokens` | `deception.manage` | Mints a value through the minter and seals it, then records the placements. Answers 201 with the value (**shown once**) and an ETag. |
| `listTokenDescriptors` | `GET /api/v1/honeytokens/descriptors` | `data.read` | *Added.* The minter's descriptors. |
| `listTokenTrips` | `GET /api/v1/honeytokens/trips` | `data.read` | `ListSpec` over `trip_fields`, default sort `-at`. |
| `reportTokenTrips` | `POST /api/v1/honeytokens/trips` | `detection.write` | *Added.* The SIEM's intake (`intake.rs`): at most 100 reports, each a token identifier, a value or a log line. No part of a value or line is kept (the trip has no `context`). One trip per sighting, one critical alert per token, system and day. A budget of reports per second per caller (`limit.rs`): a batch is taken whole or not at all. |
| `getHoneytoken` | `GET /api/v1/honeytokens/{id}` | `data.read` | Token, up to 200 placements, trip count, last trip. ETag. |
| `updateHoneytoken` | `PATCH /api/v1/honeytokens/{id}` | `deception.manage` | *Added.* Edits name, description, campaign, tags and state. Requires `If-Match`. |
| `revealHoneytokenValue` | `POST /api/v1/honeytokens/{id}/reveal` | `deception.manage` | *Added.* Body `{reason}`. The reveal is audited with its reason **before** the value is opened. If the audit fails, the answer is 503 and nothing is revealed. |
| `getHoneytokenGraph` | `GET /api/v1/honeytokens/{id}/graph` | `data.read` | Shows the token, placements, decoys, sessions, sources, trips and systems. Bounded by `MAX_GRAPH_NODES` and `MAX_GRAPH_TRIPS`; `truncated` says when the bound was hit. |

## Safety rule (covered by `tests/mod_honeytokens.rs`)

The value appears in two places only: the creation response and an audited reveal. The tests check that every other response and the audit log do not contain it, including under arbitrary input (proptest).

Credential-kind tokens are also registered with `credentials::honey::HoneyCredentialStore`. That store hashes the secret under its own key and drops it.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn TokenMinter` (descriptors, mint) | `DevMinter`: synthetic values under `example.test` | `rsh-honeytoken` (registry, MAC-bearing values, descriptors) |
| `dyn TripStore` (search, for_token) | `MemoryTripStore` | events store (`rshoney.honeytoken` / `tripped`), fed by the `rsh-honeytoken` scanner and SIEM intake |
| `dyn Repository<StoredHoneytoken>`, `dyn Repository<Placement>` | `MemoryRepository` | `rsh-store` |
| `dyn SecretBox` (shared) | `MemorySecretBox` | KMS-backed secret box |

The types mirror `rsh-honeytoken`: `KindClass` → `TokenClass`, `KeyStanding`, `DetectionMethod` → `TripMethod`, `TokenTrip`, `RegistryRecord`.

## Assumptions

- The descriptor ids `dev-<kind>` and the value formats are development placeholders, not product profiles. Real descriptors come from `rsh-honeytoken`.
- On the state store each placement also goes into its token's index row (`settings` key `placement-of/<token uuid>`, at most 16 places), which the pipeline reads to say on a trip where the token was planted. A trip on a token planted in one place carries that `placement_id`.
- Placements given at creation are `planted`. Placements that sessions emit (`emitted`) are expected to come from the producer.

## Gaps

- No operation to add a placement later or to delete a token. Retiring is done through `state`.
- Trips are written by the producer and by the intake; none is edited or deleted here.
- The intake was tried against this API only, with no SIEM.
