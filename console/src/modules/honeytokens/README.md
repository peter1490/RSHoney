# Honeytokens (`src/modules/honeytokens`)

Honeytokens as docs/05-admin-backend.md §2.8 and workflow W3 describe them: what is planted
where, every trip (on a decoy, or in production through the SIEM), and the path from the decoy
where a token was taken to where it was used.

## Pages

| Route                     | What                                                                                                                                                                                                               |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/honeytokens`            | Tokens (`q`, `kind`, `state`, sort `t.sort`). The kind and state filters use the values the API publishes in `getListFields`. "Create honeytoken" opens the creation dialog.                                       |
| `/honeytokens?view=trips` | Every trip in the console's time range (`tq`, `on` = decoy/production, sort `tr.sort`), exported as CSV or JSON lines through the API.                                                                             |
| `/honeytokens/:id`        | The token: facts, Edit / Retire / Make active (If-Match), Reveal value (reason, audited). Tabs (`tab`): Placements, Trips (every trip, any time), Path (SVG drawing, or `graph=table` for the table of relations). |

Links (`src/app/paths.ts`): `paths.honeytokenList(view?, q?)`, `paths.honeytoken(id, tab?)`.

## Operations

`listHoneytokens`, `listTokenDescriptors` (the kinds and descriptors offered at creation; none
are hard-coded), `createHoneytoken`, `getHoneytoken`, `updateHoneytoken`, `listTokenTrips`,
`getHoneytokenGraph`, `revealHoneytokenValue`. Fleet (read only): `listDecoys` to choose a
placement's decoy (a text field is offered when it fails). Core: `getListFields`.

## The value

The value comes from `createHoneytoken` and `revealHoneytokenValue` only, both through
`useSecretMutation`: it stays in the dialog's memory, is never in the query or mutation cache,
the URL or storage, and is dropped when the dialog closes or the location changes. The tests
check both caches after creation and after a reveal.

## Mock

`mock.ts` answers all eight operations from `fixtures.ts` (`UNVERIFIED — not captured from a
reference system`). Tokens: one per trip of the shared world (`ctx.world.tokenTrips`, so the
overview's trip count and the trips list agree) plus 20 that never tripped; every sixth trip is
a production sighting reported by the SIEM on a `.corp.example` system. Values follow the API's
development minter (`dev-`, `example.test`); descriptors are the minter's `dev-<kind>`.
Validation mirrors the API's handlers. One token carries `HOSTILE` strings (name, location,
description, campaign, trip context).

## Gaps

- No operation adds a placement after creation or deletes a token (the API's choice); the
  dialog says so. Retiring goes through `state`.
- The token list is not bounded by the time range (it is an inventory); trips are.
- The drawing is skipped above 150 nodes (the table stays); it has no pan or zoom.
- Graph node labels of decoys and sessions are identifiers (the API gives no names).
