# live

The live feed (docs/05 §2.2): sessions as they start, progress and end, streamed by the API
(`streamSessions`, server-sent events), plus personal pins that ask to be told when a session or an
actor shows activity again.

## Pages

| Path                                    | Page                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/live?q=&min=&paused=1`                | Live feed. The query bar (session search fields without `event.*`) and the "severity at least" floor are combined into the stream's filter; both are in the URL. Pause keeps the connection and queues updates (bounded); Resume applies them. A bounded buffer (5,000 sessions, one row per session) in a virtualised table; rows open the session view (a session in progress included). Notices: events dropped by the API (`lagged`, with a link to the session search to recover them), malformed frames, updates waiting while paused, rows evicted from the buffer. Status line: live, connecting, retrying in N s (`too_many_streams` says so), stopped with the reason and a Reconnect button. Selection actions: only these decoys, products, exploits or actors (pivots in the filter); pin sessions; pin actors. |
| `/live/pins?q=&sort=&pin=&new=&target=` | My pins: query and sort in the URL; `pin=<id>` opens the editor (note, new expiry, If-Match; a 412 reloads and says so; Delete behind a confirmation); `new=session` or `new=actor` (with `target=<id>`) opens the creation dialog. Selection delete with confirmation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |

Path helpers (`paths.ts`): `livePaths.feed`, `livePaths.feedQuery(q)`, `livePaths.pins`,
`livePaths.pin(id)`.

Every page uses `data.read` only; nothing here is a two-person change.

## Operations used

All six: `streamSessions` (through `useApiStream`, see `src/api/stream.ts`), `listPins`,
`pinForNotification`, `getPin`, `replacePin`, `deletePin`. `getListFields` gives the query bar's
fields.

## Illustrative

`mock.ts` (UNVERIFIED — not captured from a reference system) replays the seeded world as a stream:
a burst at connection, then an event every 2–4 s of the mock clock and a keep-alive comment every
15 s; up to 4 concurrent streams per principal (`too_many_streams` beyond). The filter is parsed with
the session search catalogue (`invalid_filter` with positions). Pins follow the Rust rules
(`target_id` matching the kind, note ≤ 500 characters without control characters, expiry within 90
days, 30 days by default, `already_exists` on the same target, a pin visible to its owner only) and
are seeded per owner with hostile notes.

## Gaps

- The contract has no schema for the `lagged` and `expired` events and no 200 schema for
  `streamSessions`; the stream helper narrows them by hand (see `src/api/stream.ts`).
- Resuming after a disconnection does not ask the API for the events missed (there is no
  `Last-Event-ID` replay in the contract); the `lagged` notice links to the session search instead.
- Pin notifications themselves (delivery to the analyst) are not shown here: the API routes them.
- Shared-code candidates: the stream status line, the link-styled action (`.linkAction`),
  `fieldError`.
