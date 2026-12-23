# Farm events for the miss tests

`illustrative-farm-events.jsonl` holds `rshoney.http` and `rshoney.credential` events exactly as
an `rsh-farm` test farm published them on 23 December 2026, one per line, from the farm's
`illustrative-gateway` test bundle (UNVERIFIED — not captured from a reference system: the
profile is illustrative, the events are what the farm really writes). The requests: HTTP/1.1
misses answered by a degraded class rule (with and without a query, a cookie, a form password,
a `Basic` header), one cut at the stored-request limit, numbered paths, an HTTP/1.0 `PROPFIND`,
exact and class hits, one miss handed to a twin with the request that followed it on the twin,
and one HTTP/2 miss (its stored bytes are rebuilt).

To capture them again, send those requests to a `tests/it/common` farm of `rsh-farm` and write
`Farm::event_values()` out.
