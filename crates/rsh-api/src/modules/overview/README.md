# overview

What is happening now and what changed since the previous period, and the global search
(docs/05 §2.1). Status: `complete`.

## Operations

| Method and path | Operation | Permission | Notes |
|---|---|---|---|
| `GET /api/v1/overview` | `getOverview` | `data.read` | period `[from, to)`, default the last 24 hours, at most 90 days (`invalid_time_range` otherwise), compared with the period of the same length just before |
| `GET /api/v1/search` | `globalSearch` | `data.read` | `q` (1–256 characters, no control characters), `limit` per kind 1–50 (default 10) |

The overview reports, each as current, previous, delta and percent change: sessions,
distinct sources, sessions by product, exploit, severity and source class (top 10), the most
active actors (named from the cluster), internal hits, honeytoken trips and alerts by
severity. It also lists vulnerabilities first seen in the period, novelty candidates created,
open and best open, exposure call-outs (counts only; the assets stay behind the audited
`getExposure`), decoy health and fidelity status. If session activity is unavailable the
request fails (`503`). Any other section that does not answer is named in `unavailable` and
left empty. The overview is not audited: it holds no asset detail or credential.

Global search first decides what the term is (address, network, identifier, digest,
vulnerability or text) and turns it into typed filter terms per catalog. The term never
reaches a store as query text. Hits are grouped by kind (`session`, `actor`, `campaign`,
`exploit`, `novelty_candidate`) with totals, and kinds that did not answer are named in
`unavailable`.

## Ports

| Port | Default (in memory) | Who should implement it |
|---|---|---|
| `ports::ActivityStats` | `ports::SessionActivity` over the shared `SessionStore` (scans at most 200 000 sessions per period, `truncated` beyond) | the events store (rsh-store, ClickHouse aggregations) |
| `ports::PlatformSignals` | `ports::MemorySignals` (`record`, `set_status`, `set_unavailable`) | the honeytoken trip store, the detection alert repository, fleet health telemetry, and profiles/rsh-lab for fidelity |
| `ClusterPort`, `ExploitStats`, `ExposureCorrelator`, `NoveltyQueue` | the actors and exploits modules' ports | see those modules |

## Assumptions

- "Product" is the decoy profile name before `@` (`examplegate-vpn@1` → `examplegate-vpn`).
- Session severity comes from the session summary; the current session store does not derive
  it from events, so `by_severity` is empty until it does.
- Exposure call-outs check the 10 vulnerabilities with the most sessions in the period.
- A digest search matches the session catalog's hash fields (`event.related.hash`, …),
  never a credential's keyed secret hash.

## Gaps

- No per-decoy-group or per-sensor scoping of the overview; no caching between requests.
- The default activity port reads sessions page by page. A real deployment should implement
  `ActivityStats` with aggregation queries.
