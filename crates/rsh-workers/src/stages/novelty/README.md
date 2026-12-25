# Stage `novelty`

Novelty detection (docs/06 §5): notice exploitation of a flaw nobody has published yet. It
adapts work items to **rsh-novelty**: each request gets a score, and requests that score high
enter the engine's candidate queue and raise a finding. Without `markers_file` it passes events
through unscored (one `warn` log at registration).

| | |
|---|---|
| Partition | `source` (the segment of `attribute`: no merge between them) |
| Order | after `attribute`; before `sessionise` |
| Needs | `event`, `credential_protected`, `attribution` (the attribute stage; with no attribution configured the fields are empty and novelty still scores) |
| Produces | `novelty` |
| Budget, failure | 500 ms; `SKIP` |

## What it consumes

rsh-novelty scores request bytes and decodes them itself (its own decode layers), so canonical
forms and fingerprints are not inputs. The event does not keep the bytes, so the request is
rebuilt (cut at `max_raw_bytes`, counted in `raw_truncated`):

| Event | Protocol, operation | Bytes |
|---|---|---|
| HTTP (`http.request`, `url`, `rshoney.http`) | `http` | request head: method, target as sent, version, request headers in original order and casing (`user_agent.original` when no header carries it); no body |
| `rshoney.line` | `<line.protocol>`, `<protocol>.<verb>` | raw line, else verb and argument |
| SSH exec | `ssh`, `ssh.exec` | the command |
| `process.command_line` | `shell`, `shell.command` | the command line |
| `rshoney.db.statement` / `rshoney.ldap.filter` | `db`/`ldap`, `db.query`/`ldap.search` | the statement or filter |

Other events are not scored (`not_scored`). Context given to the engine:

- product and version from `rshoney.decoy.profile` (`name@version`); `edge_device` and
  `pre_auth` from `profiles` in the section;
- how the decoy answered, from `rshoney.response`: source `degraded` or fidelity `degraded` →
  class rule, not validated (the event does not say whether the rule passed the fidelity gate);
  `twin`, `dressed_twin`, `synthetic` or fidelity `synthetic` → miss; `replica` with a route →
  exact; otherwise unknown;
- signatures: every rsh-attrib contribution but tool indicators (`source:id`) from the
  attribute stage's result in `annotations.ext`; without it, the producer's
  `rshoney.attribution.vuln` (`vuln:<id>`);
- source address, source class (`rshoney.attribution.source_class`), session, user name of a
  credential attempt (never the secret; `credentials` runs first and redacts copies).

## What it writes and emits

- `rshoney.novelty`: the request's normalised score in [0, 1]. It replaces the producer's
  value for every event it scores; others keep theirs.
- `DerivedRecord::Finding` (`<event key>/novelty/finding/<n>`), published when
  `findings.publish`: `novelty_candidate` when the engine creates a candidate,
  `novelty_reraised` when a closed one comes back, `novelty_follow_up` when follow-up behaviour
  (a later request presuming success) is attached. Severity by the larger of the request's and
  the candidate's normalised score (`findings.severity`). The detail carries the candidate id,
  state and score, template and family ids, the score breakdown (signal, input, points) and
  evidence as byte offsets, field kinds and descriptor labels: no excerpt of the request and
  no attacker-chosen parameter or header names.

## Configuration (`stages.novelty`)

Unknown keys are errors. The marker descriptor is read, validated and compiled once at
registration (regexes with rsh-novelty's size limits; its scan limits capped by the stage at
16 MiB per scan and budget, 65536 fields); lanes share the compilation. An engine is built at
registration so that `--check` reports what it refuses.

```yaml
stages:
  novelty:
    markers_file: /etc/rshoney/novelty/markers.yaml   # format rsh-novelty/markers (YAML or JSON)
    engine: {}               # rsh_novelty::EngineConfig: scoring (weights, queue_threshold, max_total),
                             # template, state caps, follow_up, queue, priors, http;
                             # stage defaults: max_seeds 1024, seed_raw_bytes 4096
    profiles:
      vendor-vpn: { edge_device: true, pre_auth: true }
    baseline_file: null      # rsh-novelty StateSnapshot (JSON), layered under every lane
    max_raw_bytes: 65536
    findings:
      publish: true
      reraised: true
      follow_up: true
      severity: { high_at: 0.85, medium_at: 0.7,
                  high_severity: high, medium_severity: medium, low_severity: low }
    verdicts:                # analysts' verdicts written by rsh-api (below)
      enabled: true
      namespace: novelty_verdicts
      poll_interval_ms: 10000
      revert_namespace: novelty_reverts
      max_keys_per_poll: 100000
      max_reads_per_poll: 256
      max_applies_per_poll: 64
      max_doc_bytes: 65536
      max_held: 4096
      unknown_retry_secs: 3600
      max_tracked: 100000
      store_timeout_ms: 500
      poll_budget_ms: 1000   # at most 1500 (the tick runs under 4 × the 500 ms budget)
```

Without `markers_file` the stage logs one warning at registration and passes events through.

`Services` hook: `Arc<dyn rsh_novelty::NoveltyState + Sync>`, a long-lived shared baseline
(for example loaded from the store by the embedder). It takes precedence over `baseline_file`.
It is read on every request (answer from memory) and must not change during a run.

`Services` hook: `NoveltyVerdictStore(Arc<dyn ActorStateStore>)`, the keyed documents holding
the analysts' verdicts. `app::store_services` inserts rsh-store's documents when the store is
in use. Without it, or with `verdicts.enabled: false`, nothing is polled.

## Analyst verdicts

rsh-api writes every verdict an analyst records on a candidate as one document: namespace
`novelty_verdicts`, key the verdict id, value the `rsh_novelty::Verdict` JSON (`id`,
`candidate`, `analyst`, `at` in milliseconds, `label` with `of` or `tool`, `note`,
`suppress`). Each lane polls the namespace on its tick (`verdicts.rs`). It reads the keys it
has not settled, in key order. A document that is larger than `max_doc_bytes`, is not a
`Verdict`, has an `id` other than its key, or has a field out of bounds is skipped: one `warn`
naming the sanitised key, and the counters `verdicts_malformed` and `verdicts_skipped`.

A verdict whose candidate the lane's engine holds (`Engine::resolve_candidate`, which follows
family merges) is passed to `Engine::apply_verdict`. The candidate takes the label's state.
The label's prior steps (`engine.priors`) go to the template and to the candidate's features:
`known_variant`, `broken_scanner` and `dismissed` lower later scores of the template, and
`confirmed_new` raises them. A suppression request discounts matching observations and closes
matching `new` candidates. Every candidate is rescored.

If the engine refuses the verdict (a state change not allowed, an invalid suppression), it is
skipped (`verdicts_skipped`, one `warn`). A verdict id already in the engine's log is counted
in `verdicts_duplicate`. A verdict on a candidate the lane does not hold is kept for
`unknown_retry_secs`, then counted in `verdicts_not_held`. That is the usual outcome on every
lane but the candidate's own.

Candidate ids come from the payload (`c1-<template>-<sketch>`), so a verdict reaches the
lanes holding that payload cluster and no other; near-duplicate payloads may carry different
ids in different lanes and count as separate candidates.

**Reverting.** A second namespace, `novelty_reverts` (`verdicts.revert_namespace`, must differ
from the first), takes a verdict back: key the verdict id, value `{"verdict": "<the same id>",
"analyst": "…", "at": <Unix ms>}` (unknown fields refused), written once. A lane whose engine
logged the verdict calls `Engine::revert_verdict`: the prior steps and the suppression it added
are taken away and the candidate returns to its earlier state if nothing changed it since
(counted `verdicts_reverted`). A revert of a verdict read but not yet applied drops both; one
for a verdict the engine never logs is counted `verdicts_not_held` after
`unknown_retry_secs`. A verdict older than the engine's log (`engine.priors.max_log`) can no
longer be taken back. rsh-api has no endpoint that writes these documents yet.

The settled keys are saved in the lane snapshot with the engine. A restart therefore applies
again only the verdicts the restored state does not contain. `verdicts_store_errors` counts
failed or late store calls. `verdicts_listings_truncated` counts polls whose listing reached
`max_keys_per_poll`.

## State, caps and checkpoints

One engine per lane. Its recent state is the lane's: an rsh-novelty `MemoryState` (templates,
sources, route length baselines, each capped by `engine.state`), follow-up windows, the
candidate queue (`engine.queue`), below-threshold seeds and the duplicate window. Reads layer
it over the shared baseline: counts and requests add up, distinct counts take the larger,
first and last seen the earliest and latest, length baselines merge their moments; writes go
to the lane only. Counters (`rsh_workers_stage_counter_total{stage="novelty",name=…}`):
`scored`, `not_scored`, `duplicates`, `raw_truncated`, `findings`, `templates_evicted`,
`sources_evicted`, `routes_evicted`, `candidates_evicted`, `candidates_expired`,
`baseline_changed`, and for verdicts `verdicts_applied`, `verdicts_reverted`, `verdicts_skipped`,
`verdicts_malformed`, `verdicts_duplicate`, `verdicts_not_held`, `verdicts_store_errors`,
`verdicts_listings_truncated`.

`snapshot` writes the engine snapshot and the baseline's size counters; `restore` rebuilds the
engine over the same layering, so a restored lane rescores exactly as the original would. If
the baseline's counters differ from the checkpoint's, it warns and counts `baseline_changed`.
Template rarity is per lane plus the baseline: a template sent by sources on different lanes
counts as rarer than it is fleet-wide until the baseline includes it.

## Late and out-of-order events

The engine's clock is the latest event time of the lane (`sessionise::activity_time`); it never
goes back. A late event is scored with its own time against the state as it stands (windows
and follow-ups compare times with saturating differences). Ticks call the engine's `tick` at
that clock, never at wall time, so replays produce the same output. The engine ignores an
observation id it has seen within `dedup_window` (the event keeps its incoming value,
`duplicates`).

## Verified, assumed, gaps

Verified by `tests/it/stage_novelty.rs`, run with `cargo test --test it stage_novelty::` (fixture `tests/fixtures/stage-novelty/illustrative-markers.yaml`,
an UNVERIFIED copy of rsh-novelty's starter heuristics): scores in [0, 1] on schema-valid events,
a miss scoring above an answered request, candidate findings and keys, attribution lowering
the score in one pipeline, the shared baseline lowering rarity, identical rescoring after
restarts and kills (with restarts from lane state), caps and their counters, pass-through,
`--check` errors, no clear secret in outputs, and no panic on arbitrary targets, headers,
versions, line commands and bus bytes. The verdict feed is covered there too (applied,
malformed, skipped and not-held verdicts, restarts), against rsh-store's in-memory store.

Assumed: every marker, weight, threshold and severity band; the route mapping above; that the
rebuilt request head is close enough to the bytes received (header folding, duplicate
whitespace and body are lost).

Gaps:
- Request bodies are not scored (they are not in the event).
- Rarity is per lane plus the baseline.
- Each lane walks the verdict namespace on its own, one page of keys per poll, so with many
  documents a verdict is applied several polls after it is written.
- A verdict goes to every lane holding a candidate of that id.
- A late-delivered verdict is applied after newer ones.
- Verdicts are never reverted (the API has no revert) or written back.
- The crate README's Known gaps give the details.
