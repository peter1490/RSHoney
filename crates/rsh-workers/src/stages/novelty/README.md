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
```

Without `markers_file` the stage logs one warning at registration and passes events through.

`Services` hook: `Arc<dyn rsh_novelty::NoveltyState + Sync>`, a long-lived shared baseline
(for example loaded from the store by the embedder). It takes precedence over `baseline_file`.
It is read on every request (answer from memory) and must not change during a run.

## State, caps and checkpoints

One engine per lane. Its recent state is the lane's: an rsh-novelty `MemoryState` (templates,
sources, route length baselines, each capped by `engine.state`), follow-up windows, the
candidate queue (`engine.queue`), below-threshold seeds and the duplicate window. Reads layer
it over the shared baseline: counts and requests add up, distinct counts take the larger,
first and last seen the earliest and latest, length baselines merge their moments; writes go
to the lane only. Counters (`rsh_workers_stage_counter_total{stage="novelty",name=…}`):
`scored`, `not_scored`, `duplicates`, `raw_truncated`, `findings`, `templates_evicted`,
`sources_evicted`, `routes_evicted`, `candidates_evicted`, `candidates_expired`,
`baseline_changed`.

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
versions, line commands and bus bytes.

Assumed: every marker, weight, threshold and severity band; the route mapping above; that the
rebuilt request head is close enough to the bytes received (header folding, duplicate
whitespace and body are lost).

Gaps: request bodies are not scored (not in the event); no analyst verdicts or suppressions
reach the engine yet (rsh-novelty supports them; a control path is needed); rarity is per lane
plus baseline; no job yet writes the shared baseline from lane states.
