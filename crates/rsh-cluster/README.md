# rsh-cluster

Links attacker **sources** into **actors** and actors' activity into **campaigns**, from
evidence of very different strength (docs/06 §2, §4, §6; docs/05 §2.4, §3, §7). Every link
can be explained. Analysts can merge, split and pin, and their decisions always override the
automatic ones. The crate is a standalone, purely analytical library: its own serde types, no
network, no file system, time only from `rsh_base::Env`.

## Quick start

```rust
use std::sync::Arc;
use rsh_cluster::*;

let mut c = Clusterer::new(ClusterConfig::default(), Arc::new(rsh_base::TestEnv::default()))?;
let t = Timestamp::from_secs(1_767_225_600);
let a = SourceId::new("ip:203.0.113.5")?;
let b = SourceId::new("ip:198.51.100.7")?;
c.ingest(Observation::new(a.clone(), t).with(EvidenceKind::HoneytokenIssued, "AKIA-HONEY-1"))?;
let report = c.ingest(Observation::new(b.clone(), t).with(EvidenceKind::HoneytokenUsed, "AKIA-HONEY-1"))?;
assert_eq!(c.actor_of(&a), c.actor_of(&b));
println!("{}", c.explain_pair(&a, &b).text);   // structured data in the other fields
for ev in report.changes { println!("{}", serde_json::to_string(&ev)?); }
```

## Public API

```rust
// Engine
Clusterer::new(cfg: ClusterConfig, env: Arc<dyn rsh_base::Env>) -> Result<Clusterer, ConfigError>
fn ingest(&mut self, Observation) -> Result<IngestReport, IngestError>   // .changes: Vec<ChangeEvent>
fn settle(&mut self, budget: Option<usize>) -> SettleReport              // deferred regions, drift
fn recluster_all(&mut self) -> SettleReport
fn tick(&mut self) -> Vec<ChangeEvent>                                   // ends quiet campaigns
fn maintain(&mut self) -> MaintainReport                                 // evicts old weak evidence
fn seed_populations(&mut self, &[PopulationSeed]) -> SeedReport           // populations known elsewhere
fn populations(&self, min_sources: u32) -> Vec<PopulationSeed>            // export, digests only
// Analyst control
fn apply(&mut self, AnalystOp) -> Result<OpOutcome, OpError>             // AnalystOp::new(author, reason, action)
fn undo(&mut self, op: &OpId, author: &str, reason: &str) -> Result<OpOutcome, OpError>
fn op_log(&self) -> &[OpRecord]
// Reading
fn actor_of(&self, &SourceId) -> Option<&ActorId>;   fn actor(&self, &ActorId) -> Option<&ActorRecord>
fn actors(&self) -> Vec<&ActorRecord>;               fn partition(&self) -> Vec<Vec<SourceId>>
fn lineage(&self, &ActorId) -> Vec<LineageRecord>;   fn link(&self, a, b) -> Option<LinkView>
fn link_record(&self, a, b) -> Option<&LinkRecord>;  fn neighbours(&self, &SourceId) -> Vec<SourceId>
fn explain_pair(&self, a, b) -> PairExplanation;     fn explain_actor(&self, &ActorId) -> Option<ActorExplanation>
fn profile(&self, &ActorId, wordlists: &[WordList]) -> Option<ActorProfile>
fn campaigns(&self) -> Vec<CampaignView>;            fn campaign(&self, &CampaignId) -> Option<CampaignView>
fn stats(&self) -> Stats
// Persistence
fn execute(&mut self, Command) -> Result<Vec<ChangeEvent>, CommandError>
fn execute_at(&mut self, Command, at: Timestamp) -> Result<Vec<ChangeEvent>, CommandError>
fn snapshot(&self) -> Snapshot;  Snapshot::{to_bytes, from_bytes}
Clusterer::restore(cfg, env, Snapshot) -> Result<Clusterer, RestoreError>
fn execute_journaled(&mut self, &dyn ClusterStore, Command) -> Result<Vec<ChangeEvent>, JournalError>
fn checkpoint(&self, &dyn ClusterStore) -> Result<(), StoreError>
Clusterer::recover(cfg, env, &dyn ClusterStore) -> Result<Clusterer, RestoreError>
trait ClusterStore { save_snapshot, load_snapshot, append(&JournalEntry) -> seq, read_after, truncate_through }
MemoryStore   // in-memory ClusterStore
```

The engine is single-threaded (`&mut self`). The caller serialises access, typically one
task that owns the engine and is fed by a channel.

## Evidence model

An `Observation` is one source's evidence from one event: `source`, `at`, `event`,
`items: Vec<EvidenceItem>` and an optional `Activity` (products, vulnerabilities,
techniques, tools, payload families, stage, source class, keyed credential hashes,
signals). Each item has a kind, a raw `Value` (bytes; JSON string, or `{"hex": …}` when not
UTF-8), an optional external `prior_frequency` (fingerprints), an optional behaviour input,
a time and an event reference. Values are canonicalised per kind, then digested
(SHA-256, 128 bits, domain-separated by kind). A value whose canonical form is empty is
dropped, because it would link everybody.

| Class (decreasing strength) | Kinds | Canonical form | Default strength · discount (full ≤ n, zero ≥ m) |
|---|---|---|---|
| Honeytoken | `honeytoken_issued`, `honeytoken_used` | raw bytes; issued and used share a digest | issued→used 0.99, co-use 0.85 · users 8/200, issuers 1/10 |
| Artifact | `payload_hash`, `webshell_secret` (pass a keyed hash), `callback_address`, `callback_domain`, `dropped_file_name` | lower-case hash; IP:port normalised; domain lower-case without trailing dot; file base name | 0.9 / 0.95 / 0.85 / 0.85 / 0.45 · 20/500 (file name 5/100) |
| Fingerprint | `tls_client`, `ssh_client`, `http2_client`, `http_header_order`, `tcp_client`, `tool_identity` | trimmed (TLS and tool lower-case) | 0.6 / 0.6 / 0.55 / 0.5 / 0.4 / 0.5 · 10/200 (tool 5/100) |
| Behaviour | `behaviour` (sequence plus inter-arrival times) | MinHash sketch (32 hashes, shingle 2) plus log2 timing histogram | 0.7 × similarity × timing factor · 10/150 |
| Infrastructure | `address`, `network`, `autonomous_system`, `hosting_class` | normalised IP; masked prefix; AS number | 0.3 / 0.2 / 0.08 / 0.03 · 2/16, 4/64, 10/200, 2/20 |

`behaviour_band` and `behaviour_hash` are internal index kinds and are refused as input.
`Observation::with_ip` adds the address and its /24 (IPv4) or /48 (IPv6).

## Links

The `link` module documentation states the rule in full. In short:

* **Population discount.** Weight is `1 - ln(df/full)/ln(zero/full)`, clamped to [0, 1],
  where `df` is the number of sources that ever carried the value. `df` is exact while the
  value is indexed. Once the value has been forgotten, a Count-Min sketch gives an estimate
  that is never lower. External priors multiply in `1 - p/prior_common_frequency`, so a
  fingerprint known to be common (≥ 1 % by default) contributes nothing.
* **Combination.** Noisy-OR within a class, then the class cap, then noisy-OR across classes.
  Fingerprints keep the strongest value per kind; fewer than 2 kinds caps the class at 0.3.
* **Eligibility to join.** Strength ≥ `join_threshold` (0.5), plus either a stand-alone
  class (honeytoken, artifact, behaviour, fingerprints of ≥ 2 kinds) or ≥ 2 contributing
  classes, one of them not infrastructure. Validation keeps the infrastructure cap and the
  single-kind fingerprint cap below the join threshold. Infrastructure alone, or one
  fingerprint kind alone, can never join two sources.
* **Candidates.** Only non-infrastructure values that still carry weight propose candidate
  pairs, rarest first, bounded per observation. Infrastructure only amplifies.
* Each `LinkRecord` keeps the evidence pairs (kind, digest, display, both event refs,
  first/last seen), `first_seen`/`last_seen`, `established_at` and `last_strength`. Links
  weaker than `store_threshold` (0.05) are not stored. `maintain` prunes links that fell to 0.

## Actors

* **Partition.** Analyst must-links are unioned first. Links ≥ `transitive_threshold`
  (0.9) are unioned strongest first. Then average-linkage agglomeration runs with missing
  links counted as 0, merging while the average ≥ `cohesion_threshold` (0.45). A chain
  a–b–c–… therefore does not collapse into one actor, while a clique does (tested). Cannot-link
  tags and the per-actor review limit (`max_sources_before_review`, 500) are respected
  throughout, and a block that hits the limit raises `actor_review_required`.
* **Determinism.** Strengths are fixed-point integers, sources are sorted by identifier, and
  ties break on the smallest member index. After `settle(None)`, the partition is a pure
  function of the evidence and the analyst log. It is insensitive to arrival order
  (property-tested on forward, reverse and shuffled orders) as long as no cap has evicted
  anything (see gaps).
* **Incremental.** Each observation re-clusters only its region: the source, its eligible
  neighbours, must-link partners and current actor-mates, closed transitively. A region
  larger than `max_component_sources` is deferred to `settle`. Population changes that alter
  a discount mark the holders dirty, and `settle` re-evaluates them.
* **Stable identifiers and lineage.** New blocks inherit the identifier of the old actor they
  overlap most (ties: older actor). Merges keep the survivor (`merged_into` on the absorbed
  actors) and splits create children (`split_from`). Retired actors are revived by exact
  membership, so undo restores identifiers exactly.

## Analyst operations

`merge` (first actor named survives), `split` (named sources leave), `pin_together`,
`pin_apart`, `confirm_link` (an existing link becomes a must-link), `reject_link` (the evidence
pairs behind the link stop counting; new evidence still counts), `name`, `annotate`,
`raise_review_limit`, and `undo` of any of them. Each records author, reason and time
(`OpRecord`), overrides automatic decisions, survives `recluster_all` and population drift,
and undo restores the prior state exactly (tested). Contradictions are refused with
`OpError::Conflict(op)` naming the operation in the way.

Campaigns have two operations of their own. `merge_campaigns` (the first keeps its identifier)
holds whatever the evidence says. `split_campaign` moves the named sources into a new campaign
(its identifier is in the operation's `Effect::CampaignSplit`); the two are then never merged
again, neither automatically nor by `merge_campaigns`, and activity of either side does not
join the other. Undoing a merge gives back each campaign with what it had, plus what its
sources did since; undoing a split returns the sources, with their later activity, and the new
identifier resolves to the original.

For an API layer: every `ActorRecord` has a `revision` raised by any change of membership,
status, name, notes or review flag; `apply_expecting(op, actor, revision)` refuses with
`OpError::Stale` when the actor moved on. `split` takes an optional `name` for the actor that
receives the sources. Each `OpRecord` lists the `actors` it changed (bounded, the named actor
first) and, for a split, the `new_actor`; `op(id)` and `operations_of(actor)` query the log,
and `OpOutcome::new_actors()` lists created or revived actors. All of it is in the snapshot.

## Explanations

`explain_pair(a, b)` returns a `PairVerdict` (`same_actor`, `kept_apart{op}`, `rejected`,
`no_shared_evidence`, `below_join_threshold`, `not_sufficient_alone`,
`insufficient_cohesion`, `review_limit`, `unknown_source`), the direct link with per-evidence
strength, population and discount, and the strongest path inside the actor (links or analyst
pins). `explain_actor` returns members, cohesion (with the weakest member), a maximum
spanning tree of evidence, constraints, lineage and text. Every field is serde-serialisable.

## Campaigns

Activity carrying a theme (vulnerability, payload family, or payload or callback digest)
joins the campaign with the same theme and the "same hands": the same source, a shared
artifact, an identifying tool (not in `common_tools` and seen on ≤ `max_tool_sources`
sources) or the same actor. Otherwise it starts a campaign. A gap longer than
`quiet_gap_secs` (7 days) ends a campaign at `tick`. Matching activity within
`resume_horizon_secs` (180 days) resumes it, with a `Resumption` record and a
`campaign_resumed` event; beyond the horizon, a new campaign starts. A `CampaignView` gives
start, end or ongoing, targets, techniques, tools and actors with roles from the furthest
stage reached (scanner, exploiter, operator), plus the originator.

An activity also joins other candidate campaigns (up to `max_campaigns_per_activity`, 3) when
it has at least `extra_join_min_evidence` (2) kinds of same-hands evidence with them; only the
best match takes its themes. Campaigns that share a theme, are active within `quiet_gap_secs`
of each other and have `merge_min_evidence` (2) kinds of evidence in common (artifact, actor,
identifying tool) merge, after a multi-campaign join and at every `tick` (at most
`max_merge_checks` pairs): the earlier campaign survives, the other emits `campaign_ended`,
its actors are announced in the survivor (`campaign_actor_joined`), it is listed in
`merged_from`, and `campaign(id)` / `resolve_campaign(id)` follow the old identifier. Merging
and taking apart judge a campaign by the same thing, what its participants contributed: a tool
or payload that only a source turned away by `max_participants` brought is shown on the
campaign and does not merge it with another. (Where a participant's contributions are not all
kept, the record's sets count instead and the merged campaign is never taken apart.)

**Undoing merges.** A merged campaign keeps what each original had (its *strands*). After an
analyst operation or its undo, and at every `tick`, a campaign whose strands no longer have
`merge_min_evidence` kinds of evidence in common (an actor was split, a tool turned out to be
common) is taken apart: the parts get their old identifiers back and `campaign_split` is
emitted. Activity since the merge stays with its source's strand. What an analyst merged
stays together whatever the evidence says, also after a split has taken every source of the
survivor's own strand. A campaign with a forgotten (expired) source is left as it is. Each
participant records what it contributed (at most `campaign.max_participant_entries` = 16 of
each kind), from which the parts are recomputed. `campaign.max_participants` holds in every
recomputed record; what it leaves out is counted.

**Withdrawn evidence.** An activity that *joined* a campaign (no merge) leaves it when the tie
is withdrawn: at a `tick`, the participants are grouped by what still ties them (same actor, a
shared artifact, an identifying tool). The group with the originator (else the earliest) keeps
the campaign; each other group moves to a campaign of its own (`campaign_split` with the new
identifier in `split_off`), or is only taken out when it gave the campaign no theme and takes
part in another. What left remembers where it was and goes back when a tie returns (an undo,
for instance), its identifier then resolving. Both directions are judged by the same grouping
of what each participant contributed, never by the sets of a campaign as a whole, and only
those the grouping ties back return. A campaign that others left, or were taken out of, keeps
no tool, payload, product, flaw, decoy group or technique that only they brought (its themes
excepted), as long as what the remaining participants contributed is complete. Passes without
input therefore come to rest; a chain of merges, each made possible by the one before, takes
a tick each. Left alone: a campaign with a forgotten source,
a participant whose facts were not all kept, participants beyond the cap, or anything an
analyst operation names (a `MergeCampaigns`, or sources set apart); and nothing is withdrawn
while re-clustering is owed (`settle` first).

### `campaign_split`: what a consumer must do

```json
{"seq":97,"at":1767225601000,"type":"campaign_split","campaign":"cmp_000001","split_off":["cmp_000002"],"cause":{"by":"settle"}}
```

* `campaign`: the campaign that was divided. It keeps its identifier.
* `split_off`: the campaigns taken out of it (one or more). Each is either an identifier that
  ended earlier with `campaign_ended` because it had been merged into another campaign (it
  is revived, and `resolve_campaign` returns it again), or an identifier no earlier event has
  named (`split_campaign`, for which no `campaign_started` is emitted).
* `cause`: `{"by":"settle"}` at a tick, when the evidence no longer ties the parts;
  `{"by":"analyst","op":…}` for `split_campaign`, or for another operation (an actor split,
  say) that removed the tie; `{"by":"undo","op":…}` for an undo.

For `campaign` and for every entry of `split_off`, a consumer must:

1. Create the campaign if it does not know it, and reopen it if it had recorded it as ended
   or absorbed. `Clusterer::campaign(id)` gives its state now (`ongoing`, `start`, `end`,
   `last_seen`, themes, actors with roles, `merged_from`). A revived campaign that was quiet
   before the merge is reported ongoing until a tick ends it again.
2. Replace its stored membership with `campaign(id).actors`: actors that moved are no longer
   in `campaign`. No `campaign_actor_joined` is emitted for a split.
3. Forget any alias it keeps from a `split_off` identifier to another campaign.

`campaign_ended` for an identifier whose `resolve_campaign` is another identifier means "now
part of that one": a merge, or the undo of a `split_campaign`. Re-read the campaign it
resolves to (no other event announces the returned sources). Apply events in `seq` order: an
identifier can end, return with `campaign_split` and end again.

## Source expiry

`expire()` (or `Command::Expire`) forgets sources not seen for `limits.source_ttl_secs`
(180 days; 0 disables), at most `max_expired_per_call` per call, least recently seen first:
their index postings, links and state go, and they leave the populations of the values they
held (the Count-Min sketch too). The next `settle` scores anew the links of those left with a
value that now weighs more, and forms links that the crowd had kept from forming; a value that
had saturated (reached its posting cap, so nobody was listed) is listed again once its
population is under the cap, from the sources that still hold it. An actor left without sources is retired with
status `expired` (its final membership digest still allows revival); an actor that keeps
members is re-clustered under its identifier. Each affected actor gets a lineage record and an
`actor_split` event with no children and cause `expiry`. Sources named by an analyst
operation in force are kept. Campaign participation is kept as history. Call it after
`maintain()`.

## Seeded populations

A new deployment has seen nobody, so a popular tool's defaults link its first users until
`settle` takes them apart. `seed_populations` (or the journaled `Command::Seed`) adds
populations known from elsewhere to what is counted here:

```json
[{"kind": "tool_identity", "value": "curl/8.5.0", "sources": 4000},
 {"kind": "tls_client", "digest": "255cf5d3e0c9159c2c5049792eb1cf87", "sources": 900}]
```

`value` is canonicalised as an observation's would be; `digest` is what `populations` of
another deployment exports (never the values). Seeding a value again replaces its number; 0
takes it away. At most `limits.max_indexed_values` seeds; behaviour sketches can be seeded by
digest only. Seeds are part of the snapshot.

## Actor profile

`profile(actor, wordlists)` derives sources with first/last seen and class, active hours
with a time-zone hint from the quietest 6-hour window, fingerprints seen with their
population, tooling, word-list overlap of credential digests, targets, techniques and a
sophistication summary. It is recomputed on demand and never stored.

## Change events

Every state change is a `ChangeEvent { seq, at, type, …fields }` (flat JSON, `type` in
snake_case). Those caused by clustering carry `cause: {"by": "evidence" | "settle" |
"analyst" | "undo", "op"?}`, so alert rules can match fields directly.

| `type` | Fields |
|---|---|
| `actor_created` | actor, sources, split_from, cause |
| `actor_revived` | actor, sources, cause |
| `source_joined` | actor, source, previous, cause |
| `actors_merged` | survivor, absorbed, size, cause |
| `actor_split` | parent, children, parent_retired, cause |
| `actor_review_required` | actor, size, limit |
| `link_established` | a, b, strength, classes, transitive |
| `campaign_started` | campaign, themes, actors, started |
| `campaign_actor_joined` | campaign, actor, role |
| `campaign_resumed` | campaign, quiet_secs, actors, resumed_at |
| `campaign_ended` | campaign, last_seen |
| `campaign_split` | campaign, split_off, cause |
| `analyst_operation` | op, action, author, reason |
| `analyst_undo` | op, undone, author, reason |
| `capacity_limit` | limit, source, detail |

```json
{"seq":42,"at":1767225601000,"type":"actors_merged","survivor":"act_000003","absorbed":["act_000007"],"size":5,"cause":{"by":"evidence"}}
```

## Persistence

`ClusterStore` keeps the last snapshot (versioned JSON, `SNAPSHOT_FORMAT`) and a journal of
`JournalEntry { at, command }`. `recover` restores the snapshot and replays the entries with
the clock pinned to each entry's processing time, so the recovered state is identical
(tested on another clock). `restore` refuses a malformed snapshot: wrong format, a sketch
shape different from the configuration, inconsistent actor membership, link keys or
adjacency, unsorted postings. It then trims to the configuration it is given, whatever wrote
the snapshot: evidence per source, sources (the longest unseen forgotten first; analyst-named
ones are kept, also when the cap is then exceeded), links per source, indexed values, retired actors, lineage, and the campaign caps.
What that changes in actors is reported by the next `settle` or `tick`. The snapshot format is
unchanged (`SNAPSHOT_FORMAT` 1): the fields added since (seeds, departed campaigns, owed
re-scoring) are optional, and a snapshot written by the previous version of this crate is
loaded by `tests/snapshot.rs`. A database-backed store implements the five trait methods.

## Configuration

`ClusterConfig` is versioned (`schema: 1`, free `revision`), uses
`deny_unknown_fields` with defaults per section, and is checked by `validate()` (ranges, NaN,
the "never alone" invariants). Run `cargo run --example default_config` to print every
default as JSON. Sections: `honeytoken`, `artifact`, `fingerprint`, `behaviour`,
`infrastructure` (strength plus discount per kind, class caps), `clustering` (join,
transitive, cohesion, store, review), `campaign`, `limits`, `sketch` (Count-Min width and
depth), `output` (identifier prefixes, singleton events).

## Hostile input and limits

Every limit is explicit in `limits`: items per observation (256), value length (1 MiB),
values per source (512, evidence entries and behaviour sketches together: the least recently
seen weak value is evicted first, then the least recently seen value no other source holds; a
source holding only strong, shared values refuses new ones), sketches per source (8, the
oldest replaced), links per source (128, weakest evicted), evidence pairs per link (64),
candidates per observation (4096), indexed values (2 M; singletons forgotten first, then the sketch answers), postings
per value (capped at the discount's zero point), region size (5000), sources (5 M; new ones
refused), activity strings, campaigns, participants, operations, lineage and notes. There is
no `unwrap`, `expect` or unchecked indexing on input-derived data. Property tests feed
arbitrary bytes, invalid UTF-8, empty values, NaN priors, internal kinds and random analyst
operations, and check the invariants after every step. A 20 000-value spray from one source
and an 800-source crowd sharing everything stay within the caps (tests/caps.rs).

What campaign limits drop is counted in `stats().counters`: `campaign_facts_dropped` (values
refused by `campaign.max_entries` or `max_participant_entries`),
`campaign_participants_dropped` (sources turned away by `max_participants`, also when parts
are recombined) and `campaigns_evicted` (`max_campaigns`). Nothing is logged: the caller
exports the counters.

## Performance (tests/benchmark.rs)

The synthetic population has 1 500 background scanners on public tooling, common scripts
and public payloads, plus 40 planted actors (2–8 sources each) that rotate addresses but keep
rare fingerprints, private payloads, scripts and honeytoken chains. Common file names and
public payloads act as hard negatives. Results: 1 888 observations, pairwise **precision
1.000, recall 0.948**, asserted ≥ 0.98 and ≥ 0.85. Run time is 4.2 s in release and about
25 s in a debug build. Cost concentrates in the cold start: until common values reach their
discount thresholds, they form large temporary actors, with regions of up to about 290
sources in the first 800 observations and 1–2 sources after.

## Verified against a real system, and assumed

Nothing here is calibrated on real traffic.

* **Assumed:** every default strength, discount range, class cap and threshold. They encode
  the ordering in docs/06 §6 and the "never alone" rules; they are not measured. The benchmark
  population is synthetic and marked UNVERIFIED in its header.
* **Assumed:** the sketch shape (32 hashes in 8 bands, shingle 2), the timing histogram, the
  7-day quiet gap and the 180-day resume horizon, the time-zone heuristic, and role mapping
  by stage.
* **Verified by tests:** the mechanisms themselves (combination, eligibility, discounting,
  cohesion against chaining, determinism, constraint precedence, exact undo, lineage,
  campaign lifecycle, caps, snapshot and journal fidelity). The test files are listed below.

## Known gaps

* Order-insensitivity holds only while no cap has evicted anything: evidence, link,
  candidate and index caps are history-dependent by nature, and `maintain` depends on when it
  runs.
* Source expiry takes a source out of the populations it was counted in; a source the index
  had no room to list stays counted (an overcount only weakens links), and behind a
  saturated value the sketch is decremented once per source that held it, so its estimate
  stays an upper bound only while evidence eviction did not drop the key first. Campaign
  participants keep forgotten sources. An expired source that comes back starts from scratch.
  Expiry emits no new event kind: consumers see `actor_split` with no children.
* Activity tools count toward "same hands" by their `tool_identity` population; send the tool
  as evidence too.
* Withdrawal is judged per campaign from what each participant contributed: it does not see
  that an activity would *today* join another campaign than the one it stayed in, it does not
  re-run `max_campaigns_per_activity`, and a tie through any single artifact, identifying
  tool or actor keeps participants together. Merges made by a version that kept no strands
  cannot be taken apart. A campaign keeps at most 65 strands; what it absorbs beyond that
  stays. Resumption records are divided by time, so both parts may list one.
* Nothing here calls `expire` on a schedule: the worker stage must (after `maintain`).
* Evicted weak evidence stops creating new links, but links already stored keep their
  evidence pairs as history.
* A restore under smaller caps decides by age (and by strength for links), not by what a
  history under those caps would have kept. When nothing else can be forgotten, it drops the
  oldest values to fit.
* A restore under a lower `max_retired_actors` scans the retired index once for every actor it
  removes, so its time grows with the square of the number removed (seconds for tens of
  thousands).
* Cold start: without seeds, common values link sources temporarily and `settle` corrects
  this as counts grow. No seed list ships with the crate: populations are a measurement, to
  be taken from a deployment (`populations`), never written from memory.
* Count-Min sizing is the operator's job (width ≥ 10× the distinct values expected). The
  store is snapshot plus journal, not a random-access state store; one engine per process.
* Consumers: rsh-workers applies `campaign_split` and merges to the stored campaigns and their
  members and stores aliases from absorbed identifiers (its README); rsh-api and the console
  show only what is stored.
* `rsh-base` is untouched.

## Tests

`cargo test` runs: unit tests (38); `links` (17: each evidence kind links correctly and not
incorrectly, a public fingerprint across 1 000 sources links nobody, discounting, priors,
infrastructure never alone); `clustering` (8: chain vs clique, ID stability, lineage, drift,
order permutation proptest); `analyst` (10); `campaigns` (4); `caps` (11); `campaign_caps`
(2: `max_participants` and the drop counters through splits and undo); `merge_evidence_caps`
(3: a merge resting on many payloads, tools or artifacts survives the next tick);
`merge_pins` (2: what an analyst merged stays together); `undo_exact` (5: undoing operations
in any order gives back the earlier campaigns, as properties and fixed cases); `snapshot`
(5, one of a previous-version snapshot); `withdrawal` (9: activity leaves a campaign and
returns, a tool that only a turned-away source brought merges nothing, and a property that
passes without input come to rest, also at small participant caps, with saved cases in
`tests/withdrawal.proptest-regressions`); `retention` (5: expiry and populations, trimming at restore, seeds through export,
journal and snapshot); `campaign_ops` (8: merges undone by evidence and by an analyst, nested merges, splits,
conflicts, snapshot and journal, and random operations checking that no activity is lost or
counted twice); `benchmark` (1: precision and recall on the synthetic population); `props`
(7, one a replay of a case CI found, whose seed is kept in `tests/props.proptest-regressions`);
plus the doctest.
