# Module `world` (docs/05 §2.10)

World builder: fictional organisations (the inputs of `rsh-world`), their consistency check,
content generation through a job queue, and an exportable fact sheet per persona. Status:
`complete`.

## Operations

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listWorlds` | `GET /api/v1/worlds` | `data.read` | `ListSpec` over `WorldDefinition::fields`, default sort `organisation`. |
| `createWorld` | `POST /api/v1/worlds` | `deception.manage` | Structural validation (`validation_failed`), then the world rules (`policy_violation`). Slug unique (`already_exists`). |
| `getWorld` | `GET /api/v1/worlds/{id}` | `data.read` | Definition, last check, generated content, last 10 jobs, personas claiming it. ETag. |
| `replaceWorld` | `PUT /api/v1/worlds/{id}` | `deception.manage` | `If-Match`. Slug immutable. Refused while the definition or a persona claiming the world has an error-level finding. |
| `checkWorld` | `POST /api/v1/worlds/{id}/check` | `data.read` | Rules over the definition and every claiming persona, plus the builder checker over generated content; recorded and audited (`world.check`). `blocking` = an error-level finding. |
| `generateWorldContent` | `POST /api/v1/worlds/{id}/content` | `deception.manage` | Body `{kinds?, refresh_to?, reason?}`. 202 with the queued `ContentJob`. Refused while the definition's rules find an error. With `rsh-world` installed the job also creates the world's honeytokens (below). |
| `getPersonaFactSheet` | `GET /api/v1/personas/{id}/fact-sheet` | `data.read` | Everything the persona shows an attacker, decoys using it, persona-checker and world findings. Honey passwords only for `deception.manage`. Every read audited (`world.persona.fact_sheet`). |

## Safety rule: a world never contains a real person or a real domain (tests in `tests/mod_world.rs`)

`check.rs` applies these rules to the definition and to every persona that claims the world
(`persona.world.id` = world slug or id):

- every domain (domains, external domains, persona FQDN/DNS domain/forest, e-mail domains,
  certificate names, domain-shaped tokens in free text) must end in a reserved suffix
  (`WorldPolicy.reserved_suffixes`, default RFC 2606/6761 names) or be registered for deception
  (`registered_fictional_domains`);
- organisation, people and domain deny lists (`WorldPolicy.deny`) match on folded words;
- public ranges must be documentation ranges (warning) and never reserved space; the private
  supernet must be private.

Error-level findings of the definition and personas refuse `createWorld`, `replaceWorld` and
`generateWorldContent`. Any error-level finding, including the builder's findings on generated
content and `unknown_world` for a persona claiming an unregistered world, refuses deployment:
`world::ensure_deployable` is called by `setDecoyLifecycle` (→ active), `replaceDecoy`
(persona change on a deployed decoy), `rotateDecoy`, `setDecoyVulnPacks`,
`applyCampaignTemplate` (`activate`) and `publishDesiredState`. Builder findings do not lock
the definition, so it stays fixable.

Generated content that farm nodes use is kept in the profiles bucket, with its size in the
record, and published at a node's next pull. A frozen world with an error-level finding is
never listed in a node catalogue.

## Honeytokens of a world (`tokens.rs`, tests in `tests/it/node_delivery.rs`)

The builder leaves a slot wherever a secret belongs. A job of the `rsh-world` engine
(`WorldEngine`) fills every slot between generation and freeze, so the frozen world the nodes get
holds no `{{token:…}}`:

- Values come from the honeytoken minter (`dyn TokenMinter`), one token per slot: `password` →
  `credential` (user name: the slot's account; also registered with credential intelligence),
  `password_hash`, `pre_shared_key`, `snmp_community`, `ssh_private_key` → `config_secret` of the
  matching class, `api_key` → `api_key`, `url` → `url`, `canary_email` → `dns_name` (planted as
  `contact@<name>`). A descriptor of the class is preferred; else the kind's default, except
  for password hashes and private keys, where a job fails without one (a value of another form
  would give the decoy away). The development minter (`dev-*`) has no such class and its
  synthetic value is planted.
- A token's identifier is derived from the world and the slot: generating the same definition
  again takes the stored values (same frozen bytes, no second set). A `retired` token is replaced
  by a new one at the next generation.
- No two tokens hold the same value: a trip is attributed by value, and a descriptor can have few
  placements (the keyring minter gives two identifiers with one placement number the same value).
  A value another token holds is passed over for the slot's next identifier; after 512 the job
  fails and names the descriptor.
- The frozen world shows every value in clear. It is registered as built from something marked
  before it is stored, so `downloadObject` of the `frozen_sha256` that `getWorld` names takes
  `credentials.cleartext` and is recorded as a reveal. The nodes get it through their own route.
- Each token has `tags` / `campaign` `world:<slug>` and a placement per decoy that serves it: the
  persona stands for the slot's host (`facts.world_host`, else the host's names) or one of its
  content roots names the tree, shell or mailbox. A token no decoy serves has a placement without
  one. Decoys are tied when the job runs and, for decoys deployed later, when the deployment
  gate passes them (`ensure_deployable`: activation, publication).
- The job fails, and keeps nothing, when the frozen content would hold a `{{token:` marker or a
  `$synthetic-hash$` value (the marker of `rsh-world`'s test minter), or when the minter is not
  configured (`not_configured`) or has no descriptor of a needed class. A store that refuses also
  fails the job and nothing is delivered, but the tokens stored before it refused stay and the
  next build takes them.
- Audit: one `world.honeytokens` record per job (counts, new token identifiers), before any write.
- Canary mail domains must be registered in `[world.policy] registered_fictional_domains` (or be
  reserved names), else the check reports them and the world is not delivered.

Not verified: no minted value was tried against a real service, and `contact@<name>` as a canary
address is an assumption (the name resolving trips the DNS token).

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn Repository<Stored<WorldDefinition>>` | `memory_repo` | the API's store |
| `dyn Repository<WorldCheck>` | `MemoryRepository` | the API's store |
| `WorldPolicy` (reserved suffixes, registered fictional domains, deny lists) | RFC 2606/6761 suffixes, empty deny lists | deployment configuration (deny lists maintained by the team) |
| `dyn WorldChecker` | `RecordedChecker` (returns the builder's recorded findings) | `rsh-world` `check` over the frozen world |
| `dyn ContentQueue` | `MemoryContentQueue` | `WorldEngine` (`backend::StoreBackend::install_world_engine`); an outside builder must fill token slots itself |
| `dyn Repository<tokens::WorldToken>` | `memory_repo` | the API's store |

## Assumptions

- `WorldDefinition` mirrors the `rsh-world` inputs (`WorldSpec`, sector/country packs, seed);
  domain and range rules are this module's, not captured from the builder.
- Personas refer to their world by slug (persona validation allows only slug characters).

## Gaps

- Slug uniqueness is checked by a scan (a race between two creates is possible).
- Deny lists are exact folded word sequences; no fuzzy or transliterated matching.
- Kill-switch republication of the desired state deliberately skips the world gate (it only
  withdraws exposure).
- `checkWorld` regenerates without tokens: its findings include a warning for every slot.
- A decoy that comes to use a world through a change of its persona or of the decoy itself is tied
  to the tokens at the next publication or generation, not by that change.
- A persona that matches no host of the world but takes collections with `*` gets no token tied.
- Tokens of slots a changed definition no longer has stay `active`.
- Token placements are not removed when a decoy is retired or changes persona.
- The text of a minter that is unavailable goes into the job's `error`, which `data.read` reads.
- Tying a stored token to decoys and adding its placements writes no audit record of its own.
- Tying runs inside the deployment gate, under the lock a kill switch also takes; how long it
  takes on PostgreSQL was not measured.
- Without a descriptor of their class, pre-shared keys and SNMP communities take the default
  `config_secret` descriptor, whose form may give the decoy away.
