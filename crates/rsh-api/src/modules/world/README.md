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
| `generateWorldContent` | `POST /api/v1/worlds/{id}/content` | `deception.manage` | Body `{kinds?, refresh_to?, reason?}`. 202 with the queued `ContentJob`. Refused while the definition's rules find an error. |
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

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn Repository<Stored<WorldDefinition>>` | `memory_repo` | the API's store |
| `dyn Repository<WorldCheck>` | `MemoryRepository` | the API's store |
| `WorldPolicy` (reserved suffixes, registered fictional domains, deny lists) | RFC 2606/6761 suffixes, empty deny lists | deployment configuration (deny lists maintained by the team) |
| `dyn WorldChecker` | `RecordedChecker` (returns the builder's recorded findings) | `rsh-world` `check` over the frozen world |
| `dyn ContentQueue` | `MemoryContentQueue` | `rsh-workers` job running `rsh-world` generate/refresh, freezing the result |

## Assumptions

- `WorldDefinition` mirrors the `rsh-world` inputs (`WorldSpec`, sector/country packs, seed);
  domain and range rules are this module's, not captured from the builder.
- Personas refer to their world by slug (persona validation allows only slug characters).

## Gaps

- Slug uniqueness is checked by a scan (a race between two creates is possible).
- Deny lists are exact folded word sequences; no fuzzy or transliterated matching.
- Kill-switch republication of the desired state deliberately skips the world gate (it only
  withdraws exposure).
