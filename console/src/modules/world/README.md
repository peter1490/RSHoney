# World (`src/modules/world`)

The fictional organisation behind the decoys (docs/05-admin-backend.md, world builder): define
it, check it, generate its content, and read each persona's fact sheet.

## Pages

| Route                 | What                                                                                                                                                                                                                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/world`              | Worlds (`q` through the API's world catalog, sort `w.sort`). "Create world" opens the creation dialog (name, slug, sector and country packs, size, public domains); after creation the new world opens.                                                                                                                                    |
| `/world/:id`          | Tabs (`tab`): **Definition** (an edit form saved with If-Match; `field=<path>` focuses the field named by a finding), **Consistency check** (runs `checkWorld`; each finding links to its field or persona), **Content** (`generateWorldContent`, 202 with the queued job; the job list), **Personas** (the personas claiming this world). |
| `/world/personas/:id` | The persona's fact sheet as a page, plus "Export fact sheet", which saves a fresh, audited read of the sheet as JSON.                                                                                                                                                                                                                      |

Links (`src/app/paths.ts`): `paths.worldList(q?)`, `paths.worldDetail(id, tab, field)`,
`paths.personaFactSheet(id)`. `fields.ts`: `fieldId(path)` (DOM id of a definition field) and
`personaOfPath`. List fields use the shared `ListEditor`.

## Operations

`listWorlds`, `createWorld`, `getWorld`, `replaceWorld` (If-Match), `checkWorld`,
`generateWorldContent` (202), `getPersonaFactSheet`. Core: `getListFields`.

## Findings at their field

A refusal (`policy_violation`, `validation_failed`) and the last check carry paths such as
`domains.0` or `products.1.vendor`. Each is shown under the input whose id is `fieldId(path)`.
Paths that match no input are listed above the form, and persona paths link to the fact sheet.
A 412 keeps the edits and offers "Reload (discard your edits)".

## Mock

`mock.ts` answers all seven operations from `fixtures.ts` (`UNVERIFIED — not captured from a
reference system`). Worlds come from the shared world's organisations (`.example` domains,
`198.51.100.0/24` and `10.0.0.0/8` ranges). The products come from that world's decoys.
`rules.ts` is a small port of the API's world rules (fictional domains, documentation ranges,
supernet, persona consistency), so refusals and checks behave like the API's. One world,
"Harbour Point Analytics", carries `HOSTILE` strings: its notes fail the rules and its CA name
is a template string. Honey passwords in a fact sheet are `[redacted]` unless the caller holds
`deception.manage`, like the API.

## Gaps

- Persona ids here are derived from decoy ids by this module. They do not match the fleet
  mock's persona ids, which needs a shared mock store.
- The fact sheet has no export format in the contract. Export is a fresh read saved as JSON.
- `ContentKind` values are taken from the contract's type: no operation publishes them.
- A role without `deception.manage` sees the definition disabled. Following a finding link
  scrolls to the field but cannot focus a disabled input.
- No delete or archive of a world exists in the contract.
