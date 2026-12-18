# Artifacts module

Files, scripts, webshells and payloads captured on decoys (docs/05 §2.7, workflow W6): hashes,
static analysis, sandbox, family, indicators, sightings, safe download and sharing with CTI
partners. **Artifacts are malware**: the console never renders or opens captured content.

## Pages

| Route                | Page            | What it shows                                                                                                                                                                                                                                                  |
| -------------------- | --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/artifacts`         | `ArtifactsPage` | Artifact list (query, sort, API export), verdict, family, capabilities, sightings, whether the bytes are held.                                                                                                                                                 |
| `/artifacts/:sha256` | `ArtifactPage`  | Tabs in the URL (`tab=`): overview (hashes with copy, identity, family, origin with links to decoys, sources and the actors using them, safe download, sharing), static analysis, indicators, sandbox, sightings (links to sessions, decoys, parent artifact). |

Links (`src/app/paths.ts`): `paths.artifacts`, `paths.artifactsQuery(q)`,
`paths.artifact(sha256, tab?)`, `paths.actorsBySource(ip)`.

## Operations used

The operations of the `artifacts` API module: `listArtifacts`, `getArtifact`,
`createArtifactArchive`, `shareArtifact`, `listShareDestinations`. Also `getListFields`
(catalog), `downloadObject` (through `useDownloadHref`, on the `href` of an archive record) and
`buildHuntQuery` (the "Hunt in SIEM" of the indicators tab, KQL and Lucene written by the API,
text to copy). The list has "Arrived" (channels) and "Media type" (hidden by default) columns.

- **Safe download**: `createArtifactArchive` with a reason (10–1000), an optional case reference
  and an optional own password (sent once, never stored in the console); the 202 record names the
  archive; its `href` is saved as an attachment whose name is derived from digests, never from an
  attacker-chosen name. Disabled, with the reason, without `evidence.download` or when the
  platform does not hold the bytes.
- **Sharing** (outward-facing): a confirmation dialog that says what leaves the organisation,
  the partner picked from `listShareDestinations` (name, kind, most restrictive marking, samples
  accepted, approval and agreement reference), the TLP markings that partner accepts, the reason,
  optionally the sample (only with `evidence.download`, held bytes and a partner that accepts
  samples), `If-Match` with the artifact's entity tag. A warning when no CTI connector is
  configured; an empty state when the configuration lists no partner; when the list cannot be
  read, the identifier is typed as before. The API's
  refusals (not a partner, marking too high, no CTI platform: "nothing was sent") show in the
  dialog. `shareArtifact` declares no `approval_required`, so no `createApproval` flow.
- Indicators, fetch-and-run URLs, sighting details and names are text only (never links).

## Illustrative (mock)

`mock.ts` is UNVERIFIED. The world carries no samples, so it builds 36 artifacts from six generic
templates: families named `illustrative-*`, indicators in documentation ranges and `.example`
names, sightings on world sessions that reached payload delivery. Every seventh artifact (from
index 6) has no bytes held. Artifact 0 carries the hostile fixtures. Two illustrative partners
(`national-cert` up to amber with samples, `sector-isac` up to green without). The CTI connector
is off by default like the API's (`artifactsMock({ cti: 'enabled' })` for tests). The archive is
registered in the mock's object store (`ctx.objects`), so the shared `downloadObject` handler
serves it (`src/api/mock/objects.test.ts`).

## Gaps

- `listShareDestinations` has no mock handler yet (the existing share tests type the partner
  identifier): in development the dialog shows the typed fallback.
- `ArtifactWithAnalysis` carries no actor ids and no extracted malware configuration; actors are
  reached through the sources (`address:` filter of the actors list), configuration through the
  indicators, fetch-and-run chains, persistence and embedded-credential kinds.
- No operation lists or revokes archives and shares on their own (the page shows the last 20).
- Uses the shared `OperationListView`/`useListUrlState` (`src/investigation/ListView/`) and
  `ReasonDialog`/`useOperation` (`src/components/`).
