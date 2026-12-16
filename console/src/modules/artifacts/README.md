# Artifacts module

Files, scripts, webshells and payloads captured on decoys (docs/05 §2.7, workflow W6): hashes,
static analysis, sandbox, family, indicators, sightings, safe download and sharing with CTI
partners. **Artifacts are malware**: the console never renders or opens captured content.

## Pages

| Route                | Page            | What it shows                                                                                                                                                                                                                                                  |
| -------------------- | --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/artifacts`         | `ArtifactsPage` | Artifact list (query, sort, API export), verdict, family, capabilities, sightings, whether the bytes are held.                                                                                                                                                 |
| `/artifacts/:sha256` | `ArtifactPage`  | Tabs in the URL (`tab=`): overview (hashes with copy, identity, family, origin with links to decoys, sources and the actors using them, safe download, sharing), static analysis, indicators, sandbox, sightings (links to sessions, decoys, parent artifact). |

Path helpers: `artifactPaths` in `paths.ts` (`list`, `listQuery(q)`, `artifact(sha256, tab?)`,
`actorsBySource(ip)`), built on `paths.artifacts`, `paths.artifact` and `paths.actors` with
`encodeURIComponent`.

## Operations used

All four operations of the `artifacts` API module: `listArtifacts`, `getArtifact`,
`createArtifactArchive`, `shareArtifact`. Also `getListFields` (catalog) and `downloadObject`
(through `useDownloadHref`, on the `href` of an archive record).

- **Safe download**: `createArtifactArchive` with a reason (10–1000), an optional case reference
  and an optional own password (sent once, never stored in the console); the 202 record names the
  archive; its `href` is saved as an attachment whose name is derived from digests, never from an
  attacker-chosen name. Disabled, with the reason, without `evidence.download` or when the
  platform does not hold the bytes.
- **Sharing** (outward-facing): a confirmation dialog that says what leaves the organisation,
  the partner identifier, the TLP marking, the reason, optionally the sample (only with
  `evidence.download` and held bytes), `If-Match` with the artifact's entity tag. The API's
  refusals (not a partner, marking too high, no CTI platform: "nothing was sent") show in the
  dialog. `shareArtifact` declares no `approval_required`, so no `createApproval` flow.
- Indicators, fetch-and-run URLs, sighting details and names are text only (never links).

## Illustrative (mock)

`mock.ts` is UNVERIFIED. The world carries no samples, so it builds 36 artifacts from six generic
templates: families named `illustrative-*`, indicators in documentation ranges and `.example`
names, sightings on world sessions that reached payload delivery. Every seventh artifact (from
index 6) has no bytes held. Artifact 0 carries the hostile fixtures. Two illustrative partners
(`national-cert` up to amber with samples, `sector-isac` up to green without). The CTI connector
is off by default like the API's (`artifactsMock({ cti: 'enabled' })` for tests). The shared
`downloadObject` mock does not serve archive digests, so tests spy on `transport.fetchFile`.

## Gaps

- The contract lists no CTI partners: the identifier is typed (a `listShareDestinations`
  operation would allow a picker).
- `ArtifactWithAnalysis` carries no actor ids and no extracted malware configuration; actors are
  reached through the sources (`address:` filter of the actors list), configuration through the
  indicators, fetch-and-run chains, persistence and embedded-credential kinds.
- No operation lists or revokes archives and shares on their own (the page shows the last 20).
- Reuses `ListView`/`useListUrlState` from `../credentials/` and `ReasonDialog`/`useOperation`
  from `../actors/` (candidates for `src/components/`).
