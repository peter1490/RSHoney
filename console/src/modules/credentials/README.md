# Credentials module

Credential intelligence for the security team (docs/05 §2.6, workflow W2): what attackers tried,
against which decoys, which tried names exist in the corporate directory, which planted honey
credentials were used, and the two-person validity check (decision D7).

## Pages

| Route                       | Page                | What it shows                                                                                                                               |
| --------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `/credentials`              | `AttemptsPage`      | Attempts (query, sort, API export), breakdowns by decoy and by service over the loaded rows.                                                |
| `/credentials/attempts/:id` | `AttemptPage`       | One attempt: keyed hash, links to the same secret / name / source elsewhere, the audited reveal, the validity-check request.                |
| `/credentials/patterns`     | `PatternsPage`      | Spraying, brute force, stuffing, default credentials, reuse; `?pattern=` opens one with its user names, hashes and evidence.                |
| `/credentials/directory`    | `DirectoryPage`     | Directory matches with privileged / executive / service flags, an account filter in the URL, and the API export for the identity team (W2). |
| `/credentials/honey`        | `HoneyPage`         | Every planted honey credential (ignores the time range) with its uses.                                                                      |
| `/credentials/validity`     | `ValidityPage`      | Validity-check requests as the API reports them (needs the named grant; not requested without it).                                          |
| `/credentials/validity/:id` | `ValidityCheckPage` | One request: reason, state, refusal, result; approve or reject as the second person (If-Match, optional comment).                           |

Links (`src/app/paths.ts`): `paths.credentials`, `credentialAttempt(id)`,
`credentialAttemptsQuery(q)`, `credentialPatterns`, `credentialPattern(id)`, `credentialDirectory`,
`credentialDirectoryQuery(q)`, `honeyCredentials`, `validityChecks`, `validityCheck(id)`.

## Operations used

All eleven operations of the `credentials` API module (and `buildHuntQuery` of the sessions module): `listCredentialAttempts`,
`getCredentialAttempt`, `revealCredentialSecret` (only through `useSecretMutation`: memory only,
never cached, dropped on hide or navigation), `checkCredentialValidity`, `listDirectoryMatches`,
`listHoneyCredentials`, `listCredentialPatterns`, `listValidityChecks`, `getValidityCheck`,
`approveValidityCheck`, `rejectValidityCheck`. Also `getListFields` (catalog of each list).

Secrets: passwords appear as keyed hashes everywhere. The reveal takes no reason of its own: the
API records it under the caller's named grant, whose reason and expiry the confirmation shows. The
revealed secret is shown as text in rsh-credintel's form (`type`): a password's clear text, or its
bytes in hex when not UTF-8; a challenge and response (scheme, hex values, the offline-cracking
line); a hash (scheme, text or hex); an offered public key (algorithm, fingerprint, key in hex).
The older `kind` form is still read; anything else shows as JSON text.

The directory matches page shows the "Spelling variant" strength (`format_variant`), and each
match has its own "Hunt" (`buildHuntQuery` with `directory_match`, KQL and Lucene written by the
API); "Hunt the loaded matches" still writes one hunt over every loaded match in the console.

Validity checks: no operation says whether a deployment enabled them, so the pages never claim
they are on. A request while they are off gets the API's refusal (422 `policy_violation`); an
approval in a deployment without a checker records `refused/no_checker`, and the page says that
nothing was checked. None of these operations declares `approval_required`, so no `createApproval`
flow is involved; the two-person rule is the module's own approve/reject.

## Illustrative (mock)

`mock.ts` is UNVERIFIED: attempts are derived from the world's session material; passwords come
from a short generic list; keyed hashes are `fakeSha256` of the seed and the password (they differ
from the sessions mock's per-transaction hashes); patterns are recomputed with simple rules
(≥3 user names from one source = spraying, ≥3 decoys and ≥2 sources = reuse); directory rows come
from the catalog's illustrative directory; four honey plantings. `credentialsMock({ validity })`
builds the mock with checks `off` (default), `refusing` or `checking` for tests.

## Gaps

- `CredentialAttempt` carries no product; breakdowns are by decoy and service over loaded rows,
  not server-side aggregates (no aggregation operation).
- `HoneyCredential` has no "used against a production system" flag; the page shows uses only.
- No operation reports whether validity checks are enabled.
- Lists use the shared `OperationListView` / `useListUrlState` (`src/investigation/ListView/`);
  dialogs use `ReasonDialog` and `useOperation` (`src/components/`). `ResultText` stays here.
