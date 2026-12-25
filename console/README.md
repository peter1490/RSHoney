# RSHoney console

The security team's web interface to RSHoney (docs/05). This directory holds the shell, the
design system, the investigation components, a data layer generated from the API contract
(`../schemas/openapi.json`), a mock of that contract, and the sixteen modules of docs/05, each in
its own folder (`src/modules/<id>/`). See [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
npm install
npm run dev          # http://localhost:5173, mock API, development sign-in
npm run gen:api      # regenerate src/api/generated/ from ../schemas/openapi.json
npm run lint         # ESLint (typescript-eslint strict, react-hooks 7, jsx-a11y), 0 warnings allowed
npm run typecheck    # tsc -b, strict + noUncheckedIndexedAccess
npm test             # Vitest + Testing Library (jsdom)
RSH_CONSOLE_TIMING=1 npm test   # the same, with the time limits of three tests held too
npm run build        # type-check, then Vite production build into dist/ (refuses mock or dev sign-in)
npm run format:check # Prettier
npm run coverage     # write COVERAGE.md: each API operation and the page that calls it
npm run a11y         # axe-core on every route and dialog of the mock, in a real browser
npm run layout       # every route of the mock at four window sizes, in a real browser
npm run check:module -- <module>   # tests, lint and type errors of one module folder
```

Node 22 or later. Runtime dependencies: React 19, React Router, TanStack Query, Recharts and
lucide-react. Dev dependencies add Ajv (JSON Schema validation of the mock) and axe-core
(accessibility rules, MPL-2.0; tests and check scripts only). Neither is in the bundle.

## Layout

| Path                 | What                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/api/generated/` | Generated from the contract (committed): schema types, operation types, the `OPERATIONS` table, role matrix, `contract.json` for validation                                                                                                                                                                                                                                                                                                              |
| `src/api/`           | `ApiError`, the transport interface, the HTTP transport, TanStack Query hooks, access decisions, downloads, secrets, session-expiry signal                                                                                                                                                                                                                                                                                                               |
| `src/api/mock/`      | Mock transport (same interface, contract-validated), the seeded world (`world/`, cross-module records in `world/shared.ts`), the object store and `downloadObject` handler (`objects.ts`), hostile fixtures, `system` handlers; module handlers live in `src/modules/<id>/mock.ts`                                                                                                                                                                       |
| `src/app/`           | Shell (sidebar, top bar, global search, time-range picker, user menu), routes built from module folders, runtime selection, sign-in and status pages, `paths.ts` (every URL of every module, `entityPath`), `apiLinks.ts` (API `href` → page)                                                                                                                                                                                                            |
| `src/auth/`          | `AuthProvider` (`whoAmI`, `usePermission`, `useOperationAccess`, `restore`), OIDC PKCE adapter (pop-up sign-in; silent renewal by refresh token or a hidden `prompt=none` frame), development adapter, `RequireAuth`                                                                                                                                                                                                                                     |
| `src/design/`        | Tokens (light and dark), global CSS, `ThemeProvider`                                                                                                                                                                                                                                                                                                                                                                                                     |
| `src/components/`    | Button, ActionLink, TextInput, Textarea, Field, Select, Checkbox, Tabs, Dialog, MenuButton, Toast, Badge family, Card, StatTile, EmptyState, ErrorState, Skeleton, Pagination, Page, CopyButton, Banner, ConfirmDialog, ReasonDialog, ChangeError, FieldErrors, KeyValues, When, Stepper, LoadMore, ListEditor, `useOperation`; `access.tsx` (Gate, GatedButton) and `approval.tsx` (the shared two-person presentation), imported by path               |
| `src/investigation/` | DataTable, QueryBar, ListView (with `useListUrlState`), RawBytesViewer, ByteDiffViewer, HttpExchangeView (and replay frame pairing), SessionTimeline, TerminalReplay, JsonTree, TimeSeriesChart, BarList, AttackMatrix (and `attackMatrixOf`), EntityLink, HuntDialog / HuntButton (SIEM hunt written here) and ApiHuntButton (written by the API, `buildHuntQuery`), FidelityGate                                                                       |
| `src/lib/`           | Pure helpers: bytes, SHA-256, HTTP/1.x parser, bounded body decompression (`decompress.ts`), byte diff, VT terminal, query language, formatting, time ranges, CSV export, indicators (`indicators.ts`), SIEM hunt queries (`hunt.ts`), hooks                                                                                                                                                                                                             |
| `src/modules/`       | Registry (16 modules, 5 groups), discovery (`routes.tsx`, `mock.ts` by glob; a registry module without pages fails at start-up), one folder per module                                                                                                                                                                                                                                                                                                   |
| `build/`             | `productionGuard` Vite plugin and its test                                                                                                                                                                                                                                                                                                                                                                                                               |
| `scripts/`           | `gen-api.mjs` (the generator; a `application/…+json` request body, e.g. TAXII, keeps its media type as `bodyMediaType`), `module-check.mjs`, `coverage.mjs` (writes [COVERAGE.md](COVERAGE.md)), `live-sweep.mjs` and `live-flows.mjs` (the console in Chrome against a running API, see below; `live-browser.mjs` and `live-app.mjs` are their shared parts), `a11y.mjs` and `layout.mjs` (the console on its mock in Chrome; `mock-app.mjs` starts it) |
| `src/test/`          | Test setup, `testRuntime` / `renderApp` / `renderWithProviders`, the link crawler and reference walker (`crawl.ts`, `references.ts`, `linkTargets.ts`), the records of every route (`pages.ts`), the dialogs (`dialogs.ts`), the axe run (`axe.ts`, `a11ySweep.tsx`), a changed mock answer (`answers.ts`)                                                                                                                                               |

## Public API sketch (what module pages use)

```ts
// Data (src/api): typed by operation id, from the contract
useApiQuery(id, args | null, options?)            // { data, error: ApiError, … }
useApiInfiniteList(id, args, { limit })           // { rows, total, fetchNextPage, hasNextPage, … }
useApiMutation(id, { invalidates? })              // never retried; refetches the module on success
useApiStream(id, args | null, { onEvent | onBatch, batching?, onLagged? })
                                                  // x-rsh-stream: reconnects with backoff, bounded
                                                  // queue, batched delivery; { status, skipped, restart }
useSecretMutation(id)                             // { reveal, result, clear }: memory only
useNotConfigured(id, variant?)                    // what the server said it lacks, or null
outcomeUnknown(error); errorSentence(error)       // a change that may have been made; see below
ANSWER_TIMEOUT_MS; useOverdue(pending, ms)        // 35 s; "there is still no answer"
useDownload(); useDownloadHref(); useExport()     // API download operations and exports only
etagOf(row); isAccepted(result); rangeParams(range); invalidateModules(qc, modules)
transport.call(id, { path, query, body, ifMatch, signal }) → { status, body, etag }

// Context
useAuth(): { status, identity: WhoAmI, signIn, signOut, restore, canRestore, decide, decideOperation }
usePermission(p): { allowed, mode, reason, needsGrant }; useOperationAccess(id); useCan(p)
useTimeRange(); useToast(); useSearchParamState(); useSetSearchParams(); useTableUrlState()
useClock(); useNowTicking(); useEvery(ms, read)    // @/app/time: the time of day

// Components
<DataTable label rows columns rowKey manualSort exportMenu selectable onRowActivate … />
<QueryBar value onSubmit fields savedSearches … />  <ErrorState error onRetry />
<RawBytesViewer bytes label />  <HttpExchangeView request response />  <SessionTimeline transactions />
<TerminalReplay events label />  <JsonTree value label />  <EntityLink kind id label? />
<ListView … /> <OperationListView operationId search … />  <ConfirmDialog … />  <ReasonDialog … />
<ApprovalNeeded approvalId what />  <ApprovalStatus approval />   // @/components/approval
<HuntButton spec={() => HuntSpec} />  <ApiHuntButton subject={{ kind, id }} />  // KQL/Lucene to copy
<FidelityGate profile />  <ActionLink to disabled title />
useOperation(onStale).run(fn, success | (result) => success)  // e.g. "queued" for a 202
<ChangeError error label />; describeError(error); failureTitle(error, failed, unknown?)
<Button loading keepFocus />                      // busy, inert, and keeps the focus

// Links (src/app/paths.ts)
paths.*; entityPath(kind, id); consolePathOf(apiHref)
```

The time range holds no "now". What is shown as an age, a lease or an expiry reads
`useNowTicking()`, which moves while the page stays open; what stamps a request reads
`useClock()` when it is sent. Lint forbids the clock context outside `src/app`.

## Configuration (Vite environment variables)

| Variable                   | Default       | Meaning                                                                       |
| -------------------------- | ------------- | ----------------------------------------------------------------------------- |
| `VITE_RSH_API`             | `mock`        | `http`: the real API with single sign-on. Production builds always use `http` |
| `VITE_RSH_API_BASE`        | (empty)       | Same-origin prefix before the contract's paths (`/api/v1/…`), e.g. `/rsh`     |
| `VITE_RSH_ENVIRONMENT`     | `development` | Shown in the top bar (`development`, `staging`, `production`)                 |
| `VITE_RSH_MOCK_SEED`       | `20261214`    | Seed of the mock world                                                        |
| `VITE_RSH_MOCK_SESSIONS`   | `25000`       | Number of generated sessions                                                  |
| `VITE_RSH_MOCK_LATENCY_MS` | `180`         | Simulated latency (0 in tests)                                                |

A production build fails when `VITE_RSH_API` is not `http`, when `VITE_RSH_AUTH` is set to
anything but `oidc`, or when an output chunk contains the mock or the development sign-in.

Development server only: `RSH_DEV_API_PROXY=http://127.0.0.1:8081` (not a `VITE_` variable, so
it never reaches the bundle) makes `npm run dev` forward `/api`, `/healthz` and `/readyz` to a
running API, so the console and the API share an origin as they do when deployed.
`deploy/dev/demo/console.sh` (`just demo-console`) runs the console this way against the local
demo; sign in through the dev stack's Dex as `admin@rsh-dev.test` / `rshoney-dev-only`.

## Live contract check

`src/api/live.contract.test.ts` calls every list operation the modules' code names, through
the HTTP transport, against a running API, and validates each page against the contract. It is
skipped unless `RSH_LIVE_API` names the API's origin (loopback only, unless
`RSH_LIVE_API_ALLOW_REMOTE=1`):

```sh
RSH_LIVE_API=http://127.0.0.1:8081 RSH_LIVE_API_KEY_FILE=../deploy/dev/.run/api-key \
  npx vitest run --reporter=verbose src/api/live.contract.test.ts
```

Operations nested under a parent take the parent list's first id; a parent with no rows, and
operations behind a named grant (refused to API keys with the declared 403 `grant_required`),
are reported as warnings rather than checked. `just demo-e2e` runs it as one of its checks.

## The console in a browser, against a running API

Two scripts drive the installed Google Chrome headless over the DevTools protocol (Node's own
`WebSocket`: no dependency, nothing downloaded) against the local demo:

```sh
DEMO_COMPOSE_PROJECT=rsh-mine just demo-up && just demo-attack   # from the repository root
just demo-console                                                # keep running
cd console
node scripts/live-sweep.mjs admin,analyst,viewer,auditor         # read-only
node scripts/live-flows.mjs                                      # changes the demo's data
```

`live-sweep.mjs` signs in through the dev stack's Dex as each role and opens every route of the
route table, with real identifiers from the API, its tabs, the create forms, two links out of
each page and a well-formed identifier that names nothing. It reports, one line per page:
uncaught exceptions, console errors and warnings, refused or failed requests, request storms,
error boundaries and alerts, pages that never leave loading, empty pages, and values like
`undefined` or `NaN` in the text. What the server says it has not configured is a note. The few
accepted refusals are listed in the script, each with its reason. Options: `--only=<prefix>`,
`--no-links`.

`live-flows.mjs` clicks through what an analyst does (session search to replay, evidence
downloads, alert to acknowledged, a case with a legal hold set and lifted by two people, an
artifact, a report built and downloaded, retention, a kill switch engaged and released on the
web decoy by two people), checks each result through the API and each answer the pages got
against the contract. Run it on a demo you own. Name flows to run some of them.

Both accept loopback origins only and skip when there is no Chrome. Environment:
`RSH_SWEEP_CONSOLE`, `RSH_SWEEP_API`, `RSH_LIVE_API_KEY_FILE`, `RSH_SWEEP_PASSWORD`,
`RSH_SWEEP_CHROME`, and `RSH_SWEEP_SHOTS`, `RSH_SWEEP_REPORT` (the sweep),
`RSH_SWEEP_HTTP_PORT` (the flows). Nothing runs them in CI.

## Coverage of the API

[COVERAGE.md](COVERAGE.md) lists every operation of the contract with the pages that call it, or
the reason no page does (node-only calls, probes, TAXII, the firewall feed read, the assistant
reads). It is generated from the code. `src/app/coverage.test.ts` fails when an operation has
neither, when a reason is stale, or when the file is out of date: run `npm run coverage`.

## When the server cannot do something (`501 not_configured`)

The API answers `501 not_configured` when no adapter is behind an action. Nothing was done. It
also lists the capabilities it has not got (`listCapabilities`), with the operations each one
refuses. The console reads that list once per session (`src/app/shell/useCapabilityList.ts`) and
disables those actions, or the request variants named, before the first try, with the server's
own words. A `501` for something the list does not name is kept until the page is reloaded and
makes the console read the list again (`src/api/notConfigured.ts`). If the list cannot be read,
the first `501` tells, as before. Not configured is shown as neither "no permission" nor "no
data": no success is shown, and a list that cannot be read says so instead of showing no rows. In
development and tests, `createMockTransportFrom({ unconfigured })` takes capabilities away
(`src/api/mock/capabilities.ts`); a test compares its table with the server's
`crates/rsh-api/src/inventory.rs`.

## Accessibility

Checked with axe-core, two ways:

- In the unit tests (jsdom): every route with its tabs (`src/app/a11y.*.test.tsx`), and the
  dialogs of `src/test/dialogs.ts` (`src/app/a11y.dialogs.test.tsx`: the rules, the focus inside,
  the cancel event, the focus back on the button). jsdom has no layout, so colour contrast,
  scroll containers and target sizes are not judged there.
- In a real browser, both themes (`npm run a11y`): every route and tab, the same dialogs opened
  with Enter, kept by Tab and closed with Escape, and by keyboard alone the skip link, engaging
  a kill switch, opening a table row and moving between tabs.

The dialog list is kept by hand: it has the dialogs a button of a page or of one of its tabs
opens on the mock's first records. A dialog behind a row's menu, a selection or an earlier step
(the result shown after a change, undo, execute) is mostly not in it.

A page change moves the focus to the new page when it was lost with the old one, and says the new
title to a screen reader. **No screen reader was used**: what axe cannot judge (whether a name
says enough, whether the order of reading makes sense) has been checked by nobody.

`npm run layout` opens every route and tab at 1440×900, 1280×720, 1024×768 and 768×1024 and
reports what spills out of the window, is cut without an ellipsis, is squeezed to nothing or
overlaps in the top bar, and at the narrowest and the lowest size opens every dialog. Under
900 px the sidebar shows its icons only until it is opened. `--shots=<dir>` keeps a picture of
each. Phones are not a target (docs/05).

Both scripts need a Chrome or Chromium (`RSH_SWEEP_CHROME`; `RSH_SWEEP_CHROME_FLAGS` for what a
machine needs besides, such as `--no-sandbox` as root) and no running server: they start Vite on
the mock. Nothing runs them in CI.
A load that a change of the machine's network cut short (Chrome's `net::ERR_NETWORK_CHANGED`,
as when containers start or stop elsewhere) is done again and said; any other load that does not
finish is a finding, with what failed.

## Fields a server may not send

Some fields are optional in the contract: a server without the part behind them leaves them out,
and the page then shows nothing in their place. Shown when present: why retention is not enforced
(`not_enforced`), a decoy's rotation advice (`rotation` of its health entry), the campaign that
took an absorbed one in (`merged_into`), a node's lag behind the published generation and its
sessions in progress, why a version could not be compared (`version_unknown_reason`), where a
kill switch's notification is (queued is not delivered), and why a miss cannot be replayed
(`not_replayable`). Routes, suppressions, known scanners and maintenance windows say whether the
running engines act on them (`enforced`).

## When the answer to a change is lost

A change that gets no answer, a success that cannot be read or a server error may have been made.
It is reported as "Outcome unknown", never as "failed" or "refused" (`outcomeUnknown` in
`src/api/errors.ts`; `ChangeError`, `describeError` and `failureTitle` apply it). A refusal (4xx)
and `not_configured` changed nothing and read as before. A change is any operation that is not a
GET, except the POSTs that only read: `checkPersona`, `revealCredentialSecret` and
`revealHoneytokenValue` (a list kept by hand). The console never sends a change again by itself,
and its network message asks to retry a read only.

A change with no answer after 35 s says so, whichever control sent it: a notice above the page
(or in the open dialog) names the change, says the outcome is unknown and what to check first.
The control stays busy, since the request is still under way; if the answer arrives after all, a
message says what it was (`src/api/overdue.ts`).

The console assumes the API's default request timeout, 30 s (`RSH_API_REQUEST_TIMEOUT_SECS`). It
does not read the setting. Set it higher and the console gives up first: a release still being
executed is reported as stopped after 30 s, and a read is dropped after 35 s.

## Verified and not verified

Verified by tests in this directory:

- Generated contract up to date with `../schemas/openapi.json` (digest check).
- HTTP transport: URL building and path encoding, bearer token, problem documents, 412 versus
  428, 429 `Retry-After`, 202 records, 401 and sign-in redirects, abort, network errors, and a
  read that gets no answer (it fails after 35 s).
- A request is made when it is asked for: nothing is held while the browser is offline and sent
  later, and polling does not stop without saying so (`src/app/offline.test.tsx`).
- Mock: every handled read answers a schema-valid response (a read whose contract asks for one
  of several query parameters, such as `buildHuntQuery`, with one, and 400 without); 401, 400,
  403 (`forbidden`, `grant_required`), 428, 412, 422 like the API; "not mocked" for missing
  handlers; module ownership; determinism, documentation ranges, `.example` names, no clock
  reads.
- Access decisions from `whoAmI` (direct, named grant with expiry and revocation, two-person),
  never granting what `whoAmI` does not report.
- OIDC PKCE adapter with fakes: S256 challenge, state check, origin and window filtering,
  sanitised provider errors, HTTPS-only provider, tokens never in storage or the URL.
- Session expiry: one redirect to sign-in, back to the same URL, no loop.
- Mutations never retried; secrets held in memory only and dropped on navigation; the secret
  operation list matches the contract.
- Downloads only through `downloadObject`, as inert attachments; no blob URL while viewing bytes.
- Every change that gets no answer says so, and says it was answered when it is.
- Every detail route of the route table with a record of the mock: it shows the record, every
  tab opens without a failure or an unmocked call, and an identifier that names nothing says not
  found (`src/app/detailPages.test.tsx`). The records are invented.
- The session custody card and Lab replay tab, the API hunt dialogs, queued clustering requests,
  route rate limits and digests, window calendars and severity caps, structured revealed secrets
  and candidate `session_ids`, on mocks written from the contract and the handlers.
- Accessibility rules and keyboard paths, as described above.
- Honeypot tags (record, import, clear, the roles that may not) and the asset inventory (JSON and
  CSV upload, delete, the product mapping with its entity tag, a save over a change not seen),
  on mocks written from the handlers.
- What the pages say for optional fields that are present or absent, and for `enforced`.
- Hostile fixtures (markup, `javascript:` URLs, traversal, bidi file names, injections, terminal
  escapes) render as text in every session tab and in search results; pivots quote values.
- Production guard (`tooling/productionGuard.test.ts`) and a clean production bundle.
- Every operation of the contract has a page or a written reason (`src/app/coverage.test.ts`).
- `not_configured` disables the action and shows neither a success nor an empty list, with and
  without the capability list. The mock's capability table matches the server's source.
- Retention, legal holds, evidence of alerts and audit forwarding: the sentences of those pages
  are tested on mocks written from the handlers.
- A kill switch is shown in force only when every listed node confirms it in a current
  reading; node words the console does not know are shown as they are and counted as not
  applied. After a release is executed, the approval page shows what the switch says.
- An answer that does not say whether a change was made is reported as an unknown outcome, not
  as a failure. Tested on the shared components, and on engaging a kill switch, executing a
  release, the session actions, revoking a key, sending a delivery again, acknowledging several
  alerts and deleting several pins. Other pages use the shared components and have no test of
  their own for it.
- A page reopened on an old reading says "Reading again…" and raises no alarm until the read
  fails or ages. A tab looked at again reads the switches at once.
- A state the server did not confirm is not shown as done: a change stored but not published, a
  node that refuses its document or is leaving, an alerting configuration the engines refuse, a
  lab job nobody has taken (waiting, not running), a lab score (never a pass).
- Overview figures agree with the session searches their tiles link to.
- No dead ends across modules (`src/app/links.test.tsx`): every identifier a mock answer names
  resolves in the module that owns it, every link a crawled page shows leads to a record its
  target page finds, and `entityPath` / `consolePathOf` lead every kind with a page to a record.
- Every file a mock produces (case evidence packages, report outputs, sample archives, disclosure
  packages) downloads through the one `downloadObject` handler, under its access rule.

Verified against a running API (the local demo, one farm node and the workers, 23 December 2026),
by the live contract check and the two scripts above:

- Every list operation the modules call answers within the contract.
  (The contract has grown since: the honeypot tag and asset inventory pages were not part of
  this run.)
- Every route opens for an admin, an analyst, a viewer and an auditor; what a role may not read
  is said on the page and not asked for.
- Sign-in through Dex (discovery, pop-up, PKCE code exchange).
- The analyst flows of `live-flows.mjs`, the kill switch among them: the decoy stopped listening,
  an approval alone released nothing, and it listened again after the second person executed.

Not verified against a real system:

- **All mock data is illustrative** (`src/api/mock/world/wire.ts` is marked `UNVERIFIED — not
captured from a reference system`). Documentation address ranges only, `.example` names, every
  mocked HTTP response carries `X-Mock-Data: illustrative` and no `Server` header, credential
  secrets are redacted.
- The mock's order of checks (401, 400, 403, 428, body) and its refusal of unknown query
  parameters are assumptions about the API.
- A session kill switch is shown as over 24 hours after it was engaged: the console repeats the
  server's `SESSION_KILL_TTL`; the contract does not say it.
- Session action permissions come from the description of `runSessionAction`, not from a
  machine-readable field.
- OIDC: token refresh and `prompt=none` renewal have not been exercised against a provider, and
  Dex with fictional accounts is the only provider tried.
- Body decompression relies on the browser's `DecompressionStream` (gzip, deflate, deflate-raw;
  brotli only where the browser offers it) and has no test of its own.
- SIEM hunt queries (KQL, Lucene) assume ECS field names in the organisation's SIEM (the API's
  text for one session, artifact or directory match is shown as it comes).
- Custody, lab evidence, API hunt text, queued clustering, route limits and calendars: tested on
  mocks only, not against a running server. Their mock handlers are illustrative.
- Computed by the console for information, while the server decides: what a kill-switch release
  puts back, whether an address makes a decoy Internet-facing, and the template preview.
- `COVERAGE.md` is read from the source, not from a browser. A call inside a shared hook counts
  for every page that uses the hook, and it does not say which roles may use it there.
- Retention preview, evidence of alerts and audit forwarding: written from the handlers and
  tested on mocks, not against a running server, store or SIEM.
- Node content reports, leaving nodes, refused configurations, the lab's jobs, keys and
  results: tested on mocks written from the handlers, not against a running server, farm node or
  lab worker. The demo has no lab, twin farm, case tool, notification channel, cases of the CTI
  platforms or published intelligence: against the running API those pages were opened empty or
  as not configured; with records they have been opened on the mock only.
- The live run used one browser (Chrome) at one window size. The accessibility and layout checks
  used one browser engine (Chromium) on the mock; Firefox and Safari were not tried.
- No screen reader, no magnifier and no high-contrast mode were tried.
- Honeypot tags, the asset inventory and the optional fields above: seen on the mock and on
  altered mock answers only, never from a running server. The honeypot and inventory mocks are
  written from `fleet/tags.rs`, `exploits/imports.rs` and `csv.rs`; the CSV parser of the mock is
  not the server's.
- The file limits of the uploads (8 MB for an asset export, 1 MB for findings) are the console's
  own; the server's body limit was not read.

## Known gaps

- A server that does not send `not_enforced` leaves the retention page with what the console
  can infer. Who accepted a break of the audit log is only in the audit records.
- Silent renewal after a reload needs the deployed CSP to allow it: `frame-src` for the
  identity provider's origin, and `frame-ancestors 'self'` on `/oidc-callback.html`
  (`deploy/docker/console/sws.toml` sends `default-src 'none'` and `frame-ancestors 'none'`).
  Until then a reload falls back to one click on "Sign in" (a pop-up, usually without a prompt).
  Within a page's life, tokens are renewed with the refresh token when the provider issues one.
- No list of attribution reasons beyond the events' attribution blocks and matched routes.
- The product mapping is edited as one JSON text; there is no editor line by line, and the page
  shows its first 200 lines. The honeypot tag form lists the first 500 decoys.
- The session's lab evidence is read only: the lab replay is started from the session actions
  (`replay_in_lab`), and the reference bytes are compared with the decoy's HTTP answer of the same
  transaction only (other protocols show the reference bytes alone).
- No SIEM or EDR integration: the hunt dialogs show KQL and Lucene to copy (the API writes them
  for one subject; the directory page still writes the hunt over every loaded match itself), and
  the EDR pivot is copy buttons, not links.
- Requests queued for the clustering engine (merge, split, pins and their undo) are reachable
  only by identifier (`getClusterOperation`): the contract has no list of them. The actor page
  follows those made in the view (in the URL, `requests`), says that requests made elsewhere are
  not listed, and links to their audit records for a role that reads the audit log.
- A change with no answer is not given up: its control stays busy until the browser gives up.
- After a lost answer, only the kill switch, approval, alert and pin views and the saved
  searches read again by themselves. Elsewhere, reload the page to see what was done.
- The live scripts need a running demo and Google Chrome: nothing runs them in CI, and they
  cover the flows listed above only (no honeytoken, sharing, world, profile or administration
  change is driven).
