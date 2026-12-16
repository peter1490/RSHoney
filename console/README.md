# RSHoney console

The security team's web interface to RSHoney (docs/05). This directory holds the shell, the
design system, the investigation components, a data layer generated from the API contract
(`../schemas/openapi.json`), a mock of that contract, and two finished modules: **Overview** and
**Sessions** (search and session view). The other fourteen modules are routed placeholders, so
module teams can build them in parallel, each in its own folder. See
[CONTRIBUTING.md](CONTRIBUTING.md).

```sh
npm install
npm run dev          # http://localhost:5173, mock API, development sign-in
npm run gen:api      # regenerate src/api/generated/ from ../schemas/openapi.json
npm run lint         # ESLint (typescript-eslint strict, react-hooks 7, jsx-a11y), 0 warnings allowed
npm run typecheck    # tsc -b, strict + noUncheckedIndexedAccess
npm test             # Vitest + Testing Library (jsdom)
npm run build        # type-check, then Vite production build into dist/ (refuses mock or dev sign-in)
npm run format:check # Prettier
npm run check:module -- <module>   # tests, lint and type errors of one module folder
```

Node 22 or later. Runtime dependencies: React 19, React Router, TanStack Query, Recharts and
lucide-react. Dev dependencies add Ajv (JSON Schema validation of the mock, never shipped).

## Layout

| Path                 | What                                                                                                                                                                                                                                                                                                                                                                                                                           |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/api/generated/` | Generated from the contract (committed): schema types, operation types, the `OPERATIONS` table, role matrix, `contract.json` for validation                                                                                                                                                                                                                                                                                    |
| `src/api/`           | `ApiError`, the transport interface, the HTTP transport, TanStack Query hooks, access decisions, downloads, secrets, session-expiry signal                                                                                                                                                                                                                                                                                     |
| `src/api/mock/`      | Mock transport (same interface, contract-validated), the seeded world (`world/`, cross-module records in `world/shared.ts`), the object store and `downloadObject` handler (`objects.ts`), hostile fixtures, `system` handlers; module handlers live in `src/modules/<id>/mock.ts`                                                                                                                                             |
| `src/app/`           | Shell (sidebar, top bar, global search, time-range picker, user menu), routes built from module folders, runtime selection, sign-in and status pages, `paths.ts` (every URL of every module, `entityPath`), `apiLinks.ts` (API `href` → page)                                                                                                                                                                                  |
| `src/auth/`          | `AuthProvider` (`whoAmI`, `usePermission`, `useOperationAccess`), OIDC PKCE adapter, development adapter, `RequireAuth`                                                                                                                                                                                                                                                                                                        |
| `src/design/`        | Tokens (light and dark), global CSS, `ThemeProvider`                                                                                                                                                                                                                                                                                                                                                                           |
| `src/components/`    | Button, TextInput, Textarea, Field, Select, Checkbox, Tabs, Dialog, MenuButton, Toast, Badge family, Card, StatTile, EmptyState, ErrorState, Skeleton, Pagination, Page, CopyButton, Banner, ConfirmDialog, ReasonDialog, ChangeError, FieldErrors, KeyValues, When, Stepper, LoadMore, ListEditor, `useOperation`; `access.tsx` (Gate, GatedButton) and `approval.tsx` (the shared two-person presentation), imported by path |
| `src/investigation/` | DataTable, QueryBar, ListView (with `useListUrlState`), RawBytesViewer, ByteDiffViewer, HttpExchangeView (and replay frame pairing), SessionTimeline, TerminalReplay, JsonTree, TimeSeriesChart, BarList, AttackMatrix (and `attackMatrixOf`), EntityLink                                                                                                                                                                      |
| `src/lib/`           | Pure helpers: bytes, SHA-256, HTTP/1.x parser, byte diff, VT terminal, query language, formatting, time ranges, CSV export, hooks                                                                                                                                                                                                                                                                                              |
| `src/modules/`       | Registry (16 modules, 5 groups), discovery (`routes.tsx`, `mock.ts` by glob), placeholder page, `overview/`, `sessions/`                                                                                                                                                                                                                                                                                                       |
| `build/`             | `productionGuard` Vite plugin and its test                                                                                                                                                                                                                                                                                                                                                                                     |
| `scripts/`           | `gen-api.mjs` (the generator), `module-check.mjs`                                                                                                                                                                                                                                                                                                                                                                              |
| `src/test/`          | Test setup, `testRuntime` / `renderApp` / `renderWithProviders`, the link crawler and reference walker (`crawl.ts`, `references.ts`, `linkTargets.ts`)                                                                                                                                                                                                                                                                         |

## Public API sketch (what module pages use)

```ts
// Data (src/api): typed by operation id, from the contract
useApiQuery(id, args | null, options?)            // { data, error: ApiError, … }
useApiInfiniteList(id, args, { limit })           // { rows, total, fetchNextPage, hasNextPage, … }
useApiMutation(id, { invalidates? })              // never retried; refetches the module on success
useSecretMutation(id)                             // { reveal, result, clear }: memory only
useDownload(); useDownloadHref(); useExport()     // API download operations and exports only
etagOf(row); isAccepted(result); rangeParams(range); invalidateModules(qc, modules)
transport.call(id, { path, query, body, ifMatch, signal }) → { status, body, etag }

// Context
useAuth(): { status, identity: WhoAmI, signIn, signOut, decide, decideOperation }
usePermission(p): { allowed, mode, reason, needsGrant }; useOperationAccess(id); useCan(p)
useTimeRange(); useToast(); useSearchParamState(); useSetSearchParams(); useTableUrlState()

// Components
<DataTable label rows columns rowKey manualSort exportMenu selectable onRowActivate … />
<QueryBar value onSubmit fields savedSearches … />  <ErrorState error onRetry />
<RawBytesViewer bytes label />  <HttpExchangeView request response />  <SessionTimeline transactions />
<TerminalReplay events label />  <JsonTree value label />  <EntityLink kind id label? />
<ListView … /> <OperationListView operationId search … />  <ConfirmDialog … />  <ReasonDialog … />
<ApprovalNeeded approvalId what />  <ApprovalStatus approval />   // @/components/approval

// Links (src/app/paths.ts)
paths.*; entityPath(kind, id); consolePathOf(apiHref)
```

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

## Verified and not verified

Verified by tests in this directory:

- Generated contract up to date with `../schemas/openapi.json` (digest check).
- HTTP transport: URL building and path encoding, bearer token, problem documents, 412 versus
  428, 429 `Retry-After`, 202 records, 401 and sign-in redirects, abort, network errors.
- Mock: every handled read answers a schema-valid response; 401, 400, 403 (`forbidden`,
  `grant_required`), 428, 412, 422 like the API; "not mocked" for missing handlers; module
  ownership; determinism, documentation ranges, `.example` names, no clock reads.
- Access decisions from `whoAmI` (direct, named grant with expiry and revocation, two-person),
  never granting what `whoAmI` does not report.
- OIDC PKCE adapter with fakes: S256 challenge, state check, origin and window filtering,
  sanitised provider errors, HTTPS-only provider, tokens never in storage or the URL.
- Session expiry: one redirect to sign-in, back to the same URL, no loop.
- Mutations never retried; secrets held in memory only and dropped on navigation; the secret
  operation list matches the contract.
- Downloads only through `downloadObject`, as inert attachments; no blob URL while viewing bytes.
- Hostile fixtures (markup, `javascript:` URLs, traversal, bidi file names, injections, terminal
  escapes) render as text in every session tab and in search results; pivots quote values.
- Production guard (`tooling/productionGuard.test.ts`) and a clean production bundle.
- Overview figures agree with the session searches their tiles link to.
- No dead ends across modules (`src/app/links.test.tsx`): every identifier a mock answer names
  resolves in the module that owns it, every link a crawled page shows leads to a record its
  target page finds, and `entityPath` / `consolePathOf` lead every kind with a page to a record.
- Every file a mock produces (case evidence packages, report outputs, sample archives, disclosure
  packages) downloads through the one `downloadObject` handler, under its access rule.

Not verified against a real system:

- **All mock data is illustrative** (`src/api/mock/world/wire.ts` is marked `UNVERIFIED — not
captured from a reference system`). Documentation address ranges only, `.example` names, every
  mocked HTTP response carries `X-Mock-Data: illustrative` and no `Server` header, credential
  secrets are redacted.
- The mock's order of checks (401, 400, 403, 428, body) and its refusal of unknown query
  parameters are assumptions about the API.
- Session action permissions come from the description of `runSessionAction`, not from a
  machine-readable field.
- OIDC against a real provider (discovery, pop-up callback, refresh) has not been exercised.
- **Accessibility:** no automated axe or browser end-to-end run.

## Known gaps

- Every module has pages; the placeholder routes remain for a module folder without `routes.tsx`.
- Tokens live in memory only: a reload asks to sign in again (no silent renewal).
- No streaming helper for `x-rsh-stream` operations (`streamSessions`, the live feed).
- Session detail shows what `getSession` returns: no attribution reasons, enrichment, custody
  record or reference responses, so the reference diff tab was dropped.
- Compressed HTTP bodies are shown as bytes, not decompressed.
- No end-to-end browser tests.
