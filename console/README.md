# RSHoney console

The security team's web interface to RSHoney (docs/05). This directory holds the shell, the
design system, the investigation components, a mock data layer, and two finished modules:
**Overview** and **Sessions** (search and session view). The other fourteen modules are routed
placeholders, so module teams can build them in parallel. See [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
npm install
npm run dev          # http://localhost:5173, mock API, dev sign-in
npm run lint         # ESLint (typescript-eslint strict, react-hooks 7, jsx-a11y), 0 warnings allowed
npm run typecheck    # tsc -b, strict + noUncheckedIndexedAccess
npm test             # Vitest + Testing Library (jsdom)
npm run build        # type-check, then Vite production build into dist/
npm run format:check # Prettier
```

Node 22 or later. Runtime dependencies: React 19, React Router, TanStack Query, Recharts and
lucide-react. Nothing else.

## Layout

| Path                 | What                                                                                                                                                                                            |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/app/`           | Shell (sidebar, top bar, global search, time-range picker, user menu), routes, providers, sign-in and status pages, `paths.ts` (every URL)                                                      |
| `src/auth/`          | Role and capability matrix of docs/05 §4, `useAuth`, `usePermission`, `useCan`, dev and OIDC adapters, `RequireAuth`                                                                            |
| `src/api/`           | `ApiClient` interface, TanStack Query hooks (`queries.ts`), HTTP client, mock client, **swap point `index.ts`**                                                                                 |
| `src/design/`        | Tokens (light and dark), global CSS, `ThemeProvider`                                                                                                                                            |
| `src/components/`    | Button, IconButton, TextInput, Textarea, Field, Select, Checkbox, Tabs, Dialog, MenuButton, Toast, Badge family, Card, StatTile, EmptyState, ErrorState, Skeleton, Pagination, Page, CopyButton |
| `src/investigation/` | DataTable, QueryBar, RawBytesViewer, ByteDiffViewer, HttpExchangeView, SessionTimeline, TerminalReplay, JsonTree, TimeSeriesChart, BarList, AttackMatrix, EntityLink                            |
| `src/lib/`           | Pure helpers: bytes, SHA-256, HTTP/1.x parser, byte diff, VT terminal, query language, formatting, time ranges, CSV/JSON export, hooks                                                          |
| `src/modules/`       | Module registry (16 modules, 5 groups), placeholder page, `overview/`, `sessions/`                                                                                                              |
| `src/test/`          | Test setup and `renderApp` / `renderWithProviders` helpers                                                                                                                                      |

## Public API sketch (what module pages use)

```ts
// Data: one hook per API call, cached and deduplicated by TanStack Query
useOverview(window); useSessionSearch(params); useSession(id); useObject(sha256); useDownloadObject();
useSessionAction(id); useSavedSearches(scope); useCreateSavedSearch(scope); useGlobalSearch(term);
useDecoys(); useActors(); useArtifacts(); useAlerts(w); useCredentialAttempts(w); useHoneytokens(); useTokenTrips(w)

// Context
useTimeRange(): { spec, range: { from, to, label }, now, setSpec, refresh }
useAuth(): { user, status, signIn, signOut, decide }; usePermission(cap): { allowed, mode, reason }; useCan(cap)
useToast(): { show({ title, description?, tone? }) }
useSearchParamState(key, fallback, { replace? }); useSetSearchParams(); useTableUrlState(stateKey, columns, defaultSort)

// Components
<DataTable label rows columns rowKey selectable onRowActivate exportName stateKey … />  // 100k rows, URL state
<QueryBar value onSubmit fields savedSearches onSaveSearch … />
<RawBytesViewer bytes label highlights fileName />  <ByteDiffViewer reference decoy … />
<HttpExchangeView request response view onViewChange />  <SessionTimeline transactions selectedId onSelect />
<TerminalReplay events label />  <JsonTree value label />  <TimeSeriesChart …/>  <BarList …/>  <AttackMatrix …/>
<EntityLink kind id label? />
```

## Configuration (Vite environment variables)

| Variable                   | Default       | Meaning                                                 |
| -------------------------- | ------------- | ------------------------------------------------------- |
| `VITE_RSH_API`             | `mock`        | `http` uses the REST client against `VITE_RSH_API_BASE` |
| `VITE_RSH_API_BASE`        | `/api/v1`     | Base path of the admin API                              |
| `VITE_RSH_AUTH`            | `dev`         | `oidc` uses the backend-for-frontend adapter            |
| `VITE_RSH_ENVIRONMENT`     | `development` | Shown in the top bar; `production` forces OIDC sign-in  |
| `VITE_RSH_MOCK_SEED`       | `20261214`    | Seed of the generated data                              |
| `VITE_RSH_MOCK_SESSIONS`   | `25000`       | Number of generated sessions (100k works)               |
| `VITE_RSH_MOCK_LATENCY_MS` | `180`         | Simulated latency (0 in tests)                          |

## Verified and not verified

Verified by tests in this directory:

- Role matrix, capability decisions and role-aware navigation.
- Sign-in redirect and return.
- URL state for every view and filter (query, sort, columns, tab, transaction, time range).
- DataTable at 100,000 rows: virtualised, under 3 s in jsdom.
- RawBytesViewer at 1 MB.
- HTTP parsing, chunked decoding, byte diff, terminal emulation, query language.
- Mock dataset determinism; consistency between overview figures and searches.

Not verified against a real system:

- **All mock data is illustrative** (`src/api/mock/wire.ts` is marked `UNVERIFIED — not captured
from a reference system`). It uses documentation address ranges only (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and `.example` names. Every mocked HTTP response
  carries `X-Mock-Data: illustrative`. Passwords are masked.
- **REST paths** in `src/api/http/httpApi.ts` and the **auth endpoints** (`GET /auth/me`,
  `GET /auth/login?return_to=`, `POST /auth/logout`) are assumptions. They await the backend's
  OpenAPI description.
- **Event fields** beyond docs/06 §2 (`rshoney.transaction`, `rshoney.capture.*_sha256`,
  `rshoney.decoy.product`) are assumed.
- **Action gating** where docs/05 §4 is silent: lab replay requires `download_evidence`; watchlist
  requires `read`.
- **Accessibility:** no automated axe or browser end-to-end run. Accessibility relies on
  jsx-a11y lint, role-based tests and manual review.

## Known gaps

- OIDC is a seam (adapter plus redirect contract), not an implementation.
- Fourteen modules are placeholders.
- No live feed or streaming transport.
- Compressed HTTP bodies are shown as bytes, not decompressed.
- No end-to-end browser tests.
