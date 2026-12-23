# Building a console module

How to add or change a module page without stepping on other teams. Overview
(`src/modules/overview/`) and Sessions (`src/modules/sessions/`) are the reference
implementations. Copy their patterns.

## The files a team owns

A module team owns one folder, `src/modules/<module>/`, and nothing else:

| File          | What                                                                           |
| ------------- | ------------------------------------------------------------------------------ |
| `routes.tsx`  | Default export `{ routes }`: React Router routes relative to the module's path |
| `data.ts`     | Every API call the pages make, as hooks over the typed transport               |
| `mock.ts`     | Default export `defineMock(ctx => …)`: handlers for the module's operations    |
| `*Page.tsx` … | Pages, module components, CSS Modules                                          |
| `*.test.tsx`  | Tests, next to what they test                                                  |

Modules are discovered with `import.meta.glob`: every module of the registry has a folder with a
`routes.tsx`, and a registry entry without one stops the console at start-up (there is no
placeholder page). The mock finds `mock.ts` the same way. Adding or finishing a module needs no
edit outside its folder: no route table, no registry flag, no shared mock file.

Shared code lives in `src/components/` (design system), `src/investigation/` (investigation
views), `src/lib/` (pure helpers) and `src/api/` (contract, transport, hooks). Use it instead of
local copies (see [Shared components](#shared-components)). If something is missing, propose it
there with tests, as one small change. Do not edit another module's folder, and do not import
from one: a module imports only from the shared layers and `src/app/paths.ts`. The registry entry (`src/modules/registry.ts`: title, icon, group,
`apiModules`, optional `permissions`) already exists for all sixteen modules.

## Adding a page

1. **Routes.** Create `src/modules/<module>/routes.tsx`. Lazy routes give each page its own
   chunk:

    ```tsx
    import type { ModuleRoutes } from '../types';

    const routes: ModuleRoutes = {
        routes: [
            {
                index: true,
                lazy: async () => ({
                    Component: (await import('./HoneytokensPage')).HoneytokensPage,
                }),
            },
            {
                path: ':id',
                lazy: async () => ({
                    Component: (await import('./HoneytokenPage')).HoneytokenPage,
                }),
            },
        ],
    };
    export default routes;
    ```

    The shell wraps them in `RequireModule`, which applies the registry's `permissions`.

2. **Paths.** Build every link with `paths.*` / `entityPath(kind, id)` from `src/app/paths.ts`,
   never a literal URL. It is the one place for routes: one flat `paths` object (module roots
   such as `paths.fleet`, and helpers such as `paths.killSwitch(id)` or
   `paths.casesWithItem('alert', id)`), every parameter encoded with `encodeURIComponent`. Links
   that carry a value to another module are written and parsed there (`parseAttach`,
   `parsePushed`, `parseSessions`). Add a route to `paths` when you add a page, and add its kind
   to `entityPath` when it is the page of one record. Use `withGlobalParams(to, location.search)`
   so links keep the time range. API `href`s (search hits, call-outs, evidence links) go through
   `consolePathOf()` from `src/app/apiLinks.ts` (`PAGE_OF_READ` maps each read of one record to
   its page kind): the console never navigates to an API URL.
3. **Page skeleton.** Use `<Page>` and `<PageHeader title description actions breadcrumbs>`.
   Show `ErrorState` (with `onRetry`) on failure, `EmptyState` when there is nothing, and
   `Skeleton` / `SkeletonText` with fixed heights while loading. `ErrorState` already renders an
   operation the mock or the API does not offer yet as an explicit "Not available yet" state.

## Data

The contract is `../schemas/openapi.json`. `npm run gen:api` turns it into
`src/api/generated/` (committed; a test fails when it is older than the schema): the types of
every schema (`@/api/schemas`), every operation (`Operations`) and a runtime table
(`OPERATIONS`: method, path, parameters, body, success statuses, error codes, ETag, paging,
declared access). Never write an API type by hand: import it from `@/api/schemas`.

### Calling an operation

Pages never call the transport. They call the hooks of their `data.ts`, which wrap these:

```ts
// A read: cached under a stable key, refetched when its module changes.
useApiQuery('getSession', { path: { id } });
useApiQuery('getSession', id ? { path: { id } } : null); // null: do not run yet

// A list paged by cursor: rows of every loaded page, the API's total, fetchNextPage().
const r = useApiInfiniteList(
    'searchSessions',
    { query: { q, sort, ...rangeParams(range) } },
    { limit: 100 },
);

// A change. Never retried. On success the operation's module is refetched (or `invalidates`).
const m = useApiMutation('runSessionAction');
await m.mutateAsync({ path: { id, action: 'watch' }, body: {} });
```

Arguments are `{ path, query, body, ifMatch, signal }`, typed per operation: a wrong field or a
missing required parameter is a type error. Results are `{ status, body, etag }`. Failures are
`ApiError` (`@/api`): `code` (the API's problem code), `status`, `detail`, `fieldErrors`,
`retryAfterSeconds`, and getters such as `isNotFound`, `isForbidden`, `isPreconditionFailed`,
`isRateLimited`, `isUnavailable`. Reads retry transient failures (network, 429 honouring
`Retry-After`, 502–504) at most twice. Mutations are never retried: a destructive or
outward-facing call happens once per user action.

The one transport (`src/api/http/httpTransport.ts`) adds the same-origin base path from
`VITE_RSH_API_BASE`, the bearer token held in memory by the sign-in adapter, `redirect: manual`,
`no-referrer`, problem documents mapped to `ApiError`, ETags and abort signals. The API uses
bearer tokens, not cookies, so there is no CSRF token to send.

### ETags and If-Match

Reads of revisioned objects carry an entity tag (`result.etag`, or `meta.etag` inside a row; use
`etagOf(row)`). Pass it back on changes: `mutateAsync({ path, body, ifMatch: etag })`.

- **412** (`isPreconditionFailed`): someone changed it since you read it. Refetch, show the new
  version, let the user retry. Never resend blindly.
- **428** (`isPreconditionRequired`): you sent no `If-Match`. A bug in the page.

### 202 records

Operations that start work answer **202** with a record of it (`isAccepted(result)`). Show what
the record says (`done` or `queued`, and what was created) and refetch later; do not wait in the
page. Session actions are the reference: `SessionActions.tsx`.

### Approvals

A permission held in `two_person` mode (exposure, egress or twin policy) is allowed by
`usePermission` with the reason "A second person must approve". The API answers such a change
with **409 `approval_required`** (`isApprovalRequired`): file the request with `createApproval`
and show it as pending. Approvals are executed by the requester after a second person approves
(`approveApproval`, then `executeApproval`); a stale object answers `approval_stale`.

Show such a change the same way everywhere, with `@/components/approval`:

- `ApprovalNeeded({ approvalId, filed, what })` for a 409 `approval_required`: the change waits
  for a second person, with links to the approval page and the approvals inbox;
- `ApprovalStatus({ approval })` for a filed request (`ApprovalView`): its state, kind, requester,
  expiry and page;
- `ApprovalRequest({ kind, objectId, change, what })`, a reason and "Request approval", or
  `useFileApproval()` / `useApprovalAccess(kind)` to file a request from your own form;
- `APPROVAL_KIND_LABEL` / `APPROVAL_KIND_PERMISSION` name each kind and the permission the API
  checks before filing it.

The second person decides on the approval page of the Administration module
(`paths.approval(id)`), never in your module.

### Paging and exports

List operations page by opaque cursor (`next_cursor`), `limit` up to 500. `useApiInfiniteList`
handles it; show a "Load more" button, not page numbers. Exports of every matching row go
through the API (`useExport(id, args, 'csv' | 'jsonl', baseName)`): they are audited and use the
catalogue's exported fields. Pass `exportMenu` to `DataTable` to replace its export of the rows
on screen.

### Streams

Operations marked `x-rsh-stream` (today `streamSessions`, the live feed) are read with
`useApiStream(id, args, { onEvent | onBatch, batching, onLagged })`, never with `useApiQuery`:
events go to `onEvent` one by one, or to `onBatch(events, skipped)` at most every
`batching.intervalMs` (250 ms by default; one render per batch, the back-pressure a busy feed
needs), already parsed by a bounded parser (line and event size caps; malformed frames dropped and
counted) and narrowed to the contract's types, and never enter the query cache. The hook returns
the stream's state (`status`: `connecting`, `open`, `retrying`, `stopped`; `error`; `lagged`, the
events the API dropped because the console read too slowly; `malformed`; `skipped`, the events
the console dropped because more than `batching.maxQueued` (2000) waited for one batch) and
`restart()`. It
reconnects with capped backoff and jitter after a close, a network failure, a 5xx or 429
(`too_many_streams` included, honouring `Retry-After`), stops on 401 (the session-expiry flow takes
over), 400 and 403, and closes on unmount or when `args` change (`null` disconnects). Keep what a
page shows from a stream in a bounded buffer, and show `lagged`, `skipped` and `too_many_streams`
to the user.
Mock streams are `streams: { streamSessions: (req, ctx, out) => … }` in a module's `mock.ts`:
`out.event(name, data)`, `out.after(ms, fn)` on the mock's stream clock, `out.close()`.

### Search fields

The fields of a list operation come from the API (`getListFields`, see `useListFields` in
`sessions/data.ts`), not from a list in the page. Build filters with `quoteValue()`, never by
concatenating user or attacker text. The API refuses a bad filter with `invalid_filter` and field
errors carrying positions: show them (see `SessionsSearchPage.tsx`).

### Downloads and secrets

- Files leave the API only through its download operations: `useDownload('downloadObject', …)`
  or `useDownloadHref(href)` for an evidence link. They are saved as attachments
  (`application/octet-stream`, sanitised name), never opened. Captured bytes a page holds (replay
  frames) cannot be saved: show them with `RawBytesViewer` / `HttpExchangeView`.
- Operations that return a secret (API keys, node credentials, webhook secrets, honeytoken
  values, clear-text credentials; the list in `src/api/secrets.ts` is checked against the
  contract) are called only with `useSecretMutation(id)`: the answer stays in the component's
  memory, never in the query cache, and is dropped on navigation. Never store a token, cookie or
  secret in `localStorage`, `sessionStorage`, the URL, a log or an error message.

### Mock handlers

`npm run dev` runs on the mock transport: the same `Transport` interface, keyed by operation id,
with handlers contributed by each module's `mock.ts`. A module may only answer operations of
its registry `apiModules`; two answers for one operation are an error at start-up.

```ts
import { defineMock, listPage, problem } from '@/api/mock/kit';

export default defineMock((ctx) => {
    const store = seedHoneytokens(ctx.world, ctx.seed); // deterministic, no clock
    const spec = {
        catalog: HONEYTOKEN_CATALOG, // the fields the API publishes for listHoneytokens
        fields: { name: (t) => t.name, kind: (t) => t.kind },
        freeText: (t) => [t.name],
        id: (t) => t.id,
    };
    return {
        handlers: {
            getHoneytoken: (req) => {
                const t = store.get(req.path.id);
                if (!t) problem('not_found', 'no such honeytoken');
                return { status: 200, body: t, etag: t.etag };
            },
            listHoneytokens: (req) => listPage(req, [...store.values()], spec),
        },
        catalogs: { listHoneytokens: HONEYTOKEN_CATALOG },
    };
});
```

**One mock world.** Records more than one module shows come from one seeded world,
`ctx.world` (`src/api/mock/world/`): sessions, decoys, actors, token trips, and in
`world/shared.ts` personas, profile versions, artifacts, alerts, cases, kill switches and their
approvals (the file's header says which module owns and which reads each). Build your records
from it instead of inventing identifiers, so a link from another module lands on a record your
mock knows. World objects are immutable; keep what changes in your `defineMock` closure (one
per transport). Two tests keep it so (`src/app/links.test.tsx`): every identifier an answer
names (typed prefixes, profile references, artifact digests) must resolve with the read of the
module that owns it (`src/test/references.ts`), and every link a rendered page shows must lead
to a record its target page finds (`src/test/crawl.ts`, the page reads in
`src/test/linkTargets.ts`). A new page of one record adds its read to `linkTargets.ts`.

**Files.** `downloadObject` has one handler (`serveObject` in `src/api/mock/objects.ts`,
contributed by the sessions mock). It serves the world's recordings and what modules register
in the per-transport object store: `ctx.objects.put(sha256, { producer, mediaType, bytes })`
when your mock produces a file (an evidence package, a report output, a sample archive), with
`illustrativeDocument(kind, fields)` for its content. Access (`evidence.download`) is checked
by the transport; captured content of a session is refused (`policy_violation`) and an unknown
digest is `not_found`. `src/api/mock/objects.test.ts` downloads what each producer registers.

Handlers of changes to revisioned objects call `checkIfMatch(req, current.etag)` (412 when
stale) and return the new tag; actions that start work return `{ status: 202, body: record }`.
Problems are thrown with `problem(code, detail, extra?)`, using the operation's declared codes.

Before a handler runs, the mock does what the API does: 401 without a sign-in, 400
`invalid_parameter` for parameters outside their schema (unknown ones included), 403 `forbidden`
or `grant_required` from the operation's declared access and the caller's `whoAmI`, 428 without
`If-Match`, 422 `validation_failed` for a body outside its schema. Every response is validated
against its response schema (in tests a mismatch fails the test). An operation without a handler
answers 501 `not_mocked`, which pages render as unavailable.

Mock data rules:

- Documentation address ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
  2001:db8::/32) and `.example` names.
- No product banner written from memory; generated wire bytes stay marked illustrative
  (`X-Mock-Data: illustrative`).
- Deterministic from the seed: use `ctx.world` and `createRng(seed)` from `src/lib/random.ts`,
  never `Math.random()`. Time is `ctx.now`, never `Date.now()` (a test checks).
- Put hostile strings in your fixtures: `HOSTILE` from `@/api/mock` (markup, `javascript:` URLs,
  traversal, bidirectional file names, injection, terminal escapes). Your tests must show they
  render as text.

The mock and the development sign-in are never in a production build: `import.meta.env.PROD`
selects the HTTP runtime, and `tooling/productionGuard.ts` fails `vite build` when a production
build asks for the mock or contains either (tested).

## Shared components

Use these instead of a local copy (each has tests next to it):

| Need                                        | Use                                                                                                   |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Confirm a destructive or outward change     | `ConfirmDialog` (`confirmLabel`, `tone`, optional `reason`, `error` as text or as the API error)      |
| An analyst operation with a recorded reason | `ReasonDialog` with `useOperation(onStale)` (busy, field errors, refusal text, 412 reload)            |
| A note or an alert across the content       | `Banner` (`tone` info, warning, danger)                                                               |
| Why the API refused a change                | `ChangeError` (detail and field errors), `FieldErrors`; `fieldErrorsOf` / `fieldProblemsOf` (`@/api`) |
| Labelled values, a time, wizard steps       | `KeyValues`, `When`, `Stepper`                                                                        |
| "Load more" under a cursor-paged list       | `LoadMore` (`count` shows "n loaded of m")                                                            |
| An editable list of short strings           | `ListEditor`                                                                                          |
| A section or button the roles may refuse    | `Gate`, `GatedButton` from `@/components/access`                                                      |
| A change that needs a second person         | `@/components/approval` ([Approvals](#approvals))                                                     |
| An API list: query bar, table, export       | `ListView`, or `OperationListView` with `useListUrlState` (`@/investigation`)                         |
| ATT&CK matrix data, HTTP replay pairs       | `attackMatrixOf`, `httpFramesByTransaction` / `framesOfTransaction` (`@/investigation`)               |
| A step that opens another page, as a button | `ActionLink` (`to` from `paths`, `disabled` with the reason as `title`)                               |
| A SIEM hunt for what the page shows         | `HuntButton` / `HuntDialog` (`@/investigation`) with a `HuntSpec` (`@/lib/hunt`)                      |
| Indicators for feeds, from data             | `@/lib/indicators` (validated kinds; URLs parsed, never fetched)                                      |
| The fidelity gate of a profile              | `FidelityGate` (`@/investigation`)                                                                    |

`@/components/access` and `@/components/approval` read access decisions, so they are imported
from their own path, not from the `@/components` index (which `@/auth` imports).

## State in the URL

Every view and filter must have a URL (docs/05 §8). Use:

- `useSearchParamState(key, fallback, { replace })`. Use `replace: false` for state worth a Back
  step, such as a new query.
- `useSetSearchParams()` sets several keys at once. `null` removes a key.
- `useTableUrlState(stateKey, columns, defaultSort)` keeps DataTable sort and columns. Give each
  DataTable on a page a distinct `stateKey`.
- `useListUrlState(columns, defaultSort, extra?)` (`@/investigation`) keeps the query, the sort
  and the time range of an API list, as the `ListSearch` its list hook and export take.
- `useTimeRange()` gives the global range (`range`, `from`/`to` in ms, `label`) and `now`. Never
  read the clock yourself.

## Permissions

- Roles, permissions and their modes come from the API: `whoAmI` (the caller's permissions with
  `direct`, `named_grant` or `two_person` mode, and active named grants) and each operation's
  declared access in the contract. The console never grants what the API refuses.
- `usePermission('evidence.download')` returns `{ allowed, mode, reason, needsGrant }`;
  `useOperationAccess('downloadObject')` decides from the operation's declared access;
  `useCan(p)` returns a boolean.
- **Disable** controls the user cannot use, with the reason as a `title`. Do not hide them: an
  analyst should learn that blocking exists and needs a role. Hide whole modules only through the
  registry `permissions`.
- Destructive or outward-facing actions (blocking, ending a session, publishing, exposure, kill
  switch) need a confirmation `Dialog`, and a reason when the API asks for one.
- The API enforces all of this. The console only avoids dead ends.

## Authentication

- Production: single sign-on with the authorization code flow and PKCE (S256), as the public
  client `getAuthConfig` names (`console_client_id`), in a pop-up window
  (`public/oidc-callback.html`). Tokens live in memory only. They are renewed before they expire
  with the refresh token, or else in a hidden frame with `prompt=none`; after a reload the
  sign-in page tries that frame once ("Renewing your session") before it shows the button. The
  only thing kept in `localStorage` is `rsh.sso.hint` = `1` ("a provider session may exist"),
  never a token; signing out removes it. Who the caller is comes from `whoAmI`.
- Development and tests: the development sign-in (`src/auth/devAdapter.ts`) picks roles and
  named grants; the mock serves that identity as `whoAmI`. It keeps only the identity in
  `sessionStorage`, never a secret.
- A 401 during use drops the sign-in and redirects once to `/sign-in?next=<url>&reason=expired`;
  signing in returns to the same URL.

## Query language

`src/lib/query/` parses, completes and evaluates the session query language. QueryBar uses it,
and so does the mock backend.

- Syntax: `field:value`, `field:"quoted"`, `field:>=10`, `field:*`, CIDR on IP fields,
  `AND`/`OR`/`NOT`, parentheses, free text.
- Build queries with `quoteValue()`, never by string concatenation of user values.
- A comparison needs the colon: `rshoney.credentials:>0`. Without it, `rshoney.credentials>0` is
  free text.

## Charts

Use `TimeSeriesChart`, `BarList` and `AttackMatrix`. Do not add a chart library.

- **Colours** come from the tokens. Categorical series use `--chart-1…8` in order; extra series
  fold into "Other" (`--chart-other`). The response sources replica, twin and dressed twin use
  `--source-*`. Heat maps use `--heat-0…5`, with text `--heat-text-0…5`.
- All palettes were validated for colour-vision deficiency and contrast, in light and dark. Do
  not pick colours by hand. Some light-theme categorical colours are under 3:1 against the
  surface, so every chart ships a legend and a "Data table" alternative. Keep both.

## Accessibility and performance bar

- **Keyboard first.** Everything works without a mouse. Composite widgets (grid, listbox, tabs)
  use roving focus or `aria-activedescendant`.
- **Labels.** Every icon-only button has an `aria-label`, and every region or table has a name.
- **Every change says when it has no answer.** The transport times it; a control that says so
  itself claims the operation (`useOwnOverdueNotice`).
- **Wide content** (a table of many columns) goes in a `ScrollRegion`, so the page never scrolls
  sideways.
- **Virtualise** anything that can exceed a few hundred rows (`useVirtualRows`; DataTable already
  does). DataTable is tested at 100,000 rows and RawBytesViewer at 1 MB.
- **Hostile input.** Network bytes and attacker strings are untrusted. Never pass them to
  `dangerouslySetInnerHTML`, `href` (except through `paths`) or `eval`. CSV export already
  neutralises formula injection.

## Tooling decisions

- **ESLint 9**, not 10, because `eslint-plugin-jsx-a11y` does not support 10 yet.
- **TypeScript 6.0**, because typescript-eslint requires < 6.1.
- **`react-refresh/only-export-components` is off.** Modules export a component together with
  its constants and helpers (columns, `paths`, query presets). We accept full reloads in
  development for those files.
- **React Compiler lint rules** (`react-hooks` 7) are on. Derive state instead of syncing it in
  effects, and do not read refs during render.

## Tests

Before opening a change, run from `console/`:

```sh
npm run gen:api && npm run typecheck && npm run lint && npm test && npm run format:check && npm run build
```

While working on one module, check only its folder (its tests, its lint, and the type errors
located in it):

```sh
npm run check:module -- sessions
npx vitest run src/modules/sessions          # tests only
npx eslint src/modules/sessions              # lint only
npx tsc -b --noEmit --pretty false | grep '^src/modules/sessions/'   # type errors only
```

- Test through roles and accessible names, as a user would. `renderApp({ path, roles, grants })`
  from `src/test/utils.tsx` renders the whole app on the mock (fixed clock `TEST_NOW`, seeded
  world `testWorld()`, a fresh mock transport per test). `testRuntime()` gives the transport
  directly, for checks against the API's answers; `runtime.revoke()` simulates an expired
  session.
- `renderWithProviders(ui)` for a component that needs context.
- Cross-module links: `src/app/links.test.tsx` crawls the pages from seed URLs and fails on a link
  to a record its target page does not find; it also resolves every identifier the mock's
  answers name, and checks that `entityPath` and `consolePathOf` lead every kind with a page to
  a record. Add your module's landing pages to a crawl's seeds.
- Tests never need the network.
- Accessibility and layout: every route is checked by itself (`src/app/a11y.*.test.tsx`,
  `src/app/detailPages.test.tsx`; a new detail route needs its record in `src/test/pages.ts`).
  A new dialog goes into `src/test/dialogs.ts`. Colour, size and layout need a browser:
  `npm run a11y` and `npm run layout`.
