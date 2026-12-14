# Building a console module

How to turn a placeholder into a module page without stepping on other teams. Overview
(`src/modules/overview/`) and Sessions (`src/modules/sessions/`) are the reference
implementations. Copy their patterns.

## Where your code goes

- Own one folder: `src/modules/<module>/`. Pages, module-specific components and CSS Modules go
  there, with tests next to them (`*.test.tsx`).
- Shared code lives in `src/components/` (design system), `src/investigation/` (investigation
  views) and `src/lib/` (pure helpers). Use these instead of writing local copies. If something
  is missing, propose it there with tests, as one small, reviewed change, so it does not fork
  inside a module.
- Do not edit another module's folder.

## Adding a page

1. **Registry.** The module is already listed in `src/modules/registry.ts`, with its group, icon,
   roles and planned features. When the page is ready, set `status` there (it removes the "soon"
   marker in the sidebar).
2. **Route.** In `src/app/routes.tsx`, replace `placeholder('<id>', '<path>')` with a lazy route,
   so the page gets its own chunk:

    ```tsx
    {
      path: 'honeytokens',
      lazy: async () => ({
        Component: (await import('@/modules/honeytokens/HoneytokensPage')).HoneytokensPage,
      }),
    },
    ```

    Wrap the element in `gated('<id>', …)` (or render `<RequireModule id>` inside the page) when
    the module has `roles`. Detail routes (`actors/:id`, `fleet/decoys/:id`, …) already exist.
    Replace their placeholder the same way.

3. **Paths.** Build every link with `paths.*` / `entityPath()` from `src/app/paths.ts`. Never
   write a literal URL. Use `withGlobalParams(to, location.search)` so links keep the time range.
4. **Page skeleton.** Use `<Page>` and `<PageHeader title description actions breadcrumbs>`.
   Show `ErrorState` (with `onRetry`) on failure, `EmptyState` when there is nothing, and
   `Skeleton` / `SkeletonText` with fixed heights while loading. Reserve the final size, so the
   layout does not shift when data arrives.

## Data

- Pages call the hooks in `src/api/queries.ts`, never `api.*` directly. If you need a new call,
  add these together:
    1. a method on `ApiClient` (`client.ts`) with its types (`types.ts`);
    2. the REST mapping in `http/httpApi.ts`;
    3. the mock implementation in `mock/mockApi.ts`, plus generator code in `mock/dataset.ts` or
       `mock/details.ts`;
    4. a hook with a `queryKeys` entry.

    Every list endpoint takes the global `TimeWindow` when the data is time-based.

- **Mock data rules.**
    - Use documentation address ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
      2001:db8::/32) and `.example` names.
    - Use no real product banners written from memory.
    - Keep generated wire bytes marked as illustrative (see `mock/wire.ts`).
    - Generate deterministically from the seed. Use `createRng(seed)` from `src/lib/random.ts`,
      never `Math.random()`. Take time from the mock's `now` option, never `Date.now()`.
- **Swapping mock for the real backend** is one file: `src/api/index.ts` (or set
  `VITE_RSH_API=http` at build time). The mock is loaded lazily, so it does not ship in the
  main chunk when unused.

## State in the URL

Every view and filter must have a URL (docs/05 §8). Use:

- `useSearchParamState(key, fallback, { replace })`. Use `replace: false` for state worth a Back
  step, such as a new query.
- `useSetSearchParams()` sets several keys at once. `null` removes a key.
- `useTableUrlState(stateKey, columns, defaultSort)` keeps DataTable sort and columns. Give each
  DataTable on a page a distinct `stateKey`.
- `useTimeRange()` gives the global range (`range`, `from`/`to` in ms, `label`) and `now`. Never
  read the clock yourself.

## Permissions

- The role and capability matrix of docs/05 §4 is in `src/auth/permissions.ts`.
- `usePermission(cap)` returns `{ allowed, mode, reason }`, and `useCan(cap)` returns a boolean.
- **Disable** controls the user cannot use, with the reason as a `title`. Do not hide them: an
  analyst should learn that blocking exists and needs a role.
- Hide whole modules only through the registry `roles`.
- Destructive or outward-facing actions (blocking, publishing, exposure, kill switch) need a
  confirmation `Dialog`.
- The backend enforces all of this. The console only avoids dead ends.

## Authentication

- `src/auth/adapter.ts` picks the adapter. The **dev adapter** (sign-in page with role presets)
  is for development and tests. It is refused in production builds.
- The **OIDC adapter** is a backend-for-frontend seam. The browser never sees tokens. Endpoints
  are relative to `VITE_RSH_API_BASE` (ASSUMED, to confirm with the API):
    - `GET {base}/auth/me` returns 200 with the user, or 401 or 403 when signed out.
    - `GET {base}/auth/login?return_to=<same-origin path>` starts the code flow.
    - `POST {base}/auth/logout`.
- `httpApi` sends the session cookie (`credentials: 'same-origin'`). A 401 or 403 surfaces as an
  `ApiError` with that status.
- Not done yet: sending the user back to sign-in when a session expires mid-use.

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

Before opening a change, run:

```sh
npm run lint && npm run typecheck && npm test && npm run build && npm run format:check
```

- Test through roles and accessible names, as a user would. Use `renderApp({ path, roles,
grants })` from `src/test/utils.tsx` for whole-app tests (fixed clock `TEST_NOW`, seeded mock
  API).
- Use `renderWithProviders(ui)` for a component that needs context.
- Tests never need the network.
