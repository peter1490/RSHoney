import { QueryClient } from '@tanstack/react-query';
import { render, type RenderResult } from '@testing-library/react';
import type { ReactElement } from 'react';
import { createMemoryRouter, RouterProvider, type RouteObject } from 'react-router';
import type { ApiClient } from '@/api/client';
import { createMockApi } from '@/api/mock';
import { AppProviders } from '@/app/AppProviders';
import { buildRoutes } from '@/app/routes';
import { TimeProvider } from '@/app/time';
import { createDevAdapter, devUser, type AuthAdapter, type Capability, type Role } from '@/auth';

/** Fixed clock for tests: data and "now" agree, so relative ranges are deterministic. */
export const TEST_NOW = Date.UTC(2026, 11, 14, 12, 0, 0);

let sharedApi: ApiClient | null = null;
/** One seeded mock API per test file (generation is the slow part). */
export function testApi(): ApiClient {
  sharedApi ??= createMockApi({ seed: 7, now: TEST_NOW, sessionCount: 3000, latencyMs: 0 });
  return sharedApi;
}

export function testQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, staleTime: Infinity, gcTime: Infinity },
      mutations: { retry: false },
    },
  });
}

export function signedInAdapter(
  roles: Role[] = ['analyst'],
  grants: Capability[] = [],
): AuthAdapter {
  const storage = window.sessionStorage;
  const adapter = createDevAdapter(storage);
  void adapter.signIn({ user: devUser('Test User', roles, grants) });
  return adapter;
}

export interface RenderOptions {
  path?: string;
  roles?: Role[] | null;
  grants?: Capability[];
  api?: ApiClient;
  routes?: RouteObject[];
}

/** Renders the whole app (or given routes) at `path` with a signed-in dev user. */
export function renderApp({
  path = '/',
  roles = ['analyst'],
  grants = [],
  api = testApi(),
  routes,
}: RenderOptions = {}): RenderResult & { router: ReturnType<typeof createMemoryRouter> } {
  const auth =
    roles === null ? createDevAdapter(window.sessionStorage) : signedInAdapter(roles, grants);
  const router = createMemoryRouter(routes ?? buildRoutes(), { initialEntries: [path] });
  const result = render(
    <AppProviders api={api} auth={auth} queryClient={testQueryClient()} clock={() => TEST_NOW}>
      <RouterProvider router={router} />
    </AppProviders>,
  );
  return { ...result, router };
}

/** Renders a component inside providers, a router and the time context (for component tests). */
export function renderWithProviders(
  ui: ReactElement,
  { path = '/', roles = ['analyst'], grants = [], api = testApi() }: RenderOptions = {},
) {
  return renderApp({
    path,
    roles,
    grants,
    api,
    routes: [{ path: '*', element: <TimeProvider>{ui}</TimeProvider> }],
  });
}
