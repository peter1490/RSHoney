import { QueryClient } from '@tanstack/react-query';
import { ApiError } from '@/api/errors';
import { render, type RenderResult } from '@testing-library/react';
import type { ReactElement } from 'react';
import { createMemoryRouter, RouterProvider, type RouteObject } from 'react-router';
import { afterEach } from 'vitest';
import {
  createMockTransportFrom,
  createWorld,
  discoverModuleMocks,
  type MockCapability,
  type MockFault,
  type MockModule,
  type MockTransport,
  type World,
} from '@/api/mock';
import type { Permission, Role } from '@/api/schemas';
import { createSessionSignal } from '@/api/session';
import { AppProviders } from '@/app/AppProviders';
import { buildRoutes } from '@/app/routes';
import type { Runtime } from '@/app/runtime';
import { TimeProvider } from '@/app/time';
import { createDevAdapter, type DevAdapter } from '@/auth/devAdapter';

/** Fixed clock for tests: data and "now" agree, so relative ranges are deterministic. */
export const TEST_NOW = Date.UTC(2026, 11, 14, 12, 0, 0);
export const TEST_SEED = 7;
export const TEST_SESSIONS = 3000;

let sharedWorld: World | null = null;
/** One seeded world per test file (generation is the slow part); transports are per test. */
export function testWorld(): World {
  sharedWorld ??= createWorld({ seed: TEST_SEED, now: TEST_NOW, sessions: TEST_SESSIONS });
  return sharedWorld;
}

/**
 * Contract violations the mock reported during the test (a response that does not match its
 * schema, an undeclared status). Any of them fails the test that caused it.
 */
const violations: string[] = [];
/** Fails the running test with a contract violation found outside the mock transport. */
export function reportViolation(message: string) {
  violations.push(message);
}
afterEach(() => {
  const found = violations.splice(0);
  if (found.length) throw new Error(`Mock contract violations:\n${found.join('\n')}`);
});

/** In-memory `Storage` (keeps tests off the real sessionStorage unless they look at it). */
export function memoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear: () => map.clear(),
    getItem: (k) => map.get(k) ?? null,
    key: (i) => [...map.keys()][i] ?? null,
    removeItem: (k) => void map.delete(k),
    setItem: (k, v) => void map.set(k, String(v)),
  };
}

export interface TestRuntime extends Runtime {
  transport: MockTransport;
  auth: DevAdapter;
  /**
   * The API revokes the session: the mock answers 401 to every call while the console still
   * holds its sign-in, until the next sign-in.
   */
  revoke(): void;
}

export interface RuntimeOptions {
  /** Roles of the signed-in test user; `null` starts signed out. */
  roles?: Role[] | null;
  grants?: Permission[];
  name?: string;
  /** Storage of the dev sign-in (default: a fresh in-memory one). */
  storage?: Storage;
  modules?: readonly MockModule[];
  world?: World;
  /** Capabilities the mocked server does not have. */
  unconfigured?: readonly MockCapability[];
  /** What goes wrong inside the mocked server. */
  faults?: readonly MockFault[];
  /** The capability list cannot be read: the console learns each refusal from its first `501`. */
  noCapabilityList?: boolean;
}

/** A mock runtime as the development build makes it, with a signed-in test user. */
export function testRuntime({
  roles = ['analyst'],
  grants = [],
  name = 'Test User',
  storage = memoryStorage(),
  modules,
  world = testWorld(),
  unconfigured,
  faults,
  noCapabilityList = false,
}: RuntimeOptions = {}): TestRuntime {
  const session = createSessionSignal();
  const dev = createDevAdapter(storage);
  if (roles !== null) void dev.signIn({ identity: { name, roles, grants } });
  let revoked = false;
  const auth: DevAdapter = {
    ...dev,
    async signIn(request) {
      await dev.signIn(request);
      revoked = false;
    },
  };
  const transport = createMockTransportFrom({
    world,
    modules: modules ?? discoverModuleMocks(),
    principal: () => (revoked ? null : auth.principal()),
    latencyMs: 0,
    onUnauthenticated: session.report,
    report: (message) => violations.push(message),
    ...(unconfigured ? { unconfigured } : {}),
    ...(faults ? { faults } : {}),
  });
  if (noCapabilityList) {
    const real = transport.call.bind(transport) as (...a: unknown[]) => Promise<unknown>;
    transport.call = ((...a: unknown[]) =>
      a[0] === 'listCapabilities'
        ? Promise.reject(
            new ApiError({
              status: 503,
              code: 'unavailable',
              title: 'Service unavailable',
              operationId: 'listCapabilities',
              module: 'capabilities',
            }),
          )
        : real(...a)) as unknown as typeof transport.call;
  }
  return {
    transport,
    auth,
    session,
    revoke: () => {
      revoked = true;
    },
  };
}

export function testQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      // As in the application (`createQueryClient`): nothing is held back while offline.
      queries: { retry: false, staleTime: Infinity, gcTime: Infinity, networkMode: 'always' },
      mutations: { retry: false, networkMode: 'always' },
    },
  });
}

export interface RenderOptions extends RuntimeOptions {
  path?: string;
  runtime?: TestRuntime;
  routes?: RouteObject[];
  queryClient?: QueryClient;
  /** The console's clock (default: fixed at `TEST_NOW`), for tests where time passes. */
  clock?: () => number;
}

export type AppRender = RenderResult & {
  router: ReturnType<typeof createMemoryRouter>;
  runtime: TestRuntime;
  queryClient: QueryClient;
};

/** Renders the whole app (or given routes) at `path` with a signed-in dev user. */
export function renderApp({
  path = '/',
  runtime,
  routes,
  queryClient = testQueryClient(),
  clock = () => TEST_NOW,
  ...runtimeOptions
}: RenderOptions = {}): AppRender {
  const rt = runtime ?? testRuntime(runtimeOptions);
  const router = createMemoryRouter(routes ?? buildRoutes(), { initialEntries: [path] });
  const result = render(
    <AppProviders runtime={rt} queryClient={queryClient} clock={clock}>
      <RouterProvider router={router} />
    </AppProviders>,
  );
  return { ...result, router, runtime: rt, queryClient };
}

/** Renders a component inside providers, a router and the time context (for component tests). */
export function renderWithProviders(ui: ReactElement, options: RenderOptions = {}): AppRender {
  return renderApp({
    ...options,
    routes: [{ path: '*', element: <TimeProvider>{ui}</TimeProvider> }],
  });
}
