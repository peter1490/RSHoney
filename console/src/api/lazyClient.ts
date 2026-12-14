import type { ApiClient } from './client';

type MethodName = {
  [K in keyof ApiClient]: ApiClient[K] extends (...args: never[]) => Promise<unknown> ? K : never;
}[keyof ApiClient];

const METHODS: readonly MethodName[] = [
  'getOverview',
  'getSearchFields',
  'searchSessions',
  'getSession',
  'getObject',
  'performSessionAction',
  'listSavedSearches',
  'createSavedSearch',
  'deleteSavedSearch',
  'globalSearch',
  'listDecoys',
  'getDecoy',
  'listActors',
  'getActor',
  'listArtifacts',
  'getArtifact',
  'listCredentialAttempts',
  'listAlerts',
  'listHoneytokens',
  'listTokenTrips',
];

/**
 * An `ApiClient` whose implementation is loaded on first use (a separate chunk), so that the
 * mock's generator never weighs on the main bundle, and never ships in an HTTP-only build path.
 */
export function lazyClient(kind: ApiClient['kind'], load: () => Promise<ApiClient>): ApiClient {
  let pending: Promise<ApiClient> | null = null;
  const get = () => (pending ??= load());
  const client: Record<string, unknown> = { kind };
  for (const name of METHODS) {
    client[name] = (...args: unknown[]) =>
      get().then((c) => (c[name] as (...a: unknown[]) => Promise<unknown>)(...args));
  }
  return client as unknown as ApiClient;
}
