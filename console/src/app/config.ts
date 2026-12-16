/**
 * Build-time configuration, read once from Vite environment variables.
 *
 * Production builds always talk to the real API with single sign-on: `import.meta.env.PROD`
 * short-circuits every choice, so the mock and the development sign-in are not even bundled,
 * and `tooling/productionGuard.ts` fails a production build asked for either.
 */

export type EnvironmentName = 'development' | 'staging' | 'production';

function int(value: string | undefined, fallback: number): number {
  const n = Number(value);
  return Number.isFinite(n) && value !== undefined && value !== '' ? Math.floor(n) : fallback;
}

const env = import.meta.env;
const environment: EnvironmentName =
  env.VITE_RSH_ENVIRONMENT === 'production' || env.VITE_RSH_ENVIRONMENT === 'staging'
    ? env.VITE_RSH_ENVIRONMENT
    : 'development';

/** `http`: the real API with single sign-on. `mock`: in-memory API with development sign-in. */
const api: 'http' | 'mock' = env.PROD || env.VITE_RSH_API === 'http' ? 'http' : 'mock';

export const config = {
  environment,
  api,
  /** The sign-in adapter follows the API: the mock serves the development identity. */
  auth: api === 'http' ? ('oidc' as const) : ('dev' as const),
  /**
   * Same-origin prefix put before the contract's paths (which already start with `/api/v1`):
   * empty when the API is served on the console's origin.
   */
  apiBase: env.VITE_RSH_API_BASE ?? '',
  mock: {
    seed: int(env.VITE_RSH_MOCK_SEED, 20261214),
    sessions: int(env.VITE_RSH_MOCK_SESSIONS, 25_000),
    latencyMs: int(env.VITE_RSH_MOCK_LATENCY_MS, env.MODE === 'test' ? 0 : 180),
  },
} as const;
