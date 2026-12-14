/** Build-time configuration, read once from Vite environment variables. */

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

export const config = {
  environment,
  auth: env.VITE_RSH_AUTH === 'oidc' ? ('oidc' as const) : ('dev' as const),
  api: env.VITE_RSH_API === 'http' ? ('http' as const) : ('mock' as const),
  apiBase: env.VITE_RSH_API_BASE ?? '/api/v1',
  mock: {
    seed: int(env.VITE_RSH_MOCK_SEED, 20261214),
    sessions: int(env.VITE_RSH_MOCK_SESSIONS, 25_000),
    latencyMs: int(env.VITE_RSH_MOCK_LATENCY_MS, env.MODE === 'test' ? 0 : 180),
  },
} as const;
