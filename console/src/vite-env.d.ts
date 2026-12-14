/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Environment shown in the top bar: development, staging or production. */
  readonly VITE_RSH_ENVIRONMENT?: string;
  /** Authentication adapter: `dev` (development sign-in) or `oidc`. */
  readonly VITE_RSH_AUTH?: string;
  /** API implementation: `mock` (default) or `http`. */
  readonly VITE_RSH_API?: string;
  /** Base URL of the REST API when VITE_RSH_API=http. */
  readonly VITE_RSH_API_BASE?: string;
  /** Mock data seed and size. */
  readonly VITE_RSH_MOCK_SEED?: string;
  readonly VITE_RSH_MOCK_SESSIONS?: string;
  readonly VITE_RSH_MOCK_LATENCY_MS?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
