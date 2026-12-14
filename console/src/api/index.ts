/**
 * THE SWAP POINT. The whole console talks to the backend through the `api` object exported here.
 *
 * Today it is the in-memory mock (loaded on first use, in its own chunk). When the backend's
 * OpenAPI description lands, generate types, complete `http/httpApi.ts` against it, and change
 * the one expression below (or set VITE_RSH_API=http). Nothing else in the console imports the mock.
 */

import { config } from '@/app/config';
import type { ApiClient } from './client';
import { createHttpApi } from './http/httpApi';
import { lazyClient } from './lazyClient';

export const api: ApiClient =
  config.api === 'http'
    ? createHttpApi({ baseUrl: config.apiBase })
    : lazyClient('mock', () =>
        import('./mock').then((m) =>
          m.createMockApi({
            seed: config.mock.seed,
            sessionCount: config.mock.sessions,
            latencyMs: config.mock.latencyMs,
          }),
        ),
      );

export type { ApiClient } from './client';
export { ApiError } from './client';
export type * from './types';
