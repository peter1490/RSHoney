/**
 * Development runtime: the mock transport serving the development sign-in's identity.
 * Never part of a production build (see `runtime.ts` and `tooling/productionGuard.ts`).
 */

import { createMockTransport } from '@/api/mock';
import { createSessionSignal } from '@/api/session';
import { createDevAdapter } from '@/auth/devAdapter';
import { config } from './config';
import type { Runtime } from './runtime';

export function createDevRuntime(): Runtime {
  const session = createSessionSignal();
  const auth = createDevAdapter();
  const transport = createMockTransport({
    seed: config.mock.seed,
    // A fixed "now" for the mock data, rounded to the minute when the app starts.
    now: Math.floor(Date.now() / 60_000) * 60_000,
    sessions: config.mock.sessions,
    latencyMs: config.mock.latencyMs,
    principal: () => auth.principal(),
    onUnauthenticated: session.report,
  });
  return { transport, auth, session };
}
