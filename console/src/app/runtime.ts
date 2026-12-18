/**
 * What the app runs against: a transport, a sign-in adapter and the session-expiry signal that
 * joins them. Production: HTTP and single sign-on, always. Development: as configured; the mock
 * and the development sign-in come from a dynamic import that production builds drop.
 */

import { createHttpTransport } from '@/api/http/httpTransport';
import { createSessionSignal, type SessionSignal } from '@/api/session';
import type { Transport } from '@/api/transport';
import { createOidcAdapter } from '@/auth/oidcAdapter';
import type { AuthAdapter } from '@/auth/types';
import { config } from './config';

export interface Runtime {
  transport: Transport;
  auth: AuthAdapter;
  session: SessionSignal;
}

function createHttpRuntime(): Runtime {
  const session = createSessionSignal();
  const holder: { auth: AuthAdapter | null } = { auth: null };
  const transport = createHttpTransport({
    base: config.apiBase,
    getAccessToken: () => holder.auth?.getAccessToken() ?? null,
    onUnauthenticated: session.report,
  });
  const auth = createOidcAdapter({
    loadConfig: async () => (await transport.call('getAuthConfig')).body,
    redirectUri: new URL(`${import.meta.env.BASE_URL}oidc-callback.html`, window.location.origin)
      .href,
  });
  holder.auth = auth;
  return { transport, auth, session };
}

export function createRuntime(): Promise<Runtime> {
  return import.meta.env.PROD || config.api === 'http'
    ? Promise.resolve(createHttpRuntime())
    : import('./devRuntime').then((m) => m.createDevRuntime());
}
