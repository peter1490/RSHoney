import { CAPABILITIES, ROLES } from './permissions';
import type { AuthAdapter, User } from './types';

export interface OidcAdapterOptions {
  /** Backend base URL, e.g. `/api/v1`. */
  apiBase: string;
  fetchImpl?: typeof fetch;
  navigate?: (url: string) => void;
}

/**
 * Single sign-on through the backend (backend-for-frontend pattern): the backend runs the OIDC
 * authorisation-code flow with PKCE and MFA, keeps tokens server-side and sets an HttpOnly session
 * cookie. The console only asks who is signed in.
 *
 * ASSUMED endpoints (no backend yet): `GET {apiBase}/auth/me` → User (401 when signed out),
 * `GET {apiBase}/auth/login?return_to=` → redirect to the identity provider,
 * `POST {apiBase}/auth/logout`.
 */
export function createOidcAdapter({
  apiBase,
  fetchImpl,
  navigate,
}: OidcAdapterOptions): AuthAdapter {
  const base = apiBase.replace(/\/$/, '');
  const doFetch =
    fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const go = navigate ?? ((url: string) => window.location.assign(url));
  return {
    kind: 'oidc',
    async currentUser() {
      const res = await doFetch(`${base}/auth/me`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (res.status === 401 || res.status === 403) return null;
      if (!res.ok) throw new Error(`Session check failed (${res.status})`);
      const body = (await res.json()) as Partial<User>;
      return {
        id: String(body.id ?? ''),
        name: String(body.name ?? ''),
        email: String(body.email ?? ''),
        roles: (body.roles ?? []).filter((r) => (ROLES as readonly string[]).includes(r)),
        grants: (body.grants ?? []).filter((g) => (CAPABILITIES as readonly string[]).includes(g)),
      };
    },
    async signIn({ returnTo }) {
      const target =
        returnTo && returnTo.startsWith('/') && !returnTo.startsWith('//') ? returnTo : '/';
      go(`${base}/auth/login?return_to=${encodeURIComponent(target)}`);
      return null;
    },
    async signOut() {
      await doFetch(`${base}/auth/logout`, { method: 'POST', credentials: 'include' });
    },
  };
}
