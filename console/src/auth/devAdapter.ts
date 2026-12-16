/**
 * Development sign-in: pick a name, roles and named grants; the mock API serves that identity as
 * `whoAmI` and enforces the operations' declared access with it. No password and no token: the
 * identity (roles only, no secret) is kept in this tab's sessionStorage so a reload stays signed in.
 *
 * Never part of a production build: the app imports this file only when `import.meta.env.PROD`
 * is false, and `tooling/productionGuard.ts` fails a production build that contains the marker.
 */

import { PERMISSIONS, ROLES } from '@/api/generated/meta';
import type { MockPrincipal } from '@/api/mock/kit';
import type { AuthAdapter, DevIdentity } from './types';

/** Present in every bundle that contains the development sign-in. */
export const DEV_SIGN_IN_MARKER = '__RSH_DEV_SIGN_IN_INCLUDED__';

const KEY = 'rsh.dev-identity';

function isIdentity(value: unknown): value is DevIdentity {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.name === 'string' &&
    v.name.length <= 80 &&
    Array.isArray(v.roles) &&
    v.roles.every((r) => (ROLES as readonly unknown[]).includes(r)) &&
    Array.isArray(v.grants) &&
    v.grants.every((g) => (PERMISSIONS as readonly unknown[]).includes(g))
  );
}

function slug(name: string): string {
  return (
    name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '.')
      .replace(/^\.|\.$/g, '') || 'dev'
  );
}

/** The mock's view of an identity (fictional names under `.example`). */
export function principalOf(identity: DevIdentity): MockPrincipal {
  const s = slug(identity.name);
  return {
    id: `dev-${s}`,
    displayName: identity.name.trim() || 'Dev user',
    email: `${s}@soc.example`,
    roles: identity.roles,
    grants: identity.grants,
  };
}

export interface DevAdapter extends AuthAdapter {
  readonly kind: 'dev';
  readonly marker: string;
  /** The identity the mock serves, or null when signed out or expired. */
  principal(): MockPrincipal | null;
}

export function createDevAdapter(
  storage: Storage | null = typeof sessionStorage === 'undefined' ? null : sessionStorage,
): DevAdapter {
  let current: DevIdentity | null = null;
  try {
    const raw = storage?.getItem(KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    current = isIdentity(parsed) ? parsed : null;
  } catch {
    current = null;
  }
  return {
    kind: 'dev',
    marker: DEV_SIGN_IN_MARKER,
    isSignedIn: () => current !== null,
    getAccessToken: async () => null,
    principal: () => (current ? principalOf(current) : null),
    async signIn({ identity }) {
      if (!identity || !isIdentity(identity))
        throw new Error('Choose a name and at least one role');
      current = { name: identity.name, roles: [...identity.roles], grants: [...identity.grants] };
      storage?.setItem(KEY, JSON.stringify(current));
    },
    async signOut() {
      current = null;
      storage?.removeItem(KEY);
    },
    expire() {
      current = null;
      storage?.removeItem(KEY);
    },
  };
}
