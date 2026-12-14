import { CAPABILITIES, ROLES, type Capability, type Role } from './permissions';
import type { AuthAdapter, User } from './types';

const KEY = 'rsh.dev-user';

function isUser(value: unknown): value is User {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.id === 'string' &&
    typeof v.name === 'string' &&
    typeof v.email === 'string' &&
    Array.isArray(v.roles) &&
    v.roles.every((r) => (ROLES as readonly unknown[]).includes(r)) &&
    Array.isArray(v.grants) &&
    v.grants.every((g) => (CAPABILITIES as readonly unknown[]).includes(g))
  );
}

/** A development user with the given roles. Names and domains are fictional. */
export function devUser(name: string, roles: Role[], grants: Capability[] = []): User {
  const slug =
    name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '.')
      .replace(/^\.|\.$/g, '') || 'dev';
  return {
    id: `dev-${slug}`,
    name: name.trim() || 'Dev user',
    email: `${slug}@soc.example`,
    roles,
    grants,
  };
}

/**
 * Local sign-in for development and demos: the identity lives in sessionStorage (per tab) and is
 * chosen on the sign-in page. Never enabled in production builds (see `src/auth/adapter.ts`).
 */
export function createDevAdapter(
  storage: Storage | null = typeof sessionStorage === 'undefined' ? null : sessionStorage,
): AuthAdapter {
  return {
    kind: 'dev',
    async currentUser() {
      const raw = storage?.getItem(KEY);
      if (!raw) return null;
      try {
        const parsed: unknown = JSON.parse(raw);
        return isUser(parsed) ? parsed : null;
      } catch {
        return null;
      }
    },
    async signIn({ user }) {
      if (!user) return null;
      storage?.setItem(KEY, JSON.stringify(user));
      return user;
    },
    async signOut() {
      storage?.removeItem(KEY);
    },
  };
}
