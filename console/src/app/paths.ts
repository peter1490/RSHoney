/**
 * Every route of the console, in one place. Links are built with these helpers so that a module
 * can move without breaking deep links pasted into tickets (docs/05 §8: everything has a URL).
 */

import type { EntityKind } from '@/domain/vocab';

const enc = encodeURIComponent;

export const paths = {
  root: '/',
  signIn: '/sign-in',
  overview: '/overview',
  live: '/live',
  alerting: '/alerting',
  sessions: '/sessions',
  session: (id: string, tab?: string) => `/sessions/${enc(id)}${tab ? `?tab=${enc(tab)}` : ''}`,
  /** Sessions search pre-filled with a query. */
  sessionsQuery: (query: string) => `/sessions?q=${enc(query)}`,
  actors: '/actors',
  actor: (id: string) => `/actors/${enc(id)}`,
  artifacts: '/artifacts',
  artifact: (sha256: string) => `/artifacts/${enc(sha256)}`,
  cases: '/cases',
  exploits: '/exploits',
  exploit: (vuln: string) => `/exploits/${enc(vuln)}`,
  credentials: '/credentials',
  sharing: '/sharing',
  reports: '/reports',
  honeytokens: '/honeytokens',
  fleet: '/fleet',
  decoy: (id: string) => `/fleet/decoys/${enc(id)}`,
  world: '/world',
  profiles: '/profiles',
  admin: '/admin',
  /** The approvals inbox and one approval request (pages of the Administration module). */
  approvals: '/admin/approvals',
  approval: (id: string) => `/admin/approvals/${enc(id)}`,
} as const;

export function entityPath(kind: EntityKind, id: string): string {
  switch (kind) {
    case 'decoy':
      return paths.decoy(id);
    case 'actor':
      return paths.actor(id);
    case 'session':
      return paths.session(id);
    case 'artifact':
      return paths.artifact(id);
    case 'vulnerability':
      return paths.exploit(id);
  }
}
