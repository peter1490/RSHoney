/**
 * Routes of the actors module, built on `paths.actors` (src/app/paths.ts). Every parameter is
 * encoded, so an identifier can never change the route.
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;

export const actorPaths = {
  list: paths.actors,
  /** An actor, optionally on one of its tabs. */
  actor: (id: string, tab?: string) => `${paths.actor(id)}${tab ? `?tab=${enc(tab)}` : ''}`,
  campaigns: `${paths.actors}/campaigns`,
  campaign: (id: string) => `${paths.actors}/campaigns/${enc(id)}`,
} as const;
