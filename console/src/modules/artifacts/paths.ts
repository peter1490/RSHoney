/**
 * Routes of the artifacts module, built on `paths.artifacts` and `paths.artifact` (src/app/paths.ts).
 * Every parameter is encoded, so an identifier can never change the route.
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;

export const artifactPaths = {
  list: paths.artifacts,
  /** Artifacts pre-filtered with a query. */
  listQuery: (query: string) => `${paths.artifacts}?q=${enc(query)}`,
  /** The artifact page, on one of its tabs. */
  artifact: (sha256: string, tab?: string) =>
    tab ? `${paths.artifact(sha256)}?tab=${enc(tab)}` : paths.artifact(sha256),
  /** Actors that used a source address (the actors list filtered on `address`). */
  actorsBySource: (ip: string) => `${paths.actors}?q=${enc(`address:${ip}`)}`,
} as const;
