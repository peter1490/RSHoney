/**
 * Routes of the credentials module, built on `paths.credentials` (src/app/paths.ts). Every
 * parameter is encoded, so an identifier can never change the route.
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;

export const credentialPaths = {
  /** Credential attempts (the module's landing page). */
  attempts: paths.credentials,
  attempt: (id: string) => `${paths.credentials}/attempts/${enc(id)}`,
  /** Attempts pre-filtered with a query. */
  attemptsQuery: (query: string) => `${paths.credentials}?q=${enc(query)}`,
  patterns: `${paths.credentials}/patterns`,
  /** The pattern list with one pattern open. */
  pattern: (id: string) => `${paths.credentials}/patterns?pattern=${enc(id)}`,
  directory: `${paths.credentials}/directory`,
  /** Directory matches pre-filtered with a query. */
  directoryQuery: (query: string) => `${paths.credentials}/directory?q=${enc(query)}`,
  honey: `${paths.credentials}/honey`,
  validity: `${paths.credentials}/validity`,
  validityCheck: (id: string) => `${paths.credentials}/validity/${enc(id)}`,
} as const;
