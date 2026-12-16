/**
 * Routes of the Live module, built on `paths.live` from `src/app/paths.ts`. Identifiers and
 * queries are always encoded with `encodeURIComponent`.
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;
const base = paths.live;

export const livePaths = {
  /** The live feed (the module's landing page). */
  feed: base,
  /** The live feed with a filter. */
  feedQuery: (q: string) => `${base}?q=${enc(q)}`,
  /** The caller's pins. */
  pins: `${base}/pins`,
  /** The pins page with one pin open for editing. */
  pin: (id: string) => `${base}/pins?pin=${enc(id)}`,
} as const;
