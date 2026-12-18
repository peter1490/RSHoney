/**
 * Overview data: one operation, `getOverview`, for the selected period (the API compares it with
 * the period of the same length just before).
 */

import { rangeParams, useApiQuery } from '@/api';

/** The overview of `[from, to)`; the previous result stays on screen while a new range loads. */
export function useOverview(range: { from: number; to: number }) {
  return useApiQuery('getOverview', { query: rangeParams(range) }, { keepPrevious: true });
}
