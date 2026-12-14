import { GLOBAL_PARAMS } from '@/lib/time';

/**
 * Adds the global parameters (time range) of the current location to a target path, unless the
 * target sets them itself. Links between modules keep the analyst's time range.
 */
export function withGlobalParams(to: string, currentSearch: string): string {
  const current = new URLSearchParams(currentSearch);
  const [path = '', query = ''] = to.split('?', 2);
  const target = new URLSearchParams(query);
  for (const k of GLOBAL_PARAMS) {
    const v = current.get(k);
    if (
      v !== null &&
      !target.has(k) &&
      !(k === 'range' && (target.has('from') || target.has('to')))
    )
      target.set(k, v);
  }
  const s = target.toString();
  return s ? `${path}?${s}` : path;
}
