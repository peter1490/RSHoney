import { paths } from '@/app/paths';

const enc = encodeURIComponent;

/** Views of the honeytokens landing page (`?view=`). */
export type HoneytokenView = 'tokens' | 'trips';

/** Tabs of a token page (`?tab=`). */
export type TokenTab = 'placements' | 'trips' | 'path';

function query(params: Record<string, string | null | undefined>): string {
  const q = Object.entries(params)
    .filter((e): e is [string, string] => typeof e[1] === 'string' && e[1] !== '')
    .map(([k, v]) => `${enc(k)}=${enc(v)}`)
    .join('&');
  return q ? `?${q}` : '';
}

/** Links inside the honeytokens module, built on `paths.honeytokens`. */
export const honeytokenPaths = {
  /** The token list (default) or every trip (`view=trips`, optionally filtered by `tq`). */
  list: (view: HoneytokenView = 'tokens', q?: string) =>
    `${paths.honeytokens}${query(view === 'tokens' ? { q } : { view, tq: q })}`,
  token: (id: string, tab?: TokenTab) =>
    `${paths.honeytokens}/${enc(id)}${query({ tab: tab === 'placements' ? null : tab })}`,
};
