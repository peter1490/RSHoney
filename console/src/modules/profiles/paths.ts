import { paths } from '@/app/paths';

const enc = encodeURIComponent;

/** Views of the profile studio landing page (`?view=`). */
export type StudioView = 'registry' | 'misses' | 'corpora';

/** Tabs of a profile page (`?tab=`). */
export type ProfileTab = 'scorecard' | 'diff' | 'release' | 'packs';

function query(params: Record<string, string | null | undefined>): string {
  const q = Object.entries(params)
    .filter((e): e is [string, string] => typeof e[1] === 'string' && e[1] !== '')
    .map(([k, v]) => `${enc(k)}=${enc(v)}`)
    .join('&');
  return q ? `?${q}` : '';
}

/**
 * Links inside the profile studio, built on `paths.profiles`. The miss queue and the corpora are
 * views of the landing page (`?view=`), so no profile name can collide with them.
 */
export const profilePaths = {
  studio: (view: StudioView = 'registry') =>
    `${paths.profiles}${query({ view: view === 'registry' ? null : view })}`,
  /** The miss queue, optionally filtered (`mq`) and with one miss open (`miss`). */
  misses: (q?: string, miss?: string) =>
    `${paths.profiles}${query({ view: 'misses', mq: q, miss })}`,
  profile: (name: string, tab?: ProfileTab, version?: string) =>
    `${paths.profiles}/${enc(name)}${query({ tab: tab === 'scorecard' ? null : tab, version })}`,
  /** The page where a second person executes a pending gate override. */
  override: (name: string, version: string, to: string, request: string) =>
    `${paths.profiles}/${enc(name)}${query({ tab: 'release', version, to, override: request })}`,
};
