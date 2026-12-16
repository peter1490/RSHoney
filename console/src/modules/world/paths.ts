import { paths } from '@/app/paths';

const enc = encodeURIComponent;

/** Tabs of a world page (`?tab=`). */
export type WorldTab = 'definition' | 'check' | 'content' | 'personas';

function query(params: Record<string, string | null | undefined>): string {
  const q = Object.entries(params)
    .filter((e): e is [string, string] => typeof e[1] === 'string' && e[1] !== '')
    .map(([k, v]) => `${enc(k)}=${enc(v)}`)
    .join('&');
  return q ? `?${q}` : '';
}

/**
 * Links inside the world builder, built on `paths.world`. Persona fact sheets live under
 * `/world/personas/:id` (world identifiers are `wrl_…`, so `personas` never collides).
 */
export const worldPaths = {
  list: (q?: string) => `${paths.world}${query({ q })}`,
  world: (id: string, tab?: WorldTab, field?: string) =>
    `${paths.world}/${enc(id)}${query({ tab: tab === 'definition' ? null : tab, field })}`,
  persona: (id: string) => `${paths.world}/personas/${enc(id)}`,
};

/** The persona a finding path names (`personas[prs_…].host.fqdn`), if any. */
export function personaOfPath(path: string): string | null {
  const m = /^personas\[([^\]]+)\]/.exec(path);
  return m?.[1] ?? null;
}

/** DOM id of the definition input that holds a finding path (`domains.0`, `notes`…). */
export function fieldId(path: string): string {
  return `world-field-${path.replace(/[^A-Za-z0-9_-]/g, '-')}`;
}
