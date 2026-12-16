/**
 * Finding paths of the world check (`personas[prs_…].host.fqdn`, `domains.0`, `notes`…) and the
 * definition inputs that hold them.
 */

/** The persona a finding path names (`personas[prs_…].host.fqdn`), if any. */
export function personaOfPath(path: string): string | null {
  const m = /^personas\[([^\]]+)\]/.exec(path);
  return m?.[1] ?? null;
}

/** DOM id of the definition input that holds a finding path (`domains.0`, `notes`…). */
export function fieldId(path: string): string {
  return `world-field-${path.replace(/[^A-Za-z0-9_-]/g, '-')}`;
}
