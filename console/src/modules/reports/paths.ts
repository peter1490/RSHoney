/**
 * Routes of the reports module, built on `paths.reports`. Other modules start a report on their
 * subject through `reportPaths.newFor` (an exploit page for a vulnerability, an actor page for an
 * actor): the reports page opens its "Produce a report" form filled in.
 */

import type { ReportKind } from '@/api/schemas';
import { paths } from '@/app/paths';
import { REPORT_KINDS } from './catalog';

const enc = encodeURIComponent;

export type ReportsTab = 'reports' | 'schedules';

export const reportPaths = {
  list: paths.reports,
  schedules: `${paths.reports}?tab=schedules`,
  report: (id: string) => `${paths.reports}/${enc(id)}`,
  /** The schedules tab filtered on one schedule. */
  schedule: (id: string) => `${paths.reports}?tab=schedules&schedules.q=${enc(`id:"${id}"`)}`,
  /** The "Produce a report" form for a kind and, for vulnerability and actor reports, a subject. */
  newFor: (kind: ReportKind, subject?: string) =>
    `${paths.reports}?new=${enc(kind)}${subject ? `&subject=${enc(subject)}` : ''}`,
} as const;

/** The kind named by `new=` in a URL, or null. */
export function parseNewKind(raw: string | null): ReportKind | null {
  return raw && (REPORT_KINDS as readonly string[]).includes(raw) ? (raw as ReportKind) : null;
}

/** A subject named in a URL: bounded, printable, or null (the API checks it against the kind). */
export function parseSubject(raw: string | null): string | null {
  const s = raw?.trim() ?? '';
  return s.length > 0 && s.length <= 64 && /^[A-Za-z0-9._-]+$/.test(s) ? s : null;
}
