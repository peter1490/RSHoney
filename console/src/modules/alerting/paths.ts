/**
 * Routes of the Detection & alerting module, built on `paths.alerting` from `src/app/paths.ts`.
 * Identifiers and queries are always encoded with `encodeURIComponent`.
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;
const base = paths.alerting;

/** Tabs of the routing page (`?tab=`). */
export type RoutingTab = 'routes' | 'webhooks' | 'suppressions' | 'scanners' | 'windows';

export const alertingPaths = {
  /** The alert queue (the module's landing page). */
  alerts: base,
  /** The alert queue with a query. */
  alertsQuery: (q: string) => `${base}?q=${enc(q)}`,
  /** One alert. */
  alert: (id: string) => `${base}/alerts/${enc(id)}`,
  /** Alert rules. */
  rules: `${base}/rules`,
  /** One alert rule. */
  rule: (id: string) => `${base}/rules/${enc(id)}`,
  /** A new alert rule. */
  newRule: `${base}/rules?new=1`,
  /** Routing: notification routes, webhooks, suppressions, known scanners, maintenance windows. */
  routing: (tab?: RoutingTab) => `${base}/routing${tab ? `?tab=${enc(tab)}` : ''}`,
  /** Detection-content drafts. */
  drafts: `${base}/drafts`,
  /** One draft. */
  draft: (id: string) => `${base}/drafts/${enc(id)}`,
  /** A new draft from a session (`docs/05` W7). */
  draftFromSession: (sessionId: string) => `${base}/drafts?from=${enc(sessionId)}`,
  /** A case of the cases module (`paths.cases`). */
  case: (id: string) => `${paths.cases}/${enc(id)}`,
  /** The cases list offering to open a case with this alert (the cases module's `attach=`). */
  caseWithAlert: (alertId: string) => `${paths.cases}?attach=${enc(`alert:${alertId}`)}`,
} as const;
