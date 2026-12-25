/**
 * Every route of the console as a URL that can be opened: a detail route takes a record the
 * mock lists. A detail route added without an entry in `RECORDS` fails the tests that walk the
 * pages (`src/app/detailPages.test.tsx`, `src/app/a11y.*.test.tsx`).
 */

import type { RouteObject } from 'react-router';
import type { OperationId } from '@/api/contract';
import type { Transport } from '@/api';
import { buildRoutes } from '@/app/routes';

/** Where the identifier of a detail route comes from: a list and the field of its rows. */
export interface RecordSource {
  op: OperationId;
  field?: string;
  query?: Record<string, unknown>;
}

export const RECORDS: Record<string, RecordSource> = {
  '/actors/:id': { op: 'listActors' },
  '/actors/campaigns/:id': { op: 'listCampaigns' },
  '/admin/api-keys/:id': { op: 'listApiKeys' },
  '/admin/approvals/:id': { op: 'listApprovals' },
  '/admin/audit/:id': { op: 'listAuditRecords' },
  '/admin/backups/:id': { op: 'listBackups' },
  '/admin/changes/:id': { op: 'listAdminChanges' },
  '/admin/grants/:id': { op: 'listGrants' },
  '/admin/integrations/:id': { op: 'listIntegrations' },
  '/admin/licences/:id': { op: 'listLicences' },
  '/alerting/alerts/:id': { op: 'listAlerts' },
  '/alerting/drafts/:id': { op: 'listRuleDrafts' },
  '/alerting/rules/:id': { op: 'listAlertRules' },
  '/artifacts/:sha256': { op: 'listArtifacts', field: 'sha256' },
  '/cases/:id': { op: 'listCases' },
  '/credentials/attempts/:id': { op: 'listCredentialAttempts' },
  '/credentials/validity/:id': { op: 'listValidityChecks' },
  '/exploits/:vuln': { op: 'listExploits', field: 'vuln' },
  '/exploits/novelty/:id': { op: 'listNoveltyCandidates' },
  '/fleet/decoys/:id': { op: 'listDecoys' },
  '/fleet/farm-nodes/:id': { op: 'listFarmNodes' },
  '/fleet/kill-switches/:id': { op: 'listKillSwitches' },
  '/fleet/personas/:id': { op: 'listPersonas' },
  '/fleet/profile-versions/:id': { op: 'listProfileVersions' },
  '/fleet/sensors/:id': { op: 'listSensors' },
  '/fleet/templates/:id': { op: 'listCampaignTemplates', field: 'name' },
  '/fleet/twin-pools/:id': { op: 'listTwinPools' },
  '/honeytokens/:id': { op: 'listHoneytokens' },
  '/profiles/:name': { op: 'listProfiles', field: 'name' },
  '/reports/:id': { op: 'listReports' },
  '/sessions/:id': { op: 'searchSessions' },
  '/sharing/disclosures/:id': { op: 'listDisclosures' },
  '/sharing/feeds/:id': { op: 'listFeeds' },
  '/world/:id': { op: 'listWorlds' },
  '/world/personas/:id': { op: 'listPersonas' },
};

/** Route patterns of the router, without the sign-in page and the not-found route. */
export function routePatterns(): string[] {
  const found = new Set<string>();
  const walk = (routes: readonly RouteObject[], base: string) => {
    for (const route of routes) {
      const path = !route.path
        ? base
        : route.path.startsWith('/')
          ? route.path
          : `${base.replace(/\/$/, '')}/${route.path}`;
      if (route.children) walk(route.children, path);
      else found.add(path || '/');
    }
  };
  walk(buildRoutes(), '');
  return [...found].filter((p) => p !== '/sign-in' && !p.endsWith('*') && p !== '/').sort();
}

export const detailPatterns = (): string[] => routePatterns().filter((p) => p.includes(':'));

/** The identifiers of the first records of a route's list, in the list's order. */
export async function recordsOf(transport: Transport, pattern: string): Promise<string[]> {
  const source = RECORDS[pattern];
  if (!source) throw new Error(`no record source for ${pattern}`);
  const call = transport.call.bind(transport) as (
    op: OperationId,
    args?: unknown,
  ) => Promise<{ body: unknown }>;
  const { body } = await call(source.op, source.query ? { query: source.query } : undefined);
  const items = (Array.isArray(body) ? body : (body as { items?: unknown[] }).items) ?? [];
  return (items as Record<string, unknown>[])
    .map((row) => row[source.field ?? 'id'])
    .filter((v): v is string => typeof v === 'string');
}

export function fill(pattern: string, id: string): string {
  return pattern.replace(/:[a-z0-9_]+/i, encodeURIComponent(id));
}

/** A route as a dialog list writes it: its pattern, and the query that selects a tab. */
export function splitRoute(route: string): { pattern: string; query: string } {
  const at = route.indexOf('?');
  return at < 0
    ? { pattern: route, query: '' }
    : { pattern: route.slice(0, at), query: route.slice(at) };
}
