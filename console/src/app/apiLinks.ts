/**
 * API links the console can follow. The API names entities by their API URL (`href` of search
 * hits, overview call-outs, evidence links); the console maps the ones it has a page for to its
 * own routes and never navigates to an API URL. Unknown or foreign hrefs map to `null`.
 */

import { resolveHref } from '@/api/contract';
import { paths } from './paths';

export function consolePathOf(apiHref: string): string | null {
  const target = resolveHref(apiHref);
  if (!target) return null;
  const p = target.path;
  switch (target.id) {
    case 'getSession':
      return p.id ? paths.session(p.id) : null;
    case 'getActor':
      return p.id ? paths.actor(p.id) : null;
    case 'getExploit':
    case 'getExposure':
      return p.vuln ? paths.exploit(p.vuln) : null;
    // No console page yet: the owning module's page.
    case 'getCampaign':
      return paths.actors;
    case 'getNoveltyCandidate':
      return paths.exploits;
    default:
      return null;
  }
}
