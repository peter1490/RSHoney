/**
 * What a console link needs from the API: the read its target page makes to find the record the
 * link names. Tests follow links through this table and call the read on the same mock transport,
 * so a link to a record the target module's mock does not know fails (no dead ends across
 * modules). Links to lists, forms and searches need no record and map to `null`.
 */

import type { OperationId } from '@/api/contract';
import { quoteValue } from '@/lib/query';

export interface LinkRead {
  op: OperationId;
  path?: Record<string, string>;
  query?: Record<string, string | number>;
  /** For list reads: the record is found when the page has at least one row. */
  expectRow?: boolean;
}

const seg = (s: string) => decodeURIComponent(s);

/** Reads named by `attach=<kind>:<ref>` (the cases list and a case offer to attach an item). */
function attachRead(raw: string | null): LinkRead | null {
  if (!raw) return null;
  const i = raw.indexOf(':');
  if (i <= 0) return null;
  const kind = raw.slice(0, i);
  const ref = raw.slice(i + 1);
  switch (kind) {
    case 'alert':
      return { op: 'getAlert', path: { id: ref } };
    case 'session':
      return { op: 'getSession', path: { id: ref } };
    case 'artifact':
      return { op: 'getArtifact', path: { sha256: ref } };
    case 'token_trip':
      return tripRead(`id:${quoteValue(ref)}`);
    default:
      return null;
  }
}

/** The trip list filtered with a query: the link names at least one trip. */
function tripRead(q: string): LinkRead {
  return { op: 'listTokenTrips', query: { q, limit: 1 }, expectRow: true };
}

/**
 * The reads a console href depends on. Several reads when the URL names more than one record
 * (a case with an item to attach).
 */
export function readsOf(href: string): LinkRead[] {
  const url = new URL(href, 'http://console.test');
  const parts = url.pathname.split('/').filter(Boolean).map(seg);
  const q = url.searchParams;
  const out: LinkRead[] = [];
  const [module, a, b] = parts;
  const add = (r: LinkRead | null) => {
    if (r) out.push(r);
  };
  switch (module) {
    case 'sessions':
      if (a) add({ op: 'getSession', path: { id: a } });
      break;
    case 'actors':
      if (a === 'campaigns') {
        if (b) add({ op: 'getCampaign', path: { id: b } });
      } else if (a) add({ op: 'getActor', path: { id: a } });
      break;
    case 'artifacts':
      if (a) add({ op: 'getArtifact', path: { sha256: a } });
      break;
    case 'cases':
      if (a) add({ op: 'getCase', path: { id: a } });
      add(attachRead(q.get('attach')));
      break;
    case 'exploits':
      if (a === 'novelty') {
        if (b) add({ op: 'getNoveltyCandidate', path: { id: b } });
        // `assets` is a page of its own (the asset inventory), not a vulnerability.
      } else if (a && a !== 'assets') add({ op: 'getExploit', path: { vuln: a } });
      break;
    case 'credentials':
      if (a === 'attempts' && b) add({ op: 'getCredentialAttempt', path: { id: b } });
      if (a === 'validity' && b) add({ op: 'getValidityCheck', path: { id: b } });
      break;
    case 'alerting':
      if (a === 'alerts' && b) add({ op: 'getAlert', path: { id: b } });
      if (a === 'rules' && b) add({ op: 'getAlertRule', path: { id: b } });
      if (a === 'drafts' && b) add({ op: 'getRuleDraft', path: { id: b } });
      if (a === 'drafts' && q.get('from')) add({ op: 'getSession', path: { id: q.get('from')! } });
      break;
    case 'sharing':
      if (a === 'feeds' && b) add({ op: 'getFeed', path: { id: b } });
      if (a === 'disclosures' && b) add({ op: 'getDisclosure', path: { id: b } });
      break;
    case 'reports':
      if (a) add({ op: 'getReport', path: { id: a } });
      break;
    case 'honeytokens':
      if (a) add({ op: 'getHoneytoken', path: { id: a } });
      else if (q.get('view') === 'trips' && q.get('tq')) add(tripRead(q.get('tq')!));
      break;
    case 'live':
      if (a === 'pins' && q.get('pin')) add({ op: 'getPin', path: { id: q.get('pin')! } });
      break;
    case 'fleet': {
      const fleet: Record<string, OperationId> = {
        decoys: 'getDecoy',
        'kill-switches': 'getKillSwitch',
        sensors: 'getSensor',
        'farm-nodes': 'getFarmNode',
        'twin-pools': 'getTwinPool',
        personas: 'getPersona',
        'profile-versions': 'getProfileVersion',
      };
      if (a === 'templates' && b)
        add({
          op: 'listCampaignTemplates',
          query: { q: `name:${quoteValue(b)}`, limit: 1 },
          expectRow: true,
        });
      else if (a && b && fleet[a] && !(a === 'decoys' && b === 'new'))
        add({ op: fleet[a], path: { id: b } });
      break;
    }
    case 'world':
      if (a === 'personas') {
        if (b) add({ op: 'getPersonaFactSheet', path: { id: b } });
      } else if (a) add({ op: 'getWorld', path: { id: a } });
      break;
    case 'profiles':
      if (a) {
        add({ op: 'getFidelityScorecard', path: { name: a } });
        const version = q.get('version');
        if (version) add({ op: 'getProfileVersion', path: { id: `${a}@${version}` } });
      }
      break;
    case 'admin': {
      const admin: Record<string, OperationId> = {
        approvals: 'getApproval',
        changes: 'getAdminChange',
        'api-keys': 'getApiKey',
        audit: 'getAuditRecord',
        grants: 'getGrant',
        integrations: 'getIntegration',
        licences: 'getLicence',
        backups: 'getBackup',
      };
      if (a && b && admin[a]) add({ op: admin[a], path: { id: b } });
      break;
    }
  }
  return out;
}
