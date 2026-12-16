/**
 * API links the console can follow. The API names entities by their API URL (`href` of search
 * hits, overview call-outs, evidence links); the console maps the ones it has a page for to its
 * own routes and never navigates to an API URL. Unknown or foreign hrefs map to `null`.
 */

import { resolveHref, type OperationId } from '@/api/contract';
import { entityPath, type PageKind } from './paths';

/** The read of one record, its page kind and the path parameter naming it. */
export const PAGE_OF_READ = {
  getSession: ['session', 'id'],
  getActor: ['actor', 'id'],
  getCampaign: ['campaign', 'id'],
  getArtifact: ['artifact', 'sha256'],
  getExploit: ['vulnerability', 'vuln'],
  getExposure: ['vulnerability', 'vuln'],
  getNoveltyCandidate: ['novelty_candidate', 'id'],
  getCase: ['case', 'id'],
  getAlert: ['alert', 'id'],
  getAlertRule: ['alert_rule', 'id'],
  getRuleDraft: ['rule_draft', 'id'],
  getPin: ['pin', 'id'],
  getCredentialAttempt: ['credential_attempt', 'id'],
  getValidityCheck: ['validity_check', 'id'],
  getFeed: ['feed', 'id'],
  getDisclosure: ['disclosure', 'id'],
  getReport: ['report', 'id'],
  getHoneytoken: ['honeytoken', 'id'],
  getDecoy: ['decoy', 'id'],
  getKillSwitch: ['kill_switch', 'id'],
  getSensor: ['sensor', 'id'],
  getFarmNode: ['farm_node', 'id'],
  getTwinPool: ['twin_pool', 'id'],
  getPersona: ['persona', 'id'],
  getProfileVersion: ['profile_version', 'id'],
  getWorld: ['world', 'id'],
  getPersonaFactSheet: ['persona_fact_sheet', 'id'],
  getFidelityScorecard: ['profile', 'name'],
  getProfileDiff: ['profile', 'name'],
  getApproval: ['approval', 'id'],
  getAdminChange: ['admin_change', 'id'],
  getApiKey: ['api_key', 'id'],
  getAuditRecord: ['audit_record', 'id'],
  getGrant: ['grant', 'id'],
  getIntegration: ['integration', 'id'],
  getLicence: ['licence', 'id'],
  getBackup: ['backup', 'id'],
} as const satisfies Partial<Record<OperationId, readonly [PageKind, string]>>;

export function consolePathOf(apiHref: string): string | null {
  const target = resolveHref(apiHref);
  if (!target || !(target.id in PAGE_OF_READ)) return null;
  const [kind, param] = PAGE_OF_READ[target.id as keyof typeof PAGE_OF_READ];
  const id = target.path[param];
  return id ? entityPath(kind, id) : null;
}
