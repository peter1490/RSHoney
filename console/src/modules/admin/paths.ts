/**
 * Links inside the Administration module, built on `paths.admin`. Other modules link to an
 * approval request with `approvalPath(id)` (for example after `createApproval` answers 201, or
 * when an API call answers 409 `approval_required` with an `approval_id`).
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;
const base = paths.admin;

/** The approval request page (`/admin/approvals/<id>`). */
export function approvalPath(id: string): string {
  return `${base}/approvals/${enc(id)}`;
}

/** The approvals inbox, optionally on one view (`awaiting`, `mine` or `all`). */
export function approvalsPath(view?: 'awaiting' | 'mine' | 'all'): string {
  return `${base}/approvals${view ? `?view=${enc(view)}` : ''}`;
}

export const adminPaths = {
  home: base,
  approvals: approvalsPath,
  approval: approvalPath,
  changes: `${base}/changes`,
  change: (id: string) => `${base}/changes/${enc(id)}`,
  apiKeys: `${base}/api-keys`,
  apiKey: (id: string) => `${base}/api-keys/${enc(id)}`,
  audit: `${base}/audit`,
  /** The audit log filtered with a query (build it with `quoteValue`). */
  auditQuery: (q: string) => `${base}/audit?q=${enc(q)}`,
  auditRecord: (id: string) => `${base}/audit/${enc(id)}`,
  grants: `${base}/grants`,
  grant: (id: string) => `${base}/grants/${enc(id)}`,
  integrations: `${base}/integrations`,
  integration: (id: string) => `${base}/integrations/${enc(id)}`,
  retention: `${base}/retention`,
  licences: `${base}/licences`,
  licence: (id: string) => `${base}/licences/${enc(id)}`,
  backups: `${base}/backups`,
  backup: (id: string) => `${base}/backups/${enc(id)}`,
  sso: `${base}/sso`,
} as const;
