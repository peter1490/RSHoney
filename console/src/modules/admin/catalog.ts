/**
 * Field catalogs the admin mock serves through `getListFields`. They mirror the API's field sets
 * (crates/rsh-api: `authz::approvals::approval_fields` and the admin module); the console reads
 * the real catalog from the API at run time.
 */

import type { ApprovalKind, FieldCatalog, FieldDef } from '@/api/schemas';
import { APPROVAL_KIND_LABEL } from '@/components/approval';

export const f = (
  name: string,
  type: FieldDef['type'],
  description: string,
  opts: { sortable?: boolean; exported?: boolean; values?: readonly string[] } = {},
): FieldDef => ({
  name,
  type,
  description,
  sortable: opts.sortable ?? false,
  exported: opts.exported ?? true,
  ...(opts.values ? { values: [...opts.values] } : {}),
});

/** Every kind of the contract: what the inbox can be filtered on. */
export const APPROVAL_KINDS = Object.keys(APPROVAL_KIND_LABEL) as ApprovalKind[];

/** The kinds "New request" files by hand; the others are filed from their object's page. */
export const HAND_FILED_KINDS = [
  'decoy.exposure',
  'decoy.egress_policy',
  'decoy.twin_policy',
  'killswitch.release',
] as const satisfies readonly ApprovalKind[];

export const APPROVAL_STATUSES = [
  'pending',
  'approved',
  'rejected',
  'cancelled',
  'expired',
  'executing',
  'executed',
  'failed',
] as const;

/** `listApprovals` (crates/rsh-api/src/authz/approvals.rs, `approval_fields`). */
export const APPROVAL_CATALOG: FieldCatalog = {
  operation_id: 'listApprovals',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Request identifier.'),
    f('kind', 'keyword', 'Kind of change.', { sortable: true, values: APPROVAL_KINDS }),
    f('object_id', 'keyword', 'Object changed.'),
    f('status', 'keyword', 'Stored state (expiry is evaluated when read).', {
      sortable: true,
      values: APPROVAL_STATUSES,
    }),
    f('requested_by', 'keyword', 'Requester.'),
    f('decided_by', 'keyword', 'Second person.'),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('reason', 'text', 'Reason.'),
    f('summary', 'text', 'Summary of the change.'),
  ],
};

const ROLES = ['viewer', 'analyst', 'intel', 'detection', 'deception', 'admin', 'auditor'] as const;
const PERMISSIONS = [
  'data.read',
  'evidence.download',
  'credentials.cleartext',
  'cases.write',
  'feeds.publish',
  'intel.write',
  'detection.write',
  'deception.manage',
  'decoys.deploy_internal',
  'decoys.expose',
  'policy.change',
  'killswitch.trigger',
  'admin.manage',
  'audit.read',
] as const;

/** `listApiKeys` (crates/rsh-api/src/modules/admin/mod.rs, `api_key_fields`). */
export const API_KEY_CATALOG: FieldCatalog = {
  operation_id: 'listApiKeys',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'keyword', 'Name.', { sortable: true }),
    f('role', 'keyword', 'Roles.', { values: ROLES }),
    f('owner', 'keyword', 'Creator and owner.', { sortable: true }),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('last_used_at', 'date', 'Last use.', { sortable: true }),
    f('revoked_at', 'date', 'Revocation time.'),
  ],
};

/** `listGrants` (crates/rsh-api/src/authz/grants.rs, `grant_fields`). */
export const GRANT_CATALOG: FieldCatalog = {
  operation_id: 'listGrants',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Grant identifier.', { sortable: true }),
    f('principal', 'keyword', 'Principal holding the grant.', { sortable: true }),
    f('permission', 'keyword', 'Permission the grant opens.', { values: PERMISSIONS }),
    f('reason', 'text', 'Reason given.'),
    f('created_by', 'keyword', 'Administrator who created it.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('revoked_at', 'date', 'Revocation time.'),
  ],
};

export const AUDIT_OUTCOMES = ['success', 'denied', 'failed'] as const;
export const PRINCIPAL_KINDS = ['anonymous', 'user', 'api_key', 'node', 'system'] as const;

/** `listAuditRecords` (crates/rsh-api/src/audit.rs, `audit_fields`). */
export const AUDIT_CATALOG: FieldCatalog = {
  operation_id: 'listAuditRecords',
  default_sort: '-seq',
  time_field: 'at',
  fields: [
    f('seq', 'number', 'Position in the log.', { sortable: true }),
    f('at', 'date', 'Time of the record.', { sortable: true }),
    f('id', 'keyword', 'Record identifier.'),
    f('request_id', 'keyword', 'Request identifier.'),
    f('actor', 'keyword', 'Principal identifier.', { sortable: true }),
    f('actor_kind', 'keyword', 'Principal kind.', { values: PRINCIPAL_KINDS }),
    f('source', 'keyword', 'Client address.'),
    f('action', 'keyword', 'Action (operation id).', { sortable: true }),
    f('route', 'keyword', 'Method and route.'),
    f('permission', 'keyword', 'Permission used.', { values: PERMISSIONS }),
    f('grant', 'keyword', 'Named grant used.'),
    f('approval', 'keyword', 'Approval executed.'),
    f('object_kind', 'keyword', 'Object kind.'),
    f('object_id', 'keyword', 'Object identifier.'),
    f('outcome', 'keyword', 'Outcome.', { sortable: true, values: AUDIT_OUTCOMES }),
    f('status', 'number', 'Response status.'),
    f('error', 'keyword', 'Error code.'),
  ],
};

export const INTEGRATION_KINDS = [
  'siem',
  'soar',
  'edr',
  'firewall',
  'cti',
  'chat',
  'email',
  'ticketing',
  'webhook',
] as const;

/** `listIntegrations` (crates/rsh-api/src/modules/admin/integrations.rs). */
export const INTEGRATION_CATALOG: FieldCatalog = {
  operation_id: 'listIntegrations',
  default_sort: 'name',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'keyword', 'Name.', { sortable: true }),
    f('kind', 'keyword', 'Kind.', { sortable: true, values: INTEGRATION_KINDS }),
    f('enabled', 'boolean', 'In use.'),
    f('forward_audit', 'boolean', 'Receives the audit log.'),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};

/** `listAdminChanges` (crates/rsh-api/src/modules/admin/changes.rs, `change_fields`). */
export const ADMIN_CHANGE_CATALOG: FieldCatalog = {
  operation_id: 'listAdminChanges',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('status', 'keyword', 'Stored status.', { values: APPROVAL_STATUSES }),
    f('kind', 'keyword', 'Kind of change.'),
    f('requested_by', 'keyword', 'Requester.'),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
  ],
};

export const BACKUP_SCOPES = ['full', 'state_store', 'configuration', 'audit_log'] as const;
export const BACKUP_STATES = ['queued', 'running', 'succeeded', 'failed'] as const;

/** `listBackups` (crates/rsh-api/src/modules/admin/backups.rs, `backup_fields`). */
export const BACKUP_CATALOG: FieldCatalog = {
  operation_id: 'listBackups',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('scope', 'keyword', 'Scope.', { values: BACKUP_SCOPES }),
    f('state', 'keyword', 'State.', { values: BACKUP_STATES }),
    f('requested_by', 'keyword', 'Who asked.'),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
  ],
};

/** `listLicences` (crates/rsh-api/src/modules/admin/backups.rs, `Licence::fields`). */
export const LICENCE_CATALOG: FieldCatalog = {
  operation_id: 'listLicences',
  default_sort: 'vendor',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('vendor', 'keyword', 'Vendor.', { sortable: true }),
    f('product', 'keyword', 'Product.', { sortable: true }),
    f('image', 'keyword', 'Image SHA-256.'),
    f('lab_only', 'boolean', 'Lab only.'),
    f('expires_at', 'date', 'End of the entitlement.', { sortable: true }),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};
