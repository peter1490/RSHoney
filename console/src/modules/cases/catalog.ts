/**
 * Field catalog the cases mock serves for `listCases` through `getListFields`. It mirrors the
 * API's `case_fields` (crates/rsh-api, cases model): names, types, sortable and exported flags,
 * default sort `-updated_at`, time field `created_at`. The console reads the real catalog from
 * the API at run time.
 */

import type { FieldCatalog, FieldDef } from '@/api/schemas';

const f = (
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

export const CASE_STATUSES = ['open', 'investigating', 'closed'] as const;
export const CASE_ITEM_KINDS = ['alert', 'session', 'artifact', 'token_trip', 'note'] as const;

export const EVIDENCE_EXPORT_CATALOG: FieldCatalog = {
  operation_id: 'listCaseEvidenceExports',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('requested_by', 'keyword', 'Requester.'),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
  ],
};

export const CASE_CATALOG: FieldCatalog = {
  operation_id: 'listCases',
  default_sort: '-updated_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Case identifier.'),
    f('title', 'text', 'Title.', { sortable: true }),
    f('status', 'keyword', 'State.', { sortable: true, values: CASE_STATUSES }),
    f('severity', 'keyword', 'Severity.', {
      sortable: true,
      values: ['informational', 'low', 'medium', 'high', 'critical'],
    }),
    f('assignee', 'keyword', 'Assignee.', { sortable: true }),
    f('tag', 'keyword', 'Tag.'),
    f('item.kind', 'keyword', 'Kind of an attached item.', {
      exported: false,
      values: CASE_ITEM_KINDS,
    }),
    f('item', 'keyword', 'Attached object.', { exported: false }),
    f('external', 'keyword', 'Key in the external case tool.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};
