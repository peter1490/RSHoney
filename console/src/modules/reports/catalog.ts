/**
 * Field catalogs the reports mock serves through `getListFields`, mirroring the API's
 * `report_fields` and `schedule_fields` (crates/rsh-api/src/modules/reports/model.rs) and their
 * default sorts. The console reads the real catalogs from the API at run time.
 */

import type { FieldCatalog, FieldDef } from '@/api/schemas';

const f = (
  name: string,
  type: FieldDef['type'],
  description: string,
  opts: { sortable?: boolean; values?: readonly string[] } = {},
): FieldDef => ({
  name,
  type,
  description,
  sortable: opts.sortable ?? false,
  exported: true,
  ...(opts.values ? { values: [...opts.values] } : {}),
});

export const REPORT_KINDS = [
  'weekly_soc_digest',
  'monthly_management',
  'vulnerability',
  'actor',
] as const;
export const REPORT_FORMATS = ['html', 'markdown', 'pdf', 'json'] as const;
export const CADENCES = ['daily', 'weekly', 'monthly'] as const;
export const WEEKDAYS = [
  'monday',
  'tuesday',
  'wednesday',
  'thursday',
  'friday',
  'saturday',
  'sunday',
] as const;

export const REPORT_CATALOG: FieldCatalog = {
  operation_id: 'listReports',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Report identifier.'),
    f('kind', 'keyword', 'Kind.', { sortable: true, values: REPORT_KINDS }),
    f('title', 'text', 'Title.', { sortable: true }),
    f('subject', 'keyword', 'Subject.'),
    f('format', 'keyword', 'Format.', { values: REPORT_FORMATS }),
    f('schedule', 'keyword', 'Schedule.'),
    f('include_internals', 'boolean', 'Internals kept.'),
    f('requested_by', 'keyword', 'Requester.', { sortable: true }),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
    f('period.from', 'date', 'Start of the period.', { sortable: true }),
    f('period.to', 'date', 'End of the period.', { sortable: true }),
  ],
};

export const SCHEDULE_CATALOG: FieldCatalog = {
  operation_id: 'listReportSchedules',
  default_sort: 'next_run_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Schedule identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('kind', 'keyword', 'Kind.', { sortable: true, values: REPORT_KINDS }),
    f('cadence', 'keyword', 'Cadence.', { sortable: true, values: CADENCES }),
    f('enabled', 'boolean', 'Enabled.'),
    f('recipient', 'keyword', 'Recipient.'),
    f('next_run_at', 'date', 'Next run.', { sortable: true }),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};
