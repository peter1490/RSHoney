/**
 * Field catalogs the alerting mock serves through `getListFields` for the `detection` list
 * operations. They mirror the API's field sets (crates/rsh-api/src/modules/detection); the
 * console reads the real catalogs from the API at run time.
 */

import type { FieldCatalog, FieldDef } from '@/api/schemas';
import {
  ALERT_STATUSES,
  CLOSE_REASONS,
  DRAFT_FORMATS,
  DRAFT_STATUSES,
  ROUTE_CHANNELS,
  SUPPRESSION_KINDS,
  WEBHOOK_EVENTS,
} from './vocab';
import { SEVERITIES } from '@/domain/vocab';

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

const severityValues = [...SEVERITIES].reverse();

export const ALERT_CATALOG: FieldCatalog = {
  operation_id: 'listAlerts',
  default_sort: '-raised_at',
  time_field: 'raised_at',
  fields: [
    f('id', 'keyword', 'Alert identifier.'),
    f('title', 'text', 'Title.'),
    f('severity', 'keyword', 'Severity.', { sortable: true, values: severityValues }),
    f('status', 'keyword', 'Triage state.', { sortable: true, values: ALERT_STATUSES }),
    f('rule', 'keyword', 'Rule.', { sortable: true }),
    f('raised_at', 'date', 'Raised at.', { sortable: true }),
    f('session', 'keyword', 'Session.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('source.ip', 'ip', 'Source address.'),
    f('actor', 'keyword', 'Actor.'),
    f('assignee', 'keyword', 'Assignee.', { sortable: true }),
    f('case', 'keyword', 'Linked case.'),
    f('close_reason', 'keyword', 'Close reason.', { values: CLOSE_REASONS }),
  ],
};

export const RULE_CATALOG: FieldCatalog = {
  operation_id: 'listAlertRules',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Rule id.', { sortable: true }),
    f('version', 'number', 'Version.', { sortable: true }),
    f('severity', 'keyword', 'Severity.', { sortable: true, values: severityValues }),
    f('enabled', 'boolean', 'Enabled.'),
    f('tag', 'keyword', 'Tag.'),
    f('exclusive', 'keyword', 'Exclusive group.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};

export const ROUTE_CATALOG: FieldCatalog = {
  operation_id: 'listNotificationRoutes',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'keyword', 'Destination name.', { sortable: true }),
    f('channel', 'keyword', 'Kind of destination.', { sortable: true, values: ROUTE_CHANNELS }),
    f('min_severity', 'keyword', 'Lowest severity sent.', {
      sortable: true,
      values: severityValues,
    }),
    f('integration', 'keyword', 'Integration.'),
    f('enabled', 'boolean', 'Enabled.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const WEBHOOK_CATALOG: FieldCatalog = {
  operation_id: 'listWebhooks',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('url', 'keyword', 'Receiver URL.'),
    f('event', 'keyword', 'Event.', { values: WEBHOOK_EVENTS }),
    f('enabled', 'boolean', 'Enabled.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const DELIVERY_CATALOG: FieldCatalog = {
  operation_id: 'listDeliveries',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('destination', 'keyword', 'Webhook or `notifications`.'),
    f('event', 'keyword', 'Event.'),
    f('dead', 'keyword', 'Why it was given up (dead letters only).', {
      values: ['permanent', 'retries_exhausted', 'queue_full', 'shutdown'],
    }),
    f('attempts', 'number', 'Attempts started.', { sortable: true }),
    f('created_at', 'date', 'When it was queued.', { sortable: true }),
  ],
};

export const SUPPRESSION_CATALOG: FieldCatalog = {
  operation_id: 'listSuppressions',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('kind', 'keyword', 'Kind.', { values: SUPPRESSION_KINDS }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('enabled', 'boolean', 'Enabled.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const SCANNER_CATALOG: FieldCatalog = {
  operation_id: 'listKnownScanners',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Organisation.', { sortable: true }),
    f('network', 'keyword', 'Network.'),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const WINDOW_CATALOG: FieldCatalog = {
  operation_id: 'listMaintenanceWindows',
  default_sort: '-start',
  time_field: 'start',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('sensor', 'keyword', 'Sensor.'),
    f('sensor_group', 'keyword', 'Sensor group.'),
    f('start', 'date', 'Start.', { sortable: true }),
    f('end', 'date', 'End.', { sortable: true }),
    f('until', 'date', 'End of the series.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const DRAFT_CATALOG: FieldCatalog = {
  operation_id: 'listRuleDrafts',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('format', 'keyword', 'Rule language.', { sortable: true, values: DRAFT_FORMATS }),
    f('status', 'keyword', 'Status.', { sortable: true, values: DRAFT_STATUSES }),
    f('severity', 'keyword', 'Severity.', { sortable: true, values: severityValues }),
    f('session', 'keyword', 'Source session.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};
