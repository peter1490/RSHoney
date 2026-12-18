/**
 * Field catalogs the sessions mock serves through `getListFields`. The summary fields mirror the
 * API's `searchSessions` catalog (crates/rsh-api, sessions model); of the `event.*` fields the API
 * derives from every event column, only a subset is listed here (the mock answers them from its
 * session facets). The console reads the real catalog from the API at run time.
 */

import { RESPONSE_SOURCES, SEVERITIES, SOURCE_CLASSES, EXPLOIT_STAGES } from '@/domain/vocab';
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

export const SESSION_CATALOG: FieldCatalog = {
  operation_id: 'searchSessions',
  default_sort: '-started_at',
  time_field: 'started_at',
  fields: [
    f('id', 'keyword', 'Session identifier.'),
    f('started_at', 'date', 'First event.', { sortable: true }),
    f('ended_at', 'date', 'Last event.', { sortable: true }),
    f('decoy', 'keyword', 'Decoy identifier.', { sortable: true }),
    f('sensor', 'keyword', 'Sensor identifier.'),
    f('source.ip', 'ip', 'Source address.', { sortable: true }),
    f('destination.port', 'number', 'Destination port.', { sortable: true }),
    f('protocol', 'keyword', 'Application protocol.', { sortable: true }),
    f('profile', 'keyword', 'Profile `name@version`.'),
    f('transactions', 'number', 'Transactions in the session.', { sortable: true }),
    f('response_source', 'keyword', 'Source that answered.', { values: RESPONSE_SOURCES }),
    f('stage', 'keyword', 'Furthest attack stage.', { sortable: true, values: EXPLOIT_STAGES }),
    f('vuln', 'keyword', 'Attributed vulnerability.'),
    f('source_class', 'keyword', 'Source class.', { values: SOURCE_CLASSES }),
    f('actor', 'keyword', 'Actor cluster.'),
    f('severity', 'keyword', 'Severity.', { sortable: true, values: SEVERITIES }),
    f('credentials', 'number', 'Credential attempts.'),
    f('event.event.dataset', 'keyword', 'Dataset (payload type).', { exported: false }),
    f('event.url.original', 'text', 'Request target as sent.', { exported: false }),
    f('event.user_agent.original', 'text', 'User agent or client version.', { exported: false }),
    f('event.http.request.method', 'keyword', 'HTTP method.', { exported: false }),
    f('event.http.response.status_code', 'number', 'HTTP status answered.', { exported: false }),
    f('event.rshoney.credential.principal', 'keyword', 'User name attempted.', { exported: false }),
    f('event.process.command_line', 'text', 'Command line.', { exported: false }),
    f('event.file.name', 'keyword', 'File name.', { exported: false }),
    f('event.file.hash.sha256', 'keyword', 'File SHA-256.', { exported: false }),
    f('event.source.as.number', 'number', 'Source autonomous system.', { exported: false }),
    f('event.source.geo.country_iso_code', 'keyword', 'Source country.', { exported: false }),
    f('event.rshoney.decoy.exposure', 'keyword', 'Decoy exposure class.', {
      exported: false,
      values: ['lab', 'internal', 'external_unattributed', 'external_branded'],
    }),
    f('event.rshoney.response.fidelity', 'keyword', 'Fidelity of an answer.', {
      exported: false,
      values: ['exact', 'real', 'degraded', 'synthetic'],
    }),
  ],
};

export const SAVED_SEARCH_CATALOG: FieldCatalog = {
  operation_id: 'listSavedSearches',
  default_sort: 'name',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('operation_id', 'keyword', 'List operation the query applies to.'),
    f('shared', 'boolean', 'Visible to everyone with read access.'),
    f('owner', 'keyword', 'Creator.'),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};
