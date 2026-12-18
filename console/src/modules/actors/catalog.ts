/**
 * Field catalogs the actors mock serves through `getListFields`. They mirror the API's
 * `actor_fields`, `campaign_fields` and `operation_fields` (crates/rsh-api, actors/store.rs). The
 * pages read the real catalog from the API at run time; these only feed the mock.
 */

import type { FieldCatalog, FieldDef } from '@/api/schemas';
import { SOURCE_CLASSES } from '@/domain/vocab';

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

export const ACTOR_STATUSES = ['live', 'merged', 'split', 'retired'] as const;
export const ACTION_KINDS = [
  'merge',
  'split',
  'pin_together',
  'pin_apart',
  'name',
  'annotate',
  'undo',
] as const;

export const ACTOR_CATALOG: FieldCatalog = {
  operation_id: 'listActors',
  default_sort: '-last_seen',
  time_field: 'last_seen',
  fields: [
    f('id', 'keyword', 'Actor identifier.'),
    f('name', 'text', 'Analyst-given name.', { sortable: true }),
    f('status', 'keyword', 'Lifecycle.', { values: ACTOR_STATUSES }),
    f('sources', 'number', 'Current sources.', { sortable: true }),
    f('sessions', 'number', 'Sessions from its sources.', { sortable: true }),
    f('first_seen', 'date', 'First observation.', { sortable: true }),
    f('last_seen', 'date', 'Last observation.', { sortable: true }),
    f('class', 'keyword', 'Source class of any source.', { values: SOURCE_CLASSES }),
    f('address', 'ip', 'Address used by any source.'),
    f('vuln', 'keyword', 'Vulnerability attempted.'),
    f('tool', 'keyword', 'Tool identified.'),
    f('technique', 'keyword', 'ATT&CK technique observed.'),
    f('decoy', 'keyword', 'Decoy touched.'),
    f('source', 'keyword', 'Member source identifier.', { exported: false }),
    f('cohesion', 'number', 'Cluster cohesion (0–1).', { sortable: true }),
    f('review_required', 'boolean', 'Growth stopped at the review limit.'),
    f('merged_into', 'keyword', 'Survivor of a merge.'),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
  ],
};

export const CAMPAIGN_CATALOG: FieldCatalog = {
  operation_id: 'listCampaigns',
  default_sort: '-last_seen',
  time_field: 'last_seen',
  fields: [
    f('id', 'keyword', 'Campaign identifier.'),
    f('ongoing', 'boolean', 'Still active.'),
    f('start', 'date', 'First activity.', { sortable: true }),
    f('end', 'date', 'Last activity, once ended.', { sortable: true }),
    f('last_seen', 'date', 'Last activity.', { sortable: true }),
    f('theme', 'keyword', 'Theme value.'),
    f('vuln', 'keyword', 'Vulnerability targeted.'),
    f('product', 'keyword', 'Product targeted.'),
    f('tool', 'keyword', 'Tool seen.'),
    f('technique', 'keyword', 'Technique seen.'),
    f('actor', 'keyword', 'Actor taking part.'),
    f('actors', 'number', 'Actors taking part.', { sortable: true }),
    f('sources', 'number', 'Sources taking part.', { sortable: true }),
  ],
};

export const OPERATION_CATALOG: FieldCatalog = {
  operation_id: 'listActorOperations',
  default_sort: '-at',
  time_field: 'at',
  fields: [
    f('id', 'keyword', 'Operation identifier.'),
    f('kind', 'keyword', 'Kind of operation.', { sortable: true, values: ACTION_KINDS }),
    f('author', 'keyword', 'Author.', { sortable: true }),
    f('at', 'date', 'When.', { sortable: true }),
    f('active', 'boolean', 'In force.'),
    f('actor', 'keyword', 'Actor changed.'),
    f('reason', 'text', 'Reason given.'),
  ],
};
