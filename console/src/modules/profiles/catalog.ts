/**
 * Field catalogs the profiles mock serves through `getListFields`. They mirror the API's
 * `profile_fields`, `corpus_fields` and `miss_fields` (crates/rsh-api, profiles model): names,
 * types, sortable fields, default sorts and time fields. The console reads the real catalogs
 * from the API at run time.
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

export const RELEASE_CHANNELS = ['development', 'canary', 'fleet', 'withdrawn'] as const;
export const GATE_STATUSES = ['not_measured', 'passed', 'failed'] as const;
export const SIGNATURE_STATUSES = ['absent', 'unverified', 'verified', 'rejected'] as const;
export const MISS_STATUSES = ['open', 'replaying', 'replayed', 'closed'] as const;
export const MISS_BASES = ['degraded', 'twin', 'none'] as const;
export const MISS_RESOLUTIONS = [
  'fixed',
  'duplicate',
  'accepted',
  'not_reproducible',
  'wont_fix',
] as const;

export const PROFILE_CATALOG: FieldCatalog = {
  operation_id: 'listProfiles',
  default_sort: 'name',
  time_field: null,
  fields: [
    f('name', 'keyword', 'Profile name.', { sortable: true }),
    f('version', 'keyword', 'A version.'),
    f('channel', 'keyword', 'Release channel of a version.', { values: RELEASE_CHANNELS }),
    f('gate', 'keyword', 'Gate status of a version.', { values: GATE_STATUSES }),
    f('signature', 'keyword', 'Signature status of a version.', { values: SIGNATURE_STATUSES }),
    f('fleet', 'keyword', 'Version on the fleet channel.'),
    f('decoys', 'number', 'Decoys bound.', { sortable: true }),
    f('open_misses', 'number', 'Open misses.', { sortable: true }),
  ],
};

export const CORPUS_CATALOG: FieldCatalog = {
  operation_id: 'listCorpora',
  default_sort: 'set',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', '`set@version`.', { sortable: true }),
    f('set', 'keyword', 'Set name.', { sortable: true }),
    f('version', 'number', 'Version.', { sortable: true }),
    f('probes', 'number', 'Probes.', { sortable: true }),
    f('service', 'keyword', 'Service probed.'),
    f('tag', 'keyword', 'Probe tag.'),
    f('lint', 'keyword', 'Lint result.'),
    f('updated_at', 'date', 'Last publication.', { sortable: true }),
    f('description', 'text', 'Description.'),
  ],
};

export const MISS_CATALOG: FieldCatalog = {
  operation_id: 'listMisses',
  default_sort: '-last_seen',
  time_field: 'last_seen',
  fields: [
    f('id', 'keyword', 'Miss identifier.'),
    f('profile', 'keyword', 'Profile `name@version`.', { sortable: true }),
    f('reason', 'keyword', 'Why it missed.'),
    f('basis', 'keyword', 'What answered.', { values: MISS_BASES }),
    f('status', 'keyword', 'State.', { sortable: true, values: MISS_STATUSES }),
    f('first_seen', 'date', 'First sighting.', { sortable: true }),
    f('last_seen', 'date', 'Last sighting.', { sortable: true }),
    f('count', 'number', 'Sightings.', { sortable: true }),
    f('decoy', 'keyword', 'A decoy that saw it.'),
    f('session', 'keyword', 'A session that sent it.'),
    f('protocol', 'keyword', 'Protocol.'),
    f('method', 'keyword', 'Method.'),
    f('target', 'text', 'Target.'),
    f('resolution', 'keyword', 'Resolution.', { values: MISS_RESOLUTIONS }),
  ],
};

export const LAB_JOB_CATALOG: FieldCatalog = {
  operation_id: 'listLabJobs',
  default_sort: '-queued_at',
  time_field: 'queued_at',
  fields: [
    f('id', 'keyword', 'Job identifier.'),
    f('kind', 'keyword', 'What it does.', {
      values: ['miss_replay', 'session_replay', 'score', 'drift'],
    }),
    f('state', 'keyword', 'State.', {
      sortable: true,
      values: ['queued', 'leased', 'done', 'failed'],
    }),
    f('queued_by', 'keyword', 'Requester.'),
    f('queued_at', 'date', 'Queue time.', { sortable: true }),
    f('finished_at', 'date', 'End.', { sortable: true }),
    f('attempts', 'number', 'Tries.'),
    f('detail', 'text', 'Failure or note.'),
  ],
};

export const LAB_WORKER_CATALOG: FieldCatalog = {
  operation_id: 'listLabWorkers',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Key identifier.'),
    f('name', 'text', 'Lab machine.', { sortable: true }),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('last_used_at', 'date', 'Last use.', { sortable: true }),
  ],
};
