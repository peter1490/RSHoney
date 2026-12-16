/**
 * Field catalog the artifacts mock serves through `getListFields`. It mirrors the API's
 * `artifact_fields` (crates/rsh-api/src/modules/artifacts/model.rs). The pages read the real
 * catalog from the API at run time.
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

export const CONFIDENCES = ['low', 'medium', 'high'] as const;
export const DETONATION_STATES = [
  'not_submitted',
  'queued',
  'running',
  'completed',
  'failed',
] as const;
export const VERDICTS = ['benign', 'suspicious', 'malicious', 'unknown'] as const;
export const ARRIVAL_KINDS = [
  'upload',
  'fetch_attempt',
  'command_argument',
  'mail_attachment',
  'derived',
  'other',
] as const;
export const TLPS = ['clear', 'green', 'amber', 'amber_strict', 'red'] as const;

export const ARTIFACT_CATALOG: FieldCatalog = {
  operation_id: 'listArtifacts',
  default_sort: '-last_seen',
  time_field: 'last_seen',
  fields: [
    f('sha256', 'keyword', 'SHA-256.'),
    f('sha1', 'keyword', 'SHA-1.'),
    f('md5', 'keyword', 'MD5.'),
    f('size', 'number', 'Size in bytes.', { sortable: true }),
    f('file_type', 'keyword', 'File type.', { sortable: true }),
    f('mime', 'keyword', 'Media type.'),
    f('name', 'text', 'Name the attacker gave it.'),
    f('family', 'keyword', 'Family.', { sortable: true }),
    f('family_confidence', 'keyword', 'Confidence of the family.', { values: CONFIDENCES }),
    f('capability', 'keyword', 'Capability tag.'),
    f('detonation', 'keyword', 'Sandbox state.', { values: DETONATION_STATES }),
    f('verdict', 'keyword', 'Sandbox verdict.', { sortable: true, values: VERDICTS }),
    f('first_seen', 'date', 'First sighting.', { sortable: true }),
    f('last_seen', 'date', 'Last sighting.', { sortable: true }),
    f('sightings', 'number', 'Sightings.', { sortable: true }),
    f('decoy', 'keyword', 'Decoy.'),
    f('source.ip', 'ip', 'Source that brought it.'),
    f('channel', 'keyword', 'How it arrived.', { values: ARRIVAL_KINDS }),
    f('tag', 'keyword', 'Tag.'),
    f('sample_held', 'boolean', 'The platform holds the bytes.'),
  ],
};
