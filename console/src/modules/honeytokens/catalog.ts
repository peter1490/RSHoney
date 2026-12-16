/**
 * Field catalogs the honeytokens mock serves through `getListFields`, mirroring the API's
 * `token_fields` and `trip_fields` (crates/rsh-api, honeytokens model): names, types, sortable
 * fields, default sorts and time fields. The console reads the real catalogs at run time.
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

export const TOKEN_KINDS = [
  'credential',
  'api_key',
  'url',
  'dns_name',
  'document',
  'config_secret',
  'session_cookie',
] as const;
export const TOKEN_CLASSES = [
  'password',
  'username',
  'email',
  'session_id',
  'api_key',
  'cloud_access_key',
  'jwt',
  'private_key',
  'connection_string',
  'canary_url',
  'canary_dns',
  'password_hash',
  'pre_shared_key',
  'community_string',
  'custom',
] as const;
export const TOKEN_STATES = ['active', 'retired'] as const;
export const OBSERVED_ON = ['decoy', 'production'] as const;
export const TRIP_SOURCES = ['decoy', 'siem', 'canary', 'credential'] as const;
export const TRIP_METHODS = ['mac', 'active_set', 'siem_match'] as const;
export const KEY_STANDINGS = ['current', 'expired', 'revoked'] as const;

export const TOKEN_CATALOG: FieldCatalog = {
  operation_id: 'listHoneytokens',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('kind', 'keyword', 'Kind.', { sortable: true, values: TOKEN_KINDS }),
    f('descriptor', 'keyword', 'Minter descriptor.'),
    f('class', 'keyword', 'Family of the value.', { values: TOKEN_CLASSES }),
    f('state', 'keyword', 'State.', { values: TOKEN_STATES }),
    f('campaign', 'keyword', 'Planting campaign.'),
    f('tag', 'keyword', 'Tag.'),
    f('username', 'keyword', 'User name of a credential token.'),
    f('value_hash', 'keyword', 'Keyed hash of the value.'),
    f('decoy', 'keyword', 'Decoy it is planted on.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('updated_at', 'date', 'Last change.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
  ],
};

export const TRIP_CATALOG: FieldCatalog = {
  operation_id: 'listTokenTrips',
  default_sort: '-at',
  time_field: 'at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('token', 'keyword', 'Token.'),
    f('kind', 'keyword', 'Kind of the token.', { sortable: true, values: TOKEN_KINDS }),
    f('at', 'date', 'When it was seen.', { sortable: true }),
    f('observed_on', 'keyword', 'Where it was used.', { sortable: true, values: OBSERVED_ON }),
    f('observed_system', 'keyword', 'System where it was used.', { sortable: true }),
    f('trip_source', 'keyword', 'Who reported it.', { values: TRIP_SOURCES }),
    f('method', 'keyword', 'How it was recognised.', { values: TRIP_METHODS }),
    f('key_standing', 'keyword', 'Standing of the verifying key.', { values: KEY_STANDINGS }),
    f('placement', 'keyword', 'Placement.'),
    f('session', 'keyword', 'Session.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('source.ip', 'ip', 'Source address.', { sortable: true }),
    f('transformation', 'keyword', 'Encoding peeled to find it.'),
    f('alert', 'keyword', 'Alert raised.'),
  ],
};
