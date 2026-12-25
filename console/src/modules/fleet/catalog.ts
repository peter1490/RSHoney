/**
 * Field catalogs the fleet mock serves through `getListFields`, mirroring the API's field sets
 * (crates/rsh-api/src/modules/fleet/model.rs, templates.rs, mod.rs). The console reads the real
 * catalogs from the API at run time; these only feed the mock.
 */

import type { FieldCatalog, FieldDef } from '@/api/schemas';
import {
  EXPOSURE_CLASSES,
  KILL_SWITCH_SCOPES,
  LIFECYCLE_STATES,
  NODE_STATES,
  RELEASE_CHANNELS,
} from './vocab';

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

const META: FieldDef[] = [
  f('created_at', 'date', 'Creation time.', { sortable: true }),
  f('created_by', 'keyword', 'Creator.'),
  f('updated_at', 'date', 'Last change.', { sortable: true }),
  f('updated_by', 'keyword', 'Last changer.'),
];

export const DECOY_CATALOG: FieldCatalog = {
  operation_id: 'listDecoys',
  default_sort: '-updated_at',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'Decoy identifier.', { sortable: true }),
    f('name', 'text', 'Name.', { sortable: true }),
    f('persona', 'keyword', 'Persona identifier.'),
    f('profile', 'keyword', 'Bound profile `name@version`.'),
    f('protocol', 'keyword', 'Protocol of a surface.'),
    f('port', 'number', 'Port of a surface.'),
    f('address', 'ip', 'Address.'),
    f('sensor_group', 'keyword', 'Sensor group.', { sortable: true }),
    f('exposure', 'keyword', 'Exposure class.', { sortable: true, values: EXPOSURE_CLASSES }),
    f('lifecycle', 'keyword', 'Lifecycle state.', { sortable: true, values: LIFECYCLE_STATES }),
    f('label', 'keyword', 'Label value.'),
    ...META,
  ],
};

export const SENSOR_CATALOG: FieldCatalog = {
  operation_id: 'listSensors',
  default_sort: 'name',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'Sensor identifier.', { sortable: true }),
    f('name', 'text', 'Name.', { sortable: true }),
    f('group', 'keyword', 'Group.', { sortable: true }),
    f('provider', 'keyword', 'Hosting provider.'),
    f('region', 'keyword', 'Region.'),
    f('address', 'ip', 'Owned address.'),
    f('state', 'keyword', 'State.', { sortable: true, values: NODE_STATES }),
    ...META,
  ],
};

export const FARM_NODE_CATALOG: FieldCatalog = {
  operation_id: 'listFarmNodes',
  default_sort: 'name',
  time_field: 'updated_at',
  fields: [
    f('name', 'keyword', 'Name.', { sortable: true }),
    f('region', 'keyword', 'Region.'),
    f('max_sessions', 'number', 'Concurrent sessions.'),
    f('state', 'keyword', 'State.', { sortable: true, values: NODE_STATES }),
    ...META,
  ],
};

export const TWIN_POOL_CATALOG: FieldCatalog = {
  operation_id: 'listTwinPools',
  default_sort: 'name',
  time_field: 'updated_at',
  fields: [
    f('name', 'keyword', 'Name.', { sortable: true }),
    f('image', 'keyword', 'Image.'),
    f('hypervisor', 'keyword', 'Hypervisor.'),
    f('profile', 'keyword', 'Profile.'),
    f('max_size', 'number', 'Largest size.'),
    f('dressed', 'boolean', 'Dressed with a persona.'),
    ...META,
  ],
};

export const PERSONA_CATALOG: FieldCatalog = {
  operation_id: 'listPersonas',
  default_sort: 'persona',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'Persona identifier.', { sortable: true }),
    f('persona', 'text', 'Persona name.', { sortable: true }),
    f('timezone', 'keyword', 'Time zone.'),
    ...META,
  ],
};

export const PROFILE_VERSION_CATALOG: FieldCatalog = {
  operation_id: 'listProfileVersions',
  default_sort: 'profile',
  time_field: 'updated_at',
  fields: [
    f('profile', 'keyword', '`name@version`.', { sortable: true }),
    f('channel', 'keyword', 'Release channel.', { sortable: true, values: RELEASE_CHANNELS }),
    f('bundle_sha256', 'keyword', 'Bundle digest.'),
    f('signed_by', 'keyword', 'Signing key.'),
    ...META,
  ],
};

export const NODE_CREDENTIAL_CATALOG: FieldCatalog = {
  operation_id: 'listNodeCredentials',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('node_kind', 'keyword', '`sensor` or `farm_node`.'),
    f('sensor_id', 'keyword', 'Sensor.'),
    f('farm_node', 'keyword', 'Farm node.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('revoked_at', 'date', 'Revocation.'),
  ],
};

export const KILL_SWITCH_CATALOG: FieldCatalog = {
  operation_id: 'listKillSwitches',
  default_sort: '-engaged_at',
  time_field: 'engaged_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('scope', 'keyword', 'Scope.', { sortable: true, values: KILL_SWITCH_SCOPES }),
    f('target', 'keyword', 'Target.'),
    f('state', 'keyword', 'State.', { sortable: true, values: ['engaged', 'released'] }),
    f('engaged_by', 'keyword', 'Who engaged it.'),
    f('engaged_at', 'date', 'When.', { sortable: true }),
    f('reason', 'text', 'Reason.'),
  ],
};

export const TEMPLATE_CATALOG: FieldCatalog = {
  operation_id: 'listCampaignTemplates',
  default_sort: 'name',
  time_field: null,
  fields: [
    f('name', 'keyword', 'Template name.', { sortable: true }),
    f('profile', 'keyword', 'Profile `name@version`.', { sortable: true }),
    f('exposure', 'keyword', 'Exposure class.', { values: EXPOSURE_CLASSES }),
    f('sensor_group', 'keyword', 'A sensor group placed in.'),
    f('duration_days', 'number', 'Campaign length in days.', { sortable: true }),
    f('description', 'text', 'Description.'),
  ],
};

export const HONEYPOT_TAG_CATALOG: FieldCatalog = {
  operation_id: 'listHoneypotTags',
  default_sort: '-observed_at',
  time_field: 'observed_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('source', 'keyword', 'Who says so.', { sortable: true }),
    f('tag', 'keyword', 'What they call it.'),
    f('origin', 'keyword', 'How it got here.', { values: ['analyst', 'import'] }),
    f('observed_at', 'date', 'When it was seen.', { sortable: true }),
    f('standing', 'boolean', 'Whether it counts now.'),
  ],
};
