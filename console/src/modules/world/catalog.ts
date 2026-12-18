/**
 * Field catalog the world mock serves through `getListFields`, mirroring the API's
 * `WorldDefinition::fields` (crates/rsh-api, world model), and the content kinds of the
 * contract's `ContentKind` (the API publishes no list operation for them).
 */

import type { ContentKind, FieldCatalog, FieldDef } from '@/api/schemas';

const f = (
  name: string,
  type: FieldDef['type'],
  description: string,
  sortable = false,
): FieldDef => ({ name, type, description, sortable, exported: true });

export const WORLD_CATALOG: FieldCatalog = {
  operation_id: 'listWorlds',
  default_sort: 'organisation',
  time_field: 'updated_at',
  fields: [
    f('id', 'keyword', 'World identifier.', true),
    f('slug', 'keyword', 'Builder identifier.', true),
    f('organisation', 'text', 'Organisation name.', true),
    f('sector', 'keyword', 'Sector pack.', true),
    f('country', 'keyword', 'Country pack.', true),
    f('language', 'keyword', 'Language.'),
    f('people', 'number', 'People.', true),
    f('sites', 'number', 'Sites.', true),
    f('reference_time', 'date', "The world's now.", true),
    f('domain', 'keyword', 'Public domain.'),
    f('product', 'keyword', 'Product.'),
    f('created_at', 'date', 'Creation time.', true),
    f('created_by', 'keyword', 'Creator.'),
    f('updated_at', 'date', 'Last change.', true),
    f('updated_by', 'keyword', 'Last changer.'),
  ],
};

/** Content the builder can (re)generate, as the contract's `ContentKind` lists it. */
export const CONTENT_KINDS: readonly ContentKind[] = [
  'mailboxes',
  'file_shares',
  'cms',
  'device_configs',
  'directory',
  'shell_histories',
  'process_lists',
  'logs',
  'certificates',
];
