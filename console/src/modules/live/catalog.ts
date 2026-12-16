/**
 * Field catalog the live mock serves for `listPins` through `getListFields`. It mirrors the API's
 * pin fields (crates/rsh-api/src/modules/live/pins.rs); the console reads the real catalog from
 * the API at run time.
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

export const PIN_CATALOG: FieldCatalog = {
  operation_id: 'listPins',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('target', 'keyword', 'Kind of target.', { values: ['session', 'actor'] }),
    f('target_id', 'keyword', 'Target identifier.'),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};
