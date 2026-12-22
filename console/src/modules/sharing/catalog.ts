/**
 * Field catalogs the sharing mock serves through `getListFields`, mirroring the API's
 * `feed_fields`, `entry_fields`, `allow_fields` and `disclosure_fields`
 * (crates/rsh-api/src/modules/sharing/model.rs) and their default sorts. The console reads the
 * real catalogs from the API at run time.
 */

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

const KINDS = ['address', 'network', 'url', 'domain', 'file_hash', 'client_fingerprint'];
const SOURCE_CLASSES = [
  'unknown',
  'research_scanner',
  'own_tooling',
  'commodity_bot',
  'exploit_sprayer',
  'hands_on_operator',
  'targeted',
];

export const FEED_KEY_CATALOG: FieldCatalog = {
  operation_id: 'listFeedKeys',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('name', 'text', 'Which consumer holds it.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const FEED_CATALOG: FieldCatalog = {
  operation_id: 'listFeeds',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Feed identifier.'),
    f('name', 'text', 'Name.', { sortable: true }),
    f('purpose', 'keyword', 'Purpose.', { sortable: true, values: ['blocking', 'indicator_set'] }),
    f('kind', 'keyword', 'Kind carried.', { values: KINDS }),
    f('format', 'keyword', 'Format.', { values: ['plain', 'csv', 'jsonl', 'stix', 'misp'] }),
    f('audience', 'keyword', 'Audience.', { sortable: true, values: ['internal', 'external'] }),
    f('recipient', 'keyword', 'External recipient.'),
    f('publication', 'keyword', 'Stored publication state.', {
      sortable: true,
      values: ['active', 'pending_approval', 'rejected', 'expired'],
    }),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const ENTRY_CATALOG: FieldCatalog = {
  operation_id: 'listFeedEntries',
  default_sort: '-last_seen',
  time_field: 'last_seen',
  fields: [
    f('key', 'keyword', 'Canonical key.'),
    f('feed', 'keyword', 'Feed.', { exported: false }),
    f('kind', 'keyword', 'Kind.', { sortable: true, values: KINDS }),
    f('value', 'keyword', 'Canonical value.', { sortable: true }),
    f('address', 'ip', 'Address (address entries).', { exported: false }),
    f('confidence', 'number', 'Confidence.', { sortable: true }),
    f('first_seen', 'date', 'First sighting.', { sortable: true }),
    f('last_seen', 'date', 'Last sighting.', { sortable: true }),
    f('expires', 'date', 'Expiry.', { sortable: true }),
    f('source_class', 'keyword', 'Source class.', { values: SOURCE_CLASSES }),
    f('stage', 'keyword', 'Furthest stage.', {
      values: ['check', 'trigger', 'payload_delivery', 'execution', 'interactive'],
    }),
    f('honey_credential', 'boolean', 'Honey credential used.'),
    f('tag', 'keyword', 'Tag.'),
    f('vuln', 'keyword', 'Vulnerability.'),
    f('session', 'keyword', 'Session reference.'),
    f('published_by', 'keyword', 'Publisher.'),
  ],
};

export const ALLOW_CATALOG: FieldCatalog = {
  operation_id: 'listAllowEntries',
  default_sort: '-created_at',
  time_field: 'created_at',
  fields: [
    f('id', 'keyword', 'Entry identifier.'),
    f('category', 'keyword', 'Category.', {
      sortable: true,
      values: [
        'research_scanner',
        'content_delivery',
        'shared_egress',
        'own_organisation',
        'partner',
        'operator',
      ],
    }),
    f('kind', 'keyword', 'Matcher kind.', {
      sortable: true,
      values: ['network', 'domain', 'hash', 'fingerprint'],
    }),
    f('value', 'keyword', 'Canonical value.', { sortable: true }),
    f('note', 'text', 'Note.'),
    f('created_by', 'keyword', 'Creator.'),
    f('created_at', 'date', 'Creation time.', { sortable: true }),
  ],
};

export const DISCLOSURE_CATALOG: FieldCatalog = {
  operation_id: 'listDisclosures',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Disclosure identifier.'),
    f('recipient', 'keyword', 'Recipient.', { sortable: true }),
    f('recipient_kind', 'keyword', 'Recipient kind.', { values: ['vendor', 'cert', 'other'] }),
    f('title', 'text', 'Title.'),
    f('product', 'keyword', 'Product.', { sortable: true }),
    f('state', 'keyword', 'Stored state.', {
      sortable: true,
      values: ['pending_approval', 'approved', 'rejected', 'expired'],
    }),
    f('delivery', 'keyword', 'Delivery.', { values: ['not_sent', 'held', 'sent', 'failed'] }),
    f('requested_by', 'keyword', 'Requester.'),
    f('decided_by', 'keyword', 'Second person.'),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
    f('include_internals', 'boolean', 'Internals kept.'),
    f('session', 'keyword', 'Session behind it.'),
  ],
};
