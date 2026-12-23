import type { AllowView, DisclosureView, FeedView, PublishedEntry } from '@/api/schemas';
import { StageBadge } from '@/components';
import { EntityLink, type ColumnDef } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import {
  ALLOW_CATEGORY_LABEL,
  ALLOW_KIND_LABEL,
  AUDIENCE_LABEL,
  DELIVERY_LABEL,
  DisclosureStateBadge,
  FORMAT_LABEL,
  KIND_LABEL,
  PURPOSE_LABEL,
  PublicationBadge,
  RECIPIENT_KIND_LABEL,
  SOURCE_CLASS_LABEL,
} from './ui';
import styles from './sharing.module.css';

/** A time column: sorted newest first, shown in UTC. */
function time<R>(id: string, header: string, get: (r: R) => string): ColumnDef<R> {
  return {
    id,
    header,
    value: get,
    cell: (r) => <span className="num">{formatTimestamp(get(r))}</span>,
    width: 168,
    sortDescFirst: true,
  };
}

/** Feeds; ids are `listFeeds` catalog fields where the API sorts on them. */
export const FEED_COLUMNS: readonly ColumnDef<FeedView>[] = [
  { id: 'name', header: 'Name', value: (f) => f.name, width: 240, required: true },
  { id: 'purpose', header: 'Purpose', value: (f) => PURPOSE_LABEL[f.purpose], width: 120 },
  {
    id: 'kinds',
    header: 'Kinds',
    value: (f) => f.kinds.map((k) => KIND_LABEL[k]).join(', '),
    width: 200,
    sortable: false,
  },
  {
    id: 'format',
    header: 'Format',
    value: (f) => FORMAT_LABEL[f.format],
    width: 120,
    sortable: false,
  },
  {
    id: 'audience',
    header: 'Audience',
    value: (f) => AUDIENCE_LABEL[f.audience],
    width: 100,
    sortable: false,
  },
  {
    id: 'publication',
    header: 'Publication',
    value: (f) => f.effective_publication,
    cell: (f) => <PublicationBadge state={f.effective_publication} />,
    width: 150,
  },
  {
    id: 'recipient',
    header: 'Recipient',
    value: (f) => f.recipient ?? null,
    width: 200,
    sortable: false,
  },
  time<FeedView>('created_at', 'Created (UTC)', (f) => f.created_at),
];

/** Entries of a feed; ids are `listFeedEntries` catalog fields where the API sorts on them. */
export const ENTRY_COLUMNS: readonly ColumnDef<PublishedEntry>[] = [
  {
    id: 'value',
    header: 'Value',
    value: (e) => e.value,
    cell: (e) =>
      e.kind === 'address' ? (
        <EntityLink kind="ip" id={e.value} plain />
      ) : (
        <span className={styles.mono}>
          {e.method ? `${e.method}:` : ''}
          {e.value}
        </span>
      ),
    width: 320,
    required: true,
  },
  { id: 'kind', header: 'Kind', value: (e) => KIND_LABEL[e.kind], width: 120 },
  {
    id: 'confidence',
    header: 'Confidence',
    value: (e) => e.confidence,
    width: 100,
    align: 'end',
    sortDescFirst: true,
  },
  time<PublishedEntry>('first_seen', 'First seen (UTC)', (e) => e.first_seen),
  time<PublishedEntry>('last_seen', 'Last seen (UTC)', (e) => e.last_seen),
  time<PublishedEntry>('expires', 'Expires (UTC)', (e) => e.expires),
  {
    id: 'stage',
    header: 'Stage',
    value: (e) => e.max_stage ?? null,
    cell: (e) => (e.max_stage ? <StageBadge stage={e.max_stage} /> : '—'),
    width: 140,
    sortable: false,
  },
  {
    id: 'source_class',
    header: 'Source class',
    value: (e) => SOURCE_CLASS_LABEL[e.source_class],
    width: 150,
    sortable: false,
  },
  {
    id: 'sessions',
    header: 'Sessions',
    value: (e) => e.session_count,
    cell: (e) =>
      e.sessions[0] ? (
        <span className={styles.actions}>
          <EntityLink kind="session" id={e.sessions[0]} plain />
          {e.session_count > 1 && (
            <span className={styles.muted}>+{formatInt(e.session_count - 1)}</span>
          )}
        </span>
      ) : (
        '—'
      ),
    width: 260,
    sortable: false,
  },
  {
    id: 'context',
    header: 'Context',
    value: (e) => [...e.vulns, ...e.tags].join(', '),
    cell: (e) => <span className={styles.mono}>{[...e.vulns, ...e.tags].join(', ') || '—'}</span>,
    width: 220,
    sortable: false,
  },
  {
    id: 'published_by',
    header: 'Published by',
    value: (e) => e.published_by,
    width: 140,
    sortable: false,
    defaultHidden: true,
  },
];

/** Allow-list entries; ids are `listAllowEntries` catalog fields where the API sorts on them. */
export const ALLOW_COLUMNS: readonly ColumnDef<AllowView>[] = [
  {
    id: 'category',
    header: 'Category',
    value: (a) => ALLOW_CATEGORY_LABEL[a.category],
    width: 190,
  },
  { id: 'kind', header: 'Matches', value: (a) => ALLOW_KIND_LABEL[a.kind], width: 150 },
  {
    id: 'value',
    header: 'Value',
    value: (a) => a.value,
    cell: (a) => (
      <span className={styles.mono}>
        {a.method ? `${a.method}:` : ''}
        {a.value}
      </span>
    ),
    width: 300,
    required: true,
  },
  { id: 'note', header: 'Note', value: (a) => a.note, width: 320, sortable: false },
  {
    id: 'created_by',
    header: 'Added by',
    value: (a) => a.created_by,
    width: 130,
    sortable: false,
  },
  time<AllowView>('created_at', 'Added (UTC)', (a) => a.created_at),
];

/** Disclosures; ids are `listDisclosures` catalog fields where the API sorts on them. */
export const DISCLOSURE_COLUMNS: readonly ColumnDef<DisclosureView>[] = [
  {
    id: 'title',
    header: 'Title',
    value: (d) => d.title,
    cell: (d) => <span className={styles.title}>{d.title}</span>,
    width: 340,
    required: true,
    sortable: false,
  },
  { id: 'recipient', header: 'Recipient', value: (d) => d.recipient, width: 220 },
  {
    id: 'recipient_kind',
    header: 'Kind',
    value: (d) => RECIPIENT_KIND_LABEL[d.recipient_kind],
    width: 110,
    sortable: false,
  },
  { id: 'product', header: 'Product', value: (d) => d.product, width: 200 },
  {
    id: 'state',
    header: 'State',
    value: (d) => d.effective_state,
    cell: (d) => <DisclosureStateBadge state={d.effective_state} />,
    width: 150,
  },
  {
    id: 'delivery',
    header: 'Delivery',
    value: (d) => DELIVERY_LABEL[d.delivery],
    width: 200,
    sortable: false,
  },
  time<DisclosureView>('requested_at', 'Requested (UTC)', (d) => d.approval.requested_at),
];
