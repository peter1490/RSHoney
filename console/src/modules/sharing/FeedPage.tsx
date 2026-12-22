import { ListPlus, Pencil, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router';
import { isApiError } from '@/api';
import type { FeedDetail, PublicationState, PublishedEntry, TwoPersonVerdict } from '@/api/schemas';
import { useTimeRange } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  Card,
  ErrorState,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
  useToast,
} from '@/components';
import { ListView, type SortState, useTableUrlState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { AddEntriesDialog } from './AddEntriesDialog';
import { ENTRY_COLUMNS } from './columns';
import {
  useDecideFeed,
  useFeed,
  useFeedEntries,
  useFeedEntriesExport,
  useSharingFields,
} from './data';
import { EntryDialog } from './EntryDialog';
import { FeedKeys } from './FeedKeys';
import { DeleteFeedDialog, EditFeedDialog } from './FeedSettings';
import { TwoPersonPanel, type RequestState } from './TwoPersonPanel';
import {
  AUDIENCE_LABEL,
  FORMAT_LABEL,
  KIND_LABEL,
  PURPOSE_LABEL,
  PublicationBadge,
  TLP_LABEL,
  ListsRefusedBanner,
} from './ui';
import styles from './sharing.module.css';
import { paths, parsePushed, parseSessions } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'last_seen', desc: true };

const REQUEST_STATE: Record<PublicationState, RequestState> = {
  pending_approval: 'pending',
  active: 'approved',
  rejected: 'rejected',
  expired: 'expired',
};

const PIPELINE = 'The pipeline writes this feed: it is read-only here';

/** Why entries cannot be added now, or null. */
export function addBlocked(
  feed: FeedDetail,
  access: { allowed: boolean; reason: string },
): string | null {
  if (!access.allowed) return access.reason;
  if (feed.origin === 'pipeline') return PIPELINE;
  if (feed.effective_publication === 'rejected')
    return 'Publication of this feed was rejected; it takes no more entries';
  if (feed.effective_publication === 'expired')
    return 'The approval request expired; this feed takes no more entries';
  return null;
}

/** Why the feed itself cannot be changed, or null. */
function changeBlocked(
  feed: FeedDetail,
  access: { allowed: boolean; reason: string },
): string | null {
  if (!access.allowed) return access.reason;
  return feed.origin === 'pipeline' ? PIPELINE : null;
}

/**
 * One feed (docs/05 §2.12) on `getFeed`: its rules, its delivery, the two-person request of an
 * external feed (`decideFeedPublication`, `If-Match`), and its entries (`listFeedEntries`, sorted
 * and exported by the API) with confidence, first and last seen, expiry and context. "Add
 * entries" (`addFeedEntries`) opens filled in when the URL carries `ioc` and `session`.
 */
export function FeedPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const toast = useToast();
  const { now } = useTimeRange();
  const [params] = useSearchParams();
  const pushed = useMemo(() => parsePushed(params), [params]);
  const sessions = useMemo(() => parseSessions(params), [params]);
  const q = useFeed(id);
  const canAdd = useOperationAccess('addFeedEntries');
  const canDecide = useOperationAccess('decideFeedPublication');
  const canEdit = useOperationAccess('updateFeed');
  const canDelete = useOperationAccess('deleteFeed');
  const [settings, setSettings] = useState<'edit' | 'delete' | null>(null);
  const [entry, setEntry] = useState<PublishedEntry | null>(null);
  const canExport = useOperationAccess('listFeedEntries');
  const { decide } = useDecideFeed();
  const [adding, setAdding] = useState(false);
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const { sort } = useTableUrlState('entries', ENTRY_COLUMNS, DEFAULT_SORT);
  const search = useMemo(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined }),
    [query, sort],
  );
  const entries = useFeedEntries(id, search);
  const fields = useSharingFields('listFeedEntries');
  const runExport = useFeedEntriesExport();

  if (q.isPending)
    return (
      <Page>
        <div className={styles.skeleton} aria-busy="true" aria-label="Loading feed">
          <Skeleton width={160} height={12} />
          <Skeleton width={420} height={28} />
        </div>
        <SkeletonText lines={8} lineHeight={16} />
      </Page>
    );
  if (q.isError)
    return (
      <Page>
        <PageHeader
          title={`Feed ${id}`}
          breadcrumbs={[{ label: 'Sharing', to: paths.sharing }, { label: id }]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );

  const feed = q.data;
  const blocked = addBlocked(feed, canAdd);
  const showAdd = adding || (pushed.length > 0 && blocked === null);
  const closeAdd = () => {
    setAdding(false);
    if (pushed.length > 0 || sessions.length > 0) {
      const p = new URLSearchParams(params);
      p.delete('ioc');
      p.delete('session');
      navigate({ search: p.toString() }, { replace: true });
    }
  };

  const onDecide = async (verdict: TwoPersonVerdict, comment: string | null) => {
    try {
      await decide(feed, { verdict, comment });
      toast.show({
        title: verdict === 'approve' ? 'Publication approved' : 'Publication rejected',
        description:
          verdict === 'approve'
            ? `Entries of ${feed.name} will be delivered to ${feed.recipient ?? 'the recipient'}.`
            : 'Nothing was sent.',
        tone: verdict === 'approve' ? 'success' : 'info',
      });
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) void q.refetch();
      throw err;
    }
  };

  return (
    <Page>
      <PageHeader
        breadcrumbs={[{ label: 'Sharing', to: paths.sharing }, { label: feed.name }]}
        title={<span className={styles.title}>{feed.name}</span>}
        meta={
          <span className={styles.headerMeta}>
            <PublicationBadge state={feed.effective_publication} />
            <span>{PURPOSE_LABEL[feed.purpose]}</span>
            <span>{AUDIENCE_LABEL[feed.audience]}</span>
          </span>
        }
        description={
          feed.description ? <span className={styles.note}>{feed.description}</span> : undefined
        }
        actions={
          <span className={styles.actions}>
            <Button
              size="sm"
              icon={<Pencil size={14} aria-hidden="true" />}
              disabled={!!changeBlocked(feed, canEdit)}
              title={changeBlocked(feed, canEdit) ?? undefined}
              onClick={() => setSettings('edit')}
            >
              Edit
            </Button>
            <Button
              size="sm"
              variant="danger"
              icon={<Trash2 size={14} aria-hidden="true" />}
              disabled={!!changeBlocked(feed, canDelete)}
              title={changeBlocked(feed, canDelete) ?? undefined}
              onClick={() => setSettings('delete')}
            >
              Delete
            </Button>
            <Button
              size="sm"
              variant="primary"
              icon={<ListPlus size={14} aria-hidden="true" />}
              disabled={blocked !== null}
              title={blocked ?? undefined}
              onClick={() => setAdding(true)}
            >
              Add entries
            </Button>
          </span>
        }
      />
      <ListsRefusedBanner refused={feed.refused} />
      {pushed.length > 0 && blocked !== null && (
        <Banner tone="warning" label="Indicators not added">
          {formatInt(pushed.length)} indicators came with the link, but they cannot be added here:{' '}
          {blocked}.
        </Banner>
      )}
      {feed.effective_publication === 'pending_approval' && (
        <Banner tone="warning" label="Publication pending">
          Entries can be added, but nothing is delivered to {feed.recipient ?? 'the recipient'}{' '}
          until a second person approves.
        </Banner>
      )}
      <div className={styles.split}>
        <div>
          <ListView
            label="Feed entries"
            noun="entry"
            stateKey="entries"
            query={query}
            onQuery={setQuery}
            placeholder="e.g. kind:address confidence>=90 stage:execution"
            fields={fields.fields}
            result={entries}
            columns={ENTRY_COLUMNS}
            defaultSort={DEFAULT_SORT}
            rowKey={(e) => e.key}
            onRowActivate={setEntry}
            emptyTitle="No entry matches"
            emptyDescription={query ? 'Change the query.' : 'This feed carries no entry yet.'}
            exportAccess={canExport}
            onExport={(format) => runExport(feed.id, search, format).then(() => undefined)}
          />
        </div>
        <div className={styles.panel}>
          <Card title="Rules">
            <dl className={styles.kv} aria-label="Feed rules">
              <dt>Kinds</dt>
              <dd>{feed.kinds.map((k) => KIND_LABEL[k]).join(', ')}</dd>
              <dt>Format</dt>
              <dd>{FORMAT_LABEL[feed.format]}</dd>
              <dt>Lowest confidence</dt>
              <dd>{formatInt(feed.min_confidence)}</dd>
              <dt>Longest lifetime</dt>
              <dd>{formatInt(Math.round(feed.max_ttl_secs / 86_400))} days</dd>
              <dt>Entries</dt>
              <dd>
                {formatInt(feed.entry_count)} of at most {formatInt(feed.max_entries)}
              </dd>
              <dt>Audience</dt>
              <dd>{AUDIENCE_LABEL[feed.audience]}</dd>
              {feed.recipient && (
                <>
                  <dt>Recipient</dt>
                  <dd>{feed.recipient}</dd>
                </>
              )}
              <dt>Marking (TLP)</dt>
              <dd>
                {feed.tlp ? TLP_LABEL[feed.tlp] : <span className={styles.muted}>Not set</span>}
              </dd>
              <dt>Written by</dt>
              <dd>
                {feed.origin === 'pipeline' ? 'The pipeline (read-only here)' : 'Publications'}
              </dd>
              <dt>Created</dt>
              <dd>
                {formatTimestamp(feed.created_at)} by {feed.created_by}
              </dd>
            </dl>
          </Card>
          <Card title="Delivery">
            <dl className={styles.kv} aria-label="Feed delivery">
              <dt>State</dt>
              <dd>{feed.delivery.enabled ? 'Delivering' : 'Not delivering'}</dd>
              <dt>Deliveries</dt>
              <dd>{formatInt(feed.delivery.sent)}</dd>
              <dt>Detail</dt>
              <dd className={styles.note}>{feed.delivery.detail}</dd>
            </dl>
          </Card>
          <FeedKeys feed={feed} />
          {feed.approval && (
            <TwoPersonPanel
              approval={feed.approval}
              state={REQUEST_STATE[feed.effective_publication]}
              access={canDecide}
              what="publishing this feed outside"
              approveText={`Entries of this feed will be delivered to ${feed.recipient ?? 'the recipient'}, outside the organisation.`}
              now={now}
              onDecide={onDecide}
            />
          )}
        </div>
      </div>
      {settings === 'edit' && <EditFeedDialog feed={feed} onClose={() => setSettings(null)} />}
      {settings === 'delete' && (
        <DeleteFeedDialog
          feed={feed}
          onClose={() => setSettings(null)}
          onDeleted={() => void navigate(paths.sharing)}
        />
      )}
      {entry && (
        <EntryDialog key={entry.key} feed={feed} row={entry} onClose={() => setEntry(null)} />
      )}
      {showAdd && (
        <AddEntriesDialog
          feed={feed}
          initial={pushed}
          sessions={sessions}
          now={now}
          onClose={closeAdd}
        />
      )}
    </Page>
  );
}
