import { Plus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import type { FeedView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import { Banner, Button } from '@/components';
import { ListView, type SortState, useTableUrlState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { FEED_COLUMNS } from './columns';
import { useFeeds, useListsRefusal, useSharingFields } from './data';
import { NewFeedDialog } from './NewFeedDialog';
import { KIND_LABEL, ListsRefusedBanner } from './ui';
import styles from './sharing.module.css';
import { paths, parsePushed, parseSessions } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'created_at', desc: true };
const SHOWN = 5;

/**
 * Feeds (docs/05 §2.12): blocking lists and indicator sets, internal or for a partner. Opened with
 * `ioc=<kind>:<value>` (pushed from a session, an actor or an artifact, W1/W6) it asks which feed
 * should carry them and opens that feed with its "Add entries" form filled in.
 */
export function FeedsTab() {
  const navigate = useNavigate();
  const location = useLocation();
  const [params] = useSearchParams();
  const setParams = useSetSearchParams();
  const pushed = useMemo(() => parsePushed(params), [params]);
  const sessions = useMemo(() => parseSessions(params), [params]);
  const [query, setQuery] = useSearchParamState('feeds.q', '', { replace: false });
  const { sort } = useTableUrlState('feeds', FEED_COLUMNS, DEFAULT_SORT);
  const search = useMemo(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined }),
    [query, sort],
  );
  const result = useFeeds(search);
  const held = useListsRefusal();
  const fields = useSharingFields('listFeeds');
  const canCreate = useOperationAccess('createFeed');
  const [creating, setCreating] = useState(false);

  const open = (f: FeedView) =>
    navigate(
      withGlobalParams(
        pushed.length > 0 ? paths.feedWithIndicators(f.id, pushed, sessions) : paths.feed(f.id),
        location.search,
      ),
    );

  return (
    <>
      <ListsRefusedBanner refused={result.rows.find((f) => f.refused)?.refused ?? held} />
      {pushed.length > 0 && (
        <Banner label="Indicators to publish">
          <span>
            {pushed.length === 1 ? '1 indicator' : `${formatInt(pushed.length)} indicators`}
            {sessions.length > 0
              ? `, justified by ${sessions.length === 1 ? '1 session' : `${formatInt(sessions.length)} sessions`}`
              : ''}
            : open the feed that should carry them.
            <ul className={styles.pushed}>
              {pushed.slice(0, SHOWN).map((i, n) => (
                <li key={n}>
                  {KIND_LABEL[i.kind]} <span className="mono">{i.value}</span>
                </li>
              ))}
              {pushed.length > SHOWN && <li>and {formatInt(pushed.length - SHOWN)} more</li>}
            </ul>
          </span>
          <span className={styles.bannerActions}>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                const p = new URLSearchParams(params);
                p.delete('ioc');
                p.delete('session');
                navigate({ search: p.toString() }, { replace: true });
              }}
            >
              Dismiss
            </Button>
          </span>
        </Banner>
      )}
      <div className={styles.toolbar}>
        <span className={styles.muted}>
          Blocking feeds reach our own tools; external feeds go to a partner only after a second
          person approves.
        </span>
        <Button
          variant="primary"
          size="sm"
          icon={<Plus size={14} aria-hidden="true" />}
          disabled={!canCreate.allowed}
          title={canCreate.allowed ? undefined : canCreate.reason}
          onClick={() => setCreating(true)}
        >
          Create a feed
        </Button>
      </div>
      <ListView
        label="Feeds"
        noun="feed"
        stateKey="feeds"
        query={query}
        onQuery={setQuery}
        placeholder="e.g. purpose:blocking audience:external kind:address"
        fields={fields.fields}
        result={result}
        columns={FEED_COLUMNS}
        defaultSort={DEFAULT_SORT}
        rowKey={(f) => f.id}
        onRowActivate={open}
        rowTone={(f) => (f.effective_publication === 'pending_approval' ? 'warning' : null)}
        emptyTitle="No feed matches"
        emptyDescription={query ? 'Change the query.' : 'No feed has been created yet.'}
      />
      {creating && (
        <NewFeedDialog
          onClose={() => setCreating(false)}
          onCreated={(id) => {
            setCreating(false);
            setParams({ ioc: null, session: null });
            navigate(withGlobalParams(paths.feed(id), location.search));
          }}
        />
      )}
    </>
  );
}
