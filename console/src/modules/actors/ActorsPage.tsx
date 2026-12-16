import { Download } from 'lucide-react';
import { useMemo } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { isApiError } from '@/api';
import type { ActorSummary } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useTimeRange } from '@/app/time';
import { usePermission } from '@/auth';
import {
  Badge,
  Button,
  Checkbox,
  EmptyState,
  ErrorState,
  MenuButton,
  Page,
  PageHeader,
  SourceClassBadge,
  useToast,
  describeError,
} from '@/components';
import {
  DataTable,
  EntityLink,
  QueryBar,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { ActorsNav } from './ActorsNav';
import { useActorExport, useActorSearch, useListFields, type ActorSearch } from './data';
import { actorPaths } from './paths';
import styles from './actors.module.css';

const DEFAULT_SORT: SortState = { id: 'last_seen', desc: true };

export const STATUS_LABEL = {
  live: 'Live',
  merged: 'Merged',
  split: 'Split',
  retired: 'Retired',
} as const;

export const STATUS_TONE = {
  live: 'success',
  merged: 'neutral',
  split: 'info',
  retired: 'neutral',
} as const;

/** Columns of the actor list; ids are the `listActors` catalog fields, so sort goes to the API. */
export const ACTOR_COLUMNS: readonly ColumnDef<ActorSummary>[] = [
  {
    id: 'name',
    header: 'Actor',
    value: (a) => a.name ?? a.id,
    cell: (a) => <EntityLink kind="actor" id={a.id} label={a.name ?? undefined} plain />,
    width: 220,
    required: true,
  },
  {
    id: 'status',
    header: 'Status',
    value: (a) => a.status,
    cell: (a) => <Badge tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Badge>,
    width: 96,
    sortable: false,
  },
  {
    id: 'sources',
    header: 'Sources',
    value: (a) => a.source_count,
    cell: (a) => formatInt(a.source_count),
    width: 86,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'sessions',
    header: 'Sessions',
    value: (a) => a.sessions,
    cell: (a) => formatInt(a.sessions),
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'class',
    header: 'Classes',
    value: (a) => a.source_classes,
    cell: (a) => (
      <span className={styles.meta}>
        {a.source_classes.map((c) => (
          <SourceClassBadge key={c} value={c} />
        ))}
      </span>
    ),
    width: 220,
    sortable: false,
  },
  {
    id: 'vuln',
    header: 'Vulnerabilities',
    value: (a) => a.vulns,
    cell: (a) => (a.vulns.length ? a.vulns.join(', ') : '—'),
    width: 200,
    sortable: false,
  },
  {
    id: 'tool',
    header: 'Tools',
    value: (a) => a.tools,
    cell: (a) => (a.tools.length ? a.tools.join(', ') : '—'),
    width: 170,
    sortable: false,
  },
  {
    id: 'last_seen',
    header: 'Last seen (UTC)',
    value: (a) => a.last_seen,
    cell: (a) => <span className="num">{a.last_seen ? formatTimestamp(a.last_seen) : '—'}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'first_seen',
    header: 'First seen (UTC)',
    value: (a) => a.first_seen,
    cell: (a) => <span className="num">{a.first_seen ? formatTimestamp(a.first_seen) : '—'}</span>,
    width: 168,
    sortDescFirst: true,
    defaultHidden: true,
  },
  {
    id: 'cohesion',
    header: 'Cohesion',
    value: (a) => a.cohesion,
    cell: (a) =>
      a.cohesion === null || a.cohesion === undefined ? '—' : `${Math.round(a.cohesion * 100)} %`,
    width: 92,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'review_required',
    header: 'Review',
    value: (a) => (a.review_required ? 'review required' : ''),
    cell: (a) => (a.review_required ? <Badge tone="warning">Review required</Badge> : '—'),
    width: 140,
    sortable: false,
  },
  {
    id: 'id',
    header: 'Actor id',
    value: (a) => a.id,
    cell: (a) => <span className="mono">{a.id}</span>,
    width: 250,
    sortable: false,
    defaultHidden: true,
  },
];

/**
 * Actor list (docs/05 §2.4): the API's filter grammar over the `listActors` catalog, actors active
 * in the time range, merged and split actors on request, export through the API. Query, sort,
 * columns and the retired toggle live in the URL.
 */
export function ActorsPage() {
  const { range } = useTimeRange();
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [retired, setRetired] = useSearchParamState('retired', '');
  const { sort } = useTableUrlState(undefined, ACTOR_COLUMNS, DEFAULT_SORT);
  const fields = useListFields('listActors');
  const exportAllowed = usePermission('data.read');
  const runExport = useActorExport();

  const search = useMemo<ActorSearch>(
    () => ({
      q: query,
      sort: formatSortParam(sort) ?? undefined,
      range,
      includeRetired: retired === '1',
    }),
    [query, sort, range, retired],
  );
  const result = useActorSearch(search);
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];

  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(search, format);
    } catch (err) {
      toast.show({ title: 'Export failed', description: describeError(err), tone: 'danger' });
    }
  };

  const total = result.total;
  const suffix =
    total !== null && total > result.rows.length
      ? ` of ${formatInt(total)} (${formatInt(result.rows.length)} loaded)`
      : null;

  return (
    <Page>
      <PageHeader
        title="Actors & campaigns"
        description="Clusters of sources that share fingerprints, behaviour, payloads or honeytokens, active in the time range."
      />
      <ActorsNav />
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          busy={result.isFetching}
          label="Actor query"
          placeholder="e.g. vuln:CVE-2024-3400 class:targeted address:203.0.113.0/24"
        />
        <div className={styles.controlsRow}>
          <Checkbox
            label="Include merged, split and retired actors"
            checked={retired === '1'}
            onChange={(e) => setRetired(e.target.checked ? '1' : '')}
          />
        </div>
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
      </div>
      {result.isError && result.rows.length === 0 && filterErrors.length === 0 ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : (
        <>
          <DataTable
            label="Actors"
            rows={result.rows}
            columns={ACTOR_COLUMNS}
            rowKey={(a) => a.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            loading={result.isPending}
            onRowActivate={(a) =>
              navigate(withGlobalParams(actorPaths.actor(a.id), location.search))
            }
            rowTone={(a) => (a.review_required ? 'warning' : null)}
            height={520}
            countSuffix={suffix}
            exportMenu={
              <MenuButton
                label="Export"
                icon={<Download size={14} aria-hidden="true" />}
                size="sm"
                align="end"
                disabled={!exportAllowed.allowed}
                title={exportAllowed.reason || undefined}
                items={[
                  { type: 'heading', id: 'h', label: 'Every matching actor (through the API)' },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            emptyState={
              <EmptyState
                title="No actor matches"
                description={
                  query
                    ? 'Widen the time range or change the query.'
                    : 'No actor active in this time range.'
                }
              />
            }
          />
          {result.hasNextPage && (
            <div className={styles.loadMore}>
              <Button
                onClick={() => void result.fetchNextPage()}
                loading={result.isFetchingNextPage}
              >
                Load more actors
              </Button>
            </div>
          )}
        </>
      )}
    </Page>
  );
}
