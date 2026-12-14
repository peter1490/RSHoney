import { useMemo } from 'react';
import { useLocation, useNavigate } from 'react-router';
import {
  useCreateSavedSearch,
  useDeleteSavedSearch,
  useSavedSearches,
  useSearchFields,
  useSessionSearch,
} from '@/api/queries';
import type { SessionSummary } from '@/api/types';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useTimeRange } from '@/app/time';
import { Button, Checkbox, EmptyState, ErrorState, Page, PageHeader } from '@/components';
import { DataTable, QueryBar, useTableUrlState, type SortState } from '@/investigation';
import { formatInt } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { SESSION_COLUMNS } from './columns';
import styles from './SessionsSearchPage.module.css';

export const SESSION_SEARCH_LIMIT = 10_000;
const DEFAULT_SORT: SortState = { id: '@timestamp', desc: true };
/** Selection pivots are capped so that the resulting query stays readable. */
const MAX_PIVOT = 50;

function pivot(field: string, values: Iterable<string>): string {
  const unique = [...new Set(values)].slice(0, MAX_PIVOT);
  return unique.map((v) => `${field}:${JSON.stringify(v)}`).join(' OR ');
}

/**
 * Sessions search (docs/05 §2.3): query language over the event schema, saved searches, global
 * time range, server-side sort, export. Query, sort, columns and options all live in the URL.
 */
export function SessionsSearchPage() {
  const { range } = useTimeRange();
  const navigate = useNavigate();
  const location = useLocation();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [collapsedParam] = useSearchParamState('collapsed', '');
  const setParams = useSetSearchParams();
  const includeCollapsed = collapsedParam === '1';
  const { sort } = useTableUrlState(undefined, SESSION_COLUMNS, DEFAULT_SORT);

  const fields = useSearchFields('sessions');
  const saved = useSavedSearches('sessions');
  const createSaved = useCreateSavedSearch('sessions');
  const deleteSaved = useDeleteSavedSearch('sessions');

  const params = useMemo(
    () => ({
      query,
      from: range.from,
      to: range.to,
      sort: sort
        ? { field: sort.id, direction: sort.desc ? ('desc' as const) : ('asc' as const) }
        : undefined,
      limit: SESSION_SEARCH_LIMIT,
      includeCollapsed,
    }),
    [query, range.from, range.to, sort, includeCollapsed],
  );
  const result = useSessionSearch(params);
  const data = result.data;

  const open = (s: SessionSummary) =>
    navigate(withGlobalParams(paths.session(s.id), location.search));
  const runPivot = (q: string) => setQuery(q);

  const savedQueries = useMemo(
    () =>
      (saved.data ?? []).map((s) => ({
        id: s.id,
        name: s.owner === 'shared' ? s.name : `${s.name} (${s.owner})`,
        query: s.query,
      })),
    [saved.data],
  );

  const suffix = data ? (
    <>
      {data.total > data.rows.length
        ? ` of ${formatInt(data.total)} (first ${formatInt(data.rows.length)} shown; refine the query)`
        : ''}
      {` · ${formatInt(data.tookMs)} ms`}
      {!includeCollapsed && data.collapsed > 0 ? ` · ${formatInt(data.collapsed)} collapsed` : ''}
    </>
  ) : null;

  return (
    <Page>
      <PageHeader
        title="Sessions"
        description="Search every session in the time range. Click a row or press Enter to open it."
      />
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.data ?? []}
          savedSearches={savedQueries}
          onSaveSearch={(name, q) => createSaved.mutateAsync({ name, query: q })}
          onDeleteSavedSearch={(id) => deleteSaved.mutateAsync(id)}
          busy={result.isFetching}
          label="Session query"
        />
        <div className={styles.options}>
          <Checkbox
            label="Include known scanners and our own tooling"
            checked={includeCollapsed}
            onChange={(e) => setParams({ collapsed: e.target.checked ? '1' : null })}
          />
          {data && !includeCollapsed && data.collapsed > 0 && (
            <span>
              {formatInt(data.collapsed)} sessions from research scanners and our own tooling are
              collapsed (docs/05 §8).
            </span>
          )}
        </div>
        {data && data.errors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {data.errors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
      </div>
      {result.isError && !data ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : (
        <DataTable
          label="Sessions"
          rows={data?.rows ?? []}
          columns={SESSION_COLUMNS}
          rowKey={(s) => s.id}
          defaultSort={DEFAULT_SORT}
          manualSort
          selectable
          loading={result.isPending}
          onRowActivate={open}
          rowTone={(s) =>
            s.decoy.exposure === 'internal' || s.severity === 'critical'
              ? 'danger'
              : s.degradedCount > 0
                ? 'warning'
                : null
          }
          exportName="sessions"
          height={560}
          countSuffix={suffix}
          selectionActions={(rows) => (
            <>
              <Button
                size="sm"
                onClick={() =>
                  runPivot(
                    pivot(
                      'source.ip',
                      rows.map((r) => r.source.ip),
                    ),
                  )
                }
              >
                Search these sources
              </Button>
              <Button
                size="sm"
                onClick={() =>
                  runPivot(
                    pivot(
                      'rshoney.actor.id',
                      rows.flatMap((r) => (r.actor ? [r.actor.id] : [])),
                    ),
                  )
                }
                disabled={!rows.some((r) => r.actor)}
              >
                Search these actors
              </Button>
            </>
          )}
          emptyState={
            <EmptyState
              title="No session matches"
              description={
                query
                  ? 'Widen the time range, include collapsed sources, or change the query.'
                  : 'No session in this time range.'
              }
            />
          }
        />
      )}
    </Page>
  );
}
