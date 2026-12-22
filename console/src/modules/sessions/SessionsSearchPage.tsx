import { Download } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { isApiError, outcomeUnknown } from '@/api';
import type { SessionSummary } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useTimeRange } from '@/app/time';
import { usePermission } from '@/auth';
import {
  Button,
  describeError,
  EmptyState,
  ErrorState,
  failureTitle,
  MenuButton,
  Page,
  PageHeader,
  useToast,
} from '@/components';
import { DataTable, QueryBar, useTableUrlState, type SortState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { SESSION_COLUMNS } from './columns';
import { SavedSearchDialog } from './SavedSearchDialog';
import {
  useCreateSavedSearch,
  useDeleteSavedSearch,
  useListFields,
  useSavedSessionSearches,
  useSessionExport,
  useSessionSearch,
  type SessionSearch,
} from './data';
import styles from './SessionsSearchPage.module.css';

const DEFAULT_SORT: SortState = { id: 'started_at', desc: true };
/** Selection pivots are capped so that the resulting query stays readable. */
const MAX_PIVOT = 50;

/** A query matching any of the values; values are quoted with the grammar's own helper. */
export function pivot(field: string, values: Iterable<string>): string {
  const unique = [...new Set(values)].slice(0, MAX_PIVOT);
  return unique.map((v) => `${field}:${quoteValue(v)}`).join(' OR ');
}

/**
 * Sessions search (docs/05 §2.3): the API's filter grammar over its field catalog, global time
 * range, server-side sort, cursor paging, export through the API and saved searches. Query, sort
 * and columns live in the URL.
 */
export function SessionsSearchPage() {
  const { range } = useTimeRange();
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const { sort } = useTableUrlState(undefined, SESSION_COLUMNS, DEFAULT_SORT);

  const fields = useListFields('searchSessions');
  const saved = useSavedSessionSearches();
  const createSaved = useCreateSavedSearch();
  const [editing, setEditing] = useState<string | null>(null);
  const deleteSaved = useDeleteSavedSearch();
  const runExport = useSessionExport();
  const exportAllowed = usePermission('data.read');

  const search = useMemo<SessionSearch>(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined, range }),
    [query, sort, range],
  );
  const result = useSessionSearch(search);
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];

  const open = (s: SessionSummary) =>
    navigate(withGlobalParams(paths.session(s.id), location.search));

  const savedQueries = useMemo(
    () =>
      (saved.data?.items ?? []).map((v) => ({
        id: v.id,
        name: v.spec.shared ? v.spec.name : `${v.spec.name} (mine)`,
        query: v.spec.q,
      })),
    [saved.data],
  );

  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(search, format);
    } catch (err) {
      toast.show({
        title: 'Export failed',
        description: err instanceof Error ? err.message : undefined,
        tone: 'danger',
      });
    }
  };

  const removeSaved = async (id: string) => {
    const view = saved.data?.items.find((v) => v.id === id);
    if (!view) return;
    try {
      await deleteSaved(view);
    } catch (err) {
      const stale = isApiError(err) && err.isPreconditionFailed;
      if (stale || outcomeUnknown(err)) void saved.refetch();
      toast.show(
        stale
          ? {
              title: 'That saved search changed',
              description: 'Someone edited it after it was loaded. The list was reloaded.',
              tone: 'warning',
            }
          : {
              title: failureTitle(err, 'Saved search not deleted', 'Deletion: outcome unknown'),
              description: describeError(err),
              tone: 'danger',
            },
      );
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
        title="Sessions"
        description="Search every session in the time range. Click a row or press Enter to open it."
      />
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          savedSearches={savedQueries}
          onSaveSearch={(name, q) => createSaved(name, q, search.sort)}
          onDeleteSavedSearch={removeSaved}
          onEditSavedSearch={setEditing}
          busy={result.isFetching}
          label="Session query"
          placeholder="e.g. severity:high source.ip:203.0.113.0/24 -source_class:research_scanner"
        />
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
        {editing && (
          <SavedSearchDialog
            key={editing}
            id={editing}
            currentQuery={query}
            onClose={() => setEditing(null)}
          />
        )}
      </div>
      {result.isError && result.rows.length === 0 && filterErrors.length === 0 ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : (
        <>
          <DataTable
            label="Sessions"
            rows={result.rows}
            columns={SESSION_COLUMNS}
            rowKey={(s) => s.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            selectable
            loading={result.isPending}
            onRowActivate={open}
            rowTone={(s) =>
              s.severity === 'critical'
                ? 'danger'
                : (s.response_sources ?? []).includes('degraded')
                  ? 'warning'
                  : null
            }
            height={560}
            countSuffix={suffix}
            exportMenu={
              <MenuButton
                label="Export"
                icon={<Download size={14} aria-hidden="true" />}
                size="sm"
                align="end"
                disabled={!exportAllowed.allowed}
                items={[
                  { type: 'heading', id: 'h', label: 'Every matching session (through the API)' },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            selectionActions={(rows) => (
              <>
                <Button
                  size="sm"
                  onClick={() =>
                    setQuery(
                      pivot(
                        'source.ip',
                        rows.flatMap((r) => (r.source_ip ? [r.source_ip] : [])),
                      ),
                    )
                  }
                  disabled={!rows.some((r) => r.source_ip)}
                >
                  Search these sources
                </Button>
                <Button
                  size="sm"
                  onClick={() =>
                    setQuery(
                      pivot(
                        'actor',
                        rows.flatMap((r) => (r.actor_id ? [r.actor_id] : [])),
                      ),
                    )
                  }
                  disabled={!rows.some((r) => r.actor_id)}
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
                    ? 'Widen the time range or change the query.'
                    : 'No session in this time range.'
                }
              />
            }
          />
          {result.hasNextPage && (
            <div style={{ display: 'flex', justifyContent: 'center' }}>
              <Button
                onClick={() => void result.fetchNextPage()}
                loading={result.isFetchingNextPage}
              >
                Load more sessions
              </Button>
            </div>
          )}
        </>
      )}
    </Page>
  );
}
