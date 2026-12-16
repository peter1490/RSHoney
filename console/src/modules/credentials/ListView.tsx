import { Download } from 'lucide-react';
import { useMemo, type ReactNode } from 'react';
import { isApiError, type ListOperationId } from '@/api';
import { useTimeRange } from '@/app/time';
import { usePermission } from '@/auth';
import { Button, EmptyState, ErrorState, MenuButton, describeError, useToast } from '@/components';
import {
  DataTable,
  QueryBar,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { useListExport, useListFields, type ListSearch } from './data';
import styles from './credentials.module.css';

/**
 * URL state of a list view: the query (`q`), the sort of the table (`sort`) and the global time
 * range (unless `allTime`). `extra` is ANDed to the analyst's query (quick filters kept in
 * their own parameter).
 */
export function useListUrlState<Row>(
  columns: readonly ColumnDef<Row>[],
  defaultSort: SortState,
  extra?: string,
  options: { allTime?: boolean } = {},
) {
  const { range: globalRange } = useTimeRange();
  // Long-lived records (plantings, requests) are listed whatever the global time range.
  const range = options.allTime ? null : globalRange;
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const { sort } = useTableUrlState(undefined, columns, defaultSort);
  const search = useMemo<ListSearch>(() => {
    const q = extra ? (query.trim() ? `(${query}) AND ${extra}` : extra) : query;
    return { q, sort: formatSortParam(sort) ?? undefined, range: range ?? undefined };
  }, [query, sort, range, extra]);
  return { query, setQuery, search };
}

/** What a list view needs from `useApiInfiniteList`. */
export interface ListResult<Row> {
  rows: readonly Row[];
  total: number | null;
  error: Error | null;
  isError: boolean;
  isPending: boolean;
  isFetching: boolean;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  refetch: () => unknown;
  fetchNextPage: () => unknown;
}

export interface ListViewProps<Row> {
  operationId: ListOperationId;
  /** Accessible name of the table. */
  label: string;
  /** Accessible name of the query bar. */
  queryLabel: string;
  placeholder: string;
  /** Plural noun for the export menu and the "load more" button. */
  noun: string;
  query: string;
  setQuery: (q: string) => void;
  search: ListSearch;
  result: ListResult<Row>;
  columns: readonly ColumnDef<Row>[];
  rowKey: (row: Row) => string;
  defaultSort: SortState;
  onRowActivate?: (row: Row) => void;
  currentRowKey?: string | null;
  rowTone?: (row: Row) => 'danger' | 'warning' | null;
  /** Controls under the query bar (quick filters). */
  controls?: ReactNode;
  empty: { title: string; description: string };
  height?: number;
}

/**
 * A credential list: the API's filter grammar over the operation's catalog, sort and query in
 * the URL, the API's filter errors, a failure state, export of every matching row through the
 * API, and paging by cursor.
 */
export function ListView<Row>({
  operationId,
  label,
  queryLabel,
  placeholder,
  noun,
  query,
  setQuery,
  search,
  result,
  columns,
  rowKey,
  defaultSort,
  onRowActivate,
  currentRowKey,
  rowTone,
  controls,
  empty,
  height = 480,
}: ListViewProps<Row>) {
  const toast = useToast();
  const fields = useListFields(operationId);
  const exportAllowed = usePermission('data.read');
  const runExport = useListExport();
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];

  const exportAs = async (format: 'csv' | 'jsonl') => {
    try {
      await runExport(operationId, search, format, label.toLowerCase().replace(/\s+/g, '-'));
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
    <>
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          busy={result.isFetching}
          label={queryLabel}
          placeholder={placeholder}
        />
        {controls && <div className={styles.controlsRow}>{controls}</div>}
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
            label={label}
            rows={result.rows}
            columns={columns}
            rowKey={rowKey}
            defaultSort={defaultSort}
            manualSort
            loading={result.isPending}
            onRowActivate={onRowActivate}
            currentRowKey={currentRowKey}
            rowTone={rowTone}
            height={height}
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
                  {
                    type: 'heading',
                    id: 'h',
                    label: `Every matching ${noun} row (through the API)`,
                  },
                  { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                  { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                ]}
              />
            }
            emptyState={
              <EmptyState
                title={empty.title}
                description={
                  query ? 'Widen the time range or change the query.' : empty.description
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
                Load more {noun}s
              </Button>
            </div>
          )}
        </>
      )}
    </>
  );
}
