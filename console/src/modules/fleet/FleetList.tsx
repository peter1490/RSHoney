import type { ReactNode } from 'react';
import { isApiError } from '@/api';
import { EmptyState, ErrorState } from '@/components';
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
import { allOf, useListFields, type ListSearch } from './data';
import { LoadMore, styles } from './ui';

type ListOp = Parameters<typeof useListFields>[0];

/**
 * The URL state of a fleet list: the query (`q`, one history entry per search), the sort
 * (`sort`) and extra filter clauses built by the page from its own URL parameters.
 */
export function useFleetListState<Row>(
  listOp: ListOp,
  columns: readonly ColumnDef<Row>[],
  defaultSort: SortState,
  extra: readonly string[] = [],
) {
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const fields = useListFields(listOp);
  const { sort } = useTableUrlState(undefined, columns, defaultSort);
  const q = allOf([query, ...extra]);
  const search: ListSearch = { q, sort: formatSortParam(sort) ?? undefined };
  return { query, setQuery, fields: fields.fields, q, search };
}

/** What a list view needs of `useApiInfiniteList`. */
export interface ListResult<Row> {
  rows: readonly Row[];
  total: number | null;
  isPending: boolean;
  isError: boolean;
  isFetching: boolean;
  isFetchingNextPage: boolean;
  hasNextPage: boolean;
  error: unknown;
  refetch: () => unknown;
  fetchNextPage: () => unknown;
}

export interface FleetListViewProps<Row> {
  label: string;
  state: ReturnType<typeof useFleetListState<Row>>;
  result: ListResult<Row>;
  columns: readonly ColumnDef<Row>[];
  rowKey: (row: Row) => string;
  defaultSort: SortState;
  onRowActivate?: (row: Row) => void;
  rowTone?: (row: Row) => 'danger' | 'warning' | null;
  placeholder: string;
  /** Filters shown before the query bar. */
  filters?: ReactNode;
  emptyTitle: string;
  emptyDescription?: string;
  exportName: string;
  /** Lower-case plural for "Load more …". */
  noun: string;
}

/** Query bar, filter errors, table and "Load more" of a fleet list (server-side sort). */
export function FleetListView<Row>({
  label,
  state,
  result,
  columns,
  rowKey,
  defaultSort,
  onRowActivate,
  rowTone,
  placeholder,
  filters,
  emptyTitle,
  emptyDescription,
  exportName,
  noun,
}: FleetListViewProps<Row>) {
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];
  return (
    <>
      <div className={styles.controls}>
        {filters && <div className={styles.filters}>{filters}</div>}
        <QueryBar
          value={state.query}
          onSubmit={state.setQuery}
          fields={state.fields}
          busy={result.isFetching}
          label={`${label} query`}
          placeholder={placeholder}
        />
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
            rowTone={rowTone}
            height={480}
            exportName={exportName}
            countSuffix={
              result.total !== null && result.total > result.rows.length
                ? ` of ${formatInt(result.total)} (${formatInt(result.rows.length)} loaded)`
                : null
            }
            emptyState={
              <EmptyState
                title={emptyTitle}
                description={
                  state.q ? 'Change the filters or the query.' : (emptyDescription ?? undefined)
                }
              />
            }
          />
          <LoadMore
            hasNext={result.hasNextPage}
            loading={result.isFetchingNextPage}
            onLoad={() => void result.fetchNextPage()}
            label={`Load more ${noun}`}
          />
        </>
      )}
    </>
  );
}
