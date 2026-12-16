import { Download } from 'lucide-react';
import type { ReactNode } from 'react';
import { isApiError, type ListOperationId } from '@/api';
import { usePermission, type Decision } from '@/auth';
import { Button, EmptyState, ErrorState, MenuButton, describeError, useToast } from '@/components';
import { formatInt } from '@/lib/format';
import type { FieldDescriptor } from '@/lib/query';
import { DataTable, type ColumnDef, type SortState } from '../DataTable';
import { QueryBar } from '../QueryBar';
import { useListExport, useListFields, type ListSearch } from './listState';
import styles from './ListView.module.css';

/** What a list hook of `@/api` gives (`useApiInfiniteList`). */
export interface ListResult<Row> {
  rows: readonly Row[];
  total: number | null;
  error: unknown;
  isError: boolean;
  isPending: boolean;
  isFetching: boolean;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  fetchNextPage: () => unknown;
  refetch: () => unknown;
}

export interface ListViewProps<Row> {
  /** Accessible name of the table. */
  label: string;
  /** Accessible name of the query bar (default "<label> query"). */
  queryLabel?: string;
  placeholder: string;
  /** Singular noun of a row, for the export menu. */
  noun: string;
  query: string;
  onQuery: (q: string) => void;
  /** The operation's search fields (`useListFields`). */
  fields: readonly FieldDescriptor[];
  result: ListResult<Row>;
  columns: readonly ColumnDef<Row>[];
  rowKey: (row: Row) => string;
  defaultSort: SortState;
  /** Key of the table's own state (column widths) when a page shows several lists. */
  stateKey?: string;
  onRowActivate?: (row: Row) => void;
  currentRowKey?: string | null;
  rowTone?: (row: Row) => 'danger' | 'warning' | null;
  /** Controls under the query bar (quick filters). */
  controls?: ReactNode;
  emptyTitle: string;
  emptyDescription: ReactNode;
  /** Exports every matching row through the API; no export menu without it. */
  onExport?: (format: 'csv' | 'jsonl') => Promise<unknown>;
  /** The caller's right to export (the menu is disabled, with the reason, without it). */
  exportAccess?: Decision;
  /** Heading of the export menu (default "Every matching <noun> (through the API)"). */
  exportHeading?: string;
  /** Label of the "load more" button (default "Load more"). */
  loadMoreLabel?: string;
  height?: number;
}

/**
 * One API-backed list: the filter bar over the operation's field catalog (the API's filter
 * errors shown under it), the table sorted by the API, a failure state, the API export of every
 * matching row, and paging by cursor.
 */
export function ListView<Row>({
  label,
  queryLabel,
  placeholder,
  noun,
  query,
  onQuery,
  fields,
  result,
  columns,
  rowKey,
  defaultSort,
  stateKey,
  onRowActivate,
  currentRowKey,
  rowTone,
  controls,
  emptyTitle,
  emptyDescription,
  onExport,
  exportAccess,
  exportHeading,
  loadMoreLabel = 'Load more',
  height = 480,
}: ListViewProps<Row>) {
  const toast = useToast();
  const filterErrors =
    isApiError(result.error) && result.error.code === 'invalid_filter'
      ? result.error.fieldErrors
      : [];
  const total = result.total;
  const suffix =
    total !== null && total > result.rows.length
      ? ` of ${formatInt(total)} (${formatInt(result.rows.length)} loaded)`
      : null;

  const exportAs = async (format: 'csv' | 'jsonl') => {
    if (!onExport) return;
    try {
      await onExport(format);
    } catch (err) {
      toast.show({ title: 'Export failed', description: describeError(err), tone: 'danger' });
    }
  };

  return (
    <>
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={onQuery}
          fields={[...fields]}
          busy={result.isFetching}
          label={queryLabel ?? `${label} query`}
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
            stateKey={stateKey}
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
              onExport ? (
                <MenuButton
                  label="Export"
                  icon={<Download size={14} aria-hidden="true" />}
                  size="sm"
                  align="end"
                  disabled={exportAccess ? !exportAccess.allowed : false}
                  title={exportAccess && !exportAccess.allowed ? exportAccess.reason : undefined}
                  items={[
                    {
                      type: 'heading',
                      id: 'h',
                      label: exportHeading ?? `Every matching ${noun} (through the API)`,
                    },
                    { id: 'csv', label: 'CSV', onSelect: () => void exportAs('csv') },
                    { id: 'jsonl', label: 'JSON lines', onSelect: () => void exportAs('jsonl') },
                  ]}
                />
              ) : undefined
            }
            emptyState={<EmptyState title={emptyTitle} description={emptyDescription} />}
          />
          {result.hasNextPage && (
            <div className={styles.more}>
              <Button
                onClick={() => void result.fetchNextPage()}
                loading={result.isFetchingNextPage}
              >
                {loadMoreLabel}
              </Button>
            </div>
          )}
        </>
      )}
    </>
  );
}

export interface OperationListViewProps<Row> extends Omit<
  ListViewProps<Row>,
  | 'fields'
  | 'onQuery'
  | 'emptyTitle'
  | 'emptyDescription'
  | 'onExport'
  | 'exportAccess'
  | 'exportHeading'
  | 'loadMoreLabel'
> {
  operationId: ListOperationId;
  setQuery: (q: string) => void;
  /** The search the list was read with (exported as is). */
  search: ListSearch;
  /** Shown when nothing matches; with a query, the description suggests widening it. */
  empty: { title: string; description: string };
}

/**
 * A list view over one list operation with the URL state of `useListUrlState`: the fields come
 * from the API's catalog and the export (permission `data.read`) sends the same search.
 */
export function OperationListView<Row>({
  operationId,
  setQuery,
  search,
  empty,
  ...props
}: OperationListViewProps<Row>) {
  const fields = useListFields(operationId);
  const exportAccess = usePermission('data.read');
  const runExport = useListExport();
  return (
    <ListView
      {...props}
      fields={fields.fields}
      onQuery={setQuery}
      emptyTitle={empty.title}
      emptyDescription={
        props.query ? 'Widen the time range or change the query.' : empty.description
      }
      exportAccess={exportAccess}
      exportHeading={`Every matching ${props.noun} row (through the API)`}
      onExport={(format) =>
        runExport(operationId, search, format, props.label.toLowerCase().replace(/\s+/g, '-'))
      }
      loadMoreLabel={`Load more ${props.noun}s`}
    />
  );
}
