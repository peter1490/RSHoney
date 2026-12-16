import { Download } from 'lucide-react';
import type { ReactNode } from 'react';
import { isApiError } from '@/api';
import type { Decision } from '@/auth';
import { Button, EmptyState, ErrorState, MenuButton, describeError, useToast } from '@/components';
import { DataTable, QueryBar, type ColumnDef, type SortState } from '@/investigation';
import type { FieldDescriptor } from '@/lib/query';
import { formatInt } from '@/lib/format';
import styles from './reports.module.css';

/** What a list hook of `@/api` gives (`useApiInfiniteList`). */
export interface ListResult<Row> {
  rows: Row[];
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

/**
 * One API-backed list: the filter bar over the operation's field catalog (filter errors shown
 * under it), the table sorted by the API, "load more", and the API export when `onExport` is
 * given. The same component lives in the sharing module: a candidate for `src/investigation/`.
 */
export function ListView<Row>({
  label,
  noun,
  stateKey,
  query,
  onQuery,
  placeholder,
  fields,
  result,
  columns,
  defaultSort,
  rowKey,
  onRowActivate,
  rowTone,
  emptyTitle,
  emptyDescription,
  exportAccess,
  onExport,
  height = 480,
}: {
  label: string;
  noun: string;
  stateKey: string;
  query: string;
  onQuery: (q: string) => void;
  placeholder: string;
  fields: FieldDescriptor[];
  result: ListResult<Row>;
  columns: readonly ColumnDef<Row>[];
  defaultSort: SortState;
  rowKey: (row: Row) => string;
  onRowActivate?: (row: Row) => void;
  rowTone?: (row: Row) => 'danger' | 'warning' | null;
  emptyTitle: string;
  emptyDescription: ReactNode;
  exportAccess?: Decision;
  onExport?: (format: 'csv' | 'jsonl') => Promise<void>;
  height?: number;
}) {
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
          fields={fields}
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
            stateKey={stateKey}
            rows={result.rows}
            columns={columns}
            rowKey={rowKey}
            defaultSort={defaultSort}
            manualSort
            loading={result.isPending}
            onRowActivate={onRowActivate}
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
                  items={[
                    { type: 'heading', id: 'h', label: `Every matching ${noun} (through the API)` },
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
                Load more
              </Button>
            </div>
          )}
        </>
      )}
    </>
  );
}
