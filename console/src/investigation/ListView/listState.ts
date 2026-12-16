import { useMemo } from 'react';
import { rangeParams, useApiQuery, useExport, type ListOperationId } from '@/api';
import type { FieldCatalog } from '@/api/schemas';
import { useTimeRange } from '@/app/time';
import type { FieldDescriptor } from '@/lib/query';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import type { ColumnDef, SortState } from '../DataTable';
import { formatSortParam, useTableUrlState } from '../DataTable/useTableUrlState';

/** A time range in milliseconds since the epoch. */
type Range = { from: number; to: number };

/** What a list asks of a list operation: the analyst's query, the sort and the time range. */
export interface ListSearch {
  q: string;
  /** `field` or `-field` of the catalog's sortable fields. */
  sort?: string;
  /** On the catalog's time field; absent: every row whatever its time. */
  range?: Range;
}

/** Query parameters of a list operation (every one takes `q`, `sort`, `from` and `to`). */
export function listQueryParams(s: ListSearch) {
  return { q: s.q || undefined, sort: s.sort, ...(s.range ? rangeParams(s.range) : {}) };
}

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

function toDescriptors(catalog: FieldCatalog | undefined): FieldDescriptor[] {
  return (catalog?.fields ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    description: f.description,
    ...(f.values ? { values: f.values } : {}),
  }));
}

/** The search fields of a list operation, as the API describes them (`getListFields`). */
export function useListFields(operationId: ListOperationId) {
  const q = useApiQuery(
    'getListFields',
    { path: { operation_id: operationId } },
    { staleTime: Infinity },
  );
  const fields = useMemo<FieldDescriptor[]>(() => toDescriptors(q.data), [q.data]);
  return { ...q, fields };
}

/** Exports every row a list search matches, through the API (CSV or JSON lines). */
export function useListExport() {
  const run = useExport();
  return (id: ListOperationId, search: ListSearch, format: 'csv' | 'jsonl', name: string) =>
    run(id, { query: listQueryParams(search) } as Parameters<typeof run>[1], format, name);
}
