import { useCallback, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router';
import type { ColumnDef, SortState } from './types';

/** `-startedAt` → { id: 'startedAt', desc: true }. */
export function parseSortParam(value: string | null): SortState | null {
  if (!value) return null;
  const desc = value.startsWith('-');
  const id = desc ? value.slice(1) : value;
  return id ? { id, desc } : null;
}

export function formatSortParam(sort: SortState | null): string | null {
  return sort ? `${sort.desc ? '-' : ''}${sort.id}` : null;
}

export function paramName(stateKey: string | null | undefined, name: string): string {
  return stateKey ? `${stateKey}.${name}` : name;
}

/**
 * Sort and visible columns of a DataTable, kept in the URL (`sort`, `cols`, prefixed with
 * `<stateKey>.` when a page has several tables). Pages that sort on the server read the sort
 * with this hook too.
 */
export function useTableUrlState<Row>(
  stateKey: string | null | undefined,
  columns: readonly ColumnDef<Row>[],
  defaultSort: SortState | null,
) {
  const [params, setParams] = useSearchParams();
  const sortKey = paramName(stateKey, 'sort');
  const colsKey = paramName(stateKey, 'cols');
  const urlEnabled = stateKey !== null;
  const [localSort, setLocalSort] = useState<SortState | null>(defaultSort);
  const [localVisible, setLocalVisible] = useState<string[] | null>(null);

  const sort = useMemo(() => {
    if (!urlEnabled) return localSort;
    const parsed = parseSortParam(params.get(sortKey));
    if (parsed && columns.some((c) => c.id === parsed.id && c.sortable !== false)) return parsed;
    return defaultSort;
  }, [urlEnabled, localSort, params, sortKey, columns, defaultSort]);

  const defaultVisible = useMemo(
    () => columns.filter((c) => !c.defaultHidden).map((c) => c.id),
    [columns],
  );
  const visible = useMemo(() => {
    const raw = urlEnabled ? params.get(colsKey) : (localVisible?.join(',') ?? null);
    if (!raw) return defaultVisible;
    const wanted = raw.split(',').filter((id) => columns.some((c) => c.id === id));
    const required = columns.filter((c) => c.required).map((c) => c.id);
    const ids = new Set([...wanted, ...required]);
    return columns.filter((c) => ids.has(c.id)).map((c) => c.id);
  }, [urlEnabled, localVisible, params, colsKey, columns, defaultVisible]);

  const update = useCallback(
    (changes: Record<string, string | null>) => {
      if (!urlEnabled) return;
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            if (v === null) p.delete(k);
            else p.set(k, v);
          }
          return p;
        },
        { replace: true },
      );
    },
    [urlEnabled, setParams],
  );

  const setSort = useCallback(
    (next: SortState | null) => {
      if (!urlEnabled) {
        setLocalSort(next);
        return;
      }
      const same =
        next && defaultSort && next.id === defaultSort.id && next.desc === defaultSort.desc;
      update({ [sortKey]: same ? null : formatSortParam(next) });
    },
    [urlEnabled, update, sortKey, defaultSort],
  );

  const setVisible = useCallback(
    (ids: string[]) => {
      if (!urlEnabled) {
        setLocalVisible(ids);
        return;
      }
      const isDefault =
        ids.length === defaultVisible.length && ids.every((id, i) => defaultVisible[i] === id);
      update({ [colsKey]: isDefault ? null : ids.join(',') });
    },
    [urlEnabled, update, colsKey, defaultVisible],
  );

  return { sort, setSort, visible, setVisible, defaultVisible };
}
