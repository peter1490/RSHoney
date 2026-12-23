import { ArrowDown, ArrowUp, ArrowUpDown, Columns3, Download } from 'lucide-react';
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from 'react';
import { cx, EmptyState, MenuButton, type MenuEntry } from '@/components';
import { formatInt } from '@/lib/format';
import { downloadFile, safeFileName, toCsv, toJson, type ExportCell } from '@/lib/export';
import { useVirtualRows } from '@/lib/hooks/useVirtualRows';
import styles from './DataTable.module.css';
import type { CellValue, ColumnDef, SortState } from './types';
import { useTableUrlState } from './useTableUrlState';

export interface DataTableProps<Row> {
  /** Accessible name of the table. */
  label: string;
  rows: readonly Row[];
  columns: readonly ColumnDef<Row>[];
  rowKey: (row: Row) => string;
  /**
   * Prefix of the URL parameters holding sort and visible columns. `undefined` uses plain `sort`
   * and `cols` (one table per page); `null` keeps the state in memory only.
   */
  stateKey?: string | null;
  defaultSort?: SortState | null;
  /** Rows are already sorted by the server; the table only reports sort changes (via the URL). */
  manualSort?: boolean;
  selectable?: boolean;
  /** Actions shown when rows are selected. */
  selectionActions?: (selected: Row[]) => ReactNode;
  /** Opens a row (click, or Enter on the active row). */
  onRowActivate?: (row: Row) => void;
  /** Key of the row to mark as current (e.g. the transaction being viewed). */
  currentRowKey?: string | null;
  rowTone?: (row: Row) => 'danger' | 'warning' | null;
  height?: number;
  rowHeight?: number;
  /** Base name of exported files. */
  exportName?: string;
  /**
   * Replaces the built-in export of the loaded rows, e.g. with the API's own export of every
   * matching row (`useExport`); `null` removes the export menu.
   */
  exportMenu?: ReactNode | null;
  /** Extra controls at the start of the toolbar. */
  toolbar?: ReactNode;
  /** Text after the row count, e.g. "of 120,431 (first 10,000 shown)". */
  countSuffix?: ReactNode;
  emptyState?: ReactNode;
  loading?: boolean;
}

function asText(v: CellValue): string {
  if (v === null || v === undefined) return '';
  if (Array.isArray(v)) return v.join(', ');
  return String(v);
}

function compareValues(a: CellValue, b: CellValue): number {
  const an = a === null || a === undefined || (Array.isArray(a) && a.length === 0);
  const bn = b === null || b === undefined || (Array.isArray(b) && b.length === 0);
  if (an || bn) return an === bn ? 0 : an ? 1 : -1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'boolean' && typeof b === 'boolean') return a === b ? 0 : a ? -1 : 1;
  const as = asText(a).toLowerCase();
  const bs = asText(b).toLowerCase();
  return as < bs ? -1 : as > bs ? 1 : 0;
}

/** Sorts rows by a column; stable, nulls last in both directions. */
export function sortRows<Row>(rows: readonly Row[], column: ColumnDef<Row>, desc: boolean): Row[] {
  const keyed = rows.map((row, i) => ({ row, i, v: column.value(row) }));
  keyed.sort((x, y) => {
    const xn = x.v === null || x.v === undefined;
    const yn = y.v === null || y.v === undefined;
    if (xn || yn) return xn === yn ? x.i - y.i : xn ? 1 : -1;
    const c = compareValues(x.v, y.v);
    return c === 0 ? x.i - y.i : desc ? -c : c;
  });
  return keyed.map((k) => k.row);
}

/**
 * The investigation table: virtualised (100k rows stay fluid), sortable, column chooser, row
 * selection, CSV and JSON export, with sort and columns in the URL.
 *
 * Keyboard (table focused): ↑/↓ move, PgUp/PgDn page, Home/End first/last, Enter opens,
 * Space toggles selection, Ctrl/⌘+A selects all, Escape clears the selection.
 */
export function DataTable<Row>({
  label,
  rows,
  columns,
  rowKey,
  stateKey,
  defaultSort = null,
  manualSort = false,
  selectable = false,
  selectionActions,
  onRowActivate,
  currentRowKey,
  rowTone,
  height = 520,
  rowHeight = 32,
  exportName = 'export',
  exportMenu,
  toolbar,
  countSuffix,
  emptyState,
  loading = false,
}: DataTableProps<Row>) {
  const uid = useId();
  const { sort, setSort, visible, setVisible, defaultVisible } = useTableUrlState(
    stateKey,
    columns,
    defaultSort,
  );
  const [rawSelected, setSelected] = useState<Set<string>>(() => new Set());
  const [active, setActive] = useState(-1);
  const anchorRef = useRef<number | null>(null);
  const headerCheckbox = useRef<HTMLInputElement>(null);

  const visibleColumns = useMemo(
    () =>
      visible.map((id) => columns.find((c) => c.id === id)).filter((c): c is ColumnDef<Row> => !!c),
    [visible, columns],
  );

  const sortedRows = useMemo(() => {
    if (manualSort || !sort) return rows;
    const col = columns.find((c) => c.id === sort.id);
    return col ? sortRows(rows, col, sort.desc) : rows;
  }, [rows, columns, sort, manualSort]);

  const keys = useMemo(() => sortedRows.map(rowKey), [sortedRows, rowKey]);
  // Selection is derived: keys of rows that disappeared (new search, filter) are ignored.
  const selected = useMemo(() => {
    if (rawSelected.size === 0) return rawSelected;
    const present = new Set(keys);
    let stale = false;
    for (const k of rawSelected) if (!present.has(k)) stale = true;
    return stale ? new Set([...rawSelected].filter((k) => present.has(k))) : rawSelected;
  }, [rawSelected, keys]);
  const selectedRows = useMemo(
    () => (selected.size ? sortedRows.filter((_, i) => selected.has(keys[i] ?? '')) : []),
    [sortedRows, keys, selected],
  );

  const headerHeight = 34;
  const { ref: viewportRef, ...v } = useVirtualRows<HTMLDivElement>({
    count: sortedRows.length,
    rowHeight,
    height: height - headerHeight,
  });
  const activeIndex = Math.min(active, sortedRows.length - 1);

  useEffect(() => {
    const el = headerCheckbox.current;
    if (el) el.indeterminate = selected.size > 0 && selected.size < sortedRows.length;
  }, [selected, sortedRows.length]);

  const toggle = useCallback((key: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const selectRange = useCallback(
    (from: number, to: number) => {
      const [a, b] = from <= to ? [from, to] : [to, from];
      setSelected((prev) => {
        const next = new Set(prev);
        for (let i = a; i <= b; i++) {
          const k = keys[i];
          if (k !== undefined) next.add(k);
        }
        return next;
      });
    },
    [keys],
  );

  const allSelected = sortedRows.length > 0 && selected.size === sortedRows.length;
  const toggleAll = () => setSelected(allSelected ? new Set() : new Set(keys));

  const moveTo = (index: number) => {
    if (sortedRows.length === 0) return;
    const i = Math.max(0, Math.min(sortedRows.length - 1, index));
    setActive(i);
    v.scrollToIndex(i);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTableElement>) => {
    if (e.target !== e.currentTarget) return;
    const page = Math.max(1, Math.floor(v.viewportHeight / rowHeight) - 1);
    const cur = activeIndex < 0 ? -1 : activeIndex;
    switch (e.key) {
      case 'ArrowDown':
        moveTo(cur + 1);
        break;
      case 'ArrowUp':
        moveTo(cur <= 0 ? 0 : cur - 1);
        break;
      case 'PageDown':
        moveTo(cur + page);
        break;
      case 'PageUp':
        moveTo(cur - page);
        break;
      case 'Home':
        moveTo(0);
        break;
      case 'End':
        moveTo(sortedRows.length - 1);
        break;
      case 'Enter': {
        const row = sortedRows[cur];
        if (row && onRowActivate) onRowActivate(row);
        else return;
        break;
      }
      case ' ': {
        const k = keys[cur];
        if (!selectable || k === undefined) return;
        toggle(k);
        break;
      }
      case 'a':
        if (!(e.ctrlKey || e.metaKey) || !selectable) return;
        setSelected(new Set(keys));
        break;
      case 'Escape':
        if (selected.size === 0) return;
        setSelected(new Set());
        break;
      default:
        return;
    }
    e.preventDefault();
  };

  const onRowClick = (e: MouseEvent<HTMLTableRowElement>, index: number) => {
    const target = e.target as HTMLElement;
    // A dialog a cell opened is drawn inside the row: what is clicked in it is not the row.
    const dialog = target.closest('dialog');
    if (dialog && e.currentTarget.contains(dialog)) return;
    setActive(index);
    if (target.closest('a, button, input, select, textarea, label')) return;
    const row = sortedRows[index];
    if (row && onRowActivate) onRowActivate(row);
  };

  const onSortClick = (col: ColumnDef<Row>) => {
    if (!sort || sort.id !== col.id) setSort({ id: col.id, desc: !!col.sortDescFirst });
    else setSort({ id: col.id, desc: !sort.desc });
  };

  // Export ----------------------------------------------------------------------------------
  const exportRows = selectedRows.length > 0 ? selectedRows : sortedRows;
  const exportScope =
    selectedRows.length > 0
      ? `${formatInt(selectedRows.length)} selected`
      : `${formatInt(sortedRows.length)} rows`;
  const cellExport = (col: ColumnDef<Row>, row: Row): ExportCell =>
    col.exportValue ? col.exportValue(row) : (col.value(row) as ExportCell);
  const exportCsv = () => {
    const csv = toCsv(
      visibleColumns.map((c) => c.header),
      exportRows.map((r) => visibleColumns.map((c) => cellExport(c, r))),
    );
    downloadFile(`${safeFileName(exportName)}.csv`, csv, 'text/csv;charset=utf-8');
  };
  const exportJson = (full: boolean) => {
    const data = full
      ? exportRows
      : exportRows.map((r) =>
          Object.fromEntries(visibleColumns.map((c) => [c.id, cellExport(c, r)])),
        );
    downloadFile(`${safeFileName(exportName)}.json`, toJson(data), 'application/json');
  };
  const exportItems: MenuEntry[] = [
    { type: 'heading', id: 'h', label: `Export ${exportScope}` },
    {
      id: 'csv',
      label: 'CSV (visible columns)',
      onSelect: exportCsv,
      disabled: exportRows.length === 0,
    },
    {
      id: 'json',
      label: 'JSON (visible columns)',
      onSelect: () => exportJson(false),
      disabled: exportRows.length === 0,
    },
    {
      id: 'json-full',
      label: 'JSON (complete records)',
      onSelect: () => exportJson(true),
      disabled: exportRows.length === 0,
    },
  ];

  const columnItems: MenuEntry[] = [
    ...columns.map((c): MenuEntry => ({
      id: c.id,
      label: c.header,
      checked: visible.includes(c.id),
      disabled: c.required,
      onSelect: () => {
        const next = visible.includes(c.id)
          ? visible.filter((id) => id !== c.id)
          : columns.filter((x) => x.id === c.id || visible.includes(x.id)).map((x) => x.id);
        if (next.length > 0) setVisible(next);
      },
    })),
    { type: 'separator', id: 'sep' },
    { id: 'reset', label: 'Reset columns', onSelect: () => setVisible(defaultVisible) },
  ];

  const colCount = visibleColumns.length + (selectable ? 1 : 0);
  const activeId = activeIndex >= 0 ? `${uid}-r${activeIndex}` : undefined;

  return (
    <div className={styles.root}>
      <div className={styles.toolbar} role="toolbar" aria-label={`${label}: table tools`}>
        <div className={styles.toolbarStart}>
          {toolbar}
          <span className={styles.count} aria-live="polite">
            {formatInt(sortedRows.length)} {sortedRows.length === 1 ? 'row' : 'rows'}
            {countSuffix}
            {selected.size > 0 && ` · ${formatInt(selected.size)} selected`}
          </span>
          {selectionActions && selectedRows.length > 0 && selectionActions(selectedRows)}
        </div>
        <MenuButton
          label="Columns"
          icon={<Columns3 size={14} aria-hidden="true" />}
          size="sm"
          items={columnItems}
          align="end"
        />
        {exportMenu === undefined ? (
          <MenuButton
            label="Export"
            icon={<Download size={14} aria-hidden="true" />}
            size="sm"
            items={exportItems}
            align="end"
          />
        ) : (
          exportMenu
        )}
      </div>
      <div ref={viewportRef} className={styles.scroller} style={{ height }} onScroll={v.onScroll}>
        <table
          className={styles.table}
          role="grid"
          aria-label={label}
          aria-rowcount={sortedRows.length + 1}
          aria-colcount={colCount}
          aria-multiselectable={selectable || undefined}
          aria-activedescendant={activeId}
          aria-busy={loading || undefined}
          tabIndex={0}
          onKeyDown={onKeyDown}
        >
          <colgroup>
            {selectable && <col style={{ width: 36 }} />}
            {visibleColumns.map((c) => (
              <col key={c.id} style={{ width: c.width ?? 140 }} />
            ))}
          </colgroup>
          <thead>
            <tr aria-rowindex={1}>
              {selectable && (
                <th className={cx(styles.th, styles.checkboxCell)} scope="col">
                  <input
                    ref={headerCheckbox}
                    type="checkbox"
                    aria-label={allSelected ? 'Deselect all rows' : 'Select all rows'}
                    checked={allSelected}
                    onChange={toggleAll}
                    disabled={sortedRows.length === 0}
                  />
                </th>
              )}
              {visibleColumns.map((c) => {
                const sorted = sort?.id === c.id;
                const ariaSort = sorted
                  ? sort?.desc
                    ? 'descending'
                    : 'ascending'
                  : c.sortable === false
                    ? undefined
                    : 'none';
                return (
                  <th
                    key={c.id}
                    scope="col"
                    aria-sort={ariaSort}
                    className={cx(
                      styles.th,
                      c.align === 'end' && styles.end,
                      c.align === 'center' && styles.center,
                      sorted && styles.sorted,
                    )}
                  >
                    {c.sortable === false ? (
                      c.header
                    ) : (
                      <button
                        type="button"
                        className={styles.sortButton}
                        onClick={() => onSortClick(c)}
                        title={`Sort by ${c.header}`}
                      >
                        <span>{c.header}</span>
                        <span className={styles.sortIcon} aria-hidden="true">
                          {sorted ? (
                            sort?.desc ? (
                              <ArrowDown size={12} />
                            ) : (
                              <ArrowUp size={12} />
                            )
                          ) : (
                            <ArrowUpDown size={12} />
                          )}
                        </span>
                      </button>
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {v.padTop > 0 && (
              <tr className={styles.spacer} aria-hidden="true" style={{ height: v.padTop }}>
                <td colSpan={colCount} />
              </tr>
            )}
            {sortedRows.slice(v.start, v.end).map((row, offset) => {
              const index = v.start + offset;
              const key = keys[index] ?? String(index);
              const isSelected = selected.has(key);
              const tone = rowTone?.(row) ?? null;
              return (
                <tr
                  key={key}
                  id={`${uid}-r${index}`}
                  aria-rowindex={index + 2}
                  aria-selected={selectable ? isSelected : undefined}
                  aria-current={currentRowKey === key ? 'true' : undefined}
                  style={{ height: rowHeight }}
                  className={cx(
                    styles.row,
                    onRowActivate && styles.clickable,
                    isSelected && styles.selected,
                    currentRowKey === key && styles.active,
                    index === activeIndex && styles.focusRing,
                    tone === 'danger' && styles.toneDanger,
                    tone === 'warning' && styles.toneWarning,
                  )}
                  onClick={(e) => onRowClick(e, index)}
                >
                  {selectable && (
                    <td className={cx(styles.td, styles.checkboxCell)}>
                      <input
                        type="checkbox"
                        aria-label={`Select row ${index + 1}`}
                        checked={isSelected}
                        onChange={() => undefined}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (e.shiftKey && anchorRef.current !== null)
                            selectRange(anchorRef.current, index);
                          else toggle(key);
                          anchorRef.current = index;
                        }}
                        tabIndex={-1}
                      />
                    </td>
                  )}
                  {visibleColumns.map((c) => (
                    <td
                      key={c.id}
                      className={cx(
                        styles.td,
                        c.align === 'end' && styles.end,
                        c.align === 'center' && styles.center,
                      )}
                    >
                      {c.cell ? c.cell(row) : asText(c.value(row))}
                    </td>
                  ))}
                </tr>
              );
            })}
            {v.padBottom > 0 && (
              <tr className={styles.spacer} aria-hidden="true" style={{ height: v.padBottom }}>
                <td colSpan={colCount} />
              </tr>
            )}
          </tbody>
        </table>
        {sortedRows.length === 0 && !loading && (
          <div className={styles.empty}>
            {emptyState ?? (
              <EmptyState
                compact
                title="No rows"
                description="Nothing matches the current filters."
              />
            )}
          </div>
        )}
        {loading && <div className={styles.loadingOverlay} aria-hidden="true" />}
      </div>
    </div>
  );
}
