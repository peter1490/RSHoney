import type { ReactNode } from 'react';
import type { ExportCell } from '@/lib/export';

export type CellValue = string | number | boolean | null | undefined | readonly (string | number)[];

export interface ColumnDef<Row> {
  /** Stable id; used in the URL (sort and visible columns). For server data, use the field name. */
  id: string;
  header: string;
  /** Value used for sorting, CSV/JSON export and default rendering. */
  value: (row: Row) => CellValue;
  /** Custom rendering; defaults to the value as text. */
  cell?: (row: Row) => ReactNode;
  /** Width in pixels (default 140). */
  width?: number;
  align?: 'start' | 'end' | 'center';
  /** Default true. */
  sortable?: boolean;
  /** First click sorts descending (time and counts). */
  sortDescFirst?: boolean;
  /** Hidden until chosen in the column chooser. */
  defaultHidden?: boolean;
  /** Cannot be hidden. */
  required?: boolean;
  /** Export value when it differs from `value`. */
  exportValue?: (row: Row) => ExportCell;
}

export interface SortState {
  id: string;
  desc: boolean;
}
