import type { CaseRow } from '@/api/schemas';
import { Badge, SeverityBadge } from '@/components';
import { SEVERITY_RANK } from '@/domain/vocab';
import type { ColumnDef } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { StatusBadge } from './ui';
import styles from './cases.module.css';

const STATUS_ORDER = { open: 0, investigating: 1, closed: 2 } as const;

/**
 * Columns of the cases table. Ids are field names of the `listCases` catalog where the API sorts
 * on them (`title`, `status`, `severity`, `assignee`, `created_at`, `updated_at`); the others are
 * not sortable.
 */
export const CASE_COLUMNS: readonly ColumnDef<CaseRow>[] = [
  {
    id: 'title',
    header: 'Title',
    value: (c) => c.title,
    cell: (c) => <span className={styles.title}>{c.title}</span>,
    width: 360,
    required: true,
  },
  {
    id: 'status',
    header: 'State',
    value: (c) => STATUS_ORDER[c.status],
    exportValue: (c) => c.status,
    cell: (c) => <StatusBadge status={c.status} />,
    width: 120,
  },
  {
    id: 'legal_hold',
    header: 'Legal hold',
    value: (c) => (c.legal_hold ? 'on hold' : null),
    cell: (c) => (c.legal_hold ? <Badge tone="warning">On hold</Badge> : '—'),
    width: 110,
    sortable: false,
  },
  {
    id: 'severity',
    header: 'Severity',
    value: (c) => (c.severity ? SEVERITY_RANK[c.severity] : -1),
    exportValue: (c) => c.severity ?? null,
    cell: (c) => (c.severity ? <SeverityBadge severity={c.severity} /> : '—'),
    width: 118,
    sortDescFirst: true,
  },
  {
    id: 'assignee',
    header: 'Assignee',
    value: (c) => c.assignee ?? null,
    cell: (c) => <span className="mono">{c.assignee ?? 'Unassigned'}</span>,
    width: 170,
  },
  {
    id: 'item_count',
    header: 'Items',
    value: (c) => c.item_count,
    cell: (c) => <span className="num">{formatInt(c.item_count)}</span>,
    width: 70,
    align: 'end',
    sortable: false,
  },
  {
    id: 'tags',
    header: 'Tags',
    value: (c) => c.tags,
    cell: (c) => <span className="mono">{c.tags.join(', ') || '—'}</span>,
    width: 150,
    sortable: false,
  },
  {
    id: 'external',
    header: 'Case tool',
    value: (c) => c.external?.key ?? null,
    cell: (c) => <span className="mono">{c.external?.key ?? '—'}</span>,
    width: 130,
    sortable: false,
  },
  {
    id: 'updated_at',
    header: 'Last change (UTC)',
    value: (c) => c.updated_at,
    cell: (c) => <span className="num">{formatTimestamp(c.updated_at)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'created_at',
    header: 'Opened (UTC)',
    value: (c) => c.created_at,
    cell: (c) => <span className="num">{formatTimestamp(c.created_at)}</span>,
    width: 168,
    sortDescFirst: true,
    defaultHidden: true,
  },
];
