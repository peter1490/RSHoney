import type { ReportView, ScheduleView } from '@/api/schemas';
import { Badge } from '@/components';
import { EntityLink, type ColumnDef } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { FORMAT_LABEL, KIND_LABEL, RenderBadge, cadenceText } from './ui';
import styles from './reports.module.css';

/** A time column: sorted newest first, shown in UTC. */
function time<R>(id: string, header: string, get: (r: R) => string): ColumnDef<R> {
  return {
    id,
    header,
    value: get,
    cell: (r) => <span className="num">{formatTimestamp(get(r))}</span>,
    width: 168,
    sortDescFirst: true,
  };
}

/** The subject of a report or schedule, linked to its page. */
export function Subject({ kind, subject }: { kind: string; subject?: string | null }) {
  if (!subject) return <>—</>;
  if (kind === 'vulnerability') return <EntityLink kind="vulnerability" id={subject} plain />;
  if (kind === 'actor') return <EntityLink kind="actor" id={subject} plain />;
  return <span className={styles.mono}>{subject}</span>;
}

/** Reports; ids are `listReports` catalog fields where the API sorts on them. */
export const REPORT_COLUMNS: readonly ColumnDef<ReportView>[] = [
  {
    id: 'title',
    header: 'Title',
    value: (r) => r.title,
    cell: (r) => <span className={styles.title}>{r.title}</span>,
    width: 340,
    required: true,
  },
  { id: 'kind', header: 'Kind', value: (r) => KIND_LABEL[r.kind], width: 170 },
  {
    id: 'subject',
    header: 'Subject',
    value: (r) => r.subject ?? null,
    cell: (r) => <Subject kind={r.kind} subject={r.subject} />,
    width: 200,
    sortable: false,
  },
  {
    id: 'period.to',
    header: 'Period (UTC)',
    value: (r) => r.period.to,
    cell: (r) => (
      <span className="num">
        {formatTimestamp(r.period.from)} – {formatTimestamp(r.period.to)}
      </span>
    ),
    width: 300,
    sortDescFirst: true,
  },
  {
    id: 'format',
    header: 'Format',
    value: (r) => FORMAT_LABEL[r.format],
    width: 100,
    sortable: false,
  },
  {
    id: 'state',
    header: 'Rendering',
    value: (r) => r.status.state,
    cell: (r) => <RenderBadge state={r.status.state} />,
    width: 120,
    sortable: false,
  },
  {
    id: 'include_internals',
    header: 'Internals',
    value: (r) => (r.include_internals ? 'kept' : 'withheld'),
    cell: (r) => (r.include_internals ? <Badge tone="warning">Kept</Badge> : 'Withheld'),
    width: 110,
    sortable: false,
    defaultHidden: true,
  },
  { id: 'requested_by', header: 'Requested by', value: (r) => r.requested_by, width: 150 },
  time<ReportView>('requested_at', 'Requested (UTC)', (r) => r.requested_at),
];

/** Schedules; ids are `listReportSchedules` catalog fields where the API sorts on them. */
export const SCHEDULE_COLUMNS: readonly ColumnDef<ScheduleView>[] = [
  {
    id: 'name',
    header: 'Name',
    value: (s) => s.name,
    cell: (s) => <span className={styles.title}>{s.name}</span>,
    width: 260,
    required: true,
  },
  { id: 'kind', header: 'Kind', value: (s) => KIND_LABEL[s.kind], width: 170 },
  {
    id: 'subject',
    header: 'Subject',
    value: (s) => s.subject ?? null,
    cell: (s) => <Subject kind={s.kind} subject={s.subject} />,
    width: 180,
    sortable: false,
  },
  {
    id: 'cadence',
    header: 'Cadence',
    value: (s) => cadenceText(s),
    width: 230,
  },
  {
    id: 'recipients',
    header: 'Recipients',
    value: (s) => s.recipients.join(', '),
    cell: (s) => <span className={styles.mono}>{s.recipients.join(', ') || '—'}</span>,
    width: 240,
    sortable: false,
  },
  {
    id: 'format',
    header: 'Format',
    value: (s) => FORMAT_LABEL[s.format],
    width: 100,
    sortable: false,
  },
  {
    id: 'enabled',
    header: 'State',
    value: (s) => (s.enabled ? 'enabled' : 'paused'),
    cell: (s) => (s.enabled ? <Badge tone="success">Enabled</Badge> : <Badge>Paused</Badge>),
    width: 110,
    sortable: false,
  },
  {
    ...time<ScheduleView>('next_run_at', 'Next run (UTC)', (s) => s.next_run_at),
    sortDescFirst: false,
  },
  {
    id: 'created_by',
    header: 'Created by',
    value: (s) => s.created_by,
    width: 140,
    sortable: false,
    defaultHidden: true,
  },
  {
    ...time<ScheduleView>('created_at', 'Created (UTC)', (s) => s.created_at),
    defaultHidden: true,
  },
];
