import type { SessionSummary } from '@/api/schemas';
import { ResponseSourceBadge, SeverityBadge, SourceClassBadge, StageBadge } from '@/components';
import { SEVERITY_RANK, SOURCE_CLASS_LABEL, stageRank } from '@/domain/vocab';
import { EntityLink, type ColumnDef } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';

/**
 * Columns of the sessions table. Ids are the field names of the `searchSessions` catalog, so the
 * table's sort goes to the API as `sort`; columns on fields the catalog does not mark sortable
 * are not sortable.
 */
export const SESSION_COLUMNS: readonly ColumnDef<SessionSummary>[] = [
  {
    id: 'started_at',
    header: 'Start (UTC)',
    value: (s) => s.started_at,
    cell: (s) => <span className="num">{formatTimestamp(s.started_at)}</span>,
    width: 168,
    sortDescFirst: true,
    required: true,
  },
  {
    id: 'severity',
    header: 'Severity',
    value: (s) => (s.severity ? SEVERITY_RANK[s.severity] : -1),
    exportValue: (s) => s.severity,
    cell: (s) => (s.severity ? <SeverityBadge severity={s.severity} /> : '—'),
    width: 118,
    sortDescFirst: true,
  },
  {
    id: 'source.ip',
    header: 'Source',
    value: (s) => s.source_ip,
    cell: (s) => (s.source_ip ? <EntityLink kind="ip" id={s.source_ip} plain /> : '—'),
    width: 150,
  },
  { id: 'protocol', header: 'Protocol', value: (s) => s.protocol, width: 84 },
  {
    id: 'destination.port',
    header: 'Port',
    value: (s) => s.destination_port,
    width: 70,
    align: 'end',
  },
  {
    id: 'profile',
    header: 'Profile',
    value: (s) => s.profile,
    cell: (s) => <span className="mono">{s.profile ?? '—'}</span>,
    width: 190,
    sortable: false,
  },
  {
    id: 'decoy',
    header: 'Decoy',
    value: (s) => s.decoy_id,
    cell: (s) => (s.decoy_id ? <EntityLink kind="decoy" id={s.decoy_id} plain /> : '—'),
    width: 150,
  },
  {
    id: 'vuln',
    header: 'Vulnerabilities',
    value: (s) => s.vulns ?? [],
    cell: (s) => (s.vulns?.length ? s.vulns.join(', ') : '—'),
    width: 160,
    sortable: false,
  },
  {
    id: 'stage',
    header: 'Stage',
    value: (s) => (s.max_stage ? stageRank(s.max_stage) : -1),
    exportValue: (s) => s.max_stage,
    cell: (s) => (s.max_stage ? <StageBadge stage={s.max_stage} /> : '—'),
    width: 140,
    sortDescFirst: true,
  },
  {
    id: 'actor',
    header: 'Actor',
    value: (s) => s.actor_id,
    cell: (s) => (s.actor_id ? <EntityLink kind="actor" id={s.actor_id} plain /> : '—'),
    width: 150,
    sortable: false,
  },
  {
    id: 'source_class',
    header: 'Class',
    value: (s) => (s.source_class ? SOURCE_CLASS_LABEL[s.source_class] : null),
    exportValue: (s) => s.source_class,
    cell: (s) => (s.source_class ? <SourceClassBadge value={s.source_class} /> : '—'),
    width: 150,
    sortable: false,
  },
  {
    id: 'response_source',
    header: 'Answered by',
    value: (s) => s.response_sources ?? [],
    cell: (s) => (
      <span style={{ display: 'inline-flex', gap: 'var(--space-2)' }}>
        {(s.response_sources ?? []).map((r) => (
          <ResponseSourceBadge key={r} source={r} />
        ))}
      </span>
    ),
    width: 220,
    sortable: false,
  },
  {
    id: 'transactions',
    header: 'Tx',
    value: (s) => s.transaction_count,
    cell: (s) => formatInt(s.transaction_count),
    width: 64,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'credentials',
    header: 'Creds',
    value: (s) => s.credential_count,
    cell: (s) => formatInt(s.credential_count),
    width: 68,
    align: 'end',
    sortable: false,
  },
  {
    id: 'ended_at',
    header: 'End (UTC)',
    value: (s) => s.ended_at,
    cell: (s) => <span className="num">{s.ended_at ? formatTimestamp(s.ended_at) : '—'}</span>,
    width: 168,
    sortDescFirst: true,
    defaultHidden: true,
  },
  {
    id: 'id',
    header: 'Session id',
    value: (s) => s.id,
    cell: (s) => <span className="mono">{s.id}</span>,
    width: 250,
    sortable: false,
    defaultHidden: true,
  },
];
