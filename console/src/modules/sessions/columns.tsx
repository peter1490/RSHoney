import type { SessionSummary } from '@/api/types';
import {
  ConfidenceBadge,
  FidelityBadge,
  ResponseSourceBadge,
  SeverityBadge,
  SourceClassBadge,
  StageBadge,
} from '@/components';
import { SEVERITY_RANK, SOURCE_CLASS_LABEL, stageRank } from '@/domain/vocab';
import { EntityLink, type ColumnDef } from '@/investigation';
import { formatDuration, formatInt, formatPercent, formatTimestamp } from '@/lib/format';

/** Columns of the sessions table. Ids are search field names, so server-side sort can use them. */
export const SESSION_COLUMNS: readonly ColumnDef<SessionSummary>[] = [
  {
    id: '@timestamp',
    header: 'Start (UTC)',
    value: (s) => s.startedAt,
    cell: (s) => <span className="num">{formatTimestamp(s.startedAt)}</span>,
    width: 168,
    sortDescFirst: true,
    required: true,
  },
  {
    id: 'rshoney.severity',
    header: 'Severity',
    value: (s) => SEVERITY_RANK[s.severity],
    exportValue: (s) => s.severity,
    cell: (s) => <SeverityBadge severity={s.severity} />,
    width: 118,
    sortDescFirst: true,
  },
  {
    id: 'source.ip',
    header: 'Source',
    value: (s) => s.source.ip,
    cell: (s) => <EntityLink kind="ip" id={s.source.ip} plain />,
    width: 140,
  },
  {
    id: 'source.geo.country_iso_code',
    header: 'Country',
    value: (s) => s.source.country,
    width: 76,
  },
  {
    id: 'source.as.organization.name',
    header: 'AS',
    value: (s) => `AS${s.source.asn} ${s.source.asOrg}`,
    width: 190,
    sortable: false,
  },
  { id: 'rshoney.decoy.product', header: 'Product', value: (s) => s.decoy.product, width: 150 },
  {
    id: 'rshoney.decoy.persona',
    header: 'Decoy',
    value: (s) => s.decoy.persona,
    cell: (s) => <EntityLink kind="decoy" id={s.decoy.id} label={s.decoy.persona} plain />,
    width: 176,
  },
  { id: 'network.protocol', header: 'Protocol', value: (s) => s.protocol, width: 84 },
  {
    id: 'rshoney.attribution.vuln',
    header: 'Vulnerabilities',
    value: (s) => s.vulns,
    cell: (s) => (s.vulns.length ? s.vulns.join(', ') : '—'),
    width: 168,
    sortable: false,
  },
  {
    id: 'rshoney.attribution.stage',
    header: 'Stage',
    value: (s) => (s.stage ? stageRank(s.stage) : -1),
    exportValue: (s) => s.stage,
    cell: (s) => (s.stage ? <StageBadge stage={s.stage} /> : '—'),
    width: 136,
    sortDescFirst: true,
  },
  {
    id: 'rshoney.actor.name',
    header: 'Actor',
    value: (s) => s.actor?.name ?? null,
    cell: (s) =>
      s.actor ? (
        <span
          style={{
            display: 'inline-flex',
            gap: 'var(--space-2)',
            alignItems: 'center',
            minWidth: 0,
          }}
        >
          <EntityLink kind="actor" id={s.actor.id} label={s.actor.name} plain />
          <ConfidenceBadge value={s.actor.confidence} />
        </span>
      ) : (
        '—'
      ),
    width: 210,
  },
  {
    id: 'rshoney.source_class',
    header: 'Class',
    value: (s) => SOURCE_CLASS_LABEL[s.sourceClass],
    exportValue: (s) => s.sourceClass,
    cell: (s) => <SourceClassBadge value={s.sourceClass} />,
    width: 150,
    defaultHidden: true,
  },
  {
    id: 'rshoney.response.source',
    header: 'Answered by',
    value: (s) => s.responseSources,
    cell: (s) => (
      <span style={{ display: 'inline-flex', gap: 'var(--space-2)' }}>
        {s.responseSources.map((r) => (
          <ResponseSourceBadge key={r} source={r} />
        ))}
        {s.degradedCount > 0 && <FidelityBadge fidelity="degraded" count={s.degradedCount} />}
        {s.syntheticCount > 0 && <FidelityBadge fidelity="synthetic" count={s.syntheticCount} />}
      </span>
    ),
    exportValue: (s) => [
      ...s.responseSources,
      ...(s.degradedCount ? [`degraded:${s.degradedCount}`] : []),
      ...(s.syntheticCount ? [`synthetic:${s.syntheticCount}`] : []),
    ],
    width: 230,
    sortable: false,
  },
  {
    id: 'rshoney.transactions',
    header: 'Tx',
    value: (s) => s.transactionCount,
    cell: (s) => formatInt(s.transactionCount),
    width: 64,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'rshoney.credentials',
    header: 'Creds',
    value: (s) => s.credentialCount,
    cell: (s) => formatInt(s.credentialCount),
    width: 68,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'rshoney.artifacts',
    header: 'Files',
    value: (s) => s.artifactCount,
    cell: (s) => formatInt(s.artifactCount),
    width: 60,
    align: 'end',
    sortDescFirst: true,
    defaultHidden: true,
  },
  {
    id: 'rshoney.session.duration_ms',
    header: 'Duration',
    value: (s) => s.durationMs,
    cell: (s) => formatDuration(s.durationMs),
    width: 90,
    align: 'end',
    sortDescFirst: true,
    defaultHidden: true,
  },
  {
    id: 'rshoney.novelty',
    header: 'Novelty',
    value: (s) => s.novelty,
    cell: (s) => formatPercent(s.novelty),
    width: 80,
    align: 'end',
    sortDescFirst: true,
    defaultHidden: true,
  },
  {
    id: 'user_agent.original',
    header: 'User agent / client',
    value: (s) => s.fingerprints.userAgent,
    width: 240,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'tls.client.ja4',
    header: 'JA4',
    value: (s) => s.fingerprints.ja4,
    cell: (s) => <span className="mono">{s.fingerprints.ja4 ?? '—'}</span>,
    width: 220,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'rshoney.session.id',
    header: 'Session id',
    value: (s) => s.id,
    cell: (s) => <span className="mono">{s.id}</span>,
    width: 190,
    sortable: false,
    defaultHidden: true,
  },
];
