import type { LiveKind, PinView } from '@/api/schemas';
import { Badge, SeverityBadge, StageBadge, type BadgeTone } from '@/components';
import { SEVERITY_RANK, stageRank } from '@/domain/vocab';
import { EntityLink, type ColumnDef } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { productOf, type FeedRow } from './feed';

export const KIND_LABEL: Record<LiveKind, string> = {
  session_started: 'Started',
  session_updated: 'In progress',
  session_ended: 'Ended',
};

const KIND_TONE: Record<LiveKind, BadgeTone> = {
  session_started: 'info',
  session_updated: 'accent',
  session_ended: 'neutral',
};

/**
 * Columns of the live feed. Rows keep the feed's order (newest activity first); the buffer is
 * bounded, so sorting would only reorder what happens to be on screen.
 */
export function feedColumns(pinned: ReadonlySet<string>): readonly ColumnDef<FeedRow>[] {
  return [
    {
      id: 'at',
      header: 'Last event (UTC)',
      value: (r) => r.event.at,
      cell: (r) => <span className="num">{formatTimestamp(r.event.at)}</span>,
      width: 168,
      sortable: false,
      required: true,
    },
    {
      id: 'kind',
      header: 'State',
      value: (r) => KIND_LABEL[r.event.kind],
      cell: (r) => <Badge tone={KIND_TONE[r.event.kind]}>{KIND_LABEL[r.event.kind]}</Badge>,
      width: 110,
      sortable: false,
    },
    {
      id: 'severity',
      header: 'Severity',
      value: (r) => (r.event.session.severity ? SEVERITY_RANK[r.event.session.severity] : -1),
      exportValue: (r) => r.event.session.severity ?? null,
      cell: (r) =>
        r.event.session.severity ? <SeverityBadge severity={r.event.session.severity} /> : '—',
      width: 118,
      sortable: false,
    },
    {
      id: 'source.ip',
      header: 'Source',
      value: (r) => r.event.session.source_ip ?? null,
      cell: (r) =>
        r.event.session.source_ip ? (
          <EntityLink kind="ip" id={r.event.session.source_ip} plain />
        ) : (
          '—'
        ),
      width: 150,
      sortable: false,
    },
    {
      id: 'decoy',
      header: 'Decoy',
      value: (r) => r.event.session.decoy_id ?? null,
      cell: (r) =>
        r.event.session.decoy_id ? (
          <EntityLink kind="decoy" id={r.event.session.decoy_id} plain />
        ) : (
          '—'
        ),
      width: 150,
      sortable: false,
    },
    {
      id: 'product',
      header: 'Product',
      value: (r) => productOf(r.event.session.profile),
      width: 130,
      sortable: false,
    },
    {
      id: 'vuln',
      header: 'Exploit',
      value: (r) => r.event.session.vulns ?? [],
      cell: (r) => {
        const v = r.event.session.vulns ?? [];
        return v.length === 0
          ? '—'
          : v.map((id) => <EntityLink key={id} kind="vulnerability" id={id} plain />);
      },
      width: 160,
      sortable: false,
    },
    {
      id: 'stage',
      header: 'Stage',
      value: (r) => (r.event.session.max_stage ? stageRank(r.event.session.max_stage) : -1),
      exportValue: (r) => r.event.session.max_stage ?? null,
      cell: (r) =>
        r.event.session.max_stage ? <StageBadge stage={r.event.session.max_stage} /> : '—',
      width: 140,
      sortable: false,
    },
    {
      id: 'actor',
      header: 'Actor',
      value: (r) => r.event.session.actor_id ?? null,
      cell: (r) => {
        const a = r.event.session.actor_id;
        if (!a) return '—';
        return (
          <>
            <EntityLink kind="actor" id={a} plain />
            {pinned.has(`actor:${a}`) && (
              <>
                {' '}
                <Badge tone="warning">Pinned</Badge>
              </>
            )}
          </>
        );
      },
      width: 200,
      sortable: false,
    },
    {
      id: 'transactions',
      header: 'Tx',
      value: (r) => r.event.session.transaction_count,
      cell: (r) => formatInt(r.event.session.transaction_count),
      width: 64,
      align: 'end',
      sortable: false,
    },
    {
      id: 'session',
      header: 'Session',
      value: (r) => r.key,
      cell: (r) => (
        <>
          <EntityLink kind="session" id={r.key} plain />
          {pinned.has(`session:${r.key}`) && (
            <>
              {' '}
              <Badge tone="warning">Pinned</Badge>
            </>
          )}
        </>
      ),
      width: 300,
      sortable: false,
      required: true,
    },
  ];
}

export const PIN_TARGET_LABEL = { session: 'Session', actor: 'Actor' } as const;

export function pinColumns(now: number): readonly ColumnDef<PinView>[] {
  return [
    {
      id: 'target',
      header: 'Kind',
      value: (v) => PIN_TARGET_LABEL[v.spec.target],
      width: 90,
      sortable: false,
    },
    {
      id: 'target_id',
      header: 'Target',
      value: (v) => v.spec.target_id,
      cell: (v) => <EntityLink kind={v.spec.target} id={v.spec.target_id} plain />,
      width: 300,
      sortable: false,
      required: true,
    },
    {
      id: 'note',
      header: 'Note',
      value: (v) => v.spec.note ?? null,
      cell: (v) => <span>{v.spec.note ?? '—'}</span>,
      width: 320,
      sortable: false,
    },
    {
      id: 'expires_at',
      header: 'Expires (UTC)',
      value: (v) => v.spec.expires_at ?? null,
      cell: (v) => {
        const e = v.spec.expires_at;
        if (!e) return '—';
        return (
          <span className="num">
            {formatTimestamp(e)}
            {Date.parse(e) <= now && (
              <>
                {' '}
                <Badge tone="neutral">Expired</Badge>
              </>
            )}
          </span>
        );
      },
      width: 220,
      sortDescFirst: true,
    },
    {
      id: 'created_at',
      header: 'Created (UTC)',
      value: (v) => v.meta.created_at,
      cell: (v) => <span className="num">{formatTimestamp(v.meta.created_at)}</span>,
      width: 168,
      sortDescFirst: true,
    },
  ];
}
