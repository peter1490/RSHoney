import { Link, useLocation, useParams } from 'react-router';
import type { CampaignActorView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import {
  Badge,
  Banner,
  Card,
  EmptyState,
  ErrorState,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
} from '@/components';
import { DataTable, EntityLink, type ColumnDef } from '@/investigation';
import { formatDuration, formatInt, formatTimestamp } from '@/lib/format';
import { THEME_LABEL } from './CampaignsPage';
import { useCampaign } from './data';
import styles from './actors.module.css';
import { paths } from '@/app/paths';

const ROLE_LABEL = {
  participant: 'Participant',
  scanner: 'Scanner',
  exploiter: 'Exploiter',
  operator: 'Operator',
} as const;

const COLUMNS: readonly ColumnDef<CampaignActorView>[] = [
  {
    id: 'actor',
    header: 'Actor',
    value: (a) => a.name ?? a.actor ?? 'unattributed',
    cell: (a) =>
      a.actor ? (
        <EntityLink kind="actor" id={a.actor} label={a.name ?? undefined} plain />
      ) : (
        <span className={styles.muted}>Sources without an actor</span>
      ),
    width: 220,
  },
  {
    id: 'role',
    header: 'Role',
    value: (a) => ROLE_LABEL[a.role],
    cell: (a) => (
      <Badge
        tone={a.role === 'operator' ? 'danger' : a.role === 'exploiter' ? 'warning' : 'neutral'}
      >
        {ROLE_LABEL[a.role]}
      </Badge>
    ),
    width: 110,
  },
  {
    id: 'originator',
    header: 'Originator',
    value: (a) => (a.originator ? 'yes' : ''),
    cell: (a) => (a.originator ? <Badge tone="accent">First participant</Badge> : '—'),
    width: 140,
  },
  {
    id: 'sources',
    header: 'Sources',
    value: (a) => a.sources.length,
    width: 86,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'first',
    header: 'First (UTC)',
    value: (a) => a.first,
    cell: (a) => <span className="num">{formatTimestamp(a.first)}</span>,
    width: 168,
  },
  {
    id: 'last',
    header: 'Last (UTC)',
    value: (a) => a.last,
    cell: (a) => <span className="num">{formatTimestamp(a.last)}</span>,
    width: 168,
    sortDescFirst: true,
  },
];

/** A campaign (docs/05 §2.4): its themes, period, participants and their roles, pauses. */
export function CampaignPage() {
  const { id = '' } = useParams();
  const { search } = useLocation();
  const q = useCampaign(id);
  const crumbs = [
    { label: 'Campaigns', to: withGlobalParams(paths.campaigns, search) },
    { label: id },
  ];
  if (q.isPending)
    return (
      <Page>
        <div aria-busy="true" aria-label="Loading campaign" className={styles.form}>
          <Skeleton width={360} height={28} />
          <SkeletonText lines={8} lineHeight={16} />
        </div>
      </Page>
    );
  if (q.isError)
    return (
      <Page>
        <PageHeader title={`Campaign ${id}`} breadcrumbs={crumbs} />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  const c = q.data;
  const theme = c.themes[0];
  // Set when another campaign took this one in.
  const survivor = c.merged_into;
  return (
    <Page>
      <PageHeader
        breadcrumbs={crumbs}
        title={
          theme ? `${THEME_LABEL[theme.kind]} ${theme.value}` : <span className="mono">{c.id}</span>
        }
        meta={c.ongoing ? <Badge tone="danger">Ongoing</Badge> : <Badge>Ended</Badge>}
        description={
          <span>
            <span className="mono">{c.id}</span> · {formatTimestamp(c.start)} →{' '}
            {c.end ? formatTimestamp(c.end) : 'now'} · {formatInt(c.actor_count)} actors ·{' '}
            {formatInt(c.source_count)} sources
          </span>
        }
      />
      {survivor && (
        <Banner tone="info" label="Merged campaign">
          <span>
            Merged into{' '}
            <Link to={paths.campaign(survivor)} className="mono">
              {survivor}
            </Link>
            . Its activity continues there.
          </span>
        </Banner>
      )}
      <div className={styles.grid2}>
        <Card title="Themes and targets">
          <dl className={styles.dl}>
            <dt>Themes</dt>
            <dd>
              <ul className={styles.chips}>
                {c.themes.map((t) => (
                  <li key={`${t.kind}:${t.value}`}>
                    {t.kind === 'vuln' ? (
                      <EntityLink kind="vulnerability" id={t.value} />
                    ) : t.kind === 'artifact' && /^[0-9a-f]{64}$/.test(t.value) ? (
                      <EntityLink kind="artifact" id={t.value} />
                    ) : (
                      <Badge>
                        {THEME_LABEL[t.kind]}: {t.value}
                      </Badge>
                    )}
                  </li>
                ))}
              </ul>
            </dd>
            <dt>Products</dt>
            <dd>{c.products.join(', ') || '—'}</dd>
            <dt>Decoy groups</dt>
            <dd>{c.decoy_groups.join(', ') || '—'}</dd>
            <dt>Tools</dt>
            <dd>{c.tools.join(', ') || '—'}</dd>
            <dt>Techniques</dt>
            <dd className={styles.mono}>{c.techniques.join(', ') || '—'}</dd>
          </dl>
        </Card>
        <Card title="Pauses" subtitle="Quiet periods after which the campaign resumed">
          {c.resumptions.length === 0 ? (
            <p className={styles.muted}>No pause.</p>
          ) : (
            <ul className={styles.plainList}>
              {c.resumptions.map((r) => (
                <li key={r.resumed_at}>
                  Quiet from {formatTimestamp(r.quiet_from)} for{' '}
                  {formatDuration(r.quiet_secs * 1000)}, resumed {formatTimestamp(r.resumed_at)}
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      <Card
        title="Participants"
        subtitle={
          c.participants_dropped > 0
            ? `${formatInt(c.participants_dropped)} more participants were not tracked (engine limit)`
            : 'Sources mapped to their current actors'
        }
        flush
      >
        <DataTable
          label="Campaign participants"
          stateKey="part"
          rows={c.actors}
          columns={COLUMNS}
          rowKey={(a) => a.actor ?? 'unattributed'}
          defaultSort={{ id: 'first', desc: false }}
          height={360}
          exportName={`campaign-${c.id}-participants`}
          emptyState={<EmptyState title="No participant" />}
        />
      </Card>
    </Page>
  );
}
