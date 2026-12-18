import { AlertTriangle } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation, useParams } from 'react-router';
import type { ActorDetail, SessionBrief, SourceView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Page,
  PageHeader,
  SeverityBadge,
  Skeleton,
  SkeletonText,
  SourceClassBadge,
  StageBadge,
  TabPanel,
  Tabs,
  type TabItem,
} from '@/components';
import {
  AttackMatrix,
  DataTable,
  EntityLink,
  attackMatrixOf,
  type ColumnDef,
} from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { ActorActions, type ActorDialog } from './ActorActions';
import { ActorOperationsTab } from './ActorOperationsTab';
import { ActorOverview } from './ActorOverview';
import { STATUS_LABEL, STATUS_TONE } from './ActorsPage';
import { useActor } from './data';
import styles from './actors.module.css';

export type ActorTab =
  'overview' | 'sources' | 'timeline' | 'attack' | 'sessions' | 'notes' | 'operations';

const IP = /^[0-9a-f:.]+$/i;

function tabsOf(a: ActorDetail): TabItem<ActorTab>[] {
  return [
    { id: 'overview', label: 'Overview' },
    { id: 'sources', label: 'Sources', count: a.source_count },
    { id: 'timeline', label: 'Timeline', count: a.timeline.length },
    { id: 'attack', label: 'ATT&CK', count: a.attack.length },
    { id: 'sessions', label: 'Sessions', count: a.sessions },
    { id: 'notes', label: 'Notes', count: a.note_count },
    { id: 'operations', label: 'Operations' },
  ];
}

const SOURCE_COLUMNS: readonly ColumnDef<SourceView>[] = [
  {
    id: 'source',
    header: 'Source',
    value: (s) => s.source,
    cell: (s) =>
      IP.test(s.source) ? (
        <EntityLink kind="ip" id={s.source} plain />
      ) : (
        <span className={styles.mono}>{s.source}</span>
      ),
    width: 220,
    required: true,
  },
  {
    id: 'class',
    header: 'Class',
    value: (s) => s.class,
    cell: (s) => (s.class ? <SourceClassBadge value={s.class} /> : '—'),
    width: 160,
  },
  {
    id: 'sessions',
    header: 'Sessions',
    value: (s) => s.sessions,
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'first_seen',
    header: 'First seen (UTC)',
    value: (s) => s.first_seen,
    cell: (s) => <span className="num">{formatTimestamp(s.first_seen)}</span>,
    width: 168,
  },
  {
    id: 'last_seen',
    header: 'Last seen (UTC)',
    value: (s) => s.last_seen,
    cell: (s) => <span className="num">{formatTimestamp(s.last_seen)}</span>,
    width: 168,
    sortDescFirst: true,
  },
];

const SESSION_COLUMNS: readonly ColumnDef<SessionBrief>[] = [
  {
    id: 'started_at',
    header: 'Start (UTC)',
    value: (s) => s.started_at,
    cell: (s) => <span className="num">{formatTimestamp(s.started_at)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'id',
    header: 'Session',
    value: (s) => s.id,
    cell: (s) => <EntityLink kind="session" id={s.id} plain />,
    width: 260,
  },
  {
    id: 'severity',
    header: 'Severity',
    value: (s) => s.severity,
    cell: (s) => (s.severity ? <SeverityBadge severity={s.severity} /> : '—'),
    width: 110,
  },
  {
    id: 'source',
    header: 'Source',
    value: (s) => s.source_ip,
    cell: (s) => (s.source_ip ? <EntityLink kind="ip" id={s.source_ip} plain /> : '—'),
    width: 150,
  },
  { id: 'protocol', header: 'Protocol', value: (s) => s.protocol, width: 84 },
  {
    id: 'decoy',
    header: 'Decoy',
    value: (s) => s.decoy_id,
    cell: (s) => (s.decoy_id ? <EntityLink kind="decoy" id={s.decoy_id} plain /> : '—'),
    width: 150,
  },
  {
    id: 'vulns',
    header: 'Vulnerabilities',
    value: (s) => s.vulns,
    cell: (s) => (s.vulns.length ? s.vulns.join(', ') : '—'),
    width: 160,
  },
  {
    id: 'stage',
    header: 'Stage',
    value: (s) => s.max_stage,
    cell: (s) => (s.max_stage ? <StageBadge stage={s.max_stage} /> : '—'),
    width: 140,
  },
];

function ActorSkeleton() {
  return (
    <Page>
      <div aria-busy="true" aria-label="Loading actor" className={styles.form}>
        <Skeleton width={180} height={12} />
        <Skeleton width={360} height={28} />
        <Skeleton width={560} height={14} />
      </div>
      <Skeleton height={36} block />
      <SkeletonText lines={10} lineHeight={16} />
    </Page>
  );
}

/**
 * The actor page (docs/05 §2.4) on `getActor`: header with lifecycle and analyst operations,
 * then tabs for the profile, sources (pick some to split them out), timeline, ATT&CK view, recent
 * sessions, notes and the operation history with undo. The tab is in the URL.
 */
/** Requests to the clustering engine a view follows at most. */
const MAX_FOLLOWED = 10;

export function ActorPage() {
  const { id = '' } = useParams();
  const { search } = useLocation();
  const q = useActor(id);
  const [tabParam] = useSearchParamState('tab', 'overview');
  const [requestsParam] = useSearchParamState('requests', '');
  const setParams = useSetSearchParams();
  // Requests queued for the clustering engine from this view, newest first (at most 10).
  const requests = requestsParam
    .split(',')
    .filter((r) => /^aop_[0-7][0-9a-hjkmnp-tv-z]{25}$/.test(r))
    .slice(0, MAX_FOLLOWED);
  const follow = (rid: string) =>
    setParams(
      {
        requests: [rid, ...requests.filter((r) => r !== rid)].slice(0, MAX_FOLLOWED).join(','),
        tab: 'operations',
      },
      false,
    );
  const forget = (rid: string) =>
    setParams({ requests: requests.filter((r) => r !== rid).join(',') || null });
  const [dialog, setDialog] = useState<ActorDialog | null>(null);
  const [picked, setPicked] = useState<string[]>([]);

  if (q.isPending) return <ActorSkeleton />;
  if (q.isError)
    return (
      <Page>
        <PageHeader
          title={`Actor ${id}`}
          breadcrumbs={[
            { label: 'Actors', to: withGlobalParams(paths.actors, search) },
            { label: id },
          ]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        <p className={styles.muted}>
          The sessions stay searchable when the actor record is missing or was merged:{' '}
          <Link to={withGlobalParams(paths.sessionsQuery(`actor:${quoteValue(id)}`), search)}>
            Search the sessions of this actor
          </Link>
          .
        </p>
      </Page>
    );

  const a = q.data;
  const tabs = tabsOf(a);
  const tab: ActorTab = tabs.find((t) => t.id === tabParam)?.id ?? 'overview';
  const setTab = (t: ActorTab) => setParams({ tab: t === 'overview' ? null : t }, false);
  const title = a.name ?? a.id;
  const sessionsQuery = paths.sessionsQuery(`actor:${quoteValue(a.id)}`);

  return (
    <Page>
      <PageHeader
        breadcrumbs={[
          { label: 'Actors', to: withGlobalParams(paths.actors, search) },
          { label: title },
        ]}
        title={a.name ? a.name : <span className="mono">{a.id}</span>}
        meta={
          <span className={styles.meta}>
            <Badge tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Badge>
            {a.review_required && <Badge tone="warning">Review required</Badge>}
            {a.cohesion !== null && a.cohesion !== undefined && (
              <Badge
                tone="info"
                title="Confidence in the cluster’s cohesion, from the clustering engine"
              >
                Cohesion {Math.round(a.cohesion * 100)} %
              </Badge>
            )}
            {a.source_classes.map((c) => (
              <SourceClassBadge key={c} value={c} />
            ))}
          </span>
        }
        description={
          <span>
            {a.name && <span className="mono">{a.id} · </span>}
            {formatInt(a.source_count)} sources · {formatInt(a.sessions)} sessions
            {a.first_seen ? ` · first seen ${formatTimestamp(a.first_seen)}` : ''}
            {a.last_seen ? ` · last seen ${formatTimestamp(a.last_seen)}` : ''}
          </span>
        }
        actions={
          <ActorActions
            actor={a}
            open={dialog}
            onOpen={setDialog}
            preselected={picked}
            onStale={() => void q.refetch()}
            onQueued={follow}
          />
        }
      />
      {a.status === 'merged' && a.merged_into && (
        <div className={`${styles.banner} ${styles.bannerInfo}`} role="note">
          <span>
            Merged into <EntityLink kind="actor" id={a.merged_into} />. Its sources and new activity
            are there.
          </span>
        </div>
      )}
      {a.review_required && (
        <div className={`${styles.banner} ${styles.bannerWarning}`} role="note">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>
            The clustering engine stopped growing this actor at its review limit: check the sources
            before merging more into it.
          </span>
        </div>
      )}
      <div>
        <Tabs label="Actor views" idPrefix="actor" tabs={tabs} value={tab} onChange={setTab} />
        <TabPanel idPrefix="actor" tabId={tab}>
          {tab === 'overview' && <ActorOverview actor={a} />}
          {tab === 'sources' && (
            <DataTable
              label="Sources"
              stateKey="src"
              rows={a.sources}
              columns={SOURCE_COLUMNS}
              rowKey={(s) => s.source}
              defaultSort={{ id: 'last_seen', desc: true }}
              selectable
              height={420}
              exportName={`actor-${a.id}-sources`}
              countSuffix={a.sources_truncated ? ' (the most recent; more exist)' : null}
              selectionActions={(rows) => (
                <Button
                  size="sm"
                  onClick={() => {
                    setPicked(rows.map((r) => r.source));
                    setDialog('split');
                  }}
                >
                  Split these sources…
                </Button>
              )}
              emptyState={<EmptyState title="No source" />}
            />
          )}
          {tab === 'timeline' && (
            <Card title="Timeline" subtitle="Newest first, at most 100 entries">
              {a.timeline.length === 0 ? (
                <EmptyState compact title="Nothing yet" />
              ) : (
                <ol className={styles.timeline} aria-label="Actor timeline">
                  {a.timeline.map((e, i) => (
                    <li key={`${e.at}:${i}`}>
                      <span className="num">{formatTimestamp(e.at)}</span>
                      <Badge tone={e.kind === 'operation' ? 'accent' : 'neutral'}>
                        {e.kind === 'first_seen'
                          ? 'First seen'
                          : e.kind === 'session'
                            ? 'Session'
                            : 'Operation'}
                      </Badge>
                      <span className={styles.note}>
                        {e.session ? (
                          <Link to={withGlobalParams(paths.session(e.session), search)}>
                            {e.detail}
                          </Link>
                        ) : (
                          e.detail
                        )}
                      </span>
                    </li>
                  ))}
                </ol>
              )}
            </Card>
          )}
          {tab === 'attack' && (
            <Card
              title="ATT&CK techniques observed"
              subtitle="Number of the actor’s sources showing each technique"
            >
              {a.attack.length === 0 ? (
                <EmptyState compact title="No technique observed" />
              ) : (
                <AttackMatrix
                  data={attackMatrixOf(a.attack)}
                  label="ATT&CK techniques of the actor"
                />
              )}
            </Card>
          )}
          {tab === 'sessions' && (
            <div className={styles.form}>
              <p className={styles.muted}>
                The {formatInt(a.recent_sessions.length)} most recent sessions of the actor and the
                actors it absorbed
                {a.recent_sessions_total !== null && a.recent_sessions_total !== undefined
                  ? ` (of ${formatInt(a.recent_sessions_total)})`
                  : ''}
                . <Link to={withGlobalParams(sessionsQuery, search)}>Search all its sessions</Link>
              </p>
              <DataTable
                label="Recent sessions"
                stateKey="ses"
                rows={a.recent_sessions}
                columns={SESSION_COLUMNS}
                rowKey={(s) => s.id}
                defaultSort={{ id: 'started_at', desc: true }}
                height={420}
                exportName={`actor-${a.id}-sessions`}
                emptyState={<EmptyState title="No session" />}
              />
            </div>
          )}
          {tab === 'notes' && (
            <Card
              title="Notes"
              subtitle="Oldest first. Add one with Annotate; each note is an operation and can be undone."
            >
              {a.notes.length === 0 ? (
                <EmptyState compact title="No note" />
              ) : (
                <ol className={styles.plainList} aria-label="Notes">
                  {a.notes.map((n) => (
                    <li key={n.op}>
                      <p className={styles.muted}>
                        {n.author} · {formatTimestamp(n.at)}
                      </p>
                      <p className={styles.note}>{n.text}</p>
                    </li>
                  ))}
                </ol>
              )}
            </Card>
          )}
          {tab === 'operations' && (
            <ActorOperationsTab
              actorId={a.id}
              requests={requests}
              onFollow={follow}
              onForget={forget}
              onReload={() => void q.refetch()}
            />
          )}
        </TabPanel>
      </div>
    </Page>
  );
}
