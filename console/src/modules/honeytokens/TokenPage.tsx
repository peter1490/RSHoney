import type { SuccessBody } from '@/api';
import { useParams } from 'react-router';
import type * as S from '@/api/schemas';
import { paths, type TokenTab } from '@/app/paths';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Page,
  PageHeader,
  SkeletonText,
  TabPanel,
  Tabs,
  ScrollRegion,
} from '@/components';
import { DataTable, EntityLink, type ColumnDef, type SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useHoneytoken, useTokenGraph, useTokenTrips } from './data';
import { TRIP_COLUMNS } from './HoneytokensPage';
import styles from './honeytokens.module.css';
import { PathGraph } from './PathGraph';
import { TokenActions } from './TokenActions';
import { KindBadge, StateBadge, words } from './ui';

type TokenDetail = SuccessBody<'getHoneytoken'>;

const TABS: { id: TokenTab; label: string }[] = [
  { id: 'placements', label: 'Placements' },
  { id: 'trips', label: 'Trips' },
  { id: 'path', label: 'Path' },
];

function isTab(v: string): v is TokenTab {
  return TABS.some((t) => t.id === v);
}

function Placements({ token }: { token: TokenDetail }) {
  if (token.placements.length === 0)
    return (
      <EmptyState
        title="No placement recorded"
        description="Placements are given at creation; sessions that are handed the token add emitted ones."
      />
    );
  return (
    <div className={styles.panel}>
      <ScrollRegion label="Placements, scrolls sideways">
        <table className={styles.table} aria-label="Placements">
          <thead>
            <tr>
              <th scope="col">Location</th>
              <th scope="col">How</th>
              <th scope="col">Decoy</th>
              <th scope="col">Taken by session</th>
              <th scope="col">From</th>
              <th scope="col">When (UTC)</th>
            </tr>
          </thead>
          <tbody>
            {token.placements.map((p) => (
              <tr key={p.id}>
                <td className="mono">{p.location}</td>
                <td>
                  {p.method === 'emitted' ? (
                    <Badge tone="warning" title="Handed to an attacker's session by a decoy">
                      Emitted
                    </Badge>
                  ) : (
                    <Badge>Planted</Badge>
                  )}
                </td>
                <td>{p.decoy_id ? <EntityLink kind="decoy" id={p.decoy_id} /> : '—'}</td>
                <td>{p.session_id ? <EntityLink kind="session" id={p.session_id} /> : '—'}</td>
                <td>{p.source_ip ? <EntityLink kind="ip" id={p.source_ip} /> : '—'}</td>
                <td className="num">{formatTimestamp(p.planted_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      {token.placements_truncated && (
        <p className={styles.muted}>More placements exist than the API returns (first 200).</p>
      )}
    </div>
  );
}

const TOKEN_TRIP_SORT: SortState = { id: 'at', desc: true };

const TOKEN_TRIP_COLUMNS: readonly ColumnDef<S.TokenTrip>[] = [
  ...TRIP_COLUMNS.filter((c) => c.id !== 'token' && c.id !== 'kind'),
  {
    id: 'context',
    header: 'Context (token redacted)',
    value: (t) => t.context ?? '',
    cell: (t) => <span className="mono">{t.context ?? '—'}</span>,
    sortable: false,
    width: 320,
  },
  {
    id: 'transformations',
    header: 'Encodings peeled',
    value: (t) => (t.transformations ?? []).join(', '),
    sortable: false,
    defaultHidden: true,
    width: 160,
  },
];

function Trips({ id }: { id: string }) {
  const list = useTokenTrips(id);
  if (list.isError && list.rows.length === 0)
    return <ErrorState error={list.error} onRetry={() => void list.refetch()} />;
  return (
    <div className={styles.panel}>
      <DataTable
        label="Trips of this token"
        rows={list.rows}
        columns={TOKEN_TRIP_COLUMNS}
        rowKey={(t) => t.id}
        stateKey="k"
        defaultSort={TOKEN_TRIP_SORT}
        loading={list.isPending}
        rowTone={(t) =>
          t.observed_on === 'production' || t.key_standing === 'revoked' ? 'danger' : null
        }
        height={360}
        exportName="token-trips"
        emptyState={<EmptyState title="No trip" description="Nobody has used this token yet." />}
      />
      {list.hasNextPage && (
        <div className={styles.rowEnd}>
          <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
            Load more trips
          </Button>
        </div>
      )}
    </div>
  );
}

function Path({ id, name }: { id: string; name: string }) {
  const graph = useTokenGraph(id);
  if (graph.isPending) return <SkeletonText lines={6} />;
  if (graph.isError) return <ErrorState error={graph.error} onRetry={() => void graph.refetch()} />;
  return (
    <div className={styles.panel}>
      <PathGraph graph={graph.data} tokenName={name} />
    </div>
  );
}

function Facts({ token }: { token: TokenDetail }) {
  return (
    <Card title="Token">
      <div className={styles.grid2}>
        <dl className={styles.facts}>
          <dt>Kind</dt>
          <dd>
            <KindBadge kind={token.kind} /> {words(token.class)}
          </dd>
          <dt>Descriptor</dt>
          <dd className="mono">{token.descriptor}</dd>
          <dt>Registry identifier</dt>
          <dd className="mono">{token.registry_id}</dd>
          <dt>Value</dt>
          <dd>
            {formatInt(token.value_length)} characters, hash{' '}
            <span className="mono">{token.value_hash}</span>
          </dd>
          {token.username && (
            <>
              <dt>User name</dt>
              <dd className="mono">{token.username}</dd>
            </>
          )}
          <dt>Campaign</dt>
          <dd>{token.campaign ?? '—'}</dd>
          <dt>Tags</dt>
          <dd>
            {(token.tags ?? []).length === 0 ? (
              '—'
            ) : (
              <span className={styles.row}>
                {(token.tags ?? []).map((t) => (
                  <Badge key={t}>{t}</Badge>
                ))}
              </span>
            )}
          </dd>
        </dl>
        <dl className={styles.facts}>
          <dt>Trips</dt>
          <dd>{formatInt(token.trip_count)}</dd>
          <dt>Last trip</dt>
          <dd>{token.last_trip_at ? formatTimestamp(token.last_trip_at) : '—'}</dd>
          <dt>Created</dt>
          <dd>
            {formatTimestamp(token.created_at)} by {token.created_by}
          </dd>
          <dt>Changed</dt>
          <dd>
            {formatTimestamp(token.updated_at)} by {token.updated_by}
          </dd>
          <dt>Expires</dt>
          <dd>{token.expires_at ? formatTimestamp(token.expires_at) : 'Never'}</dd>
        </dl>
      </div>
      {token.description && <p className={styles.muted}>{token.description}</p>}
    </Card>
  );
}

/**
 * One honeytoken (W3): what it is, where it is planted, every trip, and the path from the decoy
 * where it was taken to where it was used. The value is never shown here unless revealed.
 */
export function TokenPage() {
  const { id = '' } = useParams();
  const q = useHoneytoken(id);
  const [raw] = useSearchParamState('tab', 'placements');
  const setParams = useSetSearchParams();
  const tab: TokenTab = isTab(raw) ? raw : 'placements';
  const token = q.data?.body ?? null;
  const etag = q.data?.etag ?? token?.etag ?? null;
  const breadcrumbs = [
    { label: 'Honeytokens', to: paths.honeytokens },
    { label: token?.name ?? id },
  ];

  if (q.isError)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={breadcrumbs} />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  if (!token)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={breadcrumbs} />
        <SkeletonText lines={8} />
      </Page>
    );

  return (
    <Page>
      <PageHeader
        title={token.name}
        breadcrumbs={breadcrumbs}
        meta={
          <span className={styles.row}>
            <StateBadge state={token.state} />
            <span className="mono">{token.id}</span>
          </span>
        }
        actions={<TokenActions token={token} etag={etag} onStale={() => void q.refetch()} />}
      />
      <div className={styles.panel}>
        <Facts token={token} />
      </div>
      <Tabs
        label="Token views"
        idPrefix="token"
        tabs={TABS.map((t) =>
          t.id === 'trips' ? { ...t, label: `Trips (${formatInt(token.trip_count)})` } : t,
        )}
        value={tab}
        onChange={(t) => setParams({ tab: t === 'placements' ? null : t, graph: null }, false)}
      />
      <TabPanel idPrefix="token" tabId={tab}>
        {tab === 'placements' && <Placements token={token} />}
        {tab === 'trips' && <Trips id={token.id} />}
        {tab === 'path' && <Path id={token.id} name={token.name} />}
      </TabPanel>
    </Page>
  );
}
