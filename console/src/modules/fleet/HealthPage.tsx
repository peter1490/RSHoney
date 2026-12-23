import { useMemo } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import type { DecoyBurnHealth, NodeHealth } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useNowTicking } from '@/app/time';
import {
  Badge,
  Card,
  ErrorState,
  KeyValues,
  Page,
  PageHeader,
  Skeleton,
  StatTile,
} from '@/components';
import { BarList, DataTable, type ColumnDef } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useFleetHealth } from './data';
import { LeavingStanding } from './NodeContent';
import { reportSummary, reportTroubles } from './nodeReport';
import {
  BurnBadge,
  ExposureBadge,
  FleetNav,
  LifecycleBadge,
  NodeHealthBadge,
  NodeStateBadge,
  styles,
} from './ui';
import { BURN_STATUSES, NODE_HEALTH_LABEL } from './vocab';
import { paths } from '@/app/paths';
import { generationText } from '@/domain/generation';

/** Farm nodes have no sensor group: they are shown as one zone. */
const FARM_ZONE = 'Twin farm';

export interface ZoneRow {
  zone: string;
  decoys: number;
  exposed: number;
  burned: number;
  suspected: number;
  quiet: number;
  sessions: number;
  nodes: number;
  degraded: number;
}

/** Per-zone counts (a zone is a sensor group; farm nodes form their own). */
export function zonesOf(
  decoys: readonly DecoyBurnHealth[],
  nodes: readonly NodeHealth[],
): ZoneRow[] {
  const zones = new Map<string, ZoneRow>();
  const zone = (z: string): ZoneRow => {
    let row = zones.get(z);
    if (!row) {
      row = {
        zone: z,
        decoys: 0,
        exposed: 0,
        burned: 0,
        suspected: 0,
        quiet: 0,
        sessions: 0,
        nodes: 0,
        degraded: 0,
      };
      zones.set(z, row);
    }
    return row;
  };
  for (const d of decoys) {
    const z = zone(d.sensor_group);
    z.decoys += 1;
    if (d.burn !== 'not_exposed') z.exposed += 1;
    if (d.burn === 'burned') z.burned += 1;
    if (d.burn === 'suspected') z.suspected += 1;
    if (d.burn === 'quiet') z.quiet += 1;
    z.sessions += d.telemetry?.sessions_24h ?? 0;
  }
  for (const n of nodes) {
    const z = zone(n.kind === 'farm_node' ? FARM_ZONE : (n.group ?? 'No group'));
    z.nodes += 1;
    if (n.status !== 'ok') z.degraded += 1;
  }
  return [...zones.values()].sort((a, b) => a.zone.localeCompare(b.zone));
}

function decoyColumns(link: (to: string) => string): ColumnDef<DecoyBurnHealth>[] {
  return [
    {
      id: 'name',
      header: 'Decoy',
      value: (d) => d.name ?? d.id,
      cell: (d) => <Link to={link(paths.decoy(d.id))}>{d.name ?? d.id}</Link>,
      width: 240,
      required: true,
    },
    {
      id: 'burn',
      header: 'Burn status',
      value: (d) => BURN_STATUSES.indexOf(d.burn),
      exportValue: (d) => d.burn,
      cell: (d) => {
        const { rotation } = d;
        return (
          <>
            <BurnBadge burn={d.burn} />
            {rotation && (
              <>
                {' '}
                <Badge tone="warning" title={rotation.advice}>
                  Rotate
                </Badge>
              </>
            )}
          </>
        );
      },
      width: 170,
    },
    {
      id: 'lifecycle',
      header: 'Lifecycle',
      value: (d) => d.lifecycle,
      cell: (d) => <LifecycleBadge state={d.lifecycle} />,
      width: 130,
    },
    {
      id: 'exposure',
      header: 'Exposure',
      value: (d) => d.exposure,
      cell: (d) => <ExposureBadge exposure={d.exposure} />,
      width: 180,
    },
    { id: 'zone', header: 'Zone', value: (d) => d.sensor_group, width: 120 },
    {
      id: 'sessions',
      header: 'Sessions 24 h',
      value: (d) => d.telemetry?.sessions_24h ?? 0,
      width: 110,
      align: 'end',
    },
    {
      id: 'scanners',
      header: 'From scanners',
      value: (d) => d.telemetry?.scanner_sessions_24h ?? 0,
      width: 110,
      align: 'end',
    },
    {
      id: 'reasons',
      header: 'Why',
      value: (d) => d.reasons.join('; '),
      width: 320,
      sortable: false,
    },
  ];
}

function nodeColumns(now: number, published: number | null | undefined): ColumnDef<NodeHealth>[] {
  return [
    {
      id: 'name',
      header: 'Node',
      value: (n) => n.name,
      cell: (n) => (
        <>
          {n.name}
          {n.leaving && (
            <>
              {' '}
              <Badge tone="danger" title="Deleted or retired: its machine may still run">
                Leaving
              </Badge>
            </>
          )}
        </>
      ),
      exportValue: (n) => (n.leaving ? `${n.name} (leaving)` : n.name),
      width: 240,
      required: true,
    },
    {
      id: 'kind',
      header: 'Kind',
      value: (n) => (n.kind === 'farm_node' ? 'Farm node' : 'Sensor'),
      width: 100,
    },
    { id: 'zone', header: 'Zone', value: (n) => n.group ?? FARM_ZONE, width: 120 },
    {
      id: 'status',
      header: 'Health',
      value: (n) => NODE_HEALTH_LABEL[n.status],
      cell: (n) => <NodeHealthBadge status={n.status} />,
      width: 110,
    },
    {
      id: 'state',
      header: 'Declared state',
      value: (n) => n.state,
      cell: (n) => <NodeStateBadge state={n.state} />,
      width: 130,
    },
    {
      id: 'applied',
      header: 'Applied generation',
      value: (n) => n.telemetry?.applied_generation ?? null,
      cell: (n) => generationText(n.telemetry?.applied_generation, published) ?? '—',
      width: 160,
      align: 'end',
    },
    {
      id: 'report',
      header: 'Last report (UTC)',
      value: (n) => n.telemetry?.last_report_at ?? null,
      cell: (n) =>
        n.telemetry?.last_report_at ? (
          <span className="num">{formatTimestamp(n.telemetry.last_report_at)}</span>
        ) : (
          '—'
        ),
      width: 170,
    },
    {
      id: 'content',
      header: 'Node report',
      value: (n) => reportSummary(n, now),
      width: 260,
    },
    {
      id: 'reasons',
      header: 'Why',
      value: (n) => n.reasons.join('; '),
      width: 420,
      sortable: false,
    },
  ];
}

/** A key per row: a node that is leaving may share its name with a registered one. */
export function nodeKeys(nodes: readonly NodeHealth[]): Map<NodeHealth, string> {
  const seen = new Map<string, number>();
  const keys = new Map<NodeHealth, string>();
  for (const n of nodes) {
    const base = `${n.kind}:${n.id}${n.leaving ? ':leaving' : ''}`;
    const k = seen.get(base) ?? 0;
    seen.set(base, k + 1);
    keys.set(n, k === 0 ? base : `${base}:${k}`);
  }
  return keys;
}

function nodeTone(n: NodeHealth): 'danger' | 'warning' | null {
  if (n.leaving || n.status === 'down') return 'danger';
  const troubles = n.content ? reportTroubles(n.content.report) : [];
  if (n.content?.report.desired_state_problems?.length) return 'danger';
  if (n.status === 'stale' || n.status === 'lagging' || troubles.length > 0) return 'warning';
  return null;
}

/**
 * Fleet health (docs/05 §2.9): burn status of every decoy and health of every node, per zone,
 * from `getFleetHealth`. The tiles link to the filtered decoy list.
 */
export function HealthPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const health = useFleetHealth();
  const now = useNowTicking();
  const link = (to: string) => withGlobalParams(to, location.search);
  const h = health.data;
  const zones = useMemo(() => (h ? zonesOf(h.decoys, h.nodes) : []), [h]);
  const decoyCols = useMemo(
    () => decoyColumns((to) => withGlobalParams(to, location.search)),
    [location.search],
  );
  const published = h?.published_generation;
  const nodeCols = useMemo(() => nodeColumns(now, published), [now, published]);
  const keys = useMemo(() => nodeKeys(h?.nodes ?? []), [h]);
  const leaving = useMemo(() => (h?.nodes ?? []).filter((n) => n.leaving), [h]);
  const burnLink = (b: string) => link(`${paths.fleet}?burn=${encodeURIComponent(b)}`);

  return (
    <Page>
      <PageHeader
        title="Fleet health"
        description={
          h
            ? `Computed ${formatTimestamp(h.generated_at)}; published desired state generation ${
                h.published_generation ?? 'none'
              }.`
            : 'Burn status of every decoy and health of every node.'
        }
      />
      <FleetNav />
      {health.isError ? (
        <ErrorState error={health.error} onRetry={() => void health.refetch()} />
      ) : !h ? (
        <Skeleton height={400} />
      ) : (
        <>
          {h.truncated && (
            <p className={styles.notice} role="status">
              The report lists the worst 1,000 decoys and nodes. The counts cover everything, except
              “Nodes leaving”: it counts those listed, and there may be more.
            </p>
          )}
          <div className={styles.tiles}>
            <StatTile label="Decoys" value={h.totals.decoys} to={link(paths.fleet)} />
            <StatTile label="Exposed" value={h.totals.exposed} />
            <StatTile
              label="Burned"
              value={h.totals.burned}
              to={burnLink('burned')}
              attentionWhenNonZero
            />
            <StatTile
              label="Suspected"
              value={h.totals.suspected}
              to={burnLink('suspected')}
              attentionWhenNonZero
            />
            <StatTile label="Quiet" value={h.totals.quiet} to={burnLink('quiet')} />
            <StatTile label="Nodes" value={h.totals.nodes} to={link(paths.sensors)} />
            <StatTile
              label="Nodes not healthy"
              value={h.totals.nodes_degraded}
              attentionWhenNonZero
            />
            <StatTile label="Nodes leaving" value={leaving.length} attentionWhenNonZero />
          </div>
          {leaving.length > 0 && (
            <Card
              title="Leaving nodes"
              subtitle="Deleted or retired farm nodes whose machine may still run. A row that went is not a machine that stopped."
            >
              <div className={styles.stack}>
                {leaving.map((n) => (
                  <section key={keys.get(n)} aria-label={`Leaving node ${n.name}`}>
                    <p style={{ margin: 0 }}>
                      <Link to={link(paths.farmNode(n.id))}>{n.name}</Link>{' '}
                      <NodeHealthBadge status={n.status} />
                    </p>
                    <LeavingStanding node={n} />
                  </section>
                ))}
              </div>
            </Card>
          )}
          <div className={styles.grid2}>
            <Card title="Zones" subtitle="A zone is a sensor group; farm nodes form their own.">
              <table className={styles.table}>
                <caption className="visually-hidden">Health per zone</caption>
                <thead>
                  <tr>
                    <th scope="col">Zone</th>
                    <th scope="col" className={styles.num}>
                      Decoys
                    </th>
                    <th scope="col" className={styles.num}>
                      Exposed
                    </th>
                    <th scope="col" className={styles.num}>
                      Burned
                    </th>
                    <th scope="col" className={styles.num}>
                      Suspected
                    </th>
                    <th scope="col" className={styles.num}>
                      Quiet
                    </th>
                    <th scope="col" className={styles.num}>
                      Nodes
                    </th>
                    <th scope="col" className={styles.num}>
                      Not healthy
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {zones.map((z) => (
                    <tr key={z.zone}>
                      <th scope="row">{z.zone}</th>
                      <td className={styles.num}>{formatInt(z.decoys)}</td>
                      <td className={styles.num}>{formatInt(z.exposed)}</td>
                      <td className={styles.num}>{formatInt(z.burned)}</td>
                      <td className={styles.num}>{formatInt(z.suspected)}</td>
                      <td className={styles.num}>{formatInt(z.quiet)}</td>
                      <td className={styles.num}>{formatInt(z.nodes)}</td>
                      <td className={styles.num}>{formatInt(z.degraded)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
            <Card title="Sessions in the last 24 hours, per zone">
              <BarList
                label="Sessions per zone"
                items={zones
                  .filter((z) => z.decoys > 0)
                  .map((z) => ({
                    key: z.zone,
                    label: z.zone,
                    value: z.sessions,
                    secondary: `${formatInt(z.exposed)} exposed`,
                  }))
                  .sort((a, b) => b.value - a.value)}
              />
            </Card>
          </div>
          <DataTable
            label="Decoy health"
            stateKey="d"
            rows={h.decoys}
            columns={decoyCols}
            rowKey={(d) => d.id}
            rowTone={(d) =>
              d.burn === 'burned' ? 'danger' : d.burn === 'suspected' ? 'warning' : null
            }
            onRowActivate={(d) => navigate(link(paths.decoy(d.id)))}
            height={360}
            exportName="decoy-health"
          />
          <DataTable
            label="Node health"
            stateKey="n"
            rows={h.nodes}
            columns={nodeCols}
            rowKey={(n) => keys.get(n) ?? `${n.kind}:${n.id}`}
            rowTone={nodeTone}
            onRowActivate={(n) =>
              navigate(link(n.kind === 'farm_node' ? paths.farmNode(n.id) : paths.sensor(n.id)))
            }
            height={300}
            exportName="node-health"
          />
          <Card title="Thresholds">
            <KeyValues
              label="Thresholds"
              items={[
                [
                  'Suspected',
                  `${formatInt(h.policy.scanner_only_share_permille / 10)} % or more of sessions from scanners, over at least ${formatInt(h.policy.min_sessions_for_share)} sessions`,
                ],
                ['Quiet', `No session for ${formatInt(h.policy.silent_after_hours)} hours`],
                [
                  'Stale node',
                  `No report for ${formatInt(h.policy.node_stale_after_minutes)} minutes`,
                ],
              ]}
            />
          </Card>
        </>
      )}
    </Page>
  );
}
