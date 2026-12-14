import {
  AlertTriangle,
  Bug,
  Building2,
  Fingerprint,
  KeyRound,
  Network,
  Sparkles,
  Users,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { Link, useLocation } from 'react-router';
import { useOverview } from '@/api/queries';
import type { OverviewData } from '@/api/types';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useTimeRange } from '@/app/time';
import {
  Badge,
  Card,
  ConfidenceBadge,
  ErrorState,
  Page,
  PageHeader,
  SeverityBadge,
  SkeletonText,
  SourceClassBadge,
  StageBadge,
  StatTile,
} from '@/components';
import { AttackMatrix, BarList, EntityLink, TimeSeriesChart } from '@/investigation';
import {
  formatDelta,
  formatInt,
  formatPercent,
  formatRelative,
  relativeChange,
} from '@/lib/format';
import { quoteValue } from '@/lib/query';
import styles from './OverviewPage.module.css';

/** Session-search queries behind the stat tiles (same predicates as the overview counts). */
export const OVERVIEW_QUERIES = {
  exploitSessions:
    'rshoney.attribution.vuln:* AND rshoney.attribution.stage:* AND NOT rshoney.attribution.stage:check',
  credentialAttempts: 'rshoney.credentials:>0',
  internalHits: 'rshoney.decoy.exposure:internal',
  novelCandidates: 'tags:novel-candidate',
} as const;

function Slot({
  loading,
  lines = 6,
  children,
}: {
  loading: boolean;
  lines?: number;
  children: ReactNode;
}) {
  return loading ? <SkeletonText lines={lines} lineHeight={14} /> : <>{children}</>;
}

/**
 * Overview (docs/05 §2.1): what is happening now and what changed since the previous period of
 * the same length. Every number links to the sessions behind it, carrying the time range.
 */
export function OverviewPage() {
  const { range, now } = useTimeRange();
  const location = useLocation();
  const q = useOverview({ from: range.from, to: range.to });
  const d: OverviewData | undefined = q.data;
  const loading = q.isPending;
  const link = (to: string) => withGlobalParams(to, location.search);
  const search = (query: string) => link(paths.sessionsQuery(query));

  if (q.isError && !d) {
    return (
      <Page>
        <PageHeader title="Overview" />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  }

  const t = d?.totals;
  return (
    <Page>
      <PageHeader
        title="Overview"
        description={`${range.label}, compared with the previous period of the same length.`}
      />

      <section aria-label="Key figures" className={styles.tiles}>
        <StatTile
          label="Sessions"
          icon={<Network size={14} aria-hidden="true" />}
          value={t?.sessions.current ?? null}
          previous={t?.sessions.previous}
          loading={loading}
          to={link(paths.sessions)}
        />
        <StatTile
          label="Exploit attempts"
          icon={<Bug size={14} aria-hidden="true" />}
          value={t?.exploitSessions.current ?? null}
          previous={t?.exploitSessions.previous}
          loading={loading}
          to={search(OVERVIEW_QUERIES.exploitSessions)}
        />
        <StatTile
          label="Credential attempts"
          icon={<KeyRound size={14} aria-hidden="true" />}
          value={t?.credentialAttempts.current ?? null}
          previous={t?.credentialAttempts.previous}
          loading={loading}
          to={search(OVERVIEW_QUERIES.credentialAttempts)}
        />
        <StatTile
          label="Internal hits"
          icon={<Building2 size={14} aria-hidden="true" />}
          value={t?.internalHits.current ?? null}
          previous={t?.internalHits.previous}
          loading={loading}
          attentionWhenNonZero
          to={search(OVERVIEW_QUERIES.internalHits)}
        />
        <StatTile
          label="Honeytoken trips"
          icon={<Fingerprint size={14} aria-hidden="true" />}
          value={t?.honeytokenTrips.current ?? null}
          previous={t?.honeytokenTrips.previous}
          loading={loading}
          attentionWhenNonZero
          to={link(paths.honeytokens)}
        />
        <StatTile
          label="Novel candidates"
          icon={<Sparkles size={14} aria-hidden="true" />}
          value={t?.novelCandidates.current ?? null}
          previous={t?.novelCandidates.previous}
          loading={loading}
          to={search(OVERVIEW_QUERIES.novelCandidates)}
        />
        <StatTile
          label="Active actors"
          icon={<Users size={14} aria-hidden="true" />}
          value={t?.activeActors.current ?? null}
          previous={t?.activeActors.previous}
          loading={loading}
          to={link(paths.actors)}
        />
      </section>

      <p className={styles.noise} aria-live="polite">
        {d ? (
          <>
            Collapsed by default (docs/05 §8): {formatInt(d.collapsed.researchScanners)}{' '}
            research-scanner and {formatInt(d.collapsed.ownTooling)} own-tooling sessions are not
            counted. <Link to={link(`${paths.sessions}?collapsed=1`)}>Show them in sessions</Link>
          </>
        ) : (
          <span style={{ visibility: 'hidden' }}>Collapsed sessions</span>
        )}
      </p>

      <div className={styles.row}>
        <Card
          title="Sessions by product"
          subtitle={d ? `${formatInt(t?.sessions.current ?? 0)} sessions` : ' '}
        >
          <div className={styles.chartSlot}>
            <Slot loading={loading} lines={10}>
              {d && (
                <TimeSeriesChart
                  title="Sessions by product over time"
                  series={d.sessionsByProduct.series}
                  points={d.sessionsByProduct.points}
                  bucketMs={d.sessionsByProduct.bucketMs}
                  height={240}
                />
              )}
            </Slot>
          </div>
        </Card>
        <Card title="Top exploits" subtitle="Sessions per vulnerability, furthest stage reached">
          <div className={styles.listSlot}>
            <Slot loading={loading} lines={8}>
              {d && d.topExploits.length === 0 && (
                <p className={styles.muted}>No exploit traffic in this period.</p>
              )}
              {d && (
                <BarList
                  label="Top exploits"
                  items={d.topExploits.map((e) => ({
                    key: e.vuln,
                    label: (
                      <>
                        {e.vuln}{' '}
                        <span style={{ color: 'var(--color-text-muted)' }}>· {e.product}</span>
                      </>
                    ),
                    to: link(paths.exploit(e.vuln)),
                    value: e.sessions,
                    adornment: e.maxStage ? <StageBadge stage={e.maxStage} /> : undefined,
                    secondary: formatDelta(relativeChange(e.sessions, e.previous)),
                  }))}
                />
              )}
            </Slot>
          </div>
        </Card>
      </div>

      <div className={styles.row3}>
        <Card title="Exposure call-outs" subtitle="Exploited flaws in products we run">
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && d.exposure.length === 0 && (
                <p className={styles.muted}>No exploited flaw matches our assets in this period.</p>
              )}
              {d?.exposure.map((x) => (
                <div key={x.vuln} className={styles.callout}>
                  <span className={styles.calloutTitle}>
                    <AlertTriangle size={14} aria-hidden="true" style={{ verticalAlign: '-2px' }} />{' '}
                    <Link to={link(paths.exploit(x.vuln))}>{x.vuln}</Link> is being exploited (
                    {formatInt(x.sessions)} sessions{x.maxStage ? `, up to ${x.maxStage}` : ''}) and
                    we run {x.affectedAssets.length} affected{' '}
                    {x.affectedAssets.length === 1 ? 'device' : 'devices'}.
                  </span>
                  <table className={styles.assets} aria-label={`Our assets affected by ${x.vuln}`}>
                    <thead>
                      <tr>
                        <th scope="col">Asset</th>
                        <th scope="col">Version</th>
                        <th scope="col">Owner</th>
                      </tr>
                    </thead>
                    <tbody>
                      {x.affectedAssets.slice(0, 5).map((a) => (
                        <tr key={a.name}>
                          <td className="mono">{a.name}</td>
                          <td>{a.version}</td>
                          <td>{a.owner}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {x.affectedAssets.length > 5 && (
                    <span className={styles.itemSub}>and {x.affectedAssets.length - 5} more</span>
                  )}
                </div>
              ))}
            </Slot>
          </div>
        </Card>
        <Card
          title="Internal hits"
          subtitle="Sessions on internal decoys"
          actions={<Link to={search(OVERVIEW_QUERIES.internalHits)}>All</Link>}
        >
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && d.internalHits.length === 0 && (
                <p className={styles.muted}>No internal decoy was touched.</p>
              )}
              <ul className={styles.list}>
                {d?.internalHits.map((s) => (
                  <li key={s.id} className={styles.listItem}>
                    <span className={styles.itemMain}>
                      <SeverityBadge severity={s.severity} />
                      <EntityLink kind="session" id={s.id} />
                      <EntityLink
                        kind="ip"
                        id={s.source.ip}
                        label={s.source.hostname ?? s.source.ip}
                      />
                    </span>
                    <span className={styles.time}>{formatRelative(s.startedAt, now)}</span>
                    <span className={styles.itemSub}>
                      {s.protocol.toUpperCase()} to {s.decoy.persona}
                      {s.usernames.length ? ` as ${s.usernames.slice(0, 2).join(', ')}` : ''}
                    </span>
                  </li>
                ))}
              </ul>
            </Slot>
          </div>
        </Card>
        <Card
          title="Honeytoken trips"
          subtitle="Planted secrets used elsewhere"
          actions={<Link to={link(paths.honeytokens)}>All</Link>}
        >
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && d.honeytokenTrips.length === 0 && (
                <p className={styles.muted}>No honeytoken was used in this period.</p>
              )}
              <ul className={styles.list}>
                {d?.honeytokenTrips.map((trip) => (
                  <li key={trip.id} className={styles.listItem}>
                    <span className={styles.itemMain}>
                      <Badge tone={trip.where === 'production' ? 'danger' : 'warning'}>
                        {trip.where === 'production' ? 'in production' : 'on a decoy'}
                      </Badge>
                      <span>{trip.tokenLabel}</span>
                    </span>
                    <span className={styles.time}>{formatRelative(trip.at, now)}</span>
                    <span className={styles.itemSub}>
                      from <EntityLink kind="ip" id={trip.sourceIp} plain />
                      {trip.system
                        ? ` on ${trip.system}`
                        : trip.decoy
                          ? ` on ${trip.decoy.persona}`
                          : ''}
                      {trip.sessionId && (
                        <>
                          {' · '}
                          <EntityLink kind="session" id={trip.sessionId} plain />
                        </>
                      )}
                    </span>
                  </li>
                ))}
              </ul>
            </Slot>
          </div>
        </Card>
      </div>

      <div className={styles.row}>
        <Card title="Top actors" subtitle="Attributed sessions; confidence shown">
          <div className={styles.listSlot}>
            <Slot loading={loading} lines={8}>
              {d && d.topActors.length === 0 && (
                <p className={styles.muted}>No attributed activity in this period.</p>
              )}
              {d && (
                <BarList
                  label="Top actors"
                  items={d.topActors.map((a) => ({
                    key: a.actor.id,
                    label: a.actor.name,
                    to: paths.actor(a.actor.id),
                    value: a.sessions,
                    adornment: (
                      <>
                        <SourceClassBadge value={a.sourceClass} />
                        <ConfidenceBadge value={a.actor.confidence} />
                      </>
                    ),
                  }))}
                />
              )}
            </Slot>
          </div>
        </Card>
        <Card title="New and novel" subtitle="First seen in this period">
          <div className={styles.listSlot}>
            <Slot loading={loading} lines={8}>
              {d && (
                <>
                  <h3 className={styles.subhead}>New exploits</h3>
                  {d.newActivity.newVulns.length === 0 ? (
                    <p className={styles.muted}>None.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.newActivity.newVulns.map((v) => (
                        <li key={v.vuln} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            <Badge tone="danger">new</Badge>
                            <EntityLink kind="vulnerability" id={v.vuln} />
                            <span>{v.product}</span>
                          </span>
                          <span className={styles.time}>{formatInt(v.sessions)} sessions</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <h3 className={styles.subhead}>New actors</h3>
                  {d.newActivity.newActors.length === 0 ? (
                    <p className={styles.muted}>None.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.newActivity.newActors.map((a) => (
                        <li key={a.id} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            <EntityLink kind="actor" id={a.id} label={a.name} />
                            <ConfidenceBadge value={a.confidence} />
                          </span>
                          <span className={styles.time}>{formatRelative(a.firstSeen, now)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <h3 className={styles.subhead}>Novel candidates</h3>
                  {d.newActivity.novelCandidates.length === 0 ? (
                    <p className={styles.muted}>None.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.newActivity.novelCandidates.map((s) => (
                        <li key={s.id} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            <EntityLink kind="session" id={s.id} />
                            <span className="mono" style={{ fontSize: 'var(--text-xs)' }}>
                              {s.paths[0] ?? s.protocol}
                            </span>
                          </span>
                          <span className={styles.time}>novelty {formatPercent(s.novelty)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </Slot>
          </div>
        </Card>
      </div>

      <div className={styles.row}>
        <Card
          title="Fidelity status"
          subtitle="Per profile; degraded answers may have been noticed"
          actions={<Link to={link(paths.profiles)}>Profile studio</Link>}
        >
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && (
                <table className={styles.table}>
                  <thead>
                    <tr>
                      <th scope="col">Profile</th>
                      <th scope="col" className={styles.num}>
                        Decoys
                      </th>
                      <th scope="col" className={styles.num}>
                        Sessions
                      </th>
                      <th scope="col" className={styles.num}>
                        Exact answers
                      </th>
                      <th scope="col" className={styles.num}>
                        Degraded
                      </th>
                      <th scope="col" className={styles.num}>
                        Miss rate (7 d)
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.fidelity.map((f) => (
                      <tr key={f.profile}>
                        <td>
                          {f.product}{' '}
                          <span
                            className="mono"
                            style={{
                              color: 'var(--color-text-subtle)',
                              fontSize: 'var(--text-xs)',
                            }}
                          >
                            {f.profile}
                          </span>
                        </td>
                        <td className={styles.num}>{formatInt(f.decoys)}</td>
                        <td className={styles.num}>{formatInt(f.sessions)}</td>
                        <td className={styles.num}>{formatPercent(f.exactShare)}</td>
                        <td className={styles.num}>
                          {f.degradedResponses > 0 ? (
                            <Link
                              to={search(
                                `rshoney.decoy.profile:${quoteValue(f.profile)} AND rshoney.response.fidelity:degraded`,
                              )}
                            >
                              {formatInt(f.degradedResponses)}
                            </Link>
                          ) : (
                            '0'
                          )}
                        </td>
                        <td className={styles.num}>{formatPercent(f.missRate)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Slot>
          </div>
        </Card>
        <Card title="Decoy health" actions={<Link to={link(paths.fleet)}>Fleet</Link>}>
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && (
                <>
                  <div className={styles.health}>
                    {(['healthy', 'degraded', 'down', 'burned'] as const).map((s) => (
                      <div key={s} className={styles.healthItem}>
                        <span className={styles.healthValue}>
                          {formatInt(d.decoyHealth.byStatus[s])}
                        </span>
                        <span>{s}</span>
                      </div>
                    ))}
                  </div>
                  <h3 className={styles.subhead}>Needs attention</h3>
                  {d.decoyHealth.attention.length === 0 ? (
                    <p className={styles.muted}>All {d.decoyHealth.total} decoys are healthy.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.decoyHealth.attention.slice(0, 6).map((dec) => (
                        <li key={dec.id} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            <Badge
                              tone={
                                dec.status === 'burned' || dec.status === 'down'
                                  ? 'danger'
                                  : 'warning'
                              }
                            >
                              {dec.status}
                            </Badge>
                            <EntityLink kind="decoy" id={dec.id} label={dec.persona} />
                          </span>
                          <span className={styles.time}>{dec.product}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </Slot>
          </div>
        </Card>
      </div>

      <Card title="ATT&CK techniques observed" subtitle="Sessions per technique in this period">
        <Slot loading={loading} lines={8}>
          {d && (
            <AttackMatrix
              data={d.techniques}
              techniqueHref={(id) => search(`rshoney.attribution.technique:${id}`)}
            />
          )}
        </Slot>
      </Card>
    </Page>
  );
}
