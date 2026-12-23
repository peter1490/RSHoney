import {
  AlertTriangle,
  BellRing,
  Bug,
  Building2,
  Fingerprint,
  Globe2,
  Network,
  Sparkles,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { Link, useLocation } from 'react-router';
import type { Trend, TrendRow } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking, useTimeRange } from '@/app/time';
import {
  Badge,
  Card,
  ErrorState,
  Page,
  PageHeader,
  SeverityBadge,
  SkeletonText,
  SourceClassBadge,
  StatTile,
} from '@/components';
import {
  isOneOf,
  SEVERITIES,
  SEVERITY_LABEL,
  SOURCE_CLASSES,
  SOURCE_CLASS_LABEL,
} from '@/domain/vocab';
import { BarList, EntityLink } from '@/investigation';
import {
  formatDelta,
  formatInt,
  formatPercent,
  formatRelative,
  relativeChange,
} from '@/lib/format';
import { quoteValue } from '@/lib/query';
import { useOverview } from './data';
import styles from './OverviewPage.module.css';

/** Session-search filters behind the overview's numbers (fields of the sessions catalog). */
export const OVERVIEW_QUERIES = {
  internalHits: 'event.rshoney.decoy.exposure:internal',
  product: (product: string) => `profile:${quoteValue(`${product}@*`)}`,
  exploit: (vuln: string) => `vuln:${quoteValue(vuln)}`,
  severity: (severity: string) => `severity:${quoteValue(severity)}`,
  sourceClass: (value: string) => `source_class:${quoteValue(value)}`,
  actor: (id: string) => `actor:${quoteValue(id)}`,
} as const;

const SECTION_LABEL: Record<string, string> = {
  signals: 'alerts and token trips',
  status: 'decoy health and fidelity',
  actors: 'actors',
  exploits: 'exploits',
  novelty: 'novelty',
  exposure: 'exposure',
};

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

const delta = (t: Trend | TrendRow) => formatDelta(relativeChange(t.current, t.previous));

/**
 * Overview (docs/05 §2.1): what is happening now and what changed since the previous period of
 * the same length (`getOverview`). Every number links to the sessions behind it.
 */
export function OverviewPage() {
  const { range } = useTimeRange();
  const now = useNowTicking();
  const location = useLocation();
  const q = useOverview(range);
  const d = q.data;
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

  const alertTotal = d?.alerts.reduce(
    (acc, r) => ({ current: acc.current + r.current, previous: acc.previous + r.previous }),
    { current: 0, previous: 0 },
  );
  const unavailable = d?.unavailable ?? [];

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
          value={d?.sessions.current ?? null}
          previous={d?.sessions.previous}
          loading={loading}
          to={link(paths.sessions)}
        />
        <StatTile
          label="Source addresses"
          icon={<Globe2 size={14} aria-hidden="true" />}
          value={d?.sources.current ?? null}
          previous={d?.sources.previous}
          loading={loading}
          to={link(paths.sessions)}
        />
        <StatTile
          label="Alerts (high and critical)"
          icon={<BellRing size={14} aria-hidden="true" />}
          value={alertTotal?.current ?? null}
          previous={alertTotal?.previous}
          loading={loading}
          to={link(paths.alerting)}
        />
        <StatTile
          label="Internal hits"
          icon={<Building2 size={14} aria-hidden="true" />}
          value={d?.internal_hits.current ?? null}
          previous={d?.internal_hits.previous}
          loading={loading}
          attentionWhenNonZero
          to={search(OVERVIEW_QUERIES.internalHits)}
        />
        <StatTile
          label="Honeytoken trips"
          icon={<Fingerprint size={14} aria-hidden="true" />}
          value={d?.token_trips.current ?? null}
          previous={d?.token_trips.previous}
          loading={loading}
          attentionWhenNonZero
          to={link(paths.honeytokens)}
        />
        <StatTile
          label="Novelty candidates"
          icon={<Sparkles size={14} aria-hidden="true" />}
          value={d?.novelty.created.current ?? null}
          previous={d?.novelty.created.previous}
          hint={d ? `${formatInt(d.novelty.open)} open` : undefined}
          loading={loading}
          to={link(paths.exploits)}
        />
        <StatTile
          label="New exploits"
          icon={<Bug size={14} aria-hidden="true" />}
          value={d ? (d.new_exploit_count ?? d.new_exploits.length) : null}
          loading={loading}
          to={link(paths.exploits)}
        />
      </section>

      <p className={styles.noise} aria-live="polite">
        {d && (d.truncated || unavailable.length > 0) ? (
          <>
            {d.truncated && 'Session counts are lower bounds (the scan stopped at its cap). '}
            {unavailable.length > 0 &&
              `Not available right now: ${unavailable.map((s) => SECTION_LABEL[s] ?? s).join(', ')}.`}
          </>
        ) : (
          <span style={{ visibility: 'hidden' }}>All sections answered</span>
        )}
      </p>

      <div className={styles.row}>
        <Card title="Sessions by product" subtitle="Change against the previous period">
          <div className={styles.listSlot}>
            <Slot loading={loading} lines={8}>
              {d && d.by_product.length === 0 && (
                <p className={styles.muted}>No sessions in this period.</p>
              )}
              {d && (
                <BarList
                  label="Sessions by product"
                  items={d.by_product.map((r) => ({
                    key: r.key,
                    label: r.key,
                    to: search(OVERVIEW_QUERIES.product(r.key)),
                    value: r.current,
                    secondary: delta(r),
                  }))}
                />
              )}
            </Slot>
          </div>
        </Card>
        <Card title="Sessions by exploit" subtitle="Attributed vulnerabilities">
          <div className={styles.listSlot}>
            <Slot loading={loading} lines={8}>
              {d && d.by_exploit.length === 0 && (
                <p className={styles.muted}>No exploit traffic in this period.</p>
              )}
              {d && (
                <BarList
                  label="Sessions by exploit"
                  items={d.by_exploit.map((r) => ({
                    key: r.key,
                    label: r.key,
                    to: search(OVERVIEW_QUERIES.exploit(r.key)),
                    value: r.current,
                    secondary: delta(r),
                  }))}
                />
              )}
            </Slot>
          </div>
        </Card>
      </div>

      <div className={styles.row3}>
        <Card title="Exposure call-outs" subtitle="Exploited flaws matching our assets">
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && d.exposure.length === 0 && (
                <p className={styles.muted}>No exploited flaw matches our assets in this period.</p>
              )}
              {d?.exposure.map((x) => (
                <div key={x.vuln} className={styles.callout}>
                  <span className={`${styles.calloutTitle} linked-text`}>
                    <AlertTriangle size={14} aria-hidden="true" style={{ verticalAlign: '-2px' }} />{' '}
                    <Link to={link(paths.exploit(x.vuln))}>{x.vuln}</Link> is being exploited (
                    {formatInt(x.sessions)} sessions) and matches {formatInt(x.assets)} of our
                    assets.
                  </span>
                  <span className={styles.itemSub}>
                    {formatInt(x.internet_facing)} internet-facing ·{' '}
                    {formatInt(x.scanner_confirmed)} confirmed by a scanner · the asset list is on
                    the exploit page (audited)
                  </span>
                </div>
              ))}
            </Slot>
          </div>
        </Card>
        <Card title="By severity" subtitle="Sessions">
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && (
                <ul className={styles.list}>
                  {d.by_severity.map((r) => (
                    <li key={r.key} className={styles.listItem}>
                      <span className={styles.itemMain}>
                        {isOneOf(SEVERITIES, r.key) ? (
                          <SeverityBadge severity={r.key} />
                        ) : (
                          <Badge>{r.key}</Badge>
                        )}
                        <Link to={search(OVERVIEW_QUERIES.severity(r.key))}>
                          {formatInt(r.current)}
                          <span className="visually-hidden">
                            {' '}
                            {isOneOf(SEVERITIES, r.key) ? SEVERITY_LABEL[r.key] : r.key} sessions
                          </span>
                        </Link>
                      </span>
                      <span className={styles.time}>{delta(r)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Slot>
          </div>
        </Card>
        <Card title="By source class" subtitle="Sessions">
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && (
                <ul className={styles.list}>
                  {d.by_source_class.map((r) => (
                    <li key={r.key} className={styles.listItem}>
                      <span className={styles.itemMain}>
                        {isOneOf(SOURCE_CLASSES, r.key) ? (
                          <SourceClassBadge value={r.key} />
                        ) : (
                          <Badge>{r.key}</Badge>
                        )}
                        <Link to={search(OVERVIEW_QUERIES.sourceClass(r.key))}>
                          {formatInt(r.current)}
                          <span className="visually-hidden">
                            {' '}
                            {isOneOf(SOURCE_CLASSES, r.key)
                              ? SOURCE_CLASS_LABEL[r.key]
                              : r.key}{' '}
                            sessions
                          </span>
                        </Link>
                      </span>
                      <span className={styles.time}>{delta(r)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Slot>
          </div>
        </Card>
      </div>

      <div className={styles.row}>
        <Card title="Top actors" subtitle="Attributed sessions">
          <div className={styles.listSlot}>
            <Slot loading={loading} lines={8}>
              {d && d.top_actors.length === 0 && (
                <p className={styles.muted}>No attributed activity in this period.</p>
              )}
              {d && (
                <BarList
                  label="Top actors"
                  items={d.top_actors.map((a) => ({
                    key: a.id,
                    label: a.name ?? a.id,
                    to: link(paths.actor(a.id)),
                    value: a.current,
                    secondary: delta(a),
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
                  {d.new_exploits.length === 0 ? (
                    <p className={styles.muted}>None.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.new_exploits.map((v) => (
                        <li key={v.vuln} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            <Badge tone="danger">new</Badge>
                            <EntityLink kind="vulnerability" id={v.vuln} />
                            {v.title && <span>{v.title}</span>}
                          </span>
                          <span className={styles.time}>
                            {formatInt(v.sessions)} sessions · {formatRelative(v.first_seen, now)}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <h3 className={styles.subhead}>Open novelty candidates</h3>
                  {d.novelty.top.length === 0 ? (
                    <p className={styles.muted}>None.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.novelty.top.map((n) => (
                        <li key={n.id} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            <Badge tone="accent">{n.state}</Badge>
                            <span className="mono" style={{ fontSize: 'var(--text-xs)' }}>
                              {n.template_text}
                            </span>
                          </span>
                          <span className={styles.time}>
                            score {formatPercent(n.score)} · {formatInt(n.sources)} sources
                          </span>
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
          subtitle="Degraded answers may have been noticed"
          actions={<Link to={link(paths.profiles)}>Profile studio</Link>}
        >
          <div className={styles.listSlot}>
            <Slot loading={loading}>
              {d && (
                <ul className={styles.list}>
                  <li className={styles.listItem}>
                    <span className={styles.itemMain}>
                      <Badge
                        tone={
                          d.fidelity.level === 'ok'
                            ? 'success'
                            : d.fidelity.level === 'warning'
                              ? 'warning'
                              : d.fidelity.level === 'failing'
                                ? 'danger'
                                : 'neutral'
                        }
                      >
                        {d.fidelity.level}
                      </Badge>
                      <span>Overall fidelity</span>
                    </span>
                    {d.fidelity.as_of && (
                      <span className={styles.time}>{formatRelative(d.fidelity.as_of, now)}</span>
                    )}
                  </li>
                  <li className={styles.listItem}>
                    <span className={styles.itemMain}>Open misses</span>
                    <span className={styles.time}>{formatInt(d.fidelity.open_misses ?? 0)}</span>
                  </li>
                  <li className={styles.listItem}>
                    <span className={styles.itemMain}>Profiles below the release gate</span>
                    <span className={styles.time}>
                      {formatInt(d.fidelity.profiles_below_gate ?? 0)}
                    </span>
                  </li>
                </ul>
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
                        <span className={styles.healthValue}>{formatInt(d.decoys[s])}</span>
                        <span>{s}</span>
                      </div>
                    ))}
                  </div>
                  <p className={styles.muted}>{formatInt(d.decoys.total)} decoys in the fleet.</p>
                  <h3 className={styles.subhead}>Alerts by severity</h3>
                  {d.alerts.length === 0 ? (
                    <p className={styles.muted}>No alert in this period.</p>
                  ) : (
                    <ul className={styles.list}>
                      {d.alerts.map((r) => (
                        <li key={r.key} className={styles.listItem}>
                          <span className={styles.itemMain}>
                            {isOneOf(SEVERITIES, r.key) ? (
                              <SeverityBadge severity={r.key} />
                            ) : (
                              <Badge>{r.key}</Badge>
                            )}
                          </span>
                          <span className={styles.time}>
                            {formatInt(r.current)} · {delta(r)}
                          </span>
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
    </Page>
  );
}
