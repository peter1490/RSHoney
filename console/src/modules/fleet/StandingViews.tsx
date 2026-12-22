/**
 * The standing of a kill switch on the nodes, to be read at a glance: a verdict in words with an
 * icon (colour never carries it alone), what the server could not do, and every node, worst
 * first.
 */

import { AlertTriangle, CheckCircle2, HelpCircle, OctagonAlert } from 'lucide-react';
import { Link, useLocation } from 'react-router';
import type { KillSwitch } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Badge, Banner } from '@/components';
import { formatInt, formatRelative, formatTimestamp } from '@/lib/format';
import { listWordLabel, nodeRows, problems, standing, type Standing } from './killStanding';
import { styles } from './ui';

function Icon({ standing: s }: { standing: Standing }) {
  const I =
    s.verdict === 'confirmed'
      ? CheckCircle2
      : s.verdict === 'unknown'
        ? HelpCircle
        : s.tone === 'danger'
          ? OctagonAlert
          : AlertTriangle;
  return <I size={22} aria-hidden="true" />;
}

/** The verdict: whether the nodes apply the switch, in one line, announced when it changes. */
export function Verdict({
  k,
  label = 'Node standing',
  asOf,
}: {
  k: KillSwitch;
  label?: string;
  /** When the reading was taken, when the last refresh failed. */
  asOf?: number | null;
}) {
  const s = standing(k);
  return (
    <div
      className={styles.verdict}
      data-tone={s.tone}
      data-verdict={s.verdict}
      role="status"
      aria-label={label}
    >
      <Icon standing={s} />
      <div>
        <strong className={styles.verdictHeadline}>{s.headline}</strong>
        <span className={styles.verdictDetail}>
          {s.detail}
          {asOf ? ` As read at ${formatTimestamp(asOf)}: it may be out of date.` : ''}
        </span>
      </div>
    </div>
  );
}

/** What the server could not do, each in its own alert, with its words. */
export function SwitchProblems({ k }: { k: KillSwitch }) {
  return (
    <>
      {problems(k).map((p) => (
        <Banner key={p.title} tone={p.tone} label={p.title}>
          <span>
            <strong>{p.title}:</strong> {p.words}
          </span>
          {p.consequence && <span>{p.consequence}</span>}
        </Banner>
      ))}
    </>
  );
}

/** Says that what is on screen is not current. */
export function StaleWarning({ at, reason }: { at: number; reason: string }) {
  return (
    <Banner tone="danger" label="Not up to date">
      <span>
        <strong>The last refresh failed</strong> ({reason}). What follows was read at{' '}
        {formatTimestamp(at)} and may no longer be true.
      </span>
    </Banner>
  );
}

/** `farm_node:<name>` or `sensor:<id>`, as a link to its page. */
export function NodeLink({ node }: { node: string }) {
  const location = useLocation();
  const [kind, id = ''] = node.split(/:(.*)/s);
  const to =
    kind === 'farm_node' ? paths.farmNode(id) : kind === 'sensor' ? paths.sensor(id) : null;
  if (!to) return <span className="mono">{node}</span>;
  return (
    <>
      {kind === 'farm_node' ? 'Farm node' : 'Sensor'}{' '}
      <Link to={withGlobalParams(to, location.search)}>{id}</Link>
    </>
  );
}

/** Every node the API lists for the switch, worst first. */
export function NodeTable({ k, now }: { k: KillSwitch; now: number }) {
  const rows = nodeRows(k);
  if (rows.length === 0)
    return (
      <p className={styles.muted}>
        The API lists no node for this switch. That is not the same as every node applying it.
      </p>
    );
  return (
    <table className={styles.table}>
      <caption className={styles.muted}>Nodes, worst first ({formatInt(rows.length)})</caption>
      <thead>
        <tr>
          <th scope="col">Standing</th>
          <th scope="col">Node</th>
          <th scope="col">The node says its list is</th>
          <th scope="col">Last report</th>
          <th scope="col" className="num">
            List
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.node}>
            <td>
              <Badge tone={r.tone} title={r.meaning}>
                {r.label}
              </Badge>
              {!r.confirmed && <span className={styles.small}> {r.meaning}</span>}
            </td>
            <th scope="row">
              <NodeLink node={r.node} />
            </th>
            <td>{listWordLabel(r.listStatus)}</td>
            <td>
              {r.reportedAt ? (
                <span title={formatTimestamp(r.reportedAt)}>
                  {formatRelative(r.reportedAt, now)}
                </span>
              ) : (
                'Never'
              )}
            </td>
            <td className="num">{r.generation === null ? '—' : String(r.generation)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
