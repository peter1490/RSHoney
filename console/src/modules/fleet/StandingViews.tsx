/** The nodes of a kill switch, worst first. The verdict above them is shared (`@/investigation`). */

import { Link, useLocation } from 'react-router';
import type { KillSwitch } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Badge } from '@/components';
import { formatInt, formatRelative, formatTimestamp } from '@/lib/format';
import { listWordLabel, nodeRows } from '@/domain/killStanding';
import { styles } from './ui';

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
export function NodeTable({
  k,
  now,
  outOfDate = false,
}: {
  k: KillSwitch;
  now: number;
  /** The reading is too old to vouch for: no node is shown as good. */
  outOfDate?: boolean;
}) {
  const rows = nodeRows(k);
  if (rows.length === 0)
    return (
      <p className={styles.muted}>
        The API lists no node for this switch. That is not the same as every node applying it.
      </p>
    );
  return (
    <table className={styles.table}>
      <caption className={styles.muted}>
        Nodes, worst first ({formatInt(rows.length)}){outOfDate ? ', as last read' : ''}
      </caption>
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
        {rows.map((r, i) => (
          <tr key={`${r.node}:${i}`}>
            <td>
              <Badge tone={outOfDate ? 'neutral' : r.tone} title={r.meaning}>
                {r.label}
              </Badge>
              {!r.confirmed && <span className={styles.small}> {r.meaning}</span>}
            </td>
            <th scope="row">
              <NodeLink node={r.node} />
              {r.leaving && (
                <>
                  {' '}
                  <Badge tone="danger" title="Deleted or retired: its machine may still run">
                    Leaving
                  </Badge>
                </>
              )}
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
