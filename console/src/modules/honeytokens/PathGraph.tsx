import { useId } from 'react';
import type * as S from '@/api/schemas';
import { Button, EmptyState } from '@/components';
import { EntityLink } from '@/investigation';
import { formatTimestamp, truncateMiddle } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import styles from './honeytokens.module.css';
import { words } from './ui';

/** Column of each node kind: where the token was planted on the left, where it was used on the right. */
const LAYER: Record<S.GraphNodeKind, number> = {
  token: 0,
  placement: 1,
  decoy: 2,
  session: 2,
  source: 3,
  trip: 4,
  system: 5,
};
const LAYER_TITLE = ['Token', 'Placements', 'Decoys and sessions', 'Sources', 'Trips', 'Systems'];

const COL = 210;
const NODE_W = 176;
const NODE_H = 44;
const ROW = 60;
const TOP = 36;
const LEFT = 16;
/** Above this, the drawing is unreadable: the table is the view. */
export const MAX_DRAWN_NODES = 150;

interface Placed {
  node: S.GraphNode;
  x: number;
  y: number;
}

function layout(nodes: readonly S.GraphNode[]): { placed: Map<string, Placed>; height: number } {
  const columns = new Map<number, S.GraphNode[]>();
  for (const n of nodes) {
    const l = LAYER[n.kind];
    const col = columns.get(l) ?? [];
    col.push(n);
    columns.set(l, col);
  }
  const placed = new Map<string, Placed>();
  let rows = 1;
  for (const [l, col] of columns) {
    col.sort((a, b) => (a.at ?? '').localeCompare(b.at ?? '') || a.id.localeCompare(b.id));
    rows = Math.max(rows, col.length);
    col.forEach((node, i) => placed.set(node.id, { node, x: LEFT + l * COL, y: TOP + i * ROW }));
  }
  return { placed, height: TOP + rows * ROW };
}

function edgePath(a: Placed, b: Placed): { d: string; back: boolean } {
  if (b.x > a.x) {
    const x1 = a.x + NODE_W;
    const y1 = a.y + NODE_H / 2;
    const x2 = b.x;
    const y2 = b.y + NODE_H / 2;
    const mid = (x1 + x2) / 2;
    return { d: `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`, back: false };
  }
  // Backward (a trip seen in a session drawn to its left): below the boxes, dashed.
  const x1 = a.x + NODE_W / 2;
  const x2 = b.x + NODE_W / 2;
  const y1 = a.y + NODE_H;
  const y2 = b.y + NODE_H;
  const dip = Math.max(y1, y2) + ROW / 2;
  return { d: `M ${x1} ${y1} C ${x1} ${dip}, ${x2} ${dip}, ${x2} ${y2}`, back: true };
}

function isAlert(n: S.GraphNode): boolean {
  return n.kind === 'trip' && n.label.startsWith('production');
}

/** The token's path as a layered drawing. Non-interactive: the table carries the links. */
function Drawing({ graph, tokenName }: { graph: S.TokenGraph; tokenName: string }) {
  const titleId = useId();
  const descId = useId();
  const { placed, height } = layout(graph.nodes);
  const width = LEFT * 2 + (LAYER_TITLE.length - 1) * COL + NODE_W;
  const trips = graph.nodes.filter((n) => n.kind === 'trip').length;
  const production = graph.nodes.filter(isAlert).length;
  return (
    // Wider than the page: the keyboard scrolls it.
    <div className={styles.graph} tabIndex={0} role="region" aria-label="Path graph">
      <svg
        role="img"
        aria-labelledby={`${titleId} ${descId}`}
        width={width}
        height={height + ROW / 2}
        viewBox={`0 0 ${width} ${height + ROW / 2}`}
      >
        <title id={titleId}>{`Path of ${tokenName}`}</title>
        <desc id={descId}>
          {`${graph.nodes.length} nodes and ${graph.edges.length} relations: ${trips} trips, ${production} in production. The table view lists every relation with links.`}
        </desc>
        {LAYER_TITLE.map((t, l) => (
          <text key={t} x={LEFT + l * COL} y={16} className={styles.columnTitle}>
            {t}
          </text>
        ))}
        {graph.edges.map((e, i) => {
          const a = placed.get(e.from);
          const b = placed.get(e.to);
          if (!a || !b) return null;
          const p = edgePath(a, b);
          return (
            <path key={i} d={p.d} className={p.back ? styles.edgeBack : styles.edge}>
              <title>{`${a.node.label} ${words(e.relation)} ${b.node.label}`}</title>
            </path>
          );
        })}
        {[...placed.values()].map(({ node, x, y }) => (
          <g
            key={node.id}
            transform={`translate(${x} ${y})`}
            className={isAlert(node) ? styles.nodeAlert : styles.node}
          >
            <title>{`${node.kind}: ${node.label}${node.at ? ` (${formatTimestamp(node.at)})` : ''}`}</title>
            <rect width={NODE_W} height={NODE_H} rx={6} />
            <text x={8} y={15} className={styles.nodeKind}>
              {node.kind}
            </text>
            <text x={8} y={33} className={styles.nodeLabel}>
              {truncateMiddle(node.label, 22)}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

function objectOf(id: string): string {
  const at = id.indexOf(':');
  return at < 0 ? id : id.slice(at + 1);
}

/** A node in the table: entities the console has pages for are links. */
function NodeCell({ node }: { node: S.GraphNode | undefined }) {
  if (!node) return <span>—</span>;
  const object = objectOf(node.id);
  const inner =
    node.kind === 'decoy' ? (
      <EntityLink kind="decoy" id={object} />
    ) : node.kind === 'session' ? (
      <EntityLink kind="session" id={object} />
    ) : node.kind === 'source' ? (
      <EntityLink kind="ip" id={object} />
    ) : (
      <span className="mono">{node.label}</span>
    );
  return (
    <span className={styles.row}>
      <span className={styles.muted}>{node.kind}</span> {inner}
    </span>
  );
}

function Relations({ graph }: { graph: S.TokenGraph }) {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  return (
    <table className={styles.table} aria-label="Path relations">
      <thead>
        <tr>
          <th scope="col">From</th>
          <th scope="col">Relation</th>
          <th scope="col">To</th>
          <th scope="col">When (UTC)</th>
        </tr>
      </thead>
      <tbody>
        {graph.edges.map((e, i) => (
          <tr key={i}>
            <td>
              <NodeCell node={byId.get(e.from)} />
            </td>
            <td>{words(e.relation)}</td>
            <td>
              <NodeCell node={byId.get(e.to)} />
            </td>
            <td className="num">{e.at ? formatTimestamp(e.at) : '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * The path of a token from the decoy where it was taken to where it was used (W3), drawn in SVG
 * inside the module (no chart library), with a table of every relation as the alternative
 * (`?graph=table`).
 */
export function PathGraph({ graph, tokenName }: { graph: S.TokenGraph; tokenName: string }) {
  const [mode, setMode] = useSearchParamState('graph', '', { replace: true });
  const tooBig = graph.nodes.length > MAX_DRAWN_NODES;
  const table = mode === 'table' || tooBig;
  if (graph.nodes.length <= 1)
    return <EmptyState title="No path yet" description="The token has no placement or trip." />;
  return (
    <div className={styles.form}>
      <div className={styles.row}>
        <span className={styles.toggle} role="group" aria-label="Path view">
          <Button
            size="sm"
            pressed={!table}
            disabled={tooBig}
            title={tooBig ? `More than ${MAX_DRAWN_NODES} nodes: the table lists them` : undefined}
            onClick={() => setMode('')}
          >
            Graph
          </Button>
          <Button size="sm" pressed={table} onClick={() => setMode('table')}>
            Table
          </Button>
        </span>
        {graph.truncated && (
          <span className={styles.muted}>
            The API left placements, trips or nodes out (bounds): the path is partial.
          </span>
        )}
      </div>
      {table ? <Relations graph={graph} /> : <Drawing graph={graph} tokenName={tokenName} />}
    </div>
  );
}
