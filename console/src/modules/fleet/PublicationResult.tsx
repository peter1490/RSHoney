/**
 * What a write did on the nodes: the publication that carries it, why there is none, and what
 * the publication left out. A record saved is not a change applied, and is never shown as one.
 */

import { Link, useLocation } from 'react-router';
import type { LeftOut, PublicationSummary } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Banner } from '@/components';
import { formatInt } from '@/lib/format';
import { styles } from './ui';

export interface Published {
  publication?: PublicationSummary | null;
  publication_error?: string | null;
}

/** Whether the outcome needs to stay on screen: not published, or something left out or stale. */
export function needsAttention(p: Published): boolean {
  return (
    !!p.publication_error ||
    (p.publication?.left_out?.length ?? 0) > 0 ||
    (p.publication?.stale_catalogues?.length ?? 0) > 0
  );
}

/** A fleet object (`decoy:<id>`, `sensor:<id>`…) as a link when the console has its page. */
function ObjectLink({ object }: { object: string }) {
  const location = useLocation();
  const [kind, id = ''] = object.split(/:(.*)/s);
  const to =
    kind === 'decoy'
      ? paths.decoy(id)
      : kind === 'sensor'
        ? paths.sensor(id)
        : kind === 'farm_node'
          ? paths.farmNode(id)
          : null;
  if (!to) return <span className="mono">{object}</span>;
  return (
    <>
      {kind === 'farm_node' ? 'Farm node' : kind === 'sensor' ? 'Sensor' : 'Decoy'}{' '}
      <Link to={withGlobalParams(to, location.search)}>{id}</Link>
    </>
  );
}

/** The objects a publication left out, each with the server's finding. */
export function LeftOutList({ leftOut }: { leftOut: readonly LeftOut[] }) {
  if (leftOut.length === 0) return null;
  return (
    <Banner tone="warning" label="Left out of the publication">
      <span>
        <strong>
          {formatInt(leftOut.length)} object{leftOut.length === 1 ? '' : 's'} left out of the
          publication:
        </strong>{' '}
        the nodes do not have {leftOut.length === 1 ? 'it' : 'them'}.
      </span>
      <ul className={styles.list} aria-label="Left out objects">
        {leftOut.map((o, i) => (
          <li key={`${o.object}-${i}`}>
            <ObjectLink object={o.object} />: <span className="mono">{o.code}</span>, {o.message}
          </li>
        ))}
      </ul>
    </Banner>
  );
}

/** Farm nodes that got the new desired state and kept their previous content catalogue. */
export function StaleCatalogues({ nodes }: { nodes: readonly string[] }) {
  if (nodes.length === 0) return null;
  return (
    <Banner tone="warning" label="Content catalogues not built">
      <span>
        <strong>
          The content catalogue of {formatInt(nodes.length)} farm node
          {nodes.length === 1 ? '' : 's'} could not be built.
        </strong>{' '}
        {nodes.length === 1 ? 'It has' : 'They have'} the new desired state and{' '}
        {nodes.length === 1 ? 'keeps' : 'keep'} the content held before. It is tried again.
      </span>
      <ul className={styles.list} aria-label="Farm nodes with an old catalogue">
        {nodes.map((n) => (
          <li key={n}>
            <ObjectLink object={`farm_node:${n}`} />
          </li>
        ))}
      </ul>
    </Banner>
  );
}

export function PublicationResult({
  result,
  recorded,
  retry = 'The next publication or node pull carries it.',
}: {
  result: Published;
  /** What was saved ("Decoy saved"). */
  recorded: string;
  retry?: string;
}) {
  const { publication, publication_error: error } = result;
  return (
    <div className={styles.stack}>
      {error && publication ? (
        <Banner tone="danger" label="Published with a problem">
          <span>
            <strong>
              {recorded}. Generation {formatInt(publication.generation)} was published, but the
              server reports:
            </strong>{' '}
            {error}
          </span>
        </Banner>
      ) : error ? (
        <Banner tone="danger" label="Not published">
          <span>
            <strong>{recorded}, but not published.</strong> The nodes do not have the change:{' '}
            {error}
          </span>
          <span>{retry}</span>
        </Banner>
      ) : publication ? (
        <p className={styles.small} style={{ margin: 0 }}>
          {recorded}. Published as generation {formatInt(publication.generation)}.
        </p>
      ) : (
        <p className={styles.small} style={{ margin: 0 }}>
          {recorded}. Not part of the published state.
        </p>
      )}
      <LeftOutList leftOut={publication?.left_out ?? []} />
      <StaleCatalogues nodes={publication?.stale_catalogues ?? []} />
    </div>
  );
}
