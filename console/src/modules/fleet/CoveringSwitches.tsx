/**
 * The engaged switches covering a decoy or a sensor, with what the nodes report of each. A record
 * that is covered says nothing about the nodes, and a list that could not be read says nothing at
 * all: both are said.
 */

import { Link, useLocation } from 'react-router';
import type { KillSwitch } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { covers, type Lookups } from '@/domain/killStanding';
import { useOutOfDate, Verdict, type Age } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { engagedInterval, isCut, useEngagedKillSwitches } from './data';
import { styles } from './ui';
import { SCOPE_LABEL } from './vocab';

export interface Covering {
  /** Engaged switches that cover the object, as far as they were read. */
  covering: readonly KillSwitch[];
  /** Why it cannot be said that no other switch covers it. */
  unknown: string | null;
  /** How old the reading of the switches is, once it is not current. */
  asOf: Age;
}

/** `loading`: what tells whether a switch covers the object is still being read. */
export function useCovering(
  kind: 'decoy' | 'sensor',
  id: string,
  lookups: Lookups,
  loading = false,
): Covering {
  const now = useNowTicking();
  const q = useEngagedKillSwitches();
  const asOf = useOutOfDate(q, engagedInterval(q.data?.items ?? [], now));
  const answers = (q.data?.items ?? [])
    .filter((k) => k.state === 'engaged')
    .map((k) => ({ k, covers: covers(k, kind, id, lookups) }));
  const why = () => {
    if (!q.data)
      return q.isError ? `the engaged switches could not be read (${q.error.message})` : null;
    if (asOf === 'rereading') return 'the engaged switches are being read again';
    if (asOf) return `the engaged switches were last read at ${formatTimestamp(asOf)}`;
    if (isCut(q.data)) return 'not every engaged switch was read';
    if (!loading && answers.some((a) => a.covers === 'unsure'))
      return 'what the console read does not tell whether one of them covers it';
    return null;
  };
  return {
    covering: answers.filter((a) => a.covers === true).map((a) => a.k),
    unknown: why(),
    asOf,
  };
}

export function CoveringSwitches({
  state: { covering, unknown, asOf },
  marked = false,
  effect,
}: {
  state: Covering;
  /** The object's own record says that a switch stopped it. */
  marked?: boolean;
  /** What being covered means for the object. */
  effect: string;
}) {
  const location = useLocation();
  const covered = covering.length > 0 || marked;
  if (!covered && !unknown) return null;
  return (
    <section aria-label="Kill switches covering this" className={styles.danger}>
      {covered && (
        <p style={{ margin: 0 }}>
          <strong>Covered by an engaged switch.</strong> {effect}
        </p>
      )}
      {unknown && (
        <p style={{ margin: 0 }}>
          <strong>
            {covered
              ? 'Other switches may cover it too'
              : 'Whether an engaged switch covers this is not known'}
          </strong>
          : {unknown}.
        </p>
      )}
      <ul className={styles.standingList}>
        {covering.map((k) => (
          <li key={k.id}>
            <Link to={withGlobalParams(paths.killSwitch(k.id), location.search)}>
              {SCOPE_LABEL[k.scope]}
            </Link>{' '}
            engaged by {k.engaged_by} at {formatTimestamp(k.engaged_at)}: <span>{k.reason}</span>
            <Verdict k={k} label={`Node standing of ${SCOPE_LABEL[k.scope]}`} asOf={asOf} />
          </li>
        ))}
      </ul>
    </section>
  );
}
