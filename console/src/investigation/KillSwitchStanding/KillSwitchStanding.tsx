/**
 * A kill switch's standing on the nodes, to be read at a glance: a verdict in words with an icon
 * (colour never carries it alone) and what the server could not do. A reading that can no longer
 * vouch for the present says so instead of staying green. Shared by the fleet pages and the
 * approval page, which executes releases.
 */

import { AlertTriangle, CheckCircle2, CircleSlash, HelpCircle, OctagonAlert } from 'lucide-react';
import { useContext, useEffect, useState } from 'react';
import type { KillSwitch } from '@/api/schemas';
import { ClockContext } from '@/app/time';
import { Banner } from '@/components';
import { problems, staleAfter, standing, type Standing } from '@/domain/killStanding';
import { formatTimestamp } from '@/lib/format';
import styles from './KillSwitchStanding.module.css';

/** `read()`, again every `ms`: for ages that grow while nothing else changes. */
function useEvery(ms: number, read: () => number): number {
  const [value, setValue] = useState(read);
  useEffect(() => {
    const timer = setInterval(() => setValue(read()), ms);
    return () => clearInterval(timer);
  }, [ms, read]);
  return value;
}

/** The app's clock, followed: a session switch is over 24 hours after it was engaged. */
export function useNowTicking(): number {
  return useEvery(30_000, useContext(ClockContext));
}

/**
 * How far a reading can vouch for the present: `null` while it is current (and before there is
 * one), when it was taken once it no longer can, or `rereading` when it dates from before the
 * page was opened and the first read since is under way.
 */
export type Age = number | 'rereading' | null;

/**
 * A reading stops vouching for the present when its last refresh failed, or nothing newer arrived
 * for a few intervals (a request that never answers says nothing).
 */
export function useOutOfDate(
  reading: {
    dataUpdatedAt: number;
    isError: boolean;
    isFetching?: boolean;
    isFetchedAfterMount?: boolean;
  },
  intervalMs: number,
): Age {
  // The cache dates a reading with `Date.now`, whatever the app's clock says.
  const now = useEvery(5_000, Date.now);
  const { dataUpdatedAt: at, isError, isFetching, isFetchedAfterMount } = reading;
  if (!at || (!isError && now - at <= staleAfter(intervalMs))) return null;
  return isFetching && isFetchedAfterMount === false ? 'rereading' : at;
}

/** What an out-of-date reading still allows to be said. A switch that is over stays over. */
function asShown(s: Standing, asOf: Age | undefined): Standing {
  if (!asOf || s.verdict === 'over') return s;
  if (asOf === 'rereading')
    return {
      ...s,
      verdict: 'unknown',
      tone: 'neutral',
      headline: 'Reading again…',
      detail: `When last read, it said “${s.headline}”.`,
    };
  return {
    ...s,
    verdict: 'unknown',
    tone: s.tone === 'danger' ? 'danger' : 'warning',
    headline: 'What the nodes apply now is not known',
    detail: `Last read at ${formatTimestamp(asOf)}: it may be out of date. It then said “${s.headline}”. ${s.detail}`,
  };
}

function Icon({ standing: s }: { standing: Standing }) {
  const I =
    s.verdict === 'confirmed'
      ? CheckCircle2
      : s.verdict === 'over'
        ? CircleSlash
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
  /** How old the reading is, once it is not current (`useOutOfDate`). */
  asOf?: Age;
}) {
  const s = asShown(standing(k, useNowTicking()), asOf);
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
        <strong className={styles.headline}>{s.headline}</strong>
        <span className={styles.detail}>{s.detail}</span>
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

/** Says that what is on screen is not current: a refresh failed, or none answered. */
export function StaleWarning({ at, reason }: { at: number; reason?: string | null }) {
  return (
    <Banner tone="danger" label="Not up to date">
      <span>
        <strong>{reason ? 'The last refresh failed' : 'No newer reading has arrived'}</strong>
        {reason ? ` (${reason})` : ''}. What follows was read at {formatTimestamp(at)} and may no
        longer be true.
      </span>
    </Banner>
  );
}
