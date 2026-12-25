import { ArrowDownRight, ArrowRight, ArrowUpRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { formatDelta, formatInt, relativeChange } from '@/lib/format';
import { cx } from './Button';
import { Skeleton } from './Skeleton';
import styles from './StatTile.module.css';

export interface StatTileProps {
  label: string;
  /** `null` while it is being read; `undefined` when there is none to show. */
  value: number | null | undefined;
  /** Value of the previous period, for the change indicator. */
  previous?: number;
  icon?: ReactNode;
  /** Link to the filtered view behind the number (docs/05 §8: everything has a URL). */
  to?: string;
  hint?: string;
  /** Highlights the tile when the value is non-zero (internal hits, token trips). */
  attentionWhenNonZero?: boolean;
  loading?: boolean;
  format?: (n: number) => string;
}

/** A single number with its change against the previous period. Fixed height: no layout shift. */
export function StatTile({
  label,
  value,
  previous,
  icon,
  to,
  hint,
  attentionWhenNonZero,
  loading,
  format = formatInt,
}: StatTileProps) {
  const reading = loading || value === null;
  const change =
    typeof value === 'number' && previous !== undefined
      ? relativeChange(value, previous)
      : undefined;
  const attention = !!attentionWhenNonZero && !!value;
  const content = (
    <>
      <span className={styles.label}>
        {icon}
        {label}
      </span>
      <span className={styles.value}>
        {reading ? <Skeleton width={72} height={26} /> : value === undefined ? '—' : format(value)}
      </span>
      <span className={styles.foot}>
        {reading ? (
          <Skeleton width={110} height={12} />
        ) : (
          <>
            {change !== undefined && (
              <span
                className={styles.delta}
                title={
                  previous !== undefined ? `Previous period: ${formatInt(previous)}` : undefined
                }
              >
                {change === null ? (
                  <ArrowRight size={12} aria-hidden="true" />
                ) : change > 0 ? (
                  <ArrowUpRight size={12} aria-hidden="true" />
                ) : change < 0 ? (
                  <ArrowDownRight size={12} aria-hidden="true" />
                ) : (
                  <ArrowRight size={12} aria-hidden="true" />
                )}
                {change === null && value === 0 ? '—' : formatDelta(change)}
              </span>
            )}
            <span className={styles.hint} title={hint}>
              {hint ?? (change !== undefined ? 'vs previous' : '')}
            </span>
          </>
        )}
      </span>
    </>
  );
  const className = cx(styles.tile, attention && styles.attention);
  if (to) {
    return (
      <Link to={to} className={className} aria-busy={loading || undefined}>
        {content}
      </Link>
    );
  }
  return (
    <div className={className} aria-busy={loading || undefined}>
      {content}
    </div>
  );
}
