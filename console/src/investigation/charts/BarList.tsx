import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { formatInt } from '@/lib/format';
import styles from './charts.module.css';

export interface BarListItem {
  key: string;
  label: ReactNode;
  /** Plain-text label for the accessible description (defaults to the key). */
  text?: string;
  value: number;
  to?: string;
  /** Shown after the value, e.g. a change against the previous period. */
  secondary?: ReactNode;
  /** Shown after the label, e.g. a stage badge. */
  adornment?: ReactNode;
}

export interface BarListProps {
  label: string;
  items: readonly BarListItem[];
  format?: (n: number) => string;
  /** Scale bars to this value instead of the largest item. */
  max?: number;
}

/**
 * Ranked magnitudes as an HTML list: label (optionally a link), value and a thin bar. One series,
 * one hue; the value is always printed, so the bar is never the only carrier of the number.
 */
export function BarList({ label, items, format = formatInt, max }: BarListProps) {
  const top = max ?? Math.max(1, ...items.map((i) => i.value));
  return (
    <ol className={styles.barList} aria-label={label}>
      {items.map((item) => {
        const pct = Math.max(0, Math.min(100, (item.value / top) * 100));
        return (
          <li key={item.key} className={styles.barItem}>
            <span className={styles.barLabel}>
              <span className={styles.barLabelText}>
                {item.to ? <Link to={item.to}>{item.label}</Link> : item.label}
              </span>
              {item.adornment}
            </span>
            <span className={styles.barValue}>
              <span>{format(item.value)}</span>
              {item.secondary && <span className={styles.barSecondary}>{item.secondary}</span>}
            </span>
            <span className={styles.barTrack} aria-hidden="true">
              <span className={styles.barFill} style={{ display: 'block', width: `${pct}%` }} />
            </span>
          </li>
        );
      })}
    </ol>
  );
}
