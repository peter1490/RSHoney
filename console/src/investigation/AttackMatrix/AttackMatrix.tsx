import { useMemo, useState } from 'react';
import { Link } from 'react-router';
/** Sessions per ATT&CK technique, grouped by tactic. */
export interface AttackMatrixData {
  tactics: {
    id: string;
    name: string;
    techniques: { id: string; name: string; count: number }[];
  }[];
}
import { Checkbox, cx } from '@/components';
import { formatCompact, formatInt } from '@/lib/format';
import styles from './AttackMatrix.module.css';

export interface AttackMatrixProps {
  data: AttackMatrixData;
  label?: string;
  /** Link for a technique cell, e.g. a sessions search. Omit for plain cells. */
  techniqueHref?: (techniqueId: string) => string;
  /** Hide techniques never observed (default true; a toggle lets the reader show them). */
  defaultHideEmpty?: boolean;
}

const LEVEL_CLASS = [styles.l0, styles.l1, styles.l2, styles.l3, styles.l4, styles.l5];

/** Upper bounds of the five non-zero heat levels, on a logarithmic scale up to `max`. */
export function heatThresholds(max: number): number[] {
  if (max <= 0) return [0, 0, 0, 0, 0];
  const out: number[] = [];
  for (let i = 1; i <= 5; i++) out.push(Math.max(i, Math.ceil(Math.pow(max, i / 5))));
  out[4] = Math.max(out[4] ?? 0, max);
  return out;
}

export function heatLevel(count: number, thresholds: readonly number[]): number {
  if (count <= 0) return 0;
  for (let i = 0; i < thresholds.length; i++) if (count <= (thresholds[i] ?? 0)) return i + 1;
  return 5;
}

/**
 * ATT&CK matrix: tactics as columns, observed techniques as cells shaded by count on a single-hue
 * logarithmic scale. Counts are always printed in the cell, so colour is never the only carrier.
 */
export function AttackMatrix({
  data,
  label = 'ATT&CK techniques observed',
  techniqueHref,
  defaultHideEmpty = true,
}: AttackMatrixProps) {
  const [hideEmpty, setHideEmpty] = useState(defaultHideEmpty);
  const max = useMemo(
    () => Math.max(0, ...data.tactics.flatMap((t) => t.techniques.map((x) => x.count))),
    [data],
  );
  const thresholds = useMemo(() => heatThresholds(max), [max]);
  const tactics = data.tactics
    .map((t) => ({
      ...t,
      total: t.techniques.reduce((a, x) => a + x.count, 0),
      shown: hideEmpty ? t.techniques.filter((x) => x.count > 0) : t.techniques,
    }))
    .filter((t) => !hideEmpty || t.shown.length > 0);

  return (
    <div className={styles.root}>
      {tactics.length === 0 ? (
        <p style={{ color: 'var(--color-text-subtle)', fontSize: 'var(--text-sm)' }}>
          No techniques observed in this period.
        </p>
      ) : (
        <div className={styles.scroller}>
          <ul className={styles.grid} aria-label={label}>
            {tactics.map((t) => (
              <li key={t.id}>
                <section
                  className={styles.tactic}
                  aria-label={`${t.name}: ${formatInt(t.total)} observations`}
                >
                  <div className={styles.tacticHead}>
                    <span>{t.name}</span>
                    <span className={styles.tacticCount}>{formatInt(t.total)}</span>
                  </div>
                  {[...t.shown]
                    .sort((a, b) => b.count - a.count)
                    .map((x) => {
                      const level = heatLevel(x.count, thresholds);
                      const content = (
                        <>
                          <span className={styles.cellName}>
                            {x.name}
                            <span className={styles.cellId}>{x.id}</span>
                          </span>
                          <span className={styles.cellCount}>{formatCompact(x.count)}</span>
                        </>
                      );
                      const title = `${x.id} ${x.name}: ${formatInt(x.count)} sessions`;
                      return techniqueHref && x.count > 0 ? (
                        <Link
                          key={x.id}
                          to={techniqueHref(x.id)}
                          className={cx(styles.cell, LEVEL_CLASS[level])}
                          title={title}
                          aria-label={title}
                        >
                          {content}
                        </Link>
                      ) : (
                        <div
                          key={x.id}
                          className={cx(styles.cell, LEVEL_CLASS[level])}
                          title={title}
                        >
                          {content}
                        </div>
                      );
                    })}
                </section>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className={styles.legend}>
        <span>Sessions</span>
        <span className={styles.legendScale} aria-label="Heat scale">
          <span className={cx(styles.legendStep, styles.l0)}>0</span>
          {thresholds.map((th, i) => {
            const lo = i === 0 ? 1 : (thresholds[i - 1] ?? 0) + 1;
            if (th < lo) return null;
            return (
              <span key={i} className={cx(styles.legendStep, LEVEL_CLASS[i + 1])}>
                {lo === th ? formatCompact(th) : `≤${formatCompact(th)}`}
              </span>
            );
          })}
        </span>
        <span className={styles.toggle}>
          <Checkbox
            label="Hide techniques not observed"
            checked={hideEmpty}
            onChange={(e) => setHideEmpty(e.target.checked)}
          />
        </span>
      </div>
    </div>
  );
}
