import { useMemo, type ReactNode } from 'react';
import { Area, AreaChart, CartesianGrid, Line, LineChart, Tooltip, XAxis, YAxis } from 'recharts';
import {
  formatAxisTime,
  formatCompact,
  formatDuration,
  formatInt,
  formatTimestamp,
} from '@/lib/format';
import { useElementWidth } from '@/lib/hooks/useElementWidth';
import styles from './charts.module.css';

export interface ChartSeries {
  key: string;
  label: string;
}

export interface TimeSeriesChartProps {
  /** Accessible title of the figure. */
  title: string;
  series: readonly ChartSeries[];
  points: readonly { t: number; values: Record<string, number> }[];
  bucketMs: number;
  variant?: 'stacked-area' | 'line';
  height?: number;
  /** Series beyond this many (by total) fold into "Other": colours are never cycled. */
  maxSeries?: number;
  valueLabel?: string;
}

const SLOTS = 8;
export const OTHER_KEY = '__other';

function color(slot: number): string {
  return `var(--chart-${slot + 1})`;
}

interface Row {
  t: number;
  [key: string]: number;
}

interface PlottedSeries extends ChartSeries {
  color: string;
}

function TooltipCard({
  active,
  label,
  rows,
  series,
  bucketMs,
}: {
  active?: boolean;
  label?: unknown;
  rows: readonly Row[];
  series: readonly PlottedSeries[];
  bucketMs: number;
}) {
  if (!active || typeof label !== 'number') return null;
  const row = rows.find((r) => r.t === label);
  if (!row) return null;
  const total = series.reduce((acc, s) => acc + (row[s.key] ?? 0), 0);
  return (
    <div className={styles.tooltip}>
      <div className={styles.tooltipTitle}>
        {formatTimestamp(label)} · {formatDuration(bucketMs)}
      </div>
      {[...series].reverse().map((s) => (
        <div key={s.key} className={styles.tooltipRow}>
          <span className={styles.swatch} style={{ background: s.color }} />
          <span>{s.label}</span>
          <span className={styles.tooltipValue}>{formatInt(row[s.key] ?? 0)}</span>
        </div>
      ))}
      {series.length > 1 && (
        <div className={styles.tooltipTotal}>
          <span>Total</span>
          <span>{formatInt(total)}</span>
        </div>
      )}
    </div>
  );
}

/**
 * Change over time for up to eight named series, in the fixed categorical order of the design
 * tokens (colours follow the series, never its rank). Extra series fold into "Other". Ships a
 * legend, a hover crosshair with per-series values, and a data table for screen readers and for
 * colour-independent reading.
 */
export function TimeSeriesChart({
  title,
  series,
  points,
  bucketMs,
  variant = 'stacked-area',
  height = 240,
  maxSeries = 7,
  valueLabel = 'Sessions',
}: TimeSeriesChartProps) {
  const { ref, width } = useElementWidth<HTMLDivElement>(640);
  const cap = Math.min(maxSeries, SLOTS - 1);

  const { shown, rows, hasOther } = useMemo(() => {
    const totals = new Map<string, number>();
    for (const p of points)
      for (const s of series) totals.set(s.key, (totals.get(s.key) ?? 0) + (p.values[s.key] ?? 0));
    // Keep the caller's order (stable colours); fold the smallest series beyond the cap.
    const ranked = [...series].sort((a, b) => (totals.get(b.key) ?? 0) - (totals.get(a.key) ?? 0));
    const keep = new Set(
      (series.length > cap + 1 ? ranked.slice(0, cap) : ranked).map((s) => s.key),
    );
    const kept = series.filter((s) => keep.has(s.key));
    const other = series.length > kept.length;
    const out: Row[] = points.map((p) => {
      const row: Row = { t: p.t };
      let rest = 0;
      for (const s of series) {
        const v = p.values[s.key] ?? 0;
        if (keep.has(s.key)) row[s.key] = v;
        else rest += v;
      }
      if (other) row[OTHER_KEY] = rest;
      return row;
    });
    return { shown: kept, rows: out, hasOther: other };
  }, [points, series, cap]);

  const all = useMemo(() => {
    const list: PlottedSeries[] = shown.map((s, i) => ({ ...s, color: color(i) }));
    if (hasOther) list.push({ key: OTHER_KEY, label: 'Other', color: 'var(--chart-other)' });
    return list;
  }, [shown, hasOther]);

  const span = rows.length > 1 ? (rows[rows.length - 1]?.t ?? 0) - (rows[0]?.t ?? 0) : bucketMs;
  const axisTick = { fill: 'var(--chart-axis)', fontSize: 11 };

  const common = {
    width: Math.max(200, width),
    height,
    data: rows,
    margin: { top: 8, right: 8, bottom: 0, left: 0 },
    accessibilityLayer: false,
  };
  const axes: ReactNode[] = [
    <CartesianGrid key="g" stroke="var(--chart-grid)" vertical={false} />,
    <XAxis
      key="x"
      dataKey="t"
      type="number"
      scale="time"
      domain={['dataMin', 'dataMax']}
      tickFormatter={(v: number) => formatAxisTime(v, span)}
      tick={axisTick}
      tickLine={false}
      axisLine={{ stroke: 'var(--chart-grid)' }}
      minTickGap={48}
    />,
    <YAxis
      key="y"
      tickFormatter={(v: number) => formatCompact(v)}
      tick={axisTick}
      tickLine={false}
      axisLine={false}
      width={44}
      allowDecimals={false}
    />,
    <Tooltip
      key="tt"
      content={(p) => (
        <TooltipCard
          active={p.active}
          label={p.label}
          rows={rows}
          series={all}
          bucketMs={bucketMs}
        />
      )}
      cursor={{ stroke: 'var(--chart-axis)', strokeWidth: 1 }}
      isAnimationActive={false}
    />,
  ];

  return (
    <figure className={styles.figure} aria-label={title}>
      {all.length > 1 && (
        <ul className={styles.legend} aria-label="Legend">
          {all.map((s) => (
            <li key={s.key} className={styles.legendItem}>
              <span className={styles.swatch} style={{ background: s.color }} aria-hidden="true" />
              {s.label}
            </li>
          ))}
        </ul>
      )}
      <div ref={ref} className={styles.plot} style={{ height }} aria-hidden="true">
        {variant === 'line' ? (
          <LineChart {...common}>
            {axes}
            {all.map((s) => (
              <Line
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.label}
                stroke={s.color}
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
                activeDot={{ r: 4, stroke: 'var(--color-surface)', strokeWidth: 2 }}
              />
            ))}
          </LineChart>
        ) : (
          <AreaChart {...common}>
            {axes}
            {all.map((s) => (
              <Area
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.label}
                stackId="1"
                stroke="var(--color-surface)"
                strokeWidth={1}
                fill={s.color}
                fillOpacity={0.92}
                isAnimationActive={false}
                activeDot={false}
              />
            ))}
          </AreaChart>
        )}
      </div>
      <details className={styles.details}>
        <summary>Data table</summary>
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className="visually-hidden">
              {title}: {valueLabel.toLowerCase()} per bucket
            </caption>
            <thead>
              <tr>
                <th scope="col">Bucket start (UTC)</th>
                {all.map((s) => (
                  <th key={s.key} scope="col">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.t}>
                  <th scope="row">{formatTimestamp(r.t)}</th>
                  {all.map((s) => (
                    <td key={s.key}>{formatInt(r[s.key] ?? 0)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}
