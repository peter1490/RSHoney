import { FileDown, KeyRound } from 'lucide-react';
import { memo, useEffect, useId, useMemo, type KeyboardEvent } from 'react';
import {
  cx,
  FidelityBadge,
  ResponseSourceBadge,
  responseSourceColor,
  StageBadge,
} from '@/components';
import {
  EXPLOIT_STAGE_LABEL,
  RESPONSE_SOURCES,
  RESPONSE_SOURCE_LABEL,
  stageRank,
  type ExploitStage,
  type Fidelity,
  type ResponseSource,
} from '@/domain/vocab';
import { formatDuration, formatTimestamp } from '@/lib/format';
import { useVirtualRows } from '@/lib/hooks/useVirtualRows';
import styles from './SessionTimeline.module.css';

/** One transaction as the timeline shows it (pages map their API records to this). */
export interface TimelineItem {
  id: string;
  /** Position in the session, from 1. */
  seq: number;
  /** RFC 3339 time. */
  at: string;
  /** One-line description, e.g. `POST /remote/logincheck → 200`. */
  summary: string;
  source: ResponseSource | null;
  fidelity: Fidelity | null;
  markers: { credential: boolean; file: boolean; stage: ExploitStage | null };
}

export interface SessionTimelineProps {
  transactions: readonly TimelineItem[];
  /** Session start and end (ms since epoch). Defaults to the first and last transaction. */
  start?: number;
  end?: number;
  selectedId?: string | null;
  onSelect?: (id: string) => void;
  /** Height of the transaction list; 0 hides it. */
  listHeight?: number;
}

/** Above this many transactions, the transaction lane shows density buckets instead of ticks. */
export const MAX_TICKS = 600;
const BUCKETS = 160;
const ROW_HEIGHT = 34;

interface Placed {
  tx: TimelineItem;
  ms: number;
  x: number;
}

function pct(x: number): string {
  return `${(Math.max(0, Math.min(1, x)) * 100).toFixed(3)}%`;
}

const TransactionOption = memo(function TransactionOption({
  tx,
  offsetMs,
  selected,
  optionId,
  position,
  setSize,
  onPick,
}: {
  tx: TimelineItem;
  offsetMs: number;
  selected: boolean;
  optionId: string;
  /** 1-based position and total, announced because the list is virtualised. */
  position: number;
  setSize: number;
  onPick: (id: string) => void;
}) {
  return (
    // Options of an aria-activedescendant listbox: the listbox owns focus and keyboard handling.
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events
    <div
      id={optionId}
      role="option"
      tabIndex={-1}
      aria-selected={selected}
      aria-posinset={position}
      aria-setsize={setSize}
      className={cx(styles.option, selected && styles.selected)}
      onClick={() => onPick(tx.id)}
    >
      <span className={styles.offset}>+{formatDuration(offsetMs)}</span>
      <span className={styles.seq}>#{tx.seq}</span>
      <span className={styles.summary} title={tx.summary}>
        {tx.summary}
      </span>
      <span className={styles.badges}>
        {tx.markers.credential && (
          <KeyRound size={14} aria-label="credential" color="var(--color-warning-fg)" />
        )}
        {tx.markers.file && <FileDown size={14} aria-label="file" color="var(--color-info-fg)" />}
        {tx.markers.stage && <StageBadge stage={tx.markers.stage} />}
        {(tx.fidelity === 'degraded' || tx.fidelity === 'synthetic') && (
          <FidelityBadge fidelity={tx.fidelity} />
        )}
        {tx.source && <ResponseSourceBadge source={tx.source} />}
      </span>
    </div>
  );
});

/**
 * A session's transactions over time: one lane of transactions coloured by response source (with
 * degraded and synthetic answers outlined), and lanes for exploit stages, credentials and files.
 * Below it, a keyboard-navigable list of every transaction (virtualised). Selecting in either
 * place calls `onSelect`; the caller keeps the selection in the URL.
 */
export function SessionTimeline({
  transactions,
  start,
  end,
  selectedId = null,
  onSelect,
  listHeight = 320,
}: SessionTimelineProps) {
  const listId = useId();
  const t0 = start ?? (transactions.length ? Date.parse(transactions[0]?.at ?? '') : 0);
  const tEnd =
    end ?? (transactions.length ? Date.parse(transactions[transactions.length - 1]?.at ?? '') : 0);
  const span = Math.max(1, tEnd - t0);

  const placed: Placed[] = useMemo(
    () =>
      transactions.map((tx) => {
        const ms = Date.parse(tx.at);
        const safe = Number.isFinite(ms) ? ms : t0;
        return { tx, ms: safe, x: (safe - t0) / span };
      }),
    [transactions, t0, span],
  );

  const selectedIndex = useMemo(
    () => (selectedId ? placed.findIndex((p) => p.tx.id === selectedId) : -1),
    [placed, selectedId],
  );
  const selected = selectedIndex >= 0 ? placed[selectedIndex] : undefined;

  const buckets = useMemo(() => {
    if (placed.length <= MAX_TICKS) return null;
    const out: {
      count: number;
      first: Placed;
      bySource: Record<ResponseSource, number>;
      degraded: number;
    }[] = [];
    for (const p of placed) {
      const b = Math.min(BUCKETS - 1, Math.floor(p.x * BUCKETS));
      let bucket = out[b];
      if (!bucket) {
        bucket = {
          count: 0,
          first: p,
          bySource: { replica: 0, twin: 0, dressed_twin: 0, degraded: 0, synthetic: 0 },
          degraded: 0,
        };
        out[b] = bucket;
      }
      bucket.count++;
      if (p.tx.source) bucket.bySource[p.tx.source]++;
      if (p.tx.fidelity === 'degraded') bucket.degraded++;
    }
    return out;
  }, [placed]);
  const maxBucket = buckets ? Math.max(1, ...buckets.map((b) => b?.count ?? 0)) : 1;

  const stageMarks = useMemo(() => {
    const out: Placed[] = [];
    let best = -1;
    for (const p of placed) {
      const s = p.tx.markers.stage;
      if (s && stageRank(s) > best) {
        best = stageRank(s);
        out.push(p);
      }
    }
    return out;
  }, [placed]);
  const creds = useMemo(
    () => placed.filter((p) => p.tx.markers.credential).slice(0, MAX_TICKS),
    [placed],
  );
  const files = useMemo(
    () => placed.filter((p) => p.tx.markers.file).slice(0, MAX_TICKS),
    [placed],
  );
  const sourcesPresent = useMemo(
    () => RESPONSE_SOURCES.filter((s) => placed.some((p) => p.tx.source === s)),
    [placed],
  );

  const { ref: viewportRef, ...v } = useVirtualRows<HTMLDivElement>({
    count: placed.length,
    rowHeight: ROW_HEIGHT,
    height: listHeight,
  });
  const scrollTo = v.scrollToIndex;
  useEffect(() => {
    if (selectedIndex >= 0) scrollTo(selectedIndex);
  }, [selectedIndex, scrollTo]);

  const pick = (id: string) => onSelect?.(id);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (placed.length === 0) return;
    const page = Math.max(1, Math.floor(listHeight / ROW_HEIGHT) - 1);
    const cur = selectedIndex;
    let next: number;
    switch (e.key) {
      case 'ArrowDown':
        next = cur + 1;
        break;
      case 'ArrowUp':
        next = cur < 0 ? 0 : cur - 1;
        break;
      case 'PageDown':
        next = cur + page;
        break;
      case 'PageUp':
        next = cur - page;
        break;
      case 'Home':
        next = 0;
        break;
      case 'End':
        next = placed.length - 1;
        break;
      default:
        return;
    }
    e.preventDefault();
    const clamped = Math.max(0, Math.min(placed.length - 1, next));
    const p = placed[clamped];
    if (p) pick(p.tx.id);
  };

  const ticks = [0, 0.25, 0.5, 0.75, 1];
  const markTitle = (p: Placed) => `#${p.tx.seq} at +${formatDuration(p.ms - t0)}: ${p.tx.summary}`;

  return (
    <div className={styles.root}>
      <figure
        className={styles.chart}
        style={{ margin: 0 }}
        aria-label={`Timeline of ${placed.length} transactions over ${formatDuration(span)}, starting ${formatTimestamp(t0)}`}
      >
        <div className={styles.lane}>
          <span className={styles.laneLabel}>Transactions</span>
          <div className={styles.track}>
            {buckets
              ? buckets.map((b, i) => {
                  if (!b) return null;
                  const dominant =
                    (Object.entries(b.bySource) as [ResponseSource, number][]).sort(
                      (a, c) => c[1] - a[1],
                    )[0]?.[0] ?? 'replica';
                  return (
                    <button
                      key={i}
                      type="button"
                      tabIndex={-1}
                      className={cx(styles.bucket, b.degraded > 0 && styles.tickDegraded)}
                      style={{
                        left: pct((i + 0.5) / BUCKETS),
                        height: `${Math.max(3, (b.count / maxBucket) * 20)}px`,
                        width: `${Math.max(3, 100 / BUCKETS - 0.2)}%`,
                        background: responseSourceColor(dominant),
                      }}
                      title={`${b.count} transactions from +${formatDuration(b.first.ms - t0)}${b.degraded ? `, ${b.degraded} degraded` : ''}`}
                      aria-label={`${b.count} transactions from +${formatDuration(b.first.ms - t0)}`}
                      onClick={() => pick(b.first.tx.id)}
                    />
                  );
                })
              : placed.map((p) => {
                  const r = p.tx;
                  return (
                    <button
                      key={p.tx.id}
                      type="button"
                      tabIndex={-1}
                      className={styles.mark}
                      style={{ left: pct(p.x) }}
                      title={markTitle(p)}
                      aria-label={markTitle(p)}
                      onClick={() => pick(p.tx.id)}
                    >
                      <span
                        className={cx(
                          styles.tick,
                          r.fidelity === 'degraded' && styles.tickDegraded,
                          r.fidelity === 'synthetic' && styles.tickSynthetic,
                        )}
                        style={{ background: r.source ? responseSourceColor(r.source) : undefined }}
                      />
                    </button>
                  );
                })}
            {selected && <span className={styles.cursorLine} style={{ left: pct(selected.x) }} />}
          </div>
        </div>
        <div className={styles.lane}>
          <span className={styles.laneLabel}>Exploit stage</span>
          <div className={styles.track}>
            {stageMarks.map((p) => (
              <button
                key={p.tx.id}
                type="button"
                tabIndex={-1}
                className={styles.mark}
                style={{ left: pct(p.x) }}
                title={markTitle(p)}
                onClick={() => pick(p.tx.id)}
              >
                <span
                  className={cx(
                    styles.stage,
                    p.tx.markers.stage && stageRank(p.tx.markers.stage) < 3 && styles.stageLow,
                  )}
                >
                  {p.tx.markers.stage ? EXPLOIT_STAGE_LABEL[p.tx.markers.stage] : ''}
                </span>
              </button>
            ))}
            {selected && <span className={styles.cursorLine} style={{ left: pct(selected.x) }} />}
          </div>
        </div>
        <div className={styles.lane}>
          <span className={styles.laneLabel}>Credentials</span>
          <div className={styles.track}>
            {creds.map((p) => (
              <button
                key={p.tx.id}
                type="button"
                tabIndex={-1}
                className={styles.mark}
                style={{ left: pct(p.x) }}
                title={markTitle(p)}
                aria-label={`Credential: ${markTitle(p)}`}
                onClick={() => pick(p.tx.id)}
              >
                <span
                  className={cx(styles.mark, styles.icon, styles.iconCred)}
                  style={{ position: 'static', transform: 'none' }}
                >
                  <KeyRound size={11} aria-hidden="true" />
                </span>
              </button>
            ))}
            {selected && <span className={styles.cursorLine} style={{ left: pct(selected.x) }} />}
          </div>
        </div>
        <div className={styles.lane}>
          <span className={styles.laneLabel}>Files</span>
          <div className={styles.track}>
            {files.map((p) => (
              <button
                key={p.tx.id}
                type="button"
                tabIndex={-1}
                className={styles.mark}
                style={{ left: pct(p.x) }}
                title={markTitle(p)}
                aria-label={`File: ${markTitle(p)}`}
                onClick={() => pick(p.tx.id)}
              >
                <span
                  className={cx(styles.mark, styles.icon, styles.iconFile)}
                  style={{ position: 'static', transform: 'none' }}
                >
                  <FileDown size={11} aria-hidden="true" />
                </span>
              </button>
            ))}
            {selected && <span className={styles.cursorLine} style={{ left: pct(selected.x) }} />}
          </div>
        </div>
        <div className={styles.axis} aria-hidden="true">
          {ticks.map((f) => (
            <span key={f} className={styles.axisLabel} style={{ left: pct(f) }}>
              {f === 0 ? formatTimestamp(t0) : `+${formatDuration(f * span)}`}
            </span>
          ))}
        </div>
        <figcaption className={styles.legend}>
          {sourcesPresent.map((s) => (
            <span key={s} className={styles.legendItem}>
              <span
                className={styles.swatch}
                style={{ background: responseSourceColor(s) }}
                aria-hidden="true"
              />
              {RESPONSE_SOURCE_LABEL[s]}
            </span>
          ))}
          <span className={styles.legendItem}>
            <span className={cx(styles.swatch, styles.tickDegraded)} aria-hidden="true" />
            Degraded
          </span>
          <span className={styles.legendItem}>
            <span className={cx(styles.swatch, styles.tickSynthetic)} aria-hidden="true" />
            Synthetic
          </span>
          {buckets && (
            <span className={styles.legendItem}>
              Density view: {placed.length.toLocaleString('en-GB')} transactions
            </span>
          )}
        </figcaption>
      </figure>
      {listHeight > 0 && (
        <div
          ref={viewportRef}
          id={listId}
          role="listbox"
          aria-label="Transactions"
          aria-activedescendant={selectedIndex >= 0 ? `${listId}-o-${selectedIndex}` : undefined}
          tabIndex={0}
          className={styles.list}
          style={{
            height: Math.min(listHeight, Math.max(ROW_HEIGHT, placed.length * ROW_HEIGHT) + 2),
          }}
          onScroll={v.onScroll}
          onKeyDown={onKeyDown}
        >
          <div style={{ paddingTop: v.padTop, paddingBottom: v.padBottom }}>
            {placed.slice(v.start, v.end).map((p, i) => {
              const index = v.start + i;
              return (
                <TransactionOption
                  key={p.tx.id}
                  tx={p.tx}
                  offsetMs={p.ms - t0}
                  selected={index === selectedIndex}
                  optionId={`${listId}-o-${index}`}
                  position={index + 1}
                  setSize={placed.length}
                  onPick={pick}
                />
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
