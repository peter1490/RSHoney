import { ChevronDown, ChevronUp } from 'lucide-react';
import { memo, useMemo, useState, type KeyboardEvent } from 'react';
import { Button, ButtonGroup, cx, IconButton } from '@/components';
import { byteToHex, formatBytes, formatOffset } from '@/lib/bytes';
import { alignBytes, type AlignedRow, type Segment } from '@/lib/diff';
import { formatInt } from '@/lib/format';
import { useVirtualRows } from '@/lib/hooks/useVirtualRows';
import { displayGlyph } from '../RawBytesViewer/glyphs';
import styles from './ByteDiffViewer.module.css';

export interface ByteDiffViewerProps {
  /** Bytes the reference system sent (lab capture). */
  reference: Uint8Array;
  /** Bytes the decoy sent. */
  decoy: Uint8Array;
  referenceLabel?: string;
  decoyLabel?: string;
  height?: number;
  /** Bytes per aligned line. */
  lineWidth?: number;
}

const ROW_HEIGHT = 20;
const HEX_PER_ROW = 8;

function inMarks(marks: readonly Segment[], o: number): boolean {
  for (const m of marks) if (o >= m.start && o < m.end) return true;
  return false;
}

const TextSide = memo(function TextSide({
  bytes,
  seg,
  marks,
  markClass,
  sideClass,
  changed,
}: {
  bytes: Uint8Array;
  seg: Segment | null;
  marks: Segment[];
  markClass: string | undefined;
  sideClass: string | undefined;
  changed: boolean;
}) {
  if (!seg) return <span className={cx(styles.side, styles.absent)} aria-hidden="true" />;
  const chars = [];
  for (let o = seg.start; o < seg.end; o++) {
    const g = displayGlyph(bytes[o] ?? 0);
    chars.push(
      <span
        key={o}
        className={cx(styles.char, g.dim && styles.dim, inMarks(marks, o) && markClass)}
      >
        {g.ch}
      </span>,
    );
  }
  return (
    <span className={cx(styles.side, sideClass, changed && styles.changed)}>
      <span className={styles.offset}>{formatOffset(seg.start, 6)}</span>
      <span>{chars}</span>
    </span>
  );
});

const GUTTER: Record<AlignedRow['kind'], string> = {
  equal: ' ',
  change: '~',
  insert: '+',
  delete: '−',
};
const KIND_LABEL: Record<AlignedRow['kind'], string> = {
  equal: 'equal',
  change: 'changed',
  insert: 'only in decoy',
  delete: 'only in reference',
};

function HexSide({ bytes, other, start }: { bytes: Uint8Array; other: Uint8Array; start: number }) {
  const hex = [];
  const ascii = [];
  for (let i = 0; i < HEX_PER_ROW; i++) {
    const o = start + i;
    if (o >= bytes.length) {
      hex.push(<span key={`h${o}`} className={styles.hexByte} />);
      ascii.push(<span key={`a${o}`} className={styles.char} />);
      continue;
    }
    const v = bytes[o] ?? 0;
    const differs = o >= other.length || other[o] !== v;
    const g = displayGlyph(v);
    hex.push(
      <span key={`h${o}`} className={cx(styles.hexByte, differs && styles.insMark)}>
        {byteToHex(v)}
      </span>,
    );
    ascii.push(
      <span
        key={`a${o}`}
        className={cx(styles.char, g.dim && styles.dim, differs && styles.insMark)}
      >
        {g.ch}
      </span>,
    );
  }
  return (
    <span className={styles.side}>
      <span>{hex}</span>
      <span className={styles.asciiCol}>{ascii}</span>
    </span>
  );
}

/**
 * Reference bytes next to decoy bytes. "Aligned" mode runs a bounded byte-level diff (Myers within
 * a cost budget, falling back to positional comparison) and shows equal, changed, inserted and
 * deleted lines with the differing bytes marked; "Positional" mode compares offset by offset in
 * hex. Used for degraded responses, where the fidelity lab knows what the real system answered.
 */
export function ByteDiffViewer({
  reference,
  decoy,
  referenceLabel = 'Reference',
  decoyLabel = 'Decoy',
  height = 420,
  lineWidth = 64,
}: ByteDiffViewerProps) {
  const [mode, setMode] = useState<'aligned' | 'positional'>('aligned');
  const [current, setCurrent] = useState<number | null>(null);
  const switchMode = (next: 'aligned' | 'positional') => {
    setMode(next);
    setCurrent(null);
  };
  const alignment = useMemo(
    () => alignBytes(reference, decoy, lineWidth),
    [reference, decoy, lineWidth],
  );
  const hexRows = Math.ceil(Math.max(reference.length, decoy.length) / HEX_PER_ROW);
  const hexChangeRows = useMemo(() => {
    if (mode !== 'positional') return [];
    const out: number[] = [];
    for (let r = 0; r < hexRows; r++) {
      for (let i = r * HEX_PER_ROW; i < (r + 1) * HEX_PER_ROW; i++) {
        if (i < Math.max(reference.length, decoy.length) && reference[i] !== decoy[i]) {
          out.push(r);
          break;
        }
      }
    }
    return out;
  }, [mode, hexRows, reference, decoy]);

  const count = mode === 'aligned' ? alignment.rows.length : hexRows;
  const changes = mode === 'aligned' ? alignment.changeRows : hexChangeRows;
  const { ref: viewportRef, ...v } = useVirtualRows<HTMLDivElement>({
    count,
    rowHeight: ROW_HEIGHT,
    height,
  });

  const jump = (dir: 1 | -1) => {
    if (changes.length === 0) return;
    let row: number | undefined;
    if (current === null) row = dir === 1 ? changes[0] : changes[changes.length - 1];
    else if (dir === 1) row = changes.find((c) => c > current) ?? changes[changes.length - 1];
    else {
      for (let i = changes.length - 1; i >= 0; i--) {
        const c = changes[i];
        if (c !== undefined && c < current) {
          row = c;
          break;
        }
      }
      row ??= changes[0];
    }
    if (row === undefined) return;
    setCurrent(row);
    v.scrollToIndex(row, 'center');
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'n' || (e.key === 'ArrowDown' && e.altKey)) {
      e.preventDefault();
      jump(1);
    } else if (e.key === 'p' || (e.key === 'ArrowUp' && e.altKey)) {
      e.preventDefault();
      jump(-1);
    }
  };

  const currentIndex = current === null ? -1 : changes.indexOf(current);
  const summary = alignment.identical
    ? 'Identical bytes.'
    : mode === 'aligned'
      ? `${formatInt(alignment.changeRows.length)} differing ${alignment.changeRows.length === 1 ? 'line' : 'lines'}${alignment.exact ? '' : ' · approximate alignment (inputs too different for an exact diff)'}`
      : `${formatInt(hexChangeRows.length)} differing ${hexChangeRows.length === 1 ? 'row' : 'rows'} of ${HEX_PER_ROW} bytes`;

  return (
    <div className={styles.root}>
      <div className={styles.toolbar}>
        <ButtonGroup label="Diff mode">
          <Button size="sm" pressed={mode === 'aligned'} onClick={() => switchMode('aligned')}>
            Aligned
          </Button>
          <Button
            size="sm"
            pressed={mode === 'positional'}
            onClick={() => switchMode('positional')}
          >
            Positional hex
          </Button>
        </ButtonGroup>
        <span className={styles.summary} aria-live="polite">
          {summary} {referenceLabel} {formatBytes(reference.length)}, {decoyLabel}{' '}
          {formatBytes(decoy.length)}.
        </span>
        <span className={styles.spacer} />
        <span className={styles.summary}>
          {changes.length > 0 && currentIndex >= 0
            ? `${currentIndex + 1} / ${changes.length}`
            : null}
        </span>
        <IconButton
          size="sm"
          label="Previous difference (p)"
          icon={<ChevronUp size={14} />}
          onClick={() => jump(-1)}
          disabled={changes.length === 0}
        />
        <IconButton
          size="sm"
          label="Next difference (n)"
          icon={<ChevronDown size={14} />}
          onClick={() => jump(1)}
          disabled={changes.length === 0}
        />
      </div>
      <div
        className={cx(styles.heads, mode === 'positional' && styles.headsHex)}
        aria-hidden="true"
      >
        {mode === 'positional' && <span>Offset</span>}
        <span>{referenceLabel}</span>
        {mode === 'aligned' && <span />}
        <span>{decoyLabel}</span>
      </div>
      {/* Focusable scroll region with its own keys (n / p jump between differences). */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
      <div
        ref={viewportRef}
        className={styles.viewport}
        style={{ height }}
        role="region"
        aria-label={`${referenceLabel} compared with ${decoyLabel}. Press n or p to move between differences.`}
        tabIndex={0}
        onScroll={v.onScroll}
        onKeyDown={onKeyDown}
      >
        <div style={{ paddingTop: v.padTop, paddingBottom: v.padBottom }}>
          {Array.from({ length: v.end - v.start }, (_, i) => {
            const r = v.start + i;
            if (mode === 'aligned') {
              const row = alignment.rows[r];
              if (!row) return null;
              const changed = row.kind !== 'equal';
              return (
                <div
                  key={`a${r}`}
                  className={cx(styles.row, r === current && styles.current)}
                  data-kind={row.kind}
                  title={KIND_LABEL[row.kind]}
                >
                  <TextSide
                    bytes={reference}
                    seg={row.left}
                    marks={row.leftMarks}
                    markClass={styles.delMark}
                    sideClass={styles.left}
                    changed={changed}
                  />
                  <span className={styles.gutter}>{GUTTER[row.kind]}</span>
                  <TextSide
                    bytes={decoy}
                    seg={row.right}
                    marks={row.rightMarks}
                    markClass={styles.insMark}
                    sideClass={styles.right}
                    changed={changed}
                  />
                </div>
              );
            }
            const start = r * HEX_PER_ROW;
            return (
              <div
                key={`p${r}`}
                className={cx(styles.row, styles.rowHex, r === current && styles.current)}
              >
                <span className={styles.offset}>{formatOffset(start, 6)}</span>
                <HexSide bytes={reference} other={decoy} start={start} />
                <HexSide bytes={decoy} other={reference} start={start} />
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
