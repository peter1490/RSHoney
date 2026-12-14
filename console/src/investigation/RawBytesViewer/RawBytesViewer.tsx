import { Copy, Download } from 'lucide-react';
import {
  memo,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
} from 'react';
import { ButtonGroup, Button, cx, MenuButton, TextInput, type MenuEntry } from '@/components';
import {
  byteToHex,
  formatBytes,
  formatOffset,
  parseOffset,
  toBase64,
  toEscaped,
  toHex,
  toPrintableText,
} from '@/lib/bytes';
import { copyText, downloadFile } from '@/lib/export';
import { useVirtualRows } from '@/lib/hooks/useVirtualRows';
import { displayGlyph, lineOf, textLineStarts, type ByteRange } from './glyphs';
import styles from './RawBytesViewer.module.css';

export type { ByteRange } from './glyphs';

export interface ByteSelection {
  /** Inclusive. */
  start: number;
  /** Exclusive. */
  end: number;
}

export interface RawBytesViewerProps {
  bytes: Uint8Array;
  /** Accessible name, e.g. "Request bytes". */
  label: string;
  highlights?: readonly ByteRange[];
  /** Controlled selection (optional). */
  selection?: ByteSelection | null;
  onSelectionChange?: (selection: ByteSelection | null) => void;
  defaultMode?: 'hex' | 'text';
  height?: number;
  /** File name for "Download". */
  fileName?: string;
}

const BYTES_PER_ROW = 16;
const TEXT_WIDTH = 128;
const ROW_HEIGHT = 20;

const TONE: Record<NonNullable<ByteRange['tone']>, string | undefined> = {
  accent: styles.markAccent,
  info: styles.markInfo,
  warning: styles.markWarning,
  danger: styles.markDanger,
};

function markClass(highlights: readonly ByteRange[], offset: number): string | undefined {
  for (let i = highlights.length - 1; i >= 0; i--) {
    const h = highlights[i];
    if (h && offset >= h.start && offset < h.end) return TONE[h.tone ?? 'accent'];
  }
  return undefined;
}

interface RowProps {
  bytes: Uint8Array;
  start: number;
  end: number;
  mode: 'hex' | 'text';
  selStart: number;
  selEnd: number;
  cursor: number;
  highlights: readonly ByteRange[];
}

const ByteRow = memo(function ByteRow({
  bytes,
  start,
  end,
  mode,
  selStart,
  selEnd,
  cursor,
  highlights,
}: RowProps) {
  const cells = [];
  const chars = [];
  for (let o = start; o < end; o++) {
    const v = bytes[o] ?? 0;
    const g = displayGlyph(v);
    const cls = cx(
      o >= selStart && o < selEnd && styles.sel,
      o === cursor && styles.cursor,
      markClass(highlights, o),
    );
    if (mode === 'hex') {
      cells.push(
        <span
          key={o}
          data-o={o}
          data-col="h"
          className={cx(styles.hexByte, o - start === 8 && styles.gap, cls)}
        >
          {byteToHex(v)}
        </span>,
      );
    }
    chars.push(
      <span key={o} data-o={o} data-col="t" className={cx(styles.char, g.dim && styles.dim, cls)}>
        {g.ch}
      </span>,
    );
  }
  return (
    <div className={styles.row}>
      <span className={styles.offset}>{formatOffset(start)}</span>
      {mode === 'hex' ? (
        <>
          <span className={styles.hex}>{cells}</span>
          <span className={styles.ascii}>{chars}</span>
        </>
      ) : (
        <span>{chars}</span>
      )}
    </div>
  );
});

/**
 * Raw bytes, hex and text side by side (or a text-only view), virtualised so that megabyte bodies
 * stay responsive. Byte ranges can be highlighted; a range can be selected with the mouse
 * (drag, Shift+click) or the keyboard (Shift+arrows), then copied as hex, base64, escaped string
 * or text. Every decoded view in the console links here: raw bytes are one step away.
 */
export function RawBytesViewer({
  bytes,
  label,
  highlights = [],
  selection,
  onSelectionChange,
  defaultMode = 'hex',
  height = 360,
  fileName,
}: RawBytesViewerProps) {
  const [mode, setMode] = useState<'hex' | 'text'>(defaultMode);
  const [anchor, setAnchor] = useState<number | null>(null);
  const [focus, setFocus] = useState(0);
  const [gotoValue, setGotoValue] = useState('');
  const [gotoError, setGotoError] = useState(false);
  const dragging = useRef(false);
  const lastColumn = useRef<'h' | 't'>('h');

  const controlled = selection !== undefined;
  const len = bytes.length;
  const sel: ByteSelection | null = controlled
    ? selection
    : anchor === null
      ? null
      : { start: Math.min(anchor, focus), end: Math.max(anchor, focus) + 1 };
  const cursor = controlled ? (selection ? selection.start : -1) : anchor === null ? -1 : focus;

  const lineStarts = useMemo(
    () => (mode === 'text' ? textLineStarts(bytes, TEXT_WIDTH) : null),
    [bytes, mode],
  );
  const rowCount = mode === 'hex' ? Math.ceil(len / BYTES_PER_ROW) : (lineStarts?.length ?? 0);
  const { ref: viewportRef, ...v } = useVirtualRows<HTMLDivElement>({
    count: rowCount,
    rowHeight: ROW_HEIGHT,
    height,
  });
  const sortedHighlights = useMemo(
    () => [...highlights].sort((a, b) => a.start - b.start),
    [highlights],
  );

  const rowBounds = (row: number): [number, number] => {
    if (mode === 'hex') return [row * BYTES_PER_ROW, Math.min(len, (row + 1) * BYTES_PER_ROW)];
    const s = lineStarts?.[row] ?? 0;
    const e = lineStarts?.[row + 1] ?? len;
    return [s, e];
  };
  const rowOf = (offset: number) =>
    mode === 'hex'
      ? Math.floor(offset / BYTES_PER_ROW)
      : lineStarts
        ? lineOf(lineStarts, offset)
        : 0;

  const setSel = (a: number | null, f: number) => {
    const fc = Math.max(0, Math.min(len - 1, f));
    if (controlled) {
      onSelectionChange?.(a === null ? null : { start: Math.min(a, fc), end: Math.max(a, fc) + 1 });
    } else {
      setAnchor(a === null ? null : Math.max(0, Math.min(len - 1, a)));
      onSelectionChange?.(a === null ? null : { start: Math.min(a, fc), end: Math.max(a, fc) + 1 });
    }
    setFocus(fc);
  };

  // Scroll a controlled selection into view when it changes from outside.
  const selStartKey = selection?.start;
  useEffect(() => {
    if (controlled && selStartKey !== undefined && selStartKey >= 0)
      v.scrollToIndex(rowOf(selStartKey), 'center');
    // rowOf depends on mode/lineStarts, both stable for a given selection change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [controlled, selStartKey]);

  useEffect(() => {
    const up = () => {
      dragging.current = false;
    };
    window.addEventListener('mouseup', up);
    return () => window.removeEventListener('mouseup', up);
  }, []);

  const offsetFromEvent = (e: MouseEvent): { o: number; col: 'h' | 't' } | null => {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-o]');
    if (!el) return null;
    const o = Number(el.dataset.o);
    return Number.isFinite(o) ? { o, col: el.dataset.col === 't' ? 't' : 'h' } : null;
  };

  const currentAnchor = controlled
    ? selection
      ? focus === selection.start
        ? selection.end - 1
        : selection.start
      : null
    : anchor;

  const onMouseDown = (e: MouseEvent<HTMLDivElement>) => {
    const hit = offsetFromEvent(e);
    if (!hit) return;
    e.preventDefault();
    e.currentTarget.focus();
    lastColumn.current = hit.col;
    dragging.current = true;
    if (e.shiftKey && currentAnchor !== null) setSel(currentAnchor, hit.o);
    else setSel(hit.o, hit.o);
  };

  const onMouseOver = (e: MouseEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    const hit = offsetFromEvent(e);
    if (hit && currentAnchor !== null) setSel(currentAnchor, hit.o);
  };

  const selectedBytes = () => (sel ? bytes.subarray(sel.start, sel.end) : bytes);

  const copyAs = async (fmt: 'hex' | 'base64' | 'escaped' | 'text') => {
    const b = selectedBytes();
    const text =
      fmt === 'hex'
        ? toHex(b)
        : fmt === 'base64'
          ? toBase64(b)
          : fmt === 'escaped'
            ? toEscaped(b)
            : toPrintableText(b);
    await copyText(text);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (len === 0) return;
    const page = Math.max(1, Math.floor(v.viewportHeight / ROW_HEIGHT) - 1);
    const base = cursor < 0 ? 0 : focus;
    const [rs, re] = rowBounds(rowOf(base));
    const rowLen = mode === 'hex' ? BYTES_PER_ROW : Math.max(1, re - rs);
    let next: number | null = null;
    const mod = e.ctrlKey || e.metaKey;
    switch (e.key) {
      case 'ArrowRight':
        next = base + 1;
        break;
      case 'ArrowLeft':
        next = base - 1;
        break;
      case 'ArrowDown': {
        if (mode === 'hex') next = base + BYTES_PER_ROW;
        else {
          const [ns] = rowBounds(rowOf(base) + 1);
          next =
            rowOf(base) + 1 < rowCount
              ? ns + Math.min(base - rs, Math.max(0, rowBounds(rowOf(base) + 1)[1] - ns - 1))
              : base;
        }
        break;
      }
      case 'ArrowUp': {
        if (mode === 'hex') next = base - BYTES_PER_ROW;
        else {
          const r = rowOf(base) - 1;
          if (r >= 0) {
            const [ps, pe] = rowBounds(r);
            next = ps + Math.min(base - rs, Math.max(0, pe - ps - 1));
          } else next = base;
        }
        break;
      }
      case 'PageDown':
        next = base + page * rowLen;
        break;
      case 'PageUp':
        next = base - page * rowLen;
        break;
      case 'Home':
        next = mod ? 0 : rs;
        break;
      case 'End':
        next = mod ? len - 1 : re - 1;
        break;
      case 'Escape':
        if (sel) {
          e.preventDefault();
          setSel(null, base);
        }
        return;
      case 'a':
        if (!mod) return;
        e.preventDefault();
        setSel(0, len - 1);
        return;
      case 'c':
        if (!mod) return;
        e.preventDefault();
        void copyAs(lastColumn.current === 't' ? 'text' : 'hex');
        return;
      default:
        return;
    }
    e.preventDefault();
    const target = Math.max(0, Math.min(len - 1, next));
    if (e.shiftKey) setSel(currentAnchor ?? base, target);
    else setSel(target, target);
    v.scrollToIndex(rowOf(target));
  };

  const goTo = () => {
    const o = parseOffset(gotoValue);
    if (o === null || o >= len) {
      setGotoError(true);
      return;
    }
    setGotoError(false);
    setSel(o, o);
    v.scrollToIndex(rowOf(o), 'center');
  };

  const copyItems: MenuEntry[] = [
    {
      type: 'heading',
      id: 'h',
      label: sel
        ? `Copy ${formatBytes(sel.end - sel.start)} selected as`
        : `Copy all ${formatBytes(len)} as`,
    },
    { id: 'hex', label: 'Hex', onSelect: () => void copyAs('hex') },
    { id: 'base64', label: 'Base64', onSelect: () => void copyAs('base64') },
    {
      id: 'escaped',
      label: 'Escaped string',
      description: 'GET /\\r\\n\\x00…',
      onSelect: () => void copyAs('escaped'),
    },
    {
      id: 'text',
      label: 'Text',
      description: 'Non-printable bytes as "."',
      onSelect: () => void copyAs('text'),
    },
  ];

  const cursorByte = cursor >= 0 && cursor < len ? (bytes[cursor] ?? 0) : null;
  const statusText =
    cursorByte === null
      ? `${formatBytes(len)} · no selection`
      : `offset ${formatOffset(cursor)} (${cursor}) · byte 0x${byteToHex(cursorByte)}${sel ? ` · selection ${formatOffset(sel.start)}–${formatOffset(sel.end - 1)} (${sel.end - sel.start} B)` : ''}`;

  return (
    <div className={styles.root}>
      <div className={styles.toolbar}>
        <ButtonGroup label="Byte view mode">
          <Button size="sm" pressed={mode === 'hex'} onClick={() => setMode('hex')}>
            Hex + text
          </Button>
          <Button size="sm" pressed={mode === 'text'} onClick={() => setMode('text')}>
            Text
          </Button>
        </ButtonGroup>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            goTo();
          }}
        >
          <TextInput
            size="sm"
            mono
            className={styles.goto}
            placeholder="Go to offset"
            aria-label="Go to offset (hex with 0x, or decimal)"
            aria-invalid={gotoError || undefined}
            value={gotoValue}
            onChange={(e) => {
              setGotoValue(e.target.value);
              setGotoError(false);
            }}
          />
        </form>
        <span className={styles.spacer} />
        <MenuButton
          label="Copy"
          icon={<Copy size={13} aria-hidden="true" />}
          size="sm"
          items={copyItems}
          align="end"
        />
        {fileName && (
          <Button
            size="sm"
            icon={<Download size={13} aria-hidden="true" />}
            onClick={() => downloadFile(fileName, bytes, 'application/octet-stream')}
          >
            Download
          </Button>
        )}
      </div>
      {/* A focusable, keyboard-operable byte grid: arrows move, Shift extends, Ctrl/⌘+C copies. */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
      <div
        ref={viewportRef}
        className={styles.viewport}
        style={{ height }}
        role="region"
        aria-label={`${label}, ${formatBytes(len)}. Arrow keys move, Shift extends the selection, Ctrl or Command plus C copies.`}
        aria-roledescription="byte viewer"
        tabIndex={0}
        onScroll={v.onScroll}
        onKeyDown={onKeyDown}
        onMouseDown={onMouseDown}
        onMouseOver={onMouseOver}
        onFocus={() => undefined}
      >
        {len === 0 ? (
          <div className={styles.empty}>No bytes.</div>
        ) : (
          <div style={{ paddingTop: v.padTop, paddingBottom: v.padBottom }}>
            {Array.from({ length: v.end - v.start }, (_, i) => {
              const row = v.start + i;
              const [s, e] = rowBounds(row);
              const rowHighlights = sortedHighlights.filter((h) => h.start < e && h.end > s);
              const rowSel = sel && sel.start < e && sel.end > s;
              return (
                <ByteRow
                  key={`${mode}-${row}`}
                  bytes={bytes}
                  start={s}
                  end={e}
                  mode={mode}
                  selStart={rowSel ? sel.start : -1}
                  selEnd={rowSel ? sel.end : -1}
                  cursor={cursor >= s && cursor < e ? cursor : -1}
                  highlights={rowHighlights}
                />
              );
            })}
          </div>
        )}
      </div>
      <div className={styles.status} aria-live="polite">
        {statusText}
      </div>
    </div>
  );
}
