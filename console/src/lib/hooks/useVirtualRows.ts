import { useCallback, useLayoutEffect, useRef, useState, type UIEvent } from 'react';

/**
 * Fixed-height row virtualisation. Renders only the rows in view (plus overscan), so tables of
 * 100k rows and hex views of megabyte bodies stay responsive. Above ~8 million pixels the scroll
 * space is scaled, because browsers cap element heights.
 */

export const MAX_SCROLL_HEIGHT = 8_000_000;

export interface VirtualRowsOptions {
  count: number;
  rowHeight: number;
  /** Viewport height used until the element is measured (and in test environments). */
  height: number;
  overscan?: number;
}

export interface VirtualRows<E extends HTMLElement> {
  ref: React.RefObject<E | null>;
  onScroll: (event: UIEvent<E>) => void;
  /** First rendered row (inclusive). */
  start: number;
  /** Last rendered row (exclusive). */
  end: number;
  /** Space above the first rendered row. */
  padTop: number;
  /** Space below the last rendered row. */
  padBottom: number;
  totalHeight: number;
  viewportHeight: number;
  /** Scrolls so that row `index` is visible. */
  scrollToIndex: (index: number, align?: 'auto' | 'center' | 'start') => void;
}

export function useVirtualRows<E extends HTMLElement = HTMLDivElement>(
  options: VirtualRowsOptions,
): VirtualRows<E> {
  const { count, rowHeight, height, overscan = 8 } = options;
  const ref = useRef<E | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(height);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setViewport(el.clientHeight > 0 ? el.clientHeight : height);
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [height]);

  const onScroll = useCallback(
    (event: UIEvent<E>) => setScrollTop(event.currentTarget.scrollTop),
    [],
  );

  const realTotal = Math.max(0, count) * rowHeight;
  const scaled = realTotal > MAX_SCROLL_HEIGHT;
  const totalHeight = scaled ? MAX_SCROLL_HEIGHT : realTotal;
  const maxScroll = Math.max(0, totalHeight - viewport);
  const realMaxScroll = Math.max(0, realTotal - viewport);
  const clampedTop = Math.min(Math.max(0, scrollTop), maxScroll);
  const realScroll =
    scaled && maxScroll > 0 ? (clampedTop / maxScroll) * realMaxScroll : clampedTop;

  const firstVisible = Math.floor(realScroll / rowHeight);
  const start = Math.max(0, Math.min(count, firstVisible - overscan));
  const end = Math.max(
    start,
    Math.min(count, firstVisible + Math.ceil(viewport / rowHeight) + overscan + 1),
  );
  const padTop = scaled
    ? Math.max(0, clampedTop + start * rowHeight - realScroll)
    : start * rowHeight;
  const padBottom = Math.max(0, totalHeight - padTop - (end - start) * rowHeight);

  const scrollToIndex = useCallback(
    (index: number, align: 'auto' | 'center' | 'start' = 'auto') => {
      const el = ref.current;
      if (!el) return;
      const vh = el.clientHeight > 0 ? el.clientHeight : height;
      const rTotal = Math.max(0, count) * rowHeight;
      const isScaled = rTotal > MAX_SCROLL_HEIGHT;
      const vTotal = isScaled ? MAX_SCROLL_HEIGHT : rTotal;
      const rowTop = Math.max(0, Math.min(count - 1, index)) * rowHeight;
      const current = el.scrollTop;
      const vMax = Math.max(0, vTotal - vh);
      const rMax = Math.max(0, rTotal - vh);
      const currentReal = isScaled && vMax > 0 ? (current / vMax) * rMax : current;
      let targetReal: number | null = null;
      if (align === 'center') targetReal = rowTop - vh / 2 + rowHeight / 2;
      else if (align === 'start') targetReal = rowTop;
      else if (rowTop < currentReal) targetReal = rowTop;
      else if (rowTop + rowHeight > currentReal + vh) targetReal = rowTop + rowHeight - vh;
      if (targetReal === null) return;
      targetReal = Math.max(0, Math.min(rMax, targetReal));
      const next = isScaled && rMax > 0 ? (targetReal / rMax) * vMax : targetReal;
      el.scrollTop = next;
      setScrollTop(next);
    },
    [count, rowHeight, height],
  );

  return {
    ref,
    onScroll,
    start,
    end,
    padTop,
    padBottom,
    totalHeight,
    viewportHeight: viewport,
    scrollToIndex,
  };
}
