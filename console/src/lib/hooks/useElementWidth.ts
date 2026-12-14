import { useLayoutEffect, useRef, useState } from 'react';

/** Width of an element, tracked with ResizeObserver; `fallback` until measured. */
export function useElementWidth<E extends HTMLElement = HTMLDivElement>(fallback: number) {
  const ref = useRef<E | null>(null);
  const [width, setWidth] = useState(fallback);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const w = el.getBoundingClientRect().width;
      setWidth(w > 0 ? Math.floor(w) : fallback);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [fallback]);
  return { ref, width };
}
