/** One visible character per byte, so that text views keep a 1:1 mapping with offsets. */
export function displayGlyph(value: number): { ch: string; dim: boolean } {
  if (value >= 0x20 && value <= 0x7e) return { ch: String.fromCharCode(value), dim: false };
  switch (value) {
    case 0x0a:
      return { ch: '↵', dim: true };
    case 0x0d:
      return { ch: '␍', dim: true };
    case 0x09:
      return { ch: '⇥', dim: true };
    case 0x00:
      return { ch: '∅', dim: true };
    default:
      return { ch: '·', dim: true };
  }
}

export interface ByteRange {
  /** Inclusive start offset. */
  start: number;
  /** Exclusive end offset. */
  end: number;
  label?: string;
  tone?: 'accent' | 'info' | 'warning' | 'danger';
}

/** Line starts for a text view: split after LF, and wrap lines longer than `width`. */
export function textLineStarts(bytes: Uint8Array, width: number): Uint32Array {
  const starts: number[] = [0];
  let lineStart = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x0a || i - lineStart + 1 >= width) {
      if (i + 1 < bytes.length) starts.push(i + 1);
      lineStart = i + 1;
    }
  }
  return Uint32Array.from(starts);
}

/** Index of the line containing `offset` (binary search). */
export function lineOf(starts: Uint32Array, offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >>> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}
