/**
 * Bounded sequence diff (Myers, O((N+M)·D)) and the byte-level alignment used by ByteDiffViewer.
 * Time and memory are capped: beyond the cap the alignment falls back to positional pairing and
 * says so, so a pathological input cannot freeze the console.
 */

export type DiffOp =
  | { kind: 'equal'; a: number; b: number; length: number }
  | { kind: 'delete'; a: number; length: number }
  | { kind: 'insert'; b: number; length: number };

export interface DiffResult {
  ops: DiffOp[];
  /** False when the edit distance exceeded the budget and a positional fallback was used. */
  exact: boolean;
}

/**
 * Diffs two sequences given as integer arrays (hash lines or bytes into numbers first).
 * `maxCost` bounds the number of edits explored.
 */
export function diffSequences(
  a: ArrayLike<number>,
  b: ArrayLike<number>,
  maxCost = 2000,
): DiffResult {
  const n = a.length;
  const m = b.length;
  // Common prefix and suffix are cheap and common.
  let prefix = 0;
  while (prefix < n && prefix < m && a[prefix] === b[prefix]) prefix++;
  let suffix = 0;
  while (suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] === b[m - 1 - suffix])
    suffix++;

  const ops: DiffOp[] = [];
  if (prefix > 0) ops.push({ kind: 'equal', a: 0, b: 0, length: prefix });
  const an = n - prefix - suffix;
  const bm = m - prefix - suffix;
  const middle = myers(a, b, prefix, an, prefix, bm, maxCost);
  let exact = true;
  if (middle) ops.push(...middle);
  else {
    exact = false;
    ops.push(...positional(a, b, prefix, an, prefix, bm));
  }
  if (suffix > 0) ops.push({ kind: 'equal', a: n - suffix, b: m - suffix, length: suffix });
  return { ops: mergeOps(ops), exact };
}

function positional(
  a: ArrayLike<number>,
  b: ArrayLike<number>,
  aOff: number,
  an: number,
  bOff: number,
  bm: number,
): DiffOp[] {
  const ops: DiffOp[] = [];
  const common = Math.min(an, bm);
  for (let i = 0; i < common; i++) {
    if (a[aOff + i] === b[bOff + i])
      ops.push({ kind: 'equal', a: aOff + i, b: bOff + i, length: 1 });
    else {
      ops.push({ kind: 'delete', a: aOff + i, length: 1 });
      ops.push({ kind: 'insert', b: bOff + i, length: 1 });
    }
  }
  if (an > common) ops.push({ kind: 'delete', a: aOff + common, length: an - common });
  if (bm > common) ops.push({ kind: 'insert', b: bOff + common, length: bm - common });
  return ops;
}

function myers(
  a: ArrayLike<number>,
  b: ArrayLike<number>,
  aOff: number,
  n: number,
  bOff: number,
  m: number,
  maxCost: number,
): DiffOp[] | null {
  if (n === 0 && m === 0) return [];
  if (n === 0) return [{ kind: 'insert', b: bOff, length: m }];
  if (m === 0) return [{ kind: 'delete', a: aOff, length: n }];
  const max = Math.min(n + m, maxCost);
  const offset = max + 1;
  const v = new Int32Array(2 * max + 3);
  const trace: Int32Array[] = [];
  let found = -1;
  for (let d = 0; d <= max; d++) {
    // Snapshot only the diagonals reachable at this step: k in [-d-1, d+1].
    trace.push(v.slice(offset - d - 1, offset + d + 2));
    for (let k = -d; k <= d; k += 2) {
      let x: number;
      if (k === -d || (k !== d && (v[k - 1 + offset] ?? 0) < (v[k + 1 + offset] ?? 0)))
        x = v[k + 1 + offset] ?? 0;
      else x = (v[k - 1 + offset] ?? 0) + 1;
      let y = x - k;
      while (x < n && y < m && a[aOff + x] === b[bOff + y]) {
        x++;
        y++;
      }
      v[k + offset] = x;
      if (x >= n && y >= m) {
        found = d;
        break;
      }
    }
    if (found >= 0) break;
  }
  if (found < 0) return null;

  // Backtrack.
  const rev: DiffOp[] = [];
  let x = n;
  let y = m;
  for (let d = found; d > 0; d--) {
    const vd = trace[d];
    if (!vd) break;
    const base = d + 1; // index of diagonal 0 in the snapshot
    const k = x - y;
    let prevK: number;
    if (k === -d || (k !== d && (vd[k - 1 + base] ?? 0) < (vd[k + 1 + base] ?? 0))) prevK = k + 1;
    else prevK = k - 1;
    const prevX = vd[prevK + base] ?? 0;
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) {
      x--;
      y--;
      rev.push({ kind: 'equal', a: aOff + x, b: bOff + y, length: 1 });
    }
    if (x === prevX) {
      y--;
      rev.push({ kind: 'insert', b: bOff + y, length: 1 });
    } else {
      x--;
      rev.push({ kind: 'delete', a: aOff + x, length: 1 });
    }
  }
  while (x > 0 && y > 0) {
    x--;
    y--;
    rev.push({ kind: 'equal', a: aOff + x, b: bOff + y, length: 1 });
  }
  return rev.reverse();
}

function mergeOps(ops: DiffOp[]): DiffOp[] {
  const out: DiffOp[] = [];
  for (const op of ops) {
    if (op.length <= 0) continue;
    const last = out[out.length - 1];
    if (last && last.kind === op.kind) {
      if (
        last.kind === 'equal' &&
        op.kind === 'equal' &&
        last.a + last.length === op.a &&
        last.b + last.length === op.b
      ) {
        last.length += op.length;
        continue;
      }
      if (last.kind === 'delete' && op.kind === 'delete' && last.a + last.length === op.a) {
        last.length += op.length;
        continue;
      }
      if (last.kind === 'insert' && op.kind === 'insert' && last.b + last.length === op.b) {
        last.length += op.length;
        continue;
      }
    }
    out.push({ ...op });
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Byte alignment for side-by-side display.

export interface Segment {
  start: number;
  end: number;
}

export interface AlignedRow {
  kind: 'equal' | 'change' | 'insert' | 'delete';
  left: Segment | null;
  right: Segment | null;
  /** Differing byte ranges within the left / right segment (absolute offsets). */
  leftMarks: Segment[];
  rightMarks: Segment[];
}

export interface Alignment {
  rows: AlignedRow[];
  exact: boolean;
  identical: boolean;
  /** Indices of rows that are not equal. */
  changeRows: number[];
}

/** Splits bytes into display lines on LF (kept with the line), with a maximum line width. */
export function splitLines(bytes: Uint8Array, maxWidth = 128): Segment[] {
  const lines: Segment[] = [];
  let start = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x0a || i - start + 1 >= maxWidth) {
      lines.push({ start, end: i + 1 });
      start = i + 1;
    }
  }
  if (start < bytes.length) lines.push({ start, end: bytes.length });
  return lines;
}

function hashSegment(bytes: Uint8Array, seg: Segment): number {
  let h = 0x811c9dc5;
  for (let i = seg.start; i < seg.end; i++) {
    h ^= bytes[i] ?? 0;
    h = Math.imul(h, 0x01000193);
  }
  // Mix the length in so that hash collisions between different lengths are less likely.
  return (h ^ (seg.end - seg.start)) | 0;
}

function sameBytes(a: Uint8Array, sa: Segment, b: Uint8Array, sb: Segment): boolean {
  if (sa.end - sa.start !== sb.end - sb.start) return false;
  for (let i = 0; i < sa.end - sa.start; i++) if (a[sa.start + i] !== b[sb.start + i]) return false;
  return true;
}

/** Marks the bytes that differ between two lines (character-level diff, bounded). */
function intraLine(
  a: Uint8Array,
  sa: Segment,
  b: Uint8Array,
  sb: Segment,
): { left: Segment[]; right: Segment[] } {
  const aa = a.subarray(sa.start, sa.end);
  const bb = b.subarray(sb.start, sb.end);
  const { ops } = diffSequences(aa, bb, 256);
  const left: Segment[] = [];
  const right: Segment[] = [];
  for (const op of ops) {
    if (op.kind === 'delete')
      left.push({ start: sa.start + op.a, end: sa.start + op.a + op.length });
    if (op.kind === 'insert')
      right.push({ start: sb.start + op.b, end: sb.start + op.b + op.length });
  }
  return { left, right };
}

/**
 * Aligns two byte buffers line by line. The cost budget scales down with input size so that the
 * work stays roughly below 20 million steps.
 */
export function alignBytes(reference: Uint8Array, decoy: Uint8Array, lineWidth = 128): Alignment {
  const la = splitLines(reference, lineWidth);
  const lb = splitLines(decoy, lineWidth);
  const ha = Int32Array.from(la, (s) => hashSegment(reference, s));
  const hb = Int32Array.from(lb, (s) => hashSegment(decoy, s));
  const budget = Math.max(
    64,
    Math.min(2000, Math.floor(20_000_000 / Math.max(1, la.length + lb.length))),
  );
  const { ops, exact } = diffSequences(ha, hb, budget);

  const rows: AlignedRow[] = [];
  const pendingDel: Segment[] = [];
  const pendingIns: Segment[] = [];
  const flush = () => {
    const pairs = Math.max(pendingDel.length, pendingIns.length);
    for (let i = 0; i < pairs; i++) {
      const l = pendingDel[i] ?? null;
      const r = pendingIns[i] ?? null;
      if (l && r) {
        const marks = intraLine(reference, l, decoy, r);
        rows.push({
          kind: 'change',
          left: l,
          right: r,
          leftMarks: marks.left,
          rightMarks: marks.right,
        });
      } else if (l)
        rows.push({ kind: 'delete', left: l, right: null, leftMarks: [l], rightMarks: [] });
      else if (r)
        rows.push({ kind: 'insert', left: null, right: r, leftMarks: [], rightMarks: [r] });
    }
    pendingDel.length = 0;
    pendingIns.length = 0;
  };
  for (const op of ops) {
    if (op.kind === 'equal') {
      flush();
      for (let i = 0; i < op.length; i++) {
        const l = la[op.a + i];
        const r = lb[op.b + i];
        if (!l || !r) continue;
        // Guard against hash collisions: verify the bytes.
        if (sameBytes(reference, l, decoy, r))
          rows.push({ kind: 'equal', left: l, right: r, leftMarks: [], rightMarks: [] });
        else {
          const marks = intraLine(reference, l, decoy, r);
          rows.push({
            kind: 'change',
            left: l,
            right: r,
            leftMarks: marks.left,
            rightMarks: marks.right,
          });
        }
      }
    } else if (op.kind === 'delete') {
      for (let i = 0; i < op.length; i++) {
        const l = la[op.a + i];
        if (l) pendingDel.push(l);
      }
    } else {
      for (let i = 0; i < op.length; i++) {
        const r = lb[op.b + i];
        if (r) pendingIns.push(r);
      }
    }
  }
  flush();
  const changeRows: number[] = [];
  rows.forEach((r, i) => {
    if (r.kind !== 'equal') changeRows.push(i);
  });
  return {
    rows,
    exact,
    identical: changeRows.length === 0 && reference.length === decoy.length,
    changeRows,
  };
}

/** Number of positions that differ when comparing byte by byte (plus the length difference). */
export function positionalDifferenceCount(
  a: Uint8Array,
  b: Uint8Array,
): { differing: number; firstDifference: number | null } {
  const common = Math.min(a.length, b.length);
  let differing = Math.abs(a.length - b.length);
  let first: number | null = null;
  for (let i = 0; i < common; i++) {
    if (a[i] !== b[i]) {
      differing++;
      if (first === null) first = i;
    }
  }
  if (first === null && a.length !== b.length) first = common;
  return { differing, firstDifference: first };
}
