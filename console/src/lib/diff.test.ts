import { describe, expect, it } from 'vitest';
import { latin1, utf8 } from './bytes';
import { alignBytes, diffSequences, positionalDifferenceCount, splitLines } from './diff';
import { createRng } from './random';
import { expectWithin } from '@/test/timing';

function apply(a: number[], b: number[]): number[] {
  const { ops } = diffSequences(a, b);
  const out: number[] = [];
  for (const op of ops) {
    if (op.kind === 'equal') out.push(...a.slice(op.a, op.a + op.length));
    if (op.kind === 'insert') out.push(...b.slice(op.b, op.b + op.length));
  }
  return out;
}

describe('diffSequences', () => {
  it('produces a script that rebuilds the target', () => {
    const rng = createRng(3);
    for (let i = 0; i < 200; i++) {
      const a = Array.from({ length: rng.int(0, 40) }, () => rng.int(0, 4));
      const b = Array.from({ length: rng.int(0, 40) }, () => rng.int(0, 4));
      expect(apply(a, b)).toEqual(b);
    }
  });

  it('finds a minimal edit for a simple case', () => {
    const { ops, exact } = diffSequences([1, 2, 3, 4], [1, 3, 4, 5]);
    expect(exact).toBe(true);
    const edits = ops.filter((o) => o.kind !== 'equal').reduce((n, o) => n + o.length, 0);
    expect(edits).toBe(2);
  });

  it('falls back to positional pairing beyond the budget', () => {
    const a = Array.from({ length: 500 }, (_, i) => i);
    const b = Array.from({ length: 500 }, (_, i) => i + 1000);
    const r = diffSequences(a, b, 10);
    expect(r.exact).toBe(false);
    expect(apply(a, b)).toEqual(b);
  });
});

describe('alignBytes', () => {
  it('aligns lines and marks the differing bytes', () => {
    const ref = utf8('HTTP/1.1 200 OK\r\nServer: A\r\nX: 1\r\n\r\nbody\n');
    const dec = utf8('HTTP/1.1 200 OK\r\nServer: B\r\nX: 1\r\nExtra: y\r\n\r\nbody\n');
    const al = alignBytes(ref, dec);
    expect(al.identical).toBe(false);
    const changed = al.rows.filter((r) => r.kind !== 'equal');
    expect(changed.map((r) => r.kind)).toEqual(['change', 'insert']);
    const change = changed[0]!;
    expect(change.leftMarks.map((m) => latin1(ref, m.start, m.end))).toEqual(['A']);
    expect(change.rightMarks.map((m) => latin1(dec, m.start, m.end))).toEqual(['B']);
  });

  it('reports identical buffers', () => {
    const a = utf8('same\nbytes\n');
    expect(alignBytes(a, a.slice()).identical).toBe(true);
  });

  it('splits long lines to a maximum width', () => {
    expect(splitLines(new Uint8Array(300), 128).map((s) => s.end - s.start)).toEqual([
      128, 128, 44,
    ]);
  });

  it('stays fast on large, very different inputs', () => {
    const rng = createRng(5);
    const a = rng.bytes(1024 * 1024);
    const b = rng.bytes(1024 * 1024);
    const t0 = performance.now();
    const al = alignBytes(a, b);
    expectWithin(performance.now() - t0, 5000);
    // Past its budget of edits: paired by position instead of searching on.
    expect(al.exact).toBe(false);
    expect(al.rows.length).toBeGreaterThan(0);
  });

  it('counts positional differences', () => {
    expect(positionalDifferenceCount(utf8('abcd'), utf8('abXd'))).toEqual({
      differing: 1,
      firstDifference: 2,
    });
    expect(positionalDifferenceCount(utf8('ab'), utf8('abc'))).toEqual({
      differing: 1,
      firstDifference: 2,
    });
  });
});
