/**
 * Small deterministic pseudo-random generator (sfc32) for the mock data layer and tests.
 * Not for security purposes.
 */

export interface Rng {
  /** Float in [0, 1). */
  next(): number;
  /** Integer in [min, max] inclusive. */
  int(min: number, max: number): number;
  /** True with probability p. */
  chance(p: number): boolean;
  /** Uniform pick; the array must not be empty. */
  pick<T>(items: readonly T[]): T;
  /** Weighted pick from [item, weight] pairs; weights must be positive. */
  weighted<T>(items: readonly (readonly [T, number])[]): T;
  /** k distinct items (or all, when k >= length). */
  sample<T>(items: readonly T[], k: number): T[];
  /** Child generator whose sequence depends only on this one's seed and the label. */
  fork(label: string | number): Rng;
  /** Lower-case base32 identifier of the given length. */
  id(length: number): string;
  bytes(length: number): Uint8Array;
}

/** 32-bit FNV-1a hash of a string. */
export function hashString(input: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

const ID_ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz';

export function createRng(seed: number | string): Rng {
  const s = typeof seed === 'number' ? seed >>> 0 : hashString(seed);
  let a = 0x9e3779b9;
  let b = 0x243f6a88;
  let c = 0xb7e15162;
  let d = s ^ 0xdeadbeef;
  const raw = (): number => {
    a >>>= 0;
    b >>>= 0;
    c >>>= 0;
    d >>>= 0;
    let t = (a + b) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    d = (d + 1) | 0;
    t = (t + d) | 0;
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
  for (let i = 0; i < 15; i++) raw();

  const rng: Rng = {
    next: raw,
    int(min, max) {
      return min + Math.floor(raw() * (max - min + 1));
    },
    chance(p) {
      return raw() < p;
    },
    pick(items) {
      const item = items[Math.floor(raw() * items.length)];
      if (item === undefined) throw new Error('pick from empty array');
      return item;
    },
    weighted(items) {
      let total = 0;
      for (const [, w] of items) total += w;
      let r = raw() * total;
      for (const [item, w] of items) {
        r -= w;
        if (r < 0) return item;
      }
      const last = items[items.length - 1];
      if (!last) throw new Error('weighted pick from empty array');
      return last[0];
    },
    sample(items, k) {
      const copy = items.slice();
      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(raw() * (i + 1));
        const tmp = copy[i] as (typeof copy)[number];
        copy[i] = copy[j] as (typeof copy)[number];
        copy[j] = tmp;
      }
      return copy.slice(0, Math.max(0, k));
    },
    fork(label) {
      return createRng(
        (s ^ hashString(String(label))) + 0x6d2b79f5 * (typeof label === 'number' ? label + 1 : 1),
      );
    },
    id(length) {
      let out = '';
      for (let i = 0; i < length; i++) out += ID_ALPHABET[Math.floor(raw() * 32)];
      return out;
    },
    bytes(length) {
      const out = new Uint8Array(length);
      for (let i = 0; i < length; i++) out[i] = Math.floor(raw() * 256);
      return out;
    },
  };
  return rng;
}
