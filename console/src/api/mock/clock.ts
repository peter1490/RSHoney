/**
 * The clock that drives mock streams. Development uses real timers; tests use a manual clock and
 * advance it, so what a stream emits and when is deterministic.
 */

export interface MockStreamClock {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

export const REAL_STREAM_CLOCK: MockStreamClock = {
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

export interface ManualClock extends MockStreamClock {
  /** Virtual milliseconds elapsed. */
  readonly now: number;
  /** Runs every timer due within `ms`, in order (timers they set run too if due). */
  advance(ms: number): void;
  /** Timers waiting. */
  pending(): number;
}

/** A clock that only moves when told to. */
export function createManualClock(): ManualClock {
  let now = 0;
  let seq = 0;
  const timers = new Map<number, { at: number; fn: () => void }>();
  const clock: ManualClock = {
    get now() {
      return now;
    },
    setTimeout(fn, ms) {
      seq += 1;
      timers.set(seq, { at: now + Math.max(0, ms), fn });
      return seq;
    },
    clearTimeout(handle) {
      timers.delete(handle as number);
    },
    advance(ms) {
      const until = now + Math.max(0, ms);
      for (let guard = 0; guard < 1_000_000; guard += 1) {
        let next: [number, { at: number; fn: () => void }] | null = null;
        for (const entry of timers)
          if (entry[1].at <= until && (!next || entry[1].at < next[1].at)) next = entry;
        if (!next) break;
        timers.delete(next[0]);
        now = next[1].at;
        next[1].fn();
      }
      now = until;
    },
    pending: () => timers.size,
  };
  return clock;
}
