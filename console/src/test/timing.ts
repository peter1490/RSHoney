import { expect } from 'vitest';

/**
 * Holds a measured time against its limit, only with `RSH_CONSOLE_TIMING=1`: how long a call
 * takes says as much about the machine as about the code, and no timing check decides a build.
 * Without it, a call that never ends still runs into the test timeout.
 */
export function expectWithin(elapsedMs: number, limitMs: number): void {
  if (process.env.RSH_CONSOLE_TIMING === '1') expect(elapsedMs).toBeLessThan(limitMs);
}
