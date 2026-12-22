/**
 * The current time, for anything that judges or stamps. The time range keeps its own "now" to
 * itself: it is fixed until Refresh, so that query keys stay stable, and an age, a lease or an
 * expiry judged by it would still read as on the day the page was opened.
 */

import { useContext, useEffect, useState } from 'react';
import { ClockContext } from './TimeProvider';

/** `read()`, again every `ms`: for ages that grow while nothing else changes. */
export function useEvery(ms: number, read: () => number): number {
  const [value, setValue] = useState(read);
  useEffect(() => {
    const timer = setInterval(() => setValue(read()), ms);
    return () => clearInterval(timer);
  }, [ms, read]);
  return value;
}

/** How often a shown age or expiry is judged again. */
export const NOW_TICK_MS = 30_000;

/** The app's clock, followed: for what is shown as an age, a lease, an expiry or "now". */
export function useNowTicking(): number {
  return useEvery(NOW_TICK_MS, useContext(ClockContext));
}

/** The app's clock, to be read when something happens: the dates a request is stamped with. */
export function useClock(): () => number {
  return useContext(ClockContext);
}
