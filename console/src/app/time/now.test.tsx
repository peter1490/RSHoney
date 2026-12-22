import { act, renderHook } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NOW_TICK_MS, useNowTicking } from './now';
import { ClockContext, type TimeContextValue } from './TimeProvider';

describe('The current time', () => {
  afterEach(() => vi.useRealTimers());

  it('is followed, not read once', () => {
    vi.useFakeTimers();
    let t = 1_000;
    const clock = () => t;
    const { result } = renderHook(() => useNowTicking(), {
      wrapper: ({ children }) => (
        <ClockContext.Provider value={clock}>{children}</ClockContext.Provider>
      ),
    });
    expect(result.current).toBe(1_000);
    t = 5_000_000;
    act(() => vi.advanceTimersByTime(NOW_TICK_MS));
    expect(result.current).toBe(5_000_000);
  });

  it('is not handed out by the time range', () => {
    // @ts-expect-error The range's own "now" stays as on the day the page was opened: were it
    // handed out again, an age judged by it would compile.
    const frozen: keyof TimeContextValue = 'now';
    expect(frozen).toBe('now');
  });
});
