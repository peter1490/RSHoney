import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import {
  resolveRange,
  specFromParams,
  specToParams,
  type TimeRange,
  type TimeRangeSpec,
} from '@/lib/time';

export interface TimeContextValue {
  spec: TimeRangeSpec;
  range: TimeRange;
  /** "Now" used to resolve relative ranges; fixed until `refresh`, so query keys stay stable. */
  now: number;
  setSpec: (spec: TimeRangeSpec) => void;
  refresh: () => void;
}

const TimeContext = createContext<TimeContextValue | null>(null);

/** Source of the current time. Tests and demos provide a fixed clock so that data and "now" agree. */
export const ClockContext = createContext<() => number>(() => Date.now());

const minute = (ms: number) => Math.floor(ms / 60_000) * 60_000;

/**
 * The global time range. It lives in the URL (`range`, or `from` and `to`), so any view can be
 * shared; relative ranges are anchored to a "now" rounded to the minute and moved by Refresh.
 */
export function TimeProvider({
  children,
  initialNow,
}: {
  children: ReactNode;
  initialNow?: number;
}) {
  const clock = useContext(ClockContext);
  const [params, setParams] = useSearchParams();
  const [now, setNow] = useState(() => minute(initialNow ?? clock()));
  const key = `${params.get('range') ?? ''}|${params.get('from') ?? ''}|${params.get('to') ?? ''}`;
  // eslint-disable-next-line react-hooks/exhaustive-deps -- `key` captures the three parameters read
  const spec = useMemo(() => specFromParams(params), [key]);
  const range = useMemo(() => resolveRange(spec, now), [spec, now]);

  const setSpec = useCallback(
    (next: TimeRangeSpec) => {
      setParams((prev) => specToParams(next, new URLSearchParams(prev)), { replace: false });
      setNow(minute(clock()));
    },
    [setParams, clock],
  );
  const refresh = useCallback(() => setNow(minute(clock())), [clock]);

  const value = useMemo(
    () => ({ spec, range, now, setSpec, refresh }),
    [spec, range, now, setSpec, refresh],
  );
  return <TimeContext.Provider value={value}>{children}</TimeContext.Provider>;
}

export function useTimeRange(): TimeContextValue {
  const ctx = useContext(TimeContext);
  if (!ctx) throw new Error('useTimeRange must be used inside <TimeProvider>');
  return ctx;
}
