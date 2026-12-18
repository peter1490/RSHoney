/**
 * Time ranges. The global time range lives in the URL (`range=24h`, or `from` and `to` in ISO 8601),
 * so any view can be pasted into a ticket.
 */

export const RANGE_PRESETS = ['15m', '1h', '6h', '24h', '7d', '30d', '90d'] as const;
export type RangePreset = (typeof RANGE_PRESETS)[number];

export const DEFAULT_RANGE: RangePreset = '24h';

export const RANGE_LABEL: Record<RangePreset, string> = {
  '15m': 'Last 15 minutes',
  '1h': 'Last hour',
  '6h': 'Last 6 hours',
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
  '90d': 'Last 90 days',
};

const PRESET_MS: Record<RangePreset, number> = {
  '15m': 15 * 60_000,
  '1h': 3_600_000,
  '6h': 6 * 3_600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
  '90d': 90 * 86_400_000,
};

/** A resolved, absolute time range. */
export interface TimeRange {
  /** Epoch milliseconds, inclusive. */
  from: number;
  /** Epoch milliseconds, exclusive. */
  to: number;
  preset: RangePreset | null;
  label: string;
}

/** The serialisable form kept in the URL. */
export type TimeRangeSpec = { preset: RangePreset } | { from: string; to: string };

export function isRangePreset(value: string | null | undefined): value is RangePreset {
  return (
    value !== null && value !== undefined && (RANGE_PRESETS as readonly string[]).includes(value)
  );
}

/** Reads the range from URL parameters, falling back to the default preset. */
export function specFromParams(params: URLSearchParams): TimeRangeSpec {
  const from = params.get('from');
  const to = params.get('to');
  if (
    from &&
    to &&
    Number.isFinite(Date.parse(from)) &&
    Number.isFinite(Date.parse(to)) &&
    Date.parse(from) < Date.parse(to)
  ) {
    return { from, to };
  }
  const range = params.get('range');
  return { preset: isRangePreset(range) ? range : DEFAULT_RANGE };
}

/** Writes the range into URL parameters (mutates and returns `params`). */
export function specToParams(spec: TimeRangeSpec, params: URLSearchParams): URLSearchParams {
  params.delete('range');
  params.delete('from');
  params.delete('to');
  if ('preset' in spec) {
    if (spec.preset !== DEFAULT_RANGE) params.set('range', spec.preset);
  } else {
    params.set('from', spec.from);
    params.set('to', spec.to);
  }
  return params;
}

export function resolveRange(spec: TimeRangeSpec, now: number): TimeRange {
  if ('preset' in spec) {
    return {
      from: now - PRESET_MS[spec.preset],
      to: now,
      preset: spec.preset,
      label: RANGE_LABEL[spec.preset],
    };
  }
  const from = Date.parse(spec.from);
  const to = Date.parse(spec.to);
  return {
    from,
    to,
    preset: null,
    label: `${spec.from.slice(0, 16).replace('T', ' ')} → ${spec.to.slice(0, 16).replace('T', ' ')}`,
  };
}

/** A bucket size that gives 24–200 buckets for the range. */
export function bucketSizeFor(spanMs: number): number {
  const candidates = [
    60_000,
    5 * 60_000,
    15 * 60_000,
    3_600_000,
    3 * 3_600_000,
    6 * 3_600_000,
    86_400_000,
  ];
  for (const c of candidates) if (spanMs / c <= 200) return c;
  return 86_400_000;
}

/** Global URL parameters that links between modules carry along. */
export const GLOBAL_PARAMS = ['range', 'from', 'to'] as const;

export function pickGlobalParams(search: string): string {
  const src = new URLSearchParams(search);
  const out = new URLSearchParams();
  for (const k of GLOBAL_PARAMS) {
    const v = src.get(k);
    if (v !== null) out.set(k, v);
  }
  const s = out.toString();
  return s ? `?${s}` : '';
}
