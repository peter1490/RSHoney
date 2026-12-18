/**
 * Form pieces of the routing page for what the contract added to routes and maintenance windows:
 * a route's rate limit and digest (`rate_limit`, `digest`), and a window's calendar recurrence
 * (`calendar`). Each edits a draft of strings (what the inputs hold) that turns into the
 * contract's object, or `null` when switched off; the API validates the durations and ranges and
 * its field errors show at the field (`rate_limit.per`, `calendar.at`…).
 */

import type {
  MaintenanceCalendar,
  RateOverflow,
  RouteDigest,
  RouteRateLimit,
  Severity,
  Weekday,
} from '@/api/schemas';
import { Checkbox, Field, Select, TextInput } from '@/components';
import { SEVERITIES, SEVERITY_LABEL } from '@/domain/vocab';
import { formatInt } from '@/lib/format';
import styles from './alerting.module.css';
import { splitList } from './ui';
import { RATE_OVERFLOWS, RATE_OVERFLOW_LABEL, WEEKDAYS, WEEKDAY_LABEL } from './vocab';

type SeverityChoice = Severity | '';

const severityChoices = (none: string) => [
  { value: '' as SeverityChoice, label: none },
  ...SEVERITIES.map((s) => ({ value: s as SeverityChoice, label: SEVERITY_LABEL[s] })),
];

const orNull = (s: SeverityChoice): Severity | null => (s === '' ? null : s);

/** A whole number typed in a field, or null (empty or not a number). */
function wholeNumber(text: string): number | null {
  const t = text.trim();
  return /^\d{1,9}$/.test(t) ? Number(t) : null;
}

/** Signed whole numbers of a comma-separated field, and what is not one. */
export function intList(text: string): { values: number[]; invalid: string[] } {
  const values: number[] = [];
  const invalid: string[] = [];
  for (const item of splitList(text)) {
    if (/^-?\d{1,3}$/.test(item)) values.push(Number(item));
    else invalid.push(item);
  }
  return { values, invalid };
}

// --- Rate limit ---------------------------------------------------------------------------

export interface RateDraft {
  on: boolean;
  max: string;
  per: string;
  overflow: RateOverflow;
  exempt: SeverityChoice;
}

export function rateDraft(r: RouteRateLimit | null | undefined): RateDraft {
  return {
    on: !!r,
    max: r ? String(r.max) : '20',
    per: r?.per ?? '1h',
    overflow: r?.overflow ?? 'digest',
    exempt: r?.exempt_min_severity ?? '',
  };
}

/** The contract's rate limit, `null` when off; `undefined` when a field is not valid yet. */
export function rateBody(d: RateDraft): RouteRateLimit | null | undefined {
  if (!d.on) return null;
  const max = wholeNumber(d.max);
  if (max === null || max < 1 || d.per.trim() === '') return undefined;
  return {
    max,
    per: d.per.trim(),
    overflow: d.overflow,
    exempt_min_severity: orNull(d.exempt),
  };
}

export function describeRate(r: RouteRateLimit | null | undefined): string {
  if (!r) return 'None';
  const overflow = r.overflow === 'drop' ? 'then dropped' : 'then digested';
  const exempt = r.exempt_min_severity
    ? `; ${SEVERITY_LABEL[r.exempt_min_severity]} and above exempt`
    : '';
  return `${formatInt(r.max)} per ${r.per}, ${overflow}${exempt}`;
}

export function RateLimitFields({
  value,
  onChange,
  error,
}: {
  value: RateDraft;
  onChange: (next: RateDraft) => void;
  error: (field: string) => string | undefined;
}) {
  const set = (patch: Partial<RateDraft>) => onChange({ ...value, ...patch });
  const max = wholeNumber(value.max);
  return (
    <fieldset className={styles.stack}>
      <legend className={styles.muted}>Rate limit</legend>
      <Checkbox
        label="Limit the notifications sent to this destination"
        checked={value.on}
        onChange={(e) => set({ on: e.target.checked })}
      />
      {value.on && (
        <div className={styles.grid}>
          <Field
            label="At most"
            hint="Notifications per window (at least 1)"
            error={
              error('rate_limit.max') ??
              (max === null || max < 1 ? 'A whole number, at least 1' : undefined)
            }
          >
            <TextInput
              inputMode="numeric"
              value={value.max}
              onChange={(e) => set({ max: e.target.value })}
            />
          </Field>
          <Field
            label="Per"
            hint="Window length: 10m, 1h (at least 1s)"
            error={error('rate_limit.per')}
          >
            <TextInput mono value={value.per} onChange={(e) => set({ per: e.target.value })} />
          </Field>
          <Field label="Beyond the limit" error={error('rate_limit.overflow')}>
            <Select<RateOverflow>
              value={value.overflow}
              onChange={(overflow) => set({ overflow })}
              options={RATE_OVERFLOWS.map((o) => ({ value: o, label: RATE_OVERFLOW_LABEL[o] }))}
            />
          </Field>
          <Field
            label="Never limit from"
            hint="Alerts at or above this severity always go"
            error={error('rate_limit.exempt_min_severity')}
          >
            <Select<SeverityChoice>
              value={value.exempt}
              onChange={(exempt) => set({ exempt })}
              options={severityChoices('No exemption')}
            />
          </Field>
        </div>
      )}
    </fieldset>
  );
}

// --- Digest -------------------------------------------------------------------------------

export interface DigestDraft {
  on: boolean;
  every: string;
  immediate: SeverityChoice;
  maxItems: string;
}

export function digestDraft(d: RouteDigest | null | undefined): DigestDraft {
  return {
    on: !!d,
    every: d?.every ?? '1h',
    immediate: d?.immediate_min_severity ?? '',
    maxItems: d?.max_items !== null && d?.max_items !== undefined ? String(d.max_items) : '',
  };
}

/** The contract's digest, `null` when off; `undefined` when a field is not valid yet. */
export function digestBody(d: DigestDraft): RouteDigest | null | undefined {
  if (!d.on) return null;
  if (d.every.trim() === '') return undefined;
  const items = d.maxItems.trim() === '' ? null : wholeNumber(d.maxItems);
  if (d.maxItems.trim() !== '' && (items === null || items < 1 || items > 1000)) return undefined;
  return {
    every: d.every.trim(),
    immediate_min_severity: orNull(d.immediate),
    max_items: items,
  };
}

export function describeDigest(d: RouteDigest | null | undefined): string {
  if (!d) return 'None';
  const now = d.immediate_min_severity
    ? `; ${SEVERITY_LABEL[d.immediate_min_severity]} and above at once`
    : '';
  const items =
    d.max_items !== null && d.max_items !== undefined ? `, ${formatInt(d.max_items)} listed` : '';
  return `Every ${d.every}${items}${now}`;
}

export function DigestFields({
  value,
  onChange,
  error,
}: {
  value: DigestDraft;
  onChange: (next: DigestDraft) => void;
  error: (field: string) => string | undefined;
}) {
  const set = (patch: Partial<DigestDraft>) => onChange({ ...value, ...patch });
  const items = value.maxItems.trim() === '' ? 100 : wholeNumber(value.maxItems);
  return (
    <fieldset className={styles.stack}>
      <legend className={styles.muted}>Digest</legend>
      <Checkbox
        label="Hold notifications and release them together"
        checked={value.on}
        onChange={(e) => set({ on: e.target.checked })}
      />
      {value.on && (
        <div className={styles.grid}>
          <Field
            label="Release after"
            hint="After the first held one: 15m, 1h (at least 1m)"
            error={error('digest.every')}
          >
            <TextInput mono value={value.every} onChange={(e) => set({ every: e.target.value })} />
          </Field>
          <Field
            label="Send at once from"
            hint="Alerts at or above this severity are not held"
            error={error('digest.immediate_min_severity')}
          >
            <Select<SeverityChoice>
              value={value.immediate}
              onChange={(immediate) => set({ immediate })}
              options={severityChoices('Hold every severity')}
            />
          </Field>
          <Field
            label="Alerts listed per digest"
            hint="1 to 1000 (empty: 100)"
            error={
              error('digest.max_items') ??
              (items === null || items < 1 || items > 1000 ? 'From 1 to 1000' : undefined)
            }
          >
            <TextInput
              inputMode="numeric"
              value={value.maxItems}
              onChange={(e) => set({ maxItems: e.target.value })}
            />
          </Field>
        </div>
      )}
    </fieldset>
  );
}

// --- Maintenance calendar -----------------------------------------------------------------

export interface CalendarDraft {
  on: boolean;
  at: string;
  duration: string;
  weekdays: Weekday[];
  nth: string;
  days: string;
  months: string;
  utcOffset: string;
}

export function calendarDraft(c: MaintenanceCalendar | null | undefined): CalendarDraft {
  return {
    on: !!c,
    at: c?.at ?? '02:00',
    duration: c?.duration ?? '3h',
    weekdays: c?.weekdays ?? [],
    nth: (c?.nth ?? []).join(', '),
    days: (c?.days ?? []).join(', '),
    months: (c?.months ?? []).join(', '),
    utcOffset: c?.utc_offset ?? '',
  };
}

/** What in the calendar draft is not a number list, by field. */
export function calendarProblems(
  d: CalendarDraft,
): Partial<Record<'nth' | 'days' | 'months', string>> {
  const out: Partial<Record<'nth' | 'days' | 'months', string>> = {};
  for (const k of ['nth', 'days', 'months'] as const) {
    const { invalid } = intList(d[k]);
    if (invalid.length) out[k] = `Not whole numbers: ${invalid.slice(0, 3).join(', ')}`;
  }
  return out;
}

/** The contract's calendar, `null` when off; `undefined` when a field is not valid yet. */
export function calendarBody(d: CalendarDraft): MaintenanceCalendar | null | undefined {
  if (!d.on) return null;
  if (d.at.trim() === '' || d.duration.trim() === '') return undefined;
  if (Object.keys(calendarProblems(d)).length) return undefined;
  return {
    at: d.at.trim(),
    duration: d.duration.trim(),
    weekdays: d.weekdays,
    nth: intList(d.nth).values,
    days: intList(d.days).values,
    months: intList(d.months).values,
    utc_offset: d.utcOffset.trim() || null,
  };
}

export function describeCalendar(c: MaintenanceCalendar | null | undefined): string {
  if (!c) return '—';
  const parts: string[] = [];
  if ((c.nth ?? []).length) parts.push(`occurrence ${(c.nth ?? []).join(', ')} of`);
  if ((c.weekdays ?? []).length)
    parts.push((c.weekdays ?? []).map((w) => WEEKDAY_LABEL[w]).join(', '));
  if ((c.days ?? []).length) parts.push(`days ${(c.days ?? []).join(', ')}`);
  if ((c.months ?? []).length) parts.push(`months ${(c.months ?? []).join(', ')}`);
  const when = parts.length ? parts.join(' ') : 'every day';
  return `${when}, ${c.at} ${c.utc_offset ?? '+00:00'} for ${c.duration}`;
}

export function CalendarFields({
  value,
  onChange,
  error,
}: {
  value: CalendarDraft;
  onChange: (next: CalendarDraft) => void;
  error: (field: string) => string | undefined;
}) {
  const set = (patch: Partial<CalendarDraft>) => onChange({ ...value, ...patch });
  const problems = calendarProblems(value);
  const toggle = (w: Weekday, on: boolean) =>
    set({ weekdays: on ? [...value.weekdays, w] : value.weekdays.filter((x) => x !== w) });
  return (
    <fieldset className={styles.stack}>
      <legend className={styles.muted}>Calendar recurrence</legend>
      <Checkbox
        label="Repeat on a calendar (e.g. the first Sunday of the month, 02:00 for 3h)"
        checked={value.on}
        onChange={(e) => set({ on: e.target.checked })}
      />
      {value.on && (
        <>
          <p className={styles.muted}>
            Start and end then bound the period in which occurrences may start (at most 366 days);
            “Repeat every” and “Until” are not used. Empty selectors match every value.
          </p>
          <div className={styles.grid}>
            <Field label="Local start" hint="HH:MM or HH:MM:SS" error={error('calendar.at')}>
              <TextInput mono value={value.at} onChange={(e) => set({ at: e.target.value })} />
            </Field>
            <Field
              label="Duration"
              hint="Of each occurrence: 3h (1m to 7d)"
              error={error('calendar.duration')}
            >
              <TextInput
                mono
                value={value.duration}
                onChange={(e) => set({ duration: e.target.value })}
              />
            </Field>
            <Field
              label="Offset from UTC"
              hint="+HH:MM or -HH:MM (empty: +00:00)"
              error={error('calendar.utc_offset')}
            >
              <TextInput
                mono
                value={value.utcOffset}
                onChange={(e) => set({ utcOffset: e.target.value })}
              />
            </Field>
          </div>
          <fieldset className={styles.row}>
            <legend className={styles.muted}>Weekdays</legend>
            {WEEKDAYS.map((w) => (
              <Checkbox
                key={w}
                label={WEEKDAY_LABEL[w]}
                checked={value.weekdays.includes(w)}
                onChange={(e) => toggle(w, e.target.checked)}
              />
            ))}
          </fieldset>
          <div className={styles.grid}>
            <Field
              label="Occurrence in the month"
              hint="Of the weekday: 1 to 5, -1 the last (needs weekdays)"
              error={error('calendar.nth') ?? problems.nth}
            >
              <TextInput mono value={value.nth} onChange={(e) => set({ nth: e.target.value })} />
            </Field>
            <Field
              label="Days of the month"
              hint="1 to 31, -1 the last day"
              error={error('calendar.days') ?? problems.days}
            >
              <TextInput mono value={value.days} onChange={(e) => set({ days: e.target.value })} />
            </Field>
            <Field
              label="Months"
              hint="1 to 12"
              error={error('calendar.months') ?? problems.months}
            >
              <TextInput
                mono
                value={value.months}
                onChange={(e) => set({ months: e.target.value })}
              />
            </Field>
          </div>
        </>
      )}
    </fieldset>
  );
}

// --- Held back severity -------------------------------------------------------------------

export const MAX_SEVERITY_CHOICES = severityChoices('Every severity');

export function describeMaxSeverity(s: Severity | null | undefined): string {
  return s ? `Up to ${SEVERITY_LABEL[s]}` : 'Every severity';
}
