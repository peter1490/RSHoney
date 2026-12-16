/**
 * Labels and small pieces the reports pages share. `Banner` and `fieldErrorsOf` are candidates for
 * `src/components/` (the cases and sharing modules carry the same ones).
 */

import type * as S from '@/api/schemas';
import { Badge, type BadgeTone } from '@/components';

export const KIND_LABEL: Record<S.ReportKind, string> = {
  weekly_soc_digest: 'Weekly SOC digest',
  monthly_management: 'Monthly management',
  vulnerability: 'Vulnerability',
  actor: 'Actor',
};

/** Kinds that name a subject, and what it is. */
export const SUBJECT_OF: Partial<Record<S.ReportKind, { label: string; hint: string }>> = {
  vulnerability: {
    label: 'Vulnerability',
    hint: 'A vulnerability identifier, e.g. CVE-2024-21762',
  },
  actor: { label: 'Actor', hint: 'An actor identifier (act_…)' },
};

export const FORMAT_LABEL: Record<S.ReportFormat, string> = {
  html: 'HTML',
  markdown: 'Markdown',
  pdf: 'PDF',
  json: 'JSON',
};

/** File extension of a rendered report, from its format. */
export const FORMAT_EXTENSION: Record<S.ReportFormat, string> = {
  html: 'html',
  markdown: 'md',
  pdf: 'pdf',
  json: 'json',
};

export const CADENCE_LABEL: Record<S.Cadence, string> = {
  daily: 'Daily',
  weekly: 'Weekly',
  monthly: 'Monthly',
};

export const WEEKDAY_LABEL: Record<S.Weekday, string> = {
  monday: 'Monday',
  tuesday: 'Tuesday',
  wednesday: 'Wednesday',
  thursday: 'Thursday',
  friday: 'Friday',
  saturday: 'Saturday',
  sunday: 'Sunday',
};

export const RENDER_STATE_LABEL: Record<S.RenderState, string> = {
  queued: 'Queued',
  running: 'Rendering',
  ready: 'Ready',
  failed: 'Failed',
};

const RENDER_TONE: Record<S.RenderState, BadgeTone> = {
  queued: 'neutral',
  running: 'info',
  ready: 'success',
  failed: 'danger',
};

export function RenderBadge({ state }: { state: S.RenderState }) {
  return <Badge tone={RENDER_TONE[state]}>{RENDER_STATE_LABEL[state]}</Badge>;
}

/** "Weekly, Monday at 07:00 UTC". */
export function cadenceText(s: {
  cadence: S.Cadence;
  hour_utc: number;
  weekday?: S.Weekday | null;
  day_of_month?: number | null;
}): string {
  const at = `${String(s.hour_utc).padStart(2, '0')}:00 UTC`;
  if (s.cadence === 'weekly' && s.weekday) return `Weekly, ${WEEKDAY_LABEL[s.weekday]} at ${at}`;
  if (s.cadence === 'monthly' && s.day_of_month) return `Monthly, day ${s.day_of_month} at ${at}`;
  return `${CADENCE_LABEL[s.cadence]} at ${at}`;
}
