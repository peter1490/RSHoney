/**
 * Mock of the `reports` API module: reports on demand with a rendering job that moves from
 * queued to running to ready (or failed) as the report is read again, and schedules with their
 * next run. The validation mirrors crates/rsh-api/src/modules/reports (subject by kind, period at
 * most 400 days, title 1–300, schedules: cadence fields, hour 0–23, at most 50 principals);
 * `include_internals` needs `deception.manage`, as the API's opsec rule says. Titles and subjects
 * are scrubbed of decoy addresses and host names otherwise (`redactions`).
 *
 * Illustrative: the reports' existence and figures; rendering is simulated (PDF fails, like the
 * API's in-memory renderer, with its reason). Subjects come from the world (its vulnerabilities
 * and actors), so links resolve.
 */

import { decidePermission } from '@/api/access';
import { HOSTILE } from '@/api/mock/hostile';
import { illustrativeDocument } from '@/api/mock/objects';
import {
  checkIfMatch,
  defineMock,
  etagFor,
  fakeSha256,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockPrincipal,
} from '@/api/mock/kit';
import { whoAmIFor } from '@/api/mock/mockTransport';
import type * as S from '@/api/schemas';
import { REPORT_CATALOG, SCHEDULE_CATALOG } from './catalog';

const HOUR = 3_600_000;
const DAY = 86_400_000;
const MAX_SPAN = 400 * DAY;
const ACTOR = /^act_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const VULN = /^[A-Za-z0-9._-]{1,64}$/;

const WEEKDAY_INDEX: Record<S.Weekday, number> = {
  monday: 0,
  tuesday: 1,
  wednesday: 2,
  thursday: 3,
  friday: 4,
  saturday: 5,
  sunday: 6,
};

const DEFAULT_TITLE: Record<S.ReportKind, string> = {
  weekly_soc_digest: 'Weekly SOC digest',
  monthly_management: 'Monthly management report',
  vulnerability: 'Vulnerability report',
  actor: 'Actor report',
};

const DEFAULT_SPAN_DAYS: Record<S.ReportKind, number> = {
  weekly_soc_digest: 7,
  monthly_management: 30,
  vulnerability: 90,
  actor: 90,
};

const MEDIA_TYPE: Record<Exclude<S.ReportFormat, 'pdf'>, string> = {
  html: 'text/html',
  markdown: 'text/markdown',
  json: 'application/json',
};

const PDF_FAILURE = 'the in-memory renderer does not produce PDF';

const field = (f: string, message: string): S.FieldProblem => ({
  location: 'body',
  field: f,
  message,
});

const invalid = (name: string, message: string): never =>
  problem('validation_failed', `${name}: ${message}`, { errors: [field(name, message)] });

/** The API's `check_text`: `min` to `max` characters, no control characters but LF and tab. */
function checkText(name: string, value: string, min: number, max: number): void {
  const n = [...value.trim()].length;
  if (n < min || [...value].length > max) invalid(name, `${min} to ${max} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(value))
    invalid(name, 'control characters are not accepted');
}

/** The API's `check_subject`: required for vulnerability and actor reports, refused otherwise. */
function checkSubject(kind: S.ReportKind, subject: string | null | undefined): void {
  if (kind === 'vulnerability') {
    if (subject == null) invalid('subject', 'this kind of report needs a subject');
    else if (!VULN.test(subject))
      invalid('subject', 'a vulnerability identifier (`CVE-2024-21762`), 1 to 64 characters');
  } else if (kind === 'actor') {
    if (subject == null) invalid('subject', 'this kind of report needs a subject');
    else if (!ACTOR.test(subject)) invalid('subject', 'an actor identifier (`act_…`)');
  } else if (subject != null) invalid('subject', 'this kind of report has no subject');
}

function checkRecipient(r: string): void {
  const rest = r.slice(r.indexOf(':') + 1);
  const ok =
    (r.startsWith('user:') || r.startsWith('group:')) &&
    r.length <= 300 &&
    rest.length > 0 &&
    // eslint-disable-next-line no-control-regex
    !/[\s\u0000-\u001f\u007f-\u009f]/.test(r);
  if (!ok)
    invalid('recipients', 'principals of the organisation only (`user:<subject>`, `group:<name>`)');
}

function requireInternals(principal: MockPrincipal | null, now: number): void {
  const who = principal ? whoAmIFor(principal, now) : null;
  if (!decidePermission(who, 'deception.manage', now).allowed)
    problem('forbidden', 'keeping internals needs deception.manage', {
      requiredPermission: 'deception.manage',
    });
}

/** The API's `next_run` (UTC): the first run strictly after `now`. */
export function nextRun(
  now: number,
  cadence: S.Cadence,
  hourUtc: number,
  weekday: S.Weekday | null | undefined,
  dayOfMonth: number | null | undefined,
): number | null {
  const today = Math.floor(now / DAY);
  const at = (day: number) => day * DAY + hourUtc * HOUR;
  if (cadence === 'daily') return [0, 1].map((k) => at(today + k)).find((s) => s > now) ?? null;
  if (cadence === 'weekly') {
    if (!weekday) return null;
    const want = WEEKDAY_INDEX[weekday];
    for (let k = 0; k <= 7; k++) {
      const d = today + k;
      // 1970-01-01 was a Thursday (index 3 with Monday = 0).
      if ((((d + 3) % 7) + 7) % 7 === want && at(d) > now) return at(d);
    }
    return null;
  }
  if (!dayOfMonth) return null;
  const t = new Date(today * DAY);
  const y = t.getUTCFullYear();
  const m = t.getUTCMonth();
  const here = Date.UTC(y, m, dayOfMonth, hourUtc);
  return here > now ? here : Date.UTC(y, m + 1, dayOfMonth, hourUtc);
}

interface ReportRecord {
  report: Omit<S.ReportView, 'status' | 'etag'>;
  /** Rendering states still to go through, one per read (`getReport`). */
  steps: S.RenderState[];
  state: S.RenderState;
  finishedAt: number | null;
}

/** Digest of a report's rendered output. */
const outputSha = (id: string) => fakeSha256(`report:${id}`);

/**
 * Registers a ready report's output with the object store, so the report page downloads it
 * through `downloadObject`. The bytes are an illustrative document in the report's format.
 */
function publishOutput(ctx: MockContext, r: ReportRecord) {
  if (r.state !== 'ready') return;
  const format = r.report.format === 'pdf' ? 'html' : r.report.format;
  const { id, title, kind, period, subject, redactions } = r.report;
  ctx.objects.put(outputSha(id), {
    producer: 'reports',
    mediaType: MEDIA_TYPE[format],
    bytes: () => {
      const doc = illustrativeDocument('report', {
        id,
        report_kind: kind,
        period,
        subject,
        redactions,
      });
      if (format === 'json') return doc;
      if (format === 'markdown') return `# ${title}\n\nIllustrative report (mock data).\n`;
      // Text only: the title is user text and stays escaped markup in the file.
      const escaped = title.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
      return `<!doctype html><title>${escaped}</title><p>Illustrative report (mock data).</p>\n`;
    },
  });
}

function statusOf(r: ReportRecord): S.JobStatus {
  const base = { job: r.report.job, state: r.state };
  if (r.state === 'ready')
    return {
      ...base,
      detail: null,
      finished_at: r.finishedAt === null ? null : iso(r.finishedAt),
      output: {
        media_type: MEDIA_TYPE[r.report.format === 'pdf' ? 'html' : r.report.format],
        size: 4_096 + (r.report.title.length % 97) * 211,
        sha256: outputSha(r.report.id),
      },
    };
  if (r.state === 'failed')
    return {
      ...base,
      detail: PDF_FAILURE,
      finished_at: r.finishedAt === null ? null : iso(r.finishedAt),
      output: null,
    };
  return { ...base, detail: null, finished_at: null, output: null };
}

const viewOf = (r: ReportRecord): S.ReportView => ({
  ...r.report,
  status: statusOf(r),
  etag: etagFor(r.report.id, r.report.revision),
});

const reportSpec: ListSpec<S.ReportView> = {
  catalog: REPORT_CATALOG,
  fields: {
    id: (r) => r.id,
    kind: (r) => r.kind,
    title: (r) => r.title,
    subject: (r) => r.subject ?? null,
    format: (r) => r.format,
    schedule: (r) => r.schedule_id ?? null,
    include_internals: (r) => r.include_internals,
    requested_by: (r) => r.requested_by,
    requested_at: (r) => r.requested_at,
    'period.from': (r) => r.period.from,
    'period.to': (r) => r.period.to,
  },
  freeText: (r) => [r.title, r.subject ?? ''],
  id: (r) => r.id,
};

const scheduleSpec: ListSpec<S.ScheduleView> = {
  catalog: SCHEDULE_CATALOG,
  fields: {
    id: (s) => s.id,
    name: (s) => s.name,
    kind: (s) => s.kind,
    cadence: (s) => s.cadence,
    enabled: (s) => s.enabled,
    recipient: (s) => s.recipients,
    next_run_at: (s) => s.next_run_at,
    created_by: (s) => s.created_by,
    created_at: (s) => s.created_at,
  },
  freeText: (s) => [s.name],
  id: (s) => s.id,
};

function seed(ctx: MockContext) {
  const rng = ctx.rng('reports');
  const now = ctx.now;
  const reports = new Map<string, ReportRecord>();
  const schedules = new Map<string, S.ScheduleView>();

  const schedule = (
    s: Omit<
      S.ScheduleView,
      'id' | 'next_run_at' | 'created_at' | 'revision' | 'etag' | 'include_internals'
    > & { include_internals?: boolean },
    ago: number,
  ): S.ScheduleView => {
    const id = typedId(rng, 'rsc');
    const next = nextRun(now, s.cadence, s.hour_utc, s.weekday, s.day_of_month) ?? now + DAY;
    const view: S.ScheduleView = {
      include_internals: false,
      ...s,
      id,
      next_run_at: iso(next),
      created_at: iso(now - ago),
      revision: 1,
      etag: etagFor(id, 1),
    };
    schedules.set(id, view);
    return view;
  };

  const vulns = [
    ...new Set(
      ctx.world.sessions.flatMap((s) => s.summary.vulns ?? []).filter((v) => VULN.test(v)),
    ),
  ];
  const actors = ctx.world.actors;

  const weekly = schedule(
    {
      name: 'SOC weekly',
      kind: 'weekly_soc_digest',
      cadence: 'weekly',
      weekday: 'monday',
      day_of_month: null,
      hour_utc: 7,
      format: 'html',
      recipients: ['group:soc'],
      enabled: true,
      subject: null,
      created_by: 'dev-soc-lead',
    },
    120 * DAY,
  );
  const monthly = schedule(
    {
      name: 'Management monthly',
      kind: 'monthly_management',
      cadence: 'monthly',
      weekday: null,
      day_of_month: 1,
      hour_utc: 6,
      format: 'markdown',
      recipients: ['group:management', 'user:dev-ciso'],
      enabled: true,
      subject: null,
      created_by: 'dev-soc-lead',
    },
    200 * DAY,
  );
  schedule(
    {
      name: 'Night shift daily digest',
      kind: 'weekly_soc_digest',
      cadence: 'daily',
      weekday: null,
      day_of_month: null,
      hour_utc: 5,
      format: 'html',
      recipients: ['group:soc-night'],
      enabled: false,
      subject: null,
      created_by: 'dev-analyst-2',
    },
    30 * DAY,
  );
  if (vulns[0])
    schedule(
      {
        name: `Weekly follow-up of ${vulns[0]}`,
        kind: 'vulnerability',
        cadence: 'weekly',
        weekday: 'thursday',
        day_of_month: null,
        hour_utc: 9,
        format: 'markdown',
        recipients: ['group:vuln-management'],
        enabled: true,
        subject: vulns[0],
        created_by: 'dev-intel-1',
      },
      45 * DAY,
    );

  const report = (
    r: Partial<ReportRecord['report']> &
      Pick<ReportRecord['report'], 'kind' | 'requested_by'> & {
        requestedMs: number;
        state?: S.RenderState;
      },
  ) => {
    const { requestedMs, state = 'ready', ...rest } = r;
    const id = typedId(rng, 'rpt');
    const to = rest.period ? Date.parse(rest.period.to) : requestedMs;
    const rec: ReportRecord = {
      report: {
        id,
        title: DEFAULT_TITLE[rest.kind],
        format: 'html',
        include_internals: false,
        redactions: 0,
        subject: null,
        schedule_id: null,
        period: { from: iso(to - DEFAULT_SPAN_DAYS[rest.kind] * DAY), to: iso(to) },
        job: `render:${id}`,
        requested_at: iso(requestedMs),
        revision: 1,
        ...rest,
      },
      steps: [],
      state,
      finishedAt: state === 'queued' || state === 'running' ? null : requestedMs + 40_000,
    };
    reports.set(id, rec);
    publishOutput(ctx, rec);
    return rec;
  };

  // Weekly digests of the last six Mondays, from the schedule.
  const lastMonday = Date.parse(weekly.next_run_at) - 7 * DAY;
  for (let w = 0; w < 6; w++) {
    const at = lastMonday - w * 7 * DAY;
    if (at > now) continue;
    report({
      kind: 'weekly_soc_digest',
      requested_by: 'scheduler',
      schedule_id: weekly.id,
      requestedMs: at,
      period: { from: iso(at - 7 * DAY), to: iso(at) },
      redactions: w === 1 ? 2 : 0,
    });
  }
  // Monthly management reports, from the schedule.
  const lastFirst = Date.parse(monthly.next_run_at);
  for (let m = 1; m <= 3; m++) {
    const at = Date.UTC(
      new Date(lastFirst).getUTCFullYear(),
      new Date(lastFirst).getUTCMonth() - m,
      1,
      6,
    );
    report({
      kind: 'monthly_management',
      requested_by: 'scheduler',
      schedule_id: monthly.id,
      format: 'markdown',
      requestedMs: at,
      period: { from: iso(at - 30 * DAY), to: iso(at) },
    });
  }
  // On demand: vulnerabilities and actors of the world.
  for (const [i, v] of vulns.slice(0, 3).entries())
    report({
      kind: 'vulnerability',
      subject: v,
      title: `${v}: exploitation seen on our decoys`,
      format: i === 2 ? 'pdf' : 'markdown',
      state: i === 2 ? 'failed' : 'ready',
      requested_by: 'dev-intel-1',
      requestedMs: now - (2 + i * 5) * DAY,
    });
  for (const [i, a] of actors.slice(0, 2).entries())
    report({
      kind: 'actor',
      subject: a.id,
      title: `Actor report: ${a.name}`,
      format: i === 0 ? 'json' : 'html',
      include_internals: i === 1,
      requested_by: i === 1 ? 'dev-deception-lead' : 'dev-intel-1',
      requestedMs: now - (4 + i * 6) * DAY,
    });
  report({
    kind: 'weekly_soc_digest',
    title: `Exposure review for the board ${HOSTILE.markup}`,
    requested_by: 'dev-analyst-2',
    requestedMs: now - 26 * HOUR,
  });
  report({
    kind: 'monthly_management',
    title: 'Quarter preview',
    requested_by: 'dev-soc-lead',
    requestedMs: now - 4 * 60_000,
    state: 'running',
  });

  return { reports, schedules, vulns };
}

export default defineMock((ctx) => {
  const { reports, schedules } = seed(ctx);
  const rng = ctx.rng('reports-changes');
  const now = ctx.now;
  const needles = [
    ...new Set([...ctx.world.decoys.map((d) => d.ip), ...ctx.world.decoys.map((d) => d.host)]),
  ].filter(Boolean);
  const scrub = (text: string): [string, number] => {
    let out = text;
    let count = 0;
    for (const n of needles) {
      const parts = out.split(n);
      if (parts.length > 1) {
        count += parts.length - 1;
        out = parts.join('[redacted]');
      }
    }
    return [out, count];
  };

  /** A schedule as the API stores it, or its refusal. */
  const scheduleOf = (
    b: S.NewReportSchedule,
    principal: MockPrincipal | null,
    id: string,
  ): S.ScheduleView => {
    checkText('name', b.name, 1, 200);
    checkSubject(b.kind, b.subject);
    if (!Number.isInteger(b.hour_utc) || b.hour_utc < 0 || b.hour_utc > 23)
      invalid('hour_utc', '0 to 23');
    const weekday = b.weekday ?? null;
    const dom = b.day_of_month ?? null;
    if (b.cadence === 'daily' && (weekday !== null || dom !== null))
      invalid('cadence', 'a daily schedule has neither weekday nor day_of_month');
    if (b.cadence === 'weekly' && (weekday === null || dom !== null))
      invalid('weekday', 'a weekly schedule names its weekday (and no day_of_month)');
    if (b.cadence === 'monthly' && (weekday !== null || dom === null || dom < 1 || dom > 28))
      invalid('day_of_month', 'a monthly schedule names its day, 1 to 28 (and no weekday)');
    const recipients = b.recipients ?? [];
    if (recipients.length > 50) invalid('recipients', 'at most 50 recipients');
    for (const r of recipients) checkRecipient(r);
    const internals = b.include_internals ?? false;
    if (internals) requireInternals(principal, now);
    const next = nextRun(now, b.cadence, b.hour_utc, weekday, dom);
    if (next === null) problem('internal', 'no next run');
    const view: S.ScheduleView = {
      id,
      name: b.name.trim(),
      kind: b.kind,
      cadence: b.cadence,
      weekday,
      day_of_month: dom,
      hour_utc: b.hour_utc,
      format: b.format ?? 'html',
      subject: b.subject ?? null,
      recipients,
      enabled: b.enabled ?? true,
      include_internals: internals,
      next_run_at: iso(next),
      created_by: principal?.id ?? 'unknown',
      created_at: iso(now),
      revision: 1,
      etag: etagFor(id, 1),
    };
    return view;
  };

  return {
    catalogs: { listReports: REPORT_CATALOG, listReportSchedules: SCHEDULE_CATALOG },
    handlers: {
      listReports: (req) => listPage(req, [...reports.values()].map(viewOf), reportSpec),

      getReport: (req) => {
        const r = reports.get(req.path.id);
        if (!r) problem('not_found', 'no such report');
        const next = r.steps.shift();
        if (next) {
          r.state = next;
          if (next === 'ready' || next === 'failed') r.finishedAt = now;
          publishOutput(ctx, r);
        }
        return { status: 200, body: viewOf(r) };
      },

      createReport: (req) => {
        const b = req.body;
        if (b.title != null) checkText('title', b.title, 1, 300);
        checkSubject(b.kind, b.subject);
        const to = b.to ? Date.parse(b.to) : now;
        const from = b.from ? Date.parse(b.from) : to - DEFAULT_SPAN_DAYS[b.kind] * DAY;
        if (!(to > from) || to - from > MAX_SPAN)
          invalid('from', 'the period must start before it ends and span at most 400 days');
        const internals = b.include_internals ?? false;
        if (internals) requireInternals(req.principal, now);
        let redactions = 0;
        const clean = (s: string) => {
          if (internals) return s;
          const [out, n] = scrub(s);
          redactions += n;
          return out;
        };
        const id = typedId(rng, 'rpt');
        const format = b.format ?? 'html';
        const rec: ReportRecord = {
          report: {
            id,
            kind: b.kind,
            title: clean(b.title?.trim() || DEFAULT_TITLE[b.kind]),
            subject: b.subject == null ? null : clean(b.subject),
            format,
            include_internals: internals,
            redactions: 0,
            schedule_id: null,
            period: { from: iso(from), to: iso(to) },
            job: `render:${id}`,
            requested_by: req.principal?.id ?? 'unknown',
            requested_at: iso(now),
            revision: 1,
          },
          state: 'queued',
          steps: ['queued', 'running', format === 'pdf' ? 'failed' : 'ready'],
          finishedAt: null,
        };
        rec.report.redactions = redactions;
        reports.set(id, rec);
        return { status: 202, body: viewOf(rec) };
      },

      listReportSchedules: (req) => listPage(req, [...schedules.values()], scheduleSpec),

      replaceReportSchedule: (req) => {
        const old = schedules.get(req.path.id);
        if (!old) problem('not_found', 'no such report schedule');
        checkIfMatch(req, old.etag);
        const revision = old.revision + 1;
        const view: S.ScheduleView = {
          ...scheduleOf(req.body, req.principal, old.id),
          created_by: old.created_by,
          created_at: old.created_at,
          revision,
          etag: etagFor(old.id, revision),
        };
        schedules.set(old.id, view);
        return { status: 200, body: view, etag: view.etag };
      },

      deleteReportSchedule: (req) => {
        const old = schedules.get(req.path.id);
        if (!old) problem('not_found', 'no such report schedule');
        checkIfMatch(req, old.etag);
        schedules.delete(old.id);
        return { status: 204, body: undefined };
      },

      createReportSchedule: (req) => {
        const view = scheduleOf(req.body, req.principal, typedId(rng, 'rsc'));
        schedules.set(view.id, view);
        return { status: 201, body: view };
      },
    },
  };
});
