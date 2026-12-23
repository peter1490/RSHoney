/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `detection` API module over the shared world: alerts raised on the world's sessions
 * (internal decoys, exploit attempts, credential attacks, scanning) with their triage actions,
 * alert rules with back-tests, notification routes, webhooks (secret shown once), suppressions,
 * known scanners, maintenance windows, and rule drafts with tests and exports (202 jobs that
 * complete on their first read). Behaviour follows `crates/rsh-api/src/modules/detection`:
 * entity tags, transitions refused with `conflict`, validation with field errors.
 * Illustrative data only: documentation addresses, `.example` names, time from `ctx.now`.
 */

import { HOSTILE } from '@/api/mock/hostile';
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
  type MockAlertSessions,
  type MockContext,
} from '@/api/mock/kit';
import type * as S from '@/api/schemas';
import { parseQuery } from '@/lib/query';
import {
  ALERT_CATALOG,
  DELIVERY_CATALOG,
  DRAFT_CATALOG,
  ROUTE_CATALOG,
  RULE_CATALOG,
  SCANNER_CATALOG,
  SUPPRESSION_CATALOG,
  WEBHOOK_CATALOG,
  WINDOW_CATALOG,
} from './catalog';
import {
  deriveConditions,
  evaluable,
  matchesSession,
  renderDraft,
  ruleMatcher,
} from './mockContent';

const MIN = 60_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const CASE_ID = /^cas_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const SESSION_ID = /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const RULE_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const ROUTE_NAME = /^[a-z0-9_-]{1,64}$/;

const UNIT_MS: Record<string, number> = {
  ms: 1,
  s: 1_000,
  m: MIN,
  h: HOUR,
  d: DAY,
  w: 7 * DAY,
};

/** A duration as the engine reads it (`1h30m`), or null when it does not. */
function durationMs(text: string): number | null {
  const t = text.trim();
  if (t.length === 0 || t.length > 32 || !/^(\d+(ms|s|m|h|d|w))+$/.test(t)) return null;
  let total = 0;
  for (const [, n, unit] of t.matchAll(/(\d+)(ms|s|m|h|d|w)/g))
    total += Number(n) * (UNIT_MS[unit ?? ''] ?? 0);
  return total;
}

function invalid(field: string, message: string): never {
  return problem('validation_failed', `${field}: ${message}`, {
    errors: [{ location: 'body', field, message }],
  });
}

function text(field: string, value: string | null | undefined, min: number, max: number) {
  const v = value ?? '';
  if (v.trim().length < min || [...v].length > max || CONTROL.test(v))
    invalid(field, `${min} to ${max} characters, no control characters`);
}

function who(p: { id: string } | null): string {
  return p?.id ?? 'anonymous';
}

// --- Revisioned specifications (`{ id, meta, spec }`) --------------------------------------

interface SpecView<T> {
  id: string;
  meta: S.ViewMeta;
  spec: T;
}

function specStore<T extends { id?: string | null }>(ctx: MockContext, prefix: string) {
  const map = new Map<string, SpecView<T>>();
  const rng = ctx.rng(`detection:${prefix}`);
  const put = (spec: T, by: string, at: number, previous?: SpecView<T>): SpecView<T> => {
    const id = previous?.id ?? spec.id ?? typedId(rng, prefix);
    const revision = (previous?.meta.revision ?? 0) + 1;
    const view: SpecView<T> = {
      id,
      spec: { ...spec, id },
      meta: {
        created_at: previous?.meta.created_at ?? iso(at),
        created_by: previous?.meta.created_by ?? by,
        updated_at: iso(at),
        updated_by: by,
        revision,
        etag: etagFor(id, revision),
      },
    };
    map.set(id, view);
    return view;
  };
  const get = (id: string, what: string): SpecView<T> => {
    const v = map.get(id);
    if (!v) problem('not_found', `no such ${what}`);
    return v;
  };
  return { map, put, get, all: () => [...map.values()] };
}

const metaFields = <T>() => ({
  id: (v: SpecView<T>) => v.id,
  created_by: (v: SpecView<T>) => v.meta.created_by,
  created_at: (v: SpecView<T>) => v.meta.created_at,
  updated_at: (v: SpecView<T>) => v.meta.updated_at,
});

// --- Alerts -------------------------------------------------------------------------------

const ALERT_SPEC: ListSpec<S.AlertView> = {
  catalog: ALERT_CATALOG,
  fields: {
    id: (a) => a.id,
    title: (a) => a.title,
    severity: (a) => a.severity,
    status: (a) => a.status,
    rule: (a) => a.rule ?? null,
    raised_at: (a) => a.raised_at,
    session: (a) => a.sessions ?? [],
    decoy: (a) => a.decoy_id ?? null,
    'source.ip': (a) => a.source_ip ?? null,
    actor: (a) => a.actor_id ?? null,
    assignee: (a) => a.assignee ?? null,
    case: (a) => a.case_id ?? null,
    close_reason: (a) => a.close_reason ?? null,
  },
  freeText: (a) => [a.title],
  id: (a) => a.id,
};

/**
 * The world's alerts (`World.alerts`: raised on sessions and on honeytoken trips, the identifiers
 * case items and token trips name), with a triage state by position and the case that holds each.
 */
function seedAlerts(ctx: MockContext, suppressionId: string): Map<string, S.AlertView> {
  const reasons: S.CloseReason[] = ['true_positive', 'false_positive', 'benign', 'duplicate'];
  const alerts = new Map<string, S.AlertView>();
  ctx.world.alerts.forEach((seed, i) => {
    const raised = seed.raisedMs;
    const id = seed.id;
    const state = i % 6 === 4 ? 'acknowledged' : i % 6 === 5 ? 'closed' : 'open';
    const base: S.AlertView = {
      id,
      title: seed.title,
      severity: seed.severity,
      status: state,
      rule: seed.rule,
      raised_at: iso(raised),
      sessions: seed.sessionId ? [seed.sessionId] : [],
      decoy_id: seed.decoyId,
      source_ip: seed.sourceIp,
      actor_id: seed.actorId,
      revision: 1,
      etag: etagFor(id, 1),
    };
    if (state !== 'open') {
      base.acknowledged_at = iso(raised + 10 * MIN);
      base.acknowledged_by = 'user:soc-lead';
      base.assignee = 'user:soc-lead';
    }
    if (state === 'closed') {
      base.closed_at = iso(raised + HOUR);
      base.closed_by = 'user:soc-lead';
      base.close_reason = reasons[i % reasons.length] ?? 'benign';
      base.close_comment = 'Reviewed in the morning triage.';
    }
    if (seed.caseId) base.case_id = seed.caseId;
    if (seed.rule === 'commodity-scanning') base.suppressed_by = suppressionId;
    alerts.set(id, base);
  });
  return alerts;
}

/**
 * Two alerts list only some of their sessions (`sessions_cut`). The first is grouped by source
 * address, so a case keeps them all; the second by something else, so it keeps the listed ones.
 */
function cutAlerts(
  ctx: MockContext,
  alerts: Map<string, S.AlertView>,
): Map<string, MockAlertSessions> {
  const out = new Map<string, MockAlertSessions>();
  const free = [...alerts.values()].filter(
    (a) => !a.case_id && a.status === 'open' && (a.sessions?.length ?? 0) > 0,
  );
  const listed = ctx.world.sessions.slice(0, 32).map((s) => s.summary.id);
  free.slice(0, 2).forEach((a, i) => {
    const total = i === 0 ? 57 : 210;
    const sessions = [...new Set([...(a.sessions ?? []), ...listed])].slice(0, 32);
    alerts.set(a.id, { ...a, sessions, sessions_total: total, sessions_cut: true });
    out.set(a.id, {
      total,
      coverage: {
        sessions_total: total,
        sessions_kept: i === 0 ? total : sessions.length,
        complete: i === 0,
      },
    });
  });
  return out;
}

// --- Rules --------------------------------------------------------------------------------

const LOGIC_KEYS = ['when', 'threshold', 'sequence', 'absence', 'first_seen', 'dedup'] as const;

function logicOf(r: S.AlertRule): string {
  return JSON.stringify(LOGIC_KEYS.map((k) => r[k] ?? null));
}

function validateRule(r: S.AlertRule) {
  if (!RULE_ID.test(r.id))
    invalid('id', '1–128 characters of `a-z 0-9 . _ -`, starting with a letter or digit');
  if (r.version < 1) invalid('version', 'at least 1');
  text('title', r.title, 1, 300);
  if (r.description) text('description', r.description, 0, 2000);
  if ((r.when === undefined || r.when === null) && !r.sequence)
    invalid('when', 'required except for sequences');
  const kinds = (['threshold', 'sequence', 'absence', 'first_seen'] as const).filter((k) => r[k]);
  if (kinds.length > 1) invalid(kinds[1] ?? 'threshold', 'one rule kind at most');
}

// --- Routing ------------------------------------------------------------------------------

function validateUrl(url: string) {
  let parsed: URL | null = null;
  try {
    parsed = new URL(url);
  } catch {
    parsed = null;
  }
  if (
    !parsed ||
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    url.length > 2048
  )
    invalid('url', 'an https URL without credentials, at most 2048 bytes');
}

function validNetwork(n: string): boolean {
  const [addr = '', bits] = n.split('/');
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr);
  if (v4) {
    if (!v4.slice(1).every((x) => Number(x) <= 255)) return false;
    return bits === undefined || (/^\d+$/.test(bits) && Number(bits) >= 16 && Number(bits) <= 32);
  }
  if (/^[0-9a-f:]+$/i.test(addr) && addr.includes(':'))
    return bits === undefined || (/^\d+$/.test(bits) && Number(bits) >= 32 && Number(bits) <= 128);
  return false;
}

// --- Drafts and jobs ----------------------------------------------------------------------

interface DraftRecord {
  view: S.DraftView;
}

interface JobRecord {
  view: S.JobView;
  /** Completes the job (applied on its first read, so pages see `running` first). */
  complete: (() => void) | null;
}

export default defineMock((ctx) => {
  const now = ctx.now;
  const rng = ctx.rng('detection');

  // Suppressions first: an alert refers to one.
  const suppressions = specStore<S.Suppression>(ctx, 'sup');
  const scanning = suppressions.put(
    {
      name: 'Known research scanners',
      kind: 'suppress',
      filter: 'rule:commodity-scanning',
      reason: 'Commodity scanning stays searchable but raises no alert.',
      expires_at: iso(now + 40 * DAY),
      enabled: true,
    },
    'user:soc-lead',
    now - 20 * DAY,
  );
  suppressions.put(
    {
      name: 'Red-team exercise (illustrative)',
      kind: 'mute',
      filter: 'source.ip:198.51.100.0/24',
      reason: 'Authorised exercise: alerts kept, notifications muted.',
      expires_at: iso(now + 5 * DAY),
      enabled: true,
    },
    'user:soc-lead',
    now - 2 * DAY,
  );

  const alerts = seedAlerts(ctx, scanning.id);
  /** The alerts whose list of sessions was cut, and what a case keeps of them. */
  const cut = cutAlerts(ctx, alerts);
  ctx.alertSessions = (id) => cut.get(id) ?? null;

  const rules = new Map<string, SpecView<S.AlertRule>>();
  const ruleRevision = (id: string, revision: number) => etagFor(`rule:${id}`, revision);
  const putRule = (spec: S.AlertRule, by: string, at: number, previous?: SpecView<S.AlertRule>) => {
    const revision = (previous?.meta.revision ?? 0) + 1;
    const view: SpecView<S.AlertRule> = {
      id: spec.id,
      spec: { ...spec, enabled: spec.enabled ?? true },
      meta: {
        created_at: previous?.meta.created_at ?? iso(at),
        created_by: previous?.meta.created_by ?? by,
        updated_at: iso(at),
        updated_by: by,
        revision,
        etag: ruleRevision(spec.id, revision),
      },
    };
    rules.set(spec.id, view);
    return view;
  };
  const seedRules: S.AlertRule[] = [
    {
      id: 'internal-decoy-interaction',
      version: 3,
      title: 'Internal decoy {{decoy.host}} touched from {{source.ip}}',
      description: 'Any interaction with an internal decoy that is not a declared scanner (§6).',
      severity: 'critical',
      when: { 'decoy.exposure': 'internal' },
      dedup: { by: ['source.ip', 'decoy'] },
      tags: ['internal', 'w3'],
      renotify: ['15m', '1h'],
    },
    {
      id: 'exploit-on-product-we-run',
      version: 2,
      title: '{{vuln}} attempt on {{decoy.host}}',
      severity: 'high',
      when: { vuln: '*', stage: ['trigger', 'payload_delivery', 'execution', 'interactive'] },
      dedup: { by: ['vuln', 'source.ip'] },
      tags: ['exposure', 'w1'],
    },
    {
      id: 'credential-attack-real-users',
      version: 1,
      title: 'Credential attack ({{$count}} attempts)',
      severity: 'medium',
      when: { protocol: ['ssh', 'smb', 'http'] },
      threshold: { count: 20, within: '10m', by: ['source.ip'] },
      tags: ['credentials'],
    },
    {
      id: 'suspicious-user-agent',
      version: 1,
      title: 'Suspicious request: {{user_agent.original}}',
      severity: 'high',
      when: { source_class: ['hands_on_operator', 'targeted'] },
      tags: ['triage'],
    },
    {
      id: 'commodity-scanning',
      version: 1,
      title: 'Scanning from {{source.ip}}',
      severity: 'informational',
      enabled: false,
      when: { source_class: 'research_scanner' },
      tags: ['noise'],
    },
  ];
  seedRules.forEach((r, i) => putRule(r, 'user:detection-lead', now - (30 - i) * DAY));
  // Revisions the mock's alert engine reports running: the seeded ones. A rule written through
  // the mock is served as not enforced, as long as no engine has reported it.
  const loadedRevisions = new Map([...rules.values()].map((r) => [r.id, r.meta.revision]));
  // Why the running engines refuse what the console holds (`refused`), on every record.
  const refused = ctx.hasFault('alert_config')
    ? { refused: 'suppression weekend-scans: filter: unknown field `nope`' }
    : {};
  const served = <T>(v: SpecView<T>) => ({ ...v, ...refused });
  // The revisions of routes, suppressions, scanners and windows the running engines have
  // confirmed: the seeded ones (filled below), none while they refuse the configuration.
  // `can`: whether the record can have an effect.
  const confirmed = new Map<string, number>();
  const inForce = <T>(v: SpecView<T>, can = true) => ({
    ...served(v),
    enforced:
      can &&
      !ctx.hasFault('alert_config') &&
      ctx.hasCapability('live_alert_config') &&
      confirmed.get(v.id) === v.meta.revision,
  });
  const after = (at: string | null | undefined) => !at || Date.parse(at) > ctx.now;
  const routeView = (v: SpecView<S.NotificationRoute>) => inForce(v);
  const suppressionView = (v: SpecView<S.Suppression>) =>
    inForce(v, v.spec.enabled !== false && after(v.spec.expires_at));
  const scannerView = (v: SpecView<S.KnownScanner>) => inForce(v, after(v.spec.expires_at));
  const windowView = (v: SpecView<S.MaintenanceWindow>) =>
    inForce(v, after(v.spec.repeat_every ? v.spec.until : v.spec.end));
  const ruleView = (r: SpecView<S.AlertRule>): S.AlertRuleView => ({
    ...served(r),
    enforced:
      ctx.hasCapability('live_alert_config') && loadedRevisions.get(r.id) === r.meta.revision,
  });

  const routes = specStore<S.NotificationRoute>(ctx, 'rte');
  routes.put(
    {
      name: 'siem',
      channel: 'siem',
      min_severity: 'medium',
      notify_on: ['opened', 'renotified', 'closed'],
      enabled: true,
      rules: [],
      exclude_rules: [],
    },
    'user:admin',
    now - 25 * DAY,
  );
  routes.put(
    {
      name: 'chat-soc',
      channel: 'chat',
      min_severity: 'high',
      notify_on: ['opened'],
      enabled: true,
      rules: [],
      exclude_rules: ['commodity-scanning'],
    },
    'user:admin',
    now - 25 * DAY,
  );
  routes.put(
    {
      name: 'paging-oncall',
      channel: 'paging',
      min_severity: 'critical',
      notify_on: ['opened'],
      enabled: true,
      rules: ['internal-decoy-interaction'],
      exclude_rules: [],
    },
    'user:admin',
    now - 10 * DAY,
  );

  const scanners = specStore<S.KnownScanner>(ctx, 'ksc');
  scanners.put(
    {
      name: 'Research scanner (illustrative)',
      networks: ['198.51.100.0/24'],
      reason: 'Publishes its ranges; scans the whole address space daily.',
      reference: 'https://scanner.example/ranges',
      expires_at: null,
    },
    'user:soc-lead',
    now - 15 * DAY,
  );
  scanners.put(
    {
      name: 'Our attack-surface platform',
      networks: ['203.0.113.0/26', '2001:db8:100::/48'],
      reason: 'Our own tooling; never alert on it.',
      reference: null,
      expires_at: iso(now + 200 * DAY),
    },
    'user:admin',
    now - 40 * DAY,
  );

  const windows = specStore<S.MaintenanceWindow>(ctx, 'mnt');
  const firstDecoy = ctx.world.decoys[0]?.id;
  windows.put(
    {
      decoys: firstDecoy ? [firstDecoy] : [],
      start: iso(now + 2 * DAY),
      end: iso(now + 2 * DAY + 2 * HOUR),
      reason: 'Persona rotation on the edge decoys.',
      repeat_every: '7d',
      until: iso(now + 60 * DAY),
      sensors: [],
      sensor_groups: [],
    },
    'user:deception-lead',
    now - 3 * DAY,
  );

  // Webhooks: the secret is kept here and only returned by create and rotate.
  for (const v of [...routes.all(), ...suppressions.all(), ...scanners.all(), ...windows.all()])
    confirmed.set(v.id, v.meta.revision);

  const webhooks = new Map<string, { view: S.WebhookView; secret: string }>();
  const newSecret = () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    let s = '';
    for (let i = 0; i < 43; i += 1) s += alphabet[rng.int(0, 63)] ?? 'A';
    return s;
  };
  const putWebhook = (spec: S.WebhookSpec, by: string, at: number, previous?: S.WebhookView) => {
    const id = previous?.id ?? typedId(rng, 'whk');
    const revision = previous
      ? Number(previous.etag.split('-').at(-1)?.replace('"', '') ?? 1) + 1
      : 1;
    const view: S.WebhookView = {
      id,
      name: spec.name,
      url: spec.url,
      events: [...spec.events],
      enabled: spec.enabled ?? true,
      min_severity: spec.min_severity ?? null,
      created_at: previous?.created_at ?? iso(at),
      created_by: previous?.created_by ?? by,
      etag: etagFor(id, revision),
    };
    const secret = webhooks.get(id)?.secret ?? newSecret();
    webhooks.set(id, { view, secret });
    return { view, secret };
  };
  putWebhook(
    {
      name: 'SOAR playbooks',
      url: 'https://hooks.soar.example/rshoney',
      events: ['alert.raised', 'alert.updated', 'honeytoken.tripped'],
      min_severity: 'high',
      enabled: true,
    },
    'user:admin',
    now - 30 * DAY,
  );
  putWebhook(
    {
      name: `Imported: ${HOSTILE.attribute}`,
      url: 'https://intake.ticketing.example/hooks/42',
      events: ['artifact.captured'],
      min_severity: null,
      enabled: false,
    },
    'user:admin',
    now - 8 * DAY,
  );

  // The outbound queue: what waits, and dead letters (the server's words for what went wrong).
  const deliveries = new Map<string, S.DeliveryView>();
  const queue = (d: Omit<S.DeliveryView, 'id'>) => {
    const id = typedId(rng, 'dlv');
    deliveries.set(id, { id, ...d });
    return id;
  };
  const [soar] = [...webhooks.values()].map((w) => w.view.id);
  queue({
    destination: soar ?? 'notifications',
    event: 'alert.raised',
    created_at: iso(now - 6 * HOUR),
    attempts: 8,
    next_at: iso(now - 2 * HOUR),
    dead: 'retries_exhausted',
    last_attempt_at: iso(now - 2 * HOUR),
    last_status: 503,
    last_error: 'the receiver answered 503',
  });
  queue({
    destination: soar ?? 'notifications',
    event: 'honeytoken.tripped',
    created_at: iso(now - DAY),
    attempts: 1,
    next_at: iso(now - DAY),
    dead: 'permanent',
    last_attempt_at: iso(now - DAY),
    last_status: 404,
    last_error: `refused: ${HOSTILE.attribute}`,
  });
  queue({
    destination: 'notifications',
    event: 'report.ready',
    created_at: iso(now - 20 * MIN),
    attempts: 2,
    next_at: iso(now + 5 * MIN),
    last_attempt_at: iso(now - 5 * MIN),
    last_error: 'connection refused',
  });
  const deadLetter = (id: string): S.DeliveryView => {
    const d = deliveries.get(id);
    if (!d) problem('not_found', 'no such delivery');
    if (!d.dead) problem('conflict', 'the delivery is still queued: it is not a dead letter');
    return d;
  };
  const deliverySpec: ListSpec<S.DeliveryView> = {
    catalog: DELIVERY_CATALOG,
    fields: {
      id: (d) => d.id,
      destination: (d) => d.destination,
      event: (d) => d.event,
      dead: (d) => d.dead ?? null,
      attempts: (d) => d.attempts,
      created_at: (d) => d.created_at,
    },
    freeText: (d) => [d.destination],
    id: (d) => d.id,
  };

  const drafts = new Map<string, DraftRecord>();
  const jobs = new Map<string, JobRecord>();
  let nextSid = 9_000_100;

  const renderOrRefuse = (
    id: string,
    spec: S.DraftSpec,
    conditions: S.DraftCondition[],
    sid: number,
    definitionRevision: number,
  ) => {
    try {
      return renderDraft({
        id,
        name: spec.name,
        format: spec.format,
        severity: spec.severity ?? 'medium',
        conditions,
        attack: spec.attack ?? [],
        description: spec.description ?? null,
        sid,
        definitionRevision,
      });
    } catch (err) {
      return invalid('conditions', err instanceof Error ? err.message : 'not expressible');
    }
  };

  const validateDraft = (spec: S.DraftSpec): S.DraftCondition[] => {
    text('name', spec.name, 1, 200);
    if (spec.description && [...spec.description].length > 2000)
      invalid('description', 'at most 2000 characters');
    const cluster = spec.source?.cluster ?? [];
    if (cluster.length > 1000) invalid('source.cluster', 'at most 1000 sessions');
    for (const id of cluster)
      if (!SESSION_ID.test(id) || !ctx.world.session(id))
        invalid('source.cluster', `no session ${id}`);
    const sessionId = spec.source?.session ?? null;
    const session = sessionId ? ctx.world.session(sessionId) : undefined;
    if (sessionId && !session) invalid('source.session', 'no such session');
    let conditions = spec.conditions ?? [];
    if (conditions.length === 0 && session) conditions = deriveConditions(session, spec.format);
    if (conditions.length === 0)
      invalid(
        'conditions',
        session ? 'no condition could be derived for this format' : '1 to 16 conditions',
      );
    if (conditions.length > 16) invalid('conditions', '1 to 16 conditions');
    conditions.forEach((c, i) => {
      const hasText = c.value !== undefined && c.value !== null;
      const hasHex = c.value_hex !== undefined && c.value_hex !== null;
      if (hasText === hasHex)
        invalid(`conditions.${i}.value`, 'exactly one of value and value_hex');
      if (hasHex && !/^([0-9a-fA-F]{2}\s*)+$/.test(c.value_hex ?? ''))
        invalid(`conditions.${i}.value_hex`, 'hexadecimal bytes');
      if (new TextEncoder().encode(c.value ?? c.value_hex ?? '').length > 1024)
        invalid(`conditions.${i}.value`, 'at most 1024 bytes');
    });
    return conditions;
  };

  const definitionOf = (spec: S.DraftSpec, conditions: S.DraftCondition[]) =>
    JSON.stringify([
      spec.format,
      spec.severity ?? 'medium',
      spec.name,
      conditions,
      spec.attack ?? [],
    ]);

  const putDraft = (spec: S.DraftSpec, by: string, at: number, previous?: S.DraftView) => {
    const conditions = validateDraft(spec);
    const id = previous?.id ?? typedId(rng, 'rdr');
    const sid = previous?.sid ?? (nextSid += 1);
    const changed =
      !previous ||
      definitionOf(spec, conditions) !==
        definitionOf(
          {
            format: previous.format,
            severity: previous.severity,
            name: previous.name,
            attack: previous.attack,
          },
          previous.conditions ?? [],
        );
    const definitionRevision = (previous?.definition_revision ?? 0) + (changed ? 1 : 0);
    const revision = (previous?.revision ?? 0) + 1;
    const view: S.DraftView = {
      id,
      name: spec.name,
      description: spec.description ?? null,
      format: spec.format,
      severity: spec.severity ?? 'medium',
      attack: [...(spec.attack ?? [])],
      conditions,
      source: { session: spec.source?.session ?? null, cluster: [...(spec.source?.cluster ?? [])] },
      rendered: renderOrRefuse(id, spec, conditions, sid, definitionRevision),
      sid,
      status: changed ? 'draft' : (previous?.status ?? 'draft'),
      definition_revision: definitionRevision,
      last_test: changed ? null : (previous?.last_test ?? null),
      export: previous?.export ?? null,
      created_at: previous?.created_at ?? iso(at),
      created_by: previous?.created_by ?? by,
      updated_at: iso(at),
      updated_by: by,
      revision,
      etag: etagFor(id, revision),
    };
    drafts.set(id, { view });
    return view;
  };

  const bumpDraft = (d: S.DraftView, patch: Partial<S.DraftView>): S.DraftView => {
    const revision = d.revision + 1;
    const view = { ...d, ...patch, revision, etag: etagFor(d.id, revision) };
    drafts.set(d.id, { view });
    return view;
  };

  const testResult = (d: S.DraftView): S.DraftTestResult => {
    const conditions = d.conditions ?? [];
    const cluster = new Set([
      ...(d.source?.session ? [d.source.session] : []),
      ...(d.source?.cluster ?? []),
    ]);
    const scanned = ctx.world.sessions.slice(0, 5000);
    if (!conditions.every(evaluable))
      return {
        cluster_size: cluster.size,
        true_positives: 0,
        false_positives: 0,
        false_positive_samples: [],
        sessions_scanned: scanned.length,
        passed: false,
        truncated: ctx.world.sessions.length > scanned.length,
      };
    let tp = 0;
    const fp: string[] = [];
    let fpCount = 0;
    for (const s of scanned) {
      if (!matchesSession(s, conditions)) continue;
      if (cluster.has(s.summary.id)) tp += 1;
      else {
        fpCount += 1;
        if (fp.length < 10) fp.push(s.summary.id);
      }
    }
    return {
      cluster_size: cluster.size,
      true_positives: tp,
      false_positives: fpCount,
      false_positive_samples: fp,
      sessions_scanned: scanned.length,
      passed: tp > 0 && fpCount === 0,
      truncated: ctx.world.sessions.length > scanned.length,
    };
  };

  const newJob = (
    kind: S.JobKind,
    objectId: string,
    objectRevision: number,
    by: string,
    complete: (view: S.JobView) => Partial<S.JobView>,
  ): S.JobView => {
    const id = typedId(rng, 'djb');
    const view: S.JobView = {
      id,
      kind,
      object_id: objectId,
      object_revision: objectRevision,
      state: 'running',
      submitted_at: iso(now),
      submitted_by: by,
      href: `/api/v1/detection/jobs/${id}`,
    };
    const record: JobRecord = { view, complete: null };
    record.complete = () => {
      record.view = {
        ...record.view,
        state: 'succeeded',
        finished_at: iso(now),
        ...complete(record.view),
      };
      record.complete = null;
    };
    jobs.set(id, record);
    return view;
  };

  // Seeded drafts: one tested (its cluster is every session it matches), one draft, one exported.
  const sessionWithUrl = ctx.world.sessions.find((s) => !s.hostile && s.facets.urls.length > 0);
  if (sessionWithUrl) {
    const url = sessionWithUrl.facets.urls[0] ?? '/';
    const conditions: S.DraftCondition[] = [{ field: 'http.uri', op: 'contains', value: url }];
    const cluster = ctx.world.sessions
      .slice(0, 5000)
      .filter((s) => matchesSession(s, conditions))
      .map((s) => s.summary.id)
      .filter((id) => id !== sessionWithUrl.summary.id)
      .slice(0, 1000);
    const tested = putDraft(
      {
        name: `Request to ${url.slice(0, 60)}`,
        format: 'sigma',
        severity: 'high',
        attack: ['T1190'],
        conditions,
        source: { session: sessionWithUrl.summary.id, cluster },
        description: 'Drafted from an exploit attempt.',
      },
      'user:detection-lead',
      now - 4 * DAY,
    );
    const job = newJob(
      'draft_test',
      tested.id,
      tested.definition_revision,
      'user:detection-lead',
      () => ({}),
    );
    const result = testResult(tested);
    jobs.set(job.id, {
      view: { ...job, state: 'succeeded', finished_at: iso(now - 4 * DAY), test: result },
      complete: null,
    });
    bumpDraft(tested, {
      status: result.passed ? 'tested' : 'draft',
      last_test: {
        definition_revision: tested.definition_revision,
        job: job.id,
        state: 'succeeded',
        result,
      },
    });
  }
  const hostileSession = ctx.world.hostileSessionIds[0];
  putDraft(
    {
      name: 'Hostile user agent (keep quoted)',
      format: 'suricata',
      severity: 'medium',
      conditions: [{ field: 'http.user_agent', op: 'contains', value: HOSTILE.crlf, nocase: true }],
      source: { session: hostileSession ?? null },
      attack: [],
    },
    'user:detection-lead',
    now - DAY,
  );
  putDraft(
    {
      name: 'Webshell marker in uploads',
      format: 'yara',
      severity: 'high',
      conditions: [{ field: 'file.content', value_hex: '3c 3f 70 68 70 20 40 65 76 61 6c' }],
      attack: ['T1505.003'],
    },
    'user:detection-lead',
    now - 6 * DAY,
  );

  const draftOf = (id: string): S.DraftView => {
    const d = drafts.get(id)?.view;
    if (!d) problem('not_found', 'no such draft');
    return d;
  };

  const alertOf = (id: string): S.AlertView => {
    const a = alerts.get(id);
    if (!a) problem('not_found', 'no such alert');
    return a;
  };
  const changeAlert = (
    req: { path: { id: string }; ifMatch: string | null },
    apply: (a: S.AlertView) => Partial<S.AlertView>,
  ) => {
    const a = alertOf(req.path.id);
    checkIfMatch(req, a.etag);
    const patch = apply(a);
    const revision = a.revision + 1;
    const next = { ...a, ...patch, revision, etag: etagFor(a.id, revision) };
    alerts.set(a.id, next);
    return { status: 200 as const, body: next, etag: next.etag };
  };

  const DRAFT_SPEC: ListSpec<S.DraftView> = {
    catalog: DRAFT_CATALOG,
    fields: {
      id: (d) => d.id,
      name: (d) => d.name,
      format: (d) => d.format,
      status: (d) => d.status,
      severity: (d) => d.severity ?? null,
      session: (d) => d.source?.session ?? null,
      created_by: (d) => d.created_by,
      created_at: (d) => d.created_at,
      updated_at: (d) => d.updated_at,
    },
    freeText: (d) => [d.name, d.description ?? ''],
    id: (d) => d.id,
  };

  const validateSuppression = (s: S.Suppression) => {
    text('name', s.name, 1, 200);
    text('reason', s.reason, 1, 1000);
    const t = Date.parse(s.expires_at);
    if (!(t > now && t <= now + 90 * DAY))
      invalid('expires_at', 'must be in the future and at most 90 days ahead');
    if (s.filter.trim() === '') invalid('filter', 'an empty filter would match every alert');
    const parsed = parseQuery(
      s.filter,
      ALERT_CATALOG.fields.map((f) => ({
        name: f.name,
        type: f.type,
        description: f.description,
        ...(f.values ? { values: f.values } : {}),
      })),
    );
    const errors = parsed.errors.filter((e) => e.severity === 'error');
    if (errors.length)
      problem('validation_failed', 'filter: invalid', {
        errors: errors.map((e) => ({
          location: 'body',
          field: 'filter',
          message: e.message,
          start: e.start,
          end: e.end,
        })),
      });
  };

  const validateScanner = (s: S.KnownScanner) => {
    text('name', s.name, 1, 200);
    text('reason', s.reason, 1, 1000);
    if (s.networks.length === 0) invalid('networks', 'at least one network');
    s.networks.forEach((n, i) => {
      if (!validNetwork(n))
        invalid(`networks.${i}`, 'an address or network, IPv4 at least /16, IPv6 at least /32');
    });
    if (s.reference) validateUrl(s.reference);
  };

  /** The alert engine's checks of a calendar (`rsh-alert` `CalendarSpec::validate`). */
  const validateCalendar = (c: S.MaintenanceCalendar) => {
    const at = /^([01]\d|2[0-3]):[0-5]\d(:[0-5]\d)?$/;
    if (!at.test(c.at)) invalid('calendar.at', 'expected a local time HH:MM or HH:MM:SS');
    const duration = durationMs(c.duration);
    if (duration === null || duration < MIN || duration > 7 * DAY)
      invalid('calendar.duration', 'must be between 1m and 7d');
    if (c.utc_offset && !/^[+-](0\d|1[0-8]):[0-5]\d$/.test(c.utc_offset))
      invalid('calendar.utc_offset', 'expected +HH:MM or -HH:MM, at most 18 hours');
    if ((c.months ?? []).some((m) => m < 1 || m > 12))
      invalid('calendar.months', 'months are 1 to 12');
    if ((c.days ?? []).some((d) => d === 0 || d < -31 || d > 31))
      invalid('calendar.days', 'days are 1 to 31 or -1 to -31');
    if ((c.nth ?? []).some((n) => n === 0 || n < -5 || n > 5))
      invalid('calendar.nth', 'nth is 1 to 5 or -1 to -5');
    if ((c.nth ?? []).length && !(c.weekdays ?? []).length)
      invalid('calendar.nth', 'nth needs weekdays');
  };

  const validateWindow = (w: S.MaintenanceWindow) => {
    text('reason', w.reason, 1, 1000);
    const start = Date.parse(w.start);
    const end = Date.parse(w.end);
    if (w.calendar) {
      if (w.repeat_every || w.until)
        invalid('calendar', 'a calendar window uses start and end as its period');
      if (!(end > start && end - start <= 366 * DAY))
        invalid('end', 'after the start, a period of at most 366 days');
      validateCalendar(w.calendar);
    } else if (!(end > start && end - start <= 7 * DAY))
      invalid('end', 'after the start, at most 7 days later');
    if (w.repeat_every && !w.until) invalid('until', 'required with `repeat_every`');
    if (w.until && !(Date.parse(w.until) > start && Date.parse(w.until) - start <= 366 * DAY))
      invalid('until', 'after the start, at most 366 days later');
    if (w.repeat_every && !/^\d+[dhw]$/.test(w.repeat_every))
      invalid('repeat_every', 'a duration such as `7d`');
    if (!(w.decoys?.length || w.sensors?.length || w.sensor_groups?.length))
      invalid('decoys', 'name at least one decoy, sensor or sensor group');
  };

  const validateRoute = (r: S.NotificationRoute) => {
    if (!ROUTE_NAME.test(r.name)) invalid('name', '1–64 characters of `a-z 0-9 _ -`');
    if (r.integration)
      invalid(
        'integration',
        'not used: the workers deliver through their own destination of this name',
      );
    if (r.channel === 'email') invalid('channel', 'no component sends alerts by e-mail');
    // The alert engine's bounds (`rsh-alert` `throttle::validate`).
    if (r.rate_limit) {
      if (r.rate_limit.max < 1) invalid('rate_limit.max', 'must be at least 1');
      const per = durationMs(r.rate_limit.per);
      if (per === null) invalid('rate_limit.per', 'a duration (`10m`)');
      else if (per < 1_000) invalid('rate_limit.per', 'must be at least 1s');
    }
    if (r.digest) {
      const every = durationMs(r.digest.every);
      if (every === null) invalid('digest.every', 'a duration (`1h`)');
      else if (every < MIN) invalid('digest.every', 'must be at least 1m');
    }
  };
  /** The workers' alert destinations, by name with their sink kind: those of the seeded routes. */
  const sinks = new Map(
    routes.all().map((r) => [r.spec.name, r.spec.channel === 'siem' ? 'intake' : r.spec.channel]),
  );
  const destinations = [...sinks.keys()];
  /**
   * The server's checks in its order (`check_reachable`): no other route has the name, and an
   * enabled route names a destination the workers deliver to, of a kind that carries it.
   */
  const checkReachable = (r: S.NotificationRoute, own?: string) => {
    if (routes.all().some((x) => x.id !== own && x.spec.name === r.name))
      invalid('name', 'another route has this name');
    if (r.enabled === false) return;
    const sink = sinks.get(r.name);
    if (!sink) invalid('name', 'no running worker delivers alerts to a destination of this name');
    const carries = r.channel === 'siem' ? ['intake', 'syslog'] : [r.channel as string];
    if (!carries.includes(sink))
      invalid('channel', `the workers' destination of this name is of kind \`${sink}\``);
  };
  // All silenced is worth a warning.
  const silencedWarning = () => {
    const disabled = new Set(
      routes
        .all()
        .filter((r) => r.spec.enabled === false)
        .map((r) => r.spec.name),
    );
    return destinations.every((n) => disabled.has(n))
      ? {
          warning:
            'no destination receives alerts: every alert destination of the running workers has a disabled route. Enable or delete one.',
        }
      : {};
  };

  const spec = <T>(
    catalog: S.FieldCatalog,
    extra: Record<string, (v: SpecView<T>) => unknown>,
    free: (v: SpecView<T>) => string[],
  ): ListSpec<SpecView<T>> => ({
    catalog,
    fields: { ...metaFields<T>(), ...extra } as ListSpec<SpecView<T>>['fields'],
    freeText: free,
    id: (v) => v.id,
  });

  const ruleSpec = spec<S.AlertRule>(
    RULE_CATALOG,
    {
      id: (v) => v.spec.id,
      version: (v) => v.spec.version,
      severity: (v) => v.spec.severity,
      enabled: (v) => v.spec.enabled ?? true,
      tag: (v) => v.spec.tags ?? [],
      exclusive: (v) => v.spec.exclusive ?? null,
    },
    (v) => [v.spec.title, v.spec.description ?? ''],
  );
  const routeSpec = spec<S.NotificationRoute>(
    ROUTE_CATALOG,
    {
      name: (v) => v.spec.name,
      channel: (v) => v.spec.channel,
      min_severity: (v) => v.spec.min_severity,
      integration: (v) => v.spec.integration ?? null,
      enabled: (v) => v.spec.enabled ?? true,
    },
    (v) => [v.spec.name],
  );
  const suppressionSpec = spec<S.Suppression>(
    SUPPRESSION_CATALOG,
    {
      name: (v) => v.spec.name,
      kind: (v) => v.spec.kind,
      expires_at: (v) => v.spec.expires_at,
      enabled: (v) => v.spec.enabled ?? true,
    },
    (v) => [v.spec.name, v.spec.reason],
  );
  const scannerSpec = spec<S.KnownScanner>(
    SCANNER_CATALOG,
    {
      name: (v) => v.spec.name,
      network: (v) => v.spec.networks,
      expires_at: (v) => v.spec.expires_at ?? null,
    },
    (v) => [v.spec.name, v.spec.reason],
  );
  const windowSpec = spec<S.MaintenanceWindow>(
    WINDOW_CATALOG,
    {
      decoy: (v) => v.spec.decoys ?? [],
      sensor: (v) => v.spec.sensors ?? [],
      sensor_group: (v) => v.spec.sensor_groups ?? [],
      start: (v) => v.spec.start,
      end: (v) => v.spec.end,
      until: (v) => v.spec.until ?? null,
    },
    (v) => [v.spec.reason],
  );
  const webhookSpec: ListSpec<S.WebhookView> = {
    catalog: WEBHOOK_CATALOG,
    fields: {
      id: (w) => w.id,
      name: (w) => w.name,
      url: (w) => w.url,
      event: (w) => w.events,
      enabled: (w) => w.enabled,
      created_at: (w) => w.created_at,
    },
    freeText: (w) => [w.name],
    id: (w) => w.id,
  };

  const webhookOf = (id: string) => {
    const w = webhooks.get(id);
    if (!w) problem('not_found', 'no such webhook');
    return w;
  };
  const validateWebhook = (w: S.WebhookSpec) => {
    text('name', w.name, 1, 200);
    validateUrl(w.url);
    if (w.events.length === 0) invalid('events', 'at least one event');
  };

  return {
    catalogs: {
      listAlerts: ALERT_CATALOG,
      listAlertRules: RULE_CATALOG,
      listNotificationRoutes: ROUTE_CATALOG,
      listWebhooks: WEBHOOK_CATALOG,
      listDeliveries: DELIVERY_CATALOG,
      listSuppressions: SUPPRESSION_CATALOG,
      listKnownScanners: SCANNER_CATALOG,
      listMaintenanceWindows: WINDOW_CATALOG,
      listRuleDrafts: DRAFT_CATALOG,
    },
    handlers: {
      // Alerts
      listAlerts: (req) => listPage(req, [...alerts.values()], ALERT_SPEC),
      getAlert: (req) => {
        const a = alertOf(req.path.id);
        return { status: 200, body: a, etag: a.etag };
      },
      acknowledgeAlert: (req) =>
        changeAlert(req, (a) => {
          if (a.status !== 'open') problem('conflict', 'only open alerts can be acknowledged');
          return {
            status: 'acknowledged',
            acknowledged_at: iso(now),
            acknowledged_by: who(req.principal),
          };
        }),
      assignAlert: (req) => {
        const assignee = req.body.assignee ?? null;
        if (
          assignee !== null &&
          (!assignee.startsWith('user:') || assignee.length > 300 || CONTROL.test(assignee))
        )
          invalid('assignee', 'a principal identifier `user:<subject>`');
        return changeAlert(req, (a) => {
          if (a.status === 'closed') problem('conflict', 'the alert is closed');
          return { assignee };
        });
      },
      linkAlertToCase: (req) => {
        if (!CASE_ID.test(req.body.case_id)) invalid('case_id', 'no such case');
        // One person cannot move an alert out of a case that keeps its evidence.
        const from = alertOf(req.path.id).case_id;
        const why = from && from !== req.body.case_id ? (ctx.caseHolds?.kept(from) ?? null) : null;
        if (why)
          problem(
            'conflict',
            `the alert is evidence of a case ${why} and stays linked to it; attach it to the ` +
              'other case as an item',
          );
        const answer = changeAlert(req, () => ({ case_id: req.body.case_id }));
        const found = cut.get(req.path.id);
        return found
          ? { ...answer, body: { ...answer.body, evidence_sessions: found.coverage } }
          : answer;
      },
      closeAlert: (req) => {
        if (req.body.comment && [...req.body.comment].length > 2000)
          invalid('comment', 'at most 2000 characters');
        return changeAlert(req, (a) => {
          if (a.status === 'closed') problem('conflict', 'the alert is already closed');
          return {
            status: 'closed',
            closed_at: iso(now),
            closed_by: who(req.principal),
            close_reason: req.body.reason,
            close_comment: req.body.comment ?? null,
          };
        });
      },

      // Rules
      listAlertRules: (req) => listPage(req, [...rules.values()].map(ruleView), ruleSpec),
      getAlertRule: (req) => {
        const r = rules.get(req.path.id);
        if (!r) problem('not_found', 'no such rule');
        return { status: 200, body: ruleView(r), etag: r.meta.etag };
      },
      createAlertRule: (req) => {
        validateRule(req.body);
        if (rules.has(req.body.id)) problem('already_exists', 'a rule with this id exists');
        const v = putRule(req.body, who(req.principal), now);
        return { status: 201, body: ruleView(v), etag: v.meta.etag };
      },
      replaceAlertRule: (req) => {
        const current = rules.get(req.path.id);
        if (!current) problem('not_found', 'no such rule');
        checkIfMatch(req, current.meta.etag);
        const next = { ...req.body, id: current.id };
        validateRule(next);
        if (next.version < current.spec.version) invalid('version', 'versions never decrease');
        if (logicOf(next) !== logicOf(current.spec) && next.version === current.spec.version)
          invalid('version', 'a logic change (`when`, kind, `dedup`) needs a version bump');
        const v = putRule(next, who(req.principal), now, current);
        return { status: 200, body: ruleView(v), etag: v.meta.etag };
      },
      deleteAlertRule: (req) => {
        const current = rules.get(req.path.id);
        if (!current) problem('not_found', 'no such rule');
        checkIfMatch(req, current.meta.etag);
        rules.delete(current.id);
        return { status: 204, body: undefined };
      },
      backtestAlertRule: (req) => {
        const rule = rules.get(req.path.id);
        if (!rule) problem('not_found', 'no such rule');
        const to = req.body.to ? Date.parse(req.body.to) : now;
        const from = req.body.from ? Date.parse(req.body.from) : to - 7 * DAY;
        if (!(from < to)) invalid('from', 'before `to`');
        if (to - from > 31 * DAY) invalid('from', 'a window of at most 31 days');
        if (to > now + MIN) invalid('to', 'not in the future');
        const view = newJob('rule_backtest', rule.id, rule.spec.version, who(req.principal), () => {
          const inWindow = ctx.world.sessions.filter(
            (s) => s.startedMs >= from && s.startedMs < to,
          );
          const scanned = inWindow.slice(0, 5000);
          const m = ruleMatcher(rule.spec.when);
          const matched = scanned.filter(m.test);
          const stateful = !!(
            rule.spec.threshold ||
            rule.spec.sequence ||
            rule.spec.absence ||
            rule.spec.first_seen
          );
          return {
            backtest: {
              approximate: m.approximate || stateful,
              events_scanned: scanned.reduce((n, s) => n + s.summary.transaction_count, 0),
              matches: matched.reduce((n, s) => n + s.summary.transaction_count, 0),
              sessions_matched: matched.length,
              samples: matched.slice(0, 10).map((s) => s.summary.id),
              truncated: inWindow.length > scanned.length,
            },
          };
        });
        return { status: 202, body: view };
      },
      getDetectionJob: (req) => {
        const job = jobs.get(req.path.id);
        if (!job) problem('not_found', 'no such job');
        const view = job.view;
        job.complete?.();
        return { status: 200, body: view };
      },

      // Notification routes
      listNotificationRoutes: (req) => {
        const warning = silencedWarning();
        return listPage(
          req,
          routes.all().map((v) => ({ ...routeView(v), ...warning })),
          routeSpec,
        );
      },
      getNotificationRoute: (req) => {
        const v = routes.get(req.path.id, 'route');
        return { status: 200, body: { ...routeView(v), ...silencedWarning() }, etag: v.meta.etag };
      },
      createNotificationRoute: (req) => {
        validateRoute(req.body);
        checkReachable(req.body);
        const v = routes.put(req.body, who(req.principal), now);
        return { status: 201, body: { ...routeView(v), ...silencedWarning() }, etag: v.meta.etag };
      },
      replaceNotificationRoute: (req) => {
        const cur = routes.get(req.path.id, 'route');
        checkIfMatch(req, cur.meta.etag);
        validateRoute(req.body);
        checkReachable(req.body, cur.id);
        const v = routes.put({ ...req.body, id: cur.id }, who(req.principal), now, cur);
        return { status: 200, body: { ...routeView(v), ...silencedWarning() }, etag: v.meta.etag };
      },
      deleteNotificationRoute: (req) => {
        const cur = routes.get(req.path.id, 'route');
        checkIfMatch(req, cur.meta.etag);
        routes.map.delete(cur.id);
        return { status: 204, body: undefined };
      },

      // Webhooks
      listWebhooks: (req) =>
        listPage(
          req,
          [...webhooks.values()].map((w) => w.view),
          webhookSpec,
        ),
      getWebhook: (req) => {
        const w = webhookOf(req.path.id);
        return { status: 200, body: w.view, etag: w.view.etag };
      },
      createWebhook: (req) => {
        validateWebhook(req.body);
        const { view, secret } = putWebhook(req.body, who(req.principal), now);
        return { status: 201, body: { ...view, secret }, etag: view.etag };
      },
      replaceWebhook: (req) => {
        const w = webhookOf(req.path.id);
        checkIfMatch(req, w.view.etag);
        validateWebhook(req.body);
        const { view } = putWebhook(req.body, who(req.principal), now, w.view);
        return { status: 200, body: view, etag: view.etag };
      },
      deleteWebhook: (req) => {
        const w = webhookOf(req.path.id);
        checkIfMatch(req, w.view.etag);
        webhooks.delete(w.view.id);
        return { status: 204, body: undefined };
      },
      rotateWebhookSecret: (req) => {
        const w = webhookOf(req.path.id);
        checkIfMatch(req, w.view.etag);
        const secret = newSecret();
        webhooks.set(w.view.id, { view: w.view, secret });
        const { view } = putWebhook(
          { ...w.view, min_severity: w.view.min_severity ?? null },
          who(req.principal),
          now,
          w.view,
        );
        return { status: 200, body: { ...view, secret }, etag: view.etag };
      },
      // Deliveries
      listDeliveries: (req) => listPage(req, [...deliveries.values()], deliverySpec),
      retryDelivery: (req) => {
        const d = deadLetter(req.path.id);
        const { dead: _given, ...rest } = d;
        const again = { ...rest, attempts: 0, next_at: iso(now) };
        deliveries.set(again.id, again);
        return { status: 202, body: again };
      },
      discardDelivery: (req) => {
        deliveries.delete(deadLetter(req.path.id).id);
        return { status: 204, body: undefined };
      },

      testWebhook: (req) => {
        const w = webhookOf(req.path.id);
        const delivery = queue({
          destination: w.view.id,
          event: 'ping',
          created_at: iso(now),
          attempts: 0,
          next_at: iso(now),
        });
        const ts = Math.floor(now / 1000);
        const body = JSON.stringify({ event: 'ping', webhook: w.view.id, sent_at: iso(now) });
        return {
          status: 202,
          body: {
            delivery: {
              id: delivery,
              event: 'ping',
              url: w.view.url,
              webhook: w.view.id,
              body,
              headers: [
                ['Content-Type', 'application/json'],
                ['RSH-Webhook-Id', w.view.id],
                ['RSH-Delivery-Id', delivery],
                ['RSH-Event', 'ping'],
                ['RSH-Timestamp', String(ts)],
                ['RSH-Signature', `v1=${fakeSha256(`${w.secret}:${ts}:${body}`)}`],
              ],
            },
          },
        };
      },

      // Suppressions
      listSuppressions: (req) =>
        listPage(req, suppressions.all().map(suppressionView), suppressionSpec),
      getSuppression: (req) => {
        const v = suppressions.get(req.path.id, 'suppression');
        return { status: 200, body: suppressionView(v), etag: v.meta.etag };
      },
      createSuppression: (req) => {
        validateSuppression(req.body);
        const v = suppressions.put(req.body, who(req.principal), now);
        return { status: 201, body: suppressionView(v), etag: v.meta.etag };
      },
      replaceSuppression: (req) => {
        const cur = suppressions.get(req.path.id, 'suppression');
        checkIfMatch(req, cur.meta.etag);
        validateSuppression(req.body);
        const v = suppressions.put({ ...req.body, id: cur.id }, who(req.principal), now, cur);
        return { status: 200, body: suppressionView(v), etag: v.meta.etag };
      },
      deleteSuppression: (req) => {
        const cur = suppressions.get(req.path.id, 'suppression');
        checkIfMatch(req, cur.meta.etag);
        suppressions.map.delete(cur.id);
        return { status: 204, body: undefined };
      },

      // Known scanners
      listKnownScanners: (req) => listPage(req, scanners.all().map(scannerView), scannerSpec),
      getKnownScanner: (req) => {
        const v = scanners.get(req.path.id, 'known scanner');
        return { status: 200, body: scannerView(v), etag: v.meta.etag };
      },
      addKnownScanner: (req) => {
        validateScanner(req.body);
        const v = scanners.put(req.body, who(req.principal), now);
        return { status: 201, body: scannerView(v), etag: v.meta.etag };
      },
      replaceKnownScanner: (req) => {
        const cur = scanners.get(req.path.id, 'known scanner');
        checkIfMatch(req, cur.meta.etag);
        validateScanner(req.body);
        const v = scanners.put({ ...req.body, id: cur.id }, who(req.principal), now, cur);
        return { status: 200, body: scannerView(v), etag: v.meta.etag };
      },
      deleteKnownScanner: (req) => {
        const cur = scanners.get(req.path.id, 'known scanner');
        checkIfMatch(req, cur.meta.etag);
        scanners.map.delete(cur.id);
        return { status: 204, body: undefined };
      },

      // Maintenance windows
      listMaintenanceWindows: (req) => listPage(req, windows.all().map(windowView), windowSpec),
      getMaintenanceWindow: (req) => {
        const v = windows.get(req.path.id, 'maintenance window');
        return { status: 200, body: windowView(v), etag: v.meta.etag };
      },
      createMaintenanceWindow: (req) => {
        validateWindow(req.body);
        const v = windows.put(req.body, who(req.principal), now);
        return { status: 201, body: windowView(v), etag: v.meta.etag };
      },
      replaceMaintenanceWindow: (req) => {
        const cur = windows.get(req.path.id, 'maintenance window');
        checkIfMatch(req, cur.meta.etag);
        validateWindow(req.body);
        const v = windows.put({ ...req.body, id: cur.id }, who(req.principal), now, cur);
        return { status: 200, body: windowView(v), etag: v.meta.etag };
      },
      deleteMaintenanceWindow: (req) => {
        const cur = windows.get(req.path.id, 'maintenance window');
        checkIfMatch(req, cur.meta.etag);
        windows.map.delete(cur.id);
        return { status: 204, body: undefined };
      },

      // Rule drafts
      listRuleDrafts: (req) =>
        listPage(
          req,
          [...drafts.values()].map((d) => d.view),
          DRAFT_SPEC,
        ),
      getRuleDraft: (req) => {
        const d = draftOf(req.path.id);
        return { status: 200, body: d, etag: d.etag };
      },
      draftRule: (req) => {
        const d = putDraft(req.body, who(req.principal), now);
        return { status: 201, body: d, etag: d.etag };
      },
      replaceRuleDraft: (req) => {
        const cur = draftOf(req.path.id);
        checkIfMatch(req, cur.etag);
        const d = putDraft(req.body, who(req.principal), now, cur);
        return { status: 200, body: d, etag: d.etag };
      },
      deleteRuleDraft: (req) => {
        const cur = draftOf(req.path.id);
        checkIfMatch(req, cur.etag);
        drafts.delete(cur.id);
        return { status: 204, body: undefined };
      },
      testRuleDraft: (req) => {
        const cur = draftOf(req.path.id);
        checkIfMatch(req, cur.etag);
        const job = newJob(
          'draft_test',
          cur.id,
          cur.definition_revision,
          who(req.principal),
          () => {
            const d = draftOf(cur.id);
            const result = testResult(d);
            if (d.definition_revision === cur.definition_revision)
              bumpDraft(d, {
                status: result.passed ? 'tested' : 'draft',
                last_test: {
                  definition_revision: d.definition_revision,
                  job: job.id,
                  state: 'succeeded',
                  result,
                },
              });
            return { test: result };
          },
        );
        bumpDraft(cur, {
          last_test: {
            definition_revision: cur.definition_revision,
            job: job.id,
            state: 'running',
          },
        });
        return { status: 202, body: job };
      },
      exportRuleDraft: (req) => {
        const cur = draftOf(req.path.id);
        checkIfMatch(req, cur.etag);
        const passed =
          cur.last_test?.definition_revision === cur.definition_revision &&
          cur.last_test.result?.passed === true;
        if (!passed)
          problem(
            'conflict',
            'only a definition that passed its test can be exported; test it first',
          );
        const sha256 = fakeSha256(cur.rendered);
        const ext = cur.format === 'sigma' ? 'yml' : cur.format === 'suricata' ? 'rules' : 'yar';
        const job = newJob(
          'draft_export',
          cur.id,
          cur.definition_revision,
          who(req.principal),
          () => {
            const receipt: S.ExportReceipt = {
              location: `rules/${cur.format}/${cur.id}.${ext}`,
              revision: fakeSha256(`${cur.id}:${cur.definition_revision}`).slice(0, 40),
              sha256,
            };
            const d = draftOf(cur.id);
            bumpDraft(d, {
              status: 'exported',
              export: {
                definition_revision: cur.definition_revision,
                job: job.id,
                sha256,
                receipt,
              },
            });
            return { export: receipt };
          },
        );
        return { status: 202, body: job };
      },
    },
  };
});
