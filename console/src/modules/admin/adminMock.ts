/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `admin` API module, following `crates/rsh-api/src/modules/admin/` and
 * `crates/rsh-api/src/audit.rs`: API keys (token shown once), named grants, the hash-chained
 * audit log, integrations with write-only secrets, retention with floors, single sign-on
 * settings, two-person administrative changes, backups (202 records), the licence register, and
 * the pipeline maintenance of `crates/rsh-api/src/modules/admin/pipeline.rs` (roll-up rebuilds,
 * quarantined events by reason code).
 * Data is illustrative: `.example` names, documentation addresses, time from `ctx.now`.
 */

import {
  checkIfMatch,
  etagFor,
  fakeSha256,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockHandlers,
  type MockPrincipal,
  type ModuleMock,
} from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { labelledId } from '@/api/mock/world';
import { ROLE_MATRIX } from '@/api/generated/meta';
import type * as S from '@/api/schemas';
import {
  ADMIN_CHANGE_CATALOG,
  API_KEY_CATALOG,
  AUDIT_CATALOG,
  BACKUP_CATALOG,
  GRANT_CATALOG,
  INTEGRATION_CATALOG,
  LICENCE_CATALOG,
} from './catalog';
import { APPROVAL_MAX_TTL_SECONDS, APPROVAL_TTL_SECONDS } from './approvalsMock';

/** Identifiers of seeded records that other seeded records name (the audit history, SSO). */
function seededIds(seed: number) {
  return {
    soarKey: labelledId(`${seed}:api-key:soar-enrichment`, 'key'),
    intelGrant: labelledId(`${seed}:grant:intel-cleartext`, 'grt'),
    ssoChange: labelledId(`${seed}:admin-change:sso-initial`, 'apv'),
  };
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** `api_key_max_lifetime` and `grant_max_lifetime` defaults (crates/rsh-api/src/config.rs). */
export const API_KEY_MAX_DAYS = 365;
export const GRANT_MAX_DAYS = 30;
/** Retention floors (docs/06 §8; `RetentionFloors::default`). */
export const RETENTION_FLOORS: S.RetentionFloors = {
  events_hot_days: 90,
  events_total_days: 395,
  credentials_days: 90,
  captures_days: 30,
  internal_events_days: 395,
  source_rollup_days: 395,
  aggregates_days: 1825,
  staging_days: 1,
  case_legal_days: 395,
};
export const AUDIT_MIN_DAYS = 395;
/** Widest roll-up rebuild, days (`MAX_REBUILD_DAYS`, `admin/pipeline.rs` of the API). */
export const MAX_REBUILD_DAYS = 31;
/** Most quarantined events listed (`MAX_QUARANTINES`), and the default (`listQuarantines`). */
export const MAX_QUARANTINES = 500;
const DEFAULT_QUARANTINES = 100;
/** `RetentionPolicy::default` (crates/rsh-store/src/retention.rs). */
export const DEFAULT_RETENTION: S.RetentionSettings = {
  events_hot_days: 90,
  events_total_days: 395,
  events_cold_volume: null,
  internal_events_days: null,
  credentials_days: 90,
  aggregates_days: 1825,
  source_rollup_days: 395,
  captures_days: 30,
  case_legal_days: 395,
  audit_min_days: 395,
  staging_days: 1,
  objects_transition: null,
  downsample_lag_hours: 48,
};

const ZERO_HASH = '0'.repeat(64);
const SECRET_WORDS = ['password', 'passwd', 'secret', 'token', 'key', 'credential'];
const NAME_OK = /^[a-z][a-z0-9_]{0,63}$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

function invalid(field: string, message: string, code: S.ErrorCode = 'validation_failed'): never {
  problem(code, message, { errors: [{ location: 'body', field, message }] });
}

function textOk(field: string, s: string, min: number, max: number): void {
  const n = [...s].length;
  if (n < min || n > max || CONTROL.test(s))
    invalid(field, `${min} to ${max} characters, no control characters`);
}

function requireHuman(p: MockPrincipal | null): string {
  // The mock's principals are people (the development sign-in); API keys never reach it.
  return p?.id ?? 'unknown';
}

// --- Role matrix helpers (crates/rsh-api/src/authz/mod.rs) --------------------------------

const RANK: Record<S.Mode, number> = { direct: 3, two_person: 2, named_grant: 1 };

function bestRank(roles: readonly S.Role[], permission: S.Permission): number {
  const row = ROLE_MATRIX.find((r) => r.permission === permission);
  let best = 0;
  for (const role of roles) {
    const m = row?.roles[role];
    if (m) best = Math.max(best, RANK[m]);
  }
  return best;
}

/** Permissions `roles` would give that `creator` does not hold at least as strongly. */
export function escalations(creator: readonly S.Role[], roles: readonly S.Role[]): S.Permission[] {
  return ROLE_MATRIX.filter((row) => {
    const wanted = bestRank(roles, row.permission);
    return wanted > 0 && wanted > bestRank(creator, row.permission);
  }).map((row) => row.permission);
}

/** Permissions some role holds only through a named grant (`needs_grant_somewhere`). */
export const GRANTABLE: readonly S.Permission[] = ROLE_MATRIX.filter((row) =>
  Object.values(row.roles).includes('named_grant'),
).map((row) => row.permission);

function credentialState(expiresAt: string, revokedAt: string | null | undefined, now: number) {
  if (revokedAt) return 'revoked' as const;
  return Date.parse(expiresAt) <= now ? ('expired' as const) : ('active' as const);
}

function expiry(field: string, at: string | null | undefined, maxDays: number, now: number) {
  const limit = now + maxDays * DAY;
  const t = at ? Date.parse(at) : limit;
  if (!Number.isFinite(t) || t <= now || t > limit)
    invalid(field, `must be in the future and at most ${maxDays} days ahead`, 'policy_violation');
  return iso(t);
}

// --- Pipeline maintenance (crates/rsh-api/src/modules/admin/pipeline.rs) ----------------------

/** Start of the UTC day holding `t` (`day_floor`). */
const dayFloor = (t: number) => Math.floor(t / DAY) * DAY;
/** End of the UTC day holding `t` (exclusive), or `t` itself at midnight (`day_ceil`). */
const dayCeil = (t: number) => (dayFloor(t) === t ? t : dayFloor(t) + DAY);

type QuarantineShape = Omit<S.QuarantineView, 'quarantined_at' | 'payload_sha256'>;

/**
 * Quarantined events (the pipeline's `quarantines` rows), newest first: reason codes of the
 * ingest stage, the bus position, and the payload's digest and length (the payload itself stays
 * in the dead-letter stream). Absent optional fields are omitted, as the API serialises them.
 */
function seedQuarantines(seed: number, now: number): S.QuarantineView[] {
  const json: QuarantineShape = {
    stage: 'ingest',
    code: 'malformed_json',
    detail: 'expected value at line 1 column 1',
    subject: 'rsh.events.http',
    stream: 'EVENTS',
    producer: 'farm-edge-01',
    payload_len: 214,
  };
  const schema: QuarantineShape = {
    stage: 'ingest',
    code: 'schema_mismatch',
    detail: 'at @timestamp: invalid type: integer `5`, expected a string',
    subject: 'rsh.events.ssh',
    stream: 'EVENTS',
    producer: 'farm-edge-02',
    payload_len: 17,
  };
  // Attacker bytes quoted by the parser's message: text, never markup.
  const hostileJson: QuarantineShape = {
    ...json,
    detail: `expected \`,\` or \`}\` at line 1 column 88 near ${HOSTILE.markup}`,
    payload_len: 4_310,
  };
  const oversize: QuarantineShape = {
    stage: 'ingest',
    code: 'oversize',
    detail: '2097152 bytes, limit 1048576',
    subject: 'rsh.events.http',
    stream: 'EVENTS',
    producer: 'farm-edge-03',
    payload_len: 2_097_152,
  };
  const dataset: QuarantineShape = {
    stage: 'ingest',
    code: 'unknown_dataset',
    detail: 'at event.dataset: unknown dataset',
    subject: 'rsh.events.smtp',
    stream: 'EVENTS',
    payload_len: 903,
  };
  const version: QuarantineShape = {
    stage: 'ingest',
    code: 'unsupported_schema_version',
    detail: 'Rsh-Schema-Version 2 is not read by this build',
    subject: 'rsh.events.ftp',
    producer: 'farm-lab-01',
    payload_len: 1_204,
  };
  // Newest first; malformed JSON is the most frequent reason.
  const pattern = [json, schema, json, hostileJson, json, oversize, schema, json, dataset, json];
  return Array.from({ length: 30 }, (_, i) => {
    const shape = i === 17 ? version : (pattern[i % pattern.length] ?? json);
    return {
      ...shape,
      quarantined_at: iso(now - (i * 137 + 11) * MINUTE),
      ...(shape.stream ? { stream_sequence: 884_102 - i * 37 } : {}),
      payload_sha256: fakeSha256(`${seed}:quarantine:${i}`),
    };
  });
}

/** Quarantined events per reason code, most frequent first (`quarantine_codes`). */
function quarantineCodes(events: readonly S.QuarantineView[]): S.QuarantineCode[] {
  const counts = new Map<string, number>();
  for (const q of events) counts.set(q.code, (counts.get(q.code) ?? 0) + 1);
  return [...counts]
    .map(([code, count]) => ({ code, count }))
    .sort((a, b) => b.count - a.count || a.code.localeCompare(b.code));
}

function queryProblem(field: string, message: string): never {
  problem('invalid_parameter', `${field}: ${message}`, {
    errors: [{ location: 'query', field, message }],
  });
}

// --- Audit log -----------------------------------------------------------------------------

export interface AuditInput {
  action: string;
  route: string;
  principal: MockPrincipal | null;
  object?: S.AuditObject;
  permission?: S.Permission;
  mode?: S.Mode;
  approval?: string;
  grant?: string;
  outcome?: S.AuditOutcome;
  status?: number;
  error?: string;
  detail?: Record<string, unknown>;
}

/** The hash-chained audit log of the mock: each record carries the hash of the previous one. */
export interface AuditTrail {
  readonly records: S.AuditRecord[];
  append(input: AuditInput, at?: number): S.AuditRecord;
}

export function auditTrail(ctx: MockContext): AuditTrail {
  const rng = ctx.rng('admin-audit');
  const records: S.AuditRecord[] = [];
  const raw = (
    input: Omit<AuditInput, 'principal'> & { actor: S.AuditActor; source?: string },
    at: number,
  ) => {
    const seq = records.length + 1;
    const prev = records[records.length - 1]?.hash ?? ZERO_HASH;
    const id = typedId(rng, 'aud');
    const rec: S.AuditRecord = {
      id,
      seq,
      at: iso(at),
      prev_hash: prev,
      hash: fakeSha256(`${prev}:${seq}:${id}:${input.action}`),
      request_id: `req_${rng.id(20)}`,
      actor: input.actor,
      action: input.action,
      route: input.route,
      outcome: input.outcome ?? 'success',
      status: input.status ?? 200,
      source: input.source ?? '198.51.100.24',
      ...(input.object ? { object: input.object } : {}),
      ...(input.permission ? { permission: input.permission } : {}),
      ...(input.mode ? { mode: input.mode } : {}),
      ...(input.approval ? { approval: input.approval } : {}),
      ...(input.grant ? { grant: input.grant } : {}),
      ...(input.error ? { error: input.error } : {}),
      ...(input.detail ? { detail: input.detail } : {}),
      ...(input.outcome === undefined || input.outcome === 'success'
        ? {
            before: input.object ? fakeSha256(`before:${id}`) : null,
            after: input.object ? fakeSha256(`after:${id}`) : null,
          }
        : {}),
    };
    records.push(rec);
    return rec;
  };

  // Seeded history (fictional colleagues, documentation addresses).
  const people: S.AuditActor[] = [
    { id: 'dev-soc.lead', kind: 'user', name: 'Soc Lead', roles: ['admin'] },
    { id: 'dev-second.admin', kind: 'user', name: 'Second Admin', roles: ['admin'] },
    { id: 'dev-deception.lead', kind: 'user', name: 'Deception Lead', roles: ['deception'] },
    { id: 'dev-auditor.one', kind: 'user', name: 'Auditor One', roles: ['auditor'] },
  ];
  // The key and the grant the history names are seeded ones (`seededIds`), so they open.
  const keyId = seededIds(ctx.seed).soarKey;
  const key: S.AuditActor = {
    id: keyId,
    kind: 'api_key',
    api_key: keyId,
    owner: 'dev-soc.lead',
    name: 'soar-enrichment',
    roles: ['viewer'],
  };
  const actions: readonly [string, string, S.Permission][] = [
    ['searchSessions', 'GET /api/v1/sessions', 'data.read'],
    ['getSession', 'GET /api/v1/sessions/{id}', 'data.read'],
    ['downloadObject', 'GET /api/v1/objects/{sha256}', 'evidence.download'],
    ['createApiKey', 'POST /api/v1/admin/api-keys', 'admin.manage'],
    ['replaceIntegration', 'PUT /api/v1/admin/integrations/{id}', 'admin.manage'],
    ['createApproval', 'POST /api/v1/approvals', 'decoys.expose'],
    ['approveApproval', 'POST /api/v1/approvals/{id}/approve', 'decoys.expose'],
    ['listAuditRecords', 'GET /api/v1/admin/audit', 'audit.read'],
    ['runSessionAction', 'POST /api/v1/sessions/{id}/actions/{action}', 'feeds.publish'],
  ];
  const start = ctx.now - 7 * DAY;
  const n = 140;
  for (let i = 0; i < n; i++) {
    const at = start + Math.floor(((i + rng.next()) * 7 * DAY) / n);
    const [action, route, permission] = rng.pick(actions);
    const actor = action === 'searchSessions' && rng.chance(0.4) ? key : rng.pick(people);
    const denied = rng.chance(0.08);
    raw(
      {
        action,
        route,
        actor,
        permission,
        mode: permission === 'decoys.expose' ? 'two_person' : 'direct',
        outcome: denied ? 'denied' : 'success',
        status: denied ? 403 : action.startsWith('create') ? 201 : 200,
        ...(denied ? { error: 'forbidden' } : {}),
        source: `198.51.100.${rng.int(10, 200)}`,
        ...(action.startsWith('create') || action.startsWith('replace')
          ? {
              object: {
                kind: action.replace(/^(create|replace)/, '').toLowerCase(),
                id: typedId(rng, 'obj'),
              },
            }
          : {}),
      },
      at,
    );
  }
  // A reveal under a named grant, with attacker-supplied text in its detail.
  raw(
    {
      action: 'revealCredential',
      route: 'POST /api/v1/credentials/{id}/reveal',
      actor: { id: 'dev-intel.analyst', kind: 'user', name: HOSTILE.markup, roles: ['intel'] },
      permission: 'credentials.cleartext',
      mode: 'named_grant',
      grant: seededIds(ctx.seed).intelGrant,
      object: { kind: 'credential', id: typedId(rng, 'crd') },
      detail: { principal: HOSTILE.sqlInjection, user_agent: HOSTILE.crlf },
      source: '203.0.113.77',
    },
    ctx.now - 90 * MINUTE,
  );

  return {
    records,
    append: (input, at = ctx.now) => {
      const p = input.principal;
      return raw(
        {
          ...input,
          actor: p
            ? { id: p.id, kind: 'user', name: p.displayName, roles: [...p.roles] }
            : { id: 'anonymous', kind: 'anonymous', roles: [] },
        },
        Math.max(at, Date.parse(records[records.length - 1]?.at ?? iso(0))),
      );
    },
  };
}

const AUDIT_SPEC: ListSpec<S.AuditRecord> = {
  catalog: AUDIT_CATALOG,
  fields: {
    seq: (r) => r.seq,
    at: (r) => r.at,
    id: (r) => r.id,
    request_id: (r) => r.request_id,
    actor: (r) => r.actor.id,
    actor_kind: (r) => r.actor.kind,
    source: (r) => r.source ?? null,
    action: (r) => r.action,
    route: (r) => r.route,
    permission: (r) => r.permission ?? null,
    grant: (r) => r.grant ?? null,
    approval: (r) => r.approval ?? null,
    object_kind: (r) => r.object?.kind ?? null,
    object_id: (r) => r.object?.id ?? null,
    outcome: (r) => r.outcome,
    status: (r) => r.status ?? null,
    error: (r) => r.error ?? null,
  },
  freeText: (r) => [r.action, r.actor.name ?? ''],
  id: (r) => r.id,
};

// --- Integrations ------------------------------------------------------------------------

function endpointProblem(kind: S.IntegrationKind, e: string): string | null {
  let rest: string;
  let tls = false;
  if (e.startsWith('https://')) rest = e.slice(8);
  else if (e.startsWith('tls://')) {
    rest = e.slice(6);
    tls = true;
  } else return '`https://` (or `tls://` for syslog to a SIEM)';
  if (tls && kind !== 'siem') return '`tls://` is for syslog to a SIEM only';
  if (/[?#@\s]/.test(rest) || CONTROL.test(rest))
    return 'no user information, query, fragment or spaces: a URL with a credential is a secret';
  const slash = rest.indexOf('/');
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  if (tls && slash >= 0) return '`tls://host:port` takes no path';
  const m = /^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$/.exec(authority);
  if (!m || !m[1]) return 'a host name or address';
  if (m[2] !== undefined) {
    const port = Number(m[2]);
    if (port < 1 || port > 65_535) return 'a port between 1 and 65535';
  } else if (tls) return '`tls://host:port` needs a port';
  return null;
}

const namesSecret = (n: string) =>
  n.split('_').some((seg) => SECRET_WORDS.includes(seg)) ||
  ['apikey', 'passwd', 'password', 'secret', 'token'].some((w) => n.includes(w));

function validateIntegration(spec: S.IntegrationSpec): void {
  textOk('name', spec.name, 1, 100);
  if (spec.endpoint !== null && spec.endpoint !== undefined) {
    const p = endpointProblem(spec.kind, spec.endpoint);
    if (p) invalid('endpoint', p);
  }
  const settings = spec.settings ?? {};
  if (Object.keys(settings).length > 32) invalid('settings', 'at most 32 settings');
  for (const [k, v] of Object.entries(settings)) {
    if (!NAME_OK.test(k)) invalid('settings', 'names match `[a-z][a-z0-9_]{0,63}`');
    if (namesSecret(k))
      invalid(`settings.${k}`, 'this names a secret: put it in `secrets` (write-only)');
    if ([...v].length > 512 || CONTROL.test(v))
      invalid(`settings.${k}`, 'at most 512 characters, no control characters');
  }
  const secrets = spec.secrets ?? {};
  if (Object.keys(secrets).length > 16) invalid('secrets', 'at most 16 secrets');
  for (const [k, v] of Object.entries(secrets)) {
    if (!NAME_OK.test(k)) invalid('secrets', 'names match `[a-z][a-z0-9_]{0,63}`');
    // The message never repeats the value.
    if (v !== null && (v.length === 0 || new TextEncoder().encode(v).length > 8192))
      invalid(`secrets.${k}`, '1 to 8192 bytes, or null to remove');
  }
}

const forwarding = (i: S.IntegrationView) => i.enabled && i.forward_audit;

const INTEGRATION_SPEC: ListSpec<S.IntegrationView> = {
  catalog: INTEGRATION_CATALOG,
  fields: {
    id: (i) => i.id,
    name: (i) => i.name,
    kind: (i) => i.kind,
    enabled: (i) => i.enabled,
    forward_audit: (i) => i.forward_audit,
    updated_at: (i) => i.updated_at,
  },
  freeText: (i) => [i.name],
  id: (i) => i.id,
};

// --- Retention and single sign-on ----------------------------------------------------------

export function retentionProblems(s: S.RetentionSettings): S.FieldProblem[] {
  const p: S.FieldProblem[] = [];
  const bad = (field: string, message: string) => p.push({ location: 'body', field, message });
  for (const name of [
    'events_hot_days',
    'events_total_days',
    'credentials_days',
    'source_rollup_days',
    'captures_days',
    'case_legal_days',
    'staging_days',
    'downsample_lag_hours',
  ] as const) {
    const v = s[name];
    if (v !== undefined && (v === 0 || v > 36_500)) bad(name, 'between 1 and 36500');
  }
  if (s.events_hot_days > s.events_total_days) bad('events_hot_days', 'at most events_total_days');
  if (s.credentials_days > s.events_total_days)
    bad('credentials_days', 'at most events_total_days');
  const internal = s.internal_events_days;
  if (
    internal !== null &&
    internal !== undefined &&
    (internal === 0 || internal > s.events_total_days)
  )
    bad('internal_events_days', 'between 1 and events_total_days');
  const agg = s.aggregates_days;
  if (agg !== null && agg !== undefined && (agg === 0 || agg > 36_500))
    bad('aggregates_days', 'between 1 and 36500, or absent to keep');
  if (s.audit_min_days < AUDIT_MIN_DAYS || s.audit_min_days > 36_500)
    bad('audit_min_days', 'the audit log is kept at least 395 days (13 months)');
  const vol = s.events_cold_volume;
  if (vol !== null && vol !== undefined && !/^[a-z_][a-z0-9_]{0,62}$/.test(vol))
    bad('events_cold_volume', '1 to 63 of `a-z0-9_`, not starting with a digit');
  const t = s.objects_transition;
  if (t) {
    if (t.days === 0 || t.days > 36_500) bad('objects_transition.days', 'between 1 and 36500');
    if (!/^[A-Z_]{1,64}$/.test(t.storage_class))
      bad('objects_transition.storage_class', '1 to 64 of `A-Z_`');
  }
  return p;
}

/** Fields below their floor (`below_floor`); an absent period is the longest. */
export function belowFloor(s: S.RetentionSettings, f = RETENTION_FLOORS): string[] {
  return (
    [
      'events_hot_days',
      'events_total_days',
      'credentials_days',
      'captures_days',
      'internal_events_days',
      'source_rollup_days',
      'aggregates_days',
      'staging_days',
      'case_legal_days',
    ] as const
  ).filter((k) => {
    const v = s[k];
    return v !== null && v !== undefined && v < f[k];
  });
}

/** Whether any period of `now` is shorter than in `before` (`Periods::shorter_than`). */
export function shorterPeriods(now: S.RetentionSettings, before: S.RetentionSettings): boolean {
  return (
    [
      'events_total_days',
      'internal_events_days',
      'credentials_days',
      'aggregates_days',
      'source_rollup_days',
      'captures_days',
      'case_legal_days',
    ] as const
  ).some((k) => {
    const a = now[k];
    const b = before[k];
    return a !== null && a !== undefined && (b === null || b === undefined || a < b);
  });
}

/**
 * What a pass under `next` would delete where `current` is what has been applied: the data
 * between the two periods. Recordings are never counted, as no component records them for
 * expiry, and roll-ups are aggregates the server does not count.
 */
export function wouldDelete(
  next: S.RetentionSettings,
  current: S.RetentionSettings,
): S.RetentionCounts {
  const gone = (a: number | null | undefined, b: number | null | undefined) =>
    Math.max(0, (b ?? current.events_total_days) - (a ?? next.events_total_days));
  const events = gone(next.events_total_days, current.events_total_days);
  const credentials = gone(next.credentials_days, current.credentials_days);
  const internal = gone(next.internal_events_days, current.internal_events_days);
  return {
    events: events * 4_100 + credentials * 37 + internal * 12,
    credential_records: credentials * 21,
    captures: 0,
    more: false,
  };
}

function ssoProblems(s: S.SsoSettings): S.FieldProblem[] {
  const p: S.FieldProblem[] = [];
  const bad = (field: string, message: string) => p.push({ location: 'body', field, message });
  if (!/^https:\/\/[^\s?#@]+$/.test(s.issuer)) bad('issuer', 'an `https://` URL');
  if (s.audiences.length === 0) bad('audiences', 'at least one audience');
  if (!s.role_map.some((m) => m.role === 'admin'))
    bad('role_map', 'at least one group must map to `admin`');
  if (s.role_map.some((m) => m.group.trim() === '')) bad('role_map', 'group names are not empty');
  return p;
}

// --- The module --------------------------------------------------------------------------

interface Rec<T> {
  value: T;
  revision: number;
}

export interface AdminMock {
  handlers: MockHandlers;
  catalogs: NonNullable<ModuleMock['catalogs']>;
}

export function adminMock(ctx: MockContext, audit: AuditTrail): AdminMock {
  const rng = ctx.rng('admin');
  const now = ctx.now;
  const by = (p: MockPrincipal | null) => p?.id ?? 'unknown';
  const log = (
    p: MockPrincipal | null,
    action: string,
    route: string,
    object?: S.AuditObject,
    extra: Partial<AuditInput> = {},
  ) =>
    audit.append({
      action,
      route,
      principal: p,
      permission: 'admin.manage',
      mode: 'direct',
      object,
      ...extra,
    });

  // API keys -------------------------------------------------------------------------------
  type KeyRec = Omit<S.ApiKeyView, 'etag' | 'revision' | 'state'>;
  const keys = new Map<string, Rec<KeyRec>>();
  const keyView = ({ value, revision }: Rec<KeyRec>): S.ApiKeyView => ({
    ...value,
    state: credentialState(value.expires_at, value.revoked_at, now),
    revision,
    etag: etagFor(value.id, revision),
  });
  const ids = seededIds(ctx.seed);
  const seedKey = (k: Omit<KeyRec, 'id'>, revision = 1, given?: string) => {
    const id = given ?? typedId(rng, 'key');
    keys.set(id, { value: { ...k, id }, revision });
  };
  seedKey(
    {
      name: 'soar-enrichment',
      description: 'SOAR playbook: session lookup',
      roles: ['viewer'],
      owner: 'dev-soc.lead',
      created_at: iso(now - 40 * DAY),
      expires_at: iso(now + 140 * DAY),
      last_used_at: iso(now - 12 * MINUTE),
      last_used_from: '198.51.100.40',
    },
    1,
    ids.soarKey,
  );
  seedKey({
    name: 'siem-pull',
    description: 'SIEM pulls alerts every minute',
    roles: ['analyst'],
    owner: 'dev-second.admin',
    created_at: iso(now - 90 * DAY),
    expires_at: iso(now + 20 * DAY),
    last_used_at: iso(now - 1 * MINUTE),
    last_used_from: '198.51.100.41',
  });
  seedKey({
    name: HOSTILE.markup,
    description: HOSTILE.formula,
    roles: ['viewer'],
    owner: 'dev-soc.lead',
    created_at: iso(now - 10 * DAY),
    expires_at: iso(now + 50 * DAY),
  });
  seedKey(
    {
      name: 'old-ticketing-sync',
      description: 'Replaced by the ticketing integration',
      roles: ['viewer'],
      owner: 'dev-soc.lead',
      created_at: iso(now - 200 * DAY),
      expires_at: iso(now + 100 * DAY),
      revoked_at: iso(now - 30 * DAY),
      revoked_by: 'dev-second.admin',
    },
    2,
  );
  seedKey({
    name: 'ci-fleet-apply',
    description: 'Fleet definitions applied from the pipeline',
    roles: ['deception'],
    owner: 'dev-deception.lead',
    created_at: iso(now - 400 * DAY),
    expires_at: iso(now - 35 * DAY),
    last_used_at: iso(now - 36 * DAY),
    last_used_from: '192.0.2.15',
  });
  const KEY_SPEC: ListSpec<S.ApiKeyView> = {
    catalog: API_KEY_CATALOG,
    fields: {
      id: (k) => k.id,
      name: (k) => k.name,
      role: (k) => k.roles,
      owner: (k) => k.owner,
      created_at: (k) => k.created_at,
      expires_at: (k) => k.expires_at,
      last_used_at: (k) => k.last_used_at ?? null,
      revoked_at: (k) => k.revoked_at ?? null,
    },
    freeText: (k) => [k.name, k.description ?? ''],
    id: (k) => k.id,
  };
  const loadKey = (id: string) => {
    const k = keys.get(id);
    if (!k) problem('not_found', 'no such API key');
    return k;
  };

  // Named grants ---------------------------------------------------------------------------
  type GrantRec = Omit<S.GrantView, 'etag' | 'revision' | 'state'>;
  const grants = new Map<string, Rec<GrantRec>>();
  const grantView = ({ value, revision }: Rec<GrantRec>): S.GrantView => ({
    ...value,
    state: credentialState(value.expires_at, value.revoked_at, now),
    revision,
    etag: etagFor(value.id, revision),
  });
  const seedGrant = (g: Omit<GrantRec, 'id'>, revision = 1, given?: string) => {
    const id = given ?? typedId(rng, 'grt');
    grants.set(id, { value: { ...g, id }, revision });
  };
  seedGrant(
    {
      principal: 'user:dev-intel.analyst',
      permission: 'credentials.cleartext',
      reason: 'CASE-212: check reuse of the leaked VPN password',
      created_by: 'dev-soc.lead',
      created_at: iso(now - 2 * HOUR),
      expires_at: iso(now + 6 * HOUR),
    },
    1,
    ids.intelGrant,
  );
  seedGrant({
    principal: 'user:dev-second.admin',
    permission: 'credentials.cleartext',
    reason: `Directory match review ${HOSTILE.bidiFileName}`,
    created_by: 'dev-soc.lead',
    created_at: iso(now - 3 * DAY),
    expires_at: iso(now - 2 * DAY),
  });
  seedGrant(
    {
      principal: 'user:dev-intel.analyst',
      permission: 'credentials.cleartext',
      reason: 'Granted by mistake',
      created_by: 'dev-second.admin',
      created_at: iso(now - 6 * DAY),
      expires_at: iso(now + 10 * DAY),
      revoked_at: iso(now - 6 * DAY + 10 * MINUTE),
      revoked_by: 'dev-second.admin',
    },
    2,
  );
  const GRANT_SPEC: ListSpec<S.GrantView> = {
    catalog: GRANT_CATALOG,
    fields: {
      id: (g) => g.id,
      principal: (g) => g.principal,
      permission: (g) => g.permission,
      reason: (g) => g.reason,
      created_by: (g) => g.created_by,
      created_at: (g) => g.created_at,
      expires_at: (g) => g.expires_at,
      revoked_at: (g) => g.revoked_at ?? null,
    },
    freeText: (g) => [g.reason],
    id: (g) => g.id,
  };
  const loadGrant = (id: string) => {
    const g = grants.get(id);
    if (!g) problem('not_found', 'no such grant');
    return g;
  };

  // Integrations ---------------------------------------------------------------------------
  const integrations = new Map<string, S.IntegrationView>();
  const secretState = (who: string, at: number): S.SecretState => ({
    set: true,
    updated_at: iso(at),
    updated_by: who,
  });
  const seedIntegration = (
    v: Omit<S.IntegrationView, 'id' | 'etag' | 'revision' | 'created_at' | 'updated_at'> & {
      age: number;
    },
  ) => {
    const id = typedId(rng, 'int');
    const { age, ...rest } = v;
    integrations.set(id, {
      ...rest,
      id,
      created_at: iso(now - age),
      updated_at: iso(now - age / 2),
      revision: 1,
      etag: etagFor(id, 1),
    });
  };
  seedIntegration({
    name: 'SIEM intake',
    kind: 'siem',
    enabled: true,
    forward_audit: true,
    endpoint: 'https://siem.soc.example:8088/services/collector',
    settings: { index: 'rshoney', sourcetype: 'rshoney:alert' },
    secrets: { hec_token: secretState('dev-soc.lead', now - 30 * DAY) },
    created_by: 'dev-soc.lead',
    updated_by: 'dev-soc.lead',
    age: 60 * DAY,
  });
  seedIntegration({
    name: 'SOC chat channel',
    kind: 'chat',
    enabled: true,
    forward_audit: false,
    endpoint: 'https://chat.soc.example/hooks/decoys',
    settings: { channel: 'decoy-alerts' },
    secrets: { webhook_secret: secretState('dev-second.admin', now - 9 * DAY) },
    created_by: 'dev-second.admin',
    updated_by: 'dev-second.admin',
    age: 20 * DAY,
  });
  seedIntegration({
    name: HOSTILE.markup,
    kind: 'webhook',
    enabled: false,
    forward_audit: false,
    endpoint: 'https://hooks.partner.example/rshoney',
    settings: { note: HOSTILE.template },
    secrets: {},
    created_by: 'dev-soc.lead',
    updated_by: 'dev-soc.lead',
    age: 5 * DAY,
  });
  seedIntegration({
    name: 'Ticketing',
    kind: 'ticketing',
    enabled: true,
    forward_audit: false,
    endpoint: 'https://tickets.soc.example/api',
    settings: { project: 'SOC' },
    secrets: { api_token: secretState('dev-soc.lead', now - 50 * DAY) },
    created_by: 'dev-soc.lead',
    updated_by: 'dev-soc.lead',
    age: 80 * DAY,
  });
  /** Where forwarding stands, by integration (the server's `audit_cursor`). */
  const cursors = new Map<string, S.ForwardingStatus>();
  const siem = [...integrations.values()].find((i) => i.forward_audit)?.id;
  if (siem)
    cursors.set(
      siem,
      ctx.hasFault('audit_log_broken')
        ? {
            last_seq: 4_790,
            sent_at: iso(now - 3 * HOUR),
            failures: 0,
            problem:
              'the chain does not continue at record 4791: a reset that accepts the break ' +
              'there sends it and what follows',
            stopped: true,
            broken_at: 4_791,
          }
        : { last_seq: 4_812, sent_at: iso(now - 40_000), failures: 0, stopped: false },
    );
  /** A destination as `getIntegration` and `listIntegrations` serve it. */
  const withForwarding = (i: S.IntegrationView): S.IntegrationView => {
    const at = i.forward_audit ? cursors.get(i.id) : undefined;
    return at ? { ...i, audit_forwarding: at } : i;
  };
  const loadIntegration = (id: string) => {
    const i = integrations.get(id);
    if (!i) problem('not_found', 'no such integration');
    return i;
  };
  const putIntegration = (
    spec: S.IntegrationSpec,
    who: string,
    current: S.IntegrationView | null,
  ): S.IntegrationView => {
    const id = current?.id ?? typedId(rng, 'int');
    const merged = new Map(Object.entries(current?.secrets ?? {}));
    for (const [k, v] of Object.entries(spec.secrets ?? {})) {
      if (v === null) merged.delete(k);
      else merged.set(k, secretState(who, now));
    }
    const secrets: Record<string, S.SecretState> = Object.fromEntries(merged);
    if (Object.keys(secrets).length > 16) invalid('secrets', 'at most 16 secrets');
    const revision = (current?.revision ?? 0) + 1;
    const v: S.IntegrationView = {
      id,
      name: spec.name,
      kind: spec.kind,
      enabled: spec.enabled ?? true,
      forward_audit: spec.forward_audit ?? false,
      endpoint: spec.endpoint ?? null,
      settings: { ...(spec.settings ?? {}) },
      secrets,
      created_at: current?.created_at ?? iso(now),
      created_by: current?.created_by ?? who,
      updated_at: iso(now),
      updated_by: who,
      revision,
      etag: etagFor(id, revision),
    };
    integrations.set(id, v);
    return v;
  };
  const approvalNeeded = (what: string): never =>
    problem(
      'approval_required',
      `${what} of an integration that forwards the audit log takes two people: request it with \`requestAdminChange\` (kind \`audit_forwarding\`)`,
    );

  // Retention ------------------------------------------------------------------------------
  let retention: Rec<{
    settings: S.RetentionSettings;
    updated_at: string | null;
    updated_by: string | null;
    approval: string | null;
  }> = {
    value: {
      settings: { ...DEFAULT_RETENTION },
      updated_at: null,
      updated_by: null,
      approval: null,
    },
    revision: 0,
  };
  // A server that applies no retention runs no pass and keeps none.
  let lastPass: S.RetentionPassView | null = ctx.hasCapability('retention')
    ? {
        finished_at: iso(now - 25 * MINUTE),
        counted_only: false,
        counts: { events: 1_843, credential_records: 212, captures: 0, more: false },
        held: true,
        problems: [],
      }
    : null;
  /** The pass a change wakes: it only counts when a period got shorter. */
  const passAfter = (before: S.RetentionSettings, after: S.RetentionSettings) => {
    if (!ctx.hasCapability('retention')) return;
    const counted = shorterPeriods(after, before);
    lastPass = {
      finished_at: iso(now),
      counted_only: counted,
      counts: counted
        ? wouldDelete(after, before)
        : { events: 0, credential_records: 0, captures: 0, more: false },
      held: true,
      problems: [],
    };
  };
  ctx.caseLegalDays = () => retention.value.settings.case_legal_days ?? 395;
  /** The server's own words (`not_covered` in its `settings.rs`). */
  const notCovered: S.NotCovered[] = [
    {
      what: 'captures',
      reason:
        'no component registers session recordings yet: `captures_days` deletes none, a legal ' +
        'hold does not lock them and an erasure does not find them; they are kept',
    },
  ];
  const retentionView = (): S.RetentionView => ({
    settings: retention.value.settings,
    enforced:
      ctx.hasCapability('retention') &&
      lastPass !== null &&
      !lastPass.counted_only &&
      !lastPass.counts.more &&
      lastPass.problems.length === 0,
    floors: RETENTION_FLOORS,
    revision: retention.revision,
    etag: etagFor('retention', retention.revision),
    ...(retention.value.updated_at ? { updated_at: retention.value.updated_at } : {}),
    ...(retention.value.updated_by ? { updated_by: retention.value.updated_by } : {}),
    ...(retention.value.approval ? { approval: retention.value.approval } : {}),
    ...(lastPass ? { last_pass: lastPass } : {}),
    not_covered: notCovered,
  });

  // Single sign-on ---------------------------------------------------------------------------
  let sso: Rec<{
    settings: S.SsoSettings;
    updated_at: string;
    updated_by: string;
    approval: string;
  }> = {
    value: {
      settings: {
        issuer: 'https://login.soc.example/realms/soc',
        audiences: ['rshoney-api'],
        groups_claim: 'groups',
        role_map: [
          { group: 'soc-admins', role: 'admin' },
          { group: 'soc-analysts', role: 'analyst' },
          { group: 'cti-team', role: 'intel' },
          { group: 'detection-eng', role: 'detection' },
          { group: 'deception-eng', role: 'deception' },
          { group: 'internal-audit', role: 'auditor' },
          { group: 'soc-readers', role: 'viewer' },
        ],
        console_client_id: 'rshoney-console',
        cli_client_id: 'rshoney-cli',
        scopes: ['openid', 'profile', 'email', 'groups'],
        clock_skew_seconds: 60,
        jwks_uri: null,
      },
      updated_at: iso(now - 45 * DAY),
      updated_by: 'dev-second.admin',
      // The executed change request that set these settings (seeded below).
      approval: ids.ssoChange,
    },
    revision: 1,
  };
  const ssoView = (): S.SsoView => ({
    configured: true,
    settings: sso.value.settings,
    updated_at: sso.value.updated_at,
    updated_by: sso.value.updated_by,
    approval: sso.value.approval,
    revision: sso.revision,
    etag: etagFor('sso', sso.revision),
  });

  // Administrative changes -----------------------------------------------------------------
  type ChangeRec = Omit<S.AdminChangeView, 'etag' | 'revision'>;
  const changes = new Map<string, Rec<ChangeRec>>();
  const effectiveChange = (r: ChangeRec): S.ApprovalStatus =>
    (r.status === 'pending' || r.status === 'approved') && now >= Date.parse(r.expires_at)
      ? 'expired'
      : r.status;
  const changeView = ({ value, revision }: Rec<ChangeRec>): S.AdminChangeView => ({
    ...value,
    status: effectiveChange(value),
    revision,
    etag: etagFor(value.id, revision),
  });
  const currentRevision = (c: S.AdminChange): number | null => {
    switch (c.kind) {
      case 'sso_settings':
        return sso.revision;
      case 'retention':
        return retention.revision;
      case 'audit_forwarding':
        return integrations.get(c.integration)?.revision ?? null;
      case 'legal_hold_release':
        return ctx.caseHolds?.revision(c.case_id) ?? null;
    }
  };
  const checkChange = (c: S.AdminChange): number => {
    switch (c.kind) {
      case 'sso_settings': {
        const p = ssoProblems(c.settings).map((e) => ({
          ...e,
          field: `change.settings.${e.field}`,
        }));
        if (p.length) problem('validation_failed', 'the settings do not validate', { errors: p });
        return sso.revision;
      }
      case 'retention': {
        const p = retentionProblems(c.settings).map((e) => ({
          ...e,
          field: `change.settings.${e.field}`,
        }));
        if (p.length) problem('validation_failed', 'the settings do not validate', { errors: p });
        return retention.revision;
      }
      case 'audit_forwarding': {
        const i = integrations.get(c.integration);
        if (!i) invalid('change.integration', 'no such integration');
        if (!forwarding(i))
          invalid(
            'change.integration',
            'this integration does not forward the audit log: change it directly',
          );
        return i.revision;
      }
      case 'legal_hold_release': {
        const revision = ctx.caseHolds?.revision(c.case_id) ?? null;
        if (revision === null) invalid('change.case_id', 'no case with a legal hold');
        return revision;
      }
    }
  };
  const seedChange = (
    change: S.AdminChange,
    reason: string,
    requestedBy: string,
    ago: number,
    status: S.ApprovalStatus,
    extra: Partial<ChangeRec> = {},
    staleBy = 0,
    given?: string,
  ) => {
    const id = given ?? typedId(rng, 'apv');
    changes.set(id, {
      value: {
        id,
        change,
        reason,
        status,
        base_revision: Math.max(0, (currentRevision(change) ?? 0) - staleBy),
        requested_by: requestedBy,
        requested_at: iso(now - ago),
        expires_at: iso(now - ago + APPROVAL_TTL_SECONDS * 1000),
        ...extra,
      },
      revision: status === 'pending' ? 1 : 2,
    });
  };
  const siemId = [...integrations.values()].find((i) => i.kind === 'siem')?.id ?? '';
  // The change that set the current single sign-on settings (the settings name it).
  seedChange(
    { kind: 'sso_settings', settings: sso.value.settings },
    'Initial single sign-on configuration',
    'dev-second.admin',
    45 * DAY + 2 * HOUR,
    'executed',
    {
      decided_by: 'dev-soc.lead',
      decided_at: iso(now - 45 * DAY - HOUR),
      executed_by: 'dev-second.admin',
      executed_at: sso.value.updated_at,
    },
    1,
    ids.ssoChange,
  );
  seedChange(
    { kind: 'retention', settings: { ...DEFAULT_RETENTION, captures_days: 14 } },
    'Privacy review: keep packet captures two weeks only',
    'dev-second.admin',
    3 * HOUR,
    'pending',
  );
  seedChange(
    { kind: 'audit_forwarding', integration: siemId, operation: 'disable_forwarding' },
    `SIEM migration window ${HOSTILE.markup}`,
    'dev-soc.lead',
    5 * HOUR,
    'pending',
  );
  seedChange(
    {
      kind: 'sso_settings',
      settings: {
        ...sso.value.settings,
        role_map: [...sso.value.settings.role_map, { group: 'soc-oncall', role: 'analyst' }],
      },
    },
    'Map the on-call group to the analyst role',
    'dev-second.admin',
    8 * HOUR,
    'approved',
    { decided_by: 'dev-soc.lead', decided_at: iso(now - 7 * HOUR), comment: 'Checked with IAM' },
    1,
  );
  seedChange(
    { kind: 'retention', settings: { ...DEFAULT_RETENTION, events_hot_days: 60 } },
    'Cut hot storage cost',
    'dev-soc.lead',
    4 * DAY,
    'rejected',
    {
      decided_by: 'dev-second.admin',
      decided_at: iso(now - 4 * DAY + HOUR),
      comment: 'Below the 90-day investigation window',
    },
  );
  const loadChange = (id: string) => {
    const c = changes.get(id);
    if (!c) problem('not_found', 'no such change request');
    return c;
  };
  const CHANGE_SPEC: ListSpec<S.AdminChangeView> = {
    catalog: ADMIN_CHANGE_CATALOG,
    fields: {
      id: (c) => c.id,
      // The stored status (expiry is evaluated when read).
      status: (c) => changes.get(c.id)?.value.status ?? c.status,
      kind: (c) => c.change.kind,
      requested_by: (c) => c.requested_by,
      requested_at: (c) => c.requested_at,
      expires_at: (c) => c.expires_at,
    },
    freeText: (c) => [c.reason],
    id: (c) => c.id,
  };
  const saveChange = (cur: Rec<ChangeRec>, next: ChangeRec) => {
    const rec = { value: next, revision: cur.revision + 1 };
    changes.set(next.id, rec);
    return changeView(rec);
  };
  const decideChange = (
    id: string,
    p: MockPrincipal | null,
    approve: boolean,
    comment: string | null | undefined,
  ) => {
    const me = requireHuman(p);
    if (comment !== null && comment !== undefined) textOk('comment', comment, 0, 1000);
    const cur = loadChange(id);
    if (cur.value.requested_by === me)
      problem(
        'self_approval_forbidden',
        'a second person decides; withdraw your own request with `cancelAdminChange`',
        { approvalId: id },
      );
    if (cur.value.status !== 'pending')
      problem('approval_not_pending', `the request is ${cur.value.status}`, { approvalId: id });
    if (now >= Date.parse(cur.value.expires_at)) {
      changes.set(id, { value: { ...cur.value, status: 'expired' }, revision: cur.revision + 1 });
      problem('approval_expired', 'the request has expired', { approvalId: id });
    }
    const view = saveChange(cur, {
      ...cur.value,
      status: approve ? 'approved' : 'rejected',
      decided_by: me,
      decided_at: iso(now),
      ...(comment?.trim() ? { comment: comment.trim() } : {}),
    });
    log(
      p,
      approve ? 'approveAdminChange' : 'rejectAdminChange',
      `POST /api/v1/admin/changes/{id}/${approve ? 'approve' : 'reject'}`,
      { kind: 'admin_change', id },
      { approval: id },
    );
    return { status: 200 as const, body: view, etag: view.etag };
  };
  const applyChange = (r: ChangeRec, who: string) => {
    const c = r.change;
    switch (c.kind) {
      case 'sso_settings':
        sso = {
          value: { settings: c.settings, updated_at: iso(now), updated_by: who, approval: r.id },
          revision: sso.revision + 1,
        };
        return;
      case 'retention':
        passAfter(retention.value.settings, c.settings);
        retention = {
          value: { settings: c.settings, updated_at: iso(now), updated_by: who, approval: r.id },
          revision: retention.revision + 1,
        };
        return;
      case 'legal_hold_release':
        ctx.caseHolds?.lift(c.case_id, who);
        return;
      case 'audit_forwarding': {
        const i = integrations.get(c.integration);
        if (!i) return;
        if (c.operation === 'delete') {
          integrations.delete(i.id);
          return;
        }
        const next = {
          ...i,
          ...(c.operation === 'disable_forwarding' ? { forward_audit: false } : { enabled: false }),
          updated_at: iso(now),
          updated_by: who,
          revision: i.revision + 1,
          etag: etagFor(i.id, i.revision + 1),
        };
        integrations.set(i.id, next);
      }
    }
  };

  // Backups ----------------------------------------------------------------------------------
  const backups = new Map<string, Rec<Omit<S.BackupView, 'etag' | 'revision'>>>();
  const backupView = ({ value, revision }: Rec<Omit<S.BackupView, 'etag' | 'revision'>>) => ({
    ...value,
    revision,
    etag: etagFor(value.id, revision),
  });
  const seedBackup = (
    scope: S.BackupScope,
    ago: number,
    progress: S.BackupProgress,
    note: string | null = null,
  ) => {
    const id = typedId(rng, 'bak');
    backups.set(id, {
      value: {
        id,
        scope,
        note,
        progress,
        requested_at: iso(now - ago),
        requested_by: 'dev-soc.lead',
        updated_at: iso(now - ago + 20 * MINUTE),
      },
      revision: 3,
    });
  };
  const succeeded = (id: string, size: number): S.BackupProgress => ({
    state: 'succeeded',
    location: `objects://backups/${id}.tar.zst`,
    sha256: fakeSha256(`backup:${id}`),
    size_bytes: size,
  });
  seedBackup('full', 6 * DAY, succeeded('weekly-full', 48_318_221_312), 'Weekly full backup');
  seedBackup('state_store', 3 * DAY, {
    state: 'failed',
    failure: 'object store unavailable: retry later',
  });
  seedBackup('audit_log', 1 * DAY, succeeded('audit-daily', 1_204_118_528), HOSTILE.terminalEscape);
  /** The runner (illustrative): a queued backup reads as succeeded once someone looks again. */
  const progressOnRead = (id: string) => {
    const b = backups.get(id);
    if (!b || b.value.progress.state !== 'queued') return;
    backups.set(id, {
      value: {
        ...b.value,
        progress: succeeded(id, 3_221_225_472),
        updated_at: iso(now),
      },
      revision: b.revision + 1,
    });
  };
  const BACKUP_SPEC: ListSpec<S.BackupView> = {
    catalog: BACKUP_CATALOG,
    fields: {
      id: (b) => b.id,
      scope: (b) => b.scope,
      state: (b) => b.progress.state,
      requested_by: (b) => b.requested_by,
      requested_at: (b) => b.requested_at,
    },
    freeText: (b) => [b.note ?? ''],
    id: (b) => b.id,
  };

  // Licences ---------------------------------------------------------------------------------
  const licences = new Map<string, S.LicenceView>();
  const putLicence = (
    spec: S.Licence,
    who: string,
    current: S.LicenceView | null,
  ): S.LicenceView => {
    const id = current?.id ?? spec.id ?? typedId(rng, 'lic');
    const revision = (current?.meta.revision ?? 0) + 1;
    const v: S.LicenceView = {
      id,
      spec: { ...spec, id, images: spec.images ?? [], lab_only: spec.lab_only ?? false },
      meta: {
        created_at: current?.meta.created_at ?? iso(now),
        created_by: current?.meta.created_by ?? who,
        updated_at: iso(now),
        updated_by: who,
        revision,
        etag: etagFor(id, revision),
      },
    };
    licences.set(id, v);
    return v;
  };
  const validateLicence = (l: S.Licence) => {
    textOk('vendor', l.vendor, 1, 100);
    textOk('product', l.product, 1, 100);
    if (l.versions !== null && l.versions !== undefined) textOk('versions', l.versions, 1, 100);
    if ((l.images ?? []).length > 100) invalid('images', 'at most 100');
    textOk('entitlement_ref', l.entitlement_ref, 1, 200);
    if (l.note !== null && l.note !== undefined) textOk('note', l.note, 0, 1000);
    if (l.max_instances === 0) invalid('max_instances', 'at least 1, or absent');
  };
  for (const [i, l] of (
    [
      {
        vendor: 'Example Networks',
        product: 'Edge VPN appliance',
        versions: '9.1–9.4',
        entitlement_ref: 'CR-2026-0141',
        max_instances: 6,
        lab_only: false,
        images: [fakeSha256('image:vpn-9.4')],
        expires_at: iso(now + 200 * DAY),
        note: 'Evaluation licence for decoy use, signed by procurement',
      },
      {
        vendor: 'Example Mail Systems',
        product: 'Webmail server',
        versions: '15.2',
        entitlement_ref: 'CR-2025-0907',
        max_instances: 2,
        lab_only: true,
        images: [fakeSha256('image:mail-15.2')],
        expires_at: iso(now + 12 * DAY),
        note: null,
      },
      {
        vendor: 'Example Data Corp',
        product: HOSTILE.markup,
        versions: null,
        entitlement_ref: HOSTILE.formula,
        max_instances: null,
        lab_only: true,
        images: [],
        expires_at: null,
        note: HOSTILE.bidiFileName,
      },
    ] satisfies S.Licence[]
  ).entries()) {
    const v = putLicence(l, i === 0 ? 'dev-soc.lead' : 'dev-second.admin', null);
    licences.set(v.id, v);
  }
  const LICENCE_SPEC: ListSpec<S.LicenceView> = {
    catalog: LICENCE_CATALOG,
    fields: {
      id: (l) => l.id,
      vendor: (l) => l.spec.vendor,
      product: (l) => l.spec.product,
      image: (l) => l.spec.images ?? [],
      lab_only: (l) => l.spec.lab_only ?? false,
      expires_at: (l) => l.spec.expires_at ?? null,
      updated_at: (l) => l.meta.updated_at,
    },
    freeText: (l) => [l.spec.product, l.spec.vendor],
    id: (l) => l.id,
  };
  const loadLicence = (id: string) => {
    const l = licences.get(id);
    if (!l) problem('not_found', 'no such licence');
    return l;
  };

  // Pipeline maintenance -------------------------------------------------------------------
  const quarantined = seedQuarantines(ctx.seed, now);

  // Handlers ---------------------------------------------------------------------------------
  const handlers: MockHandlers = {
    // API keys
    listApiKeys: (req) => listPage(req, [...keys.values()].map(keyView), KEY_SPEC),
    getApiKey: (req) => {
      const v = keyView(loadKey(req.path.id));
      return { status: 200, body: v, etag: v.etag };
    },
    createApiKey: (req) => {
      const me = requireHuman(req.principal);
      const b = req.body;
      textOk('name', b.name, 1, 100);
      if (b.description !== null && b.description !== undefined)
        textOk('description', b.description, 0, 1000);
      if (b.roles.length === 0) invalid('roles', 'at least one role');
      const over = escalations(req.principal?.roles ?? [], b.roles);
      if (over.length)
        problem(
          'policy_violation',
          `the roles would give permissions you do not hold: ${over.join(', ')}`,
        );
      const expires_at = expiry('expires_at', b.expires_at, API_KEY_MAX_DAYS, now);
      const id = typedId(rng, 'key');
      const rec: Rec<KeyRec> = {
        value: {
          id,
          name: b.name,
          description: b.description ?? null,
          roles: [...b.roles],
          owner: me,
          created_at: iso(now),
          expires_at,
        },
        revision: 1,
      };
      keys.set(id, rec);
      const view = keyView(rec);
      log(
        req.principal,
        'createApiKey',
        'POST /api/v1/admin/api-keys',
        { kind: 'api_key', id },
        {
          status: 201,
          detail: { name: b.name, roles: b.roles, expires_at },
        },
      );
      return {
        status: 201,
        body: { ...view, token: `rshk_${id.slice(4)}_${rng.id(43)}` },
        etag: view.etag,
      };
    },
    revokeApiKey: (req) => {
      const cur = loadKey(req.path.id);
      checkIfMatch(req, etagFor(cur.value.id, cur.revision));
      if (!cur.value.revoked_at) {
        keys.set(cur.value.id, {
          value: { ...cur.value, revoked_at: iso(now), revoked_by: by(req.principal) },
          revision: cur.revision + 1,
        });
        log(
          req.principal,
          'revokeApiKey',
          'DELETE /api/v1/admin/api-keys/{id}',
          {
            kind: 'api_key',
            id: cur.value.id,
          },
          { status: 204 },
        );
      }
      return { status: 204, body: undefined };
    },

    // Named grants
    listGrants: (req) => listPage(req, [...grants.values()].map(grantView), GRANT_SPEC),
    getGrant: (req) => {
      const v = grantView(loadGrant(req.path.id));
      return { status: 200, body: v, etag: v.etag };
    },
    createGrant: (req) => {
      const me = requireHuman(req.principal);
      const b = req.body;
      const sub = b.principal.startsWith('user:') ? b.principal.slice(5) : '';
      if (sub.length === 0 || sub.length > 255 || !/^[\x21-\x7e]+$/.test(sub))
        invalid('principal', '`user:<subject>`, 1–255 visible characters');
      if (b.principal === me || sub === me)
        problem('self_approval_forbidden', 'nobody grants themselves');
      if (!GRANTABLE.includes(b.permission))
        problem('policy_violation', `\`${b.permission}\` is not given through named grants`);
      textOk('reason', b.reason, 3, 1000);
      const expires_at = expiry('expires_at', b.expires_at, GRANT_MAX_DAYS, now);
      const id = typedId(rng, 'grt');
      const rec: Rec<GrantRec> = {
        value: {
          id,
          principal: b.principal,
          permission: b.permission,
          reason: b.reason,
          created_at: iso(now),
          created_by: me,
          expires_at,
        },
        revision: 1,
      };
      grants.set(id, rec);
      const view = grantView(rec);
      log(
        req.principal,
        'createGrant',
        'POST /api/v1/admin/grants',
        { kind: 'grant', id },
        {
          status: 201,
          detail: { principal: b.principal, permission: b.permission },
        },
      );
      return { status: 201, body: view, etag: view.etag };
    },
    revokeGrant: (req) => {
      const cur = loadGrant(req.path.id);
      checkIfMatch(req, etagFor(cur.value.id, cur.revision));
      if (!cur.value.revoked_at) {
        grants.set(cur.value.id, {
          value: { ...cur.value, revoked_at: iso(now), revoked_by: by(req.principal) },
          revision: cur.revision + 1,
        });
        log(
          req.principal,
          'revokeGrant',
          'DELETE /api/v1/admin/grants/{id}',
          {
            kind: 'grant',
            id: cur.value.id,
          },
          { status: 204 },
        );
      }
      return { status: 204, body: undefined };
    },

    // Audit log
    listAuditRecords: (req) => listPage(req, audit.records, AUDIT_SPEC),
    getAuditRecord: (req) => {
      const r = audit.records.find((x) => x.id === req.path.id);
      if (!r) problem('not_found', 'no such audit record');
      return { status: 200, body: r };
    },

    // Integrations
    listIntegrations: (req) =>
      listPage(req, [...integrations.values()].map(withForwarding), INTEGRATION_SPEC),
    getIntegration: (req) => {
      const v = withForwarding(loadIntegration(req.path.id));
      return { status: 200, body: v, etag: v.etag };
    },
    resetAuditForwarding: (req) => {
      textOk('reason', req.body.reason, 1, 500);
      const i = loadIntegration(req.path.id);
      if (!forwarding(i)) problem('conflict', 'this integration does not forward the audit log');
      const before = cursors.get(i.id);
      let accepted = [...(before?.accepted_breaks ?? [])];
      const at = req.body.accept_break_at;
      if (at !== null && at !== undefined) {
        if (before?.broken_at !== at)
          problem(
            'conflict',
            'forwarding has not stopped at a break at that record: see `broken_at`',
          );
        accepted = accepted.filter((seq) => seq !== at);
        if (accepted.length >= 100)
          problem('conflict', 'too many breaks of this log were accepted already');
        accepted.push(at);
      }
      log(
        req.principal,
        'integrations.audit_forwarding.reset',
        'POST /api/v1/admin/integrations/{id}/audit-forwarding/reset',
        { kind: 'integration', id: i.id },
        {
          detail: {
            reason: req.body.reason.trim(),
            accept_break_at: at ?? null,
            was: before ?? null,
          },
        },
      );
      // The log goes again from its first record.
      cursors.set(i.id, {
        last_seq: 0,
        failures: 0,
        stopped: false,
        ...(accepted.length ? { accepted_breaks: accepted } : {}),
      });
      const v = withForwarding(i);
      return { status: 200, body: v, etag: v.etag };
    },
    createIntegration: (req) => {
      validateIntegration(req.body);
      const v = putIntegration(req.body, by(req.principal), null);
      log(
        req.principal,
        'createIntegration',
        'POST /api/v1/admin/integrations',
        {
          kind: 'integration',
          id: v.id,
        },
        { status: 201, detail: { secrets: Object.keys(req.body.secrets ?? {}) } },
      );
      return { status: 201, body: v, etag: v.etag };
    },
    replaceIntegration: (req) => {
      const cur = loadIntegration(req.path.id);
      checkIfMatch(req, cur.etag);
      validateIntegration(req.body);
      if (forwarding(cur)) {
        if (!((req.body.enabled ?? true) && (req.body.forward_audit ?? false)))
          approvalNeeded('Turning off audit forwarding');
        if ((req.body.endpoint ?? null) !== (cur.endpoint ?? null))
          approvalNeeded('Pointing elsewhere the audit forwarding');
      }
      const v = putIntegration(req.body, by(req.principal), cur);
      log(
        req.principal,
        'replaceIntegration',
        'PUT /api/v1/admin/integrations/{id}',
        {
          kind: 'integration',
          id: v.id,
        },
        { detail: { secrets: Object.keys(req.body.secrets ?? {}) } },
      );
      return { status: 200, body: v, etag: v.etag };
    },
    deleteIntegration: (req) => {
      const cur = loadIntegration(req.path.id);
      checkIfMatch(req, cur.etag);
      if (forwarding(cur)) approvalNeeded('Deleting');
      integrations.delete(cur.id);
      log(
        req.principal,
        'deleteIntegration',
        'DELETE /api/v1/admin/integrations/{id}',
        {
          kind: 'integration',
          id: cur.id,
        },
        { status: 204 },
      );
      return { status: 204, body: undefined };
    },

    // Retention
    getRetention: () => {
      const v = retentionView();
      return { status: 200, body: v, etag: v.etag };
    },
    replaceRetention: (req) => {
      checkIfMatch(req, etagFor('retention', retention.revision));
      const p = retentionProblems(req.body);
      if (p.length) problem('validation_failed', 'the settings do not validate', { errors: p });
      const low = belowFloor(req.body);
      if (low.length)
        problem(
          'approval_required',
          `${low.join(', ')} below the documented floor: request the change with \`requestAdminChange\` (kind \`retention\`); a second administrator approves it`,
        );
      passAfter(retention.value.settings, req.body);
      retention = {
        value: {
          settings: req.body,
          updated_at: iso(now),
          updated_by: by(req.principal),
          approval: null,
        },
        revision: retention.revision + 1,
      };
      log(req.principal, 'replaceRetention', 'PUT /api/v1/admin/retention', {
        kind: 'retention',
        id: 'current',
      });
      const v = retentionView();
      return { status: 200, body: v, etag: v.etag };
    },

    previewRetention: (req) => {
      const q = req.query;
      const settings = { ...retention.value.settings };
      if (q.events_total_days !== undefined && q.events_total_days !== null) {
        const total = q.events_total_days;
        settings.events_total_days = total;
        // A shorter total takes the periods that may not exceed it with it.
        settings.events_hot_days = Math.min(settings.events_hot_days, total);
        settings.credentials_days = Math.min(settings.credentials_days, total);
        if (settings.internal_events_days !== null && settings.internal_events_days !== undefined)
          settings.internal_events_days = Math.min(settings.internal_events_days, total);
      }
      if (q.internal_events_days !== undefined && q.internal_events_days !== null)
        settings.internal_events_days = q.internal_events_days;
      settings.credentials_days = q.credentials_days ?? settings.credentials_days;
      settings.captures_days = q.captures_days ?? settings.captures_days;
      settings.case_legal_days = q.case_legal_days ?? settings.case_legal_days;
      const p = retentionProblems(settings);
      if (p.length) problem('validation_failed', 'the settings do not validate', { errors: p });
      return {
        status: 200,
        body: {
          settings,
          would_delete: wouldDelete(settings, retention.value.settings),
          not_covered: notCovered,
        },
      };
    },

    // Single sign-on
    getSsoSettings: () => {
      const v = ssoView();
      return { status: 200, body: v, etag: v.etag };
    },

    // Administrative changes
    listAdminChanges: (req) => listPage(req, [...changes.values()].map(changeView), CHANGE_SPEC),
    getAdminChange: (req) => {
      const v = changeView(loadChange(req.path.id));
      return { status: 200, body: v, etag: v.etag };
    },
    requestAdminChange: (req) => {
      const me = requireHuman(req.principal);
      const b = req.body;
      textOk('reason', b.reason, 3, 1000);
      const base = checkChange(b.change);
      const max = now + APPROVAL_MAX_TTL_SECONDS * 1000;
      let expires = now + APPROVAL_TTL_SECONDS * 1000;
      if (b.expires_at) {
        const e = Date.parse(b.expires_at);
        if (!Number.isFinite(e) || e <= now || e > max)
          invalid('expires_at', 'in the future, within the longest approval lifetime');
        expires = e;
      }
      const id = typedId(rng, 'apv');
      const rec: Rec<ChangeRec> = {
        value: {
          id,
          change: b.change,
          reason: b.reason,
          status: 'pending',
          base_revision: base,
          requested_by: me,
          requested_at: iso(now),
          expires_at: iso(expires),
        },
        revision: 1,
      };
      changes.set(id, rec);
      log(
        req.principal,
        'requestAdminChange',
        'POST /api/v1/admin/changes',
        {
          kind: 'admin_change',
          id,
        },
        { status: 201, approval: id, detail: { kind: b.change.kind, base_revision: base } },
      );
      const v = changeView(rec);
      return { status: 201, body: v, etag: v.etag };
    },
    approveAdminChange: (req) => decideChange(req.path.id, req.principal, true, req.body.comment),
    rejectAdminChange: (req) => decideChange(req.path.id, req.principal, false, req.body.comment),
    cancelAdminChange: (req) => {
      const cur = loadChange(req.path.id);
      if (cur.value.requested_by !== by(req.principal))
        problem('not_owner', 'only the requester withdraws a request');
      if (cur.value.status !== 'pending' && cur.value.status !== 'approved')
        problem('approval_not_pending', `the request is ${cur.value.status}`, {
          approvalId: cur.value.id,
        });
      const v = saveChange(cur, { ...cur.value, status: 'cancelled' });
      log(
        req.principal,
        'cancelAdminChange',
        'POST /api/v1/admin/changes/{id}/cancel',
        {
          kind: 'admin_change',
          id: cur.value.id,
        },
        { approval: cur.value.id },
      );
      return { status: 200, body: v, etag: v.etag };
    },
    executeAdminChange: (req) => {
      const me = requireHuman(req.principal);
      const cur = loadChange(req.path.id);
      const id = cur.value.id;
      const s = cur.value.status;
      if (s === 'executed' || s === 'executing')
        problem('approval_already_executed', 'the request was already executed', {
          approvalId: id,
        });
      if (s === 'expired')
        problem('approval_expired', 'the request has expired', { approvalId: id });
      if (s !== 'approved')
        problem('approval_not_approved', `the request is ${s}`, { approvalId: id });
      if (now >= Date.parse(cur.value.expires_at)) {
        changes.set(id, { value: { ...cur.value, status: 'expired' }, revision: cur.revision + 1 });
        problem('approval_expired', 'the request has expired', { approvalId: id });
      }
      // The adapter may be gone since the request was approved.
      ctx.requireFor('executeAdminChange', cur.value.change.kind);
      const claimed = { ...cur.value, executed_by: me, executed_at: iso(now) };
      if (currentRevision(cur.value.change) !== cur.value.base_revision) {
        changes.set(id, {
          value: { ...claimed, status: 'failed', failure: 'the object changed since the request' },
          revision: cur.revision + 2,
        });
        log(
          req.principal,
          'executeAdminChange',
          'POST /api/v1/admin/changes/{id}/execute',
          {
            kind: 'admin_change',
            id,
          },
          { approval: id, outcome: 'failed', status: 409, error: 'approval_stale' },
        );
        problem(
          'approval_stale',
          'the object changed since the request: request the change again',
          {
            approvalId: id,
          },
        );
      }
      applyChange(cur.value, me);
      const rec = {
        value: { ...claimed, status: 'executed' as const },
        revision: cur.revision + 2,
      };
      changes.set(id, rec);
      log(
        req.principal,
        'executeAdminChange',
        'POST /api/v1/admin/changes/{id}/execute',
        {
          kind: 'admin_change',
          id,
        },
        { approval: id, detail: { kind: cur.value.change.kind } },
      );
      const v = changeView(rec);
      return { status: 200, body: v, etag: v.etag };
    },

    // Backups
    listBackups: (req) => {
      for (const id of backups.keys()) progressOnRead(id);
      return listPage(req, [...backups.values()].map(backupView), BACKUP_SPEC);
    },
    getBackup: (req) => {
      progressOnRead(req.path.id);
      const b = backups.get(req.path.id);
      if (!b) problem('not_found', 'no such backup');
      const v = backupView(b);
      return { status: 200, body: v, etag: v.etag };
    },
    startBackup: (req) => {
      const note = req.body.note ?? null;
      if (note !== null) textOk('note', note, 0, 1000);
      if ([...backups.values()].some((b) => ['queued', 'running'].includes(b.value.progress.state)))
        problem('conflict', 'a backup is already in progress');
      const id = typedId(rng, 'bak');
      const rec = {
        value: {
          id,
          scope: req.body.scope ?? 'full',
          note,
          progress: { state: 'queued' as const },
          requested_at: iso(now),
          requested_by: by(req.principal),
          updated_at: iso(now),
        },
        revision: 1,
      };
      backups.set(id, rec);
      log(
        req.principal,
        'startBackup',
        'POST /api/v1/admin/backups',
        { kind: 'backup', id },
        {
          status: 202,
        },
      );
      const v = backupView(rec);
      return { status: 202, body: v, etag: v.etag };
    },

    // Licences
    listLicences: (req) => listPage(req, [...licences.values()], LICENCE_SPEC),
    getLicence: (req) => {
      const v = loadLicence(req.path.id);
      return { status: 200, body: v, etag: v.meta.etag };
    },
    addLicence: (req) => {
      validateLicence(req.body);
      if (req.body.id && licences.has(req.body.id))
        problem('already_exists', 'a licence with this identifier exists');
      const v = putLicence(req.body, by(req.principal), null);
      log(
        req.principal,
        'addLicence',
        'POST /api/v1/admin/licences',
        { kind: 'licence', id: v.id },
        {
          status: 201,
        },
      );
      return { status: 201, body: v, etag: v.meta.etag };
    },
    replaceLicence: (req) => {
      const cur = loadLicence(req.path.id);
      checkIfMatch(req, cur.meta.etag);
      validateLicence(req.body);
      const v = putLicence({ ...req.body, id: cur.id }, by(req.principal), cur);
      log(req.principal, 'replaceLicence', 'PUT /api/v1/admin/licences/{id}', {
        kind: 'licence',
        id: v.id,
      });
      return { status: 200, body: v, etag: v.meta.etag };
    },
    deleteLicence: (req) => {
      const cur = loadLicence(req.path.id);
      checkIfMatch(req, cur.meta.etag);
      licences.delete(cur.id);
      log(
        req.principal,
        'deleteLicence',
        'DELETE /api/v1/admin/licences/{id}',
        {
          kind: 'licence',
          id: cur.id,
        },
        { status: 204 },
      );
      return { status: 204, body: undefined };
    },

    // Pipeline maintenance
    listQuarantines: (req) => {
      const limit = req.query.limit ?? DEFAULT_QUARANTINES;
      if (limit === 0 || limit > MAX_QUARANTINES) queryProblem('limit', `1 to ${MAX_QUARANTINES}`);
      const code = req.query.code?.trim() || null;
      if (code !== null && (new TextEncoder().encode(code).length > 128 || CONTROL.test(code)))
        queryProblem('code', 'at most 128 characters, no control characters');
      return {
        status: 200,
        body: {
          codes: quarantineCodes(quarantined),
          items: quarantined.filter((q) => code === null || q.code === code).slice(0, limit),
        },
      };
    },
    rebuildRollups: (req) => {
      const reason = req.body.reason.trim();
      textOk('reason', reason, 3, 1000);
      // Whole UTC days: `from` down to its midnight, `to` up to the next one.
      const from = dayFloor(Date.parse(req.body.from));
      const to = dayCeil(Date.parse(req.body.to));
      const bad = (message: string) => invalid('to', message, 'invalid_time_range');
      if (!Number.isFinite(from) || !Number.isFinite(to)) bad('dates out of range');
      if (to <= from) bad('`to` must be after `from`');
      if (from > now) bad('`from` is in the future');
      const days = Math.round((to - from) / DAY);
      if (days > MAX_REBUILD_DAYS) bad(`at most ${MAX_REBUILD_DAYS} days per rebuild`);
      // The audit record (who, why, which days) is written before the store is asked.
      log(
        req.principal,
        'rebuildRollups',
        'POST /api/v1/admin/rollups/rebuild',
        { kind: 'rollups', id: 'events' },
        { detail: { from: iso(from), to: iso(to), days, reason } },
      );
      return {
        status: 200,
        body: {
          from: iso(from),
          to: iso(to),
          days,
          requested_by: by(req.principal),
          completed_at: iso(now),
        },
      };
    },
    resealSecrets: (req) => {
      log(
        req.principal,
        'resealSecrets',
        'POST /api/v1/admin/secrets/reseal',
        { kind: 'secrets', id: 'sealed' },
        {},
      );
      // Illustrative: no key was rotated in the mock, so every value is already current.
      return {
        status: 200,
        body: {
          sealing_key_id: 'illustrative-key-1',
          resealed: 0,
          current: integrations.size,
          conflicts: 0,
          unreadable_count: 0,
          unreadable: [],
        },
      };
    },
  };

  return {
    handlers,
    catalogs: {
      listApiKeys: API_KEY_CATALOG,
      listGrants: GRANT_CATALOG,
      listAuditRecords: AUDIT_CATALOG,
      listIntegrations: INTEGRATION_CATALOG,
      listAdminChanges: ADMIN_CHANGE_CATALOG,
      listBackups: BACKUP_CATALOG,
      listLicences: LICENCE_CATALOG,
    },
  };
}
