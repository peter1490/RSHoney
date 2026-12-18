/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `live` API module over the shared world: the live feed (`streamSessions`, server-
 * sent events replaying the world's sessions as if they were happening now, filtered with the
 * session filter grammar) and the caller's pins with entity tags. Illustrative data only:
 * documentation addresses and `.example` names come from the world; times from `ctx.now` and the
 * stream clock; everything deterministic from the seed.
 */

import { HOSTILE } from '@/api/mock/hostile';
import {
  checkIfMatch,
  defineMock,
  etagFor,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockPrincipal,
  type MockStreamOut,
} from '@/api/mock/kit';
import type * as S from '@/api/schemas';
import { compileQuery, parseQuery, type FieldValue, type QuerySchema } from '@/lib/query';
import { PIN_CATALOG } from './catalog';

const DAY = 86_400_000;
const DEFAULT_PIN_LIFETIME = 30 * DAY;
const MAX_PIN_LIFETIME = 90 * DAY;

// --- Live feed ---------------------------------------------------------------------------

type Getter = (s: S.SessionSummary) => FieldValue | readonly FieldValue[];

/** Session summary fields the live filter applies to (the API's session fields, `event.*` aside). */
const LIVE_FIELDS: Record<string, { type: S.FieldDef['type']; get: Getter }> = {
  id: { type: 'keyword', get: (s) => s.id },
  started_at: { type: 'date', get: (s) => s.started_at },
  ended_at: { type: 'date', get: (s) => s.ended_at ?? null },
  decoy: { type: 'keyword', get: (s) => s.decoy_id ?? null },
  sensor: { type: 'keyword', get: (s) => s.sensor_id ?? null },
  'source.ip': { type: 'ip', get: (s) => s.source_ip ?? null },
  'destination.port': { type: 'number', get: (s) => s.destination_port ?? null },
  protocol: { type: 'keyword', get: (s) => s.protocol ?? null },
  profile: { type: 'keyword', get: (s) => s.profile ?? null },
  transactions: { type: 'number', get: (s) => s.transaction_count },
  response_source: { type: 'keyword', get: (s) => s.response_sources ?? [] },
  stage: { type: 'keyword', get: (s) => s.max_stage ?? null },
  vuln: { type: 'keyword', get: (s) => s.vulns ?? [] },
  source_class: { type: 'keyword', get: (s) => s.source_class ?? null },
  actor: { type: 'keyword', get: (s) => s.actor_id ?? null },
  severity: { type: 'keyword', get: (s) => s.severity ?? null },
  credentials: { type: 'number', get: (s) => s.credential_count },
};

/** A predicate over summaries from `q`, refusing what the API refuses (`invalid_filter`). */
function liveFilter(ctx: MockContext, q: string): (s: S.SessionSummary) => boolean {
  const published = ctx.catalogs().get('searchSessions')?.fields ?? [];
  const fields = Object.entries(LIVE_FIELDS).map(([name, def]) => {
    const p = published.find((f) => f.name === name);
    return {
      name,
      type: p?.type ?? def.type,
      description: p?.description ?? name,
      ...(p?.values ? { values: p.values } : {}),
    };
  });
  const parsed = parseQuery(q, fields);
  const errors = parsed.errors.filter((e) => e.severity === 'error');
  if (errors.length > 0)
    problem('invalid_filter', errors[0]?.message ?? 'invalid filter', {
      errors: errors.map((e) => ({
        location: 'query',
        field: 'q',
        message: /event\./.test(q)
          ? `${e.message} (\`event.*\` fields do not apply to the live feed)`
          : e.message,
        start: e.start,
        end: e.end,
      })),
    });
  const schema: QuerySchema<S.SessionSummary> = {
    fields: Object.fromEntries(
      Object.entries(LIVE_FIELDS).map(([name, def]) => [name, { type: def.type, get: def.get }]),
    ),
    freeText: (s) => [s.id, s.profile ?? '', ...(s.vulns ?? [])],
  };
  return compileQuery(parsed.ast, schema);
}

/** Sessions the feed replays, in a fixed order: the hostile fixtures early, then the newest. */
function feedOrder(ctx: MockContext): S.SessionSummary[] {
  const hostile = ctx.world.hostileSessionIds
    .map((id) => ctx.world.session(id)?.summary)
    .filter((s): s is S.SessionSummary => !!s);
  const others = ctx.world.sessions
    .filter((s) => !s.hostile)
    .slice(0, 400)
    .map((s) => s.summary);
  return [...others.slice(0, 2), ...hostile, ...others.slice(2)];
}

interface Active {
  summary: S.SessionSummary;
  shown: number;
  started: string;
}

/**
 * Replays the world as a live feed: at most four sessions in progress; each step starts one,
 * advances one or ends one. A burst on connection (sessions already in progress), then a step every
 * two to four seconds of the stream clock and a keep-alive comment every fifteen.
 */
function serveFeed(ctx: MockContext, out: MockStreamOut, q: string): void {
  const matches = liveFilter(ctx, q);
  const order = feedOrder(ctx);
  const rng = ctx.rng('live-feed');
  const active: Active[] = [];
  let next = 0;
  const at = () => iso(ctx.now + out.elapsed());
  const emit = (kind: S.LiveKind, summary: S.SessionSummary) => {
    if (matches(summary)) out.event('session', { kind, at: at(), session: summary });
  };
  const step = () => {
    const canStart = active.length < 4 && order.length > 0;
    const pick = canStart && (active.length === 0 || rng.chance(0.45)) ? 'start' : 'advance';
    if (pick === 'start') {
      const base = order[next % order.length];
      next += 1;
      if (!base) return;
      const started = at();
      const a: Active = { summary: base, shown: 1, started };
      active.push(a);
      emit('session_started', {
        ...base,
        started_at: started,
        ended_at: null,
        transaction_count: 1,
        credential_count: 0,
      });
      return;
    }
    const i = rng.int(0, Math.max(0, active.length - 1));
    const a = active[i];
    if (!a) return;
    const total = Math.max(1, a.summary.transaction_count);
    if (a.shown >= total || rng.chance(0.25)) {
      active.splice(i, 1);
      emit('session_ended', { ...a.summary, started_at: a.started, ended_at: at() });
      return;
    }
    a.shown = Math.min(total, a.shown + rng.int(1, 3));
    emit('session_updated', {
      ...a.summary,
      started_at: a.started,
      ended_at: null,
      transaction_count: a.shown,
      credential_count: Math.min(a.summary.credential_count, a.shown),
    });
  };
  for (let i = 0; i < 6; i += 1) step();
  const tick = () => {
    step();
    out.after(2000 + rng.int(0, 2000), tick);
  };
  out.after(2000 + rng.int(0, 2000), tick);
  const keepAlive = () => {
    out.comment('keep-alive');
    out.after(15_000, keepAlive);
  };
  out.after(15_000, keepAlive);
}

// --- Pins --------------------------------------------------------------------------------

const SESSION_ID = /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const ACTOR_ID = /^act_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

const PIN_SPEC: ListSpec<S.PinView> = {
  catalog: PIN_CATALOG,
  fields: {
    id: (v) => v.id,
    target: (v) => v.spec.target,
    target_id: (v) => v.spec.target_id,
    expires_at: (v) => v.spec.expires_at ?? null,
    created_at: (v) => v.meta.created_at,
  },
  freeText: (v) => [v.spec.note ?? ''],
  id: (v) => v.id,
};

function invalid(field: string, message: string): never {
  return problem('validation_failed', `${field}: ${message}`, {
    errors: [{ location: 'body', field, message }],
  });
}

function pinStore(ctx: MockContext) {
  const views = new Map<string, S.PinView>();
  const seeded = new Set<string>();
  const rng = ctx.rng('live-pins');

  const put = (pin: S.Pin, owner: string, created: number, revision: number): S.PinView => {
    const id = pin.id ?? typedId(rng, 'pin');
    const prev = views.get(id)?.meta;
    const view: S.PinView = {
      id,
      spec: { ...pin, id, note: pin.note ?? null },
      meta: {
        created_at: prev?.created_at ?? iso(created),
        created_by: prev?.created_by ?? owner,
        updated_at: iso(revision === 1 ? created : ctx.now),
        updated_by: owner,
        revision,
        etag: etagFor(id, revision),
      },
    };
    views.set(id, view);
    return view;
  };

  /** Each person starts with a few illustrative pins (one with a hostile note). */
  const seed = (owner: string) => {
    if (seeded.has(owner)) return;
    seeded.add(owner);
    const r = ctx.rng(`live-pins:${owner}`);
    const session = ctx.world.sessions[3]?.summary;
    const hostileSession = ctx.world.hostileSessionIds[0];
    const actor = ctx.world.actors[0];
    if (session)
      put(
        {
          id: typedId(r, 'pin'),
          target: 'session',
          target_id: session.id,
          note: 'Follow-up on the exploit attempt',
          expires_at: iso(ctx.now + 20 * DAY),
        },
        owner,
        ctx.now - 10 * DAY,
        1,
      );
    if (actor)
      put(
        {
          id: typedId(r, 'pin'),
          target: 'actor',
          target_id: actor.id,
          note: `Copied from a ticket: ${HOSTILE.markup}`,
          expires_at: iso(ctx.now + 60 * DAY),
        },
        owner,
        ctx.now - 2 * DAY,
        1,
      );
    if (hostileSession)
      put(
        {
          id: typedId(r, 'pin'),
          target: 'session',
          target_id: hostileSession,
          note: HOSTILE.bidiFileName,
          expires_at: iso(ctx.now + 5 * DAY),
        },
        owner,
        ctx.now - DAY,
        1,
      );
  };

  const mine = (p: MockPrincipal | null): S.PinView[] => {
    const owner = p?.id ?? 'anonymous';
    seed(owner);
    return [...views.values()].filter((v) => v.meta.created_by === owner);
  };

  const owned = (id: string, p: MockPrincipal | null): S.PinView => {
    const view = mine(p).find((v) => v.id === id);
    // Pins of others are invisible: not found, never forbidden.
    if (!view) problem('not_found', 'no such pin');
    return view;
  };

  const validate = (pin: S.Pin, creating: boolean): S.Pin => {
    const pattern = pin.target === 'session' ? SESSION_ID : ACTOR_ID;
    if (!pattern.test(pin.target_id))
      invalid('target_id', 'a session or actor identifier matching `target`');
    const note = pin.note ?? null;
    if (note !== null && ([...note].length > 500 || CONTROL.test(note)))
      invalid('note', 'at most 500 characters, no control characters');
    let expires = pin.expires_at ?? null;
    if (expires === null) {
      if (!creating) invalid('expires_at', 'required when replacing a pin');
      expires = iso(ctx.now + DEFAULT_PIN_LIFETIME);
    }
    const t = Date.parse(expires);
    if (!(t > ctx.now && t <= ctx.now + MAX_PIN_LIFETIME))
      invalid('expires_at', 'in the future, at most 90 days ahead');
    return { ...pin, note, expires_at: expires };
  };

  return { views, put, mine, owned, validate };
}

export default defineMock((ctx) => {
  const pins = pinStore(ctx);
  return {
    catalogs: { listPins: PIN_CATALOG },
    handlers: {
      listPins: (req) => listPage(req, pins.mine(req.principal), PIN_SPEC),

      getPin: (req) => {
        const view = pins.owned(req.path.id, req.principal);
        return { status: 200, body: view, etag: view.meta.etag };
      },

      pinForNotification: (req) => {
        const owner = req.principal?.id ?? 'anonymous';
        const pin = pins.validate(req.body, true);
        const id = pin.id ?? null;
        if (id !== null && pins.views.has(id))
          problem('already_exists', 'a pin with this id exists');
        if (
          pins
            .mine(req.principal)
            .some((v) => v.spec.target === pin.target && v.spec.target_id === pin.target_id)
        )
          problem('already_exists', 'you already pinned this target');
        const view = pins.put(pin, owner, ctx.now, 1);
        return { status: 201, body: view, etag: view.meta.etag };
      },

      replacePin: (req) => {
        const current = pins.owned(req.path.id, req.principal);
        checkIfMatch(req, current.meta.etag);
        const pin = pins.validate({ ...req.body, id: current.id }, false);
        const view = pins.put(
          pin,
          req.principal?.id ?? 'anonymous',
          ctx.now,
          current.meta.revision + 1,
        );
        return { status: 200, body: view, etag: view.meta.etag };
      },

      deletePin: (req) => {
        const current = pins.owned(req.path.id, req.principal);
        checkIfMatch(req, current.meta.etag);
        pins.views.delete(current.id);
        return { status: 204, body: undefined };
      },
    },
    streams: {
      streamSessions: (req, c, out) => serveFeed(c, out, req.query.q ?? ''),
    },
  };
});
