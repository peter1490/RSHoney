/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `actors` API module over the shared world. Actors start as the world's actors with
 * their addresses as sources; every number of an actor page is recomputed from the sessions of
 * its current sources, so merge, split, pin and undo change what the pages show the way the API
 * does. Campaigns group the sessions of one vulnerability; their participants map to current
 * actors at request time. Analyst operations follow crates/rsh-api actors/mod.rs: reason 1–1000
 * characters, `If-Match`, 409 `conflict` for constraints, undo refused when a later operation in
 * force touched the same actors.
 */

import {
  checkIfMatch,
  defineMock,
  etagFor,
  iso,
  listPage,
  MockProblem,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockRequest,
} from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { PRODUCT_BY_KEY, type MockActor, type MockSession } from '@/api/mock/world';
import { ALL_VULNS, ASES, SSH_CLIENTS } from '@/api/mock/world/catalog';
import type * as S from '@/api/schemas';
import { ACTOR_CATALOG, CAMPAIGN_CATALOG, OPERATION_CATALOG } from './catalog';

const DAY = 86_400_000;
const STAGES: readonly S.AttackStage[] = [
  'check',
  'trigger',
  'payload_delivery',
  'execution',
  'interactive',
];
const TECHNIQUES_OF = new Map(ALL_VULNS.map((v) => [v.id, v.techniques]));

interface ActorRec {
  id: string;
  name: string | null;
  status: S.ActorStatus;
  mergedInto: string | null;
  splitFrom: string | null;
  absorbed: string[];
  notes: S.NoteView[];
  revision: number;
  createdAt: number;
  updatedAt: number;
  cohesion: number | null;
  reviewRequired: boolean;
  intelRefs: string[];
  /** World actor it started from (tools, autonomous system, fingerprints). */
  origin: MockActor | null;
}

interface OpRec {
  op: S.ActorOperation;
  /** Restores what the operation changed. */
  undo: () => void;
  seq: number;
}

function techniquesOf(s: MockSession): string[] {
  const sum = s.summary;
  const out = new Set<string>();
  for (const v of sum.vulns ?? []) for (const t of TECHNIQUES_OF.get(v) ?? []) out.add(t);
  if ((sum.vulns ?? []).length === 0 && sum.credential_count > 0) out.add('T1110');
  if ((sum.vulns ?? []).length === 0 && sum.credential_count === 0) out.add('T1595');
  if (sum.max_stage === 'interactive') {
    out.add('T1059.004');
    out.add('T1082');
  }
  if (sum.max_stage === 'payload_delivery' || sum.max_stage === 'execution') out.add('T1105');
  return [...out];
}

function stageMax(a: S.AttackStage | null, b: S.AttackStage | null | undefined) {
  if (!b) return a;
  if (!a) return b;
  return STAGES.indexOf(b) > STAGES.indexOf(a) ? b : a;
}

function roleOf(stage: S.AttackStage | null): S.CampaignRole {
  if (stage === null) return 'participant';
  if (stage === 'check') return 'scanner';
  if (stage === 'trigger' || stage === 'payload_delivery') return 'exploiter';
  return 'operator';
}

/** Counts of values across sources, most shared first. */
function counted(entries: Iterable<[string, Iterable<string>]>): S.ValueCount[] {
  const m = new Map<string, Set<string>>();
  for (const [source, values] of entries)
    for (const v of values) {
      const set = m.get(v) ?? new Set();
      set.add(source);
      m.set(v, set);
    }
  return [...m.entries()]
    .map(([value, set]) => ({ value, sources: set.size }))
    .sort((a, b) => b.sources - a.sources || a.value.localeCompare(b.value));
}

function network(ip: string): string {
  if (ip.includes(':')) return `${ip.split(':').slice(0, 3).join(':')}::/48`;
  return `${ip.split('.').slice(0, 3).join('.')}.0/24`;
}

function checkText(field: string, value: string, max: number, required: boolean) {
  const trimmed = value.trim();
  if (required && trimmed.length === 0)
    problem('validation_failed', `\`${field}\` is required`, {
      errors: [{ location: 'body', field, message: `1 to ${max} characters` }],
    });
  if (value.length > max || value.includes('\u0000'))
    problem('validation_failed', `\`${field}\` is too long or has a control character`, {
      errors: [{ location: 'body', field, message: `1 to ${max} characters, no NUL` }],
    });
}

/** A request waiting for, or taken by, the clustering engine. */
interface QueuedRequest {
  view: S.ClusterOperation;
  apply: () => S.ActorOperation;
  reads: number;
  /** The engine's operation, once applied. */
  applied?: string;
}

/** The operation a change that was made records. */
function operationOf(r: { body: S.OperationResult }): S.ActorOperation {
  const op = r.body.operations[0];
  if (!op) throw new Error('a change records its operation');
  return op;
}

export function createActorsBackend(ctx: MockContext) {
  const w = ctx.world;
  const rng = ctx.rng('actors');

  // Sessions per source (address), only those the clustering attributed to an actor.
  const bySource = new Map<string, MockSession[]>();
  for (const s of w.sessions) {
    const ip = s.summary.source_ip;
    if (!ip || !s.summary.actor_id) continue;
    const list = bySource.get(ip) ?? [];
    list.push(s);
    bySource.set(ip, list);
  }

  const actors = new Map<string, ActorRec>();
  const owner = new Map<string, string>();
  const order: string[] = [];
  w.actors.forEach((a, i) => {
    const r = rng.fork(`actor${i}`);
    const rec: ActorRec = {
      id: a.id,
      name: i % 3 === 2 ? null : a.name,
      status: 'live',
      mergedInto: null,
      splitFrom: null,
      absorbed: [],
      notes: [],
      revision: 1,
      createdAt: ctx.now - (40 + r.int(0, 20)) * DAY,
      updatedAt: ctx.now - r.int(1, 10) * DAY,
      cohesion: Math.round((0.55 + r.next() * 0.44) * 100) / 100,
      reviewRequired: i % 7 === 3,
      intelRefs: i % 4 === 0 ? [`cti-report:IR-2026-${String(100 + i).padStart(4, '0')}`] : [],
      origin: a,
    };
    actors.set(a.id, rec);
    order.push(a.id);
    for (const ip of a.ips) if (!owner.has(ip)) owner.set(ip, a.id);
  });

  const members = (id: string) =>
    [...owner.entries()].filter(([, a]) => a === id).map(([src]) => src);
  const sessionsOf = (sources: readonly string[]) =>
    sources
      .flatMap((src) => bySource.get(src) ?? [])
      .sort((a, b) => b.startedMs - a.startedMs || a.summary.id.localeCompare(b.summary.id));

  // Fingerprints are shared by the sources of a world actor (that is why they cluster).
  function fingerprintsOf(src: string): [S.FingerprintKind, string][] {
    const origin = actors.get(owner.get(src) ?? '')?.origin ?? null;
    const base = origin ?? w.actors[0];
    const r = ctx.rng(`fp:${base?.id ?? 'none'}`);
    const variant = ctx.rng(`fpv:${src}`).int(0, 1);
    const tls = `illustrative-tls-${r.id(10)}-${variant}`;
    const out: [S.FingerprintKind, string][] = [['tls_client', tls]];
    const sessions = bySource.get(src) ?? [];
    if (sessions.some((s) => s.summary.protocol === 'ssh'))
      out.push(['ssh_client', SSH_CLIENTS[r.int(0, SSH_CLIENTS.length - 1)] ?? 'SSH-2.0-Go']);
    if (sessions.some((s) => s.summary.protocol === 'http'))
      out.push(['http_header_order', `illustrative-order-${r.id(6)}`]);
    if (origin) out.push(['tool_identity', origin.tool]);
    return out;
  }

  // Hostile analyst and attacker text on the first actor: pages must show it as text.
  const first = actors.get(order[0] ?? '');
  const ops: OpRec[] = [];
  let seq = 0;
  if (first) {
    first.intelRefs.push(HOSTILE.scriptUrl);
    const opId = typedId(rng.fork('seed-annotate'), 'aop');
    first.notes.push({
      at: iso(ctx.now - 2 * DAY),
      author: 'dev-intel-lead',
      op: opId,
      text: `Pasted from the session: ${HOSTILE.markup}`,
    });
    first.revision = 3;
    const nameOp = typedId(rng.fork('seed-name'), 'aop');
    ops.push({
      seq: seq++,
      op: {
        id: nameOp,
        action: { kind: 'name', actor: first.id, name: first.name },
        active: true,
        actors: [first.id],
        at: iso(ctx.now - 3 * DAY),
        author: 'dev-intel-lead',
        reason: 'Shared infrastructure with the IR-2026 report',
      },
      undo: () => {
        first.name = null;
      },
    });
    ops.push({
      seq: seq++,
      op: {
        id: opId,
        action: { kind: 'annotate', actor: first.id, note: first.notes[0]?.text ?? '' },
        active: true,
        actors: [first.id],
        at: iso(ctx.now - 2 * DAY),
        author: 'dev-intel-lead',
        reason: 'Context for the next shift',
      },
      undo: () => {
        first.notes = first.notes.filter((n) => n.op !== opId);
      },
    });
  }
  /** Pins in force: `together` keeps two sources in one actor, `apart` in different ones. */
  const pins: { a: string; b: string; mode: S.PinMode; op: string }[] = [];

  function summary(rec: ActorRec): S.ActorSummary {
    const src = members(rec.id);
    const sessions = sessionsOf(src);
    const last = sessions[0]?.startedMs;
    const firstSeen = sessions[sessions.length - 1]?.startedMs;
    const classes = new Set<S.SourceClass>();
    const decoys = new Set<string>();
    const vulns = new Set<string>();
    const techniques = new Set<string>();
    for (const s of sessions) {
      if (s.summary.source_class) classes.add(s.summary.source_class);
      if (s.summary.decoy_id) decoys.add(s.summary.decoy_id);
      for (const v of s.summary.vulns ?? []) vulns.add(v);
      for (const t of techniquesOf(s)) techniques.add(t);
    }
    return {
      id: rec.id,
      name: rec.name,
      status: rec.status,
      merged_into: rec.mergedInto,
      addresses: src.slice(0, 50),
      cohesion: rec.cohesion,
      created_at: iso(rec.createdAt),
      updated_at: iso(rec.updatedAt),
      decoys: [...decoys].sort(),
      etag: etagFor(rec.id, rec.revision),
      first_seen: firstSeen !== undefined ? iso(firstSeen) : null,
      last_seen: last !== undefined ? iso(last) : null,
      note_count: rec.notes.length,
      review_required: rec.reviewRequired,
      revision: rec.revision,
      sessions: sessions.length,
      source_classes: [...classes].sort(),
      source_count: src.length,
      techniques: [...techniques].sort(),
      tools: rec.origin ? [rec.origin.tool] : [],
      vulns: [...vulns].sort(),
    };
  }

  function campaignsData(): S.Campaign[] {
    const byVuln = new Map<string, MockSession[]>();
    for (const list of bySource.values())
      for (const s of list)
        for (const v of s.summary.vulns ?? []) {
          const l = byVuln.get(v) ?? [];
          l.push(s);
          byVuln.set(v, l);
        }
    const out: S.Campaign[] = [];
    for (const [vuln, list] of [...byVuln.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      const sessions = [...list].sort((a, b) => a.startedMs - b.startedMs);
      const start = sessions[0]?.startedMs ?? ctx.now;
      const last = sessions[sessions.length - 1]?.startedMs ?? ctx.now;
      const ongoing = last > ctx.now - 3 * DAY;
      const parts = new Map<
        string,
        { sources: Set<string>; first: number; last: number; stage: S.AttackStage | null }
      >();
      for (const s of sessions) {
        const src = s.summary.source_ip ?? '';
        const key = owner.get(src) ?? '';
        const p = parts.get(key) ?? {
          sources: new Set(),
          first: s.startedMs,
          last: s.startedMs,
          stage: null,
        };
        p.sources.add(src);
        p.first = Math.min(p.first, s.startedMs);
        p.last = Math.max(p.last, s.startedMs);
        p.stage = stageMax(p.stage, s.summary.max_stage);
        parts.set(key, p);
      }
      const firstSource = sessions[0]?.summary.source_ip ?? '';
      const actorViews: S.CampaignActorView[] = [...parts.entries()].map(([key, p]) => ({
        actor: key || null,
        name: key ? (actors.get(key)?.name ?? null) : null,
        first: iso(p.first),
        last: iso(p.last),
        originator: p.sources.has(firstSource),
        role: roleOf(p.stage),
        sources: [...p.sources].sort(),
      }));
      const resumptions: S.Resumption[] = [];
      for (let i = 1; i < sessions.length; i++) {
        const prev = sessions[i - 1]?.startedMs ?? 0;
        const cur = sessions[i]?.startedMs ?? 0;
        if (cur - prev > 3 * DAY)
          resumptions.push({
            quiet_from: iso(prev),
            resumed_at: iso(cur),
            quiet_secs: Math.round((cur - prev) / 1000),
          });
      }
      const ids = actorViews.flatMap((a) => (a.actor ? [a.actor] : []));
      const products = new Set<string>();
      const decoyGroups = new Set<string>();
      const techniques = new Set<string>();
      const tools = new Set<string>();
      for (const s of sessions) {
        const p = PRODUCT_BY_KEY.get(s.productKey);
        if (p) products.add(p.product);
        const d = s.summary.decoy_id ? w.decoy(s.summary.decoy_id) : undefined;
        if (d) decoyGroups.add(d.persona);
        for (const t of techniquesOf(s)) techniques.add(t);
      }
      for (const id of ids) {
        const tool = actors.get(id)?.origin?.tool;
        if (tool) tools.add(tool);
      }
      out.push({
        id: typedId(ctx.rng(`campaign:${vuln}`), 'cmp'),
        actor_count: ids.length,
        actor_ids: ids,
        actors: actorViews,
        decoy_groups: [...decoyGroups].sort(),
        end: ongoing ? null : iso(last),
        last_seen: iso(last),
        ongoing,
        participants_dropped: 0,
        products: [...products].sort(),
        resumptions,
        source_count: new Set(sessions.map((s) => s.summary.source_ip)).size,
        start: iso(start),
        techniques: [...techniques].sort(),
        themes: [{ kind: 'vuln', value: vuln }],
        tools: [...tools].sort(),
        vulns: [vuln],
      });
    }
    return out;
  }

  function detail(rec: ActorRec): S.ActorDetail {
    const base = summary(rec);
    const src = members(rec.id);
    const sessions = sessionsOf(src);
    const perSource = src.map((s) => [s, bySource.get(s) ?? []] as const);
    const fps = new Map<string, { kind: S.FingerprintKind; value: string; sources: Set<string> }>();
    for (const s of src)
      for (const [kind, value] of fingerprintsOf(s)) {
        const key = `${kind}\u0000${value}`;
        const e = fps.get(key) ?? { kind, value, sources: new Set() };
        e.sources.add(s);
        fps.set(key, e);
      }
    if (rec === first)
      fps.set('hostile', {
        kind: 'http_header_order',
        value: HOSTILE.crlf,
        sources: new Set(src.slice(0, 1)),
      });
    const asOf = (ip: string) => {
      const asn = rec.origin?.asn ?? ASES[ctx.rng(`asn:${ip}`).int(0, ASES.length - 1)] ?? ASES[0];
      return asn;
    };
    const campaigns = campaignsData()
      .filter((c) => c.actor_ids.includes(rec.id))
      .map((c) => ({
        id: c.id,
        ongoing: c.ongoing,
        role: c.actors.find((a) => a.actor === rec.id)?.role ?? 'participant',
      }));
    const tokens = w.tokenTrips;
    const decoys = new Set(base.decoys);
    const opsOf = ops.filter((o) => o.op.actors.includes(rec.id));
    const timeline: S.TimelineEntry[] = [
      ...src.map((s) => {
        const list = bySource.get(s) ?? [];
        const firstAt = list[list.length - 1]?.startedMs ?? rec.createdAt;
        return { at: iso(firstAt), kind: 'first_seen' as const, detail: `Source ${s} first seen` };
      }),
      ...sessions.slice(0, 60).map((s) => ({
        at: s.summary.started_at,
        kind: 'session' as const,
        session: s.summary.id,
        detail: `${(s.summary.protocol ?? '').toUpperCase()} from ${s.summary.source_ip ?? 'unknown'}${
          s.summary.vulns?.length ? ` (${s.summary.vulns.join(', ')})` : ''
        }`,
      })),
      ...opsOf.map((o) => ({
        at: o.op.at,
        kind: 'operation' as const,
        operation: o.op.id,
        detail: `${o.op.action.kind} by ${o.op.author}${o.op.active ? '' : ' (undone)'}`,
      })),
    ]
      .sort((a, b) => b.at.localeCompare(a.at))
      .slice(0, 100);
    return {
      ...base,
      attack: counted(perSource.map(([s, list]) => [s, list.flatMap(techniquesOf)])),
      campaigns,
      decoy_counts: counted(
        perSource.map(([s, list]) => [
          s,
          list.flatMap((x) => (x.summary.decoy_id ? [x.summary.decoy_id] : [])),
        ]),
      ),
      fingerprints: [...fps.values()]
        .map((e) => ({ kind: e.kind, value: e.value, sources: e.sources.size }))
        .sort((a, b) => b.sources - a.sources || a.value.localeCompare(b.value)),
      honeytokens: {
        reused: [...new Set(tokens.filter((t) => src.includes(t.sourceIp)).map((t) => t.tokenId))],
        taken: [
          ...new Set(tokens.filter((t) => decoys.has(t.decoyId)).map((t) => t.tokenId)),
        ].slice(0, 5),
      },
      infrastructure: {
        addresses: src.slice(0, 50),
        autonomous_systems: [...new Set(src.map((s) => asOf(s).number))].sort(),
        hosting: counted(src.map((s) => [s, [asOf(s).hosting]])),
        networks: counted(src.map((s) => [s, [network(s)]])),
      },
      intel_refs: [...rec.intelRefs],
      lineage: {
        absorbed: [...rec.absorbed],
        merged_into: rec.mergedInto,
        split_from: rec.splitFrom,
      },
      notes: [...rec.notes],
      products: counted(
        perSource.map(([s, list]) => [
          s,
          list.flatMap((x) => {
            const p = PRODUCT_BY_KEY.get(x.productKey);
            return p ? [p.product] : [];
          }),
        ]),
      ),
      recent_sessions: sessions.slice(0, 20).map((s) => ({
        id: s.summary.id,
        decoy_id: s.summary.decoy_id,
        max_stage: s.summary.max_stage,
        protocol: s.summary.protocol,
        severity: s.summary.severity,
        source_ip: s.summary.source_ip,
        started_at: s.summary.started_at,
        vulns: s.summary.vulns ?? [],
      })),
      recent_sessions_total: sessions.length,
      sources: perSource.map(([s, list]) => ({
        source: s,
        class: list[0]?.summary.source_class ?? rec.origin?.sourceClass ?? null,
        first_seen: iso(list[list.length - 1]?.startedMs ?? rec.createdAt),
        last_seen: iso(list[0]?.startedMs ?? rec.createdAt),
        sessions: list.length,
      })),
      sources_truncated: false,
      timeline,
      tool_counts: rec.origin ? [{ value: rec.origin.tool, sources: src.length }] : [],
    };
  }

  // Requests queued for the clustering engine, when the server mocked has its engine in the
  // workers (`cluster_queue`). The engine takes a request after its first read: pending, then
  // applied, or refused with its reason.
  const queued = new Map<string, QueuedRequest>();

  function enqueue(
    req: { principal: { id: string } | null },
    about: { actor: string; kind: string; action: unknown; expected: number | null },
    apply: () => S.ActorOperation,
  ): { status: 202; body: S.ClusterOperation } {
    const id = typedId(rng.fork(`queued${seq++}`), 'aop');
    const view: S.ClusterOperation = {
      id,
      status: 'pending',
      actor: about.actor,
      cluster_actor: clusterId(about.actor),
      kind: about.kind,
      action: about.action,
      expected_revision: about.expected,
      requested_by: req.principal?.id ?? 'unknown',
      requested_at: iso(ctx.now),
      new_actors: [],
      new_actor_ids: [],
    };
    queued.set(id, { view, apply, reads: 0 });
    return { status: 202, body: structuredClone(view) };
  }

  /** The request, taken by the engine once it has been read while waiting. */
  function clusterOperation(id: string): S.ClusterOperation {
    const q = queued.get(id);
    if (!q) problem('not_found', 'no such cluster operation');
    if (q.view.status === 'pending' && q.reads++ > 0) {
      try {
        const op = q.apply();
        const created =
          op.action.kind === 'split' && op.action.new_actor ? [op.action.new_actor] : [];
        q.view = {
          ...q.view,
          status: 'applied',
          engine_operation: op.id,
          detail: op.id,
          new_actor_ids: created,
          new_actors: created.map(clusterId),
        };
        q.applied = op.id;
      } catch (e) {
        if (!(e instanceof MockProblem)) throw e;
        const actor = q.view.actor ? actors.get(q.view.actor) : undefined;
        q.view = {
          ...q.view,
          status: 'refused',
          detail: e.message,
          ...(e.code === 'precondition_failed' && actor
            ? { current_revision: actor.revision }
            : {}),
        };
      }
    }
    return structuredClone(q.view);
  }

  /** The engine's identifier of an actor. */
  function clusterId(id: string): string {
    return `act_${String((order.indexOf(id) + 1) % 1_000_000).padStart(6, '0')}`;
  }

  function get(id: string): ActorRec {
    const rec = actors.get(id);
    if (!rec) problem('not_found', 'no such actor');
    return rec;
  }
  function live(rec: ActorRec) {
    if (rec.status !== 'live')
      problem('conflict', `actor ${rec.id} is ${rec.status}; only live actors change`);
  }
  function bump(rec: ActorRec) {
    rec.revision++;
    rec.updatedAt = ctx.now;
  }

  function record(
    req: { principal: { id: string } | null },
    action: S.AnalystAction,
    touched: string[],
    reason: string,
    undo: () => void,
  ): S.ActorOperation {
    const op: S.ActorOperation = {
      id: typedId(rng.fork(`op${seq}`), 'aop'),
      action,
      active: true,
      actors: touched,
      at: iso(ctx.now),
      author: req.principal?.id ?? 'unknown',
      reason,
    };
    ops.push({ op, undo, seq: seq++ });
    return op;
  }

  function result(ids: string[], operations: S.ActorOperation[]): S.OperationResult {
    return {
      actors: [...new Set(ids)].map((id) => summary(get(id))),
      operations,
    };
  }

  const reply = (id: string, body: S.OperationResult) => ({
    status: 200 as const,
    body,
    etag: etagFor(id, get(id).revision),
  });

  return {
    enqueue,
    clusterOperation,
    queued,
    get,
    actors,
    order,
    owner,
    members,
    summary,
    detail,
    campaigns: campaignsData,
    ops,

    update(req: MockRequest<'updateActor'>) {
      const rec = get(req.path.id);
      checkIfMatch(req, etagFor(rec.id, rec.revision));
      const { name, note, reason } = req.body;
      checkText('reason', reason, 1000, true);
      if (name === undefined && (note === undefined || note === null))
        problem('validation_failed', 'give a name, a note, or both', {
          errors: [{ location: 'body', field: 'name', message: 'name or note required' }],
        });
      if (typeof name === 'string') checkText('name', name, 200, true);
      if (typeof note === 'string') checkText('note', note, 4000, true);
      const done: S.ActorOperation[] = [];
      if (name !== undefined) {
        const before = rec.name;
        rec.name = name === null ? null : name.trim();
        done.push(
          record(
            req,
            { kind: 'name', actor: rec.id, name: rec.name },
            [rec.id],
            reason.trim(),
            () => {
              rec.name = before;
            },
          ),
        );
      }
      if (typeof note === 'string') {
        const op = record(
          req,
          { kind: 'annotate', actor: rec.id, note },
          [rec.id],
          reason.trim(),
          () => {
            rec.notes = rec.notes.filter((n) => n.op !== op.id);
          },
        );
        rec.notes.push({ at: iso(ctx.now), author: op.author, op: op.id, text: note });
        done.push(op);
      }
      bump(rec);
      return reply(rec.id, result([rec.id], done));
    },

    merge(req: MockRequest<'mergeActors'>) {
      const survivor = get(req.path.id);
      checkIfMatch(req, etagFor(survivor.id, survivor.revision));
      checkText('reason', req.body.reason, 1000, true);
      const ids = req.body.actors;
      if (
        ids.length < 1 ||
        ids.length > 50 ||
        new Set(ids).size !== ids.length ||
        ids.includes(survivor.id)
      )
        problem('validation_failed', '1 to 50 distinct actors, other than the survivor', {
          errors: [{ location: 'body', field: 'actors', message: '1 to 50 actors' }],
        });
      live(survivor);
      const absorbed = ids.map(get);
      absorbed.forEach(live);
      const survivorSrc = members(survivor.id);
      for (const other of absorbed)
        for (const src of members(other.id)) {
          const pin = pins.find(
            (p) =>
              p.mode === 'apart' &&
              ((p.a === src && survivorSrc.includes(p.b)) ||
                (p.b === src && survivorSrc.includes(p.a))),
          );
          if (pin)
            problem(
              'conflict',
              `sources ${pin.a} and ${pin.b} are pinned apart (operation ${pin.op})`,
            );
        }
      const moved = new Map<string, string>();
      for (const other of absorbed) {
        for (const src of members(other.id)) {
          moved.set(src, other.id);
          owner.set(src, survivor.id);
        }
        other.status = 'merged';
        other.mergedInto = survivor.id;
        bump(other);
      }
      const before = [...survivor.absorbed];
      survivor.absorbed.push(...ids);
      bump(survivor);
      const op = record(
        req,
        { kind: 'merge', survivor: survivor.id, absorbed: [...ids] },
        [survivor.id, ...ids],
        req.body.reason.trim(),
        () => {
          for (const [src, from] of moved) owner.set(src, from);
          for (const other of absorbed) {
            other.status = 'live';
            other.mergedInto = null;
            bump(other);
          }
          survivor.absorbed = before;
          bump(survivor);
        },
      );
      return reply(survivor.id, result([survivor.id, ...ids], [op]));
    },

    split(req: MockRequest<'splitActor'>) {
      const rec = get(req.path.id);
      checkIfMatch(req, etagFor(rec.id, rec.revision));
      checkText('reason', req.body.reason, 1000, true);
      if (typeof req.body.name === 'string') checkText('name', req.body.name, 200, true);
      live(rec);
      const src = members(rec.id);
      const moving = [...new Set(req.body.sources)];
      if (
        moving.length === 0 ||
        moving.length > 1000 ||
        moving.length >= src.length ||
        moving.some((m) => !src.includes(m))
      )
        problem('validation_failed', 'a non-empty proper subset of the actor’s sources', {
          errors: [{ location: 'body', field: 'sources', message: 'proper subset of the members' }],
        });
      const pin = pins.find(
        (p) =>
          p.mode === 'together' &&
          ((moving.includes(p.a) && !moving.includes(p.b) && src.includes(p.b)) ||
            (moving.includes(p.b) && !moving.includes(p.a) && src.includes(p.a))),
      );
      if (pin)
        problem(
          'conflict',
          `sources ${pin.a} and ${pin.b} are pinned together (operation ${pin.op})`,
        );
      const child: ActorRec = {
        id: typedId(rng.fork(`split${seq}`), 'act'),
        name: req.body.name?.trim() || null,
        status: 'live',
        mergedInto: null,
        splitFrom: rec.id,
        absorbed: [],
        notes: [],
        revision: 1,
        createdAt: ctx.now,
        updatedAt: ctx.now,
        cohesion: null,
        reviewRequired: false,
        intelRefs: [],
        origin: rec.origin,
      };
      actors.set(child.id, child);
      order.push(child.id);
      for (const m of moving) owner.set(m, child.id);
      bump(rec);
      const op = record(
        req,
        { kind: 'split', actor: rec.id, sources: moving, name: child.name, new_actor: child.id },
        [rec.id, child.id],
        req.body.reason.trim(),
        () => {
          for (const m of moving) owner.set(m, rec.id);
          child.status = 'retired';
          bump(child);
          bump(rec);
        },
      );
      return reply(rec.id, result([rec.id, child.id], [op]));
    },

    pin(req: MockRequest<'pinActorSources'>) {
      const rec = get(req.path.id);
      checkIfMatch(req, etagFor(rec.id, rec.revision));
      const { a, b, mode, reason } = req.body;
      checkText('reason', reason, 1000, true);
      if (!members(rec.id).includes(a))
        problem('validation_failed', '`a` must be a source of this actor', {
          errors: [{ location: 'body', field: 'a', message: 'not a source of the actor' }],
        });
      if (a === b || !owner.has(b))
        problem('validation_failed', '`b` must be another known source', {
          errors: [{ location: 'body', field: 'b', message: 'unknown source' }],
        });
      const fromActor = owner.get(b) ?? '';
      const touched = [rec.id, ...(fromActor !== rec.id ? [fromActor] : [])];
      if (mode === 'together' && fromActor !== rec.id) {
        const other = get(fromActor);
        live(other);
        owner.set(b, rec.id);
        bump(other);
      }
      bump(rec);
      const op = record(
        req,
        mode === 'together' ? { kind: 'pin_together', a, b } : { kind: 'pin_apart', a, b },
        touched,
        reason.trim(),
        () => {
          const i = pins.findIndex((p) => p.op === op.id);
          if (i >= 0) pins.splice(i, 1);
          if (mode === 'together' && fromActor !== rec.id) owner.set(b, fromActor);
          bump(rec);
        },
      );
      pins.push({ a, b, mode, op: op.id });
      return reply(rec.id, result(touched, [op]));
    },

    undo(req: MockRequest<'undoActorOperation'>) {
      checkText('reason', req.body.reason, 1000, true);
      const target = ops.find((o) => o.op.id === req.path.op);
      if (!target) problem('not_found', 'no such operation');
      if (target.op.action.kind === 'undo') problem('conflict', 'an undo cannot be undone');
      if (target.op.undone) problem('conflict', 'this operation was already undone');
      const later = ops.find(
        (o) =>
          o.seq > target.seq &&
          o.op.active &&
          o.op.action.kind !== 'undo' &&
          o.op.actors.some((a) => target.op.actors.includes(a)),
      );
      if (later)
        problem(
          'conflict',
          `operation ${later.op.id} (${later.op.action.kind}) still depends on it; undo it first`,
        );
      target.undo();
      const undoOp = record(
        req,
        { kind: 'undo', op: target.op.id },
        [...target.op.actors],
        req.body.reason.trim(),
        () => undefined,
      );
      undoOp.active = false;
      target.op.active = false;
      target.op.undone = {
        at: undoOp.at,
        author: undoOp.author,
        op: undoOp.id,
        reason: undoOp.reason,
      };
      for (const id of target.op.actors) {
        const rec = actors.get(id);
        if (rec) bump(rec);
      }
      return { status: 200 as const, body: result(target.op.actors, [undoOp]) };
    },
  };
}

const ACTOR_SPEC: ListSpec<S.ActorSummary> = {
  catalog: ACTOR_CATALOG,
  fields: {
    id: (a) => a.id,
    name: (a) => a.name,
    status: (a) => a.status,
    sources: (a) => a.source_count,
    sessions: (a) => a.sessions,
    first_seen: (a) => a.first_seen,
    last_seen: (a) => a.last_seen,
    class: (a) => a.source_classes,
    address: (a) => a.addresses,
    vuln: (a) => a.vulns,
    tool: (a) => a.tools,
    technique: (a) => a.techniques,
    decoy: (a) => a.decoys,
    source: (a) => a.addresses,
    cohesion: (a) => a.cohesion,
    review_required: (a) => a.review_required,
    merged_into: (a) => a.merged_into,
    updated_at: (a) => a.updated_at,
  },
  freeText: (a) => [a.name ?? '', ...a.vulns, ...a.tools, ...a.addresses],
  id: (a) => a.id,
};

const CAMPAIGN_SPEC: ListSpec<S.CampaignSummary> = {
  catalog: CAMPAIGN_CATALOG,
  fields: {
    id: (c) => c.id,
    ongoing: (c) => c.ongoing,
    start: (c) => c.start,
    end: (c) => c.end,
    last_seen: (c) => c.last_seen,
    theme: (c) => c.themes.map((t) => t.value),
    vuln: (c) => c.vulns,
    product: (c) => c.products,
    tool: (c) => c.tools,
    technique: (c) => c.techniques,
    actor: (c) => c.actor_ids,
    actors: (c) => c.actor_count,
    sources: (c) => c.source_count,
  },
  freeText: (c) => [...c.vulns, ...c.products, ...c.tools, ...c.themes.map((t) => t.value)],
  id: (c) => c.id,
};

const OPERATION_SPEC: ListSpec<S.ActorOperation> = {
  catalog: OPERATION_CATALOG,
  fields: {
    id: (o) => o.id,
    kind: (o) => o.action.kind,
    author: (o) => o.author,
    at: (o) => o.at,
    active: (o) => o.active,
    actor: (o) => o.actors,
    reason: (o) => o.reason,
  },
  freeText: (o) => [o.reason],
  id: (o) => o.id,
};

export default defineMock((ctx) => {
  const b = createActorsBackend(ctx);
  return {
    catalogs: {
      listActors: ACTOR_CATALOG,
      listCampaigns: CAMPAIGN_CATALOG,
      listActorOperations: OPERATION_CATALOG,
    },
    handlers: {
      listActors: (req) => {
        const rows = b.order
          .map((id) => b.actors.get(id))
          .filter((a): a is NonNullable<typeof a> => !!a)
          .filter((a) => req.query.include_retired === true || a.status === 'live')
          .map(b.summary);
        return listPage(req, rows, ACTOR_SPEC);
      },
      getActor: (req) => {
        const rec = b.actors.get(req.path.id);
        if (!rec) problem('not_found', 'no such actor');
        const body = b.detail(rec);
        return { status: 200, body, etag: body.etag };
      },
      updateActor: (req) => b.update(req),
      mergeActors: (req) => {
        if (!ctx.hasFault('cluster_queue')) return b.merge(req);
        const rec = b.get(req.path.id);
        checkIfMatch(req, etagFor(rec.id, rec.revision));
        return b.enqueue(
          req,
          {
            actor: rec.id,
            kind: 'merge',
            action: { kind: 'merge', survivor: rec.id, absorbed: req.body.actors },
            expected: rec.revision,
          },
          () => operationOf(b.merge(req)),
        );
      },
      splitActor: (req) => {
        if (!ctx.hasFault('cluster_queue')) return b.split(req);
        const rec = b.get(req.path.id);
        checkIfMatch(req, etagFor(rec.id, rec.revision));
        return b.enqueue(
          req,
          {
            actor: rec.id,
            kind: 'split',
            action: { kind: 'split', actor: rec.id, sources: req.body.sources },
            expected: rec.revision,
          },
          () => operationOf(b.split(req)),
        );
      },
      pinActorSources: (req) => {
        if (!ctx.hasFault('cluster_queue')) return b.pin(req);
        const rec = b.get(req.path.id);
        checkIfMatch(req, etagFor(rec.id, rec.revision));
        const { a, b: other, mode } = req.body;
        const kind = mode === 'together' ? 'pin_together' : 'pin_apart';
        return b.enqueue(
          req,
          { actor: rec.id, kind, action: { kind, a, b: other }, expected: rec.revision },
          () => operationOf(b.pin(req)),
        );
      },
      getClusterOperation: (req) => ({ status: 200, body: b.clusterOperation(req.path.id) }),
      listActorOperations: (req) => {
        if (!b.actors.has(req.path.id)) problem('not_found', 'no such actor');
        const rows = b.ops.map((o) => o.op).filter((o) => o.actors.includes(req.path.id));
        return listPage(req, rows, OPERATION_SPEC);
      },
      undoActorOperation: (req) => {
        // The undo of a request the engine applied names the request, and is queued like it.
        const applied = b.queued.get(req.path.op)?.applied;
        if (applied === undefined) return b.undo(req);
        const about = b.clusterOperation(req.path.op);
        return b.enqueue(
          req,
          {
            actor: about.actor ?? '',
            kind: 'undo',
            action: { kind: 'undo', op: applied },
            expected: null,
          },
          () => operationOf(b.undo({ ...req, path: { op: applied } })),
        );
      },
      listCampaigns: (req) => {
        const rows: S.CampaignSummary[] = b.campaigns().map((c) => ({
          id: c.id,
          actor_count: c.actor_count,
          actor_ids: c.actor_ids,
          end: c.end,
          last_seen: c.last_seen,
          ongoing: c.ongoing,
          products: c.products,
          source_count: c.source_count,
          start: c.start,
          techniques: c.techniques,
          themes: c.themes,
          tools: c.tools,
          vulns: c.vulns,
        }));
        return listPage(req, rows, CAMPAIGN_SPEC);
      },
      getCampaign: (req) => {
        const c = b.campaigns().find((x) => x.id === req.path.id);
        if (!c) problem('not_found', 'no such campaign');
        return { status: 200, body: c };
      },
    },
  };
});
