/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Illustrative state of the profile studio mock: profile versions (registered channel beside the
 * registry's bundle record), lab scorecards and diffs, probe corpora, the miss queue, gate
 * overrides and the decoys' vuln packs. Everything is derived from the shared mock world
 * (`ctx.world`: products, decoys, sessions) and the seed; time comes from `ctx.now`.
 *
 * Version labels (`<base>+r0`, `+r2`, `+lab1`, `+r3`) are bundle revisions invented for the mock (the fleet mock uses the same labels and entity-tag formula, so its `getProfileVersion` and `listDecoys` tags fit these changes), response excerpts are
 * marked `X-Mock-Data: illustrative`, and no product banner appears anywhere (rule R1).
 *
 * The state is kept per mock context (one per transport), so the profiles mock and the test stub
 * of the fleet operations it depends on (`testing.ts`) agree on decoys and entity tags.
 */

import type { SuccessBody } from '@/api';
import { etagFor, fakeSha256, iso, typedId, type MockContext } from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import {
  PRODUCTS,
  productPacks as worldProductPacks,
  type MockBundle,
  type MockDecoy,
} from '@/api/mock/world';
import type * as S from '@/api/schemas';
import { toEscaped, utf8 } from '@/lib/bytes';
import { createRng } from '@/lib/random';

type DecoyView = SuccessBody<'getDecoy'>;
type ProfileVersionView = SuccessBody<'getProfileVersion'>;

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** Registry record of a bundle (what `rsh-profile` knows). */
export type BundleRecord = MockBundle;

export interface VersionRecord {
  name: string;
  version: string;
  key: S.ProfileRef;
  /** Registered channel; `null`: in the registry only, not registered for deployment. */
  channel: S.ReleaseChannel | null;
  revision: number;
  bundleSha256: string;
  signedBy: string | null;
  notes: string | null;
  created: number;
  updated: number;
  updatedBy: string;
  /** `null`: the registry does not know the bundle. */
  registry: BundleRecord | null;
}

export interface DecoyRecord {
  world: MockDecoy;
  persona: string;
  lifecycle: S.LifecycleState;
  profile: S.ProfileRef;
  surfaces: S.Surface[];
  packs: string[];
  revision: number;
  created: number;
  updated: number;
  updatedBy: string;
}

export interface MissRecord {
  miss: Omit<S.MissView, 'etag'>;
}

export interface ProfilesState {
  versions: Map<string, VersionRecord>;
  decoys: Map<string, DecoyRecord>;
  misses: Map<string, MissRecord>;
  overrides: Map<string, S.GateOverride>;
  corpora: S.CorpusSet[];
  /** Worker keys (`listLabWorkers`): a job is only offered while one is usable. */
  labWorkers: S.LabWorkerView[];
  /** The lab's queue, open and finished (`listLabJobs`); presence is added when served. */
  labJobs: S.LabJobView[];
  /** The last drift check of a version (`VersionScore.drift`). */
  drift: Map<string, S.DriftSummary>;
}

/** Name of a profile reference (`name@version` → `name`). */
export function profileName(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(0, at);
}

/** Version of a profile reference (`name@version` → `version`). */
export function profileVersion(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? '' : ref.slice(at + 1);
}

/** Vuln pack identifiers of a product (one per vulnerability label of the world catalog). */
function productPacks(productKey: string): string[] {
  const p = PRODUCTS.find((x) => x.key === productKey);
  return p ? worldProductPacks(p) : [];
}

/**
 * Versions of the shared world (`World.profileVersions`, which the fleet mock registers for
 * deployment): their registered channel beside the registry's record of the bundle.
 */
function buildVersions(ctx: MockContext): Map<string, VersionRecord> {
  const out = new Map<string, VersionRecord>();
  for (const v of ctx.world.profileVersions) {
    const created = ctx.now - v.ageDays * DAY;
    out.set(v.key, {
      name: v.name,
      version: v.version,
      key: v.key,
      channel: v.channel,
      revision: 1,
      bundleSha256: v.bundleSha256,
      signedBy: v.signedBy,
      notes: v.notes,
      created,
      updated: created + HOUR,
      updatedBy: 'dev-deception-lead',
      registry: v.registry ? { ...v.registry, packs: [...v.registry.packs] } : null,
    });
  }
  return out;
}

function lifecycleOf(d: MockDecoy): S.LifecycleState {
  switch (d.health) {
    case 'down':
      return 'paused';
    case 'burned':
      return 'burned';
    default:
      return 'active';
  }
}

function buildDecoys(ctx: MockContext): Map<string, DecoyRecord> {
  const out = new Map<string, DecoyRecord>();
  for (const d of ctx.world.decoys) {
    const product = PRODUCTS.find((p) => p.key === d.productKey);
    const packs = productPacks(d.productKey);
    const r = createRng(`packs:${d.id}`);
    out.set(d.id, {
      world: d,
      persona: d.personaId,
      lifecycle: lifecycleOf(d),
      profile: d.profile,
      surfaces: Object.entries(product?.ports ?? {}).map(([protocol, port]) => ({
        port,
        protocol,
      })),
      packs: packs.length > 1 ? packs.slice(0, -1).filter(() => r.chance(0.6)) : [],
      revision: 1,
      created: ctx.now - 45 * DAY,
      updated: ctx.now - 45 * DAY,
      updatedBy: 'dev-deception-lead',
    });
  }
  return out;
}

/** The decoy as the fleet module serves it (`getDecoy`), with the entity tag of its revision. */
export function decoyView(rec: DecoyRecord): DecoyView {
  const d = rec.world;
  return {
    id: d.id,
    meta: {
      created_at: iso(rec.created),
      created_by: 'dev-deception-lead',
      updated_at: iso(rec.updated),
      updated_by: rec.updatedBy,
      revision: rec.revision,
      etag: etagFor(`decoy:${d.id}`, rec.revision),
    },
    spec: {
      id: d.id,
      name: d.host,
      addresses: [d.ip],
      exposure: d.exposure,
      lifecycle: rec.lifecycle,
      persona: rec.persona,
      sensor_group: `group-${d.sensorId.slice(-4)}`,
      labels: { product: d.productKey },
      profiles: [{ profile: rec.profile, surfaces: rec.surfaces, vuln_packs: [...rec.packs] }],
    },
  };
}

/** A registered profile version as the fleet module serves it (`getProfileVersion`). */
export function versionView(rec: VersionRecord): ProfileVersionView | null {
  if (rec.channel === null) return null;
  return {
    id: rec.key,
    meta: {
      created_at: iso(rec.created),
      created_by: 'dev-deception-lead',
      updated_at: iso(rec.updated),
      updated_by: rec.updatedBy,
      revision: rec.revision,
      etag: etagFor(`profile_version:${rec.key}`, rec.revision),
    },
    spec: {
      profile: rec.key,
      channel: rec.channel,
      bundle_sha256: rec.bundleSha256,
      signed_by: rec.signedBy,
      notes: rec.notes,
    },
  };
}

const CORPUS_SETS: readonly {
  set: string;
  version: number;
  probes: number;
  services: string[];
  tags: string[];
  lint: string;
  description: string;
}[] = [
  {
    set: 'http-baseline',
    version: 7,
    probes: 48,
    services: ['http', 'https'],
    tags: ['class:root', 'class:static', 'tool:generic-crawler'],
    lint: 'ok',
    description: 'Ordinary requests a crawler or a person sends first.',
  },
  {
    set: 'http-errors',
    version: 4,
    probes: 36,
    services: ['http', 'https'],
    tags: ['class:error', 'class:method', 'tool:fuzzer'],
    lint: 'ok',
    description: 'Malformed lines, unknown methods, oversized headers, missing paths.',
  },
  {
    set: 'scanner-fingerprints',
    version: 11,
    probes: 120,
    services: ['http', 'https', 'ssh'],
    tags: ['tool:scanner-a', 'tool:scanner-b', 'class:fingerprint'],
    lint: 'warnings',
    description: 'Probes that public scanners use to classify a service.',
  },
  {
    set: 'tls-handshakes',
    version: 3,
    probes: 22,
    services: ['https'],
    tags: ['class:tls', 'tool:handshake-survey'],
    lint: 'ok',
    description: 'Client hellos of common clients and survey tools.',
  },
  {
    set: 'ssh-transport',
    version: 2,
    probes: 15,
    services: ['ssh'],
    tags: ['class:kex', 'class:banner'],
    lint: 'ok',
    description: 'Identification and key exchange variants.',
  },
  {
    set: 'detector-suite',
    version: 5,
    probes: 64,
    services: ['http', 'https', 'ssh', 'smb'],
    tags: ['tool:honeypot-detector', 'class:detector'],
    lint: 'errors',
    description: `Known honeypot detectors. Note from the lab: ${HOSTILE.markup}`,
  },
];

function buildCorpora(now: number): S.CorpusSet[] {
  return CORPUS_SETS.map((c, i) => ({
    id: `${c.set}@${c.version}`,
    set: c.set,
    version: c.version,
    probes: c.probes,
    services: c.services,
    tags: c.tags,
    lint: c.lint,
    description: c.description,
    sha256: fakeSha256(`corpus:${c.set}@${c.version}`),
    updated_at: iso(now - (i * 5 + 2) * DAY),
  }));
}

const MISS_REASONS = ['no_route', 'no_class_rule', 'handler_failed'] as const;
const MISS_TARGETS = [
  '/api/v2/status?verbose=1',
  '/cgi-bin/diag.cgi',
  '/remote/info?lang=xx',
  '/admin/backup/export',
  '/.well-known/unknown-probe',
  '/portal/assets/app.js.map',
  '/rest/session/refresh',
  '/static/../config.ini',
];

function buildMisses(
  ctx: MockContext,
  versions: Map<string, VersionRecord>,
): Map<string, MissRecord> {
  const out = new Map<string, MissRecord>();
  const rng = ctx.rng('profiles-misses');
  const fleet = [...versions.values()].filter((v) => v.channel === 'fleet');
  const statuses: S.MissStatus[] = ['open', 'open', 'open', 'replaying', 'replayed', 'closed'];
  for (let i = 0; i < 36; i++) {
    const v = fleet[i % fleet.length];
    if (!v) break;
    const decoys = ctx.world.decoys.filter((d) => d.profile === v.key);
    const sessions = ctx.world.sessions
      .filter((s) => s.summary.profile === v.key && !s.hostile)
      .slice(i % 3, (i % 3) + 1 + (i % 4));
    const product = PRODUCTS.find((p) => p.profile === v.key);
    const protocol = product?.protocols.includes('ssh') && i % 7 === 3 ? 'ssh' : 'http';
    const hostile = i === 4;
    const target = hostile ? HOSTILE.markup : (MISS_TARGETS[i % MISS_TARGETS.length] ?? '/');
    const method = protocol === 'ssh' ? 'exec' : rng.pick(['GET', 'POST', 'PUT', 'OPTIONS']);
    const raw =
      protocol === 'ssh'
        ? `exec ${hostile ? HOSTILE.terminalEscape : 'uname -a; cat /proc/version'}`
        : `${method} ${target} HTTP/1.1\r\nHost: ${decoys[0]?.host ?? 'decoy.example'}\r\nUser-Agent: ${hostile ? HOSTILE.crlf : 'illustrative-client/1.0'}\r\n\r\n`;
    const status = statuses[i % statuses.length] ?? 'open';
    const lastSeen = ctx.now - rng.int(1, 20 * 24) * HOUR;
    const firstSeen = lastSeen - rng.int(1, 30 * 24) * HOUR;
    const id = typedId(rng, 'mis');
    const requestSha = fakeSha256(`miss-request:${id}`);
    const jobAt = lastSeen + HOUR;
    const job = (state: S.LabJobState): S.LabJob => ({
      id: typedId(rng, 'lrp'),
      miss: id,
      profile: v.key,
      queued_at: iso(Math.min(jobAt, ctx.now)),
      queued_by: 'dev-deception-lead',
      reference: 'unpatched',
      request_sha256: requestSha,
      state,
    });
    const replays =
      status === 'replaying'
        ? [job('queued')]
        : status === 'replayed' || status === 'closed'
          ? [job('done')]
          : [];
    const miss: Omit<S.MissView, 'etag'> = {
      id,
      profile: v.key,
      reason: MISS_REASONS[i % MISS_REASONS.length] ?? 'no_route',
      basis: i % 5 === 0 ? 'none' : i % 4 === 0 ? 'twin' : 'degraded',
      status,
      count: rng.int(1, 240),
      first_seen: iso(firstSeen),
      last_seen: iso(lastSeen),
      decoys: decoys.slice(0, 3).map((d) => d.id),
      sessions: sessions.map((s) => s.summary.id),
      near_route: protocol === 'http' ? `${method} /api/v2/*` : null,
      request: {
        protocol,
        method,
        target: protocol === 'http' ? target : null,
        excerpt: toEscaped(utf8(raw)).slice(0, 600),
        request_sha256: i % 9 === 8 ? null : requestSha,
      },
      replays,
      proposed:
        status === 'replayed' || status === 'closed'
          ? {
              route_id: `route-${id.slice(-6)}`,
              tier: i % 2 === 0 ? 'exact' : 'parametric',
              detail: 'Illustrative: answer recorded from the unpatched reference.',
              job: replays[0]?.id ?? null,
            }
          : null,
      closure:
        status === 'closed'
          ? {
              closed_at: iso(Math.min(lastSeen + 2 * DAY, ctx.now)),
              closed_by: 'dev-deception-lead',
              resolution: 'accepted',
              note: 'Degraded answer is indistinguishable at this volume.',
            }
          : null,
      revision: 1,
    };
    out.set(id, { miss });
  }
  return out;
}

function buildLabWorkers(ctx: MockContext): S.LabWorkerView[] {
  const rng = ctx.rng('profiles-lab-workers');
  return [
    {
      id: typedId(rng, 'lbw'),
      name: 'lab-bench-1.example',
      created_at: iso(ctx.now - 40 * DAY),
      created_by: 'dev-admin',
      expires_at: iso(ctx.now + 50 * DAY),
      last_used_at: iso(ctx.now - 2 * 60_000),
      revoked_at: null,
    },
  ];
}

/** Whether a worker key is neither revoked nor expired (`LabWorkerKey::usable`). */
export function labWorkerUsable(w: S.LabWorkerView, now: number): boolean {
  return !w.revoked_at && Date.parse(w.expires_at) > now;
}

/** When a worker whose key still works last called; `null`: never (`LabPresence`). */
export function labPresence(state: ProfilesState, now: number): S.LabPresence {
  const seen = state.labWorkers
    .filter((w) => labWorkerUsable(w, now))
    .map((w) => w.last_used_at)
    .filter((t): t is string => t != null)
    .sort();
  return { worker_last_seen: seen.at(-1) ?? null };
}

/** Probe sets a job was made with (name, version and digest). */
function labCorpora(): S.LabCorpus[] {
  return CORPUS_SETS.slice(0, 2).map((c) => ({
    set: c.set,
    version: c.version,
    sha256: fakeSha256(`corpus:${c.set}@${c.version}`),
  }));
}

export function labProvenance(name: string): S.LabProvenance {
  return {
    reference: `ref-${name}-unpatched`,
    image: `registry.example/reference/${name}`,
    image_digest: `sha256:${fakeSha256(`image:${name}`)}`,
    capture_ids: [`capture-${name}-1`],
    corpora: labCorpora(),
  };
}

/**
 * The lab's queue: the replays the misses list, a score the worker holds, a job that failed
 * and a finished drift check. Every state is one the server can give.
 */
function buildLabJobs(
  ctx: MockContext,
  versions: Map<string, VersionRecord>,
  misses: Map<string, MissRecord>,
  worker: S.LabWorkerRef,
): { jobs: S.LabJobView[]; drift: Map<string, S.DriftSummary> } {
  const rng = ctx.rng('profiles-lab-jobs');
  const jobs: S.LabJobView[] = [];
  const view = (
    over: Pick<S.LabJobView, 'id' | 'spec' | 'state' | 'queued_at' | 'queued_by'> &
      Partial<S.LabJobView>,
  ): S.LabJobView => ({
    kind: over.spec.kind,
    attempts: 0,
    lab: { worker_last_seen: null },
    ...over,
  });
  for (const { miss } of misses.values()) {
    for (const j of miss.replays ?? []) {
      const done = j.state === 'done';
      const at = Date.parse(j.queued_at);
      jobs.push(
        view({
          id: j.id,
          spec: {
            kind: 'miss_replay',
            miss: miss.id,
            profile: miss.profile,
            protocol: miss.request.protocol,
            reference: j.reference ?? null,
            request_sha256: j.request_sha256,
          },
          state: done ? 'done' : 'queued',
          queued_at: j.queued_at,
          queued_by: j.queued_by,
          ...(done
            ? {
                attempts: 1,
                worker,
                started_at: iso(Math.min(at + 60_000, ctx.now)),
                finished_at: iso(Math.min(at + 120_000, ctx.now)),
                provenance: labProvenance(profileName(miss.profile)),
              }
            : {}),
        }),
      );
    }
  }
  const all = [...versions.values()];
  const canary = all.find((v) => v.channel === 'canary');
  if (canary)
    jobs.push(
      view({
        id: typedId(rng, 'lrp'),
        spec: {
          kind: 'score',
          profile: canary.key,
          bundle_sha256: canary.bundleSha256,
          corpora: labCorpora(),
        },
        state: 'leased',
        attempts: 1,
        worker,
        queued_at: iso(ctx.now - 10 * 60_000),
        queued_by: 'dev-deception-lead',
        started_at: iso(ctx.now - 4 * 60_000),
        lease_expires_at: iso(ctx.now + 6 * 60_000),
      }),
    );
  const development = all.find((v) => v.channel === 'development');
  if (development)
    jobs.push(
      view({
        id: typedId(rng, 'lrp'),
        spec: {
          kind: 'score',
          profile: development.key,
          bundle_sha256: development.bundleSha256,
          corpora: labCorpora(),
        },
        state: 'failed',
        attempts: 3,
        worker,
        queued_at: iso(ctx.now - 2 * DAY),
        queued_by: 'dev-deception-lead',
        started_at: iso(ctx.now - 2 * DAY + 60_000),
        finished_at: iso(ctx.now - DAY),
        detail: 'the lease lapsed on the last of 3 tries',
      }),
    );
  const drift = new Map<string, S.DriftSummary>();
  const fleet = all.find((v) => v.channel === 'fleet');
  if (fleet) {
    const id = typedId(rng, 'lrp');
    const provenance = labProvenance(fleet.name);
    jobs.push(
      view({
        id,
        spec: {
          kind: 'drift',
          profile: fleet.key,
          bundle_sha256: fleet.bundleSha256,
          reference: provenance.reference,
          corpora: labCorpora(),
        },
        state: 'done',
        attempts: 1,
        worker,
        queued_at: iso(ctx.now - 3 * DAY),
        queued_by: 'dev-deception-lead',
        started_at: iso(ctx.now - 3 * DAY + 60_000),
        finished_at: iso(ctx.now - 3 * DAY + 180_000),
        provenance,
      }),
    );
    drift.set(fleet.key, {
      profile: fleet.key,
      checked_at: iso(ctx.now - 3 * DAY + 180_000),
      job: id,
      worker,
      compared: 48,
      changed: 0,
      changed_probes: [],
      not_reported: 0,
      provenance,
    });
  }
  return { jobs, drift };
}

const STATES = new WeakMap<MockContext, ProfilesState>();

/** The profile studio state of one mock transport (built on first use). */
export function profilesState(ctx: MockContext): ProfilesState {
  let state = STATES.get(ctx);
  if (!state) {
    const versions = buildVersions(ctx);
    const misses = buildMisses(ctx, versions);
    const labWorkers = buildLabWorkers(ctx);
    const seeded = labWorkers[0] ?? { id: 'lbw_0', name: 'lab-bench-1.example' };
    const lab = buildLabJobs(ctx, versions, misses, { id: seeded.id, name: seeded.name });
    state = {
      versions,
      decoys: buildDecoys(ctx),
      misses,
      overrides: new Map(),
      corpora: buildCorpora(ctx.now),
      labWorkers,
      labJobs: lab.jobs,
      drift: lab.drift,
    };
    STATES.set(ctx, state);
  }
  return state;
}

/** A miss as served, with its entity tag. */
export function missView(rec: MissRecord): S.MissView {
  return { ...rec.miss, etag: etagFor(rec.miss.id, rec.miss.revision) };
}

/** Versions of a profile name, most advanced channel first (registry-only last). */
export function versionsOf(state: ProfilesState, name: string): VersionRecord[] {
  const rank = (c: S.ReleaseChannel | null) =>
    c === 'fleet' ? 0 : c === 'canary' ? 1 : c === 'development' ? 2 : c === null ? 3 : 4;
  return [...state.versions.values()]
    .filter((v) => v.name === name)
    .sort((a, b) => rank(a.channel) - rank(b.channel) || b.created - a.created);
}

/**
 * The lab's scorecard of a version (deterministic; failing layers follow the gate reasons).
 * As the server computes it: the lab measures no timing and no fingerprints and gives no
 * waiver, so a score fails or is incomplete and never passes.
 */
export function scorecardOf(v: VersionRecord, now: number): S.Scorecard | null {
  const reg = v.registry;
  if (!reg || reg.gate.status === 'not_measured') return null;
  const failed = reg.gate.status === 'failed';
  const r = createRng(`scorecard:${v.key}`);
  const fails = (layer: string) => failed && reg.gate.reasons?.some((x) => x.startsWith(layer));
  const bytes = fails('bytes') ? 0.91 : 1;
  const tools = 0.97;
  const layers: S.LayerScore[] = [
    {
      name: 'bytes',
      threshold: 1,
      value: bytes,
      state: bytes >= 1 ? 'passed' : 'failed',
      detail: bytes >= 1 ? '' : `Below its threshold on ${r.int(2, 9)} probes.`,
    },
    {
      name: 'timing',
      state: 'not-measured',
      value: null,
      threshold: null,
      detail: 'the lab has no measurement of this layer',
    },
    {
      name: 'fingerprints',
      state: 'not-measured',
      value: null,
      threshold: null,
      detail: 'the lab has no measurement of this layer',
    },
    { name: 'tools', threshold: 0.95, value: tools, state: 'passed', detail: '' },
    { name: 'consistency', threshold: 1, value: 1, state: 'passed', detail: '' },
  ];
  const job = typedId(r, 'lrp');
  return {
    profile: v.key,
    bundle_sha256: reg.bundleSha256,
    measured_at: reg.gate.measured_at ?? iso(now - DAY),
    score: failed ? 71 + r.int(0, 9) : 92 + r.int(0, 7),
    verdict: bytes >= 1 ? 'incomplete' : 'fail',
    layers,
    sets: CORPUS_SETS.slice(0, 4).map((c) => {
      const off = failed && c.set === 'http-errors';
      return {
        set: `${c.set}@${c.version}`,
        probes: c.probes,
        byte_parity: off ? 0.86 : 1,
        verdict: off ? ('fail' as const) : ('pass' as const),
        held_out: c.set === 'scanner-fingerprints',
      };
    }),
    provenance: labProvenance(v.name),
    job,
    detail: null,
  };
}

const PROBES = [
  ['http-baseline/get-root', 'root'],
  ['http-baseline/head-root', 'root'],
  ['http-baseline/get-favicon', 'static'],
  ['http-errors/unknown-method', 'method'],
  ['http-errors/missing-path', 'error'],
  ['http-errors/oversized-header', 'error'],
  ['scanner-fingerprints/probe-17', 'fingerprint'],
  ['tls-handshakes/legacy-client', 'tls'],
] as const;

/** The lab's latest diff of a version against its reference (illustrative excerpts). */
export function diffOf(v: VersionRecord, now: number): S.ProfileDiff | null {
  const reg = v.registry;
  if (!reg || reg.gate.status === 'not_measured') return null;
  const failing = reg.gate.status === 'failed' ? 3 : v.name.length % 2 === 0 ? 1 : 0;
  const probes: S.ProbeDiff[] = PROBES.map(([probe, routeClass], i) => {
    const passed = i < PROBES.length - failing ? true : false;
    if (passed) return { probe, route_class: routeClass, passed, findings: [] };
    const expected = `HTTP/1.1 404 Not Found\r\nX-Mock-Data: illustrative\r\nContent-Length: 162\r\nConnection: close\r\n\r\n`;
    const actual =
      i === PROBES.length - 1
        ? `HTTP/1.1 404 Not Found\r\nX-Mock-Data: illustrative\r\nContent-Length: 171\r\n\r\n${HOSTILE.markup}${HOSTILE.terminalEscape}`
        : `HTTP/1.1 404 Not Found\r\nX-Mock-Data: illustrative\r\nConnection: close\r\nContent-Length: 162\r\n\r\n`;
    return {
      probe,
      route_class: routeClass,
      passed,
      findings: [
        {
          check: i === PROBES.length - 1 ? 'body' : 'header-names',
          message:
            i === PROBES.length - 1
              ? 'Body length and content differ from the reference.'
              : 'Header order differs from the reference.',
          expected: toEscaped(utf8(expected)),
          actual: toEscaped(utf8(actual)),
          segment: 'response',
          step: 0,
          run: 1,
          field: null,
        },
      ],
    };
  });
  const passed = probes.filter((p) => p.passed).length;
  const provenance = labProvenance(v.name);
  return {
    profile: v.key,
    corpus: provenance.corpora.map((c) => `${c.set}@${c.version}`).join(', '),
    measured_at: reg.gate.measured_at ?? iso(now - DAY),
    byte_parity: {
      total: probes.length,
      passed,
      failed: probes.length - passed,
      ratio: passed / probes.length,
    },
    probes,
    omitted: 0,
    reference: provenance.capture_ids,
    // The lab measures no timing.
    timing_passed: null,
    provenance,
    not_reported: 0,
  };
}

/**
 * Gate and signature problems of a version, as the API computes them: `soft` ones can be
 * overridden by two persons, `hard` ones never.
 */
export function blockersOf(v: VersionRecord): { soft: string[]; hard: string[] } {
  const soft: string[] = [];
  const hard: string[] = [];
  const b = v.registry;
  if (!b) {
    soft.push(
      'registry: the profile registry does not know this bundle (gate and signature unknown)',
    );
    return { soft, hard };
  }
  if (b.bundleSha256 !== v.bundleSha256)
    hard.push(
      `digest: the registry's bundle digest ${b.bundleSha256} differs from the registered ${v.bundleSha256}`,
    );
  if (b.signature.status === 'rejected') hard.push('signature: rejected');
  else if (b.signature.status !== 'verified') soft.push(`signature: ${b.signature.status}`);
  if (b.gate.status === 'not_measured') soft.push('gate: not measured');
  else if (b.gate.status === 'failed') {
    soft.push('gate: failed');
    for (const r of b.gate.reasons ?? []) soft.push(`gate: ${r}`);
  }
  return { soft, hard };
}
