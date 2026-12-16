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
import { PRODUCTS, type MockDecoy } from '@/api/mock/world';
import type * as S from '@/api/schemas';
import { toEscaped, utf8 } from '@/lib/bytes';
import { createRng } from '@/lib/random';

type DecoyView = SuccessBody<'getDecoy'>;
type ProfileVersionView = SuccessBody<'getProfileVersion'>;

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** Registry record of a bundle (what `rsh-profile` knows). */
export interface BundleRecord {
  bundleSha256: string;
  signature: S.SignatureState;
  gate: S.GateState;
  /** Vuln packs the bundle carries. */
  packs: string[];
}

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

/** Persona identifier of a world decoy (one persona per decoy), shared with the world mock. */
export function personaIdFor(decoyId: string): string {
  return typedId(createRng(`persona:${decoyId}`), 'prs');
}

/** Vuln pack identifiers of a product (one per vulnerability label of the world catalog). */
function productPacks(productKey: string): string[] {
  const p = PRODUCTS.find((x) => x.key === productKey);
  return (p?.vulns ?? []).map((v) => `pack-${v.id.toLowerCase()}`);
}

function gatePassed(at: number): S.GateState {
  return { status: 'passed', measured_at: iso(at), reasons: [] };
}

function verified(keyId: string): S.SignatureState {
  return { status: 'verified', key_id: keyId, algorithm: 'ed25519' };
}

const KEY_ID = 'profile-signing-2026';

function buildVersions(now: number): Map<string, VersionRecord> {
  const out = new Map<string, VersionRecord>();
  PRODUCTS.forEach((product, pi) => {
    const name = profileName(product.profile);
    const base = profileVersion(product.profile);
    const packs = productPacks(product.key);
    // The newest pack (the flaw seen most recently) ships in the canary and development bundles.
    const stablePacks = packs.length > 1 ? packs.slice(0, -1) : packs;
    const add = (
      version: string,
      channel: S.ReleaseChannel | null,
      registry: BundleRecord | null,
      ageDays: number,
      bundle?: string,
    ) => {
      const key = `${name}@${version}`;
      const sha = bundle ?? registry?.bundleSha256 ?? fakeSha256(`bundle:${key}`);
      out.set(key, {
        name,
        version,
        key,
        channel,
        revision: 1,
        bundleSha256: sha,
        signedBy: registry?.signature.key_id ?? null,
        notes:
          channel === 'withdrawn' ? 'Withdrawn after a timing regression (illustrative).' : null,
        created: now - ageDays * DAY,
        updated: now - ageDays * DAY + HOUR,
        updatedBy: 'dev-deception-lead',
        registry,
      });
    };
    const sha = (v: string) => fakeSha256(`bundle:${name}@${v}`);
    if (pi % 3 === 2)
      add(
        `${base}+r0`,
        'withdrawn',
        {
          bundleSha256: sha(`${base}+r0`),
          signature: verified(KEY_ID),
          gate: {
            status: 'failed',
            measured_at: iso(now - 90 * DAY),
            reasons: ['timing: 0.71 below 0.90'],
          },
          packs: stablePacks,
        },
        120,
      );
    add(
      base,
      'fleet',
      {
        bundleSha256: sha(base),
        signature: verified(KEY_ID),
        gate: gatePassed(now - 40 * DAY),
        packs: stablePacks,
      },
      60,
    );
    const canary = `${base}+r2`;
    const canaryFails = pi % 3 === 1;
    add(
      canary,
      'canary',
      {
        bundleSha256: sha(canary),
        signature: verified(KEY_ID),
        gate: canaryFails
          ? {
              status: 'failed',
              measured_at: iso(now - 2 * DAY),
              reasons: ['bytes: byte parity 0.91 below 0.98', 'timing: 0.84 below 0.90'],
            }
          : gatePassed(now - 3 * DAY),
        packs,
      },
      9,
    );
    const dev = `${base}+lab1`;
    const devCase = pi % 5;
    if (devCase === 3) {
      // The registry's digest differs from the registered one: never overridable.
      add(
        dev,
        'development',
        {
          bundleSha256: sha(`${dev}-rebuilt`),
          signature: verified(KEY_ID),
          gate: gatePassed(now - DAY),
          packs,
        },
        2,
        sha(dev),
      );
    } else {
      add(
        dev,
        'development',
        {
          bundleSha256: sha(dev),
          signature:
            devCase === 0
              ? { status: 'unverified', key_id: 'lab-key-unknown', algorithm: 'ed25519' }
              : devCase === 2
                ? { status: 'rejected', key_id: KEY_ID, algorithm: 'ed25519' }
                : verified(KEY_ID),
          gate: devCase === 1 ? { status: 'not_measured', reasons: [] } : gatePassed(now - DAY),
          packs,
        },
        2,
      );
    }
    if (pi % 3 === 0)
      add(
        `${base}+r3`,
        null,
        {
          bundleSha256: sha(`${base}+r3`),
          signature: { status: 'absent' },
          gate: { status: 'not_measured', reasons: [] },
          packs,
        },
        1,
      );
  });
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
      persona: personaIdFor(d.id),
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

const STATES = new WeakMap<MockContext, ProfilesState>();

/** The profile studio state of one mock transport (built on first use). */
export function profilesState(ctx: MockContext): ProfilesState {
  let state = STATES.get(ctx);
  if (!state) {
    const versions = buildVersions(ctx.now);
    state = {
      versions,
      decoys: buildDecoys(ctx),
      misses: buildMisses(ctx, versions),
      overrides: new Map(),
      corpora: buildCorpora(ctx.now),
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

/** The lab's scorecard of a version (deterministic; failing layers follow the gate reasons). */
export function scorecardOf(v: VersionRecord, now: number): S.Scorecard | null {
  const reg = v.registry;
  if (!reg || reg.gate.status === 'not_measured') return null;
  const failed = reg.gate.status === 'failed';
  const r = createRng(`scorecard:${v.key}`);
  const fails = (layer: string) => failed && reg.gate.reasons?.some((x) => x.startsWith(layer));
  const layer = (name: string, threshold: number, good: number, bad: number): S.LayerScore => {
    const value = fails(name) ? bad : good;
    return {
      name,
      threshold,
      value,
      state: value >= threshold ? 'passed' : 'failed',
      detail: fails(name) ? `Below its threshold on ${r.int(2, 9)} probes.` : '',
    };
  };
  const layers: S.LayerScore[] = [
    layer('bytes', 0.98, 0.99 + r.int(0, 9) / 1000, 0.91),
    layer('tools', 0.95, 0.97, 0.9),
    layer('timing', 0.9, 0.93 + r.int(0, 5) / 100, 0.84),
    layer('fingerprints', 1, 1, 0.8),
    { name: 'detectors', state: 'waived', detail: 'Waived by the gate file for this version.' },
    layer('consistency', 1, 1, 0.9),
  ];
  const verdict: S.LabVerdict = failed ? 'fail' : 'pass';
  return {
    profile: v.key,
    bundle_sha256: reg.bundleSha256,
    measured_at: reg.gate.measured_at ?? iso(now - DAY),
    score: failed ? 71 + r.int(0, 9) : 92 + r.int(0, 7),
    verdict,
    layers,
    sets: CORPUS_SETS.slice(0, 4).map((c) => ({
      set: `${c.set}@${c.version}`,
      probes: c.probes,
      byte_parity: failed && c.set === 'http-errors' ? 0.86 : 0.99,
      verdict: failed && c.set === 'http-errors' ? 'fail' : 'pass',
    })),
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
  return {
    profile: v.key,
    corpus: 'http-baseline@7',
    measured_at: reg.gate.measured_at ?? iso(now - DAY),
    byte_parity: {
      total: probes.length,
      passed,
      failed: probes.length - passed,
      ratio: passed / probes.length,
    },
    probes,
    omitted: 0,
    reference: [`ref-${v.name}-unpatched`],
    timing_passed: reg.gate.status !== 'failed',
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
