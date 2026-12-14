/**
 * Deterministic in-memory dataset behind the mock API. Everything derives from (seed, now,
 * sessionCount): the same inputs give the same decoys, actors, sessions, ids and bytes.
 *
 * Session summaries are generated up front (they are small); transactions, raw bytes, credentials
 * and artifacts are generated on demand from a per-session generator, so detail generation costs
 * nothing until a session is opened, and stays consistent with the summary.
 */

import {
  stageRank,
  type ExploitStage,
  type ResponseSource,
  type Severity,
  type SourceClass,
} from '@/domain/vocab';
import { createRng, type Rng } from '@/lib/random';
import type {
  Actor,
  ActorRef,
  Decoy,
  DecoyRef,
  Honeytoken,
  HoneytokenKind,
  SavedSearch,
  SessionSummary,
  TokenTrip,
} from '../types';
import {
  ACTOR_CLASSES,
  ACTOR_NAMES,
  ALL_VULNS,
  ASES,
  DIRECTORY,
  GENERIC_USERNAMES,
  HONEYTOKEN_TEMPLATES,
  PERSONA_ORGS,
  PRODUCTION_SYSTEMS,
  PRODUCTS,
  PRODUCT_BY_KEY,
  REGIONS,
  SSH_CLIENTS,
  STAGE_WEIGHTS,
  TOOLS,
  USER_AGENTS,
  type ProductDef,
  type VulnDef,
} from './catalog';

export interface MockOptions {
  seed: number;
  /** Reference time (epoch ms). Data spans the 90 days before it. */
  now: number;
  sessionCount: number;
}

const DAY = 86_400_000;
export const SPAN_DAYS = 90;

/** Extra per-actor generation parameters, not exposed through the API. */
interface ActorPlan {
  actor: Actor;
  productKeys: string[];
  vulns: VulnDef[];
  activeFrom: number;
  weight: number;
  asIndex: number;
  ua: string;
  sshClient: string;
}

export interface ArtifactSpec {
  index: number;
  kind: 'webshell' | 'script' | 'binary';
  size: number;
  family: string | null;
  verdict: 'malicious' | 'suspicious' | 'pending';
  fileName: string;
  sourceUrl: string | null;
  c2: string[];
  seed: number;
}

export interface Dataset {
  options: MockOptions;
  decoys: Decoy[];
  decoyById: Map<string, Decoy>;
  actors: Actor[];
  actorById: Map<string, Actor>;
  actorPlans: Map<string, ActorPlan>;
  /** Sorted by start time, most recent first. */
  sessions: SessionSummary[];
  sessionIndexById: Map<string, number>;
  /** Start times (epoch ms), parallel to `sessions`. */
  sessionStart: Float64Array;
  /** Artifact pool indices per session id. */
  sessionArtifacts: Map<string, number[]>;
  artifactSpecs: ArtifactSpec[];
  honeytokens: Honeytoken[];
  tokenTrips: TokenTrip[];
  savedSearches: SavedSearch[];
  /** First time each vulnerability was seen. */
  vulnFirstSeen: Map<string, number>;
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function decoyRef(d: Decoy): DecoyRef {
  return {
    id: d.id,
    persona: d.persona,
    profile: d.profile,
    product: d.product,
    exposure: d.exposure,
  };
}

function actorRef(a: Actor): ActorRef {
  return { id: a.id, name: a.name, confidence: a.confidence };
}

function ja4(rng: Rng): string {
  return `t13d${rng.int(10, 19)}${rng.int(10, 19)}h2_${rng.id(12).replace(/[^0-9a-f]/g, 'a')}_${rng.id(12).replace(/[^0-9a-f]/g, 'b')}`;
}

function hex(rng: Rng, n: number): string {
  let s = '';
  for (let i = 0; i < n; i++) s += '0123456789abcdef'[rng.int(0, 15)];
  return s;
}

// --- Decoys -------------------------------------------------------------------------------------

const INTERNET_DECOYS: Record<string, number> = {
  fortigate: 6,
  panos: 3,
  ivanti: 3,
  netscaler: 4,
  asa: 3,
  exchange: 4,
  wordpress: 4,
  iis: 3,
  openssh: 4,
};

function personaPrefix(p: ProductDef): string {
  switch (p.kind) {
    case 'edge':
      return p.key === 'fortigate' ? 'fw-edge' : 'vpn';
    case 'mail':
      return 'mail';
    case 'web':
      return p.key === 'wordpress' ? 'cms' : 'www';
    case 'server':
      return 'srv';
    case 'fileserver':
      return 'fs-store';
  }
}

function buildDecoys(rng: Rng, now: number): Decoy[] {
  const decoys: Decoy[] = [];
  let addr = 10;
  const counters = new Map<string, number>();
  const make = (p: ProductDef, internal: boolean) => {
    const prefix = personaPrefix(p);
    const n = (counters.get(prefix) ?? 0) + 1;
    counters.set(prefix, n);
    const org = internal
      ? { name: 'Corporate network', domain: 'corp.example', branded: false }
      : rng.pick(PERSONA_ORGS);
    const persona = internal
      ? `${prefix}-${String(10 + n).padStart(3, '0')}`
      : `${prefix}-${String(n).padStart(2, '0')}`;
    const region = internal ? 'internal' : rng.pick(REGIONS);
    const address = internal
      ? `198.51.100.${200 + decoys.filter((d) => d.exposure === 'internal').length}`
      : `198.51.100.${addr++}`;
    decoys.push({
      id: `dcy_${rng.id(8)}`,
      persona,
      profile: p.profile,
      product: p.product,
      exposure: internal ? 'internal' : 'internet',
      hostname: `${persona}.${org.domain}`,
      address,
      ports: p.protocols.map((pr) => p.ports[pr] ?? 0).filter((x) => x > 0),
      region,
      sensor: internal
        ? `sns-store-${String(n).padStart(2, '0')}`
        : `sns-${region}-${rng.int(1, 3)}`,
      status: 'healthy',
      branded: !internal && org.branded,
      fidelityScore: Math.round((0.975 + rng.next() * 0.025) * 1000) / 1000,
      missRate: Math.round(rng.next() * (p.kind === 'edge' ? 0.02 : 0.035) * 10000) / 10000,
      vulnPacks: p.vulns.filter(() => rng.chance(0.85)).map((v) => v.id),
      deployedAt: iso(now - rng.int(20, 160) * DAY),
      lastSessionAt: null,
    });
  };
  for (const p of PRODUCTS) {
    for (let i = 0; i < (INTERNET_DECOYS[p.key] ?? 0); i++) make(p, false);
  }
  const smb = PRODUCT_BY_KEY.get('smb');
  const ssh = PRODUCT_BY_KEY.get('openssh');
  if (smb) for (let i = 0; i < 3; i++) make(smb, true);
  if (ssh) make(ssh, true);
  // A few decoys need attention.
  const internet = decoys.filter((d) => d.exposure === 'internet');
  const statuses: Decoy['status'][] = ['degraded', 'degraded', 'down', 'burned'];
  rng.sample(internet, statuses.length).forEach((d, i) => {
    d.status = statuses[i] ?? 'healthy';
    if (d.status === 'degraded')
      d.missRate = Math.round((0.06 + rng.next() * 0.05) * 10000) / 10000;
  });
  return decoys;
}

// --- Actors -------------------------------------------------------------------------------------

function externalIp(rng: Rng): string {
  if (rng.chance(0.12))
    return `2001:db8:${rng.int(1, 0xfff).toString(16)}::${rng.int(1, 0xffff).toString(16)}`;
  return rng.chance(0.75) ? `203.0.113.${rng.int(1, 199)}` : `192.0.2.${rng.int(11, 99)}`;
}

function buildActors(rng: Rng, now: number): ActorPlan[] {
  const plans: ActorPlan[] = [];
  const exploitable = PRODUCTS.filter((p) => p.vulns.length > 0);
  ACTOR_NAMES.forEach((name, i) => {
    const sourceClass = i === 0 ? 'hands_on' : rng.weighted(ACTOR_CLASSES);
    const productKeys =
      sourceClass === 'commodity_bot'
        ? rng.sample(['fortigate', 'openssh', 'wordpress', 'exchange', 'iis'], rng.int(1, 3))
        : rng.sample(
            exploitable.map((p) => p.key),
            rng.int(1, 3),
          );
    if (sourceClass === 'hands_on' && !productKeys.some((k) => PRODUCT_BY_KEY.get(k)?.twinCapable))
      productKeys.push(rng.pick(['wordpress', 'openssh', 'exchange']));
    const vulns = productKeys.flatMap((k) => PRODUCT_BY_KEY.get(k)?.vulns ?? []);
    const asIndex = sourceClass === 'targeted' ? 10 : rng.pick([0, 1, 2, 3, 4, 5, 6, 7, 8, 11]);
    const as = ASES[asIndex] ?? ASES[0];
    const ipCount = sourceClass === 'exploit_sprayer' ? rng.int(3, 8) : rng.int(1, 4);
    const sourceIps = Array.from(new Set(Array.from({ length: ipCount }, () => externalIp(rng))));
    // Actor 0 is new: first activity within the last day (docs/05 §2.1 "what changed since yesterday").
    const activeFrom = i === 0 ? now - Math.round(0.8 * DAY) : now - rng.int(10, SPAN_DAYS) * DAY;
    const toolPool = sourceClass === 'commodity_bot' ? TOOLS.brute : TOOLS.exploit;
    const actor: Actor = {
      id: `act_${rng.id(6)}`,
      name,
      confidence: Math.round((0.55 + rng.next() * 0.42) * 100) / 100,
      sourceClass,
      firstSeen: iso(activeFrom),
      lastSeen: iso(activeFrom),
      sessionCount: 0,
      sourceIps,
      asns: [as.number],
      countries: [as.country],
      tools: rng.sample(toolPool, rng.int(1, 2)),
      vulns: vulns.map((v) => v.id),
      techniques: [],
      ja4: [ja4(rng)],
      honeytokensTaken: 0,
      summary: '',
    };
    plans.push({
      actor,
      productKeys,
      vulns,
      activeFrom,
      weight:
        sourceClass === 'exploit_sprayer'
          ? rng.int(5, 12)
          : sourceClass === 'commodity_bot'
            ? rng.int(6, 14)
            : rng.int(1, 4),
      asIndex,
      ua: rng.pick(USER_AGENTS),
      sshClient: rng.pick(SSH_CLIENTS),
    });
  });
  return plans;
}

// --- Sessions -----------------------------------------------------------------------------------

interface AsInfo {
  number: number;
  name: string;
  country: string;
  hosting: string;
}

const INTERNAL_AS: AsInfo = {
  number: 0,
  name: 'Corporate network',
  country: '--',
  hosting: 'Internal',
};

type Mode =
  | 'research'
  | 'own'
  | 'brute'
  | 'scan'
  | 'sprayer'
  | 'hands_on'
  | 'targeted'
  | 'internal'
  | 'novel';

const MODE_WEIGHTS: readonly (readonly [Mode, number])[] = [
  ['research', 16],
  ['own', 3],
  ['brute', 24],
  ['scan', 18],
  ['sprayer', 28],
  ['hands_on', 4],
  ['targeted', 1.6],
  ['internal', 0.35],
  ['novel', 0.5],
];

const GENERIC_PATHS = [
  '/',
  '/.env',
  '/favicon.ico',
  '/robots.txt',
  '/wp-login.php',
  '/phpinfo.php',
  '/.git/config',
  '/admin',
  '/login',
  '/api/v1/version',
  '/server-status',
  '/actuator/health',
];

const NOVEL_PATHS = [
  '/api/v2/session/../../cmdb/export?format=%c0%ae%c0%ae',
  '/remote/saml/login?relay=' + 'A'.repeat(64),
  '/dana-cached/hc/../../../data/var/%2e%2e',
  '/vpn/../vpns/portal/scripts/newbm.pl%00',
];

const DECOY_INTERNAL_HOSTS = [
  'WS-STORE-0142',
  'WS-STORE-0217',
  'LT-FIN-0031',
  'WS-HQ-1180',
  'POS-STORE-0450',
];

function pickStage(rng: Rng): ExploitStage {
  return rng.weighted(STAGE_WEIGHTS);
}

function techniquesFor(
  vulns: VulnDef[],
  stage: ExploitStage | null,
  mode: Mode,
  protocol: string,
): string[] {
  const t = new Set<string>();
  for (const v of vulns) for (const x of v.techniques) t.add(x);
  if (mode === 'research' || mode === 'own' || mode === 'scan') {
    t.add('T1595');
    if (vulns.length > 0) t.add('T1595.002');
  }
  if (mode === 'brute') {
    t.add('T1110');
    if (protocol === 'http') t.add('T1110.003');
  }
  if (stage && stageRank(stage) >= stageRank('payload')) t.add('T1105');
  if (stage && stageRank(stage) >= stageRank('execution')) t.add('T1059.004');
  if (stage === 'interactive') {
    t.add('T1082');
    t.add('T1083');
  }
  if (mode === 'internal') {
    t.add('T1135');
    t.add('T1021.002');
    t.add('T1005');
  }
  return [...t];
}

export function severityFor(
  s: SessionSummary,
  exposedVulns: ReadonlySet<string>,
  weRun: (product: string) => boolean,
): Severity {
  if (
    s.decoy.exposure === 'internal' &&
    s.sourceClass !== 'own_tooling' &&
    s.sourceClass !== 'research_scanner'
  )
    return 'critical';
  if (s.sourceClass === 'research_scanner' || s.sourceClass === 'own_tooling') return 'info';
  if (s.sourceClass === 'targeted') return 'high';
  if (s.tags.includes('honeytoken-used')) return 'high';
  const reached = s.stage ? stageRank(s.stage) : -1;
  if (s.sourceClass === 'hands_on' && reached >= stageRank('execution')) return 'high';
  if (s.vulns.some((v) => exposedVulns.has(v)) && reached >= stageRank('trigger')) return 'high';
  if (s.tags.includes('novel-candidate')) return 'medium';
  if (s.vulns.length > 0 && weRun(s.decoy.product))
    return reached >= stageRank('check') ? 'medium' : 'low';
  if (s.tags.includes('directory-match')) return 'medium';
  if (s.vulns.length > 0) return 'low';
  if (s.credentialCount > 0) return 'low';
  return 'info';
}

function buildSessions(
  rng: Rng,
  options: MockOptions,
  decoys: Decoy[],
  plans: ActorPlan[],
): {
  sessions: SessionSummary[];
  artifacts: Map<string, number[]>;
  vulnFirstSeen: Map<string, number>;
} {
  const { now, sessionCount } = options;
  const span = SPAN_DAYS * DAY;
  const internet = decoys.filter((d) => d.exposure === 'internet');
  const internal = decoys.filter((d) => d.exposure === 'internal');
  const branded = internet.filter((d) => d.branded);
  const byProduct = new Map<string, Decoy[]>();
  for (const d of decoys) {
    const key = PRODUCTS.find((p) => p.profile === d.profile)?.key ?? '';
    if (d.exposure === 'internet') byProduct.set(key, [...(byProduct.get(key) ?? []), d]);
  }
  const productOf = (d: Decoy): ProductDef =>
    PRODUCTS.find((p) => p.profile === d.profile) ?? (PRODUCTS[0] as ProductDef);
  const vulnStart = new Map<string, number>(
    ALL_VULNS.map((v) => [v.id, now - v.firstSeenDaysAgo * DAY]),
  );
  const exposedVulns = new Set(ALL_VULNS.filter((v) => v.exposed).map((v) => v.id));
  const weRunProducts = new Set(PRODUCTS.filter((p) => p.weRun).map((p) => p.product));
  const byClass = (c: SourceClass) => plans.filter((p) => p.actor.sourceClass === c);
  const sprayers = byClass('exploit_sprayer');
  const bots = byClass('commodity_bot');
  const operators = byClass('hands_on');
  const targeted = byClass('targeted');
  const weightedPlan = (list: ActorPlan[]) =>
    list.length ? rng.weighted(list.map((p) => [p, p.weight] as const)) : null;

  const sessions: SessionSummary[] = [];
  const artifacts = new Map<string, number[]>();
  const vulnFirstSeen = new Map<string, number>();
  const ids = new Set<string>();

  for (let i = 0; i < sessionCount; i++) {
    let mode = rng.weighted(MODE_WEIGHTS);
    let plan: ActorPlan | null = null;
    let decoy: Decoy;
    let sourceClass: SourceClass;
    // Recent activity is denser (grows towards now), with a daily rhythm.
    let start = now - Math.pow(rng.next(), 1.15) * span;

    switch (mode) {
      case 'sprayer':
        plan = rng.chance(0.85) ? weightedPlan(sprayers) : null;
        break;
      case 'brute':
      case 'scan':
        plan = rng.chance(0.55) ? weightedPlan(bots) : null;
        break;
      case 'hands_on':
        plan = weightedPlan(operators);
        if (!plan) mode = 'sprayer';
        break;
      case 'targeted':
        plan = weightedPlan(targeted);
        if (!plan || branded.length === 0) mode = 'sprayer';
        break;
      default:
        break;
    }
    if (plan && start < plan.activeFrom)
      start = plan.activeFrom + rng.next() * (now - plan.activeFrom);

    // Decoy.
    if (mode === 'internal') decoy = rng.pick(internal);
    else if (mode === 'targeted') decoy = rng.pick(branded);
    else if (plan) {
      const candidates = plan.productKeys.flatMap((k) => byProduct.get(k) ?? []);
      decoy = candidates.length ? rng.pick(candidates) : rng.pick(internet);
    } else if (mode === 'sprayer' || mode === 'novel') {
      const withVulns = internet.filter(
        (d) => productOf(d).vulns.length > 0 && (mode !== 'novel' || productOf(d).kind === 'edge'),
      );
      decoy = rng.pick(withVulns);
    } else if (mode === 'brute') {
      decoy = rng.pick(
        internet.filter(
          (d) => productOf(d).loginRequest !== null || productOf(d).protocols.includes('ssh'),
        ),
      );
    } else decoy = rng.pick(internet);
    const product = productOf(decoy);

    // Protocol.
    let protocol: 'http' | 'ssh' | 'smb' = product.protocols[0] ?? 'http';
    if (
      product.protocols.includes('ssh') &&
      product.protocols.length > 1 &&
      (mode === 'brute' ? rng.chance(0.5) : rng.chance(0.1))
    )
      protocol = 'ssh';
    if (mode === 'hands_on' && product.key === 'openssh') protocol = 'ssh';

    // Vulnerabilities and stage.
    let vulns: VulnDef[] = [];
    let stage: ExploitStage | null = null;
    const productVulns = product.vulns.filter((v) => (vulnStart.get(v.id) ?? 0) <= now);
    if (protocol === 'http' && productVulns.length > 0) {
      if (mode === 'sprayer' || mode === 'hands_on' || mode === 'targeted') {
        const own = plan ? plan.vulns.filter((v) => productVulns.includes(v)) : [];
        vulns = [rng.pick(own.length ? own : productVulns)];
      } else if (
        (mode === 'research' && rng.chance(0.35)) ||
        (mode === 'scan' && rng.chance(0.25))
      ) {
        vulns = [rng.pick(productVulns)];
        stage = 'check';
      }
    }
    for (const v of vulns) {
      const vs = vulnStart.get(v.id) ?? 0;
      if (start < vs) start = vs + rng.next() * (now - vs);
    }
    if (mode === 'sprayer' && vulns.length) stage = pickStage(rng);
    if (mode === 'hands_on') stage = 'interactive';
    if (mode === 'targeted')
      stage = vulns.length ? rng.pick(['trigger', 'payload', 'execution'] as const) : null;
    if (mode === 'novel') {
      vulns = [];
      stage = null;
    }

    // Source.
    let ip: string;
    let as: AsInfo;
    let hostname: string | null = null;
    if (mode === 'research') {
      as = ASES[9] ?? ASES[0];
      ip = `203.0.113.${rng.int(200, 254)}`;
      hostname = `scanner-${rng.int(1, 40)}.research.example`;
      sourceClass = 'research_scanner';
    } else if (mode === 'own') {
      as = ASES[11] ?? ASES[0];
      ip = `192.0.2.${rng.int(250, 254)}`;
      hostname = `easm-probe-${rng.int(1, 4)}.corp.example`;
      sourceClass = 'own_tooling';
    } else if (mode === 'internal') {
      as = INTERNAL_AS;
      const host = rng.pick(DECOY_INTERNAL_HOSTS);
      ip = `192.0.2.${100 + DECOY_INTERNAL_HOSTS.indexOf(host) * 7 + rng.int(0, 3)}`;
      hostname = `${host}.corp.example`;
      sourceClass = 'hands_on';
    } else if (plan) {
      as = ASES[plan.asIndex] ?? ASES[0];
      ip = rng.pick(plan.actor.sourceIps);
      sourceClass = plan.actor.sourceClass;
    } else {
      as = rng.pick(ASES.slice(0, 9));
      ip = externalIp(rng);
      sourceClass =
        mode === 'brute' || mode === 'scan'
          ? 'commodity_bot'
          : mode === 'novel'
            ? 'exploit_sprayer'
            : 'exploit_sprayer';
    }
    const directoryHit =
      (mode === 'brute' && protocol === 'http' && rng.chance(0.08)) || mode === 'targeted';
    if (directoryHit && mode === 'brute') {
      as = ASES[10] ?? ASES[0];
    }

    // Sizes.
    let tx = 1;
    let creds = 0;
    let arts = 0;
    let interactive = false;
    const usernames: string[] = [];
    switch (mode) {
      case 'research':
      case 'own':
        tx = rng.int(1, 3);
        break;
      case 'scan':
        tx = rng.int(1, 8);
        break;
      case 'brute':
        creds = rng.int(3, 40);
        tx = creds + (protocol === 'ssh' ? 2 : 1);
        break;
      case 'sprayer':
        tx = rng.int(1, 3) + (stage ? stageRank(stage) : 0);
        arts = stage && stageRank(stage) >= stageRank('payload') ? 1 : 0;
        break;
      case 'hands_on':
        creds = protocol === 'ssh' ? rng.int(1, 3) : 0;
        tx = rng.int(14, 60);
        arts = rng.int(1, 3);
        interactive = true;
        break;
      case 'targeted':
        creds = rng.int(2, 8);
        tx = creds + rng.int(2, 6);
        arts = stage && stageRank(stage) >= stageRank('payload') ? 1 : 0;
        break;
      case 'internal':
        creds = 1;
        tx = rng.int(6, 16);
        break;
      case 'novel':
        tx = rng.int(1, 3);
        break;
    }
    for (let c = 0; c < Math.min(creds, 6); c++) {
      if (mode === 'internal' || (directoryHit && c < 3))
        usernames.push(rng.pick(DIRECTORY).username);
      else usernames.push(rng.pick(GENERIC_USERNAMES));
    }

    // Response sources and fidelity.
    const sources = new Set<ResponseSource>(['replica']);
    let synthetic = 0;
    if (mode === 'hands_on' || (stage && stageRank(stage) >= stageRank('execution'))) {
      if (product.twinCapable) sources.add('twin');
      else {
        sources.add('dressed_twin');
        synthetic = rng.int(0, 3);
      }
    }
    if (protocol === 'smb') sources.add('twin');
    let degraded = 0;
    if (mode === 'novel') degraded = 1;
    else if (rng.chance(0.035)) degraded = Math.min(tx, rng.int(1, 2));

    // Duration.
    const perTx =
      mode === 'hands_on'
        ? rng.int(4000, 25000)
        : mode === 'brute'
          ? rng.int(300, 2500)
          : rng.int(80, 1500);
    const durationMs = Math.max(120, tx * perTx + rng.int(0, 900));
    start = Math.min(start, now - durationMs - 1000);

    // Paths and fingerprints.
    const paths: string[] = [];
    if (protocol === 'http') {
      if (mode === 'novel') paths.push(rng.pick(NOVEL_PATHS));
      for (const v of vulns) for (const [, p] of v.requests) paths.push(p);
      if ((mode === 'brute' || mode === 'targeted') && product.loginRequest)
        paths.push(product.loginRequest[1]);
      if (mode === 'scan' || mode === 'research' || mode === 'own')
        paths.push(...rng.sample(GENERIC_PATHS, Math.min(tx, 3)));
      if (paths.length === 0) paths.push('/');
    }
    const ua =
      protocol === 'http'
        ? (plan?.ua ??
          (mode === 'research'
            ? 'Mozilla/5.0 (compatible; ResearchScanner/1.0; +https://research.example/scanner)'
            : rng.pick(USER_AGENTS)))
        : null;
    const tool =
      mode === 'research'
        ? (TOOLS.research[0] ?? null)
        : mode === 'own'
          ? (TOOLS.own[0] ?? null)
          : plan
            ? (plan.actor.tools[0] ?? null)
            : mode === 'scan'
              ? rng.pick(TOOLS.scanner)
              : mode === 'brute'
                ? rng.pick(TOOLS.brute)
                : null;

    const tags: string[] = [];
    if (mode === 'research') tags.push('research-scanner');
    if (mode === 'own') tags.push('own-tooling');
    if (mode === 'novel') tags.push('novel-candidate');
    if (mode === 'internal') tags.push('internal');
    if (directoryHit) tags.push('directory-match');
    if ((mode === 'hands_on' || mode === 'targeted') && rng.chance(0.25))
      tags.push('honeytoken-used');
    if (mode === 'hands_on' && product.twinCapable && rng.chance(0.5))
      tags.push('honeytoken-taken');
    if (degraded > 0) tags.push('degraded');

    let id = `ses_${rng.id(10)}`;
    while (ids.has(id)) id = `ses_${rng.id(10)}`;
    ids.add(id);

    const novelty =
      mode === 'novel'
        ? 0.8 + rng.next() * 0.18
        : vulns.length
          ? 0.02 + rng.next() * 0.1
          : rng.next() * 0.25;
    const session: SessionSummary = {
      id,
      startedAt: iso(start),
      endedAt: iso(start + durationMs),
      durationMs,
      decoy: decoyRef(decoy),
      source: {
        ip,
        port: rng.int(1025, 65535),
        asn: as.number,
        asOrg: as.name,
        country: as.country,
        hostname,
      },
      destination: { ip: decoy.address, port: product.ports[protocol] ?? 443 },
      protocol,
      transport: 'tcp',
      actor: plan ? actorRef(plan.actor) : null,
      sourceClass,
      severity: 'info',
      transactionCount: tx,
      credentialCount: creds,
      artifactCount: arts,
      vulns: vulns.map((v) => v.id),
      stage,
      techniques: techniquesFor(vulns, stage, mode, protocol),
      tool,
      responseSources: [...sources],
      degradedCount: degraded,
      syntheticCount: synthetic,
      novelty: Math.round(novelty * 1000) / 1000,
      fingerprints: {
        ja3: protocol === 'http' ? hex(rng, 32) : null,
        ja4: protocol === 'http' ? (plan?.actor.ja4[0] ?? ja4(rng)) : null,
        hassh: protocol === 'ssh' ? hex(rng, 32) : null,
        userAgent: protocol === 'ssh' ? (plan?.sshClient ?? rng.pick(SSH_CLIENTS)) : ua,
      },
      paths: paths.slice(0, 6),
      usernames,
      interactive,
      tags,
    };
    session.severity = severityFor(session, exposedVulns, (p) => weRunProducts.has(p));
    if (arts > 0) artifacts.set(id, []);
    sessions.push(session);
    for (const v of session.vulns) {
      const prev = vulnFirstSeen.get(v);
      if (prev === undefined || start < prev) vulnFirstSeen.set(v, start);
    }
  }
  sessions.sort((a, b) => (a.startedAt < b.startedAt ? 1 : a.startedAt > b.startedAt ? -1 : 0));
  return { sessions, artifacts, vulnFirstSeen };
}

// --- Artifacts ----------------------------------------------------------------------------------

const FAMILIES = {
  webshell: ['Chopper-like webshell (illustrative)', 'Godzilla-like webshell (illustrative)', null],
  script: ['Miner dropper (illustrative)', 'Botnet loader script (illustrative)', null],
  binary: [
    'Mirai-like bot (illustrative)',
    'Gafgyt-like bot (illustrative)',
    'XMRig miner (illustrative)',
    null,
  ],
} as const;

function buildArtifactSpecs(rng: Rng): ArtifactSpec[] {
  const specs: ArtifactSpec[] = [];
  for (let i = 0; i < 48; i++) {
    const kind = rng.weighted([
      ['webshell', 3],
      ['script', 3],
      ['binary', 4],
    ] as const);
    const family = rng.pick(FAMILIES[kind]);
    let size: number;
    if (kind === 'binary')
      size = i === 3 || i === 17 ? rng.int(1_050_000, 1_300_000) : rng.int(40_000, 420_000);
    else if (kind === 'webshell') size = rng.int(900, 14_000);
    else size = rng.int(300, 4_000);
    const host = rng.pick(['192.0.2.10', '192.0.2.44', '198.51.100.99', '203.0.113.66']);
    const fileName =
      kind === 'webshell'
        ? rng.pick(['wp-cache.php', 'about.php', 'shell.aspx', 'help.php', 'xx.jsp'])
        : kind === 'script'
          ? rng.pick(['x.sh', 'u.sh', 'm.sh', 'update.sh', 'init.sh'])
          : rng.pick(['x86', 'x86_64', 'arm7', 'mips', '.x', 'kworkerd']);
    specs.push({
      index: i,
      kind,
      size,
      family,
      verdict: family === null ? 'pending' : rng.chance(0.85) ? 'malicious' : 'suspicious',
      fileName,
      sourceUrl: kind === 'webshell' ? null : `http://${host}/bins/${fileName}`,
      c2:
        kind === 'webshell'
          ? []
          : rng.sample(
              ['192.0.2.10:443', '192.0.2.44:8080', '198.51.100.99:6667', '203.0.113.66:3333'],
              rng.int(1, 2),
            ),
      seed: rng.int(1, 2 ** 30),
    });
  }
  return specs;
}

function assignArtifacts(
  rng: Rng,
  sessions: SessionSummary[],
  map: Map<string, number[]>,
  specs: ArtifactSpec[],
): void {
  const webshells = specs.filter((s) => s.kind === 'webshell').map((s) => s.index);
  const others = specs.filter((s) => s.kind !== 'webshell').map((s) => s.index);
  // Popular artifacts recur across sessions: skew picks towards the first entries.
  const skewed = (pool: number[]) =>
    pool[Math.min(pool.length - 1, Math.floor(Math.pow(rng.next(), 2.2) * pool.length))] ?? 0;
  for (const s of sessions) {
    const list = map.get(s.id);
    if (!list) continue;
    const web =
      s.protocol === 'http' &&
      ['WordPress', 'Exchange Server', 'IIS web server', 'NetScaler ADC Gateway'].includes(
        s.decoy.product,
      );
    for (let i = 0; i < s.artifactCount; i++) {
      const idx = i === 0 && web ? skewed(webshells) : skewed(others);
      if (!list.includes(idx)) list.push(idx);
    }
    s.artifactCount = list.length;
  }
}

// --- Honeytokens --------------------------------------------------------------------------------

function buildHoneytokens(
  rng: Rng,
  now: number,
  decoys: Decoy[],
  sessions: SessionSummary[],
  plans: ActorPlan[],
) {
  const twinDecoys = decoys.filter((d) =>
    ['WordPress', 'Exchange Server', 'OpenSSH (Linux server)', 'Windows file server'].includes(
      d.product,
    ),
  );
  const tokens: Honeytoken[] = HONEYTOKEN_TEMPLATES.map((t) => ({
    id: `hkt_${rng.id(8)}`,
    kind: t.kind as HoneytokenKind,
    label: t.label,
    plantedOn: rng.sample(twinDecoys, rng.int(1, 3)).map(decoyRef),
    createdAt: iso(now - rng.int(60, 150) * DAY),
    tripCount: 0,
    lastTripAt: null,
  }));
  const trips: TokenTrip[] = [];
  const credentialTokens = tokens.filter(
    (t) => t.kind === 'credential' || t.kind === 'cookie' || t.kind === 'api_key',
  );
  for (const s of sessions) {
    if (!s.tags.includes('honeytoken-used')) continue;
    const token = rng.pick(credentialTokens.length ? credentialTokens : tokens);
    trips.push({
      id: `trp_${rng.id(8)}`,
      tokenId: token.id,
      tokenLabel: token.label,
      tokenKind: token.kind,
      at: s.startedAt,
      where: 'decoy',
      sourceIp: s.source.ip,
      sessionId: s.id,
      decoy: s.decoy,
      system: null,
    });
  }
  // Production trips, detected by SIEM rules (docs/05 W3): always critical.
  const operators = plans.filter(
    (p) => p.actor.sourceClass === 'hands_on' || p.actor.sourceClass === 'targeted',
  );
  for (let i = 0; i < 7; i++) {
    const token = rng.pick(tokens);
    const plan = operators.length ? rng.pick(operators) : null;
    const at = i === 0 ? now - rng.int(1, 20) * 3_600_000 : now - rng.next() * SPAN_DAYS * DAY;
    trips.push({
      id: `trp_${rng.id(8)}`,
      tokenId: token.id,
      tokenLabel: token.label,
      tokenKind: token.kind,
      at: iso(at),
      where: 'production',
      sourceIp: plan ? rng.pick(plan.actor.sourceIps) : externalIp(rng),
      sessionId: null,
      decoy: null,
      system: rng.pick(PRODUCTION_SYSTEMS),
    });
  }
  trips.sort((a, b) => (a.at < b.at ? 1 : -1));
  for (const t of trips) {
    const token = tokens.find((x) => x.id === t.tokenId);
    if (!token) continue;
    token.tripCount++;
    if (!token.lastTripAt || t.at > token.lastTripAt) token.lastTripAt = t.at;
  }
  return { tokens, trips };
}

// --- Assembly -----------------------------------------------------------------------------------

export function buildDataset(options: MockOptions): Dataset {
  const rng = createRng(options.seed);
  const decoys = buildDecoys(rng.fork('decoys'), options.now);
  const plans = buildActors(rng.fork('actors'), options.now);
  const { sessions, artifacts, vulnFirstSeen } = buildSessions(
    rng.fork('sessions'),
    options,
    decoys,
    plans,
  );
  const artifactSpecs = buildArtifactSpecs(rng.fork('artifacts'));
  assignArtifacts(rng.fork('assign'), sessions, artifacts, artifactSpecs);
  const { tokens, trips } = buildHoneytokens(
    rng.fork('tokens'),
    options.now,
    decoys,
    sessions,
    plans,
  );

  const decoyById = new Map(decoys.map((d) => [d.id, d]));
  const actorById = new Map(plans.map((p) => [p.actor.id, p.actor]));
  const sessionIndexById = new Map(sessions.map((s, i) => [s.id, i]));
  const sessionStart = Float64Array.from(sessions, (s) => Date.parse(s.startedAt));

  // Derived actor and decoy statistics, consistent with the sessions.
  const techniques = new Map<string, Set<string>>();
  const firstSeen = new Map<string, string>();
  const lastSeen = new Map<string, string>();
  for (const s of sessions) {
    const d = decoyById.get(s.decoy.id);
    if (d && (!d.lastSessionAt || s.startedAt > d.lastSessionAt)) d.lastSessionAt = s.startedAt;
    if (!s.actor) continue;
    const a = actorById.get(s.actor.id);
    if (!a) continue;
    a.sessionCount++;
    if (!firstSeen.has(a.id) || s.startedAt < (firstSeen.get(a.id) ?? ''))
      firstSeen.set(a.id, s.startedAt);
    if (!lastSeen.has(a.id) || s.startedAt > (lastSeen.get(a.id) ?? ''))
      lastSeen.set(a.id, s.startedAt);
    const set = techniques.get(a.id) ?? new Set<string>();
    for (const t of s.techniques) set.add(t);
    techniques.set(a.id, set);
    if (s.tags.includes('honeytoken-taken')) a.honeytokensTaken++;
  }
  for (const a of actorById.values()) {
    a.firstSeen = firstSeen.get(a.id) ?? a.firstSeen;
    a.lastSeen = lastSeen.get(a.id) ?? a.lastSeen;
    a.techniques = [...(techniques.get(a.id) ?? [])];
    a.summary = `${a.sessionCount} sessions from ${a.sourceIps.length} source${a.sourceIps.length === 1 ? '' : 's'} in AS${a.asns.join(', AS')}; targets ${a.vulns.length ? a.vulns.join(', ') : 'credentials'}.`;
  }
  const actors = [...actorById.values()].sort((a, b) => b.sessionCount - a.sessionCount);

  const savedSearches: SavedSearch[] = [
    {
      id: 'svd_exposed',
      scope: 'sessions',
      name: 'Exploitation beyond the check stage',
      query: 'rshoney.attribution.vuln:* -rshoney.attribution.stage:check',
      createdAt: iso(options.now - 20 * DAY),
      owner: 'shared',
    },
    {
      id: 'svd_degraded',
      scope: 'sessions',
      name: 'Sessions that received a degraded answer',
      query: 'rshoney.response.fidelity:degraded',
      createdAt: iso(options.now - 12 * DAY),
      owner: 'shared',
    },
    {
      id: 'svd_internal',
      scope: 'sessions',
      name: 'Internal decoys',
      query: 'rshoney.decoy.exposure:internal',
      createdAt: iso(options.now - 30 * DAY),
      owner: 'shared',
    },
    {
      id: 'svd_identities',
      scope: 'sessions',
      name: 'Real identities tried',
      query: 'tags:directory-match',
      createdAt: iso(options.now - 9 * DAY),
      owner: 'shared',
    },
    {
      id: 'svd_novel',
      scope: 'sessions',
      name: 'Novel candidates',
      query: 'tags:novel-candidate',
      createdAt: iso(options.now - 3 * DAY),
      owner: 'shared',
    },
  ];

  return {
    options,
    decoys,
    decoyById,
    actors,
    actorById,
    actorPlans: new Map(plans.map((p) => [p.actor.id, p])),
    sessions,
    sessionIndexById,
    sessionStart,
    sessionArtifacts: artifacts,
    artifactSpecs,
    honeytokens: tokens,
    tokenTrips: trips,
    savedSearches,
    vulnFirstSeen,
  };
}

/** Index range [lo, hi) of sessions whose start time is in [from, to), given descending order. */
export function sessionRange(ds: Dataset, from: number, to: number): [number, number] {
  const t = ds.sessionStart;
  // First index with start < to.
  let lo = 0;
  let hi = t.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((t[mid] ?? 0) >= to) lo = mid + 1;
    else hi = mid;
  }
  const first = lo;
  lo = first;
  hi = t.length;
  // First index with start < from.
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((t[mid] ?? 0) >= from) lo = mid + 1;
    else hi = mid;
  }
  return [first, lo];
}

export function isCollapsed(s: SessionSummary): boolean {
  return s.sourceClass === 'research_scanner' || s.sourceClass === 'own_tooling';
}
