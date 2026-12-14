/**
 * In-memory implementation of `ApiClient` over the deterministic mock dataset.
 * Construction is cheap; the dataset is built on first use.
 */

import { stageRank, type DecoyStatus, type ExploitStage } from '@/domain/vocab';
import { compileQuery, parseQuery } from '@/lib/query';
import { createRng } from '@/lib/random';
import { bucketSizeFor } from '@/lib/time';
import { ApiError, type ApiClient } from '../client';
import type {
  ActionResult,
  Alert,
  AttackMatrixData,
  GlobalSearchHit,
  OverviewData,
  SavedSearch,
  SessionAction,
  SessionDetail,
  SessionSearchParams,
  SessionSearchResult,
  SessionSummary,
  TimeWindow,
} from '../types';
import { ALL_VULNS, ATTACK_TACTICS, EXPOSURE_ASSETS, PRODUCTS } from './catalog';
import { buildDataset, isCollapsed, sessionRange, type Dataset } from './dataset';
import { alertFor, ArtifactIndex, buildSessionDetail, credentialsFor } from './details';
import { ObjectStore } from './objectStore';
import { SESSION_FIELDS, SESSION_SCHEMA, SESSION_SORT } from './sessionSchema';

export interface MockApiOptions {
  seed?: number;
  /** Reference time; defaults to the current time rounded down to the minute. */
  now?: number;
  sessionCount?: number;
  /** Simulated network latency in milliseconds (0 in tests). */
  latencyMs?: number;
}

export const DEFAULT_MOCK_SEED = 20261214;
export const DEFAULT_MOCK_SESSIONS = 25_000;
const MAX_SEARCH_LIMIT = 100_000;

export interface MockApi extends ApiClient {
  /** The underlying dataset (tests and development tools only). */
  dataset(): Dataset;
}

export function createMockApi(options: MockApiOptions = {}): MockApi {
  const seed = options.seed ?? DEFAULT_MOCK_SEED;
  const now = options.now ?? Math.floor(Date.now() / 60_000) * 60_000;
  const sessionCount = Math.max(
    0,
    Math.min(500_000, options.sessionCount ?? DEFAULT_MOCK_SESSIONS),
  );
  const latency = options.latencyMs ?? 0;
  let ds: Dataset | null = null;
  const store = new ObjectStore();
  let artifacts: ArtifactIndex | null = null;
  const detailCache = new Map<string, SessionDetail>();
  let savedCounter = 0;

  const data = (): Dataset => {
    if (!ds) ds = buildDataset({ seed, now, sessionCount });
    return ds;
  };
  const artifactIndex = (): ArtifactIndex => {
    if (!artifacts) artifacts = new ArtifactIndex(data(), store);
    return artifacts;
  };
  const respond = <T>(fn: () => T): Promise<T> =>
    new Promise<T>((resolve, reject) => {
      const run = () => {
        try {
          resolve(fn());
        } catch (e) {
          reject(e instanceof Error ? e : new Error(String(e)));
        }
      };
      if (latency > 0) setTimeout(run, latency);
      else queueMicrotask(run);
    });

  const sessionById = (id: string): SessionSummary => {
    const d = data();
    const idx = d.sessionIndexById.get(id);
    const s = idx === undefined ? undefined : d.sessions[idx];
    if (!s) throw new ApiError(404, `Session ${id} not found`);
    return s;
  };

  const detail = (id: string): SessionDetail => {
    const cached = detailCache.get(id);
    if (cached) {
      detailCache.delete(id);
      detailCache.set(id, cached);
      return cached;
    }
    const built = buildSessionDetail(data(), store, artifactIndex(), sessionById(id));
    detailCache.set(id, built);
    if (detailCache.size > 40) {
      const oldest = detailCache.keys().next().value;
      if (oldest !== undefined) detailCache.delete(oldest);
    }
    return built;
  };

  const inWindow = (w: TimeWindow): SessionSummary[] => {
    const d = data();
    const [lo, hi] = sessionRange(d, w.from, w.to);
    return d.sessions.slice(lo, hi);
  };

  const api: MockApi = {
    kind: 'mock',
    dataset: data,

    getOverview: (w) => respond(() => overview(data(), w)),

    getSearchFields: () => respond(() => SESSION_FIELDS),

    searchSessions: (params: SessionSearchParams) =>
      respond((): SessionSearchResult => {
        const t0 = performance.now();
        const { ast, errors } = parseQuery(params.query, SESSION_FIELDS);
        if (errors.some((e) => e.severity === 'error')) {
          return { rows: [], total: 0, truncated: false, collapsed: 0, tookMs: 0, errors };
        }
        const predicate = compileQuery(ast, SESSION_SCHEMA);
        const explicitClass = /rshoney\.source_class|tags:(research-scanner|own-tooling)/.test(
          params.query,
        );
        const includeCollapsed = params.includeCollapsed === true || explicitClass;
        let collapsed = 0;
        const matched: SessionSummary[] = [];
        for (const s of inWindow(params)) {
          if (!predicate(s)) continue;
          if (!includeCollapsed && isCollapsed(s)) {
            collapsed++;
            continue;
          }
          matched.push(s);
        }
        const sort = params.sort;
        if (sort && sort.field !== '@timestamp' && SESSION_SORT[sort.field]) {
          const key = SESSION_SORT[sort.field] as (s: SessionSummary) => number | string;
          const dir = sort.direction === 'asc' ? 1 : -1;
          const keyed = matched.map((s, i) => ({ k: key(s), i, s }));
          keyed.sort((a, b) => (a.k < b.k ? -dir : a.k > b.k ? dir : a.i - b.i));
          matched.splice(0, matched.length, ...keyed.map((x) => x.s));
        } else if (sort?.direction === 'asc') matched.reverse();
        const limit = Math.max(1, Math.min(MAX_SEARCH_LIMIT, params.limit ?? 10_000));
        return {
          rows: matched.slice(0, limit),
          total: matched.length,
          truncated: matched.length > limit,
          collapsed,
          tookMs: Math.round(performance.now() - t0),
          errors,
        };
      }),

    getSession: (id) => respond(() => detail(id)),

    getObject: (sha256) =>
      respond(() => {
        const hit = store.get(sha256);
        if (hit) return hit;
        const owner = store.owner(sha256);
        if (owner?.startsWith('artifact:')) artifactIndex().ref(Number(owner.slice(9)));
        else if (owner) {
          detailCache.delete(owner);
          detail(owner);
        }
        const again = store.get(sha256);
        if (!again) throw new ApiError(404, `Object ${sha256} not found`);
        return again;
      }),

    performSessionAction: (sessionId: string, action: SessionAction) =>
      respond((): ActionResult => {
        const s = sessionById(sessionId);
        const ref = `${action === 'open_case' ? 'CASE' : action === 'create_rule' ? 'RULE' : action === 'replay_lab' ? 'LAB' : 'FEED'}-${createRng(`${sessionId}|${action}`).int(1000, 9999)}`;
        const messages: Record<SessionAction, string> = {
          replay_lab: `Lab replay ${ref} queued against the reference build of ${s.decoy.profile}.`,
          create_rule: `Draft detection rule ${ref} created from this session.`,
          open_case: `Case ${ref} opened with this session attached.`,
          block_source: `${s.source.ip} proposed for the blocking feed (${ref}); guard rails apply.`,
          watchlist: `${s.source.ip} added to the watchlist.`,
        };
        return { ok: true, message: `${messages[action]} (mock)`, ref };
      }),

    listSavedSearches: (scope) =>
      respond(() => data().savedSearches.filter((s) => s.scope === scope)),

    createSavedSearch: (input) =>
      respond((): SavedSearch => {
        const name = input.name.trim().slice(0, 120);
        if (!name) throw new ApiError(400, 'A saved search needs a name');
        const saved: SavedSearch = {
          id: `svd_${++savedCounter}_${createRng(`${name}|${savedCounter}`).id(6)}`,
          scope: input.scope,
          name,
          query: input.query.slice(0, 4096),
          createdAt: new Date(now).toISOString(),
          owner: 'me',
        };
        data().savedSearches.unshift(saved);
        return saved;
      }),

    deleteSavedSearch: (id) =>
      respond(() => {
        const list = data().savedSearches;
        const idx = list.findIndex((s) => s.id === id);
        if (idx < 0) throw new ApiError(404, 'Saved search not found');
        list.splice(idx, 1);
      }),

    globalSearch: (term) => respond(() => globalSearch(data(), artifactIndex, term)),

    listDecoys: () => respond(() => data().decoys),
    getDecoy: (id) =>
      respond(() => {
        const d = data().decoyById.get(id);
        if (!d) throw new ApiError(404, `Decoy ${id} not found`);
        return d;
      }),
    listActors: () => respond(() => data().actors),
    getActor: (id) =>
      respond(() => {
        const a = data().actorById.get(id);
        if (!a) throw new ApiError(404, `Actor ${id} not found`);
        return a;
      }),
    listArtifacts: () => respond(() => artifactIndex().all()),
    getArtifact: (sha256) =>
      respond(() => {
        const idx = artifactIndex().findBySha(sha256);
        const a = idx === null ? null : artifactIndex().artifact(idx);
        if (!a) throw new ApiError(404, `Artifact ${sha256} not found`);
        return a;
      }),
    listCredentialAttempts: (w) =>
      respond(() => {
        const out = [];
        for (const s of inWindow(w))
          if (s.credentialCount > 0) out.push(...credentialsFor(data(), s));
        return out;
      }),
    listAlerts: (w) =>
      respond(() => {
        const out: Alert[] = [];
        for (const s of inWindow(w)) {
          const a = alertFor(data(), s);
          if (a) out.push(a);
        }
        for (const t of data().tokenTrips) {
          const at = Date.parse(t.at);
          if (t.where !== 'production' || at < w.from || at >= w.to) continue;
          out.push({
            id: `alr_${t.id.slice(4)}`,
            severity: 'critical',
            title: `Honeytoken "${t.tokenLabel}" used on ${t.system ?? 'a production system'}`,
            raisedAt: t.at,
            status: now - at > 3 * 86_400_000 ? 'closed' : 'new',
            rule: 'honeytoken-production',
            sessionId: null,
            actor: null,
            decoy: null,
          });
        }
        return out.sort((a, b) => (a.raisedAt < b.raisedAt ? 1 : -1));
      }),
    listHoneytokens: () => respond(() => data().honeytokens),
    listTokenTrips: (w) =>
      respond(() =>
        data().tokenTrips.filter((t) => {
          const at = Date.parse(t.at);
          return at >= w.from && at < w.to;
        }),
      ),
  };
  return api;
}

// --- Overview aggregation -------------------------------------------------------------------------

function maxStage(a: ExploitStage | null, b: ExploitStage | null): ExploitStage | null {
  if (!a) return b;
  if (!b) return a;
  return stageRank(a) >= stageRank(b) ? a : b;
}

function overview(ds: Dataset, w: TimeWindow): OverviewData {
  const span = Math.max(60_000, w.to - w.from);
  const prev: TimeWindow = { from: w.from - span, to: w.from };
  const [lo, hi] = sessionRange(ds, w.from, w.to);
  const [plo, phi] = sessionRange(ds, prev.from, prev.to);
  const current = ds.sessions.slice(lo, hi);
  const previous = ds.sessions.slice(plo, phi);

  const count = (list: SessionSummary[], pred: (s: SessionSummary) => boolean) => {
    let n = 0;
    for (const s of list) if (!isCollapsed(s) && pred(s)) n++;
    return n;
  };
  const sum = (list: SessionSummary[], f: (s: SessionSummary) => number) => {
    let n = 0;
    for (const s of list) if (!isCollapsed(s)) n += f(s);
    return n;
  };
  const exploit = (s: SessionSummary) =>
    s.vulns.length > 0 && s.stage !== null && stageRank(s.stage) >= stageRank('trigger');
  const internal = (s: SessionSummary) => s.decoy.exposure === 'internal';
  const novel = (s: SessionSummary) => s.tags.includes('novel-candidate');
  const actors = (list: SessionSummary[]) =>
    new Set(
      list
        .filter((s) => !isCollapsed(s))
        .map((s) => s.actor?.id)
        .filter(Boolean),
    ).size;
  const trips = (win: TimeWindow) =>
    ds.tokenTrips.filter((t) => {
      const at = Date.parse(t.at);
      return at >= win.from && at < win.to;
    });

  // Sessions by product over time.
  const bucketMs = bucketSizeFor(span);
  const productCounts = new Map<string, number>();
  for (const s of current)
    if (!isCollapsed(s))
      productCounts.set(s.decoy.product, (productCounts.get(s.decoy.product) ?? 0) + 1);
  const topProducts = [...productCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([p]) => p);
  const keyOf = (product: string) =>
    topProducts.includes(product) ? `p${topProducts.indexOf(product)}` : 'other';
  const series = [
    ...topProducts.map((p, i) => ({ key: `p${i}`, label: p })),
    ...(productCounts.size > topProducts.length ? [{ key: 'other', label: 'Other products' }] : []),
  ];
  const firstBucket = Math.floor(w.from / bucketMs) * bucketMs;
  const nBuckets = Math.max(1, Math.ceil((w.to - firstBucket) / bucketMs));
  const points = Array.from({ length: nBuckets }, (_, i) => ({
    t: firstBucket + i * bucketMs,
    values: Object.fromEntries(series.map((x) => [x.key, 0])) as Record<string, number>,
  }));
  for (const s of current) {
    if (isCollapsed(s)) continue;
    const b = Math.floor((Date.parse(s.startedAt) - firstBucket) / bucketMs);
    const point = points[b];
    if (!point) continue;
    const k = keyOf(s.decoy.product);
    point.values[k] = (point.values[k] ?? 0) + 1;
  }

  // Exploits.
  const byVuln = new Map<
    string,
    { sessions: number; previous: number; maxStage: ExploitStage | null }
  >();
  for (const s of current) {
    if (isCollapsed(s)) continue;
    for (const v of s.vulns) {
      const e = byVuln.get(v) ?? { sessions: 0, previous: 0, maxStage: null };
      e.sessions++;
      e.maxStage = maxStage(e.maxStage, s.stage);
      byVuln.set(v, e);
    }
  }
  for (const s of previous) {
    if (isCollapsed(s)) continue;
    for (const v of s.vulns) {
      const e = byVuln.get(v);
      if (e) e.previous++;
    }
  }
  const vulnInfo = new Map(ALL_VULNS.map((v) => [v.id, v]));
  const topExploits = [...byVuln.entries()]
    .sort((a, b) => b[1].sessions - a[1].sessions)
    .slice(0, 8)
    .map(([vuln, e]) => ({ vuln, product: vulnInfo.get(vuln)?.product ?? '—', ...e }));

  // Actors.
  const byActor = new Map<string, number>();
  for (const s of current)
    if (s.actor && !isCollapsed(s)) byActor.set(s.actor.id, (byActor.get(s.actor.id) ?? 0) + 1);
  const topActors = [...byActor.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([id, sessions]) => {
      const a = ds.actorById.get(id);
      return {
        actor: { id, name: a?.name ?? id, confidence: a?.confidence ?? 0 },
        sessions,
        sourceClass: a?.sourceClass ?? 'exploit_sprayer',
      };
    });

  // Exposure call-outs.
  const exposure = [...byVuln.entries()]
    .filter(([v]) => (EXPOSURE_ASSETS[v]?.length ?? 0) > 0)
    .sort((a, b) => b[1].sessions - a[1].sessions)
    .map(([vuln, e]) => ({
      vuln,
      title: vulnInfo.get(vuln)?.title ?? vuln,
      product: vulnInfo.get(vuln)?.product ?? '—',
      sessions: e.sessions,
      maxStage: e.maxStage,
      affectedAssets: EXPOSURE_ASSETS[vuln] ?? [],
    }));

  // Decoy health.
  const byStatus: Record<DecoyStatus, number> = { healthy: 0, degraded: 0, down: 0, burned: 0 };
  for (const d of ds.decoys) byStatus[d.status]++;

  // Fidelity per profile.
  const fidelity = PRODUCTS.map((p) => {
    const decoys = ds.decoys.filter((d) => d.profile === p.profile);
    let sessions = 0;
    let tx = 0;
    let degraded = 0;
    for (const s of current) {
      if (s.decoy.profile !== p.profile) continue;
      sessions++;
      tx += s.transactionCount;
      degraded += s.degradedCount;
    }
    return {
      profile: p.profile,
      product: p.product,
      decoys: decoys.length,
      sessions,
      exactShare: tx > 0 ? 1 - degraded / tx : 1,
      degradedResponses: degraded,
      missRate: decoys.length ? decoys.reduce((n, d) => n + d.missRate, 0) / decoys.length : 0,
    };
  }).filter((f) => f.decoys > 0);

  // New activity.
  const newVulns = [...ds.vulnFirstSeen.entries()]
    .filter(([, t]) => t >= w.from && t < w.to)
    .map(([vuln, t]) => ({
      vuln,
      product: vulnInfo.get(vuln)?.product ?? '—',
      firstSeen: new Date(t).toISOString(),
      sessions: byVuln.get(vuln)?.sessions ?? 0,
    }));
  const newActors = ds.actors
    .filter((a) => {
      const t = Date.parse(a.firstSeen);
      return a.sessionCount > 0 && t >= w.from && t < w.to;
    })
    .map((a) => ({ id: a.id, name: a.name, confidence: a.confidence, firstSeen: a.firstSeen }));

  // ATT&CK techniques.
  const techniqueCounts = new Map<string, number>();
  for (const s of current)
    for (const t of s.techniques) techniqueCounts.set(t, (techniqueCounts.get(t) ?? 0) + 1);
  const techniques: AttackMatrixData = {
    tactics: ATTACK_TACTICS.map((t) => ({
      id: t.id,
      name: t.name,
      techniques: t.techniques.map(([id, name]) => ({
        id,
        name,
        count: techniqueCounts.get(id) ?? 0,
      })),
    })),
  };

  const collapsedCurrent = current.filter(isCollapsed);
  const tripsNow = trips(w);
  return {
    from: new Date(w.from).toISOString(),
    to: new Date(w.to).toISOString(),
    totals: {
      sessions: { current: count(current, () => true), previous: count(previous, () => true) },
      exploitSessions: { current: count(current, exploit), previous: count(previous, exploit) },
      credentialAttempts: {
        current: sum(current, (s) => s.credentialCount),
        previous: sum(previous, (s) => s.credentialCount),
      },
      internalHits: { current: count(current, internal), previous: count(previous, internal) },
      honeytokenTrips: { current: tripsNow.length, previous: trips(prev).length },
      novelCandidates: { current: count(current, novel), previous: count(previous, novel) },
      activeActors: { current: actors(current), previous: actors(previous) },
    },
    collapsed: {
      researchScanners: collapsedCurrent.filter((s) => s.sourceClass === 'research_scanner').length,
      ownTooling: collapsedCurrent.filter((s) => s.sourceClass === 'own_tooling').length,
    },
    sessionsByProduct: { bucketMs, series, points },
    topExploits,
    topActors,
    internalHits: current.filter(internal).slice(0, 6),
    honeytokenTrips: tripsNow.slice(0, 6),
    exposure,
    decoyHealth: {
      total: ds.decoys.length,
      byStatus,
      attention: ds.decoys.filter((d) => d.status !== 'healthy'),
    },
    fidelity,
    newActivity: { newVulns, newActors, novelCandidates: current.filter(novel).slice(0, 6) },
    techniques,
  };
}

// --- Global search ----------------------------------------------------------------------------------

function globalSearch(ds: Dataset, artifacts: () => ArtifactIndex, raw: string): GlobalSearchHit[] {
  const term = raw.trim().slice(0, 200);
  if (term.length < 2) return [];
  const lower = term.toLowerCase();
  const hits: GlobalSearchHit[] = [];
  const push = (h: GlobalSearchHit) => {
    if (hits.length < 20 && !hits.some((x) => x.kind === h.kind && x.id === h.id)) hits.push(h);
  };

  if (lower.startsWith('ses_')) {
    for (const s of ds.sessions)
      if (s.id.startsWith(lower))
        push({
          kind: 'session',
          id: s.id,
          label: s.id,
          detail: `${s.decoy.persona} · ${s.source.ip} · ${s.startedAt.slice(0, 16).replace('T', ' ')}`,
        });
  }
  const ipSessions = new Map<string, number>();
  for (const s of ds.sessions)
    if (s.source.ip.startsWith(term))
      ipSessions.set(s.source.ip, (ipSessions.get(s.source.ip) ?? 0) + 1);
  [...ipSessions.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .forEach(([ip, n]) =>
      push({ kind: 'ip', id: ip, label: ip, detail: `${n} session${n === 1 ? '' : 's'}` }),
    );
  for (const a of ds.actors)
    if (a.name.toLowerCase().includes(lower) || a.id.startsWith(lower))
      push({
        kind: 'actor',
        id: a.id,
        label: a.name,
        detail: `${a.sessionCount} sessions · ${Math.round(a.confidence * 100)} % confidence`,
      });
  for (const d of ds.decoys)
    if (
      d.persona.includes(lower) ||
      d.hostname.includes(lower) ||
      d.id.startsWith(lower) ||
      d.address === term
    )
      push({
        kind: 'decoy',
        id: d.id,
        label: d.persona,
        detail: `${d.product} · ${d.address} · ${d.status}`,
      });
  for (const v of ALL_VULNS)
    if (v.id.toLowerCase().includes(lower) || v.title.toLowerCase().includes(lower))
      push({ kind: 'vulnerability', id: v.id, label: v.id, detail: v.title });
  if (/^[0-9a-f]{6,64}$/.test(lower)) {
    for (const a of artifacts().all())
      if (a.sha256.startsWith(lower))
        push({
          kind: 'artifact',
          id: a.sha256,
          label: a.fileName,
          detail: `${a.kind} · ${a.family ?? 'unclassified'}`,
        });
  }
  return hits;
}
