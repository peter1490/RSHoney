/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `overview` API module: `getOverview` computed from the shared world's sessions,
 * and `globalSearch` over sessions, actors, vulnerabilities and novelty candidates.
 */

import { defineMock, iso, problem, type MockContext } from '@/api/mock/kit';
import { EXPOSURE_ASSETS, PRODUCTS, productOfProfile } from '@/api/mock/world';
import type * as S from '@/api/schemas';

const DAY = 86_400_000;
const VULN_TITLES = new Map(PRODUCTS.flatMap((p) => p.vulns.map((v) => [v.id, v.title] as const)));

function trend(current: number, previous: number): S.Trend {
  return {
    current,
    previous,
    delta: current - previous,
    change_percent: previous > 0 ? Math.round(((current - previous) / previous) * 1000) / 10 : null,
  };
}

class Counter {
  readonly cur = new Map<string, number>();
  readonly prev = new Map<string, number>();
  add(key: string, current: boolean) {
    const m = current ? this.cur : this.prev;
    m.set(key, (m.get(key) ?? 0) + 1);
  }
  rows(limit = 10): S.TrendRow[] {
    const keys = new Set([...this.cur.keys(), ...this.prev.keys()]);
    return [...keys]
      .map((key) => ({ key, ...trend(this.cur.get(key) ?? 0, this.prev.get(key) ?? 0) }))
      .sort(
        (a, b) => b.current - a.current || b.previous - a.previous || a.key.localeCompare(b.key),
      )
      .slice(0, limit);
  }
}

function overview(
  ctx: MockContext,
  fromParam?: string | null,
  toParam?: string | null,
): S.Overview {
  const to = toParam ? Date.parse(toParam) : ctx.now;
  const from = fromParam ? Date.parse(fromParam) : to - DAY;
  if (!(from < to)) problem('invalid_time_range', '`from` must be before `to`');
  if (to - from > 90 * DAY) problem('invalid_time_range', 'the period is at most 90 days');
  const prevFrom = from - (to - from);
  const w = ctx.world;

  const totals = { cur: 0, prev: 0, internalCur: 0, internalPrev: 0 };
  const sources = { cur: new Set<string>(), prev: new Set<string>() };
  const byProduct = new Counter();
  const byExploit = new Counter();
  const bySeverity = new Counter();
  const byClass = new Counter();
  const actors = new Counter();
  const alerts = new Counter();
  let degraded = 0;
  for (const s of w.sessions) {
    if (s.startedMs >= to) continue;
    if (s.startedMs < prevFrom) break;
    const cur = s.startedMs >= from;
    const sum = s.summary;
    if (cur) totals.cur++;
    else totals.prev++;
    if (s.exposure === 'internal') {
      if (cur) totals.internalCur++;
      else totals.internalPrev++;
    }
    if (sum.source_ip) (cur ? sources.cur : sources.prev).add(sum.source_ip);
    byProduct.add(productOfProfile(sum.profile), cur);
    for (const v of sum.vulns ?? []) byExploit.add(v, cur);
    if (sum.severity) bySeverity.add(sum.severity, cur);
    if (sum.source_class) byClass.add(sum.source_class, cur);
    if (sum.actor_id) actors.add(sum.actor_id, cur);
    if (sum.severity === 'critical' || sum.severity === 'high') alerts.add(sum.severity, cur);
    if (cur && (sum.response_sources ?? []).includes('degraded')) degraded++;
  }

  const trips = { cur: 0, prev: 0 };
  for (const t of w.tokenTrips) {
    if (t.at >= from && t.at < to) trips.cur++;
    else if (t.at >= prevFrom && t.at < from) trips.prev++;
  }
  const created = { cur: 0, prev: 0 };
  for (const n of w.novelty) {
    if (n.created >= from && n.created < to) created.cur++;
    else if (n.created >= prevFrom && n.created < from) created.prev++;
  }
  const open = w.novelty.filter((n) => n.state === 'new' || n.state === 'triaging');

  const newExploits = [...w.firstSeen.entries()]
    .filter(([, at]) => at >= from && at < to)
    .map(([vuln, at]) => ({
      vuln,
      first_seen: iso(at),
      sessions: byExploit.cur.get(vuln) ?? 0,
      title: VULN_TITLES.get(vuln) ?? null,
    }))
    .sort((a, b) => b.sessions - a.sessions || a.vuln.localeCompare(b.vuln));

  const exposure: S.ExposureCallout[] = Object.entries(EXPOSURE_ASSETS)
    .filter(([vuln]) => (byExploit.cur.get(vuln) ?? 0) > 0)
    .map(([vuln, assets]) => ({
      vuln,
      sessions: byExploit.cur.get(vuln) ?? 0,
      assets: assets.length,
      internet_facing: Math.ceil(assets.length / 2),
      scanner_confirmed: Math.floor(assets.length / 3),
      href: `/api/v1/exploits/${encodeURIComponent(vuln)}/exposure`,
    }));

  const health = { healthy: 0, degraded: 0, down: 0, burned: 0 };
  for (const d of w.decoys) health[d.health]++;

  return {
    generated_at: iso(ctx.now),
    period: { from: iso(from), to: iso(to) },
    previous: { from: iso(prevFrom), to: iso(from) },
    sessions: trend(totals.cur, totals.prev),
    sources: trend(sources.cur.size, sources.prev.size),
    internal_hits: trend(totals.internalCur, totals.internalPrev),
    token_trips: trend(trips.cur, trips.prev),
    alerts: alerts.rows(),
    by_product: byProduct.rows(),
    by_exploit: byExploit.rows(),
    by_severity: bySeverity.rows(),
    by_source_class: byClass.rows(),
    top_actors: actors.rows(8).map(({ key, ...t }) => ({
      id: key,
      name: w.actor(key)?.name ?? null,
      ...t,
    })),
    new_exploits: newExploits.slice(0, 10),
    new_exploit_count: newExploits.length,
    novelty: {
      created: trend(created.cur, created.prev),
      open: open.length,
      top: open.slice(0, 5).map((n) => ({
        id: n.id,
        score: n.score,
        sources: n.sources,
        state: n.state,
        template_text: n.template,
      })),
    },
    exposure,
    decoys: { ...health, total: w.decoys.length },
    fidelity: {
      level: health.degraded > 0 || degraded > 0 ? 'warning' : 'ok',
      as_of: iso(ctx.now - 15 * 60_000),
      open_misses: degraded,
      profiles_below_gate: health.degraded,
    },
    truncated: false,
    unavailable: [],
  };
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function search(ctx: MockContext, raw: string, limit: number): S.SearchResults {
  const q = raw.trim();
  if (q === '')
    problem('invalid_parameter', '`q` must not be empty', {
      errors: [{ location: 'query', field: 'q', message: 'must not be empty' }],
    });
  const lower = q.toLowerCase();
  const kind: S.TermKind =
    IPV4.test(q) || (q.includes(':') && /^[0-9a-f:]+$/i.test(q))
      ? 'address'
      : /^[\d.]+\/\d{1,2}$/.test(q)
        ? 'network'
        : /^[a-z]{3}_[0-9a-z]{26}$/.test(q)
          ? 'identifier'
          : /^[0-9a-f]{64}$/i.test(q)
            ? 'digest'
            : /^cve-\d{4}-\d+$/i.test(q)
              ? 'vulnerability'
              : 'text';
  const w = ctx.world;
  const groups: S.SearchGroup[] = [];
  const sessionHit = (s: (typeof w.sessions)[number]): S.SearchHit => ({
    id: s.summary.id,
    title: `${(s.summary.protocol ?? '').toUpperCase()} from ${s.summary.source_ip ?? 'unknown'} to ${s.summary.profile ?? 'a decoy'}`,
    href: `/api/v1/sessions/${s.summary.id}`,
    at: s.summary.started_at,
  });
  const sessions = w.sessions.filter((s) => {
    const sum = s.summary;
    switch (kind) {
      case 'address':
        return sum.source_ip === q;
      case 'network': {
        const prefix = q.split('/')[0]?.split('.').slice(0, 3).join('.') ?? '';
        return (sum.source_ip ?? '').startsWith(`${prefix}.`);
      }
      case 'identifier':
        return sum.id === q || sum.actor_id === q || sum.decoy_id === q;
      case 'digest':
        return sum.capture_sha256 === lower;
      case 'vulnerability':
        return (sum.vulns ?? []).some((v) => v.toLowerCase() === lower);
      default:
        return s.facets.urls.some((u) => u.toLowerCase().includes(lower));
    }
  });
  if (sessions.length > 0)
    groups.push({
      kind: 'session',
      hits: sessions.slice(0, limit).map(sessionHit),
      total: sessions.length,
    });
  const actors = w.actors.filter((a) =>
    kind === 'address'
      ? a.ips.includes(q)
      : kind === 'identifier'
        ? a.id === q
        : kind === 'text' && a.name.toLowerCase().includes(lower),
  );
  if (actors.length > 0)
    groups.push({
      kind: 'actor',
      hits: actors
        .slice(0, limit)
        .map((a) => ({ id: a.id, title: a.name, href: `/api/v1/actors/${a.id}` })),
      total: actors.length,
    });
  const vulns = [...VULN_TITLES.entries()].filter(([id, title]) =>
    kind === 'vulnerability'
      ? id.toLowerCase() === lower
      : kind === 'text' &&
        (title.toLowerCase().includes(lower) || id.toLowerCase().includes(lower)),
  );
  if (vulns.length > 0)
    groups.push({
      kind: 'exploit',
      hits: vulns.slice(0, limit).map(([id, title]) => ({
        id,
        title: `${id}: ${title}`,
        href: `/api/v1/exploits/${encodeURIComponent(id)}`,
        at: w.firstSeen.has(id) ? iso(w.firstSeen.get(id) ?? ctx.now) : null,
      })),
      total: vulns.length,
    });
  const novelty = w.novelty.filter((n) =>
    kind === 'identifier'
      ? n.id === q
      : kind === 'text' && n.template.toLowerCase().includes(lower),
  );
  if (novelty.length > 0)
    groups.push({
      kind: 'novelty_candidate',
      hits: novelty.slice(0, limit).map((n) => ({
        id: n.id,
        title: n.template,
        href: `/api/v1/novelty/${n.id}`,
        at: iso(n.created),
      })),
      total: novelty.length,
    });
  return { q, interpreted_as: kind, groups, unavailable: [] };
}

export default defineMock((ctx) => ({
  handlers: {
    getOverview: (req) => ({ status: 200, body: overview(ctx, req.query.from, req.query.to) }),
    globalSearch: (req) => ({
      status: 200,
      body: search(ctx, req.query.q ?? '', req.query.limit ?? 5),
    }),
  },
}));
