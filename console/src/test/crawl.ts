/**
 * A link crawler for tests: renders console pages on one mock transport, collects the links each
 * page shows and checks that every record a link names is known to the module whose page it
 * opens (`readsOf`). Used by the cross-module "no dead ends" tests.
 */

import { cleanup, fireEvent, screen } from '@testing-library/react';
import type { OperationId } from '@/api/contract';
import type { Permission, Role } from '@/api/schemas';
import { readsOf, type LinkRead } from './linkTargets';
import { renderApp, testRuntime, type AppRender, type TestRuntime } from './utils';

export interface DeadLink {
  /** Page the link was found on. */
  from: string;
  href: string;
  read: string;
  status: number | string;
}

export interface CrawlResult {
  /** Pages rendered. */
  pages: string[];
  /** Links checked, by href, with the pages they were found on. */
  checked: Map<string, string[]>;
  dead: DeadLink[];
  /** Operations whose records were checked, with how many distinct records. */
  coverage: Map<OperationId, number>;
}

/** `transport.call` without the per-operation typing (the crawler reads any operation). */
type LooseCall = (id: OperationId, args: object) => Promise<{ status: number; body: unknown }>;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Waits until the route's code is loaded, the page has a heading, and for a while no query or
 * mutation runs and no skeleton is shown.
 */
async function settle(
  router: AppRender['router'],
  queryClient: { isFetching(): number; isMutating(): number },
) {
  const deadline = Date.now() + 10_000;
  while (!router.state.initialized || router.state.navigation.state !== 'idle') {
    if (Date.now() > deadline) throw new Error('route did not load');
    await sleep(10);
  }
  await screen.findByRole('heading', { level: 1 }, { timeout: 8000 });
  let quiet = 0;
  while (quiet < 8 && Date.now() < deadline) {
    await sleep(25);
    const busy =
      queryClient.isFetching() > 0 ||
      queryClient.isMutating() > 0 ||
      document.querySelector('main [aria-hidden="true"][class*="skeleton"]') !== null;
    quiet = busy ? 0 : quiet + 1;
  }
}

function linksOnPage(): string[] {
  const main = document.querySelector('main') ?? document.body;
  return [...main.querySelectorAll('a[href]')]
    .map((a) => a.getAttribute('href') ?? '')
    .filter((h) => h.startsWith('/'));
}

function key(r: LinkRead): string {
  return JSON.stringify([r.op, r.path ?? {}, r.query ?? {}]);
}

/** Calls the read a link depends on: the status, or what went wrong. */
export async function checkRead(runtime: TestRuntime, r: LinkRead): Promise<number | string> {
  try {
    const call = runtime.transport.call as unknown as LooseCall;
    const res = await call(r.op, { path: r.path, query: r.query });
    if (r.expectRow) {
      const items = (res.body as { items?: unknown[] }).items ?? [];
      return items.length > 0 ? res.status : 'no row';
    }
    return res.status;
  } catch (e) {
    const err = e as { status?: number; code?: string };
    return err.code ? `${err.status ?? '?'} ${err.code}` : String(e);
  }
}

export interface CrawlOptions {
  seeds: readonly string[];
  roles?: Role[];
  grants?: Permission[];
  /** Detail pages to open per operation found at depth 1 (default 1). */
  followPerOperation?: number;
  /** Follow links of seed pages to their detail pages (default true). */
  follow?: boolean;
}

/**
 * Renders each seed page, then the first detail page per operation its links name, and checks
 * every record a link names against the mock. One transport for the whole crawl, so records a
 * page creates while loading stay visible to the next page.
 */
export async function crawl({
  seeds,
  roles = ['admin', 'analyst', 'intel', 'detection', 'deception'],
  grants = ['evidence.download', 'credentials.cleartext'],
  followPerOperation = 1,
  follow = true,
}: CrawlOptions): Promise<CrawlResult> {
  const runtime = testRuntime({ roles, grants });
  const checked = new Map<string, string[]>();
  const verdicts = new Map<string, number | string>();
  const dead: DeadLink[] = [];
  const pages: string[] = [];
  const coverage = new Map<OperationId, Set<string>>();
  const followed = new Map<OperationId, number>();
  const queue: { path: string; depth: number }[] = seeds.map((path) => ({ path, depth: 0 }));
  const visited = new Set<string>();

  while (queue.length > 0) {
    const { path, depth } = queue.shift()!;
    if (visited.has(path)) continue;
    visited.add(path);
    const { queryClient, router, unmount } = renderApp({ path, runtime });
    try {
      await settle(router, queryClient);
    } catch {
      dead.push({ from: path, href: path, read: 'page', status: 'no heading' });
    }
    const hrefs = linksOnPage();
    // List rows open their record by activation, not by a link: open the first row of the
    // page's first table and treat where it leads as a link of the page.
    if (depth === 0) {
      const row = document.querySelector('main [role="grid"] tr[aria-rowindex="2"]');
      const before = router.state.location;
      if (row) {
        fireEvent.click(row);
        await sleep(0);
        const after = router.state.navigation.location ?? router.state.location;
        if (after.pathname !== before.pathname || after.search !== before.search)
          hrefs.push(`${after.pathname}${after.search}`);
      }
    }
    unmount();
    cleanup();
    pages.push(path);
    for (const href of new Set(hrefs)) {
      const list = checked.get(href) ?? [];
      list.push(path);
      checked.set(href, list);
      const reads = readsOf(href);
      for (const r of reads) {
        const k = key(r);
        let verdict = verdicts.get(k);
        if (verdict === undefined) {
          verdict = await checkRead(runtime, r);
          verdicts.set(k, verdict);
          const set = coverage.get(r.op) ?? new Set();
          set.add(k);
          coverage.set(r.op, set);
        }
        if (typeof verdict !== 'number' || verdict >= 300)
          dead.push({ from: path, href, read: k, status: verdict });
      }
      const first = reads[0];
      if (follow && depth === 0 && first && typeof verdicts.get(key(first)) === 'number') {
        const n = followed.get(first.op) ?? 0;
        if (n < followPerOperation) {
          followed.set(first.op, n + 1);
          queue.push({ path: href, depth: depth + 1 });
        }
      }
    }
  }
  return {
    pages,
    checked,
    dead,
    coverage: new Map([...coverage].map(([op, s]) => [op, s.size])),
  };
}

/** One line per dead link, for a failing assertion's message. */
export function describeDead(dead: readonly DeadLink[]): string {
  return dead.map((d) => `${d.from}: ${d.href} → ${d.read} answered ${d.status}`).join('\n');
}
