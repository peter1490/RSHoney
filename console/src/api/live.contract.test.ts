/**
 * Live contract check: every list operation the console's modules use, called through the
 * console's own HTTP transport against a running API, and each answer validated against the
 * contract (`generated/contract.json`).
 *
 * Skipped unless `RSH_LIVE_API` names the API's origin, e.g. against the local demo
 * (`deploy/dev/demo`):
 *
 *   RSH_LIVE_API=http://127.0.0.1:8081 RSH_LIVE_API_KEY_FILE=../deploy/dev/.run/api-key \
 *     npx vitest run src/api/live.contract.test.ts
 *
 * The bearer token comes from `RSH_LIVE_API_KEY_FILE` (a file holding an API key or an access
 * token) or `RSH_LIVE_API_TOKEN`. Only loopback origins are accepted unless
 * `RSH_LIVE_API_ALLOW_REMOTE=1`: the check sends that token. Read-only: it issues GETs only.
 */

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { OPERATIONS, type OperationId } from './contract';
import { ApiError } from './errors';
import { createHttpTransport } from './http/httpTransport';
import { createContractValidator } from './mock/validator';
import type { Transport } from './transport';

const origin = process.env.RSH_LIVE_API?.trim() ?? '';

function token(): string {
  const file = process.env.RSH_LIVE_API_KEY_FILE;
  if (file) return readFileSync(file, 'utf8').trim();
  return process.env.RSH_LIVE_API_TOKEN?.trim() ?? '';
}

function checkedOrigin(value: string): URL {
  const url = new URL(value);
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (!loopback && process.env.RSH_LIVE_API_ALLOW_REMOTE !== '1')
    throw new Error(`RSH_LIVE_API=${value}: not a loopback address (RSH_LIVE_API_ALLOW_REMOTE=1)`);
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '')
    throw new Error(`RSH_LIVE_API=${value}: give the origin only, e.g. http://127.0.0.1:8081`);
  return url;
}

// Module sources, without their mocks and tests: what the console really calls.
const sources = import.meta.glob<string>('../modules/**/*.{ts,tsx}', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const LIST_IDS = new Set(
  Object.entries(OPERATIONS)
    .filter(([, meta]) => (meta as { list?: boolean }).list === true)
    .map(([id]) => id),
);

/** List operations named by the modules' code, with the modules naming each. */
function listOperationsInModules(): Map<OperationId, Set<string>> {
  const used = new Map<OperationId, Set<string>>();
  for (const [path, text] of Object.entries(sources)) {
    if (/(^|\/)mock\.ts$|\.test\.tsx?$/.test(path)) continue;
    const module = path.split('/')[2] ?? path;
    for (const m of text.matchAll(/['"`]([A-Za-z]+)['"`]/g)) {
      const id = m[1];
      if (id === undefined || !LIST_IDS.has(id)) continue;
      const set = used.get(id as OperationId) ?? new Set<string>();
      set.add(module);
      used.set(id as OperationId, set);
    }
  }
  return used;
}

/** Path parameters of list operations nested under a parent: the parent list gives the id. */
const PARENT: Partial<Record<OperationId, OperationId>> = {
  listActorOperations: 'listActors',
  listCaseEvidenceExports: 'listCases',
  listFeedEntries: 'listFeeds',
  listFeedKeys: 'listFeeds',
};

interface Meta {
  method: string;
  path: string;
  pathParams: readonly string[];
  queryParams: readonly string[];
  requiredQuery: readonly string[];
  errors: readonly number[];
}

const meta = (id: OperationId): Meta => OPERATIONS[id] as unknown as Meta;

describe.skipIf(origin === '')('live API: list operations used by the console', () => {
  const used = listOperationsInModules();
  const ids = [...used.keys()].sort();
  const validator = createContractValidator();
  let transport: Transport | null = null;

  function live(): Transport {
    if (transport) return transport;
    const base = checkedOrigin(origin);
    const bearer = token();
    if (bearer === '') throw new Error('set RSH_LIVE_API_KEY_FILE or RSH_LIVE_API_TOKEN');
    transport = createHttpTransport({
      base: '',
      // The transport builds same-origin URLs; the test runs outside a page, so give it the origin.
      fetch: (input, init) => fetch(new URL(String(input), base).toString(), init),
      getAccessToken: () => bearer,
    });
    return transport;
  }

  async function firstId(parent: OperationId): Promise<string | null> {
    const res = (await live().call(parent as 'listActors', { query: { limit: 1 } })) as {
      body: { items: { id?: unknown }[] };
    };
    const id = res.body.items[0]?.id;
    return typeof id === 'string' ? id : null;
  }

  it('finds the list operations in the modules', () => {
    // A guard against the scan silently finding nothing (a renamed folder, a changed glob).
    expect(ids.length).toBeGreaterThan(30);
    for (const id of ids) expect(meta(id).method).toBe('GET');
  });

  it.each(ids)('%s answers a page that matches the contract', async (id) => {
    const m = meta(id);
    expect(m.requiredQuery, `${id} needs query parameters the check does not supply`).toEqual([]);
    const path: Record<string, string> = {};
    if (m.pathParams.length > 0) {
      const parent = PARENT[id];
      expect(parent, `${id}: no parent list to take ${m.pathParams.join(', ')} from`).toBeDefined();
      const parentId = await firstId(parent as OperationId);
      if (parentId === null) {
        console.warn(`${id}: not checked, ${parent} lists nothing to take an id from`);
        return;
      }
      for (const p of m.pathParams) path[p] = parentId;
    }
    const query = m.queryParams.includes('limit') ? { limit: 50 } : {};
    let result: { status: number; body: unknown };
    try {
      result = (await live().call(id as 'listActors', { path, query } as never)) as {
        status: number;
        body: unknown;
      };
    } catch (e) {
      // Operations behind a named grant: the contract reserves grants to people, so an API key
      // gets the declared 403 `grant_required`. That answer is the contract's; the page is not
      // checked, and the warning says so.
      if (e instanceof ApiError && e.status === 403 && e.code === 'grant_required') {
        expect(m.errors).toContain(403);
        console.warn(`${id}: page not checked, the caller holds no named grant (${e.message})`);
        return;
      }
      if (e instanceof ApiError)
        throw new Error(
          `${id} (${m.path}) failed: HTTP ${e.status} ${e.code}: ${e.message}`.slice(0, 400),
        );
      throw e;
    }
    const problems = validator.response(id, result.status, result.body);
    expect(problems, `${id} (${m.path}) answer does not match the contract`).toEqual([]);
    const page = result.body as { items?: unknown[] };
    expect(
      Array.isArray(page.items),
      `${id}: no items (used by ${[...(used.get(id) ?? [])].join(', ')})`,
    ).toBe(true);
  });
});
