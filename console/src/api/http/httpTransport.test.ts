import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../errors';
import { createHttpTransport, normaliseBase } from './httpTransport';

const TOKEN = 'eyJ.token-value.SECRET';

interface Seen {
  url: string;
  init: RequestInit;
}

function problem(status: number, code: string, extra: Record<string, unknown> = {}) {
  return new Response(
    JSON.stringify({ type: `urn:rshoney:problem:${code}`, title: code, status, code, ...extra }),
    { status, headers: { 'Content-Type': 'application/problem+json', ...(extra.headers ?? {}) } },
  );
}

function harness(answer: (url: string, init: RequestInit) => Response | Promise<Response>) {
  const seen: Seen[] = [];
  const onUnauthenticated = vi.fn();
  const fetchFake = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    seen.push({ url, init: init ?? {} });
    return answer(url, init ?? {});
  });
  const transport = createHttpTransport({
    base: '/rsh',
    fetch: fetchFake as unknown as typeof fetch,
    getAccessToken: async () => TOKEN,
    onUnauthenticated,
    now: () => Date.UTC(2026, 11, 14, 12),
  });
  return { transport, seen, onUnauthenticated, fetchFake };
}

describe('HTTP transport', () => {
  it('builds the URL from the contract, sends the bearer token and reads the ETag', async () => {
    const h = harness(() =>
      Response.json({ items: [], next_cursor: 'c2' }, { headers: { ETag: '"r1"' } }),
    );
    const res = await h.transport.call('searchSessions', {
      query: { q: 'source.ip:203.0.113.9 & x', limit: 50, sort: undefined, cursor: null },
    });
    expect(res).toEqual({ status: 200, body: { items: [], next_cursor: 'c2' }, etag: '"r1"' });
    const { url, init } = h.seen[0] ?? { url: '', init: {} };
    const sent = new URL(url, 'https://console.example');
    expect(sent.pathname).toBe('/rsh/api/v1/sessions');
    expect([...sent.searchParams].sort()).toEqual([
      ['limit', '50'],
      ['q', 'source.ip:203.0.113.9 & x'],
    ]);
    const headers = init.headers as Record<string, string>;
    expect(headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect(init.redirect).toBe('manual');
    expect(init.referrerPolicy).toBe('no-referrer');
  });

  it('sends a CSV body as it is, and a JSON body as JSON', async () => {
    const h = harness(() => problem(422, 'validation_failed'));
    const csv = 'asset_id,software\nh1,"a, b"\n';
    await expect(
      h.transport.call('importAssetInventoryCsv', { path: { name: 'sheet' }, body: csv }),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      h.transport.call('importAssetInventory', {
        path: { name: 'doc' },
        body: { generated_at: '2026-12-14T12:00:00Z', assets: [] },
      }),
    ).rejects.toBeInstanceOf(ApiError);
    const [first, second] = h.seen;
    expect(first?.url).toBe('/rsh/api/v1/asset-inventory/imports/sheet/csv');
    expect(first?.init.body).toBe(csv);
    expect((first?.init.headers as Record<string, string>)['Content-Type']).toBe('text/csv');
    expect(second?.init.body).toBe('{"generated_at":"2026-12-14T12:00:00Z","assets":[]}');
    expect((second?.init.headers as Record<string, string>)['Content-Type']).toBe(
      'application/json',
    );
  });

  it('encodes path parameters so they cannot change the path', async () => {
    const h = harness(() => problem(404, 'not_found'));
    await expect(
      h.transport.call('getSession', { path: { id: '../admin?x=1#' } }),
    ).rejects.toBeInstanceOf(ApiError);
    expect(h.seen[0]?.url).toBe('/rsh/api/v1/sessions/..%2Fadmin%3Fx%3D1%23');
  });

  it('sends If-Match and tells 412 from 428', async () => {
    let status = 412;
    const h = harness(() =>
      status === 412 ? problem(412, 'precondition_failed') : problem(428, 'precondition_required'),
    );
    const body = { name: 'n', operation_id: 'searchSessions', q: '' };
    const failed = await h.transport
      .call('replaceSavedSearch', {
        path: { id: 'svs_0000000000000000000000000z' },
        body,
        ifMatch: '"r1"',
      })
      .catch((e: unknown) => e);
    expect((h.seen[0]?.init.headers as Record<string, string>)['If-Match']).toBe('"r1"');
    expect(failed).toBeInstanceOf(ApiError);
    expect((failed as ApiError).isPreconditionFailed).toBe(true);
    expect((failed as ApiError).isPreconditionRequired).toBe(false);
    status = 428;
    const required = await h.transport
      .call('replaceSavedSearch', {
        path: { id: 'svs_0000000000000000000000000z' },
        body,
        ifMatch: '"r1"',
      })
      .catch((e: unknown) => e);
    expect((required as ApiError).isPreconditionRequired).toBe(true);
    expect((required as ApiError).isPreconditionFailed).toBe(false);
  });

  it('maps problem documents, field errors and Retry-After', async () => {
    const h = harness((url) =>
      url.includes('limit=0')
        ? problem(400, 'invalid_filter', {
            detail: 'Unknown field "nope"',
            errors: [{ location: 'query', field: 'q', message: 'Unknown field', start: 0, end: 4 }],
          })
        : problem(429, 'rate_limited', { headers: { 'Retry-After': '17' } }),
    );
    const bad = (await h.transport
      .call('searchSessions', { query: { limit: 0 } })
      .catch((e: unknown) => e)) as ApiError;
    expect(bad.code).toBe('invalid_filter');
    expect(bad.fieldErrors[0]).toMatchObject({ field: 'q', start: 0, end: 4 });
    const limited = (await h.transport
      .call('searchSessions', { query: { limit: 1 } })
      .catch((e: unknown) => e)) as ApiError;
    expect(limited.isRateLimited).toBe(true);
    expect(limited.retryAfterSeconds).toBe(17);
    // Error messages never carry the token.
    expect(`${bad.message} ${bad.detail ?? ''} ${JSON.stringify(bad)}`).not.toContain(TOKEN);
  });

  it('returns 202 records as such', async () => {
    const h = harness(
      () =>
        new Response(
          JSON.stringify({
            action: 'watch',
            status: 'queued',
            session: 'ses_0000000000000000000000000z',
          }),
          { status: 202, headers: { 'Content-Type': 'application/json' } },
        ),
    );
    const res = await h.transport.call('runSessionAction', {
      path: { id: 'ses_0000000000000000000000000z', action: 'watch' },
      body: {},
    });
    expect(res.status).toBe(202);
    expect(res.body.status).toBe('queued');
  });

  it('reports 401 and sign-in redirects as an ended session', async () => {
    const h = harness((url) =>
      url.includes('whoami') ? problem(401, 'token_expired') : new Response(null, { status: 302 }),
    );
    await expect(h.transport.call('whoAmI')).rejects.toMatchObject({ status: 401 });
    await expect(h.transport.call('getOverview', {})).rejects.toMatchObject({
      status: 401,
      code: 'unauthenticated',
    });
    expect(h.onUnauthenticated).toHaveBeenCalledTimes(2);
  });

  it('rejects undeclared success statuses and passes aborts through', async () => {
    const h = harness((_url, init) => {
      if (init.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      return new Response('{}', { status: 206 });
    });
    await expect(h.transport.call('getOverview', {})).rejects.toMatchObject({
      code: 'contract_violation',
    });
    const controller = new AbortController();
    controller.abort();
    await expect(
      h.transport.call('getOverview', { signal: controller.signal }),
    ).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('turns network failures into a typed error', async () => {
    const h = harness(() => {
      throw new TypeError('Failed to fetch');
    });
    await expect(h.transport.call('getOverview', {})).rejects.toMatchObject({
      status: 0,
      code: 'network',
      isTransient: true,
    });
  });

  it('proposes to send a read again, never a change whose answer was lost', async () => {
    const h = harness(() => {
      throw new TypeError('Failed to fetch');
    });
    await expect(h.transport.call('getOverview', {})).rejects.toMatchObject({
      detail: 'Check the connection and retry.',
    });
    await expect(
      h.transport.call('engageKillSwitch', { body: { scope: 'global', reason: 'r' } }),
    ).rejects.toMatchObject({ code: 'network', detail: 'Check the connection.' });
  });

  it('accepts only a same-origin base path', () => {
    expect(normaliseBase('')).toBe('');
    expect(normaliseBase('/rsh/')).toBe('/rsh');
    for (const bad of ['https://api.example', '//api.example', 'rsh', '/rsh?x', '/a\\b'])
      expect(() => normaliseBase(bad)).toThrow();
  });

  it('downloads only through download operations and exports only lists', async () => {
    const h = harness(
      () =>
        new Response(new Uint8Array([1, 2, 3]), {
          headers: { 'Content-Type': 'application/octet-stream' },
        }),
    );
    const file = await h.transport.fetchFile(
      'downloadObject',
      { path: { sha256: 'a'.repeat(64) } },
      'application/octet-stream',
    );
    expect(file.blob.size).toBe(3);
    await expect(
      h.transport.fetchFile('getSession', { path: { id: 'x' } }, 'application/octet-stream'),
    ).rejects.toThrow('not a download operation');
    await expect(
      h.transport.fetchFile('getSession', { path: { id: 'x' } }, 'text/csv'),
    ).rejects.toThrow('not a list operation');
    await h.transport.fetchFile('searchSessions', { query: { q: 'a' } }, 'text/csv');
    expect(h.seen.at(-1)?.url).toBe('/rsh/api/v1/sessions?q=a&format=csv');
  });
});

describe('a read that does not answer', () => {
  const hanging = () => {
    const signals: AbortSignal[] = [];
    const transport = createHttpTransport({
      base: '',
      readTimeoutMs: 20,
      fetch: ((_: RequestInfo | URL, init?: RequestInit) => {
        if (init?.signal) signals.push(init.signal);
        return new Promise<Response>(() => undefined);
      }) as typeof fetch,
    });
    return { transport, signals };
  };

  it('fails with a timeout and drops the request', async () => {
    const h = hanging();
    await expect(
      h.transport.call('getKillSwitch', { path: { id: 'ksw_x' } }),
    ).rejects.toMatchObject({ code: 'timeout', status: 0 });
    expect(h.signals[0]?.aborted).toBe(true);
  });

  it('fails in time even when the answer starts and its body never ends', async () => {
    const transport = createHttpTransport({
      base: '',
      readTimeoutMs: 20,
      fetch: (() =>
        Promise.resolve(
          new Response(new ReadableStream(), {
            headers: { 'Content-Type': 'application/json' },
          }),
        )) as typeof fetch,
    });
    await expect(transport.call('getKillSwitch', { path: { id: 'ksw_x' } })).rejects.toMatchObject({
      code: 'timeout',
    });
  });

  it('leaves a write waiting: how it would end is not known', async () => {
    const h = hanging();
    let settled = false;
    void h.transport
      .call('engageKillSwitch', { body: { scope: 'global', reason: 'r' } })
      .finally(() => {
        settled = true;
      });
    await new Promise((r) => setTimeout(r, 60));
    expect(settled).toBe(false);
    expect(h.signals[0]?.aborted ?? false).toBe(false);
  });
});
