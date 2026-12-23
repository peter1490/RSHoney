import { describe, expect, it, vi } from 'vitest';
import { OPERATIONS, type OperationId, type OperationMeta } from '../contract';
import { ApiError } from '../errors';
import { testRuntime, testWorld, TEST_NOW } from '@/test/utils';
import { defineMock } from './kit';
import { createMockTransportFrom, createWorld, discoverModuleMocks, HOSTILE } from './index';

const SESSION_ID_FORMAT = /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const MISSING_SESSION = 'ses_0000000000000000000000000z';

async function rejection(p: Promise<unknown>): Promise<ApiError> {
  const e = await p.then(
    () => null,
    (err: unknown) => err,
  );
  if (!(e instanceof ApiError)) throw new Error(`expected an ApiError, got ${String(e)}`);
  return e;
}

/** Documentation address ranges (RFC 5737, RFC 3849). */
function isDocumentationAddress(ip: string): boolean {
  return (
    /^192\.0\.2\.\d+$/.test(ip) ||
    /^198\.51\.100\.\d+$/.test(ip) ||
    /^203\.0\.113\.\d+$/.test(ip) ||
    /^2001:db8:/i.test(ip)
  );
}

describe('mock world', () => {
  it('is deterministic from the seed and follows the data rules', () => {
    const a = createWorld({ seed: 11, now: TEST_NOW, sessions: 200 });
    const b = createWorld({ seed: 11, now: TEST_NOW, sessions: 200 });
    expect(a.sessions.map((s) => s.summary.id)).toEqual(b.sessions.map((s) => s.summary.id));
    expect(a.material(a.sessions[5]?.summary.id ?? '')).toEqual(
      b.material(b.sessions[5]?.summary.id ?? ''),
    );
    const c = createWorld({ seed: 12, now: TEST_NOW, sessions: 200 });
    expect(c.sessions[0]?.summary.id).not.toBe(a.sessions[0]?.summary.id);
    for (const s of a.sessions) {
      expect(s.summary.id).toMatch(SESSION_ID_FORMAT);
      if (s.summary.source_ip) expect(isDocumentationAddress(s.summary.source_ip)).toBe(true);
      expect(s.startedMs).toBeLessThanOrEqual(TEST_NOW);
    }
    for (const d of a.decoys) {
      expect(isDocumentationAddress(d.ip)).toBe(true);
      expect(d.host).toMatch(/\.example$/);
    }
  });

  it('never reads the clock', async () => {
    const now = vi.spyOn(Date, 'now');
    const world = createWorld({ seed: 3, now: TEST_NOW, sessions: 100 });
    const id = world.sessions[0]?.summary.id ?? '';
    world.material(id);
    const { transport } = testRuntime({ world });
    await transport.call('getOverview', {});
    await transport.call('getSession', { path: { id } });
    expect(now).not.toHaveBeenCalled();
    now.mockRestore();
  });

  it('serves replies that carry no product banner', () => {
    const w = testWorld();
    for (const s of w.sessions.slice(0, 40)) {
      for (const f of w.material(s.summary.id)?.frames ?? []) {
        if (f.kind !== 'http' || f.direction !== 'server_to_client') continue;
        const text = atob(f.data_b64);
        expect(text).not.toMatch(/^Server:/im);
        expect(text).toMatch(/^X-Mock-Data: illustrative/im);
      }
    }
  });
});

describe('mock transport: contract enforcement', () => {
  it('answers every handled read without path parameters with a valid response', async () => {
    // Named grants included: some reads (clear-text credentials, evidence) need one.
    const { transport } = testRuntime({
      roles: ['admin', 'auditor'],
      grants: ['credentials.cleartext', 'evidence.download'],
    });
    const call = transport.call as unknown as (
      id: OperationId,
      args: object,
    ) => Promise<{ status: number }>;
    const session = testWorld().sessions[0]?.summary.id ?? '';
    // Reads whose contract requires one of several optional query parameters. The choice is
    // stated in the operation's description, so it is not in `requiredQuery`: each is refused
    // without one (400, like the API) and answered with the one given here.
    const choice: Partial<Record<OperationId, object>> = {
      // "Name exactly one subject: `session`, `artifact` (SHA-256) or `directory_match`".
      buildHuntQuery: { query: { session } },
    };
    const reads = [...transport.handled].filter((id) => {
      const meta = OPERATIONS[id] as OperationMeta;
      return (
        meta.method === 'GET' && meta.pathParams.length === 0 && meta.requiredQuery.length === 0
      );
    });
    expect(reads).toEqual(
      expect.arrayContaining(['getOverview', 'searchSessions', 'whoAmI', ...Object.keys(choice)]),
    );
    for (const id of reads) {
      const meta = OPERATIONS[id] as OperationMeta;
      if (Object.values(meta.success).includes('blob')) continue;
      const args = choice[id];
      if (args)
        expect(await rejection(call(id, {})), id).toMatchObject({
          status: 400,
          code: 'invalid_parameter',
        });
      const res = await call(id, args ?? {});
      expect(res.status, id).toBe(200);
    }
    // And the path-parameter reads of the reference modules.
    await transport.call('getSession', { path: { id: session } });
    await transport.call('getSessionReplay', { path: { id: session }, query: { kind: 'http' } });
    // The API's page bounds, which its contract does not spell out.
    for (const asked of [
      () => transport.call('getSessionReplay', { path: { id: session }, query: { limit: 501 } }),
      () => transport.call('searchSessions', { query: { limit: 501 } }),
    ])
      expect(await rejection(asked())).toMatchObject({ status: 400, code: 'invalid_parameter' });
    await transport.call('getListFields', { path: { operation_id: 'searchSessions' } });
    const saved = await transport.call('listSavedSearches', {});
    const first = saved.body.items[0];
    if (!first) throw new Error('no saved search');
    await transport.call('getSavedSearch', { path: { id: first.id } });
  });

  it('answers "not mocked" for an operation without a handler', async () => {
    // Every module has a mock now: leave one out to see what an unanswered operation does.
    const { transport } = testRuntime({
      roles: ['admin'],
      modules: discoverModuleMocks().filter((m) => m.id !== 'cases'),
    });
    expect(transport.handled.has('listCases')).toBe(false);
    const e = await rejection(transport.call('listCases', {}));
    expect(e).toMatchObject({ status: 501, code: 'not_mocked', isUnavailable: true });
    expect(e.detail).toContain('listCases');
  });

  it('refuses callers like the API: 401, then 400, then 403', async () => {
    const onUnauthenticated = vi.fn();
    const signedOut = testRuntime({ roles: null });
    signedOut.session.subscribe(onUnauthenticated);
    await expect(signedOut.transport.call('getAuthConfig')).resolves.toMatchObject({ status: 200 });
    expect(await rejection(signedOut.transport.call('searchSessions', {}))).toMatchObject({
      status: 401,
    });
    expect(onUnauthenticated).toHaveBeenCalledTimes(1);

    const viewer = testRuntime({ roles: ['viewer'] }).transport;
    expect(await rejection(viewer.call('searchSessions', { query: { limit: 0 } }))).toMatchObject({
      status: 400,
      code: 'invalid_parameter',
    });
    expect(
      await rejection(
        viewer.call('searchSessions', { query: { nope: 1 } as unknown as { limit: number } }),
      ),
    ).toMatchObject({ status: 400, code: 'invalid_parameter' });
    expect(await rejection(viewer.call('getSession', { path: { id: 'not-an-id' } }))).toMatchObject(
      { status: 400 },
    );
    // Declared access is checked before the handler, even when there is none.
    expect(
      await rejection(viewer.call('downloadObject', { path: { sha256: 'a'.repeat(64) } })),
    ).toMatchObject({ status: 403, code: 'forbidden' });
    const intel = testRuntime({ roles: ['intel'] }).transport;
    expect(
      await rejection(
        intel.call('revealCredentialSecret', { path: { id: 'cra_0000000000000000000000000z' } }),
      ),
    ).toMatchObject({ status: 403, code: 'grant_required' });
    // With the grant, the access check passes and the missing handler shows.
    const granted = testRuntime({
      roles: ['intel'],
      grants: ['credentials.cleartext'],
      modules: discoverModuleMocks().filter((m) => m.id !== 'credentials'),
    }).transport;
    expect(
      await rejection(
        granted.call('revealCredentialSecret', { path: { id: 'cra_0000000000000000000000000z' } }),
      ),
    ).toMatchObject({ status: 501, code: 'not_mocked' });
  });

  it('validates bodies: 422 for a body outside the schema', async () => {
    const { transport } = testRuntime({ roles: ['analyst'] });
    const id = testWorld().sessions[0]?.summary.id ?? '';
    const path = { id, action: 'watch' as const };
    expect(
      await rejection(
        transport.call('runSessionAction', {
          path,
          body: { colour: 'red' } as unknown as { note: string },
        }),
      ),
    ).toMatchObject({ status: 422, code: 'validation_failed' });
    expect(
      await rejection(
        transport.call('runSessionAction', { path, body: { reason: 'x'.repeat(501) } }),
      ),
    ).toMatchObject({ status: 422 });
    expect(
      await rejection(
        transport.call('runSessionAction', {
          path: { id, action: 'block_source' },
          body: {},
        }),
      ),
    ).toMatchObject({ status: 422 });
  });

  it('runs session actions per action permission and answers 202 records', async () => {
    const id = testWorld().sessions[0]?.summary.id ?? '';
    const viewer = testRuntime({ roles: ['viewer'] }).transport;
    const watch = await viewer.call('runSessionAction', {
      path: { id, action: 'watch' },
      body: {},
    });
    expect(watch.status).toBe(202);
    expect(['done', 'queued']).toContain(watch.body.status);
    expect(
      await rejection(
        viewer.call('runSessionAction', { path: { id, action: 'open_case' }, body: {} }),
      ),
    ).toMatchObject({ status: 403 });
    expect(
      await rejection(
        viewer.call('runSessionAction', {
          path: { id: MISSING_SESSION, action: 'watch' },
          body: {},
        }),
      ),
    ).toMatchObject({ status: 404 });
  });

  it('serves recordings through downloadObject and refuses captured content', async () => {
    const { transport } = testRuntime({ roles: ['analyst'] });
    const w = testWorld();
    const s = w.sessions.find((x) =>
      w.material(x.summary.id)?.detail.links.some((l) => l.kind === 'request'),
    );
    const links = s ? (w.material(s.summary.id)?.detail.links ?? []) : [];
    const capture = links.find((l) => l.kind === 'capture');
    const body = links.find((l) => l.kind === 'request');
    if (!capture || !body) throw new Error('no session with a capture and a body');
    const file = await transport.fetchFile(
      'downloadObject',
      { path: { sha256: capture.sha256 } },
      'application/octet-stream',
    );
    expect(file.blob.size).toBeGreaterThan(24);
    expect(
      await rejection(
        transport.fetchFile(
          'downloadObject',
          { path: { sha256: body.sha256 } },
          'application/octet-stream',
        ),
      ),
    ).toMatchObject({ code: 'policy_violation' });
  });

  it('protects saved searches with ETags: 428 without If-Match, 412 when stale', async () => {
    const { transport } = testRuntime({ roles: ['analyst'] });
    const created = await transport.call('createSavedSearch', {
      body: { name: 'Mine', operation_id: 'searchSessions', q: 'severity:high' },
    });
    expect(created.status).toBe(201);
    const view = created.body;
    const spec = { name: 'Mine (renamed)', operation_id: 'searchSessions', q: 'severity:high' };
    expect(
      await rejection(
        transport.call('replaceSavedSearch', {
          path: { id: view.id },
          body: spec,
        } as unknown as Parameters<typeof transport.call<'replaceSavedSearch'>>[1]),
      ),
    ).toMatchObject({ status: 428, isPreconditionRequired: true });
    expect(
      await rejection(
        transport.call('replaceSavedSearch', {
          path: { id: view.id },
          body: spec,
          ifMatch: '"stale"',
        }),
      ),
    ).toMatchObject({ status: 412, isPreconditionFailed: true });
    const replaced = await transport.call('replaceSavedSearch', {
      path: { id: view.id },
      body: spec,
      ifMatch: view.meta.etag,
    });
    expect(replaced.body.meta.revision).toBe(view.meta.revision + 1);
    expect(replaced.body.meta.etag).not.toBe(view.meta.etag);
    expect(
      await rejection(
        transport.call('deleteSavedSearch', { path: { id: view.id }, ifMatch: view.meta.etag }),
      ),
    ).toMatchObject({ status: 412 });
    await transport.call('deleteSavedSearch', {
      path: { id: view.id },
      ifMatch: replaced.body.meta.etag,
    });
  });

  it('serves the field catalogue per operation and refuses unknown fields like the API', async () => {
    const { transport } = testRuntime();
    const fields = await transport.call('getListFields', {
      path: { operation_id: 'searchSessions' },
    });
    expect(fields.body.fields.map((f) => f.name)).toEqual(
      expect.arrayContaining(['source.ip', 'severity', 'protocol']),
    );
    const e = await rejection(transport.call('searchSessions', { query: { q: 'nope:1' } }));
    expect(e).toMatchObject({ status: 400, code: 'invalid_filter' });
    expect(e.fieldErrors[0]).toMatchObject({ location: 'query', field: 'q' });
    // Hostile filter text is a parse error or a literal value, never more.
    const hostile = await transport.call('searchSessions', {
      query: { q: `source.ip:"${HOSTILE.sqlInjection.replace(/"/g, '\\"')}"` },
    });
    expect(hostile.body.items).toEqual([]);
  });
});

describe('mock transport: module ownership', () => {
  const world = createWorld({ seed: 1, now: TEST_NOW, sessions: 10 });
  const base = { world, principal: () => null, latencyMs: 0 };

  it('refuses a handler outside the module’s API modules', () => {
    const rogue = defineMock(() => ({
      handlers: { listCases: () => ({ status: 200, body: { items: [] } }) },
    }));
    expect(() =>
      createMockTransportFrom({
        ...base,
        modules: [{ id: 'sessions', apiModules: ['sessions'], factory: rogue }],
      }),
    ).toThrow(/listCases/);
  });

  it('refuses two handlers for one operation and unknown operation ids', () => {
    const modules = discoverModuleMocks();
    const sessions = modules.find((m) => m.id === 'sessions');
    if (!sessions) throw new Error('no sessions mock');
    expect(() =>
      createMockTransportFrom({ ...base, modules: [...modules, { ...sessions, id: 'copy' }] }),
    ).toThrow(/answered by both/);
    const unknown = defineMock(() => ({
      handlers: { notAnOperation: () => ({ status: 200, body: {} }) } as unknown as Record<
        string,
        never
      >,
    }));
    expect(() =>
      createMockTransportFrom({
        ...base,
        modules: [{ id: 'sessions', apiModules: ['sessions'], factory: unknown }],
      }),
    ).toThrow(/notAnOperation/);
  });

  it('every module mock answers only its registry API modules', () => {
    const { transport } = testRuntime();
    for (const [id, owner] of transport.owners) {
      const meta = OPERATIONS[id as OperationId] as OperationMeta;
      const module = discoverModuleMocks().find((m) => m.id === owner);
      expect(module?.apiModules, id).toContain(meta.module);
    }
  });
});
