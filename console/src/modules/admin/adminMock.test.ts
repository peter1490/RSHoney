import { describe, expect, it } from 'vitest';
import { ApiError, OPERATIONS } from '@/api';
import type { Role } from '@/api/schemas';
import { testRuntime, TEST_NOW, type TestRuntime } from '@/test/utils';
import { DEFAULT_RETENTION } from './adminMock';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

async function as(runtime: TestRuntime, name: string, roles: Role[]) {
  await runtime.auth.signIn({ identity: { name, roles, grants: [] } });
}

async function failure(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ApiError) return e;
    throw e;
  }
  throw new Error('expected a failure');
}

describe('admin mock', () => {
  it('answers every operation of the admin and approvals modules', () => {
    const t = testRuntime({ roles: ['admin'] }).transport;
    const mine = Object.entries(OPERATIONS)
      .filter(([, o]) => o.module === 'admin' || o.module === 'approvals')
      .map(([id]) => id);
    // 40, the pipeline maintenance (rebuildRollups, listQuarantines), resealSecrets,
    // previewRetention and resetAuditForwarding.
    expect(mine).toHaveLength(45);
    expect(mine).toEqual(
      expect.arrayContaining(['rebuildRollups', 'listQuarantines', 'resealSecrets']),
    );
    for (const id of mine) expect(t.handled.has(id as never), id).toBe(true);
  });

  it('serves every list and the objects it names, within the response schemas', async () => {
    const t = testRuntime({ roles: ['admin'] }).transport;
    const keys = await t.call('listApiKeys', { query: { limit: 100 } });
    expect(keys.body.items.length).toBeGreaterThan(3);
    const k = keys.body.items[0];
    if (k) await t.call('getApiKey', { path: { id: k.id } });
    const grants = await t.call('listGrants', {});
    const g = grants.body.items[0];
    if (g) await t.call('getGrant', { path: { id: g.id } });
    const audit = await t.call('listAuditRecords', { query: { limit: 500 } });
    expect(audit.body.items[0]?.seq).toBeGreaterThan(100);
    const a = audit.body.items[0];
    if (a) await t.call('getAuditRecord', { path: { id: a.id } });
    // The chain: each record carries the hash of the previous one.
    const bySeq = [...audit.body.items].sort((x, y) => x.seq - y.seq);
    for (let i = 1; i < bySeq.length; i++) expect(bySeq[i]?.prev_hash).toBe(bySeq[i - 1]?.hash);
    const ints = await t.call('listIntegrations', {});
    const i = ints.body.items[0];
    if (i) await t.call('getIntegration', { path: { id: i.id } });
    const changes = await t.call('listAdminChanges', {});
    const c = changes.body.items[0];
    if (c) await t.call('getAdminChange', { path: { id: c.id } });
    const backups = await t.call('listBackups', {});
    const b = backups.body.items[0];
    if (b) await t.call('getBackup', { path: { id: b.id } });
    const lic = await t.call('listLicences', {});
    const l = lic.body.items[0];
    if (l) await t.call('getLicence', { path: { id: l.id } });
    await t.call('getRetention');
    const sso = await t.call('getSsoSettings');
    expect(sso.body.configured).toBe(true);
    const csv = await t.fetchFile(
      'listAuditRecords',
      { query: { q: 'outcome:denied' } },
      'text/csv',
    );
    expect(await csv.blob.text()).toMatch(/^seq,at,/);
  });

  it('creates an API key once with its token, refuses escalation, revokes with If-Match', async () => {
    const t = testRuntime({ roles: ['admin'], name: 'Key Admin' }).transport;
    const created = await t.call('createApiKey', { body: { name: 'pipeline', roles: ['viewer'] } });
    expect(created.status).toBe(201);
    expect(created.body.token).toMatch(/^rshk_/);
    const got = await t.call('getApiKey', { path: { id: created.body.id } });
    expect(JSON.stringify(got.body)).not.toContain(created.body.token);
    const stale = await failure(
      t.call('revokeApiKey', { path: { id: created.body.id }, ifMatch: '"nope"' }),
    );
    expect(stale.status).toBe(412);
    await t.call('revokeApiKey', { path: { id: created.body.id }, ifMatch: got.body.etag });
    const after = await t.call('getApiKey', { path: { id: created.body.id } });
    expect(after.body.state).toBe('revoked');

    const far = await failure(
      t.call('createApiKey', {
        body: { name: 'x', roles: ['viewer'], expires_at: '2099-01-01T00:00:00Z' },
      }),
    );
    expect(far.code).toBe('policy_violation');
  });

  it('refuses a grant to oneself and a grant of a permission not given by grants', async () => {
    const t = testRuntime({ roles: ['admin'], name: 'Grant Admin' }).transport;
    const self = await failure(
      t.call('createGrant', {
        body: {
          principal: 'user:dev-grant.admin',
          permission: 'credentials.cleartext',
          reason: 'testing',
        },
      }),
    );
    expect(self.code).toBe('self_approval_forbidden');
    const wrong = await failure(
      t.call('createGrant', {
        body: { principal: 'user:dev-other', permission: 'admin.manage', reason: 'testing' },
      }),
    );
    expect(wrong.code).toBe('policy_violation');
    const ok = await t.call('createGrant', {
      body: { principal: 'user:dev-other', permission: 'credentials.cleartext', reason: 'CASE-1' },
    });
    expect(ok.body.state).toBe('active');
  });

  it('keeps integration secrets write-only and protects audit forwarding', async () => {
    const t = testRuntime({ roles: ['admin'] }).transport;
    const created = await t.call('createIntegration', {
      body: {
        name: 'EDR',
        kind: 'edr',
        endpoint: 'https://edr.soc.example/api',
        secrets: { api_token: 's3cr3t-value' },
      },
    });
    expect(JSON.stringify(created.body)).not.toContain('s3cr3t-value');
    expect(created.body.secrets['api_token']?.set).toBe(true);
    const bad = await failure(
      t.call('createIntegration', {
        body: { name: 'x', kind: 'chat', endpoint: 'https://u:p@chat.example/' },
      }),
    );
    expect(bad.fieldErrors[0]?.field).toBe('endpoint');
    const siem = (await t.call('listIntegrations', { query: { q: 'forward_audit:true' } })).body
      .items[0];
    if (!siem) throw new Error('no forwarding integration');
    const off = await failure(
      t.call('replaceIntegration', {
        path: { id: siem.id },
        ifMatch: siem.etag,
        body: { name: siem.name, kind: siem.kind, endpoint: siem.endpoint, forward_audit: false },
      }),
    );
    expect(off.code).toBe('approval_required');
    const del = await failure(
      t.call('deleteIntegration', { path: { id: siem.id }, ifMatch: siem.etag }),
    );
    expect(del.code).toBe('approval_required');
  });

  it('runs a retention change below the floor through two administrators', async () => {
    const runtime = testRuntime({ roles: ['admin'], name: 'Admin One' });
    const t = runtime.transport;
    const r = await t.call('getRetention');
    const low = { ...DEFAULT_RETENTION, captures_days: 7 };
    const refused = await failure(t.call('replaceRetention', { body: low, ifMatch: r.body.etag }));
    expect(refused.code).toBe('approval_required');
    const req = await t.call('requestAdminChange', {
      body: { change: { kind: 'retention', settings: low }, reason: 'Privacy review' },
    });
    const self = await failure(
      t.call('approveAdminChange', { path: { id: req.body.id }, body: {} }),
    );
    expect(self.code).toBe('self_approval_forbidden');
    await as(runtime, 'Admin Two', ['admin']);
    await t.call('approveAdminChange', { path: { id: req.body.id }, body: { comment: 'ok' } });
    const done = await t.call('executeAdminChange', { path: { id: req.body.id } });
    expect(done.body.status).toBe('executed');
    const after = await t.call('getRetention');
    expect(after.body.settings.captures_days).toBe(7);
    expect(after.body.approval).toBe(req.body.id);
  });

  it('answers approval_stale for a seeded change whose object moved on', async () => {
    const t = testRuntime({ roles: ['admin'], name: 'Soc Lead' }).transport;
    const list = await t.call('listAdminChanges', { query: { q: 'status:approved' } });
    const c = list.body.items[0];
    if (!c) throw new Error('no approved change');
    const e = await failure(t.call('executeAdminChange', { path: { id: c.id } }));
    expect(e.code).toBe('approval_stale');
  });

  it('starts one backup at a time (202), which then reads as succeeded', async () => {
    const t = testRuntime({ roles: ['admin'] }).transport;
    const started = await t.call('startBackup', { body: { scope: 'configuration' } });
    expect(started.status).toBe(202);
    expect(started.body.progress.state).toBe('queued');
    const busy = await failure(t.call('startBackup', { body: {} }));
    expect(busy.code).toBe('conflict');
    const later = await t.call('getBackup', { path: { id: started.body.id } });
    expect(later.body.progress.state).toBe('succeeded');
  });

  it('registers, replaces and deletes licences with If-Match', async () => {
    const t = testRuntime({ roles: ['admin'] }).transport;
    const added = await t.call('addLicence', {
      body: { vendor: 'Example', product: 'Router', entitlement_ref: 'CR-1' },
    });
    const replaced = await t.call('replaceLicence', {
      path: { id: added.body.id },
      ifMatch: added.body.meta.etag,
      body: { ...added.body.spec, versions: '1.0' },
    });
    expect(replaced.body.spec.versions).toBe('1.0');
    const stale = await failure(
      t.call('deleteLicence', { path: { id: added.body.id }, ifMatch: added.body.meta.etag }),
    );
    expect(stale.status).toBe(412);
    await t.call('deleteLicence', {
      path: { id: added.body.id },
      ifMatch: replaced.body.meta.etag,
    });
  });

  it('lists quarantined events by reason code, newest first, with the payload digest only', async () => {
    const t = testRuntime({ roles: ['admin'] }).transport;
    const all = await t.call('listQuarantines', {});
    const { codes, items } = all.body;
    expect(items.length).toBeGreaterThan(10);
    expect(codes[0]?.code).toBe('malformed_json');
    for (let i = 1; i < codes.length; i++)
      expect(codes[i - 1]?.count ?? 0).toBeGreaterThanOrEqual(codes[i]?.count ?? 0);
    // Every quarantined event is counted under its code (fewer than the default limit here).
    expect(codes.reduce((n, c) => n + c.count, 0)).toBe(items.length);
    for (let i = 1; i < items.length; i++)
      expect(Date.parse(items[i - 1]?.quarantined_at ?? '')).toBeGreaterThan(
        Date.parse(items[i]?.quarantined_at ?? ''),
      );
    for (const q of items) {
      expect(q.payload_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(Object.keys(q)).not.toContain('payload');
    }

    const oversize = await t.call('listQuarantines', { query: { code: ' oversize ', limit: 2 } });
    expect(oversize.body.items).toHaveLength(2);
    expect(oversize.body.items.map((q) => q.code)).toEqual(['oversize', 'oversize']);
    expect(oversize.body.codes).toEqual(codes);

    for (const query of [
      { limit: 0 },
      { limit: 501 },
      { code: 'a'.repeat(129) },
      { code: 'a\u0007' },
    ])
      expect(
        await failure(t.call('listQuarantines', { query })),
        JSON.stringify(query),
      ).toMatchObject({ status: 400, code: 'invalid_parameter' });
    const analyst = testRuntime({ roles: ['analyst'] }).transport;
    expect(await failure(analyst.call('listQuarantines', {}))).toMatchObject({
      status: 403,
      code: 'forbidden',
    });
  });

  it('rebuilds roll-ups over whole UTC days, at most 31, audited with who and why', async () => {
    const t = testRuntime({ roles: ['admin'], name: 'Rollup Admin' }).transport;
    const at = (ms: number) => new Date(ms).toISOString();
    const midnight = Math.floor(TEST_NOW / DAY) * DAY;
    const reason = 'Events re-delivered after the bus outage';
    const done = await t.call('rebuildRollups', {
      body: { from: at(midnight - 3 * DAY + 5 * HOUR), to: at(midnight - DAY + HOUR), reason },
    });
    expect(done.status).toBe(200);
    expect(done.body).toEqual({
      from: at(midnight - 3 * DAY),
      to: at(midnight),
      days: 3,
      requested_by: 'dev-rollup.admin',
      completed_at: at(TEST_NOW),
    });
    const audit = await t.call('listAuditRecords', {
      query: { q: 'action:rebuildRollups', limit: 10 },
    });
    expect(audit.body.items).toHaveLength(1);
    expect(audit.body.items[0]).toMatchObject({
      actor: { id: 'dev-rollup.admin' },
      object: { kind: 'rollups', id: 'events' },
      detail: { from: at(midnight - 3 * DAY), to: at(midnight), days: 3, reason },
    });

    const refused = async (from: number, to: number) =>
      failure(t.call('rebuildRollups', { body: { from: at(from), to: at(to), reason } }));
    for (const [from, to] of [
      [midnight - 32 * DAY, midnight], // 32 days
      [midnight, midnight - DAY], // backwards
      [midnight + DAY + HOUR, midnight + 3 * DAY], // in the future
    ] as const)
      expect(await refused(from, to)).toMatchObject({
        status: 400,
        code: 'invalid_time_range',
        fieldErrors: [expect.objectContaining({ field: 'to' })],
      });
    // 31 whole days is the widest rebuild.
    const widest = await t.call('rebuildRollups', {
      body: { from: at(midnight - 31 * DAY), to: at(midnight), reason },
    });
    expect(widest.body.days).toBe(31);
    expect(
      await failure(
        t.call('rebuildRollups', {
          body: { from: at(midnight - DAY), to: at(midnight), reason: ' x ' },
        }),
      ),
    ).toMatchObject({ status: 422, code: 'validation_failed' });
    const analyst = testRuntime({ roles: ['analyst'] }).transport;
    expect(
      await failure(
        analyst.call('rebuildRollups', {
          body: { from: at(midnight - DAY), to: at(midnight), reason },
        }),
      ),
    ).toMatchObject({ status: 403, code: 'forbidden' });
  });
});
