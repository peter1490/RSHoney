import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api';
import type { Role } from '@/api/schemas';
import { TEST_NOW, testRuntime, testWorld, type TestRuntime } from '@/test/utils';

/** Signs the runtime in as someone else (same mock state). */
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

const decoy = () => {
  const d = testWorld().decoys.find((x) => x.exposure === 'internal' || x.exposure === 'lab');
  if (!d) throw new Error('no internal decoy in the world');
  return d.id;
};

describe('approvals mock', () => {
  it('files a request, refuses self-approval, approves as a second person, executes once', async () => {
    const runtime = testRuntime({ roles: ['deception'], name: 'Requester One' });
    const t = runtime.transport;
    const created = await t.call('createApproval', {
      body: {
        kind: 'decoy.exposure',
        object_id: decoy(),
        change: { exposure: 'external_unattributed' },
        reason: 'CHG-1: expose for the campaign',
      },
    });
    expect(created.status).toBe(201);
    const a = created.body;
    expect(a.status).toBe('pending');
    expect(a.requested_by).toBe('dev-requester.one');
    expect(Date.parse(a.expires_at) - TEST_NOW).toBe(86_400_000);
    expect(created.etag).toBe(a.etag);

    const self = await failure(t.call('approveApproval', { path: { id: a.id }, body: {} }));
    expect(self.status).toBe(403);
    expect(self.code).toBe('self_approval_forbidden');

    const early = await failure(t.call('executeApproval', { path: { id: a.id } }));
    expect(early.code).toBe('approval_not_approved');

    await as(runtime, 'Second Person', ['admin']);
    const approved = await t.call('approveApproval', {
      path: { id: a.id },
      body: { comment: 'ok' },
    });
    expect(approved.body.status).toBe('approved');
    expect(approved.body.decided_by).toBe('dev-second.person');

    const again = await failure(t.call('rejectApproval', { path: { id: a.id }, body: {} }));
    expect(again.code).toBe('approval_not_pending');

    await as(runtime, 'Someone Else', ['admin']);
    const stranger = await failure(t.call('executeApproval', { path: { id: a.id } }));
    expect(stranger.code).toBe('not_owner');

    await as(runtime, 'Requester One', ['deception']);
    const done = await t.call('executeApproval', { path: { id: a.id } });
    expect(done.body.status).toBe('executed');
    expect(done.body.executed_by).toBe('dev-requester.one');
    const twice = await failure(t.call('executeApproval', { path: { id: a.id } }));
    expect(twice.code).toBe('approval_already_executed');
  });

  it('answers approval_stale when the object changed since the request', async () => {
    const runtime = testRuntime({ roles: ['admin'], name: 'Admin A' });
    const t = runtime.transport;
    const id = decoy();
    const first = await t.call('createApproval', {
      body: {
        kind: 'decoy.egress_policy',
        object_id: id,
        change: { egress: { mode: 'sinkhole' } },
        reason: 'first',
      },
    });
    const second = await t.call('createApproval', {
      body: {
        kind: 'decoy.twin_policy',
        object_id: id,
        change: { twin_policy: { qualification: 'strict' } },
        reason: 'second',
      },
    });
    await as(runtime, 'Admin B', ['admin']);
    await t.call('approveApproval', { path: { id: first.body.id }, body: {} });
    await t.call('approveApproval', { path: { id: second.body.id }, body: {} });
    // The approver may execute too (crates/rsh-api/src/authz/approvals.rs).
    await t.call('executeApproval', { path: { id: first.body.id } });
    const stale = await failure(t.call('executeApproval', { path: { id: second.body.id } }));
    expect(stale.status).toBe(409);
    expect(stale.code).toBe('approval_stale');
    const after = await t.call('getApproval', { path: { id: second.body.id } });
    expect(after.body.status).toBe('failed');
    expect(after.body.failure).toBe('approval_stale');
  });

  it('serves seeded requests, including a stale approved one and an expired one', async () => {
    const t = testRuntime({ roles: ['admin'], name: 'Soc Lead' }).transport;
    const page = await t.call('listApprovals', { query: { limit: 100 } });
    const items = page.body.items;
    expect(items.length).toBeGreaterThan(5);
    expect(items.some((a) => a.effective_status === 'expired' && a.status === 'pending')).toBe(
      true,
    );
    const stale = items.find(
      (a) => a.kind === 'decoy.twin_policy' && a.effective_status === 'approved',
    );
    expect(stale).toBeDefined();
    if (!stale) return;
    // Soc Lead approved it, so may execute it.
    const e = await failure(t.call('executeApproval', { path: { id: stale.id } }));
    expect(e.code).toBe('approval_stale');

    const mine = await t.call('listApprovals', { query: { q: 'requested_by:"dev-soc.lead"' } });
    expect(mine.body.items.every((a) => a.requested_by === 'dev-soc.lead')).toBe(true);
  });

  it('refuses expiry, wrong role, bad reason, bad ttl and cancel by another person', async () => {
    const runtime = testRuntime({ roles: ['deception'], name: 'Deception D' });
    const t = runtime.transport;
    const role = await failure(
      t.call('createApproval', {
        body: {
          kind: 'decoy.egress_policy',
          object_id: decoy(),
          change: { egress: { mode: 'sinkhole' } },
          reason: 'x',
        },
      }),
    );
    expect(role.code).toBe('forbidden');
    const reason = await failure(
      t.call('createApproval', {
        body: {
          kind: 'decoy.exposure',
          object_id: decoy(),
          change: { exposure: 'external_branded' },
          reason: '   ',
        },
      }),
    );
    expect(reason.code).toBe('validation_failed');
    expect(reason.fieldErrors.map((e) => e.field)).toContain('reason');
    const ttl = await failure(
      t.call('createApproval', {
        body: {
          kind: 'decoy.exposure',
          object_id: decoy(),
          change: { exposure: 'external_branded' },
          reason: 'ok',
          ttl_seconds: 8 * 86_400,
        },
      }),
    );
    expect(ttl.fieldErrors.map((e) => e.field)).toContain('ttl_seconds');
    const policy = await failure(
      t.call('createApproval', {
        body: {
          kind: 'decoy.exposure',
          object_id: decoy(),
          change: { exposure: 'internal' },
          reason: 'ok',
        },
      }),
    );
    expect(policy.code).toBe('policy_violation');
    const missing = await failure(
      t.call('createApproval', {
        body: { kind: 'killswitch.release', object_id: 'nope', reason: 'ok' },
      }),
    );
    expect(missing.code).toBe('not_found');

    const page = await t.call('listApprovals', { query: { limit: 100 } });
    const expired = page.body.items.find((a) => a.effective_status === 'expired');
    if (!expired) throw new Error('no expired seed');
    await as(runtime, 'Admin X', ['admin']);
    const late = await failure(t.call('approveApproval', { path: { id: expired.id }, body: {} }));
    expect(late.code).toBe('approval_expired');

    const pending = page.body.items.find((a) => a.effective_status === 'pending');
    if (!pending) throw new Error('no pending seed');
    const cancel = await failure(t.call('cancelApproval', { path: { id: pending.id } }));
    expect(cancel.code).toBe('not_owner');
  });

  it('lets the requester cancel a pending request', async () => {
    const t = testRuntime({ roles: ['admin'], name: 'Admin C' }).transport;
    const a = await t.call('createApproval', {
      body: {
        kind: 'decoy.twin_policy',
        object_id: decoy(),
        change: { twin_policy: {} },
        reason: 'try',
        ttl_seconds: 3600,
      },
    });
    expect(Date.parse(a.body.expires_at) - TEST_NOW).toBe(3_600_000);
    const c = await t.call('cancelApproval', { path: { id: a.body.id } });
    expect(c.body.status).toBe('cancelled');
    const again = await failure(t.call('cancelApproval', { path: { id: a.body.id } }));
    expect(again.code).toBe('approval_not_pending');
  });
});
