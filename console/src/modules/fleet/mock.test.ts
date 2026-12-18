import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api';
import type { DecoyView } from '@/api/schemas';
import { testRuntime, type TestRuntime } from '@/test/utils';

async function failure(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ApiError) return e;
    throw e;
  }
  throw new Error('expected a failure');
}

function deception(): TestRuntime {
  return testRuntime({ roles: ['deception'] });
}

async function decoy(t: TestRuntime, q: string): Promise<DecoyView> {
  const res = await t.transport.call('listDecoys', { query: { q, limit: 1 } });
  const d = res.body.items[0];
  if (!d) throw new Error(`no decoy: ${q}`);
  return d;
}

describe('fleet mock', () => {
  it('is deterministic and its seeded desired state validates', async () => {
    const a = await deception().transport.call('listDecoys', { query: { limit: 500 } });
    const b = await deception().transport.call('listDecoys', { query: { limit: 500 } });
    expect(a.body.items.map((d) => d.meta.etag)).toEqual(b.body.items.map((d) => d.meta.etag));
    const preview = await deception().transport.call('previewDesiredState');
    expect(preview.body.findings).toEqual([]);
  });

  it('creates drafts only, never internet-facing ones', async () => {
    const t = deception();
    const d = await decoy(t, 'lifecycle:draft');
    const body = { ...d.spec, id: 'dcy_0000000000000000000000000a', addresses: [] };
    expect(
      (await failure(t.transport.call('createDecoy', { body: { ...body, lifecycle: 'active' } })))
        .code,
    ).toBe('validation_failed');
    const e = await failure(
      t.transport.call('createDecoy', { body: { ...body, exposure: 'external_branded' } }),
    );
    expect(e.code).toBe('approval_required');
    expect(e.requiredPermission).toBe('decoys.expose');
    const ok = await t.transport.call('createDecoy', { body });
    expect(ok.status).toBe(201);
  });

  it('refuses transitions the state machine forbids and stale tags', async () => {
    const t = deception();
    const draft = await decoy(t, 'lifecycle:draft');
    expect(
      (
        await failure(
          t.transport.call('setDecoyLifecycle', {
            path: { id: draft.id },
            body: { state: 'paused' },
            ifMatch: draft.meta.etag,
          }),
        )
      ).code,
    ).toBe('policy_violation');
    const active = await decoy(t, 'lifecycle:active');
    expect(
      (
        await failure(
          t.transport.call('setDecoyLifecycle', {
            path: { id: active.id },
            body: { state: 'paused' },
            ifMatch: '"stale"',
          }),
        )
      ).status,
    ).toBe(412);
    expect(
      (
        await failure(
          t.transport.call('deleteDecoy', { path: { id: active.id }, ifMatch: active.meta.etag }),
        )
      ).code,
    ).toBe('conflict');
  });

  it('rotates a node credential once, with an overlap for the old one', async () => {
    const t = deception();
    const list = await t.transport.call('listNodeCredentials', {
      query: { q: 'node_kind:sensor', limit: 50 },
    });
    const live = list.body.items.find((c) => !c.revoked_at);
    if (!live) throw new Error('no live credential');
    const rotated = await t.transport.call('rotateNodeCredential', {
      path: { id: live.id },
      body: { overlap_seconds: 600 },
      ifMatch: live.etag,
    });
    expect(rotated.status).toBe(201);
    expect(rotated.body.replaces).toBe(live.id);
    expect(rotated.body.token).toMatch(/^rshn_ncr_/);
    const again = await t.transport.call('listNodeCredentials', { query: { q: `id:${live.id}` } });
    const old = again.body.items[0];
    expect(old?.replaced_by).toBe(rotated.body.id);
    expect(Date.parse(old?.expires_at ?? '')).toBeLessThan(Date.parse(live.expires_at));
    const e = await failure(
      t.transport.call('rotateNodeCredential', {
        path: { id: live.id },
        body: {},
        ifMatch: old?.etag ?? '',
      }),
    );
    expect(e.code).toBe('conflict');
    const bad = await failure(
      t.transport.call('rotateNodeCredential', {
        path: { id: rotated.body.id },
        body: { overlap_seconds: 8 * 86_400 },
        ifMatch:
          (await t.transport.call('listNodeCredentials', { query: { q: `id:${rotated.body.id}` } }))
            .body.items[0]?.etag ?? '',
      }),
    );
    expect(bad.code).toBe('validation_failed');
  });

  it('registers versions in development and only withdraws them', async () => {
    const t = deception();
    const e = await failure(
      t.transport.call('registerProfileVersion', {
        body: { profile: 'x@1', bundle_sha256: 'c'.repeat(64), channel: 'fleet' },
      }),
    );
    expect(e.code).toBe('policy_violation');
    const v = await t.transport.call('getProfileVersion', { path: { id: 'openssh@8.9p1+lab1' } });
    const promote = await failure(
      t.transport.call('replaceProfileVersion', {
        path: { id: v.body.id },
        body: { ...v.body.spec, channel: 'canary' },
        ifMatch: v.body.meta.etag,
      }),
    );
    expect(promote.code).toBe('policy_violation');
  });

  it('leaves the node-only pulls unregistered (a person is refused before any handler)', () => {
    const t = deception();
    expect(t.transport.handled.has('pullDesiredState')).toBe(false);
    expect(t.transport.handled.has('pullKillSwitches')).toBe(false);
    expect(t.transport.handled.has('rotateNodeCredential')).toBe(true);
  });
});
