/**
 * The mock refuses and reports what the server does: what engaged switches hold, the exposure
 * check on deployment, a publication that fails after a write, and a release that releases.
 */

import { describe, expect, it } from 'vitest';
import { isApiError } from '@/api';
import type { KillSwitch } from '@/api/schemas';
import { testRuntime, type TestRuntime } from '@/test/utils';

const failure = async (call: Promise<unknown>) => {
  try {
    await call;
  } catch (error) {
    if (isApiError(error)) return { code: error.code, detail: error.detail ?? '' };
    throw error;
  }
  return { code: 'none', detail: '' };
};

const engage = async (runtime: TestRuntime, scope: KillSwitch['scope'], target?: string) =>
  (
    await runtime.transport.call('engageKillSwitch', {
      body: { scope, reason: 'r', ...(target ? { target } : {}) },
    })
  ).body;

const list = async (runtime: TestRuntime) => ({
  sensors: (await runtime.transport.call('listSensors', { query: {} })).body.items,
  decoys: (await runtime.transport.call('listDecoys', { query: { limit: 100 } })).body.items,
});

describe('what an engaged switch holds', () => {
  it('keeps the sensor it covers as it is, and refuses to delete it', async () => {
    const runtime = testRuntime({ roles: ['admin', 'deception'] });
    const sensor = (await list(runtime)).sensors.find((s) => s.spec.state === 'active');
    if (!sensor) throw new Error('no sensor');
    await engage(runtime, 'sensor', sensor.id);
    const now = await runtime.transport.call('getSensor', { path: { id: sensor.id } });
    const ifMatch = now.body.meta.etag;
    const moved = await failure(
      runtime.transport.call('replaceSensor', {
        path: { id: sensor.id },
        body: { ...now.body.spec, group: 'elsewhere' },
        ifMatch,
      }),
    );
    expect(moved).toMatchObject({ code: 'conflict' });
    expect(moved.detail).toMatch(/holds this sensor/);
    // Bringing it back up is refused too.
    const raised = await failure(
      runtime.transport.call('replaceSensor', {
        path: { id: sensor.id },
        body: { ...now.body.spec, state: 'active' },
        ifMatch,
      }),
    );
    expect(raised).toMatchObject({ code: 'conflict' });
    const deleted = await failure(
      runtime.transport.call('deleteSensor', { path: { id: sensor.id }, ifMatch }),
    );
    expect(deleted).toMatchObject({ code: 'conflict' });
  });

  it('refuses another sensor that would take the held tunnel key', async () => {
    const runtime = testRuntime({ roles: ['admin', 'deception'] });
    const sensor = (await list(runtime)).sensors[0];
    if (!sensor) throw new Error('no sensor');
    await engage(runtime, 'sensor', sensor.id);
    const copy = await failure(
      runtime.transport.call('createSensor', {
        body: {
          ...sensor.spec,
          id: `sns_${'0'.repeat(26)}`,
          name: 'copy',
          addresses: ['192.0.2.250'],
        },
      }),
    );
    expect(copy.detail).toMatch(/holds this tunnel key/);
  });

  it('keeps a covered decoy where it is', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const decoy = (await list(runtime)).decoys.find((d) => d.spec.lifecycle === 'active');
    if (!decoy) throw new Error('no decoy');
    await engage(runtime, 'decoy', decoy.id);
    const now = await runtime.transport.call('getDecoy', { path: { id: decoy.id } });
    const moved = await failure(
      runtime.transport.call('replaceDecoy', {
        path: { id: decoy.id },
        body: { ...now.body.spec, sensor_group: 'elsewhere' },
        ifMatch: now.body.meta.etag,
      }),
    );
    expect(moved.detail).toMatch(/holds this decoy/);
  });
});

describe('deploying', () => {
  it('asks two persons for a decoy on a public address, whatever its class says', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const draft = (await list(runtime)).decoys.find((d) => d.spec.lifecycle === 'draft');
    if (!draft) throw new Error('no draft');
    const created = await runtime.transport.call('createDecoy', {
      body: { ...draft.spec, id: `dcy_${'0'.repeat(26)}`, addresses: ['8.8.8.8'] },
    });
    const deployed = await failure(
      runtime.transport.call('setDecoyLifecycle', {
        path: { id: created.body.id },
        body: { state: 'active' },
        ifMatch: created.body.meta.etag,
      }),
    );
    expect(deployed).toMatchObject({ code: 'approval_required' });
    expect(deployed.detail).toMatch(/8\.8\.8\.8, which is not an internal address/);
  });
});

describe('a publication that fails', () => {
  const down = () => testRuntime({ roles: ['admin', 'deception'], faults: ['publication'] });

  it('records a switch and says the nodes do not have it', async () => {
    const k = await engage(down(), 'global');
    expect(k).toMatchObject({
      state: 'engaged',
      kill_list_generation: null,
      publication_error: 'the signer could not be reached',
    });
  });

  it('is said on the writes that carry it', async () => {
    const runtime = down();
    const { sensors, decoys } = await list(runtime);
    const sensor = sensors[0];
    const active = decoys.find((d) => d.spec.lifecycle === 'active');
    if (!sensor || !active) throw new Error('nothing to write');
    const paused = await runtime.transport.call('setDecoyLifecycle', {
      path: { id: active.id },
      body: { state: 'paused' },
      ifMatch: active.meta.etag,
    });
    expect(paused.body.publication_error).toMatch(/signer/);
    expect(paused.body.publication).toBeUndefined();
    const saved = await runtime.transport.call('replaceSensor', {
      path: { id: sensor.id },
      body: sensor.spec,
      ifMatch: sensor.meta.etag,
    });
    expect(saved.body.publication_error).toMatch(/^kill list: /);
  });
});

describe('executing a release', () => {
  it('releases the switch and puts back what it stopped', async () => {
    const runtime = testRuntime({ roles: ['deception'], name: 'deception.lead' });
    const [request] = (
      await runtime.transport.call('listApprovals', {
        query: { q: 'kind:killswitch.release status:approved' },
      })
    ).body.items;
    if (!request) throw new Error('no approved release');
    const id = request.object_id;
    const before = (await runtime.transport.call('getKillSwitch', { path: { id } })).body;
    const prior = before.previous?.[0];
    await runtime.transport.call('executeApproval', { path: { id: request.id } });
    const after = (await runtime.transport.call('getKillSwitch', { path: { id } })).body;
    expect(after).toMatchObject({ state: 'released', release_approval: request.id });
    const decoy = (prior?.object ?? '').replace('decoy:', '');
    const restored = await runtime.transport.call('getDecoy', { path: { id: decoy } });
    expect(restored.body.spec.lifecycle).toBe(prior?.state);
  });
});
