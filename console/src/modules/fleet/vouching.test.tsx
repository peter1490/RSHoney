/**
 * What the console can still vouch for: a reading that grew old, an answer that never came, a
 * list it could not read or that holds switches long over, and a change whose outcome is unknown.
 */

import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, type ApiErrorCode } from '@/api/errors';
import type { KillSwitch } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, TEST_NOW, type TestRuntime } from '@/test/utils';

afterEach(() => {
  vi.useRealTimers();
});

const viewer = () => testRuntime({ roles: ['viewer'] });

type Untyped = (...args: unknown[]) => Promise<{ body: unknown }>;
type Answer = (id: string, result: { body: unknown }) => { body: unknown };

/** Passes every answer through `change`; `change` may throw, or return a call that never ends. */
function answering(runtime: TestRuntime, change: Answer, hangs: () => boolean = () => false) {
  const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
  const altered: Untyped = async (...args) => {
    if (hangs()) return new Promise(() => undefined);
    return change(args[0] as string, await call(...args));
  };
  return vi
    .spyOn(runtime.transport, 'call')
    .mockImplementation(altered as unknown as typeof runtime.transport.call);
}

/** Changes every switch of a read, one or a list. */
const eachSwitch =
  (change: (k: KillSwitch) => KillSwitch): Answer =>
  (id, result) => {
    if (id === 'getKillSwitch') return { ...result, body: change(result.body as KillSwitch) };
    if (id !== 'listKillSwitches') return result;
    const body = result.body as { items: KillSwitch[] };
    return { ...result, body: { ...body, items: body.items.map(change) } };
  };

const applied = (k: KillSwitch): KillSwitch => ({
  ...k,
  nodes: (k.nodes ?? []).map((n) => ({ ...n, status: 'applied', list_status: 'applied' })),
});

async function seeded(runtime: TestRuntime): Promise<KillSwitch> {
  const list = await runtime.transport.call('listKillSwitches', { query: { q: 'state:engaged' } });
  const k = list.body.items[0];
  if (!k) throw new Error('no engaged switch');
  return k;
}

async function engageSessions(runtime: TestRuntime, n: number) {
  for (let i = 0; i < n; i++)
    await runtime.transport.call('engageKillSwitch', {
      body: { scope: 'session', target: `ses_0${String(i).repeat(25)}`, reason: `Session ${i}` },
    });
}

const inForce = () => screen.findByRole('region', { name: 'Engaged switches' });

describe('a reading that grew old', () => {
  it.each([
    ['the switch', 'getKillSwitch', 'Node standing'],
    ['the list', 'listKillSwitches', /Node standing of One decoy/],
  ] as const)('stops being green when nothing newer arrives (%s)', async (_, __, name) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const runtime = viewer();
    const k = await seeded(runtime);
    let hang = false;
    answering(runtime, eachSwitch(applied), () => hang);
    renderApp({
      path: name === 'Node standing' ? paths.killSwitch(k.id) : paths.killSwitches,
      runtime,
    });
    const verdict = () => screen.findByRole('status', { name });
    expect(await verdict()).toHaveAttribute('data-tone', 'success');
    // Every later request is left without an answer.
    hang = true;
    await act(() => vi.advanceTimersByTimeAsync(120_000));
    const now = await verdict();
    expect(now).not.toHaveAttribute('data-tone', 'success');
    expect(now).toHaveTextContent('What the nodes apply now is not known');
    expect(now).toHaveTextContent('it may be out of date');
    expect(screen.getByRole('alert', { name: 'Not up to date' })).toHaveTextContent(
      'No newer reading has arrived',
    );
  });
});

describe('session switches', () => {
  it('do not push the others out of what is read', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    await engageSessions(runtime, 3);
    // A server that answers three rows at most: the newest three are the session switches.
    answering(runtime, (id, result) => {
      if (id !== 'listKillSwitches') return result;
      const body = result.body as { items: KillSwitch[] };
      return {
        ...result,
        body: { ...body, items: body.items.slice(0, 3), total: body.items.length },
      };
    });
    renderApp({ path: paths.killSwitches, runtime });
    const card = await inForce();
    const engaged = await within(card).findByRole('list', { name: 'Engaged switches' });
    expect(within(engaged).getByRole('link', { name: /One decoy/ })).toBeInTheDocument();
    expect(within(engaged).queryByRole('link', { name: /session/i })).not.toBeInTheDocument();
    const sessions = await within(card).findByRole('list', { name: 'Session switches' });
    expect(within(sessions).getAllByRole('status')).toHaveLength(3);
  });

  it('are over after a day, whatever the nodes once reported', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    await engageSessions(runtime, 1);
    const session = (
      await runtime.transport.call('listKillSwitches', { query: { q: 'scope:session' } })
    ).body.items[0];
    if (!session) throw new Error('no session switch');
    answering(
      runtime,
      eachSwitch((k) =>
        k.scope === 'session'
          ? applied({ ...k, engaged_at: new Date(TEST_NOW - 30 * 86_400_000).toISOString() })
          : k,
      ),
    );
    const { router } = renderApp({ path: paths.killSwitches, runtime });
    const card = await inForce();
    await within(card).findByRole('list', { name: 'Engaged switches' });
    expect(within(card).queryByRole('list', { name: 'Session switches' })).not.toBeInTheDocument();
    await act(() => router.navigate(paths.killSwitch(session.id)));
    const verdict = await screen.findByRole('status', { name: 'Node standing' });
    expect(verdict).toHaveTextContent('Over: it left the kill list after 24 hours');
    expect(verdict).not.toHaveTextContent('Applied by all');
    expect(screen.getByText('Over', { exact: true })).toBeInTheDocument();
  });
});

describe('the history of switches', () => {
  it('is read again, and says nothing of the nodes that the card above could contradict', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: paths.killSwitches, runtime });
    const table = await screen.findByRole('grid', { name: 'Kill switches' });
    await waitFor(() => expect(within(table).getAllByRole('row').length).toBeGreaterThan(1));
    expect(within(table).queryByRole('columnheader', { name: 'On the nodes' })).toBeNull();
    // Engaged by someone else.
    await runtime.transport.call('engageKillSwitch', {
      body: { scope: 'twin_farm', reason: 'Engaged from another console' },
    });
    expect(within(table).queryByText('Engaged from another console')).not.toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(35_000));
    expect(await within(table).findByText('Engaged from another console')).toBeInTheDocument();
  });
});

describe('a switch no node has', () => {
  it('covers the decoy without being said to stop it', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const k = await seeded(runtime);
    expect(k.scope).toBe('decoy');
    answering(
      runtime,
      eachSwitch((s) => ({
        ...s,
        publication_error: 'signer unavailable',
        kill_list_generation: null,
      })),
    );
    renderApp({ path: paths.decoy(k.target ?? ''), runtime });
    const banner = await screen.findByRole('region', { name: 'Kill switches covering this' });
    expect(banner).toHaveTextContent('Covered by an engaged switch');
    expect(banner).toHaveTextContent('The nodes do not have this switch');
    expect(document.body).not.toHaveTextContent('Stopped by a kill switch');
  });

  it.each(['decoy', 'sensor'] as const)(
    'is not assumed absent when the list cannot be read (%s page)',
    async (kind) => {
      const runtime = testRuntime({ roles: ['deception'] });
      const id =
        kind === 'decoy'
          ? (await runtime.transport.call('listDecoys', { query: {} })).body.items[0]?.id
          : (await runtime.transport.call('listSensors', { query: {} })).body.items[0]?.id;
      answering(runtime, (op, result) => {
        if (op !== 'listKillSwitches') return result;
        throw new ApiError({ status: 500, code: 'internal', title: 'The store is down' });
      });
      renderApp({
        path: kind === 'decoy' ? paths.decoy(id ?? '') : paths.sensor(id ?? ''),
        runtime,
      });
      expect(
        await screen.findByRole('region', { name: 'Kill switches covering this' }),
      ).toHaveTextContent(
        'Whether an engaged switch covers this is not known: the engaged switches could not be read (The store is down)',
      );
    },
  );
});

describe('engaging', () => {
  async function engage(runtime: TestRuntime) {
    const user = userEvent.setup();
    renderApp({ path: paths.engageKillSwitch('global'), runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Stop');
    return { user, dialog };
  }

  it.each<[number, ApiErrorCode, string]>([
    [201, 'contract_violation', 'engageKillSwitch did not answer JSON.'],
    [409, 'conflict', 'the object kept changing; retry'],
    [500, 'internal', 'the store is down'],
    [503, 'unavailable', 'recorded, but not published'],
    [0, 'timeout', 'The API did not answer in time'],
  ])('does not call it refused after a %i %s', async (status, code, detail) => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const { user, dialog } = await engage(runtime);
    vi.spyOn(runtime.transport, 'call').mockRejectedValue(
      new ApiError({ status, code, title: 'Failed', detail }),
    );
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    const unknown = await within(dialog).findByRole('alert', { name: 'Outcome unknown' });
    expect(unknown).toHaveTextContent('may or may not have been engaged');
    expect(unknown).toHaveTextContent(detail);
    expect(within(dialog).queryByRole('alert', { name: 'Kill switch refused' })).toBeNull();
  });

  it.each<[number, ApiErrorCode]>([
    [403, 'forbidden'],
    [422, 'validation_failed'],
  ])('calls it refused after a %i %s', async (status, code) => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const { user, dialog } = await engage(runtime);
    vi.spyOn(runtime.transport, 'call').mockRejectedValue(
      new ApiError({ status, code, title: 'Nothing was done' }),
    );
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    expect(
      await within(dialog).findByRole('alert', { name: 'Kill switch refused' }),
    ).toBeInTheDocument();
    expect(within(dialog).queryByRole('alert', { name: 'Outcome unknown' })).toBeNull();
  });

  it('says that the standing shown is old when it cannot be read again', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    answering(runtime, (id, result) => {
      if (id !== 'getKillSwitch') return result;
      throw new ApiError({ status: 500, code: 'internal', title: 'The store is down' });
    });
    const { user, dialog } = await engage(runtime);
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    const done = await screen.findByRole('dialog', { name: 'Kill switch engaged' });
    expect(await within(done).findByRole('alert', { name: 'Not up to date' })).toHaveTextContent(
      'The store is down',
    );
    expect(within(done).getByRole('status', { name: 'Node standing' })).toHaveTextContent(
      'it may be out of date',
    );
  });

  it('no longer says engaged once the switch is released', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    answering(runtime, (id, result) =>
      id === 'getKillSwitch'
        ? { ...result, body: { ...(result.body as KillSwitch), state: 'released' } }
        : result,
    );
    const { user, dialog } = await engage(runtime);
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    await waitFor(() =>
      expect(screen.getByRole('dialog', { name: 'Kill switch released' })).toBeInTheDocument(),
    );
  });
});
