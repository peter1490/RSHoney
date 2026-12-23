/**
 * What a farm node says it runs, what a removed node is still awaited for, and what the fleet
 * says when a change is stored and not published.
 */

import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { isApiError } from '@/api';
import { ApiError } from '@/api/errors';
import type { MockFault } from '@/api/mock';
import type { KillSwitch, NodeHealth, NodeReport } from '@/api/schemas';
import { paths } from '@/app/paths';
import { NOW_TICK_MS } from '@/app/time';
import { nodeRow, standing } from '@/domain/killStanding';
import { renderApp, testRuntime, TEST_NOW, type TestRuntime } from '@/test/utils';
import { documentFailureWords, reportSummary, reportTroubles } from './nodeReport';

type Untyped = (...args: unknown[]) => Promise<{ body: unknown }>;

const deception = (options: { faults?: MockFault[] } = {}) =>
  testRuntime({ roles: ['deception', 'admin'], ...options });

/** Removes a farm node as the API would (the seeded credential was used). */
async function remove(runtime: TestRuntime, id: string) {
  const current = await runtime.transport.call('getFarmNode', { path: { id } });
  await runtime.transport.call('deleteFarmNode', {
    path: { id },
    ifMatch: current.body.meta.etag,
  });
}

async function healthOf(runtime: TestRuntime): Promise<NodeHealth[]> {
  return (await runtime.transport.call('getFleetHealth')).body.nodes;
}

describe('A node report in plain words', () => {
  const report: NodeReport = {
    desired_state_problems: ['not_stored', 'wrong_node'],
    problems: [{ kind: 'release', name: 'p@1', code: 'bad_signature' }],
    failed: [{ decoy: 'dcy_x', code: 'build_failed' }],
  };

  it('names each kind of trouble, and never says a node is fine', () => {
    expect(reportTroubles(report)).toEqual([
      'Desired state not kept',
      '1 content problem',
      '1 decoy not built',
    ]);
    const row: NodeHealth = {
      kind: 'farm_node',
      id: 'n',
      name: 'n',
      state: 'active',
      status: 'ok',
      reasons: [],
      content: { node: 'n', reported_at: '2026-12-14T12:00:00Z', report: { releases: [] } },
      content_age_seconds: 3600,
    };
    const at = Date.parse('2026-12-14T13:00:00Z');
    expect(reportSummary(row, at)).toBe('No content problem reported (60 min old)');
    // An hour later with the same health read, the report is an hour older.
    expect(reportSummary(row, at + 3_600_000)).toBe('No content problem reported (2 h old)');
    expect(reportSummary({ ...row, content: null }, at)).toBe('No content report');
  });

  it('shows a code it does not know as it is', () => {
    expect(documentFailureWords('a_new_code')).toBe('a_new_code');
  });
});

describe('Node reports on the fleet pages', () => {
  it('summarises each farm node report on the health page', async () => {
    renderApp({ path: paths.fleetHealth, roles: ['analyst'] });
    const grid = await screen.findByRole('grid', { name: 'Node health' });
    await waitFor(() => expect(within(grid).getByText('farm-2')).toBeInTheDocument());
    expect(within(grid).getByText(/1 content problem/)).toBeInTheDocument();
    expect(within(grid).getByText(/1 decoy not built/)).toBeInTheDocument();
  });

  it('shows releases, problems, unbuilt decoys and unrecorded changes on the node page', async () => {
    renderApp({ path: paths.farmNode('farm-2'), roles: ['analyst'] });
    const card = await screen.findByRole('region', { name: 'What the node says it runs' });
    expect(card).toHaveTextContent('the signature does not verify (bad_signature)');
    expect(card).toHaveTextContent(
      'a persona or release it needs is not on the node (content_unavailable)',
    );
    expect(card).toHaveTextContent('Changes with no record of their own');
    expect(card).toHaveTextContent('2 since then');
    expect(card).toHaveTextContent('From the control plane');
    expect(within(card).getByRole('columnheader', { name: 'Channel now' })).toBeInTheDocument();
  });

  it('goes on counting the age of a report while the page stays open', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const runtime = testRuntime({ roles: ['analyst'] });
      // The health report is read once: nothing asks for it again here.
      let now = TEST_NOW;
      renderApp({ path: paths.farmNode('farm-3'), runtime, clock: () => now });
      const card = await screen.findByRole('region', { name: 'What the node says it runs' });
      const before = /(\d+ (s|min|h|d) old)/.exec(card.textContent ?? '')?.[1];
      expect(before).toBeDefined();
      now += 5 * 3_600_000;
      await act(() => vi.advanceTimersByTimeAsync(NOW_TICK_MS));
      expect(card).toHaveTextContent('5 h old');
    } finally {
      vi.useRealTimers();
    }
  });

  it('says a node with its own files takes no content from the control plane', async () => {
    renderApp({ path: paths.farmNode('farm-3'), roles: ['analyst'] });
    const card = await screen.findByRole('region', { name: 'What the node says it runs' });
    expect(card).toHaveTextContent('None: it takes no personas or releases from the control plane');
    expect(card).toHaveTextContent('It reports no release in use.');
  });
});

describe('A farm node in trouble', () => {
  const troubled = () => testRuntime({ roles: ['analyst'], faults: ['node_trouble'] });

  it('gets the reasons of the server in its health report', async () => {
    const nodes = await healthOf(troubled());
    const reasons = (name: string) => nodes.find((n) => n.id === name)?.reasons.join('\n') ?? '';
    expect(reasons('farm-2')).toContain('refuses the kill list: check');
    expect(reasons('farm-2')).toContain('its catalogue could not be built');
    expect(reasons('farm-3')).toContain('refuses the desired state (bad_signature): no key');
    expect(reasons('farm-3')).toContain('takes development releases: fidelity tests');
  });

  it('is not called fine beside a refused kill list: the summary is of content only', async () => {
    const runtime = troubled();
    const [farm] = (await healthOf(runtime)).filter((n) => n.id === 'farm-1');
    if (!farm) throw new Error('no farm-1');
    expect(reportSummary(farm, TEST_NOW)).toMatch(/^No content problem reported/);
  });

  it('says on its page that a switch may not be in force', async () => {
    renderApp({ path: paths.farmNode('farm-2'), runtime: troubled() });
    const banner = await screen.findByRole('alert', { name: 'Kill list' });
    await waitFor(() => expect(banner).toHaveTextContent('It refuses the kill list it is given'));
    expect(banner).toHaveTextContent('A kill switch may not be in force on this node.');
    expect(banner).toHaveTextContent('check desired_state.trusted_keys');
  });

  it.each([
    ['missing', 'It holds no kill list'],
    ['stale', 'Its kill list is older than it allows.'],
    ['unsaved', 'It could not store its kill list'],
  ])('says so of a kill list the node calls %s', async (word, words) => {
    const runtime = deception();
    const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
    const altered: Untyped = async (...args) => {
      const res = await call(...args);
      // The node's health says nothing recent of it: what a switch last heard does.
      if (args[0] === 'getFleetHealth') {
        const health = res.body as { nodes: NodeHealth[] };
        const nodes = health.nodes.map((n) => ({ ...n, kill_list_status: null }));
        return { ...res, body: { ...health, nodes } };
      }
      if (args[0] !== 'listKillSwitches') return res;
      const body = res.body as { items: KillSwitch[] };
      const items = body.items.map((k) => ({
        ...k,
        nodes: (k.nodes ?? []).map((n) =>
          n.node === 'farm_node:farm-1' ? { ...n, list_status: word } : n,
        ),
      }));
      return { ...res, body: { ...body, items } };
    };
    vi.spyOn(runtime.transport, 'call').mockImplementation(
      altered as unknown as typeof runtime.transport.call,
    );
    renderApp({ path: paths.farmNode('farm-1'), runtime });
    expect(await screen.findByRole('alert', { name: 'Kill list' })).toHaveTextContent(words);
  });

  it('says on its page that it refuses its desired state, and which decoys it serves', async () => {
    renderApp({ path: paths.farmNode('farm-3'), runtime: troubled() });
    const banner = await screen.findByRole('alert', { name: 'Desired state refused or not kept' });
    expect(banner).toHaveTextContent('Refuses its desired state: no key it trusts verifies it');
    expect(banner).toHaveTextContent('(bad_signature)');
    const card = screen.getByRole('region', { name: 'What the node says it runs' });
    expect(card).toHaveTextContent('Decoys it servesOnly those labelled for it');
  });

  it('has no such lines on a node that serves and takes everything', async () => {
    renderApp({ path: paths.farmNode('farm-1'), runtime: troubled() });
    const card = await screen.findByRole('region', { name: 'What the node says it runs' });
    expect(card).not.toHaveTextContent('Decoys it serves');
    expect(screen.queryByRole('alert', { name: 'Desired state refused or not kept' })).toBeNull();
  });

  it('is named where the publication kept its old content catalogue', async () => {
    renderApp({ path: paths.desiredState, runtime: troubled() });
    const banner = await screen.findByRole('alert', { name: 'Content catalogues not built' });
    expect(banner).toHaveTextContent('could not be built');
    expect(banner).toHaveTextContent('keeps the content held before');
    const list = within(banner).getByRole('list', { name: 'Farm nodes with an old catalogue' });
    expect(within(list).getByRole('link', { name: 'farm-2' })).toBeInTheDocument();
  });

  it('has no such banner while its kill list is applied', async () => {
    renderApp({ path: paths.farmNode('farm-1'), runtime: deception() });
    await screen.findByRole('region', { name: 'What the node says it runs' });
    expect(screen.queryByRole('alert', { name: 'Kill list' })).toBeNull();
  });
});

describe('A node that was removed and may still run', () => {
  it('is listed as leaving, with what is awaited, on the health page', async () => {
    const runtime = deception();
    await remove(runtime, 'farm-1');
    renderApp({ path: paths.fleetHealth, runtime });
    const section = await screen.findByRole('region', { name: 'Leaving node farm-1' });
    const awaited = within(section).getByRole('list', { name: 'What is awaited from farm-1' });
    expect(awaited).toHaveTextContent(/leaving since .*: deleted/);
    expect(awaited).toHaveTextContent(/has not reported generation/);
    expect(awaited).toHaveTextContent(/kill list as applied/);
    expect(awaited).toHaveTextContent(/its credential is valid until/);
    expect(section).toHaveTextContent('Revoking its credential does not stop the machine');
    const grid = screen.getByRole('grid', { name: 'Node health' });
    expect(within(grid).getByText('Leaving')).toBeInTheDocument();
  });

  it('is counted among the nodes leaving', async () => {
    const runtime = deception();
    await remove(runtime, 'farm-1');
    renderApp({ path: paths.fleetHealth, runtime });
    await screen.findByRole('region', { name: 'Leaving node farm-1' });
    expect(screen.getByText('Nodes leaving').parentElement).toHaveTextContent('Nodes leaving1');
  });

  it('does not call the count of leaving nodes complete on a truncated report', async () => {
    const runtime = deception();
    await remove(runtime, 'farm-1');
    const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
    const altered: Untyped = async (...args) => {
      const res = await call(...args);
      return args[0] === 'getFleetHealth'
        ? { ...res, body: { ...(res.body as object), truncated: true } }
        : res;
    };
    vi.spyOn(runtime.transport, 'call').mockImplementation(
      altered as unknown as typeof runtime.transport.call,
    );
    renderApp({ path: paths.fleetHealth, runtime });
    expect(await screen.findByText(/The report lists the worst 1,000/)).toHaveTextContent(
      'except “Nodes leaving”: it counts those listed, and there may be more.',
    );
  });

  it('is not said to have stopped when it is deleted', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.farmNode('farm-1'), runtime: deception() });
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete farm-1' });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('farm-1 deleted')).toBeInTheDocument();
    expect(notifications).toHaveTextContent('Its machine may still run.');
    // The row also goes when the node is silent for a day and can no longer be told anything.
    expect(notifications).toHaveTextContent('once its credential is revoked or expired');
    expect(notifications).toHaveTextContent('A row that went is not a machine that stopped.');
    expect(notifications).not.toHaveTextContent(/has stopped|is stopped/);
  });

  it.each([
    [true, 'Revoke it, as the server says', 'for a dead or captured machine'],
    [false, 'Revoke it for a dead or captured machine', 'as the server says'],
  ])(
    'gives one advice on its credential, the server’s when the removal was not recorded (%s)',
    async (unrecorded, advice, other) => {
      const runtime = deception();
      await remove(runtime, 'farm-1');
      const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
      const altered: Untyped = async (...args) => {
        const res = await call(...args);
        if (args[0] !== 'getFleetHealth' || !unrecorded) return res;
        const body = res.body as { nodes: NodeHealth[] };
        // Said by the member, whatever the sentences are.
        const nodes = body.nodes.map((n) => (n.leaving ? { ...n, removal_unrecorded: true } : n));
        return { ...res, body: { ...body, nodes } };
      };
      vi.spyOn(runtime.transport, 'call').mockImplementation(
        altered as unknown as typeof runtime.transport.call,
      );
      renderApp({ path: paths.fleetHealth, runtime });
      const section = await screen.findByRole('region', { name: 'Leaving node farm-1' });
      expect(section).toHaveTextContent(advice);
      expect(section).not.toHaveTextContent(other);
    },
  );

  it('keeps its page: what is awaited, its last report and its credentials', async () => {
    const runtime = deception();
    await remove(runtime, 'farm-1');
    renderApp({ path: paths.farmNode('farm-1'), runtime });
    expect(await screen.findByRole('region', { name: 'Leaving' })).toHaveTextContent(
      'may still run',
    );
    expect(
      screen.getByRole('region', { name: 'What the leaving machine last said it ran' }),
    ).toBeInTheDocument();
    const card = screen.getByRole('region', { name: 'Credentials' });
    expect(await within(card).findAllByRole('button', { name: /^Revoke / })).not.toHaveLength(0);
    expect(screen.queryByRole('button', { name: 'Issue a credential' })).toBeNull();
  });

  it('shows the server words when its credential is rotated (409)', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    await remove(runtime, 'farm-1');
    renderApp({ path: paths.farmNode('farm-1'), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const rotate = (await within(card).findAllByRole('button', { name: /^Rotate ncr_/ })).find(
      (b) => !(b as HTMLButtonElement).disabled,
    );
    if (!rotate) throw new Error('no credential to rotate');
    await user.click(rotate);
    const dialog = await screen.findByRole('dialog', { name: /^Rotate ncr_/ });
    await user.click(within(dialog).getByRole('button', { name: 'Rotate' }));
    expect(
      await within(dialog).findByRole('alert', { name: 'Rotation refused' }),
    ).toHaveTextContent('the node was removed and is being told to stop; revoke the credential');
    expect(within(dialog).getByRole('button', { name: 'Rotate' })).toBeEnabled();
  });

  it('says that revoking does not stop the machine before revoking', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    await remove(runtime, 'farm-1');
    renderApp({ path: paths.farmNode('farm-1'), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const [revoke] = await within(card).findAllByRole('button', { name: /^Revoke ncr_/ });
    if (!revoke) throw new Error('no credential');
    await user.click(revoke);
    expect(await screen.findByRole('dialog', { name: /^Revoke ncr_/ })).toHaveTextContent(
      'Revoking does not stop a machine that still runs',
    );
  });

  it('stops being leaving when a retired node is brought back', async () => {
    const runtime = deception();
    const current = await runtime.transport.call('getFarmNode', { path: { id: 'farm-1' } });
    const retired = await runtime.transport.call('replaceFarmNode', {
      path: { id: 'farm-1' },
      body: { ...current.body.spec, state: 'retired' },
      ifMatch: current.body.meta.etag,
    });
    expect((await healthOf(runtime)).filter((n) => n.leaving).map((n) => n.name)).toEqual([
      'farm-1',
    ]);
    await runtime.transport.call('replaceFarmNode', {
      path: { id: 'farm-1' },
      body: { ...current.body.spec, state: 'active' },
      ifMatch: retired.body.meta.etag,
    });
    expect((await healthOf(runtime)).filter((n) => n.leaving)).toEqual([]);
  });

  it('is not called unknown to the farm while the health report cannot be read', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    await remove(runtime, 'farm-1');
    const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
    let down = true;
    const altered: Untyped = async (...args) => {
      if (down && args[0] === 'getFleetHealth')
        throw new ApiError({ status: 503, code: 'unavailable', title: 'Unavailable' });
      return call(...args);
    };
    vi.spyOn(runtime.transport, 'call').mockImplementation(
      altered as unknown as typeof runtime.transport.call,
    );
    renderApp({ path: paths.farmNode('farm-1'), runtime });
    const banner = await screen.findByRole('alert', { name: 'Not known whether it still runs' });
    expect(banner).toHaveTextContent('whether a machine removed under it still runs is not known');
    down = false;
    const retries = screen.getAllByRole('button', { name: /retry/i });
    for (const button of retries) await user.click(button);
    expect(
      await screen.findByRole('region', { name: /Leaving/ }, { timeout: 3000 }),
    ).toBeInTheDocument();
  });

  it('is marked in the node list of a kill switch', async () => {
    const runtime = testRuntime({ roles: ['admin', 'deception'] });
    await remove(runtime, 'farm-1');
    const engaged = await runtime.transport.call('engageKillSwitch', {
      body: { scope: 'twin_farm', reason: 'r' },
    });
    const node = (engaged.body.nodes ?? []).find((n) => n.node === 'farm_node:farm-1');
    expect(node?.leaving).toBe(true);
    renderApp({ path: paths.killSwitch(engaged.body.id), runtime });
    const table = await screen.findByRole('table', { name: /Nodes, worst first/ });
    const row = (await within(table).findByText('Leaving')).closest('tr');
    expect(row).toHaveTextContent('farm-1');
  });
});

describe('Kill standing', () => {
  const node = (over: Partial<Parameters<typeof nodeRow>[0]> = {}) => ({
    node: 'farm_node:n',
    status: 'applied' as const,
    list_status: 'applied' as string | null,
    ...over,
  });

  it('does not confirm a node that could not store its list', () => {
    const row = nodeRow(node({ list_status: 'unsaved' }));
    expect(row.confirmed).toBe(false);
    expect(row.label).toBe('Applied, list unsaved');
    expect(row.meaning).toMatch(/could not store it/);
  });

  it('says when a node that is not confirmed was removed', () => {
    const k = {
      id: 'ksw',
      scope: 'global' as const,
      state: 'engaged' as const,
      reason: 'r',
      engaged_at: '2026-12-14T12:00:00Z',
      engaged_by: 'x',
      kill_list_generation: 5,
      nodes: [node({ status: 'silent', leaving: true })],
    } as unknown as Parameters<typeof standing>[0];
    expect(standing(k, Date.parse('2026-12-14T12:01:00Z')).detail).toMatch(
      /deleted or retired node whose machine may still run/,
    );
  });
});

describe('A change that is stored and not published', () => {
  async function sensor(runtime: TestRuntime) {
    const res = await runtime.transport.call('listSensors', {
      query: { limit: 1, sort: 'name' },
    });
    const s = res.body.items[0];
    if (!s) throw new Error('no sensor');
    return s;
  }

  it('keeps the server words when 16 publications wait, and the change can be tried again', async () => {
    const runtime = deception({ faults: ['publication_queue'] });
    const s = await sensor(runtime);
    const saved = await runtime.transport.call('replaceSensor', {
      path: { id: s.id },
      body: s.spec,
      ifMatch: s.meta.etag,
    });
    expect(saved.body.publication_error).toContain('too many publications are waiting');
    const user = userEvent.setup();
    renderApp({ path: paths.desiredState, runtime });
    await user.click(await screen.findByRole('button', { name: 'Publish' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /^Publish/ }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'too many publications are waiting; this change is published later',
    );
    expect(within(dialog).getByRole('button', { name: /^Publish/ })).toBeEnabled();
  });

  it('says a persona change did not reach the nodes', async () => {
    const user = userEvent.setup();
    const runtime = deception({ faults: ['publication'] });
    const decoys = await runtime.transport.call('listDecoys', { query: { limit: 100 } });
    const used = decoys.body.items.find((d) => d.spec.lifecycle === 'active');
    if (!used) throw new Error('no deployed decoy');
    renderApp({ path: paths.persona(used.spec.persona), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /^Edit / });
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    const result = await screen.findByRole('alert', { name: 'Not published' });
    expect(result).toHaveTextContent('Persona saved, but not published.');
    expect(result).toHaveTextContent('the signer could not be reached');
  });

  it('says a sensor is deleted and that the nodes do not know it yet', async () => {
    const user = userEvent.setup();
    const runtime = deception({ faults: ['publication'] });
    const s = await sensor(runtime);
    renderApp({ path: paths.sensor(s.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog', { name: `Delete ${s.spec.name}` });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    expect(
      await screen.findByText(/the sensor is deleted, but nodes do not know it yet/),
    ).toBeInTheDocument();
    expect(screen.getByText(`${s.spec.name} deleted, not published`)).toBeInTheDocument();
    await expect(runtime.transport.call('getSensor', { path: { id: s.id } })).rejects.toSatisfy(
      (e) => isApiError(e) && e.status === 404,
    );
  });
});
