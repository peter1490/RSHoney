/**
 * The kill-switch flow as a person under stress meets it: the standing on the nodes, never
 * optimistic, what the server could not do, the release, and the keyboard.
 */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { KillSwitch } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

const deception = () => testRuntime({ roles: ['deception'] });

/** The engaged switch of the seeded fleet. */
async function seeded(runtime: TestRuntime): Promise<KillSwitch> {
  const list = await runtime.transport.call('listKillSwitches', { query: { q: 'state:engaged' } });
  const k = list.body.items[0];
  if (!k) throw new Error('no engaged switch');
  return k;
}

/** Serves `getKillSwitch` with `over` applied, as a server could answer it. */
function answering(runtime: TestRuntime, over: (k: KillSwitch) => Partial<KillSwitch>) {
  type Untyped = (...args: unknown[]) => Promise<{ body: unknown }>;
  const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
  const altered: Untyped = async (...args) => {
    const result = await call(...args);
    if (args[0] !== 'getKillSwitch') return result;
    const body = result.body as KillSwitch;
    return { ...result, body: { ...body, ...over(body) } };
  };
  return vi
    .spyOn(runtime.transport, 'call')
    .mockImplementation(altered as unknown as typeof runtime.transport.call);
}

const standingOf = () => screen.findByRole('status', { name: 'Node standing' });

describe('a kill switch on the nodes', () => {
  it('shows the verdict first and every node, worst first', async () => {
    const runtime = deception();
    const k = await seeded(runtime);
    renderApp({ path: paths.killSwitch(k.id), runtime });
    const verdict = await standingOf();
    expect(verdict).toHaveTextContent(/\d+ of \d+ nodes apply this switch/);
    expect(verdict).toHaveTextContent(/Not confirmed: 1 silent/);
    const table = screen.getByRole('table', { name: /Nodes, worst first/ });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('Silent');
    expect(rows[0]).toHaveTextContent('Farm node');
    expect(rows[0]).toHaveTextContent('what it does now is not known');
    expect(rows).toHaveLength(k.nodes?.length ?? 0);
  });

  it('records a switch as not applied yet, then follows the nodes', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: paths.engageKillSwitch('global'), runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Stop everything');
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    const state = await screen.findByRole('group', { name: 'Kill switch state' });
    // What the engagement answers: just published, no node has it yet.
    const sent = call.mock.calls.findIndex(([id]) => id === 'engageKillSwitch');
    const answered = (await call.mock.results[sent]?.value) as { body: KillSwitch };
    expect(answered.body.nodes?.some((n) => n.status === 'applied')).toBe(false);
    // The nodes poll; the silent one and the one that refuses its list are never counted.
    await waitFor(() =>
      expect(within(state).getByRole('status', { name: 'Node standing' })).toHaveTextContent(
        /[1-9]\d* of \d+ nodes apply this switch.*Not confirmed/,
      ),
    );
    expect(state).not.toHaveTextContent('Applied by all');
  });

  it('says in red that the nodes do not have a switch that was not published', async () => {
    const runtime = deception();
    const k = await seeded(runtime);
    answering(runtime, () => ({
      publication_error: 'signing key unavailable',
      desired_state_error: 'a decoy does not validate',
      notification_failure: 'mail relay refused',
      not_changed: ['decoy:dcy_x: changed meanwhile'],
      notice: 'nothing deployed is covered',
      kill_list_generation: null,
    }));
    renderApp({ path: paths.killSwitch(k.id), runtime });
    const verdict = await standingOf();
    expect(verdict).toHaveTextContent('The nodes do not have this switch');
    expect(verdict).toHaveAttribute('data-tone', 'danger');
    expect(
      screen.getByRole('alert', { name: 'The kill list was not published' }),
    ).toHaveTextContent('signing key unavailable');
    for (const words of [
      'a decoy does not validate',
      'mail relay refused',
      'decoy:dcy_x: changed meanwhile',
      'nothing deployed is covered',
    ])
      expect(screen.getByText(words, { exact: false })).toBeInTheDocument();
  });

  it('shows a standing it does not know as it is, and warns after a restore', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const k = await seeded(runtime);
    const call = answering(runtime, (body) => ({
      nodes: (body.nodes ?? []).map((n, i) =>
        i === 0
          ? { ...n, status: 'ahead' }
          : i === 1
            ? { ...n, status: 'quarantined' as typeof n.status }
            : n,
      ),
    }));
    renderApp({ path: paths.killSwitch(k.id), runtime });
    await standingOf();
    const table = screen.getByRole('table', { name: /Nodes, worst first/ });
    expect(within(table).getByText('quarantined')).toBeInTheDocument();
    expect(screen.getByRole('alert', { name: 'Restore warning' })).toHaveTextContent(
      'releases every kill switch',
    );
    const card = screen.getByRole('region', { name: 'The control plane was restored' });
    await user.type(await within(card).findByRole('textbox'), 'Restored from last night');
    await user.click(within(card).getByRole('button', { name: 'Request approval' }));
    expect(await within(card).findByRole('status', { name: 'Approval request' })).toHaveTextContent(
      'Pending approval',
    );
    expect(call.mock.calls.find(([id]) => id === 'createApproval')?.[1]).toMatchObject({
      body: { kind: 'killswitch.release', object_id: 'generation' },
    });
  });

  it('warns that the page is out of date when a refresh fails', async () => {
    const runtime = deception();
    const k = await seeded(runtime);
    const { queryClient } = renderApp({ path: paths.killSwitch(k.id), runtime });
    await standingOf();
    vi.spyOn(runtime.transport, 'call').mockRejectedValue(
      new ApiError({
        status: 0,
        code: 'network',
        title: 'The API could not be reached',
        detail: 'Check the connection and retry.',
      }),
    );
    await queryClient.refetchQueries();
    expect(await screen.findByRole('alert', { name: 'Not up to date' })).toHaveTextContent(
      'may no longer be true',
    );
    expect(await standingOf()).toHaveTextContent('it may be out of date');
  });

  it('lists the engaged switches and their standing above the history', async () => {
    renderApp({ path: paths.killSwitches, roles: ['viewer'] });
    const list = await screen.findByRole('list', { name: 'Engaged switches' });
    expect(within(list).getAllByRole('status')).toHaveLength(1);
    expect(
      within(list).getByRole('status', { name: /Node standing of One decoy/ }),
    ).toHaveTextContent(/nodes apply this switch/);
  });
});

describe('releasing a kill switch', () => {
  it('shows what comes back, and keeps the chosen decoys paused in the request', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const k = await seeded(runtime);
    const decoy = (k.previous?.[0]?.object ?? '').replace('decoy:', '');
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: paths.killSwitch(k.id), runtime });
    const release = await screen.findByRole('region', { name: 'Release' });
    const back = await within(release).findByRole('list', { name: 'Comes back' });
    expect(back).toHaveTextContent(`${decoy} returns to active`);
    await user.click(within(release).getByRole('checkbox', { name: `Keep ${decoy} paused` }));
    expect(within(release).getByRole('list', { name: 'Stays stopped' })).toHaveTextContent(
      'chosen to stay paused',
    );
    await user.type(await within(release).findByRole('textbox'), 'Contained');
    await user.click(within(release).getByRole('button', { name: 'Request approval' }));
    expect(
      await within(release).findByRole('status', { name: 'Approval request' }),
    ).toHaveTextContent('Pending approval');
    expect(call.mock.calls.find(([id]) => id === 'createApproval')?.[1]).toMatchObject({
      body: { change: { keep_paused: { decoys: [decoy] } } },
    });
  });

  it('records a choice to keep a decoy paused, by one person', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const k = await seeded(runtime);
    const decoy = (k.previous?.[0]?.object ?? '').replace('decoy:', '');
    renderApp({ path: paths.killSwitch(k.id), runtime });
    const release = await screen.findByRole('region', { name: 'Release' });
    await user.click(
      await within(release).findByRole('checkbox', { name: `Keep ${decoy} paused` }),
    );
    await user.click(
      within(release).getByRole('button', { name: 'Keep the chosen decoys paused' }),
    );
    await waitFor(() =>
      expect(screen.getByLabelText('Switch', { selector: 'dl' })).toHaveTextContent(
        `Stays paused on release${decoy}`,
      ),
    );
    const after = await runtime.transport.call('getKillSwitch', { path: { id: k.id } });
    expect(after.body).toMatchObject({ state: 'engaged', keep_paused: { decoys: [decoy] } });
  });

  it('says that an approved request has released nothing', async () => {
    const runtime = deception();
    const k = await seeded(runtime);
    renderApp({ path: paths.killSwitch(k.id), runtime });
    expect(
      await screen.findByRole('alert', { name: 'Approved release request' }),
    ).toHaveTextContent('Approved, not executed: nothing is released');
  });
});

describe('engaging from the keyboard', () => {
  it('opens, fills and engages without a pointer', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.killSwitches, roles: ['analyst'] });
    const open = await screen.findByRole('button', { name: 'Engage a kill switch' });
    open.focus();
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    const scope = within(dialog).getByRole('combobox', { name: 'Scope' });
    expect(scope).toHaveFocus();
    // A native select: the choice itself is the browser's; the focus order is ours.
    await user.selectOptions(scope, 'twin_farm');
    expect(within(dialog).getByLabelText('Effect')).toHaveTextContent('farm nodes keep serving');
    await user.tab();
    const reason = within(dialog).getByRole('textbox', { name: /Reason/ });
    expect(reason).toHaveFocus();
    await user.keyboard('Twins only');
    await user.tab();
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    await user.tab();
    expect(within(dialog).getByRole('button', { name: 'Engage' })).toHaveFocus();
    await user.keyboard('{Enter}');
    const done = await screen.findByRole('dialog', { name: 'Kill switch engaged' });
    expect(within(done).getByRole('status', { name: 'Node standing' })).toBeInTheDocument();
    await waitFor(() => expect(done.contains(document.activeElement)).toBe(true));
  });

  it('asks for the release without a pointer, in the order of the page', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst', 'deception'] });
    const list = await runtime.transport.call('listKillSwitches', {
      query: { q: 'state:engaged scope:decoy' },
    });
    // One nothing has been asked for yet: a new switch.
    const engaged = await runtime.transport.call('engageKillSwitch', {
      body: { scope: 'global', reason: 'Keyboard test' },
    });
    expect(list.status).toBe(200);
    renderApp({ path: paths.killSwitch(engaged.body.id), runtime });
    const reason = await screen.findByRole('textbox', { name: /Reason for the request/ });
    // Reached with Tab alone, from the top of the page.
    for (let i = 0; i < 200 && document.activeElement !== reason; i++) await user.tab();
    expect(reason).toHaveFocus();
    await user.keyboard('Contained, safe to release');
    await user.tab();
    expect(screen.getByRole('button', { name: 'Request approval' })).toHaveFocus();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(reason).not.toBeInTheDocument());
    const approvals = await runtime.transport.call('listApprovals', { query: {} });
    expect(approvals.body.items).toContainEqual(
      expect.objectContaining({ object_id: engaged.body.id, reason: 'Contained, safe to release' }),
    );
  });

  it('says that the outcome is unknown when the answer does not arrive', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: paths.engageKillSwitch('global'), runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Stop');
    vi.spyOn(runtime.transport, 'call').mockRejectedValue(
      new ApiError({
        status: 0,
        code: 'network',
        title: 'The API could not be reached',
        detail: 'Check the connection and retry.',
      }),
    );
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    expect(await within(dialog).findByRole('alert', { name: 'Outcome unknown' })).toHaveTextContent(
      'may or may not have been engaged',
    );
  });
});

describe('from a sensor', () => {
  it('proposes its switch, and the sensor page then says it is covered', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['deception'] });
    const sensors = await runtime.transport.call('listSensors', { query: {} });
    const sensor = sensors.body.items[0];
    if (!sensor) throw new Error('no sensor');
    const { router } = renderApp({ path: paths.sensor(sensor.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Kill switch' }));
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    expect(within(dialog).getByRole('combobox', { name: 'Scope' })).toHaveValue('sensor');
    await waitFor(() =>
      expect(within(dialog).getByRole('combobox', { name: 'Target' })).toHaveValue(sensor.id),
    );
    expect(within(dialog).getByLabelText('Effect')).toHaveTextContent('authorisation withdrawn');
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Sensor suspect');
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    await screen.findByRole('dialog', { name: 'Kill switch engaged' });
    await router.navigate(paths.sensor(sensor.id));
    expect(
      await screen.findByRole('region', { name: 'Kill switches covering this' }),
    ).toHaveTextContent('Sensor suspect');
  });
});
