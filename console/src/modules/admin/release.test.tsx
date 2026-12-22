/**
 * Executing a release: the answer is the request only, so the page reads the switch and says
 * what the nodes apply and what could not be done, and never calls a failure it cannot vouch for
 * "failed".
 */

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import type { ApprovalView, KillSwitch, WhoAmI } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

type Untyped = (...args: unknown[]) => Promise<{ body: unknown }>;

/**
 * An approved release request of mine, and a server that does `outcome` when it is executed:
 * the request and the switch then read as given.
 */
async function approvedRelease(
  outcome: (
    approval: ApprovalView,
    me: string,
  ) => {
    fail?: ApiError;
    approval: Partial<ApprovalView>;
    switch: Partial<KillSwitch>;
  },
) {
  const runtime: TestRuntime = testRuntime({ roles: ['deception'] });
  const me = ((await runtime.transport.call('whoAmI')).body as WhoAmI).id;
  const found = await runtime.transport.call('listApprovals', {
    query: { q: 'kind:killswitch.release status:approved' },
  });
  const a = found.body.items[0];
  if (!a) throw new Error('no approved release');
  const mine = { ...a, requested_by: me, decided_by: 'someone.else' };
  const after = outcome(mine, me);
  let executed = false;
  const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
  const served: Untyped = async (...args) => {
    if (args[0] === 'executeApproval') {
      executed = true;
      if (after.fail) throw after.fail;
      const read = await call('getApproval', args[1]);
      return { ...read, body: { ...mine, ...after.approval } };
    }
    const result = await call(...args);
    if (args[0] === 'getApproval')
      return { ...result, body: { ...mine, ...(executed ? after.approval : {}) } };
    if (args[0] === 'getKillSwitch' && executed)
      return { ...result, body: { ...(result.body as KillSwitch), ...after.switch } };
    return result;
  };
  vi.spyOn(runtime.transport, 'call').mockImplementation(
    served as unknown as typeof runtime.transport.call,
  );
  return { runtime, a: mine };
}

async function execute() {
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Execute' }));
  const dialog = await screen.findByRole('dialog');
  await user.click(within(dialog).getByRole('button', { name: 'Execute' }));
}

const card = () => screen.findByRole('region', { name: 'The kill switch' });

describe('executing a release', () => {
  it('shows what the nodes apply and what the release could not do', async () => {
    const { runtime, a } = await approvedRelease((request) => ({
      approval: { status: 'executed', effective_status: 'executed' },
      switch: {
        state: 'released',
        release_approval: request.id,
        kill_list_generation: null,
        publication_error: 'signer unavailable',
        desired_state_error: 'a decoy does not validate',
        notification_failure: 'mail relay refused',
        not_changed: ['decoy:dcy_x not restored: conflict'],
      },
    }));
    renderApp({ path: paths.approval(a.id), runtime });
    const region = await card();
    expect(await within(region).findByRole('status', { name: 'Node standing' })).toHaveTextContent(
      /nodes apply this switch/,
    );
    expect(region).toHaveTextContent('Still engaged: nothing is released.');
    await execute();
    expect(
      await screen.findByText('Whether the nodes apply the release is shown on this page.'),
    ).toBeInTheDocument();
    expect(
      await within(region).findByRole('alert', { name: 'The kill list was not published' }),
    ).toHaveTextContent('signer unavailable');
    expect(within(region).getByRole('status', { name: 'Node standing' })).toHaveTextContent(
      'The release is not on the nodes',
    );
    for (const words of [
      'They stay stopped',
      'a decoy does not validate',
      'mail relay refused',
      'decoy:dcy_x not restored',
    ])
      expect(region).toHaveTextContent(words);
    expect(
      within(region).getByRole('link', { name: 'Open the kill switch and every node' }),
    ).toHaveAttribute('href', expect.stringContaining(a.object_id));
  });

  it.each([
    [409, 'conflict'],
    [500, 'internal'],
    [0, 'network'],
  ] as const)('does not call it failed after a %i %s', async (status, code) => {
    const { runtime, a } = await approvedRelease((request) => ({
      fail: new ApiError({ status, code, title: 'The object kept changing' }),
      approval: { status: 'failed', effective_status: 'failed', failure: 'conflict' },
      switch: { state: 'released', release_approval: request.id },
    }));
    renderApp({ path: paths.approval(a.id), runtime });
    await card();
    await execute();
    expect(await screen.findByText('Execution: outcome unknown')).toBeInTheDocument();
    expect(screen.queryByText('Execution failed')).toBeNull();
    const region = await card();
    expect(
      await within(region).findByRole('alert', { name: 'Released by this request all the same' }),
    ).toHaveTextContent('This request released the switch');
  });

  it('says a refusal before anything changed is a failure', async () => {
    const { runtime, a } = await approvedRelease(() => ({
      fail: new ApiError({ status: 409, code: 'approval_stale', title: 'Stale' }),
      approval: { status: 'failed', effective_status: 'failed' },
      switch: {},
    }));
    renderApp({ path: paths.approval(a.id), runtime });
    await card();
    await execute();
    expect(await screen.findByText('Execution failed')).toBeInTheDocument();
    const region = await card();
    expect(region).toHaveTextContent('Still engaged: nothing is released.');
    expect(within(region).queryByRole('alert', { name: /Released by this request/ })).toBeNull();
  });
});
