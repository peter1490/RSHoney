/** Lifting a legal hold: what the second administrator reads before approving and executing. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { capabilityList } from '@/api/mock/capabilities';
import type { CaseView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

const admin = (name: string) => ({ name, roles: ['admin' as const], grants: [] });

/** A request to lift the hold of a held case, filed by one administrator, seen by another. */
async function filed({ approve = false } = {}) {
  const runtime = testRuntime({ roles: ['admin'], name: 'First Admin' });
  const cases = (await runtime.transport.call('listCases', { query: { limit: 200 } })).body.items;
  const held = cases.find((c) => c.legal_hold);
  if (!held) throw new Error('no held case');
  const change = (
    await runtime.transport.call('requestAdminChange', {
      body: {
        change: { kind: 'legal_hold_release', case_id: held.id },
        reason: 'Case judged',
        expires_at: null,
      },
    })
  ).body;
  await runtime.auth.signIn({ identity: admin('Second Admin') });
  if (approve) {
    const read = await runtime.transport.call('getAdminChange', { path: { id: change.id } });
    await runtime.transport.call('approveAdminChange', {
      path: { id: change.id },
      ifMatch: read.body.etag,
      body: { comment: null },
    });
  }
  return { runtime, held, change };
}

/** `getCase` answered with the case as `change` leaves it. */
function answerCase(runtime: TestRuntime, change: (c: CaseView) => CaseView) {
  const call = runtime.transport.call.bind(runtime.transport);
  vi.spyOn(runtime.transport, 'call').mockImplementation((async (
    ...args: Parameters<typeof call>
  ) => {
    const result = (await call(...args)) as { body: CaseView };
    return args[0] === 'getCase' ? { ...result, body: change(result.body) } : result;
  }) as typeof call);
}

const panel = () => screen.findByRole('region', { name: 'The hold' });

afterEach(() => {
  vi.restoreAllMocks();
});

describe('A request to lift a legal hold', () => {
  it('shows the hold it would lift and what stays until then and after', async () => {
    const { runtime, held, change } = await filed();
    renderApp({ path: paths.adminChange(change.id), runtime });
    const card = await panel();
    await waitFor(() => expect(card).toHaveTextContent(/On legal hold since .+, set by /));
    expect(within(card).getByRole('link', { name: held.title })).toHaveAttribute(
      'href',
      paths.case(held.id),
    );
    expect(card).toHaveTextContent('Lift the legal hold');
    expect(card).toHaveTextContent(
      'Until the release is executed the case stays on hold, and it stays on hold if the ' +
        'release fails.',
    );
    expect(card).toHaveTextContent('Files attached to it are still kept.');
    expect(screen.queryByText(/Executing this request will fail/)).toBeNull();
  });

  it('warns when the case is not on that hold any more', async () => {
    const gone = await filed();
    answerCase(gone.runtime, (c) => ({ ...c, legal_hold: null }));
    const first = renderApp({ path: paths.adminChange(gone.change.id), runtime: gone.runtime });
    expect(await screen.findByText(/Executing this request will fail/)).toHaveTextContent(
      'The case is not on legal hold now.',
    );
    first.unmount();
    vi.restoreAllMocks();

    const other = await filed();
    answerCase(other.runtime, (c) => ({
      ...c,
      legal_hold: { ...c.legal_hold!, set_at: '2026-12-14T11:00:00.000Z' },
    }));
    renderApp({ path: paths.adminChange(other.change.id), runtime: other.runtime });
    expect(await screen.findByText(/Executing this request will fail/)).toHaveTextContent(
      'The case is on another hold than the one this request is for.',
    );
  });

  it('is executed by the server, after which the case reads as not held', async () => {
    const user = userEvent.setup();
    const { runtime, held, change } = await filed({ approve: true });
    const { router } = renderApp({ path: paths.adminChange(change.id), runtime });
    const decision = await screen.findByRole('group', { name: 'Decision' });
    await user.click(within(decision).getByRole('button', { name: 'Execute' }));
    const confirm = await screen.findByRole('dialog');
    expect(confirm).toHaveTextContent(`lift the legal hold of case ${held.id}`);
    await user.click(within(confirm).getByRole('button', { name: /Execute/ }));
    await waitFor(async () => expect(await panel()).toHaveTextContent('Not on legal hold'));
    await router.navigate(paths.case(held.id));
    const region = await screen.findByRole('region', { name: 'Evidence and legal hold' });
    await waitFor(() => expect(region).toHaveTextContent('Not on hold'));
  });

  it('leaves the case shown as held when the execution fails', async () => {
    const user = userEvent.setup();
    const { runtime, held, change } = await filed({ approve: true });
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: Parameters<typeof call>) =>
      args[0] === 'executeAdminChange'
        ? Promise.reject(
            new ApiError({
              status: 503,
              code: 'unavailable',
              title: 'Unavailable',
              detail: 'the stored objects could not be released: the hold stays',
              operationId: 'executeAdminChange',
            }),
          )
        : call(...args)) as typeof call);
    const { router } = renderApp({ path: paths.adminChange(change.id), runtime });
    const decision = await screen.findByRole('group', { name: 'Decision' });
    await user.click(within(decision).getByRole('button', { name: 'Execute' }));
    const confirm = await screen.findByRole('dialog');
    await user.click(within(confirm).getByRole('button', { name: /Execute/ }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    await waitFor(() => expect(notifications).toHaveTextContent('the hold stays'));
    expect(await panel()).toHaveTextContent(/On legal hold since/);
    expect(await panel()).not.toHaveTextContent('Not on legal hold');
    await router.navigate(paths.case(held.id));
    const region = await screen.findByRole('region', { name: 'Evidence and legal hold' });
    expect(region).toHaveTextContent(/On hold since/);
  });

  it('cannot be executed on a server that can hold no evidence, and says why', async () => {
    const { runtime, change } = await filed({ approve: true });
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: Parameters<typeof call>) =>
      args[0] === 'listCapabilities'
        ? Promise.resolve({ status: 200, body: capabilityList(new Set(['evidence_holds'])) })
        : call(...args)) as typeof call);
    renderApp({ path: paths.adminChange(change.id), runtime });
    const decision = await screen.findByRole('group', { name: 'Decision' });
    const execute = within(decision).getByRole('button', { name: 'Execute' });
    await waitFor(() => expect(execute).toBeDisabled());
    expect(document.body).toHaveTextContent('no store in which evidence could be held or counted');
  });
});
