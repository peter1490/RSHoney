/** A saved search is changed by its owner. */

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

async function manage(runtime: TestRuntime) {
  const user = userEvent.setup();
  renderApp({ path: `${paths.sessions}?q=severity%3Acritical`, runtime });
  await user.click(await screen.findByRole('button', { name: /^Saved/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Manage saved searches/ }));
  return user;
}

describe('saved searches', () => {
  it('takes the current search under the same name', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const mine = await runtime.transport.call('createSavedSearch', {
      body: { name: 'Mine', q: 'severity:high', operation_id: 'searchSessions', sort: null },
    });
    const user = await manage(runtime);
    await user.click(await screen.findByRole('button', { name: 'Edit saved search Mine (mine)' }));
    const dialog = await screen.findByRole('dialog', { name: 'Saved search Mine' });
    await user.click(within(dialog).getByRole('button', { name: 'Use the current search' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved search changed')).toBeInTheDocument();
    const after = await runtime.transport.call('getSavedSearch', { path: { id: mine.body.id } });
    expect(after.body.spec.q).toBe('severity:critical');
    expect(after.body.meta.revision).toBe(2);
  });

  it.each([
    [0, 'network', 'Deletion: outcome unknown'],
    [403, 'forbidden', 'Saved search not deleted'],
  ] as const)('says what became of a deletion that answers %i %s', async (status, code, title) => {
    const runtime = testRuntime({ roles: ['analyst'] });
    await runtime.transport.call('createSavedSearch', {
      body: { name: 'Mine', q: 'severity:high', operation_id: 'searchSessions', sort: null },
    });
    const user = await manage(runtime);
    const remove = await screen.findByRole('button', { name: 'Delete saved search Mine (mine)' });
    const real = runtime.transport.call.bind(runtime.transport) as unknown as (
      ...a: unknown[]
    ) => Promise<unknown>;
    const call = vi
      .spyOn(runtime.transport, 'call')
      .mockImplementation(((...args: unknown[]) =>
        args[0] === 'deleteSavedSearch'
          ? Promise.reject(
              new ApiError({ status, code, title: 'Failed', operationId: 'deleteSavedSearch' }),
            )
          : real(...args)) as typeof runtime.transport.call);
    await user.click(remove);
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText(title)).toBeInTheDocument();
    // After a lost answer the list is read again: it says what is there.
    const reads = call.mock.calls.filter(([id]) => id === 'listSavedSearches');
    expect(reads).toHaveLength(status === 0 ? 1 : 0);
  });

  it('says why another person’s shared search cannot be changed', async () => {
    const user = await manage(testRuntime({ roles: ['analyst'] }));
    await user.click(
      await screen.findByRole('button', { name: 'Edit saved search Internal decoys' }),
    );
    const dialog = await screen.findByRole('dialog', { name: 'Saved search Internal decoys' });
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByRole('alert', { name: 'Not saved' })).toHaveTextContent(
      /only its owner/,
    );
  });
});
