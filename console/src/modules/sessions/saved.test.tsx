/** A saved search is changed by its owner. */

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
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
