/** The workers cannot read part of the lists: one banner on each page that shows them. */

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { paths } from '@/app/paths';
import { renderApp, testRuntime } from '@/test/utils';

const held = () => testRuntime({ roles: ['intel'], faults: ['lists_unreadable'] });

describe('Lists the workers cannot read', () => {
  it.each(['feeds', 'allow'] as const)('are one banner on the %s tab', async (tab) => {
    renderApp({ path: `${paths.sharing}?tab=${tab}`, runtime: held() });
    const banner = await screen.findByRole('alert', { name: 'Values held back from feeds' });
    expect(banner).toHaveTextContent('allow entry ale_illustrative');
    expect(screen.getAllByRole('alert', { name: 'Values held back from feeds' })).toHaveLength(1);
  });

  it('are shown on a feed', async () => {
    const runtime = held();
    const [feed] = (await runtime.transport.call('listFeeds', { query: {} })).body.items;
    if (!feed) throw new Error('no feed');
    renderApp({ path: paths.feed(feed.id), runtime });
    expect(
      await screen.findByRole('alert', { name: 'Values held back from feeds' }),
    ).toBeInTheDocument();
  });

  it.each(['feeds', 'allow'] as const)(
    'keep their banner on the %s tab when a query matches nothing',
    async (tab) => {
      const query = tab === 'feeds' ? 'name:nothing-by-this-name' : 'value:nothing-by-this-name';
      renderApp({
        path: `${paths.sharing}?tab=${tab}&${tab}.q=${encodeURIComponent(query)}`,
        runtime: held(),
      });
      expect(
        await screen.findByRole('alert', { name: 'Values held back from feeds' }),
      ).toHaveTextContent('allow entry ale_illustrative');
    },
  );

  it('make the removal of an entry no plain success', async () => {
    const user = userEvent.setup();
    const runtime = held();
    const [entry] = (await runtime.transport.call('listAllowEntries', { query: {} })).body.items;
    if (!entry) throw new Error('no entry');
    renderApp({ path: `${paths.sharing}?tab=allow`, runtime });
    await screen.findByRole('alert', { name: 'Values held back from feeds' });
    const grid = await screen.findByRole('grid', { name: 'Allow-list' });
    await user.click(await within(grid).findByText(entry.value));
    const dialog = await screen.findByRole('dialog', { name: 'Allow-list entry' });
    await user.click(within(dialog).getByRole('button', { name: 'Remove' }));
    await user.click(
      within(await screen.findByRole('dialog', { name: `Remove ${entry.value}` })).getByRole(
        'button',
        { name: 'Remove from the allow-list' },
      ),
    );
    expect(await screen.findByText(/they may not have taken this change/)).toBeInTheDocument();
  });
});
