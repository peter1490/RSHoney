/** The workers cannot read part of the lists: one banner on each page that shows them. */

import { screen } from '@testing-library/react';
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
});
