import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { SessionSummary } from '@/api/types';
import { renderApp, testApi, TEST_NOW } from '@/test/utils';
import { OVERVIEW_QUERIES } from './overview/OverviewPage';

const DAY = 86_400_000;

async function findSession(query: string): Promise<SessionSummary> {
  const r = await testApi().searchSessions({
    query,
    from: TEST_NOW - 90 * DAY,
    to: TEST_NOW,
    limit: 1,
    includeCollapsed: true,
  });
  const s = r.rows[0];
  if (!s) throw new Error(`no mock session for ${query}`);
  return s;
}

describe('Overview page', () => {
  it('shows the key figures, each linked to the sessions behind it with the time range', async () => {
    renderApp({ path: '/overview?range=7d' });
    const figures = await screen.findByRole('region', { name: 'Key figures' });
    await waitFor(() =>
      expect(within(figures).queryAllByRole('link', { busy: true })).toHaveLength(0),
    );
    const sessions = within(figures).getByRole('link', { name: /^Sessions/ });
    expect(sessions).toHaveAttribute('href', '/sessions?range=7d');
    const exploits = within(figures).getByRole('link', { name: /Exploit attempts/ });
    const url = new URL(exploits.getAttribute('href') ?? '', 'http://x.example');
    expect(url.pathname).toBe('/sessions');
    expect(url.searchParams.get('q')).toBe(OVERVIEW_QUERIES.exploitSessions);
    expect(url.searchParams.get('range')).toBe('7d');
    expect(within(figures).getAllByRole('link')).toHaveLength(7);
    expect(screen.getByRole('link', { name: 'Show them in sessions' })).toHaveAttribute(
      'href',
      '/sessions?collapsed=1&range=7d',
    );
    expect(screen.getByRole('heading', { name: 'Top exploits' })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'Top exploits' })).toBeInTheDocument();
  });
});

describe('Overview figures', () => {
  it('match the session searches their tiles link to', async () => {
    const api = testApi();
    const w = { from: TEST_NOW - 30 * DAY, to: TEST_NOW };
    const o = await api.getOverview(w);
    const total = async (query: string) =>
      (await api.searchSessions({ query, ...w, limit: 100_000 })).rows;
    expect((await total(OVERVIEW_QUERIES.exploitSessions)).length).toBe(
      o.totals.exploitSessions.current,
    );
    expect((await total(OVERVIEW_QUERIES.internalHits)).length).toBe(o.totals.internalHits.current);
    expect((await total(OVERVIEW_QUERIES.novelCandidates)).length).toBe(
      o.totals.novelCandidates.current,
    );
    const withCreds = await total(OVERVIEW_QUERIES.credentialAttempts);
    expect(withCreds.length).toBeGreaterThan(0);
    expect(withCreds.reduce((n, s) => n + s.credentialCount, 0)).toBe(
      o.totals.credentialAttempts.current,
    );
  });
});

describe('Sessions search', () => {
  it('runs the query from the URL and opens a session, keeping the time range', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/sessions?range=90d&q=rshoney.severity%3Acritical' });
    const grid = await screen.findByRole('grid', { name: 'Sessions' });
    await waitFor(() => expect(grid).toHaveAttribute('aria-rowcount', '14'));
    const rows = within(grid).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(13);
    for (const row of rows) expect(row).toHaveTextContent(/Critical/);
    const first = rows[0]!;
    await user.click(within(first).getByText('Critical'));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/sessions\/[^/]+$/));
    expect(router.state.location.search).toBe('?range=90d');
  });

  it('reports query errors without losing the page', async () => {
    renderApp({ path: '/sessions?range=90d&q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/Unknown field/);
    expect(await screen.findByText('No session matches')).toBeInTheDocument();
  });

  it('toggles collapsed sources through the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/sessions?range=30d' });
    await user.click(
      await screen.findByRole('checkbox', { name: 'Include known scanners and our own tooling' }),
    );
    expect(new URLSearchParams(router.state.location.search).get('collapsed')).toBe('1');
  });
});

describe('Session view', () => {
  it('shows the header, tabs and transaction detail; the tab and transaction are in the URL', async () => {
    const user = userEvent.setup();
    const s = await findSession('network.protocol:http rshoney.credentials:>0');
    const { router } = renderApp({ path: `/sessions/${s.id}` });
    expect(await screen.findByRole('heading', { level: 1, name: s.id })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: `Address ${s.source.ip}` })).toBeInTheDocument();
    const tabs = screen.getByRole('tablist', { name: 'Session views' });
    expect(within(tabs).getByRole('tab', { name: /Timeline/ })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    const list = await screen.findByRole('listbox', { name: 'Transactions' });
    const options = within(list).getAllByRole('option');
    expect(options[0]).toHaveAttribute('aria-setsize', String(s.transactionCount));
    await user.click(options[0]!);
    await waitFor(() => expect(router.state.location.search).toMatch(/tx=/));
    expect(await screen.findByRole('heading', { name: 'Request' })).toBeInTheDocument();

    await user.click(within(tabs).getByRole('tab', { name: /Credentials/ }));
    expect(router.state.location.search).toMatch(/tab=credentials/);
    expect(await screen.findByRole('grid', { name: 'Credential attempts' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Reveal clear text/ })).toBeDisabled();
  });

  it('enables the clear-text reveal only with the named grant', async () => {
    const s = await findSession('rshoney.credentials:>0');
    renderApp({
      path: `/sessions/${s.id}?tab=credentials`,
      roles: ['intel'],
      grants: ['view_clear_passwords'],
    });
    expect(await screen.findByRole('button', { name: /Reveal clear text/ })).toBeEnabled();
  });

  it('gates actions by role, confirms blocking and reports the result', async () => {
    const user = userEvent.setup();
    const s = await findSession('');
    const { unmount } = renderApp({ path: `/sessions/${s.id}`, roles: ['viewer'] });
    for (const name of ['Open case', 'Block source', 'Create detection rule']) {
      expect(await screen.findByRole('button', { name })).toBeDisabled();
    }
    expect(screen.getByRole('button', { name: 'Watch' })).toBeEnabled();
    unmount();

    renderApp({ path: `/sessions/${s.id}`, roles: ['analyst'] });
    const notifications = await screen.findByRole('region', { name: 'Notifications' });
    await user.click(await screen.findByRole('button', { name: 'Open case' }));
    expect(await within(notifications).findByText('Open case')).toBeInTheDocument();
    expect(within(notifications).getByText(/\(mock\)$/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Block source' }));
    const dialog = screen.getByRole('dialog', { name: `Block ${s.source.ip}?` });
    await user.click(within(dialog).getByRole('button', { name: 'Publish block' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(await within(notifications).findByText('Block source')).toBeInTheDocument();
  });

  it('compares degraded responses with the reference', async () => {
    const user = userEvent.setup();
    const s = await findSession('rshoney.response.fidelity:degraded network.protocol:http');
    const { router } = renderApp({ path: `/sessions/${s.id}` });
    await user.click(await screen.findByRole('button', { name: 'Compare with the reference' }));
    expect(router.state.location.search).toMatch(/tab=diff/);
    expect(await screen.findByRole('tab', { name: /Reference diff/ })).toHaveAttribute(
      'aria-selected',
      'true',
    );
  });

  it('replays interactive sessions', async () => {
    const s = await findSession('rshoney.interactive:true');
    renderApp({ path: `/sessions/${s.id}?tab=terminal` });
    expect(await screen.findByRole('slider', { name: 'Playback position' })).toBeInTheDocument();
  });

  it('shows an error state for an unknown session', async () => {
    renderApp({ path: '/sessions/does-not-exist' });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Session does-not-exist' }),
    ).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});
