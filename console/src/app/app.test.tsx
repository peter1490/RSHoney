import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ROLE_MATRIX } from '@/api/generated/meta';
import type { Permission, Role } from '@/api/schemas';
import { moduleStatus } from '@/modules/discovery';
import { MODULES, navigationFor } from '@/modules/registry';
import { renderApp, testWorld } from '@/test/utils';
import { withGlobalParams } from './navigation';
import { sessionQueryFor } from './shell/GlobalSearch';

/** Whether one of `roles` holds `permission` in any mode, per the contract's role matrix. */
const holds =
  (...roles: Role[]) =>
  (permission: Permission) =>
    ROLE_MATRIX.some((r) => r.permission === permission && roles.some((role) => r.roles[role]));

describe('module registry', () => {
  it('has the sixteen modules of docs/05 §2 in five groups', () => {
    expect(MODULES).toHaveLength(16);
    expect(new Set(MODULES.map((m) => m.path)).size).toBe(16);
    const admin = navigationFor(holds('admin'));
    expect(admin.map((g) => g.group)).toEqual([
      'operate',
      'investigate',
      'intelligence',
      'deception',
      'administer',
    ]);
    expect(admin.flatMap((g) => g.modules)).toHaveLength(16);
    expect(navigationFor(holds('viewer')).flatMap((g) => g.modules)).toHaveLength(15);
    expect(navigationFor(holds('auditor')).some((g) => g.group === 'administer')).toBe(true);
  });
});

describe('navigation helpers', () => {
  it('carries the time range across modules', () => {
    expect(withGlobalParams('/sessions', '?range=7d&q=x')).toBe('/sessions?range=7d');
    expect(
      withGlobalParams('/sessions?q=a', '?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z'),
    ).toBe('/sessions?q=a&from=2026-01-01T00%3A00%3A00Z&to=2026-01-02T00%3A00%3A00Z');
    expect(withGlobalParams('/x?range=1h', '?range=7d')).toBe('/x?range=1h');
    expect(withGlobalParams('/x', '')).toBe('/x');
  });

  it('turns global search text into a session query', () => {
    expect(sessionQueryFor(' 203.0.113.9 ')).toBe('source.ip:203.0.113.9');
    expect(sessionQueryFor('cve-2024-3400')).toBe('vuln:CVE-2024-3400');
    expect(sessionQueryFor('a"b')).toBe('"a\\"b"');
    expect(sessionQueryFor('two words')).toBe('"two words"');
  });
});

describe('shell', () => {
  it('shows role-aware navigation: viewers do not see Administration', async () => {
    renderApp({ path: '/live', roles: ['viewer'] });
    const nav = await screen.findByRole('navigation', { name: 'Modules' });
    expect(within(nav).getAllByRole('link')).toHaveLength(15);
    expect(within(nav).queryByRole('link', { name: /Administration/ })).not.toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: /Live feed/ })).toHaveAttribute(
      'aria-current',
      'page',
    );
  });

  it('opens Administration to roles with a page there, and blocks the others', async () => {
    // Auditors read the audit log; analysts file and follow two-person requests (the approvals
    // inbox lives in Administration); a viewer holds nothing that has a page there.
    for (const role of ['auditor', 'analyst'] as const) {
      const { unmount } = renderApp({ path: '/admin', roles: [role] });
      expect(
        await screen.findByRole('heading', { level: 1, name: 'Administration' }),
      ).toBeInTheDocument();
      unmount();
    }
    renderApp({ path: '/admin', roles: ['viewer'] });
    expect(await screen.findByText('Not available for your roles')).toBeInTheDocument();
  });

  it('routes every module and entity link (no dead ends)', async () => {
    for (const m of MODULES.filter((x) => moduleStatus(x.id) === 'placeholder')) {
      const { unmount } = renderApp({ path: m.path, roles: ['admin'] });
      expect(await screen.findByRole('heading', { level: 1, name: m.title })).toBeInTheDocument();
      unmount();
    }
    const { unmount } = renderApp({ path: '/actors/ACT-7', roles: ['analyst'] });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Actor ACT-7' }),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Search the sessions of this actor/ })).toHaveAttribute(
      'href',
      '/sessions?q=actor%3AACT-7',
    );
    unmount();
    renderApp({ path: '/no/such/page', roles: ['analyst'] });
    expect(await screen.findByText('No page at this address')).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Modules' })).toBeInTheDocument();
  });

  it('keeps the time range in navigation links and changes it from the picker', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases?range=7d', roles: ['analyst'] });
    const nav = await screen.findByRole('navigation', { name: 'Modules' });
    expect(within(nav).getByRole('link', { name: /Sessions/ })).toHaveAttribute(
      'href',
      '/sessions?range=7d',
    );
    await user.click(screen.getByRole('button', { name: 'Time range: Last 7 days' }));
    await user.click(screen.getByRole('menuitem', { name: /Last 30 days/ }));
    expect(router.state.location.search).toBe('?range=30d');
    await user.click(screen.getByRole('button', { name: 'Time range: Last 30 days' }));
    await user.click(screen.getByRole('menuitem', { name: /Last 24 hours/ }));
    expect(router.state.location.search).toBe('');
  });

  it('sets a custom UTC range', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases', roles: ['analyst'] });
    await user.click(await screen.findByRole('button', { name: /Time range/ }));
    await user.click(screen.getByRole('menuitem', { name: /Custom range/ }));
    const dialog = screen.getByRole('dialog', { name: 'Custom time range' });
    const from = within(dialog).getByLabelText('From (UTC)');
    const to = within(dialog).getByLabelText('To (UTC)');
    await user.clear(from);
    await user.type(from, '2026-12-10T08:00');
    await user.clear(to);
    await user.type(to, '2026-12-10T07:00');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    expect(within(dialog).getByText('The start must be before the end.')).toBeInTheDocument();
    await user.clear(to);
    await user.type(to, '2026-12-11T08:00');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    expect(router.state.location.search).toBe(
      '?from=2026-12-10T08%3A00%3A00.000Z&to=2026-12-11T08%3A00%3A00.000Z',
    );
  });

  it('opens global search with Ctrl+K and navigates to an address search', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases', roles: ['analyst'] });
    await screen.findByRole('navigation', { name: 'Modules' });
    await user.keyboard('{Control>}k{/Control}');
    const dialog = screen.getByRole('dialog', { name: 'Search' });
    const input = within(dialog).getByRole('combobox', { name: 'Search text' });
    expect(input).toHaveFocus();
    await user.type(input, '198.51.100.23');
    expect(within(dialog).getByRole('option', { name: /Search sessions for/ })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await user.keyboard('{Enter}');
    await waitFor(() => expect(router.state.location.pathname).toBe('/sessions'));
    expect(new URLSearchParams(router.state.location.search).get('q')).toBe(
      'source.ip:198.51.100.23',
    );
  });

  it('lists the API search hits and opens them as console pages', async () => {
    const user = userEvent.setup();
    const target = testWorld().sessions[3];
    if (!target) throw new Error('no session in the test world');
    const { router } = renderApp({ path: '/cases', roles: ['analyst'] });
    await screen.findByRole('navigation', { name: 'Modules' });
    await user.keyboard('{Control>}k{/Control}');
    await user.type(screen.getByRole('combobox', { name: 'Search text' }), target.summary.id);
    const hit = await screen.findByRole('option', { name: new RegExp(`Session$`) });
    await user.click(hit);
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/sessions/${target.summary.id}`),
    );
  });

  it('finds modules from the palette and opens with "/"', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases', roles: ['analyst'] });
    await screen.findByRole('navigation', { name: 'Modules' });
    await user.keyboard('/');
    await user.type(screen.getByRole('combobox', { name: 'Search text' }), 'fleet');
    await user.click(screen.getByRole('option', { name: /^Fleet/ }));
    // The module's pages are loaded on demand: the location changes once the page is in.
    await waitFor(() => expect(router.state.location.pathname).toBe('/fleet'));
  });

  it('collapses the sidebar, switches theme and signs out', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases', roles: ['analyst'] });
    await user.click(await screen.findByRole('button', { name: 'Collapse sidebar' }));
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute(
      'aria-expanded',
      'false',
    );
    expect(window.localStorage.getItem('rsh.sidebar')).toBe('collapsed');
    expect(screen.getByText('mock data')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /User menu for Test User/ }));
    await user.click(screen.getByRole('menuitemcheckbox', { name: 'Dark' }));
    expect(document.documentElement.dataset.theme).toBe('dark');
    await user.click(screen.getByRole('menuitem', { name: /Sign out/ }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/sign-in'));
  });

  it('has a skip link to the main content', async () => {
    renderApp({ path: '/cases', roles: ['analyst'] });
    const skip = await screen.findByRole('link', { name: 'Skip to content' });
    expect(skip).toHaveAttribute('href', '#main');
    expect(screen.getByRole('main')).toHaveAttribute('id', 'main');
  });
});
