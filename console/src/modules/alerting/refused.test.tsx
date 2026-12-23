/**
 * What the engines refuse or do not run: one banner for the page, and no record shown as one
 * that acts. A route the server accepted with a warning shows it.
 */

import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { isApiError } from '@/api';
import { paths } from '@/app/paths';
import { renderApp, testRuntime } from '@/test/utils';

const refusedRuntime = () => testRuntime({ roles: ['detection'], faults: ['alert_config'] });

describe('A refused configuration', () => {
  it('is one banner on the rules page, and a rule the engines run is said to run', async () => {
    renderApp({ path: paths.alertRules, runtime: refusedRuntime() });
    const grid = await screen.findByRole('grid', { name: 'Alert rules' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(3));
    const banners = screen.getAllByRole('alert', { name: 'Configuration refused' });
    expect(banners).toHaveLength(1);
    expect(banners[0]).toHaveTextContent('suppression weekend-scans');
    // Both directions: what was enabled may not run, what was removed may still act.
    expect(banners[0]).toHaveTextContent('What was added or enabled since may not run');
    expect(banners[0]).toHaveTextContent('a removed suppression can still hide alerts');
    // One thing of a rule: what the engine reports it runs is not also only stored.
    const running = within(grid)
      .getAllByRole('row')
      .filter((r) => within(r).queryByText('Runs it'));
    expect(running.length).toBeGreaterThan(0);
    for (const row of running) expect(row).not.toHaveTextContent('(stored)');
    expect(within(grid).getAllByText('Enabled').length).toBeGreaterThan(0);
  });

  it.each([
    ['routes', 'Notification routes'],
    ['suppressions', 'Suppressions'],
  ] as const)('is one banner on the %s tab', async (tab, label) => {
    renderApp({ path: paths.alertRouting(tab), runtime: refusedRuntime() });
    const grid = await screen.findByRole('grid', { name: label });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    expect(screen.getAllByRole('alert', { name: 'Configuration refused' })).toHaveLength(1);
    expect(within(grid).queryByText('Enabled')).toBeNull();
  });

  it('is shown on the scanner and window tabs', async () => {
    for (const tab of ['scanners', 'windows'] as const) {
      const view = renderApp({ path: paths.alertRouting(tab), runtime: refusedRuntime() });
      expect(
        await screen.findByRole('alert', { name: 'Configuration refused' }),
      ).toBeInTheDocument();
      view.unmount();
    }
  });

  it('is on the page of one rule, and on a rules query that matches nothing', async () => {
    const view = renderApp({
      path: paths.alertRule('internal-decoy-interaction'),
      runtime: refusedRuntime(),
    });
    expect(await screen.findByRole('alert', { name: 'Configuration refused' })).toHaveTextContent(
      'suppression weekend-scans',
    );
    view.unmount();
    renderApp({
      path: `${paths.alertRules}?q=name:nothing-by-this-name`,
      runtime: refusedRuntime(),
    });
    expect(await screen.findByRole('alert', { name: 'Configuration refused' })).toBeInTheDocument();
  });

  it('is not there when the engines take the configuration', async () => {
    renderApp({ path: paths.alertRouting('routes'), roles: ['detection'] });
    const grid = await screen.findByRole('grid', { name: 'Notification routes' });
    await waitFor(() => expect(within(grid).getAllByText('Enabled').length).toBeGreaterThan(0));
    expect(screen.queryByRole('alert', { name: 'Configuration refused' })).toBeNull();
  });
});

describe('A refused configuration and what is removed or not on screen', () => {
  const banner = () => screen.findByRole('alert', { name: 'Configuration refused' });

  it('keeps its banner when a query matches no record', async () => {
    renderApp({
      path: `${paths.alertRouting('suppressions')}&q=name:nothing-by-this-name`,
      runtime: refusedRuntime(),
    });
    expect(await banner()).toHaveTextContent('suppression weekend-scans');
    expect(await screen.findByRole('grid', { name: 'Suppressions' })).not.toHaveTextContent(
      'Red-team exercise',
    );
  });

  it('keeps its banner after the last suppression, and the deletion is no plain success', async () => {
    const user = userEvent.setup();
    const runtime = refusedRuntime();
    const all = (await runtime.transport.call('listSuppressions', { query: {} })).body.items;
    const last = all.at(-1);
    if (!last) throw new Error('no suppression');
    for (const s of all.slice(0, -1))
      await runtime.transport.call('deleteSuppression', {
        path: { id: s.id },
        ifMatch: s.meta.etag,
      });
    renderApp({ path: `${paths.alertRouting('suppressions')}&edit=${last.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: `Suppression ${last.spec.name}` });
    await banner();
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await user.click(
      within(await screen.findByRole('dialog', { name: 'Delete this suppression?' })).getByRole(
        'button',
        { name: 'Delete' },
      ),
    );
    expect(await screen.findByText(/this change is not in force/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(last.spec.name)).toBeNull());
    expect(await banner()).toBeInTheDocument();
  });

  it('says so when a write is accepted', async () => {
    const user = userEvent.setup();
    const runtime = refusedRuntime();
    renderApp({ path: `${paths.alertRouting('suppressions')}&new=1`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'New suppression' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'one-more');
    await user.type(within(dialog).getByRole('textbox', { name: /^Alert filter/ }), 'rule:x');
    await user.type(within(dialog).getByRole('textbox', { name: 'Reason' }), 'a test');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/this change is not in force/)).toBeInTheDocument();
  });
});

describe('A route the server has something to say about', () => {
  it('shows the warning of an accepted write until it is closed', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const last = routes.at(-1);
    if (!last) throw new Error('no route');
    for (const r of routes.slice(0, -1))
      await runtime.transport.call('replaceNotificationRoute', {
        path: { id: r.id },
        body: { ...r.spec, enabled: false },
        ifMatch: r.meta.etag,
      });
    renderApp({ path: `${paths.alertRouting('routes')}&edit=${last.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: `Route ${last.spec.name}` });
    await user.click(within(dialog).getByRole('checkbox', { name: 'Enabled' }));
    expect(dialog).toHaveTextContent('its destination gets nothing at all');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    // Said of the write (a notice that stays) and of the routes as they are now.
    await waitFor(() =>
      expect(screen.getAllByText(/no destination receives alerts/)).toHaveLength(2),
    );
  });

  it('says on the list that no destination receives alerts, without any write', async () => {
    const runtime = testRuntime({ roles: ['detection'] });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    for (const r of routes)
      await runtime.transport.call('replaceNotificationRoute', {
        path: { id: r.id },
        body: { ...r.spec, enabled: false },
        ifMatch: r.meta.etag,
      });
    renderApp({ path: paths.alertRouting('routes'), runtime });
    expect(await screen.findByText(/no destination receives alerts/)).toBeInTheDocument();
  });

  it('says on its row that the destination of a disabled route gets nothing', async () => {
    for (const faults of [[], ['alert_config']] as const) {
      const runtime = testRuntime({ roles: ['detection'], faults: [...faults] });
      const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
      const chat = routes.find((r) => r.spec.name === 'chat-soc');
      if (!chat) throw new Error('no route');
      await runtime.transport.call('replaceNotificationRoute', {
        path: { id: chat.id },
        body: { ...chat.spec, enabled: false },
        ifMatch: chat.meta.etag,
      });
      const view = renderApp({ path: paths.alertRouting('routes'), runtime });
      const grid = await screen.findByRole('grid', { name: 'Notification routes' });
      // While the engines refuse the configuration, the disabling may not be in force either.
      const words = faults.length ? 'Disabled (stored)' : 'Disabled: destination silenced';
      expect(await within(grid).findByText(words)).toBeInTheDocument();
      expect(within(grid).queryByText('Disabled')).toBeNull();
      view.unmount();
    }
  });

  it('does not let the warning leave by itself', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTimeAsync });
      const runtime = testRuntime({ roles: ['detection'] });
      const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
      const last = routes.at(-1);
      if (!last) throw new Error('no route');
      for (const r of routes.slice(0, -1))
        await runtime.transport.call('replaceNotificationRoute', {
          path: { id: r.id },
          body: { ...r.spec, enabled: false },
          ifMatch: r.meta.etag,
        });
      renderApp({ path: `${paths.alertRouting('routes')}&edit=${last.id}`, runtime });
      const dialog = await screen.findByRole('dialog', { name: `Route ${last.spec.name}` });
      await user.click(within(dialog).getByRole('checkbox', { name: 'Enabled' }));
      await user.click(within(dialog).getByRole('button', { name: 'Save' }));
      await waitFor(() =>
        expect(screen.getAllByText(/no destination receives alerts/)).toHaveLength(2),
      );
      await act(() => vi.advanceTimersByTimeAsync(60_000));
      expect(screen.getAllByText(/no destination receives alerts/)).toHaveLength(2);
      expect(screen.queryByText('Route saved')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('is refused under a name no worker delivers to, and under a name already taken', async () => {
    const user = userEvent.setup();
    renderApp({ path: `${paths.alertRouting('routes')}&new=1`, roles: ['detection'] });
    const dialog = await screen.findByRole('dialog', { name: 'New notification route' });
    const name = within(dialog).getByRole('textbox', { name: /^Name/ });
    await user.type(name, 'nobody-delivers-this');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(
      await within(dialog).findByText(
        'no running worker delivers alerts to a destination of this name',
      ),
    ).toBeInTheDocument();
    await user.clear(name);
    await user.type(name, 'chat-soc');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await within(dialog).findByText('another route has this name')).toBeInTheDocument();
  });

  it('is refused when its channel is not what the destination of its name carries', async () => {
    const runtime = testRuntime({ roles: ['detection'] });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const chat = routes.find((r) => r.spec.name === 'chat-soc');
    if (!chat) throw new Error('no chat route');
    await expect(
      runtime.transport.call('replaceNotificationRoute', {
        path: { id: chat.id },
        body: { ...chat.spec, channel: 'paging' },
        ifMatch: chat.meta.etag,
      }),
    ).rejects.toSatisfy(
      (e) =>
        isApiError(e) &&
        e.fieldErrors.some((f) => f.field === 'channel' && f.message.includes('kind `chat`')),
    );
  });

  it('is refused when it names an integration or e-mail, as the server refuses it', async () => {
    const runtime = testRuntime({ roles: ['detection'] });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const [first] = routes;
    if (!first) throw new Error('no route');
    const call = (spec: typeof first.spec) =>
      runtime.transport.call('replaceNotificationRoute', {
        path: { id: first.id },
        body: spec,
        ifMatch: first.meta.etag,
      });
    await expect(call({ ...first.spec, channel: 'email' })).rejects.toSatisfy(
      (e) => isApiError(e) && e.fieldErrors.some((f) => f.field === 'channel'),
    );
  });
});
