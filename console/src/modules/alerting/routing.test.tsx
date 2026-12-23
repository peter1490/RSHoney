import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import { NOW_TICK_MS } from '@/app/time';
import { renderApp, TEST_NOW, testRuntime } from '@/test/utils';
import { paths } from '@/app/paths';

/** Nothing attacker-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img, script, iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
}

function search(router: { state: { location: { search: string } } }) {
  return new URLSearchParams(router.state.location.search);
}

/** Everything the query client holds, as text (queries and mutations). */
function cacheText(qc: {
  getQueryCache: () => { getAll: () => { state: { data: unknown } }[] };
  getMutationCache: () => { getAll: () => { state: { data: unknown; variables: unknown } }[] };
}): string {
  return JSON.stringify([
    qc
      .getQueryCache()
      .getAll()
      .map((q) => q.state.data),
    qc
      .getMutationCache()
      .getAll()
      .map((m) => [m.state.data, m.state.variables]),
  ]);
}

describe('routing: notification routes', () => {
  it('lists routes, keeps the tab and the query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.alertRouting(), roles: ['viewer'] });
    const grid = await screen.findByRole('grid', { name: 'Notification routes' });
    await waitFor(() => expect(within(grid).getByText('paging-oncall')).toBeInTheDocument());
    const create = screen.getByRole('button', { name: 'New route' });
    expect(create).toBeDisabled();
    expect(create.getAttribute('title')).toMatch(/^Your roles do not include/);

    await user.click(screen.getByRole('tab', { name: 'Suppressions' }));
    expect(search(router).get('tab')).toBe('suppressions');
    expect(await screen.findByRole('grid', { name: 'Suppressions' })).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Known scanners' }));
    expect(search(router).get('tab')).toBe('scanners');
    const input = await screen.findByRole('combobox', { name: 'Known scanners query' });
    await user.type(input, 'network:198.51.100.7');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(search(router).get('q')).toBe('network:198.51.100.7');
  });

  it('creates a route: refuses a bad name, then saves', async () => {
    const user = userEvent.setup();
    // The server only takes an enabled route under the name of a worker destination, so the
    // one for chat is removed first and made again.
    const runtime = testRuntime({ roles: ['detection'] });
    const before = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const chat = before.find((r) => r.spec.name === 'chat-soc');
    if (!chat) throw new Error('no route');
    await runtime.transport.call('deleteNotificationRoute', {
      path: { id: chat.id },
      ifMatch: chat.meta.etag,
    });
    renderApp({ path: `${paths.alertRouting('routes')}&new=1`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'New notification route' });
    const name = within(dialog).getByRole('textbox', { name: /^Name/ });
    await user.type(name, 'Bad Name');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await within(dialog).findByText(/1–64 characters/)).toBeInTheDocument();
    await user.clear(name);
    await user.type(name, 'chat-soc');
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Channel' }), 'chat');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('Route created')).toBeInTheDocument();
    const grid = screen.getByRole('grid', { name: 'Notification routes' });
    expect(await within(grid).findByText('chat-soc')).toBeInTheDocument();
  });

  it('says so when the route changed meanwhile (412), and deletes after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const chat = routes.find((r) => r.spec.name === 'chat-soc');
    if (!chat) throw new Error('no route');
    renderApp({ path: `${paths.alertRouting('routes')}&edit=${chat.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    await runtime.transport.call('replaceNotificationRoute', {
      path: { id: chat.id },
      body: { ...chat.spec, min_severity: 'critical' },
      ifMatch: chat.meta.etag,
    });
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/changed since it was opened/)).toBeInTheDocument();

    const fresh = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    await user.click(within(fresh).getByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: 'Delete this route?' });
    await user.click(within(confirm).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('Route deleted')).toBeInTheDocument();
    const after = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    expect(after.some((r) => r.id === chat.id)).toBe(false);
  });
});

describe('routing: what the server cannot apply', () => {
  it('does not offer a save the server says it cannot apply', async () => {
    const runtime = testRuntime({ roles: ['detection'], unconfigured: ['live_alert_config'] });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const chat = routes.find((r) => r.spec.name === 'chat-soc');
    if (!chat) throw new Error('no route');
    renderApp({ path: `${paths.alertRouting('routes')}&edit=${chat.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    await waitFor(() =>
      expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled(),
    );
    expect(dialog).toHaveTextContent('nothing was stored');
    // Deleting a route is not refused: only the writes the engine would have to apply.
    expect(within(dialog).getByRole('button', { name: 'Delete' })).toBeEnabled();
  });

  it('does not offer the refused save again when the dialog is opened again', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({
      roles: ['detection'],
      unconfigured: ['live_alert_config'],
      noCapabilityList: true,
    });
    const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
    const chat = routes.find((r) => r.spec.name === 'chat-soc');
    if (!chat) throw new Error('no route');
    const call = vi.spyOn(runtime.transport, 'call');
    const { router } = renderApp({
      path: `${paths.alertRouting('routes')}&edit=${chat.id}`,
      runtime,
    });
    const dialog = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(
      await within(dialog).findByText(/Not configured|nothing was stored/),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await act(() => router.navigate(`${paths.alertRouting('routes')}&edit=${chat.id}`));
    const again = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    expect(within(again).getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(again).toHaveTextContent('nothing was stored');
    expect(call.mock.calls.filter(([id]) => id === 'replaceNotificationRoute')).toHaveLength(1);
  });
});

describe('routing: webhooks', () => {
  it('tells a non-administrator who manages webhooks', async () => {
    renderApp({ path: paths.alertRouting('webhooks'), roles: ['detection'] });
    expect(await screen.findByText('Webhooks are managed by administrators')).toBeInTheDocument();
  });

  it('lists webhooks with hostile names as text', async () => {
    renderApp({ path: paths.alertRouting('webhooks'), roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Webhooks' });
    await waitFor(() =>
      expect(within(grid).getByText(`Imported: ${HOSTILE.attribute}`)).toBeInTheDocument(),
    );
    expectInert();
  });

  it('shows the signing secret once and never caches it', async () => {
    const user = userEvent.setup();
    const { queryClient } = renderApp({
      path: `${paths.alertRouting('webhooks')}&new=1`,
      roles: ['admin'],
    });
    const dialog = await screen.findByRole('dialog', { name: 'New webhook' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Ticketing');
    const url = within(dialog).getByRole('textbox', { name: 'Receiver URL' });
    await user.clear(url);
    await user.type(url, 'http://user:pw@hooks.example/x');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await within(dialog).findByText(/https URL without credentials/)).toBeInTheDocument();
    await user.clear(url);
    await user.type(url, 'https://hooks.example/x');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));

    const secretDialog = await screen.findByRole('dialog', { name: 'Signing secret' });
    const secret = within(secretDialog).getByLabelText('Secret').textContent ?? '';
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(cacheText(queryClient)).not.toContain(secret);
    const grid = screen.getByRole('grid', { name: 'Webhooks' });
    expect(await within(grid).findByText('Ticketing')).toBeInTheDocument();
    expect(cacheText(queryClient)).not.toContain(secret);

    await user.click(within(secretDialog).getByRole('button', { name: 'Done' }));
    expect(screen.queryByText(secret)).toBeNull();
  });

  it('rotates the secret and sends a test only after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const hooks = (await runtime.transport.call('listWebhooks', {})).body.items;
    const soar = hooks.find((h) => h.name === 'SOAR playbooks');
    if (!soar) throw new Error('no webhook');
    const { queryClient } = renderApp({
      path: `${paths.alertRouting('webhooks')}&edit=${soar.id}`,
      runtime,
    });
    let dialog = await screen.findByRole('dialog', { name: 'Webhook SOAR playbooks' });
    await user.click(within(dialog).getByRole('button', { name: 'Send test' }));
    const confirmTest = await screen.findByRole('dialog', { name: 'Send a test delivery?' });
    expect(confirmTest).toHaveTextContent('https://hooks.soar.example/rshoney');
    await user.click(within(confirmTest).getByRole('button', { name: 'Send test' }));
    const delivery = await screen.findByRole('dialog', { name: 'Test delivery queued' });
    expect(within(delivery).getByText('RSH-Signature')).toBeInTheDocument();
    expect(within(delivery).getByText(/^v1=[0-9a-f]{64}$/)).toBeInTheDocument();
    await user.click(within(delivery).getByRole('button', { name: 'Done' }));

    dialog = await screen.findByRole('dialog', { name: 'Webhook SOAR playbooks' });
    await user.click(within(dialog).getByRole('button', { name: 'Rotate secret' }));
    const confirmRotate = await screen.findByRole('dialog', { name: 'Rotate the signing secret?' });
    await user.click(within(confirmRotate).getByRole('button', { name: 'Rotate secret' }));
    const secretDialog = await screen.findByRole('dialog', { name: 'Signing secret' });
    const secret = within(secretDialog).getByLabelText('Secret').textContent ?? '';
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(cacheText(queryClient)).not.toContain(secret);
  });

  it('deletes a webhook after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const [hook] = (await runtime.transport.call('listWebhooks', {})).body.items;
    renderApp({ path: `${paths.alertRouting('webhooks')}&edit=${hook!.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: `Webhook ${hook!.name}` });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: 'Delete this webhook?' });
    await user.click(within(confirm).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('Webhook deleted')).toBeInTheDocument();
    await expect(
      runtime.transport.call('getWebhook', { path: { id: hook!.id } }),
    ).rejects.toMatchObject({ status: 404 });
  });
});

describe('routing: suppressions, scanners, windows', () => {
  it('refuses a suppression whose filter does not parse, then creates one', async () => {
    const user = userEvent.setup();
    renderApp({ path: `${paths.alertRouting('suppressions')}&new=1`, roles: ['detection'] });
    const dialog = await screen.findByRole('dialog', { name: 'New suppression' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Lab traffic');
    await user.type(
      within(dialog).getByRole('textbox', { name: /^Alert filter/ }),
      'nosuchfield:1',
    );
    await user.type(within(dialog).getByRole('textbox', { name: 'Reason' }), 'Lab');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    const filter = within(dialog).getByRole('textbox', { name: /^Alert filter/ });
    await waitFor(() => expect(filter).toHaveAttribute('aria-invalid', 'true'));
    await user.clear(filter);
    await user.type(filter, 'source.ip:192.0.2.10');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('Suppression created')).toBeInTheDocument();
  });

  it('refuses a scanner network wider than /16', async () => {
    const user = userEvent.setup();
    renderApp({ path: `${paths.alertRouting('scanners')}&new=1`, roles: ['detection'] });
    const dialog = await screen.findByRole('dialog', { name: 'Declare a known scanner' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Organisation' }), 'Wide');
    await user.type(within(dialog).getByRole('textbox', { name: /^Networks/ }), '10.0.0.0/8');
    await user.type(within(dialog).getByRole('textbox', { name: 'Reason' }), 'Too wide');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(
      await within(dialog).findByText(/IPv4 at least \/16/, { selector: '[role="alert"]' }),
    ).toBeInTheDocument();
  });

  it('refuses a maintenance window longer than 7 days', async () => {
    const user = userEvent.setup();
    renderApp({ path: `${paths.alertRouting('windows')}&new=1`, roles: ['detection'] });
    const dialog = await screen.findByRole('dialog', { name: 'New maintenance window' });
    const end = within(dialog).getByLabelText(/^End \(UTC\)/);
    await user.clear(end);
    await user.type(end, '2027-03-01T00:00');
    await user.type(within(dialog).getByRole('textbox', { name: 'Decoys' }), 'dcy_x');
    await user.type(within(dialog).getByRole('textbox', { name: 'Reason' }), 'Long');
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    expect(
      await within(dialog).findByText('after the start, at most 7 days later'),
    ).toBeInTheDocument();
  });

  it('shows a failure state with a retry', async () => {
    const runtime = testRuntime({ roles: ['detection'] });
    const real = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
      id === 'listSuppressions'
        ? Promise.reject(new ApiError({ status: 500, code: 'internal', title: 'Internal error' }))
        : (real as (...a: unknown[]) => Promise<unknown>)(
            id,
            ...rest,
          )) as typeof runtime.transport.call);
    renderApp({ path: paths.alertRouting('suppressions'), runtime });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});

describe('A suppression list left open', () => {
  it('calls a suppression expired once its time passes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let now = TEST_NOW;
      renderApp({
        path: paths.alertRouting('suppressions'),
        roles: ['detection'],
        clock: () => now,
      });
      const grid = await screen.findByRole('grid', { name: 'Suppressions' });
      await within(grid).findByText('Red-team exercise (illustrative)');
      const row = within(grid)
        .getAllByRole('row')
        .find((r) => r.textContent?.includes('Red-team exercise (illustrative)'));
      expect(row).toHaveTextContent('Enabled');
      expect(row).not.toHaveTextContent('Expired');
      now += 6 * 24 * 3_600_000;
      await act(() => vi.advanceTimersByTimeAsync(NOW_TICK_MS));
      expect(row).toHaveTextContent('Enabled, expired');
      for (const badge of within(row as HTMLElement).getAllByText(/expired/i))
        expect(badge).toHaveAttribute('data-tone', 'neutral');
    } finally {
      vi.useRealTimers();
    }
  });
});
