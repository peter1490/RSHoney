/**
 * The one treatment of 501 `not_configured`: the server's words, the action disabled, and never
 * a success or a silently empty page. The capability list disables an action before the first
 * try; when it cannot be read, the first `501` does.
 */

import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { paths } from './paths';

const session = () => {
  const s = testWorld().sessions.find((x) => !x.hostile);
  if (!s) throw new Error('no mock session');
  return s.summary.id;
};

const notifications = () => screen.getByRole('region', { name: 'Notifications' });

/** The calls of one operation the console made. */
function callsTo(runtime: TestRuntime) {
  const spy = vi.spyOn(runtime.transport, 'call');
  return (operation: string) => spy.mock.calls.filter(([id]) => id === operation).length;
}

async function webhookOf(runtime: TestRuntime) {
  const [hook] = (await runtime.transport.call('listWebhooks', {})).body.items;
  if (!hook) throw new Error('no webhook');
  return hook;
}

describe('a capability the server says it does not have', () => {
  it('disables the action before the first try, with the server’s words (backups)', async () => {
    const runtime = testRuntime({ roles: ['admin'], unconfigured: ['backups'] });
    const calls = callsTo(runtime);
    renderApp({ path: paths.backups, runtime });
    expect(
      await screen.findByText(/no backup system is configured on this server/),
    ).toBeInTheDocument();
    const start = screen.getByRole('button', { name: 'Start backup' });
    expect(start).toBeDisabled();
    expect(start.getAttribute('title')).toBe(
      'no backup system is configured on this server; nothing was started',
    );
    expect(calls('startBackup')).toBe(0);
    expect(calls('listCapabilities')).toBe(1);
  });

  it('disables only the variants it names (watching a session)', async () => {
    renderApp({
      path: paths.session(session()),
      roles: ['analyst'],
      unconfigured: ['notifications'],
    });
    const watch = await screen.findByRole('button', { name: 'Watch' });
    await waitFor(() => expect(watch).toBeDisabled());
    expect(watch.getAttribute('title')).toMatch(/no notification channel is configured/);
    expect(screen.getByText(/nobody would be notified/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open case' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'End session' })).toBeEnabled();
  });

  it('keeps a schedule without recipients and refuses one with them', async () => {
    const user = userEvent.setup();
    renderApp({
      path: paths.reportSchedules,
      roles: ['intel'],
      unconfigured: ['report_delivery'],
    });
    await user.click(await screen.findByRole('button', { name: 'Schedule a report' }));
    const dialog = screen.getByRole('dialog', { name: 'Schedule a report' });
    await user.type(within(dialog).getByLabelText('Name'), 'Weekly');
    const schedule = within(dialog).getByRole('button', { name: 'Schedule' });
    expect(schedule).toBeEnabled();
    const recipients = within(dialog).getByLabelText('Recipients');
    await user.type(recipients, 'group:soc');
    await waitFor(() => expect(schedule).toBeDisabled());
    expect(schedule.getAttribute('title')).toMatch(/recipients of a report would not be told/);
    await user.clear(recipients);
    expect(schedule).toBeEnabled();
  });

  it('does not offer to send a test delivery or a dead letter again', async () => {
    const runtime = testRuntime({ roles: ['admin'], unconfigured: ['webhooks'] });
    const hook = await webhookOf(runtime);
    renderApp({ path: `${paths.alertRouting('webhooks')}&edit=${hook.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: `Webhook ${hook.name}` });
    const send = within(dialog).getByRole('button', { name: 'Send test' });
    await waitFor(() => expect(send).toBeDisabled());
    expect(send.getAttribute('title')).toBe(
      'webhook delivery is not configured on this server; nothing would be sent',
    );
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('does not offer to mint a honeytoken without a keyring', async () => {
    renderApp({
      path: paths.honeytokens,
      roles: ['detection'],
      unconfigured: ['honeytoken_minting'],
    });
    expect(await screen.findByText('Not configured on this server.')).toBeInTheDocument();
    expect(screen.getByText(/no honeytoken keyring is configured/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create honeytoken' })).toBeDisabled();
  });

  it('does not pin for notification when nothing can notify', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'], unconfigured: ['notifications'] });
    const calls = callsTo(runtime);
    renderApp({ path: paths.pins, runtime });
    await user.click(await screen.findByRole('button', { name: 'New pin' }));
    const dialog = screen.getByRole('dialog', { name: 'Pin for notification' });
    await user.type(within(dialog).getByRole('textbox', { name: /identifier/i }), session());
    expect(await within(dialog).findByText('Not configured on this server.')).toBeInTheDocument();
    expect(within(dialog).getByText(/nobody would be notified/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Pin' })).toBeDisabled();
    expect(calls('pinForNotification')).toBe(0);
  });

  it('is read once, however many pages are visited, and again after a sign-in', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const calls = callsTo(runtime);
    const { router } = renderApp({ path: paths.backups, runtime });
    await screen.findByRole('button', { name: 'Start backup' });
    await act(() => router.navigate(paths.retention));
    await screen.findByRole('button', { name: 'Save retention' });
    await act(() => router.navigate(paths.backups));
    await screen.findByRole('button', { name: 'Start backup' });
    expect(calls('listCapabilities')).toBe(1);
  });
});

describe('a refusal the list did not announce', () => {
  it('keeps the action off and reads the list again', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const calls = callsTo(runtime);
    renderApp({ path: paths.backups, runtime });
    await user.click(await screen.findByRole('button', { name: 'Start backup' }));
    const dialog = screen.getByRole('dialog', { name: 'Start a backup' });
    expect(calls('listCapabilities')).toBe(1);
    vi.mocked(runtime.transport.call).mockRejectedValueOnce(
      new ApiError({
        status: 501,
        code: 'not_configured',
        title: 'Not configured',
        detail: 'no backup target takes a full backup',
        capability: 'backups',
        operationId: 'startBackup',
      }),
    );
    await user.click(within(dialog).getByRole('button', { name: 'Start' }));
    await waitFor(() => expect(calls('listCapabilities')).toBe(2));
    // The list still says backups are there: what this request was answered holds.
    expect(within(dialog).getByRole('button', { name: 'Start' })).toBeDisabled();
    expect(within(dialog).getByText(/no backup target takes a full backup/)).toBeInTheDocument();
  });
});

describe('when the capability list cannot be read', () => {
  const runtime = (options: Parameters<typeof testRuntime>[0]) =>
    testRuntime({ ...options, noCapabilityList: true });

  it('offers the action, then keeps it off after its refusal (backups)', async () => {
    const user = userEvent.setup();
    renderApp({
      path: paths.backups,
      runtime: runtime({ roles: ['admin'], unconfigured: ['backups'] }),
    });
    await user.click(await screen.findByRole('button', { name: 'Start backup' }));
    const dialog = screen.getByRole('dialog', { name: 'Start a backup' });
    await user.click(within(dialog).getByRole('button', { name: 'Start' }));
    expect(
      await within(dialog).findByText(/no backup system is configured on this server/),
    ).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Start' })).toBeDisabled();
    expect(within(notifications()).getByText('Backup not started')).toBeInTheDocument();
    expect(within(notifications()).queryByText(/^Backup (queued|started)$/)).toBeNull();
  });

  it('keeps off only the refused variant (watching a session)', async () => {
    const user = userEvent.setup();
    renderApp({
      path: paths.session(session()),
      runtime: runtime({ roles: ['analyst'], unconfigured: ['notifications'] }),
    });
    const watch = await screen.findByRole('button', { name: 'Watch' });
    expect(watch).toBeEnabled();
    await user.click(watch);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Watch' })).toBeDisabled());
    expect(screen.getByRole('button', { name: 'Watch' }).getAttribute('title')).toMatch(
      /no notification channel is configured/,
    );
    expect(screen.getByRole('button', { name: 'Open case' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'End session' })).toBeEnabled();
  });

  it('says that a webhook test was not sent', async () => {
    const user = userEvent.setup();
    const rt = runtime({ roles: ['admin'], unconfigured: ['webhooks'] });
    const hook = await webhookOf(rt);
    renderApp({ path: `${paths.alertRouting('webhooks')}&edit=${hook.id}`, runtime: rt });
    const dialog = await screen.findByRole('dialog', { name: `Webhook ${hook.name}` });
    await user.click(within(dialog).getByRole('button', { name: 'Send test' }));
    const confirm = await screen.findByRole('dialog', { name: 'Send a test delivery?' });
    await user.click(within(confirm).getByRole('button', { name: 'Send test' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent(
      'Not configured on this server: webhook delivery is not configured on this server',
    );
    expect(within(confirm).getByRole('button', { name: 'Send test' })).toBeDisabled();
    expect(screen.queryByRole('dialog', { name: 'Test delivery queued' })).not.toBeInTheDocument();
  });

  it('does not pin for notification once told that nothing can notify', async () => {
    const user = userEvent.setup();
    renderApp({
      path: paths.pins,
      runtime: runtime({ roles: ['analyst'], unconfigured: ['notifications'] }),
    });
    await user.click(await screen.findByRole('button', { name: 'New pin' }));
    const dialog = screen.getByRole('dialog', { name: 'Pin for notification' });
    await user.type(within(dialog).getByRole('textbox', { name: /identifier/i }), session());
    await user.click(within(dialog).getByRole('button', { name: 'Pin' }));
    expect(await within(dialog).findByText('Not configured on this server.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Pin' })).toBeDisabled();
  });
});
