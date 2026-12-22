/**
 * The one treatment of 501 `not_configured`: the server's words, the action disabled, and never
 * a success or a silently empty page.
 */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { renderApp, testRuntime, testWorld } from '@/test/utils';
import { paths } from './paths';

const session = () => {
  const s = testWorld().sessions.find((x) => !x.hostile);
  if (!s) throw new Error('no mock session');
  return s.summary.id;
};

const notifications = () => screen.getByRole('region', { name: 'Notifications' });

describe('a capability the server does not have', () => {
  it('is said on the page when the API reports it up front (retention)', async () => {
    renderApp({ path: paths.retention, roles: ['admin'], unconfigured: ['retention'] });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    expect(screen.getByText('Not configured on this server.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save retention' })).toBeDisabled();
  });

  it('keeps the action off after a refusal, with the server’s words (backups)', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.backups, roles: ['admin'], unconfigured: ['backups'] });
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

  it('disables only the refused variant of an operation (watching a session)', async () => {
    const user = userEvent.setup();
    renderApp({
      path: paths.session(session()),
      roles: ['analyst'],
      unconfigured: ['notifications'],
    });
    const watch = await screen.findByRole('button', { name: 'Watch' });
    await user.click(watch);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Watch' })).toBeDisabled());
    expect(screen.getByRole('button', { name: 'Watch' }).getAttribute('title')).toMatch(
      /no notification channel is configured/,
    );
    expect(screen.getByRole('button', { name: 'Open case' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'End session' })).toBeEnabled();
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

  it('refuses a schedule only for its recipients, and takes it without them', async () => {
    const user = userEvent.setup();
    renderApp({
      path: paths.reportSchedules,
      roles: ['intel'],
      unconfigured: ['report_delivery'],
    });
    await user.click(await screen.findByRole('button', { name: 'Schedule a report' }));
    const dialog = screen.getByRole('dialog', { name: 'Schedule a report' });
    await user.type(within(dialog).getByLabelText('Name'), 'Weekly');
    const recipients = within(dialog).getByLabelText('Recipients');
    await user.type(recipients, 'group:soc');
    const schedule = within(dialog).getByRole('button', { name: 'Schedule' });
    await user.click(schedule);
    await waitFor(() => expect(schedule).toBeDisabled());
    expect(schedule.getAttribute('title')).toMatch(/recipients of a report would not be told/);
    await user.clear(recipients);
    expect(schedule).toBeEnabled();
  });

  it('says that a webhook test was not sent', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'], unconfigured: ['webhooks'] });
    const [hook] = (await runtime.transport.call('listWebhooks', {})).body.items;
    renderApp({ path: `${paths.alertRouting('webhooks')}&edit=${hook!.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: `Webhook ${hook!.name}` });
    await user.click(within(dialog).getByRole('button', { name: 'Send test' }));
    const confirm = await screen.findByRole('dialog', { name: 'Send a test delivery?' });
    await user.click(within(confirm).getByRole('button', { name: 'Send test' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent(
      'Not configured on this server: webhook delivery is not configured on this server',
    );
    expect(within(confirm).getByRole('button', { name: 'Send test' })).toBeDisabled();
    expect(screen.queryByRole('dialog', { name: 'Test delivery queued' })).not.toBeInTheDocument();
  });

  it('does not pin for notification when nothing can notify', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.pins, roles: ['analyst'], unconfigured: ['notifications'] });
    await user.click(await screen.findByRole('button', { name: 'New pin' }));
    const dialog = screen.getByRole('dialog', { name: 'Pin for notification' });
    await user.type(within(dialog).getByRole('textbox', { name: /identifier/i }), session());
    await user.click(within(dialog).getByRole('button', { name: 'Pin' }));
    expect(await within(dialog).findByText('Not configured on this server.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Pin' })).toBeDisabled();
  });
});
