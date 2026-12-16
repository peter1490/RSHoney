import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { HOSTILE } from '@/api/mock';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { adminPaths } from './paths';

const notifications = () => screen.getByRole('region', { name: 'Notifications' });

async function setNumber(label: RegExp, value: string) {
  const user = userEvent.setup();
  const input = screen.getByRole('spinbutton', { name: label });
  await user.clear(input);
  await user.type(input, value);
}

async function changeWhere(
  runtime: TestRuntime,
  pick: (c: { change: { kind: string }; status: string }) => boolean,
) {
  const list = await runtime.transport.call('listAdminChanges', { query: { limit: 100 } });
  const c = list.body.items.find(pick);
  if (!c) throw new Error('no such change');
  return c;
}

async function integrationNamed(runtime: TestRuntime, name: string) {
  const list = await runtime.transport.call('listIntegrations', { query: { limit: 100 } });
  const i = list.body.items.find((x) => x.name === name);
  if (!i) throw new Error(`no integration ${name}`);
  return i;
}

describe('Retention', () => {
  it('saves a longer period with If-Match after a confirmation', async () => {
    const user = userEvent.setup();
    renderApp({ path: adminPaths.retention, roles: ['admin'] });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    await setNumber(/Packet captures and payloads/, '60');
    await user.click(screen.getByRole('button', { name: 'Save retention' }));
    const dialog = screen.getByRole('dialog', { name: 'Save retention?' });
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('Retention saved')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('spinbutton', { name: /Packet captures and payloads/ })).toHaveValue(
        60,
      ),
    );
  });

  it('warns that shortening deletes data, and routes a below-floor change to a second administrator', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.retention, roles: ['admin'] });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    await setNumber(/Packet captures and payloads/, '20');
    expect(screen.getByText(/Below the documented floor/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save retention' }));
    const dialog = screen.getByRole('dialog', { name: 'Shorten retention?' });
    expect(within(dialog).getByText(/deleted and cannot be recovered/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Shorten and delete' }));

    await user.click(
      await screen.findByRole('button', { name: 'Request from a second administrator' }),
    );
    const request = screen.getByRole('dialog', { name: 'Request a retention change' });
    await user.type(within(request).getByRole('textbox', { name: /Reason/ }), 'Privacy review');
    await user.click(within(request).getByRole('button', { name: 'Request change' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/changes\/apv_/));
    expect(
      await screen.findByRole('table', { name: 'Current and requested settings' }),
    ).toBeInTheDocument();
  });

  it('reloads when the settings changed after they were loaded (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    renderApp({ path: adminPaths.retention, runtime });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    const cur = await runtime.transport.call('getRetention');
    await runtime.transport.call('replaceRetention', {
      ifMatch: cur.body.etag,
      body: { ...cur.body.settings, staging_days: 2 },
    });
    await setNumber(/Packet captures and payloads/, '60');
    await user.click(screen.getByRole('button', { name: 'Save retention' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Save retention?' })).getByRole('button', {
        name: 'Save',
      }),
    );
    expect(
      await within(notifications()).findByText('Retention changed meanwhile'),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('spinbutton', { name: /^Staging/ })).toHaveValue(2),
    );
  });
});

describe('Admin changes', () => {
  it('lists changes with the status in the URL and hostile reasons as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.changes, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Administrative changes' });
    await waitFor(() =>
      expect(within(grid).getByText(new RegExp('SIEM migration window'))).toBeInTheDocument(),
    );
    expect(document.querySelector('img[src="x"]')).toBeNull();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'rejected');
    expect(new URLSearchParams(router.state.location.search).get('status')).toBe('rejected');
    await waitFor(() => expect(within(grid).queryByText(/SIEM migration window/)).toBeNull());
  });

  it('refuses self-approval in the controls, then a second administrator approves and executes', async () => {
    const mine = testRuntime({ roles: ['admin'], name: 'Second Admin' });
    const c = await changeWhere(
      mine,
      (x) => x.change.kind === 'retention' && x.status === 'pending',
    );
    const first = renderApp({ path: adminPaths.change(c.id), runtime: mine });
    const decision = await screen.findByRole('group', { name: 'Decision' });
    const approve = within(decision).getByRole('button', { name: 'Approve' });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute(
      'title',
      'You requested this change: a second person must decide it',
    );
    expect(within(decision).getByRole('button', { name: 'Withdraw' })).toBeEnabled();
    const diff = screen.getByRole('table', { name: 'Current and requested settings' });
    await waitFor(() => {
      const row = within(diff).getByRole('row', { name: /captures_days/ });
      expect(within(row).getByText('30')).toBeInTheDocument();
      expect(within(row).getByText('14')).toBeInTheDocument();
    });
    first.unmount();

    const user = userEvent.setup();
    const other = testRuntime({ roles: ['admin'], name: 'Ops Admin' });
    renderApp({ path: adminPaths.change(c.id), runtime: other });
    // The other runtime has its own mock world: the same seed gives the same change.
    const panel = await screen.findByRole('group', { name: 'Decision' });
    await user.click(within(panel).getByRole('button', { name: 'Approve' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Approve this change?' })).getByRole('button', {
        name: 'Approve',
      }),
    );
    expect(await within(notifications()).findByText('Approved')).toBeInTheDocument();
    await waitFor(() =>
      expect(within(panel).getByRole('button', { name: 'Execute' })).toBeEnabled(),
    );
    await user.click(within(panel).getByRole('button', { name: 'Execute' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Execute this change now?' })).getByRole('button', {
        name: 'Execute',
      }),
    );
    expect(await within(notifications()).findByText('Executed')).toBeInTheDocument();
    const after = await other.transport.call('getRetention');
    expect(after.body.settings.captures_days).toBe(14);
    expect(after.body.approval).toBe(c.id);
  });

  it('warns about a stale change and reports the failed execution', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'], name: 'Ops Admin' });
    const c = await changeWhere(
      runtime,
      (x) => x.change.kind === 'sso_settings' && x.status === 'approved',
    );
    renderApp({ path: adminPaths.change(c.id), runtime });
    expect(await screen.findByText(/The object changed since the request/)).toBeInTheDocument();
    const panel = screen.getByRole('group', { name: 'Decision' });
    await user.click(within(panel).getByRole('button', { name: 'Execute' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Execute this change now?' })).getByRole('button', {
        name: 'Execute',
      }),
    );
    expect(await within(notifications()).findByText('Execution failed')).toBeInTheDocument();
    expect(
      within(notifications()).getByText(/not applied\. File a new request/),
    ).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText('Failed').length).toBeGreaterThan(0));
  });
});

describe('Integrations', () => {
  it('lists integrations with the kind in the URL and hostile names as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.integrations, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Integrations' });
    await waitFor(() => expect(within(grid).getByText('SIEM intake')).toBeInTheDocument());
    expect(within(grid).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(document.querySelector('img[src="x"]')).toBeNull();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Kind' }), 'chat');
    expect(new URLSearchParams(router.state.location.search).get('kind')).toBe('chat');
    await waitFor(() => expect(within(grid).queryByText('SIEM intake')).toBeNull());
    expect(within(grid).getByText('SOC chat channel')).toBeInTheDocument();
  });

  it('sends a new secret write-only and never shows or caches it', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const chat = await integrationNamed(runtime, 'SOC chat channel');
    const call = vi.spyOn(runtime.transport, 'call');
    const { queryClient } = renderApp({ path: adminPaths.integration(chat.id), runtime });
    expect(await screen.findByRole('heading', { name: 'SOC chat channel' })).toBeInTheDocument();
    expect(screen.getByText(/^Set .* by dev-second\.admin$/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    const value = 'n3w-webhook-secret-value';
    await user.type(screen.getByLabelText('New value for webhook_secret'), value);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('Integration saved')).toBeInTheDocument();

    const put = call.mock.calls.find(([id]) => id === 'replaceIntegration');
    const args = put?.[1] as { ifMatch?: string; body?: { secrets?: unknown } } | undefined;
    expect(args?.ifMatch).toBe(chat.etag);
    expect(args?.body?.secrets).toEqual({ webhook_secret: value });
    await waitFor(() => expect(screen.queryByLabelText('New value for webhook_secret')).toBeNull());
    expect(document.body.textContent).not.toContain(value);
    const cached = JSON.stringify(
      queryClient
        .getQueryCache()
        .getAll()
        .map((q) => q.state.data),
    );
    expect(cached).not.toContain(value);
  });

  it('shows the field errors of a refused endpoint', async () => {
    const user = userEvent.setup();
    renderApp({ path: adminPaths.integrations, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Add integration' }));
    const dialog = screen.getByRole('dialog', { name: 'Add an integration' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Name/ }), 'Plain intake');
    await user.type(
      within(dialog).getByRole('textbox', { name: /^Endpoint/ }),
      'http://intake.soc.example',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Add integration' }));
    const problems = await within(dialog).findByRole('alert', { name: 'Problems' });
    expect(problems).toHaveTextContent(/endpoint/);
  });

  it('routes stopping audit forwarding to a second administrator', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const siem = await integrationNamed(runtime, 'SIEM intake');
    const { router } = renderApp({ path: adminPaths.integration(siem.id), runtime });
    expect(await screen.findByText('Receives the audit log')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('checkbox', { name: 'Forward the audit log here' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await user.click(
      await screen.findByRole('button', { name: 'Request: Stop forwarding the audit log' }),
    );
    const dialog = screen.getByRole('dialog', { name: 'Request: Stop forwarding the audit log' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'SIEM migration');
    await user.click(within(dialog).getByRole('button', { name: 'Request change' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/changes\/apv_/));
  });

  it('reloads an integration that changed after it was loaded (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const t = await integrationNamed(runtime, 'Ticketing');
    renderApp({ path: adminPaths.integration(t.id), runtime });
    expect(await screen.findByRole('heading', { name: 'Ticketing' })).toBeInTheDocument();
    await runtime.transport.call('replaceIntegration', {
      path: { id: t.id },
      ifMatch: t.etag,
      body: {
        name: t.name,
        kind: t.kind,
        endpoint: t.endpoint,
        enabled: t.enabled,
        forward_audit: t.forward_audit,
        settings: { project: 'SOC2' },
        secrets: {},
      },
    });
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('The integration changed')).toBeInTheDocument();
    // The form closes: its values predate the reload and must not overwrite it.
    expect(await screen.findByText('SOC2')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
  });
});

describe('Single sign-on', () => {
  it('shows the settings read-only and says what is configured outside the console', async () => {
    renderApp({ path: adminPaths.sso, roles: ['admin'] });
    expect(await screen.findByText('https://login.soc.example/realms/soc')).toBeInTheDocument();
    const map = screen.getByRole('table', { name: 'Group to role mapping' });
    expect(within(map).getByText('soc-admins')).toBeInTheDocument();
    const note = screen.getByText(/Configured outside the console/);
    expect(within(note).getByRole('link', { name: 'Admin changes' })).toHaveAttribute(
      'href',
      adminPaths.changes,
    );
    expect(screen.queryByRole('textbox')).toBeNull();
  });

  it('is gated for a role without administration', async () => {
    renderApp({ path: adminPaths.sso, roles: ['auditor'] });
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
  });
});
