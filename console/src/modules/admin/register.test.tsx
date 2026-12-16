import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '@/api/mock';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { adminPaths } from './paths';

const notifications = () => screen.getByRole('region', { name: 'Notifications' });

async function licenceOf(runtime: TestRuntime, product: string) {
  const list = await runtime.transport.call('listLicences', { query: { limit: 100 } });
  const l = list.body.items.find((x) => x.spec.product === product);
  if (!l) throw new Error(`no licence ${product}`);
  return l;
}

describe('Administration home', () => {
  it('links the sections the role opens and gives the reason for the others', async () => {
    renderApp({ path: adminPaths.home, roles: ['auditor'] });
    expect(await screen.findByRole('heading', { name: 'Administration' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Audit log' })).toHaveAttribute(
      'href',
      adminPaths.audit,
    );
    expect(screen.queryByRole('link', { name: 'API keys' })).toBeNull();
    expect(screen.getAllByText(/^Your roles do not include/).length).toBeGreaterThan(0);
  });
});

describe('Named grants', () => {
  it('filters by state in the URL and renders hostile reasons as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.grants, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Named grants' });
    await waitFor(() =>
      expect(within(grid).getByText(/CASE-212: check reuse/)).toBeInTheDocument(),
    );
    expect(within(grid).queryByText(/Granted by mistake/)).toBeNull();
    await user.selectOptions(screen.getByRole('combobox', { name: 'State' }), 'any');
    expect(new URLSearchParams(router.state.location.search).get('state')).toBe('any');
    expect(await within(grid).findByText(/Granted by mistake/)).toBeInTheDocument();
    expect(within(grid).getByText(new RegExp(HOSTILE.bidiFileName))).toBeInTheDocument();
  });

  it('grants access and opens the grant, then revokes it after confirmation', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.grants, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Grant access' }));
    const dialog = screen.getByRole('dialog', { name: 'Grant access' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Who/ }), 'dev-intel.analyst');
    await user.type(within(dialog).getByRole('textbox', { name: /^Reason/ }), 'CASE-301 review');
    await user.click(within(dialog).getByRole('button', { name: 'Grant' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/grants\/grt_/));
    expect(
      await screen.findByRole('heading', {
        name: 'credentials.cleartext for user:dev-intel.analyst',
      }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Revoke this grant?' })).getByRole('button', {
        name: 'Revoke grant',
      }),
    );
    expect(await within(notifications()).findByText('Grant revoked')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Revoke' })).toHaveAttribute(
        'title',
        'Already revoked',
      ),
    );
  });

  it('shows the refusal of a grant to oneself', async () => {
    const user = userEvent.setup();
    renderApp({ path: adminPaths.grants, roles: ['admin'], name: 'Grant Admin' });
    await user.click(await screen.findByRole('button', { name: 'Grant access' }));
    const dialog = screen.getByRole('dialog', { name: 'Grant access' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Who/ }), 'dev-grant.admin');
    await user.type(within(dialog).getByRole('textbox', { name: /^Reason/ }), 'Self service');
    await user.click(within(dialog).getByRole('button', { name: 'Grant' }));
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Grant access' })).toBeInTheDocument();
  });
});

describe('Licences', () => {
  it('lists licences with the search in the URL and hostile values as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.licences, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Licences' });
    await waitFor(() => expect(within(grid).getByText('Webmail server')).toBeInTheDocument());
    expect(within(grid).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(document.querySelector('img[src="x"]')).toBeNull();
    await user.type(screen.getByRole('textbox', { name: 'Search licences' }), 'Webmail');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(new URLSearchParams(router.state.location.search).get('q')).toBe('Webmail');
    await waitFor(() => expect(within(grid).queryByText('Edge VPN appliance')).toBeNull());
  });

  it('registers a licence, refusing a malformed digest before sending it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.licences, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Register licence' }));
    const dialog = screen.getByRole('dialog', { name: 'Register a licence' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Vendor/ }), 'Example Vendor');
    await user.type(within(dialog).getByRole('textbox', { name: /^Product/ }), 'File server');
    await user.type(
      within(dialog).getByRole('textbox', { name: /^Entitlement reference/ }),
      'CTR-2026-044',
    );
    const digests = within(dialog).getByRole('textbox', { name: /^Image digests/ });
    await user.type(digests, 'not-a-digest');
    expect(within(dialog).getByRole('button', { name: 'Register' })).toBeDisabled();
    await user.clear(digests);
    await user.type(digests, 'a'.repeat(64));
    await user.click(within(dialog).getByRole('button', { name: 'Register' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/licences\/lic_/));
    expect(
      await screen.findByRole('heading', { name: 'Example Vendor File server' }),
    ).toBeInTheDocument();
  });

  it('reloads a licence that changed after it was loaded (412), and deletes after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const l = await licenceOf(runtime, 'Webmail server');
    const { router } = renderApp({ path: adminPaths.licence(l.id), runtime });
    expect(
      await screen.findByRole('heading', { name: 'Example Mail Systems Webmail server' }),
    ).toBeInTheDocument();
    await runtime.transport.call('replaceLicence', {
      path: { id: l.id },
      ifMatch: l.meta.etag,
      body: { ...l.spec, note: 'Renewed' },
    });
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('The licence changed')).toBeInTheDocument();
    expect(await screen.findByText('Renewed')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Delete this licence?' })).getByRole('button', {
        name: 'Delete',
      }),
    );
    await waitFor(() => expect(router.state.location.pathname).toBe(adminPaths.licences));
  });

  it('disables changes for a role without administration', async () => {
    renderApp({ path: adminPaths.licences, roles: ['auditor'] });
    const add = await screen.findByRole('button', { name: 'Register licence' });
    expect(add).toBeDisabled();
    expect(add.getAttribute('title')).toMatch(/^Your roles do not include/);
  });
});

describe('Backups', () => {
  it('lists backups with the state in the URL; notes render as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.backups, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Backups' });
    await waitFor(() => expect(within(grid).getByText('Weekly full backup')).toBeInTheDocument());
    expect(grid.textContent).toContain('[2J');
    await user.selectOptions(screen.getByRole('combobox', { name: 'State' }), 'failed');
    expect(new URLSearchParams(router.state.location.search).get('state')).toBe('failed');
    await waitFor(() => expect(within(grid).queryByText('Weekly full backup')).toBeNull());
  });

  it('starts a backup (202) and opens its record', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: adminPaths.backups, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Start backup' }));
    const dialog = screen.getByRole('dialog', { name: 'Start a backup' });
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: 'Scope' }),
      'configuration',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Start' }));
    expect(await within(notifications()).findByText('Backup queued')).toBeInTheDocument();
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/backups\/bak_/));
    expect(
      await screen.findByRole('heading', { name: 'Backup: Configuration' }),
    ).toBeInTheDocument();
  });

  it('reports that a backup is already running', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    renderApp({ path: adminPaths.backups, runtime });
    await user.click(await screen.findByRole('button', { name: 'Start backup' }));
    await runtime.transport.call('startBackup', { body: { scope: 'full', note: null } });
    const dialog = screen.getByRole('dialog', { name: 'Start a backup' });
    await user.click(within(dialog).getByRole('button', { name: 'Start' }));
    expect(await within(notifications()).findByText('Backup not started')).toBeInTheDocument();
  });
});
