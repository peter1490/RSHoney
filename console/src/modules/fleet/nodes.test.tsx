import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { fleetPaths } from './paths';

afterEach(() => {
  vi.restoreAllMocks();
});

function deception(): TestRuntime {
  return testRuntime({ roles: ['deception'] });
}

async function firstSensor(runtime: TestRuntime) {
  const res = await runtime.transport.call('listSensors', { query: { limit: 1, sort: 'name' } });
  const s = res.body.items[0];
  if (!s) throw new Error('no sensor');
  return s;
}

describe('Sensors', () => {
  it('lists sensors with the state filter in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: fleetPaths.sensors, roles: ['analyst'] });
    const grid = await screen.findByRole('grid', { name: 'Sensors' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    await user.selectOptions(screen.getByRole('combobox', { name: 'State' }), 'retired');
    await waitFor(() => expect(router.state.location.search).toMatch(/state=retired/));
    expect(await screen.findByText('No sensor')).toBeInTheDocument();
  });

  it('creates a sensor, and shows field errors when refused', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const { router } = renderApp({ path: fleetPaths.sensors, runtime });
    await user.click(await screen.findByRole('button', { name: 'New sensor' }));
    const dialog = await screen.findByRole('dialog', { name: 'New sensor' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'edge-test-1');
    await user.type(within(dialog).getByRole('textbox', { name: /Group/ }), 'eu-west');
    await user.type(within(dialog).getByRole('textbox', { name: 'Tunnel public key' }), 'key-1');
    await user.type(within(dialog).getByRole('textbox', { name: /Addresses/ }), 'not-an-ip');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByRole('alert', { name: 'Change refused' })).toHaveTextContent(
      /addresses/,
    );
    const addresses = within(dialog).getByRole('textbox', { name: /Addresses/ });
    await user.clear(addresses);
    await user.type(addresses, '2001:db8:77::1');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/\/fleet\/sensors\/sns_/));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'edge-test-1' }),
    ).toBeInTheDocument();
  });

  it('issues a credential shown once and never cached, then clears it', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const s = await firstSensor(runtime);
    const { queryClient } = renderApp({ path: fleetPaths.sensor(s.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    await user.click(within(card).getByRole('button', { name: 'Issue a credential' }));
    const issued = await within(card).findByRole('status', { name: 'Issued credential' });
    const token = within(issued).getByLabelText('Token').textContent ?? '';
    expect(token).toMatch(/^rshn_ncr_/);
    const cached = JSON.stringify([
      queryClient
        .getQueryCache()
        .getAll()
        .map((q) => q.state.data),
      queryClient
        .getMutationCache()
        .getAll()
        .map((m) => m.state.data),
    ]);
    expect(cached).not.toContain(token);
    expect(window.location.href).not.toContain(token);
    await user.click(within(issued).getByRole('button', { name: 'I stored it' }));
    expect(within(card).queryByText(token)).toBeNull();
    await waitFor(() =>
      expect(within(card).getAllByRole('button', { name: /^Revoke / }).length).toBeGreaterThan(1),
    );
  });

  it('refuses a credential lifetime past the maximum', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const s = await firstSensor(runtime);
    renderApp({ path: fleetPaths.sensor(s.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const days = within(card).getByRole('spinbutton', { name: /Lifetime/ });
    await user.clear(days);
    await user.type(days, '400');
    expect(within(card).getByRole('button', { name: 'Issue a credential' })).toBeDisabled();
  });

  it('revokes a credential with If-Match', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const s = await firstSensor(runtime);
    renderApp({ path: fleetPaths.sensor(s.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const revoke = await within(card).findByRole('button', { name: /^Revoke ncr_/ });
    const id = (revoke.getAttribute('aria-label') ?? '').replace('Revoke ', '');
    await user.click(revoke);
    const dialog = await screen.findByRole('dialog', { name: `Revoke ${id}` });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() => expect(within(card).getByText(/^Revoked/)).toBeInTheDocument());
  });

  it('reports a credential revoked meanwhile (412) instead of revoking it twice', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const s = await firstSensor(runtime);
    const issued = await runtime.transport.call('issueSensorCredential', {
      path: { id: s.id },
      body: { ttl_days: 10 },
    });
    renderApp({ path: fleetPaths.sensor(s.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const button = await within(card).findByRole('button', { name: `Revoke ${issued.body.id}` });
    const list = await runtime.transport.call('listNodeCredentials', {
      query: { q: `id:${issued.body.id}` },
    });
    const row = list.body.items[0];
    if (!row) throw new Error('credential not listed');
    await runtime.transport.call('revokeNodeCredential', {
      path: { id: row.id },
      ifMatch: row.etag,
    });
    await user.click(button);
    const dialog = await screen.findByRole('dialog', { name: `Revoke ${issued.body.id}` });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/changed since you loaded/);
  });

  it('hides credentials from a role that cannot list them, with the reason', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const s = await firstSensor(runtime);
    renderApp({ path: fleetPaths.sensor(s.id), runtime });
    expect(await screen.findByText('Credentials are not shown to your roles')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Issue a credential' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Edit' })).toHaveAttribute(
      'title',
      expect.stringMatching(/role/i),
    );
  });
});

describe('Credential rotation', () => {
  /** A fresh credential of the first sensor, never rotated. */
  async function freshCredential(runtime: TestRuntime) {
    const s = await firstSensor(runtime);
    const issued = await runtime.transport.call('issueSensorCredential', {
      path: { id: s.id },
      body: { ttl_days: 30 },
    });
    return { sensor: s, id: issued.body.id };
  }

  async function credentialRow(runtime: TestRuntime, id: string) {
    const list = await runtime.transport.call('listNodeCredentials', { query: { q: `id:${id}` } });
    const row = list.body.items[0];
    if (!row) throw new Error(`credential ${id} not listed`);
    return row;
  }

  it('rotates a credential: states the overlap, shows the new token once, never caches it', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const { sensor, id } = await freshCredential(runtime);
    const { queryClient } = renderApp({ path: fleetPaths.sensor(sensor.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    await user.click(await within(card).findByRole('button', { name: `Rotate ${id}` }));
    const dialog = await screen.findByRole('dialog', { name: `Rotate ${id}` });
    expect(within(dialog).getByLabelText('Overlap')).toHaveTextContent(
      /keeps working for 1 h 00 min/,
    );
    const overlap = within(dialog).getByRole('spinbutton', { name: /Overlap/ });
    await user.clear(overlap);
    await user.type(overlap, '30');
    expect(within(dialog).getByLabelText('Overlap')).toHaveTextContent(
      /keeps working for 30 min 00 s/,
    );
    await user.click(within(dialog).getByRole('button', { name: 'Rotate' }));

    const issued = await screen.findByRole('status', { name: 'Issued credential' });
    expect(issued).toHaveTextContent(`It replaces ${id}`);
    const token = within(issued).getByLabelText('Token').textContent ?? '';
    expect(token).toMatch(/^rshn_ncr_/);
    const newId = /Credential (\S+),/.exec(issued.textContent ?? '')?.[1] ?? '';
    expect(newId).not.toBe('');
    const cached = JSON.stringify([
      queryClient
        .getQueryCache()
        .getAll()
        .map((q) => q.state.data),
      queryClient
        .getMutationCache()
        .getAll()
        .map((m) => m.state.data),
    ]);
    expect(cached).not.toContain(token);
    expect(window.location.href).not.toContain(token);

    await user.click(within(issued).getByRole('button', { name: 'I stored it' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.queryByText(token)).toBeNull();
    const old = await credentialRow(runtime, id);
    expect(old.replaced_by).toBe(newId);
    const table = within(card).getByRole('table', { name: 'Node credentials' });
    const newRow = (await within(table).findByRole('button', { name: `Rotate ${newId}` })).closest(
      'tr',
    );
    const oldRow = within(table)
      .getByRole('button', { name: `Rotate ${id}` })
      .closest('tr');
    if (!oldRow || !newRow) throw new Error('rows missing');
    expect(oldRow).toHaveTextContent(`Replaced by ${newId}`);
    expect(oldRow).toHaveTextContent(/Overlap until/);
    expect(newRow).toHaveTextContent(`Replaces ${id}`);
    const again = within(oldRow).getByRole('button', { name: `Rotate ${id}` });
    expect(again).toBeDisabled();
    expect(again).toHaveAttribute('title', expect.stringMatching(/Already rotated once/));
    expect(within(newRow).getByRole('button', { name: `Rotate ${newId}` })).toBeEnabled();
  });

  it('disables rotation of a revoked credential, and of an overlap past seven days', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const { sensor, id } = await freshCredential(runtime);
    const second = await runtime.transport.call('issueSensorCredential', {
      path: { id: sensor.id },
      body: { ttl_days: 30 },
    });
    const row = await credentialRow(runtime, id);
    await runtime.transport.call('revokeNodeCredential', { path: { id }, ifMatch: row.etag });
    renderApp({ path: fleetPaths.sensor(sensor.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const revoked = await within(card).findByRole('button', { name: `Rotate ${id}` });
    expect(revoked).toBeDisabled();
    expect(revoked).toHaveAttribute('title', expect.stringMatching(/^Revoked/));

    await user.click(within(card).getByRole('button', { name: `Rotate ${second.body.id}` }));
    const dialog = await screen.findByRole('dialog', { name: `Rotate ${second.body.id}` });
    const overlap = within(dialog).getByRole('spinbutton', { name: /Overlap/ });
    await user.clear(overlap);
    await user.type(overlap, '20000');
    expect(within(dialog).getByRole('button', { name: 'Rotate' })).toBeDisabled();
    expect(within(dialog).getByText(/A whole number from 0 to 10080/)).toBeInTheDocument();
  });

  it('shows the refusal of a credential rotated meanwhile (412) and no token', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const { sensor, id } = await freshCredential(runtime);
    renderApp({ path: fleetPaths.sensor(sensor.id), runtime });
    const card = await screen.findByRole('region', { name: 'Credentials' });
    const button = await within(card).findByRole('button', { name: `Rotate ${id}` });
    const row = await credentialRow(runtime, id);
    await runtime.transport.call('rotateNodeCredential', {
      path: { id },
      ifMatch: row.etag,
      body: {},
    });
    await user.click(button);
    const dialog = await screen.findByRole('dialog', { name: `Rotate ${id}` });
    await user.click(within(dialog).getByRole('button', { name: 'Rotate' }));
    expect(
      await within(dialog).findByRole('alert', { name: 'Rotation refused' }),
    ).toHaveTextContent(/changed since you loaded/);
    expect(screen.queryByRole('status', { name: 'Issued credential' })).toBeNull();
  });
});

describe('Node credentials page', () => {
  it('lists every credential with its node and the kind filter in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: fleetPaths.credentials, roles: ['deception'] });
    const table = await screen.findByRole('table', { name: 'Node credentials' });
    await waitFor(() => expect(within(table).getAllByRole('row').length).toBeGreaterThan(3));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Node kind' }), 'farm_node');
    await waitFor(() => expect(router.state.location.search).toMatch(/kind=farm_node/));
    await waitFor(() => {
      const rows = within(table).getAllByRole('row').slice(1);
      for (const r of rows) expect(r).toHaveTextContent(/Farm node/);
    });
  });
});

describe('Farm nodes', () => {
  it('opens a farm node with its health and issues its credential', async () => {
    const user = userEvent.setup();
    renderApp({ path: fleetPaths.farmNodes, roles: ['deception'] });
    const grid = await screen.findByRole('grid', { name: 'Farm nodes' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(4));
    await user.click(within(grid).getByText('farm-2'));
    expect(await screen.findByRole('heading', { level: 1, name: 'farm-2' })).toBeInTheDocument();
    expect(await screen.findByRole('region', { name: 'Health' })).toHaveTextContent('Lagging');
    const card = screen.getByRole('region', { name: 'Credentials' });
    await user.click(within(card).getByRole('button', { name: 'Issue a credential' }));
    expect(
      await within(card).findByRole('status', { name: 'Issued credential' }),
    ).toBeInTheDocument();
  });

  it('edits a farm node and refuses a stale edit', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    renderApp({ path: fleetPaths.farmNode('farm-3'), runtime });
    await screen.findByRole('heading', { level: 1, name: 'farm-3' });
    const cur = await runtime.transport.call('getFarmNode', { path: { id: 'farm-3' } });
    await runtime.transport.call('replaceFarmNode', {
      path: { id: 'farm-3' },
      body: { ...cur.body.spec, max_sessions: 7 },
      ifMatch: cur.body.meta.etag,
    });
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /Edit farm-3/ });
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/changed since you loaded/);
  });
});

describe('Twin pools', () => {
  it('lists pools, creates one and opens it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: fleetPaths.twinPools, roles: ['deception'] });
    const grid = await screen.findByRole('grid', { name: 'Twin pools' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(3));
    await user.click(screen.getByRole('button', { name: 'New twin pool' }));
    const dialog = await screen.findByRole('dialog', { name: 'New twin pool' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'linux-db');
    await user.type(within(dialog).getByRole('textbox', { name: 'Image' }), 'images/linux-db.img');
    const sha = within(dialog).getByRole('textbox', { name: 'Image SHA-256' });
    await user.type(sha, 'abc');
    expect(within(dialog).getByText(/64 lower-case hexadecimal/)).toBeInTheDocument();
    await user.clear(sha);
    await user.type(sha, 'a'.repeat(64));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(fleetPaths.twinPool('linux-db')),
    );
    expect(await screen.findByRole('heading', { level: 1, name: 'linux-db' })).toBeInTheDocument();
  });
});
