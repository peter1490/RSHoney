import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type { DecoyView } from '@/api/schemas';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { fleetPaths } from './paths';

afterEach(() => {
  vi.restoreAllMocks();
});

async function decoys(runtime: TestRuntime, q?: string): Promise<DecoyView[]> {
  const res = await runtime.transport.call('listDecoys', { query: { q, limit: 500 } });
  return res.body.items;
}

async function decoyWhere(
  runtime: TestRuntime,
  test: (d: DecoyView) => boolean,
  label: string,
): Promise<DecoyView> {
  const d = (await decoys(runtime)).find(test);
  if (!d) throw new Error(`no mock decoy: ${label}`);
  return d;
}

function deception(): TestRuntime {
  return testRuntime({ roles: ['deception'] });
}

/** Nothing attacker-controlled became markup or a link target. */
function expectInert() {
  expect(document.querySelector('img, script, iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

function failing(runtime: TestRuntime, op: string) {
  const real = runtime.transport.call.bind(runtime.transport);
  vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
    id === op
      ? Promise.reject(new ApiError({ status: 503, code: 'unavailable', title: 'Unavailable' }))
      : (real as (...a: unknown[]) => unknown)(id, ...rest)) as typeof runtime.transport.call);
}

describe('Decoys list', () => {
  it('lists decoys with lifecycle, exposure and burn status; hostile names stay text', async () => {
    renderApp({ path: fleetPaths.decoys, roles: ['deception'] });
    const grid = await screen.findByRole('grid', { name: 'Decoys' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(5));
    expect(within(grid).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(within(grid).getAllByText('Active').length).toBeGreaterThan(0);
    expectInert();
  });

  it('keeps the filters in the URL and sends them to the API', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `${fleetPaths.decoys}?range=7d`, roles: ['deception'] });
    const grid = await screen.findByRole('grid', { name: 'Decoys' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(5));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Lifecycle' }), 'draft');
    await waitFor(() => expect(router.state.location.search).toMatch(/lifecycle=draft/));
    expect(router.state.location.search).toMatch(/range=7d/);
    await waitFor(() => {
      const rows = within(grid).getAllByRole('row').slice(1);
      expect(rows.length).toBeGreaterThan(0);
      for (const r of rows) expect(r).toHaveTextContent('Draft');
    });
  });

  it('filters by burn status through the health report', async () => {
    const runtime = deception();
    const health = await runtime.transport.call('getFleetHealth');
    const burned = health.body.decoys.filter((d) => d.burn === 'burned');
    expect(burned.length).toBeGreaterThan(0);
    renderApp({ path: `${fleetPaths.decoys}?burn=burned`, runtime });
    const grid = await screen.findByRole('grid', { name: 'Decoys' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(burned.length + 1));
  });

  it('ignores an unknown filter value from the URL', async () => {
    renderApp({
      path: `${fleetPaths.decoys}?lifecycle=${encodeURIComponent(HOSTILE.filterInjection)}`,
      roles: ['deception'],
    });
    const grid = await screen.findByRole('grid', { name: 'Decoys' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(5));
    expect(screen.queryByRole('alert', { name: 'Query errors' })).toBeNull();
  });

  it('disables "New decoy" with the reason when the role cannot create decoys', async () => {
    renderApp({ path: fleetPaths.decoys, roles: ['analyst'] });
    const button = await screen.findByRole('button', { name: 'New decoy' });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', expect.stringMatching(/role/i));
  });

  it('shows a failure state with a retry', async () => {
    const runtime = deception();
    failing(runtime, 'listDecoys');
    renderApp({ path: fleetPaths.decoys, runtime });
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});

describe('Decoy page', () => {
  it('shows placement, persona, profiles, health and links to its sessions', async () => {
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'active', 'active');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    expect(
      await screen.findByRole('heading', { level: 1, name: d.spec.name ?? d.id }),
    ).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Placement' })).toHaveTextContent(
      d.spec.sensor_group,
    );
    const profile = d.spec.profiles[0]?.profile ?? '';
    expect(await screen.findByRole('link', { name: profile })).toBeInTheDocument();
    const sessions = screen.getByRole('link', { name: 'Sessions on this decoy' });
    expect(sessions.getAttribute('href')).toMatch(/^\/sessions\?q=decoy%3A/);
    const persona = await screen.findByRole('region', { name: 'Persona' });
    await waitFor(() => expect(within(persona).getAllByRole('link').length).toBe(1));
  });

  it('renders hostile labels as text', async () => {
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.name === HOSTILE.markup, 'hostile');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    expect(
      await screen.findByRole('heading', { level: 1, name: HOSTILE.markup }),
    ).toBeInTheDocument();
    expect(screen.getByText(HOSTILE.scriptUrl)).toBeInTheDocument();
    expect(screen.getByText(HOSTILE.attribute)).toBeInTheDocument();
    expectInert();
  });

  it('pauses an active decoy after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'active', 'active');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Pause' }));
    const dialog = await screen.findByRole('dialog', { name: /Pause/ });
    await user.click(within(dialog).getByRole('button', { name: 'Pause' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const after = await runtime.transport.call('getDecoy', { path: { id: d.id } });
    expect(after.body.spec.lifecycle).toBe('paused');
    expect(await screen.findByTitle('Lifecycle: Paused')).toBeInTheDocument();
  });

  it('refuses a change to a decoy changed meanwhile (412) and offers a reload', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'active', 'active');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await screen.findByRole('heading', { level: 1, name: d.spec.name ?? d.id });
    await runtime.transport.call('replaceDecoy', {
      path: { id: d.id },
      body: { ...d.spec, name: 'Renamed elsewhere' },
      ifMatch: d.meta.etag,
    });
    await user.click(screen.getByRole('button', { name: 'Pause' }));
    const dialog = await screen.findByRole('dialog', { name: /Pause/ });
    await user.click(within(dialog).getByRole('button', { name: 'Pause' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/changed since you loaded/);
    const after = await runtime.transport.call('getDecoy', { path: { id: d.id } });
    expect(after.body.spec.lifecycle).toBe('active');
    await user.click(within(dialog).getByRole('button', { name: 'Reload the decoy' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Renamed elsewhere' }),
    ).toBeInTheDocument();
  });

  it('shows a refused resume under an engaged kill switch', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const switches = await runtime.transport.call('listKillSwitches', {
      query: { q: 'state:engaged scope:decoy' },
    });
    const target = switches.body.items[0]?.target;
    if (!target) throw new Error('no engaged decoy switch');
    renderApp({ path: fleetPaths.decoy(target), runtime });
    expect(
      await screen.findByRole('status', { name: 'Kill switches in force' }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Resume' }));
    const dialog = await screen.findByRole('dialog', { name: /Resume/ });
    await user.click(within(dialog).getByRole('button', { name: 'Resume' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/kill switch/i);
  });

  it('disables an impossible transition with its reason', async () => {
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'draft', 'draft');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    const pause = await screen.findByRole('button', { name: 'Pause' });
    expect(pause).toBeDisabled();
    expect(pause).toHaveAttribute('title', expect.stringMatching(/only an exposed decoy/i));
    expect(screen.getByRole('button', { name: 'Rotate' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeEnabled();
  });

  it('disables changes with the reason for a role without the permission', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'active', 'active');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    const pause = await screen.findByRole('button', { name: 'Pause' });
    expect(pause).toBeDisabled();
    expect(pause).toHaveAttribute('title', expect.stringMatching(/role/i));
    expect(screen.getByRole('button', { name: 'Request approval' })).toBeDisabled();
  });

  it('files an internet exposure as a pending approval, not an exposed decoy', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(
      runtime,
      (x) => x.spec.exposure === 'internal' && x.spec.lifecycle === 'active',
      'internal',
    );
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    const card = await screen.findByRole('region', { name: 'Internet exposure' });
    await user.type(
      within(card).getByRole('textbox', { name: /Reason for the request/ }),
      'Q3 campaign on the edge',
    );
    await user.click(within(card).getByRole('button', { name: 'Request approval' }));
    const status = await within(card).findByRole('status', { name: 'Approval request' });
    expect(status).toHaveTextContent('Pending approval');
    const after = await runtime.transport.call('getDecoy', { path: { id: d.id } });
    expect(after.body.spec.exposure).toBe('internal');
  });

  it('turns an edit that widens exposure into an approval request', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(
      runtime,
      (x) => x.spec.exposure === 'internal' && x.spec.lifecycle === 'active',
      'internal',
    );
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /Edit/ });
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: /Exposure/ }),
      'external_unattributed',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    const needed = await within(dialog).findByLabelText('Approvals needed');
    await user.type(within(needed).getByRole('textbox'), 'Expose for the campaign');
    await user.click(within(needed).getByRole('button', { name: 'Request approval' }));
    expect(
      await within(needed).findByRole('status', { name: 'Approval request' }),
    ).toHaveTextContent('Pending approval');
    const after = await runtime.transport.call('getDecoy', { path: { id: d.id } });
    expect(after.body.spec.exposure).toBe('internal');
  });

  const plainDecoy = (x: DecoyView) =>
    x.spec.lifecycle === 'active' &&
    (x.spec.egress?.mode ?? 'deny_all') === 'deny_all' &&
    !x.spec.twin_policy?.enabled;

  /** Opens the edit dialog, asks for fake-internet egress and twin promotion, saves. */
  async function widenEgressAndTwin(user: ReturnType<typeof userEvent.setup>) {
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /Edit/ });
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: /Egress/ }),
      'fake_internet',
    );
    await user.click(within(dialog).getByRole('checkbox', { name: /Promote to a twin/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    return within(dialog).findByLabelText('Approvals needed');
  }

  it('files egress and twin-policy changes as pending approvals, leaving the decoy as it was', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const d = await decoyWhere(runtime, plainDecoy, 'active, deny-all egress, no twin');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    const needed = await widenEgressAndTwin(user);
    expect(within(needed).getByText(/The egress policy change needs/)).toBeInTheDocument();
    expect(within(needed).getByText(/The twin policy change needs/)).toBeInTheDocument();
    for (const box of within(needed).getAllByRole('textbox')) {
      await user.type(box, 'Let the decoy reach the fake internet and twin it');
    }
    for (const button of within(needed).getAllByRole('button', { name: 'Request approval' })) {
      await user.click(button);
    }
    await waitFor(() =>
      expect(within(needed).getAllByRole('status', { name: 'Approval request' })).toHaveLength(2),
    );
    for (const status of within(needed).getAllByRole('status', { name: 'Approval request' })) {
      expect(status).toHaveTextContent('Pending approval');
    }
    const filed = await runtime.transport.call('listApprovals', { query: { limit: 500 } });
    const kinds = filed.body.items
      .filter((a) => a.object_id === d.id && a.status === 'pending')
      .map((a) => a.kind);
    expect(kinds).toEqual(expect.arrayContaining(['decoy.egress_policy', 'decoy.twin_policy']));
    const after = await runtime.transport.call('getDecoy', { path: { id: d.id } });
    expect(after.body.spec.egress?.mode ?? 'deny_all').toBe('deny_all');
    expect(after.body.spec.twin_policy?.enabled ?? false).toBe(false);
  });

  it('disables egress and twin-policy requests, with the reason, for a role without policy.change', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(runtime, plainDecoy, 'active, deny-all egress, no twin');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    const needed = await widenEgressAndTwin(user);
    const buttons = within(needed).getAllByRole('button', { name: 'Request approval' });
    expect(buttons).toHaveLength(2);
    for (const button of buttons) {
      expect(button).toBeDisabled();
      expect(button).toHaveAttribute('title', expect.stringMatching(/Your roles do not include/));
    }
    expect(within(needed).getAllByText(/You cannot file this request/)).toHaveLength(2);
  });

  it('saves an edit with If-Match and shows field errors when refused', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'active', 'active');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    let dialog = await screen.findByRole('dialog', { name: /Edit/ });
    const addresses = within(dialog).getByRole('textbox', { name: /Addresses/ });
    await user.clear(addresses);
    await user.type(addresses, 'not-an-address');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByRole('alert', { name: 'Change refused' })).toHaveTextContent(
      /addresses/,
    );
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    dialog = await screen.findByRole('dialog', { name: /Edit/ });
    const name = within(dialog).getByRole('textbox', { name: 'Name' });
    await user.clear(name);
    await user.type(name, 'Edge VPN renamed');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Edge VPN renamed' }),
    ).toBeInTheDocument();
  });

  it('rotates a decoy to new addresses and a new persona (W5)', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(
      runtime,
      (x) => x.spec.lifecycle === 'active' && x.spec.exposure !== 'lab',
      'active',
    );
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Rotate' }));
    const dialog = await screen.findByRole('dialog', { name: /Rotate/ });
    const persona = within(dialog).getByRole('combobox', { name: /New persona/ });
    await waitFor(() => expect(within(persona).getAllByRole('option').length).toBeGreaterThan(1));
    const option = within(persona).getAllByRole('option')[1];
    await user.selectOptions(persona, option?.getAttribute('value') ?? '');
    await user.click(await within(dialog).findByRole('button', { name: /free addresses/ }));
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Burned identity');
    await user.click(within(dialog).getByRole('button', { name: 'Rotate' }));
    const result = await screen.findByRole('status', { name: 'Rotation result' });
    expect(result).toHaveTextContent(/Published as generation/);
    const after = await runtime.transport.call('getDecoy', { path: { id: d.id } });
    expect(after.body.spec.persona).not.toBe(d.spec.persona);
    expect(after.body.spec.lifecycle).toBe('rotating');
  });

  it('refuses a rotation that reuses an address, with the field error', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(runtime, (x) => x.spec.lifecycle === 'active', 'active');
    renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Rotate' }));
    const dialog = await screen.findByRole('dialog', { name: /Rotate/ });
    await user.type(
      within(dialog).getByRole('textbox', { name: /New addresses/ }),
      d.spec.addresses[0] ?? '',
    );
    expect(await within(dialog).findByText(/Already the decoy/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Rotate' })).toBeDisabled();
  });

  it('deletes a draft and returns to the list', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await decoyWhere(
      runtime,
      (x) => x.spec.lifecycle === 'draft' && x.spec.name !== HOSTILE.markup,
      'draft',
    );
    const { router } = renderApp({ path: fleetPaths.decoy(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog', { name: /Delete/ });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(router.state.location.pathname).toBe(fleetPaths.decoys));
    await expect(runtime.transport.call('getDecoy', { path: { id: d.id } })).rejects.toMatchObject({
      status: 404,
    });
  });

  it('shows not found for an unknown decoy', async () => {
    renderApp({ path: fleetPaths.decoy('dcy_0000000000000000000000000z'), roles: ['deception'] });
    expect(await screen.findByRole('heading', { level: 1, name: 'Decoy' })).toBeInTheDocument();
    expect((await screen.findAllByText(/not found|no such/i)).length).toBeGreaterThan(0);
  });
});

describe('New decoy wizard (W4)', () => {
  async function fillProfileAndPersona(user: ReturnType<typeof userEvent.setup>) {
    const version = await screen.findByRole('combobox', { name: 'Profile version' });
    await waitFor(() => expect(within(version).getAllByRole('option').length).toBeGreaterThan(1));
    const fleetOption = within(version)
      .getAllByRole('option')
      .find((o) => /\(fleet\)/.test(o.textContent ?? ''));
    await user.selectOptions(version, fleetOption?.getAttribute('value') ?? '');
    const surfaces = screen.getByRole('textbox', { name: /Surfaces/ });
    if (!(surfaces as HTMLTextAreaElement).value) await user.type(surfaces, 'tcp/443 https');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    const persona = await screen.findByRole('combobox', { name: 'Persona' });
    await waitFor(() => expect(within(persona).getAllByRole('option').length).toBeGreaterThan(2));
    // The second unused persona: the first carries hostile, inconsistent facts.
    await user.selectOptions(
      persona,
      within(persona).getAllByRole('option')[2]?.getAttribute('value') ?? '',
    );
    await screen.findByText(/consistent|Persona findings/);
    await user.click(screen.getByRole('button', { name: 'Next' }));
    const group = await screen.findByRole('combobox', { name: 'Sensor group' });
    await waitFor(() => expect(within(group).getAllByRole('option').length).toBeGreaterThan(1));
    await user.selectOptions(
      group,
      within(group).getAllByRole('option')[1]?.getAttribute('value') ?? '',
    );
    await user.click(await screen.findByRole('button', { name: 'Use the first free address' }));
  }

  it('creates a lab draft after showing the fidelity gate and the persona check', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const before = (await decoys(runtime)).length;
    renderApp({ path: fleetPaths.newDecoy, runtime });
    await fillProfileAndPersona(user);
    await user.type(screen.getByRole('textbox', { name: /Name/ }), 'Wizard decoy');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByRole('region', { name: /Fidelity gate of/ })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'New decoy steps' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Create draft' }));
    const done = await screen.findByRole('status', { name: 'Decoy created' });
    expect(within(done).getByRole('link', { name: 'Wizard decoy' })).toBeInTheDocument();
    expect((await decoys(runtime)).length).toBe(before + 1);
  });

  it('creates an internet-facing decoy in the lab and files the exposure request', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    renderApp({ path: fleetPaths.newDecoy, runtime });
    await fillProfileAndPersona(user);
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Exposure' }),
      'external_unattributed',
    );
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await user.type(
      await screen.findByRole('textbox', { name: /Reason for the exposure request/ }),
      'Edge campaign',
    );
    await user.click(screen.getByRole('button', { name: 'Create draft and request exposure' }));
    const done = await screen.findByRole('status', { name: 'Decoy created' });
    expect(within(done).getByRole('status', { name: 'Approval request' })).toHaveTextContent(
      'Pending approval',
    );
    const lab = await decoys(runtime, 'lifecycle:draft exposure:lab');
    expect(lab.some((d) => d.spec.exposure === 'lab')).toBe(true);
    const external = await decoys(runtime, 'lifecycle:draft exposure:external_unattributed');
    expect(external).toHaveLength(0);
  });

  it('shows the API refusal of a creation with its fields', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    renderApp({ path: fleetPaths.newDecoy, runtime });
    await fillProfileAndPersona(user);
    const addresses = screen.getByRole('textbox', { name: /Addresses/ });
    await user.clear(addresses);
    await user.type(addresses, 'not-an-address');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await user.click(await screen.findByRole('button', { name: 'Create draft' }));
    expect(await screen.findByRole('alert', { name: 'Creation refused' })).toHaveTextContent(
      /address/,
    );
  });

  it('is closed to a role that cannot create decoys', async () => {
    renderApp({ path: fleetPaths.newDecoy, roles: ['analyst'] });
    expect(await screen.findByText('You cannot create decoys')).toBeInTheDocument();
  });
});
