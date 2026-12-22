import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { paths } from '@/app/paths';

afterEach(() => {
  vi.restoreAllMocks();
});

function deception(): TestRuntime {
  return testRuntime({ roles: ['deception'] });
}

function failing(runtime: TestRuntime, op: string) {
  const real = runtime.transport.call.bind(runtime.transport);
  vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
    id === op
      ? Promise.reject(new ApiError({ status: 503, code: 'unavailable', title: 'Unavailable' }))
      : (real as (...a: unknown[]) => unknown)(id, ...rest)) as typeof runtime.transport.call);
}

describe('Fleet health', () => {
  it('shows totals, zones and the decoy and node tables', async () => {
    renderApp({ path: paths.fleetHealth, roles: ['analyst'] });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Fleet health' }),
    ).toBeInTheDocument();
    expect(await screen.findByRole('table', { name: /Health per zone/ })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'Sessions per zone' })).toBeInTheDocument();
    const decoys = screen.getByRole('grid', { name: 'Decoy health' });
    await waitFor(() => expect(within(decoys).getAllByRole('row').length).toBeGreaterThan(5));
    const nodes = screen.getByRole('grid', { name: 'Node health' });
    expect(within(nodes).getAllByText('Stale').length).toBeGreaterThan(0);
    expect(within(nodes).getAllByText('Lagging').length).toBeGreaterThan(0);
  });

  it('shows a failure state', async () => {
    const runtime = deception();
    failing(runtime, 'getFleetHealth');
    renderApp({ path: paths.fleetHealth, runtime });
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});

describe('Desired state', () => {
  it('shows the publication, the preview and the pending changes, then publishes', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    renderApp({ path: paths.desiredState, runtime });
    const published = await screen.findByRole('region', { name: 'Published' });
    await within(published).findByText('41');
    const changed = await screen.findByRole('list', { name: 'Changed objects' });
    await waitFor(() => expect(within(changed).getAllByRole('listitem').length).toBeGreaterThan(0));
    await user.click(screen.getByRole('button', { name: 'Publish' }));
    const dialog = await screen.findByRole('dialog', { name: 'Publish the desired state' });
    expect(within(dialog).getByText(/Your permission/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Publish' }));
    expect(await screen.findByRole('status', { name: 'Publication' })).toHaveTextContent(
      'Published generation 42',
    );
    const after = await runtime.transport.call('getPublishedDesiredState');
    expect(after.body.generation).toBe(42);
  });

  it('lists validation findings and does not offer to publish', async () => {
    const runtime = deception();
    const list = await runtime.transport.call('listDecoys', {
      query: { q: 'lifecycle:active exposure:internal', limit: 1 },
    });
    const d = list.body.items[0];
    if (!d) throw new Error('no active internal decoy');
    await runtime.transport.call('replaceDecoy', {
      path: { id: d.id },
      body: { ...d.spec, addresses: ['192.0.2.254'] },
      ifMatch: d.meta.etag,
    });
    renderApp({ path: paths.desiredState, runtime });
    const findings = await screen.findByRole('list', { name: 'Validation findings' });
    expect(findings).toHaveTextContent('address_not_owned');
    const publish = screen.getByRole('button', { name: 'Publish' });
    expect(publish).toBeDisabled();
    expect(publish).toHaveAttribute('title', expect.stringMatching(/findings/));
  });

  it('disables publication with the reason for a role without the permission', async () => {
    renderApp({ path: paths.desiredState, roles: ['analyst'] });
    const publish = await screen.findByRole('button', { name: 'Publish' });
    expect(publish).toBeDisabled();
    expect(publish).toHaveAttribute('title', expect.stringMatching(/role/i));
  });
});

describe('Kill switches', () => {
  it('lists switches with the filters in the URL; hostile reasons stay text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.killSwitches, roles: ['analyst'] });
    const grid = await screen.findByRole('grid', { name: 'Kill switches' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBe(3));
    // The released switch's reason carries terminal escapes: shown as text, nothing interpreted.
    expect(grid).toHaveTextContent(/owned/);
    expect(document.title).not.toMatch(/owned/);
    await user.selectOptions(screen.getByRole('combobox', { name: 'State' }), 'engaged');
    await waitFor(() => expect(router.state.location.search).toMatch(/state=engaged/));
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
  });

  it('engages a switch on a decoy: scope, reason, permission, then the state it left', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: paths.killSwitches, runtime });
    await user.click(await screen.findByRole('button', { name: 'Engage a kill switch' }));
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    expect(within(dialog).getByText(/Your permission/)).toBeInTheDocument();
    const target = within(dialog).getByRole('combobox', { name: 'Target' });
    await waitFor(() => expect(within(target).getAllByRole('option').length).toBeGreaterThan(1));
    const option = within(target).getAllByRole('option')[1];
    const decoyId = option?.getAttribute('value') ?? '';
    await user.selectOptions(target, decoyId);
    expect(within(dialog).getByLabelText('Effect')).toHaveTextContent(/1 exposed decoys/);
    await user.type(
      within(dialog).getByRole('textbox', { name: /Reason/ }),
      'Lateral movement seen',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    const state = await screen.findByRole('group', { name: 'Kill switch state' });
    expect(within(state).getByRole('list', { name: 'Objects stopped' })).toHaveTextContent(decoyId);
    const after = await runtime.transport.call('getDecoy', { path: { id: decoyId } });
    expect(after.body.spec.lifecycle).toBe('paused');
  });

  it('shows the refusal of a malformed target', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.killSwitches, roles: ['analyst'] });
    await user.click(await screen.findByRole('button', { name: 'Engage a kill switch' }));
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Scope' }), 'session');
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Session identifier' }),
      'not-a-session',
    );
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Cut it');
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    expect(
      await within(dialog).findByRole('alert', { name: 'Kill switch refused' }),
    ).toHaveTextContent(/target/);
  });

  it('disables engagement with the reason for a role without the permission', async () => {
    renderApp({ path: paths.killSwitches, roles: ['viewer'] });
    const button = await screen.findByRole('button', { name: 'Engage a kill switch' });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', expect.stringMatching(/role/i));
  });

  it('files the release of an engaged switch as a two-person request', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const list = await runtime.transport.call('listKillSwitches', {
      query: { q: 'state:engaged' },
    });
    const k = list.body.items[0];
    if (!k) throw new Error('no engaged switch');
    renderApp({ path: paths.killSwitch(k.id), runtime });
    const release = await screen.findByRole('region', { name: 'Release' });
    // The form waits until the requests already filed are read.
    await user.type(await within(release).findByRole('textbox'), 'Containment verified');
    await user.click(within(release).getByRole('button', { name: 'Request approval' }));
    expect(
      await within(release).findByRole('status', { name: 'Approval request' }),
    ).toHaveTextContent('Pending approval');
    const after = await runtime.transport.call('getKillSwitch', { path: { id: k.id } });
    expect(after.body.state).toBe('engaged');
  });
});
