import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { HOSTILE, discoverModuleMocks } from '@/api/mock';
import type { Permission, Role } from '@/api/schemas';
import { renderApp, testRuntime, testWorld } from '@/test/utils';
import { credentialsMock, type ValidityMode } from './mock';

const world = testWorld();
const hostileWithCredentials = world.hostileSessionIds.find(
  (id) => (world.session(id)?.summary.credential_count ?? 0) > 0,
);
if (!hostileWithCredentials) throw new Error('no hostile session carries a credential');

const GRANTED = { roles: ['intel'] as Role[], grants: ['credentials.cleartext'] as Permission[] };

/** The registered mocks with the credentials mock in another validity mode (D7). */
function withValidity(mode: ValidityMode) {
  return discoverModuleMocks().map((m) =>
    m.id === 'credentials' ? { ...m, factory: credentialsMock({ validity: mode }) } : m,
  );
}

type Runtime = ReturnType<typeof testRuntime>;

async function firstAttempt(runtime: Runtime, q: string) {
  const r = await runtime.transport.call('listCredentialAttempts', { query: { q, limit: 1 } });
  const a = r.body.items[0];
  if (!a) throw new Error(`no attempt matches ${q}`);
  return a;
}

async function pendingCheck(runtime: Runtime) {
  const r = await runtime.transport.call('listValidityChecks', { query: { limit: 50 } });
  const c = r.body.items.find((x) => x.effective_status === 'pending');
  if (!c) throw new Error('no pending validity check');
  return c;
}

/** Nothing attacker-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

describe('Credential attempts', () => {
  it('lists attempts with keyed hashes and keeps the query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/credentials?range=30d' });
    const grid = await screen.findByRole('grid', { name: 'Credential attempts' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(3));
    expect(screen.getByRole('list', { name: 'Attempts by decoy' })).toBeInTheDocument();
    await user.type(
      screen.getByRole('combobox', { name: 'Attempt query' }),
      'secret_kind:plaintext{Enter}',
    );
    await waitFor(() => expect(router.state.location.search).toContain('q=secret_kind'));
    const rows = within(grid).getAllByRole('row');
    const firstRow = rows[1];
    if (!firstRow) throw new Error('no row');
    await user.click(firstRow);
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/credentials\/attempts\/cra_/),
    );
    expect(router.state.location.search).toContain('range=30d');
  });

  it('shows the API’s filter errors', async () => {
    renderApp({ path: '/credentials?range=30d&q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
  });

  it('shows a failure state when the API fails', async () => {
    const runtime = testRuntime();
    const call = runtime.transport.call.bind(runtime.transport) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
      id === 'listCredentialAttempts'
        ? Promise.reject(new Error('network down'))
        : call(id, ...rest)) as typeof runtime.transport.call);
    renderApp({ path: '/credentials?range=30d', runtime });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});

describe('Clear text', () => {
  it('disables the reveal without the named grant, with the reason', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await firstAttempt(runtime, 'secret_kind:plaintext');
    renderApp({ path: `/credentials/attempts/${a.id}`, runtime });
    const button = await screen.findByRole('button', { name: 'Reveal clear text…' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')?.length).toBeGreaterThan(0);
    expect(screen.getByText(a.secret_hash ?? 'no hash')).toBeInTheDocument();
  });

  it('reveals under the grant as text, keeps it out of every cache, and drops it on navigation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime(GRANTED);
    const a = await firstAttempt(runtime, `session:${hostileWithCredentials}`);
    const { router, queryClient } = renderApp({
      path: `/credentials/attempts/${a.id}?range=30d`,
      runtime,
    });
    await user.click(await screen.findByRole('button', { name: 'Reveal clear text…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reveal the clear secret?' });
    expect(within(dialog).getByText('Development sign-in')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Reveal' }));
    const secret = await screen.findByRole('status', { name: 'Clear secret' });
    expect(secret.textContent).toBe(HOSTILE.attribute);
    // The hostile user name is on the page too, as text.
    expect(screen.getAllByText(HOSTILE.markup).length).toBeGreaterThan(0);
    expectInert();

    const needle = JSON.stringify(HOSTILE.attribute).slice(1, -1);
    const queries = JSON.stringify(
      queryClient
        .getQueryCache()
        .getAll()
        .map((q) => q.state.data),
    );
    const mutations = JSON.stringify(
      queryClient
        .getMutationCache()
        .getAll()
        .map((m) => m.state.data),
    );
    expect(queries).not.toContain(needle);
    expect(mutations).not.toContain(needle);

    await user.click(screen.getByRole('link', { name: 'Credentials' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/credentials'));
    await router.navigate(`/credentials/attempts/${a.id}?range=30d`);
    expect(await screen.findByRole('button', { name: 'Reveal clear text…' })).toBeEnabled();
    expect(screen.queryByRole('status', { name: 'Clear secret' })).not.toBeInTheDocument();
  });
});

describe('Validity checks (D7)', () => {
  it('files nothing while checks are off and shows the API’s refusal', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime(GRANTED);
    const a = await firstAttempt(runtime, 'secret_kind:plaintext');
    renderApp({ path: `/credentials/attempts/${a.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Request a validity check…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Request a validity check?' });
    const confirm = within(dialog).getByRole('button', { name: 'Request the check' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'short');
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), ' but now enough');
    await user.click(confirm);
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/validity checking is off/);
    const list = await runtime.transport.call('listValidityChecks', { query: { limit: 50 } });
    expect(list.body.items.some((c) => c.effective_status === 'pending')).toBe(false);
  });

  it('does not offer a check, or its approval, when the server has no checker', async () => {
    const runtime = testRuntime({
      ...GRANTED,
      modules: withValidity('checking'),
      unconfigured: ['credential_validity'],
    });
    const a = await firstAttempt(runtime, 'secret_kind:plaintext');
    const call = vi.spyOn(runtime.transport, 'call');
    const { router } = renderApp({ path: `/credentials/attempts/${a.id}`, runtime });
    const ask = await screen.findByRole('button', { name: 'Request a validity check…' });
    await waitFor(() => expect(ask).toBeDisabled());
    expect(ask).toHaveAttribute(
      'title',
      'no credential validity checker is configured on this server; nothing was checked',
    );
    expect(screen.getByText('Not configured on this server.')).toBeInTheDocument();

    const c = await pendingCheck(runtime);
    await router.navigate(`/credentials/validity/${c.id}`);
    const approve = await screen.findByRole('button', { name: 'Approve and check…' });
    expect(approve).toBeDisabled();
    expect(approve.getAttribute('title')).toMatch(/no credential validity checker/);
    expect(
      screen.getByText(/Nothing can be checked; the request can still be rejected\./),
    ).toBeInTheDocument();
    // Rejecting a request needs no checker.
    expect(screen.getByRole('button', { name: 'Reject…' })).toBeEnabled();
    const made = call.mock.calls.map(([id]) => id);
    expect(made).not.toContain('checkCredentialValidity');
    expect(made).not.toContain('approveValidityCheck');
  });

  it('files a request when checks are on, and the requester cannot approve it', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ ...GRANTED, modules: withValidity('checking') });
    const a = await firstAttempt(runtime, 'secret_kind:plaintext');
    const { router } = renderApp({ path: `/credentials/attempts/${a.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Request a validity check…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Request a validity check?' });
    await user.type(
      within(dialog).getByRole('textbox', { name: /Reason/ }),
      'INC-1: identity team asks',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Request the check' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Validity check requested')).toBeVisible();
    await user.click(await screen.findByRole('link', { name: 'open the request' }));
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/credentials\/validity\/vck_/),
    );
    const approve = await screen.findByRole('button', { name: 'Approve and check…' });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute('title', 'A second person decides: you filed this request');
    expect(screen.getByRole('button', { name: 'Reject…' })).toBeDisabled();
    expect(screen.getByText('INC-1: identity team asks')).toBeInTheDocument();
  });

  it('lets a second person approve, and shows the result', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ ...GRANTED, modules: withValidity('checking') });
    const c = await pendingCheck(runtime);
    renderApp({ path: `/credentials/validity/${c.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Approve and check…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Approve and run the check?' });
    await user.type(within(dialog).getByRole('textbox', { name: /Comment/ }), 'Proportionate.');
    await user.click(within(dialog).getByRole('button', { name: 'Approve and check' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Check approved')).toBeVisible();
    expect((await screen.findAllByText('Checked')).length).toBeGreaterThan(0);
    expect(screen.getByText(/^(Valid credential|Not valid)$/)).toBeInTheDocument();
    expect(screen.getByText('Proportionate.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Approve and check…' })).toBeDisabled();
  });

  it('says nothing was checked when the checker refuses', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ ...GRANTED, modules: withValidity('refusing') });
    const c = await pendingCheck(runtime);
    renderApp({ path: `/credentials/validity/${c.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Approve and check…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Approve and run the check?' });
    await user.click(within(dialog).getByRole('button', { name: 'Approve and check' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/checker refused/);
    expect(
      await screen.findByText(/No checker is configured in this deployment: the checker refused/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/^(Valid credential|Not valid)$/)).not.toBeInTheDocument();
  });

  it('rejects a request with a comment', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ ...GRANTED, modules: withValidity('checking') });
    const c = await pendingCheck(runtime);
    renderApp({ path: `/credentials/validity/${c.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Reject…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reject the request?' });
    await user.type(within(dialog).getByRole('textbox', { name: /Comment/ }), 'Not needed.');
    await user.click(within(dialog).getByRole('button', { name: 'Reject' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Request rejected')).toBeVisible();
    expect((await screen.findAllByText('Rejected')).length).toBeGreaterThan(0);
  });

  it('refuses a stale decision (412) and reloads the request', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ ...GRANTED, modules: withValidity('checking') });
    const c = await pendingCheck(runtime);
    renderApp({ path: `/credentials/validity/${c.id}`, runtime });
    const approve = await screen.findByRole('button', { name: 'Approve and check…' });
    await runtime.transport.call('rejectValidityCheck', {
      path: { id: c.id },
      body: { comment: 'decided elsewhere' },
      ifMatch: c.etag,
    });
    await user.click(approve);
    const dialog = await screen.findByRole('dialog', { name: 'Approve and run the check?' });
    await user.click(within(dialog).getByRole('button', { name: 'Approve and check' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/Changed by someone else/);
    expect(await screen.findByText('decided elsewhere')).toBeInTheDocument();
  });

  it('asks for nothing without the grant, and lists requests with it', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const spy = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: '/credentials/validity', runtime });
    expect(await screen.findByText('Needs a named grant')).toBeInTheDocument();
    expect(spy.mock.calls.some(([id]) => id === 'listValidityChecks')).toBe(false);
  });

  it('lists the requests the API holds, with refusals', async () => {
    renderApp({ path: '/credentials/validity', ...GRANTED });
    const grid = await screen.findByRole('grid', { name: 'Validity checks' });
    expect(await within(grid).findByText('Refused by the checker')).toBeInTheDocument();
    expect(
      within(grid).getByText('No checker is configured in this deployment: nothing was checked'),
    ).toBeInTheDocument();
    expect(within(grid).getByText('Expired')).toBeInTheDocument();
    expect(within(grid).queryByText('Waiting for a second person')).not.toBeInTheDocument();
  });
});

describe('Patterns, directory matches and honey credentials', () => {
  it('opens a pattern with its evidence, in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/credentials/patterns?range=30d' });
    const grid = await screen.findByRole('grid', { name: 'Credential patterns' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    const row = within(grid).getAllByRole('row')[1];
    if (!row) throw new Error('no pattern');
    await user.click(row);
    await waitFor(() => expect(router.state.location.search).toContain('pattern=fnd_'));
    expect(await screen.findByRole('list', { name: 'User names attempted' })).toBeInTheDocument();
  });

  it('filters directory matches to privileged accounts, in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/credentials/directory?range=30d' });
    const grid = await screen.findByRole('grid', { name: 'Directory matches' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Accounts' }), 'privileged');
    await waitFor(() => expect(router.state.location.search).toContain('accounts=privileged'));
    await waitFor(() => {
      const rows = within(grid).getAllByRole('row').slice(1);
      expect(rows.length).toBeGreaterThan(0);
      for (const r of rows) expect(within(r).getAllByText('Privileged').length).toBeGreaterThan(0);
    });
  });

  it('lists every planted credential whatever the range', async () => {
    renderApp({ path: '/credentials/honey?range=1h' });
    const grid = await screen.findByRole('grid', { name: 'Honey credentials' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(5));
    expect(within(grid).getByText('svc-vpn-sync')).toBeInTheDocument();
  });
});
