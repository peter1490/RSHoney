import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { paths } from '@/app/paths';

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

async function keyNamed(runtime: TestRuntime, name: string) {
  const list = await runtime.transport.call('listApiKeys', { query: { limit: 100 } });
  const k = list.body.items.find((x) => x.name === name);
  if (!k) throw new Error(`no key ${name}`);
  return k;
}

describe('API keys', () => {
  it('lists keys, keeps the search in the URL and renders hostile names as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.apiKeys, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'API keys' });
    await waitFor(() => expect(within(grid).getByText('soar-enrichment')).toBeInTheDocument());
    expect(within(grid).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(document.querySelector('img[src="x"]')).toBeNull();

    await user.type(screen.getByRole('textbox', { name: 'Search keys' }), 'siem');
    await user.click(screen.getByRole('button', { name: 'Filter' }));
    expect(new URLSearchParams(router.state.location.search).get('q')).toBe('siem');
    await waitFor(() => expect(within(grid).queryByText('soar-enrichment')).toBeNull());
    expect(within(grid).getByText('siem-pull')).toBeInTheDocument();
  });

  it('shows the token once and never puts it in the query cache', async () => {
    const user = userEvent.setup();
    const { queryClient } = renderApp({ path: paths.apiKeys, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Create key' }));
    const dialog = screen.getByRole('dialog', { name: 'Create an API key' });
    await user.type(within(dialog).getByRole('textbox', { name: /Name/ }), 'pipeline-test');
    await user.click(within(dialog).getByRole('button', { name: 'Create key' }));

    const shown = await screen.findByRole('dialog', { name: 'Copy the token now' });
    const token = within(shown).getByLabelText('API key token').textContent ?? '';
    expect(token).toMatch(/^rshk_/);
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
    expect(window.localStorage.length + window.sessionStorage.length).toBe(0);

    await user.click(within(shown).getByRole('button', { name: 'I have stored it' }));
    await waitFor(() => expect(screen.queryByText(token)).toBeNull());
    expect(
      await within(screen.getByRole('grid', { name: 'API keys' })).findByText('pipeline-test'),
    ).toBeInTheDocument();
  });

  it('shows the refusal for an expiry beyond the policy', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.apiKeys, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Create key' }));
    const dialog = screen.getByRole('dialog', { name: 'Create an API key' });
    await user.type(within(dialog).getByRole('textbox', { name: /Name/ }), 'too-long');
    const days = within(dialog).getByRole('spinbutton', { name: /Expires in/ });
    await user.clear(days);
    await user.type(days, '400');
    expect(within(dialog).getByRole('button', { name: 'Create key' })).toBeDisabled();
    expect(within(dialog).getByText('Between 1 and 365')).toBeInTheDocument();
  });

  it('does not call a revocation failed when its answer is lost', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const soar = await keyNamed(runtime, 'soar-enrichment');
    renderApp({ path: paths.apiKey(soar.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Revoke' }));
    vi.spyOn(runtime.transport, 'call').mockRejectedValue(
      new ApiError({
        status: 0,
        code: 'network',
        title: 'The API could not be reached',
        detail: 'Check the connection.',
        operationId: 'revokeApiKey',
      }),
    );
    const dialog = screen.getByRole('dialog', { name: 'Revoke this key?' });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke key' }));
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('Revocation: outcome unknown')).toBeInTheDocument();
    expect(notes).toHaveTextContent('It may have been done: check before you try again.');
    expect(notes).not.toHaveTextContent(/failed|retry/i);
  });

  it('revokes a key after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const soar = await keyNamed(runtime, 'soar-enrichment');
    renderApp({ path: paths.apiKey(soar.id), runtime });
    expect(await screen.findByRole('heading', { name: 'soar-enrichment' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    const dialog = screen.getByRole('dialog', { name: 'Revoke this key?' });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke key' }));
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('Key revoked')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Revoke' })).toHaveAttribute(
        'title',
        'Already revoked',
      ),
    );
  });

  it('reloads the key when it changed after the page loaded it (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const siem = await keyNamed(runtime, 'siem-pull');
    renderApp({ path: paths.apiKey(siem.id), runtime });
    expect(await screen.findByRole('heading', { name: 'siem-pull' })).toBeInTheDocument();
    // Someone else revokes it meanwhile.
    await runtime.transport.call('revokeApiKey', { path: { id: siem.id }, ifMatch: siem.etag });
    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    const confirm = screen.getByRole('dialog', { name: 'Revoke this key?' });
    await user.click(within(confirm).getByRole('button', { name: 'Revoke key' }));
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('The key changed')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Revoke' })).toHaveAttribute(
        'title',
        'Already revoked',
      ),
    );
  });

  it('disables key creation for a role without the permission, with the reason', async () => {
    renderApp({ path: paths.apiKeys, roles: ['auditor'] });
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Create key' });
    expect(create).toBeDisabled();
    expect(create.getAttribute('title')).toMatch(/^Your roles do not include/);
  });
});

describe('Audit log', () => {
  it('filters by outcome and query in the URL and renders hostile values as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `${paths.auditLog}?range=7d`, roles: ['auditor'] });
    const grid = await screen.findByRole('grid', { name: 'Audit records' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    expect(within(grid).getAllByText(new RegExp(escape(HOSTILE.markup))).length).toBeGreaterThan(0);
    expect(document.querySelector('img[src="x"]')).toBeNull();

    await user.selectOptions(screen.getByRole('combobox', { name: 'Outcome' }), 'denied');
    expect(new URLSearchParams(router.state.location.search).get('outcome')).toBe('denied');
    await waitFor(() => expect(within(grid).queryByText('succeeded')).toBeNull());

    const input = screen.getByRole('combobox', { name: 'Audit query' });
    await user.type(input, 'action:revealCredential');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(new URLSearchParams(router.state.location.search).get('q')).toBe(
      'action:revealCredential',
    );
  });

  it('exports every matching record through the API', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['auditor'] });
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile');
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:mock');
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderApp({ path: `${paths.auditLog}?outcome=denied`, runtime });
    await screen.findByRole('grid', { name: 'Audit records' });
    await user.click(screen.getByRole('button', { name: 'Export' }));
    await user.click(screen.getByRole('menuitem', { name: 'CSV' }));
    await waitFor(() => expect(fetchFile).toHaveBeenCalledTimes(1));
    expect(fetchFile.mock.calls[0]?.[0]).toBe('listAuditRecords');
    expect(fetchFile.mock.calls[0]?.[2]).toBe('text/csv');
    expect(JSON.stringify(fetchFile.mock.calls[0]?.[1])).toContain('outcome:denied');
  });

  it('opens a record with its chain fields shown as returned, without claiming verification', async () => {
    const runtime = testRuntime({ roles: ['auditor'] });
    const list = await runtime.transport.call('listAuditRecords', { query: { limit: 5 } });
    const r = list.body.items[0];
    if (!r) throw new Error('no audit record');
    renderApp({ path: paths.auditRecord(r.id), runtime });
    expect(
      await screen.findByRole('heading', { name: `Audit record ${r.seq}` }),
    ).toBeInTheDocument();
    expect(screen.getByText(r.hash)).toBeInTheDocument();
    expect(screen.getByText(r.prev_hash)).toBeInTheDocument();
    expect(screen.getByText(/does not recompute or verify/)).toBeInTheDocument();
    expect(screen.queryByText(/verified/i)).toBeNull();
  });

  it('is not available to a role without audit access', async () => {
    renderApp({ path: paths.auditLog, roles: ['viewer'] });
    expect(await screen.findByText(/Not available (with|for) your roles/)).toBeInTheDocument();
    expect(screen.queryByRole('grid', { name: 'Audit records' })).toBeNull();
  });
});
