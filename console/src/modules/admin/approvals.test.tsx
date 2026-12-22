import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import { renderApp, testRuntime, testWorld } from '@/test/utils';
import { inboxQuery } from './ApprovalsPage';
import { paths } from '@/app/paths';

const internalDecoy = () => {
  const d = testWorld().decoys.find((x) => x.exposure === 'internal' || x.exposure === 'lab');
  if (!d) throw new Error('no internal decoy');
  return d.id;
};

describe('Approvals inbox', () => {
  it('lists requests awaiting my decision, with view, status and kind in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({
      path: '/admin/approvals',
      roles: ['admin'],
      name: 'Inbox Admin',
    });
    const grid = await screen.findByRole('grid', { name: 'Awaiting my decision' });
    await waitFor(() => expect(within(grid).getAllByText('Pending').length).toBeGreaterThan(0));
    // A hostile reason renders as text, never as markup.
    expect(
      within(grid).getByText(new RegExp(HOSTILE.markup.slice(0, 20).replace(/[()[\]]/g, '\\$&'))),
    ).toBeInTheDocument();
    expect(document.querySelector('img[src="x"]')).toBeNull();

    await user.click(screen.getByRole('tab', { name: 'All requests' }));
    expect(router.state.location.search).toMatch(/view=all/);
    await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'executed');
    expect(router.state.location.search).toMatch(/status=executed/);
    const all = await screen.findByRole('grid', { name: 'All requests' });
    await waitFor(() => expect(within(all).getAllByText('Executed').length).toBeGreaterThan(0));
    expect(within(all).queryByText('Pending')).toBeNull();
  });

  it('builds view filters with the grammar quoting', () => {
    expect(inboxQuery('awaiting', 'dev-a "b"', '', '')).toBe(
      'status:pending AND NOT requested_by:"dev-a \\"b\\""',
    );
    expect(inboxQuery('mine', 'dev-a', 'approved', 'decoy.exposure')).toBe(
      'requested_by:dev-a AND status:approved AND kind:decoy.exposure',
    );
  });

  it('shows a failure state with a retry', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const real = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
      id === 'listApprovals'
        ? Promise.reject(
            new ApiError({ status: 500, code: 'internal', title: 'Unexpected server error' }),
          )
        : (real as (...a: unknown[]) => Promise<unknown>)(
            id,
            ...rest,
          )) as typeof runtime.transport.call);
    renderApp({ path: '/admin/approvals', runtime });
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });

  it('files a request from the inbox and opens it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/admin/approvals', roles: ['admin'], name: 'Filer' });
    await user.click(await screen.findByRole('button', { name: 'New request' }));
    const dialog = screen.getByRole('dialog', { name: 'Request a two-person change' });
    await user.type(
      within(dialog).getByRole('textbox', { name: /Object identifier/ }),
      internalDecoy(),
    );
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), HOSTILE.attribute);
    await user.click(within(dialog).getByRole('button', { name: 'File request' }));
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/admin\/approvals\/apv_/),
    );
    // Queried again on every attempt: the inbox that showed the reason is being replaced by the
    // request's page, and an element found on the way out is no longer in the document.
    await waitFor(() => expect(screen.getByText(HOSTILE.attribute)).toBeInTheDocument());
    // My own request: approving is refused, with the reason.
    const approve = await screen.findByRole('button', { name: 'Approve' });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute(
      'title',
      'You requested this change: a second person must decide it',
    );
    expect(screen.getByRole('button', { name: 'Execute' })).toHaveAttribute(
      'title',
      'Not approved yet: a second person must approve it first',
    );
  });

  it('refuses a request with field errors from the API', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/admin/approvals', roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'New request' }));
    const dialog = screen.getByRole('dialog', { name: 'Request a two-person change' });
    await user.type(
      within(dialog).getByRole('textbox', { name: /Object identifier/ }),
      internalDecoy(),
    );
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'ok');
    const ttl = within(dialog).getByRole('spinbutton', { name: /Lifetime/ });
    await user.clear(ttl);
    await user.type(ttl, '24');
    const change = within(dialog).getByRole('textbox', { name: /Change/ });
    await user.clear(change);
    await user.type(change, '{{}');
    await user.click(within(dialog).getByRole('button', { name: 'File request' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/exposure/);
  });
});

describe('Approval request', () => {
  it('lets a second person approve and then execute, and shows the outcome', async () => {
    const runtime = testRuntime({ roles: ['admin'], name: 'Requester R' });
    const filed = await runtime.transport.call('createApproval', {
      body: {
        kind: 'decoy.exposure',
        object_id: internalDecoy(),
        change: { exposure: 'external_branded' },
        reason: 'Partner exercise',
      },
    });
    await runtime.auth.signIn({ identity: { name: 'Approver A', roles: ['admin'], grants: [] } });
    const user = userEvent.setup();
    renderApp({ path: paths.approval(filed.body.id), runtime });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Expose a decoy to the internet' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Partner exercise')).toBeInTheDocument();
    expect(screen.getByText('dev-requester.r')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Approve' }));
    const dialog = screen.getByRole('dialog', { name: 'Approve this change?' });
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(screen.getAllByText('Approved').length).toBeGreaterThan(0));
    expect(screen.getByRole('button', { name: 'Approve' })).toHaveAttribute(
      'title',
      'Already approved',
    );
    expect(screen.getByRole('button', { name: 'Withdraw' })).toHaveAttribute(
      'title',
      'Only the requester can withdraw the request',
    );

    const execute = screen.getByRole('button', { name: 'Execute' });
    await waitFor(() => expect(execute).toBeEnabled());
    await user.click(execute);
    await user.click(
      within(screen.getByRole('dialog', { name: 'Execute this change now?' })).getByRole('button', {
        name: 'Execute',
      }),
    );
    await waitFor(() => expect(screen.getAllByText('Executed').length).toBeGreaterThan(0));
  });

  it('rejects with a reason', async () => {
    const runtime = testRuntime({ roles: ['admin'], name: 'Requester Q' });
    const filed = await runtime.transport.call('createApproval', {
      body: {
        kind: 'decoy.twin_policy',
        object_id: internalDecoy(),
        change: { twin_policy: {} },
        reason: 'try',
      },
    });
    await runtime.auth.signIn({ identity: { name: 'Approver B', roles: ['admin'], grants: [] } });
    const user = userEvent.setup();
    renderApp({ path: paths.approval(filed.body.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Reject' }));
    const dialog = screen.getByRole('dialog', { name: 'Reject this change?' });
    const go = within(dialog).getByRole('button', { name: 'Reject' });
    expect(go).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), HOSTILE.markup);
    await user.click(go);
    await waitFor(() => expect(screen.getAllByText('Rejected').length).toBeGreaterThan(0));
    expect(screen.getByText(HOSTILE.markup)).toBeInTheDocument();
  });

  it('reports approval_stale when the object changed since the request', async () => {
    const runtime = testRuntime({ roles: ['admin'], name: 'Soc Lead' });
    const page = await runtime.transport.call('listApprovals', {
      query: { q: 'kind:decoy.twin_policy AND status:approved' },
    });
    const stale = page.body.items[0];
    if (!stale) throw new Error('no seeded stale request');
    const user = userEvent.setup();
    renderApp({ path: paths.approval(stale.id), runtime });
    const execute = await screen.findByRole('button', { name: 'Execute' });
    await waitFor(() => expect(execute).toBeEnabled());
    await user.click(execute);
    await user.click(
      within(screen.getByRole('dialog', { name: 'Execute this change now?' })).getByRole('button', {
        name: 'Execute',
      }),
    );
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(
      await within(notes).findByText(/The object changed since the request/),
    ).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText('Failed').length).toBeGreaterThan(0));
  });

  it('disables deciding for a role that does not hold the kind’s permission', async () => {
    // An auditor sees the module (audit.read) but cannot open approvals.
    renderApp({ path: '/admin/approvals', roles: ['auditor'] });
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New request' })).toBeDisabled();
  });
});

describe('Approval kinds', () => {
  it('filters on every kind of the contract and files only the fleet kinds by hand', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.approvals(), roles: ['admin'] });
    const filter = await screen.findByRole('combobox', { name: 'Kind' });
    expect(within(filter).getByRole('option', { name: 'Disclose to a third party' })).toBeVisible();
    expect(within(filter).getAllByRole('option')).toHaveLength(13);
    await user.click(screen.getByRole('button', { name: 'New request' }));
    const dialog = screen.getByRole('dialog', { name: 'Request a two-person change' });
    expect(
      within(within(dialog).getByRole('combobox', { name: 'Kind' })).getAllByRole('option'),
    ).toHaveLength(4);
  });
});
