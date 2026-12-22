import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ResealReport } from '@/api/schemas';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { paths } from '@/app/paths';

function answerReseal(runtime: TestRuntime, body: ResealReport) {
  const real = runtime.transport.call.bind(runtime.transport);
  vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
    id === 'resealSecrets'
      ? Promise.resolve({ status: 200, body, etag: null, headers: new Headers() })
      : (real as (...a: unknown[]) => unknown)(id, ...rest)) as typeof runtime.transport.call);
}

describe('Role matrix', () => {
  it('shows what each role holds, and how, as the server answers it', async () => {
    renderApp({ path: paths.roleMatrix, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Role matrix' });
    expect(await within(grid).findByText('admin.manage')).toBeInTheDocument();
    expect(within(grid).getAllByText('Named grant').length).toBeGreaterThan(0);
    expect(within(grid).getAllByText('Two people').length).toBeGreaterThan(0);
  });
});

describe('Maintenance', () => {
  it('lists quarantined events by reason code and never their payload', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.maintenance, roles: ['admin'] });
    const codes = await screen.findByRole('group', { name: 'Reason codes' });
    const second = within(codes).getAllByRole('button')[1];
    if (!second) throw new Error('no reason code');
    await user.click(second);
    expect(second).toHaveAttribute('aria-pressed', 'true');
    expect(router.state.location.search).toContain('code=');
    expect(screen.getByText(/never served/)).toBeInTheDocument();
  });

  it('refuses a rebuild over 31 days before asking', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.maintenance, roles: ['admin'] });
    const form = await screen.findByRole('form', { name: 'Rebuild roll-ups' });
    await user.type(within(form).getByLabelText(/First day/), '2026-10-01');
    await user.type(within(form).getByLabelText(/Until/), '2026-12-01');
    await user.type(within(form).getByRole('textbox', { name: /Reason/ }), 'late events');
    expect(within(form).getByRole('alert')).toHaveTextContent('At most 31 days');
    expect(within(form).getByRole('button', { name: 'Rebuild…' })).toBeDisabled();
  });

  it('rebuilds after a confirmation and says which days were rebuilt', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.maintenance, roles: ['admin'] });
    const form = await screen.findByRole('form', { name: 'Rebuild roll-ups' });
    await user.type(within(form).getByLabelText(/First day/), '2026-12-01');
    await user.type(within(form).getByLabelText(/Until/), '2026-12-04');
    await user.type(within(form).getByRole('textbox', { name: /Reason/ }), 'late events');
    await user.click(within(form).getByRole('button', { name: 'Rebuild…' }));
    const dialog = screen.getByRole('dialog', { name: 'Rebuild 3 days of roll-ups?' });
    await user.click(within(dialog).getByRole('button', { name: 'Rebuild' }));
    expect(await screen.findByRole('status', { name: 'Last rebuild' })).toHaveTextContent(
      'Rebuilt 3 days',
    );
  });

  it('says that re-sealing is not complete and which secrets did not open', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    answerReseal(runtime, {
      sealing_key_id: 'illustrative-key-2',
      resealed: 4,
      current: 1,
      conflicts: 1,
      unreadable_count: 1,
      unreadable: [{ kind: 'webhook', id: 'whk_illustrative', key_id: 'illustrative-key-0' }],
    });
    renderApp({ path: paths.maintenance, runtime });
    await user.click(await screen.findByRole('button', { name: 'Re-seal secrets…' }));
    const dialog = screen.getByRole('dialog', { name: 'Seal stored secrets again?' });
    await user.click(within(dialog).getByRole('button', { name: 'Re-seal' }));
    const result = await screen.findByRole('group', { name: 'Re-sealing result' });
    expect(within(result).getByText(/Run it again/)).toBeInTheDocument();
    expect(within(result).getByText('whk_illustrative')).toBeInTheDocument();
    expect(screen.getByText('Re-sealing is not complete')).toBeInTheDocument();
  });

  it('is closed to a role without admin.manage, with the reason', async () => {
    renderApp({ path: paths.maintenance, roles: ['auditor'] });
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Re-seal secrets…' })).not.toBeInTheDocument();
  });
});
