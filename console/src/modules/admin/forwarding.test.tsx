/** Audit forwarding: where it stands, its reset, and accepting a break of the log. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import type { ForwardingStatus, IntegrationView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { forwardingState } from './ForwardingCard';

type Options = Parameters<typeof testRuntime>[0];

async function siemOf(runtime: TestRuntime) {
  const r = await runtime.transport.call('listIntegrations', { query: { limit: 100 } });
  const i = r.body.items.find((x) => x.name === 'SIEM intake');
  if (!i) throw new Error('no SIEM');
  return i;
}

/** The page of the SIEM, its status altered where the mock cannot reach it by itself. */
async function siemPage(
  options: Options = { roles: ['admin'] },
  status?: (s: ForwardingStatus | null) => ForwardingStatus | null,
) {
  const runtime = testRuntime(options);
  const siem = await siemOf(runtime);
  if (status) {
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      const result = (await call(...args)) as { body: IntegrationView };
      if (args[0] !== 'getIntegration') return result;
      const next = status(result.body.audit_forwarding ?? null);
      return { ...result, body: { ...result.body, audit_forwarding: next } };
    }) as typeof call);
  }
  renderApp({ path: paths.integration(siem.id), runtime });
  const card = await screen.findByRole('region', { name: 'Audit forwarding' });
  return { runtime, siem, card };
}

const broken = { roles: ['admin' as const], faults: ['audit_log_broken' as const] };

const valueOf = (root: HTMLElement, label: string) =>
  within(root).getByText(label, { selector: 'dt' }).nextElementSibling;

async function openReset() {
  await userEvent.setup().click(screen.getByRole('button', { name: 'Reset forwarding…' }));
  return screen.getByRole('dialog', { name: 'Reset audit forwarding' });
}

const reasonIn = (dialog: HTMLElement) => within(dialog).getByRole('textbox', { name: 'Reason' });

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Audit forwarding', () => {
  it('shows the last record taken and no failure', async () => {
    const { card } = await siemPage();
    expect(within(card).getByText('No failure reported')).toHaveAttribute('data-tone', 'success');
    expect(valueOf(card, 'Last record taken')).toHaveTextContent('Record 4,812');
    expect(valueOf(card, 'Failures since the last success')).toHaveTextContent('0');
    expect(valueOf(card, 'Stopped')).toHaveTextContent('No');
    expect(screen.getByText('Receives the audit log')).toBeInTheDocument();
    expect(within(card).queryByRole('alert')).toBeNull();
  });

  it('shows a failing destination as failing, with what went wrong', async () => {
    const { card } = await siemPage(undefined, (s) => ({
      ...s!,
      failures: 3,
      problem: 'stuck at record 4813: the destination answered 400',
    }));
    expect(within(card).getByText('Failing')).toHaveAttribute('data-tone', 'warning');
    expect(valueOf(card, 'Problem')).toHaveTextContent('stuck at record 4813');
    expect(screen.getByText('Audit forwarding failing')).toBeInTheDocument();
    expect(screen.queryByText('Receives the audit log')).toBeNull();
  });

  it('does not call a destination it knows nothing of healthy', async () => {
    const { card } = await siemPage(undefined, () => null);
    expect(within(card).getByText('No status reported')).toHaveAttribute('data-tone', 'neutral');
    expect(card).toHaveTextContent('either nothing was tried yet, or this server does not forward');
    expect(screen.getByText('Set to receive the audit log')).toBeInTheDocument();
    expect(screen.queryByText('Receives the audit log')).toBeNull();
  });

  it('shows where the log itself does not continue, and accepts it only when asked', async () => {
    const user = userEvent.setup();
    const { card, runtime, siem } = await siemPage(broken);
    const call = vi.spyOn(runtime.transport, 'call');
    expect(within(card).getByText('Stopped', { selector: '[data-tone]' })).toHaveAttribute(
      'data-tone',
      'danger',
    );
    expect(screen.getByText('Audit forwarding stopped')).toBeInTheDocument();
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'does not continue at record 4791: it was cut or changed there. A reset stops there again',
    );
    const dialog = await openReset();
    expect(dialog).toHaveTextContent('sent again from its first record');
    const accept = within(dialog).getByRole('checkbox', {
      name: 'Accept that the audit log was cut or changed at record 4791',
    });
    expect(accept).not.toBeChecked();
    expect(dialog).toHaveTextContent('Without this, forwarding stops at record 4791 again.');
    expect(within(dialog).getByRole('button', { name: 'Reset' })).toBeDisabled();
    await user.click(accept);
    expect(dialog).toHaveTextContent(
      'that record is marked with who accepted the break, when and why',
    );
    await user.type(reasonIn(dialog), 'Restored from the nightly backup');
    await user.click(within(dialog).getByRole('button', { name: 'Accept the break and reset' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByRole('region', { name: 'Notifications' })).toHaveTextContent(
      'It starts again at the first record of the log.',
    );
    expect(call.mock.calls.find(([id]) => id === 'resetAuditForwarding')?.[1]).toMatchObject({
      path: { id: siem.id },
      body: { reason: 'Restored from the nightly backup', accept_break_at: 4791 },
    });
    const breaks = await screen.findByRole('list', { name: 'Accepted breaks' });
    await waitFor(() =>
      expect(breaks).toHaveTextContent(
        /Record 4,791: accepted by .+ on \d{4}-\d{2}-\d{2} .+: Restored from the nightly backup/,
      ),
    );
    expect(card).toHaveTextContent(
      'The log sent does not continue at these records: it was cut or changed there, and an ' +
        'administrator accepted it.',
    );
    // Reset to the beginning: nothing is claimed to be taken again yet.
    expect(await within(card).findByText('Nothing taken yet')).toBeInTheDocument();
  });

  it('resets without accepting anything when the box is left alone', async () => {
    const user = userEvent.setup();
    const { runtime } = await siemPage(broken);
    const call = vi.spyOn(runtime.transport, 'call');
    const dialog = await openReset();
    await user.type(reasonIn(dialog), 'Try once more');
    await user.click(within(dialog).getByRole('button', { name: 'Reset' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(call.mock.calls.find(([id]) => id === 'resetAuditForwarding')?.[1]).toMatchObject({
      body: { accept_break_at: null },
    });
    expect(screen.queryByRole('list', { name: 'Accepted breaks' })).toBeNull();
  });

  it('offers no break to accept where the server names none', async () => {
    const { card } = await siemPage(undefined, (s) => ({
      ...s!,
      stopped: true,
      problem:
        'record 4812 that was sent is no longer in the log as it was sent: the log was restored, ' +
        'cut or rewritten',
    }));
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'Nothing more is sent. A reset sends the log again from its first record.',
    );
    const dialog = await openReset();
    expect(within(dialog).queryByRole('checkbox')).toBeNull();
  });

  it('says so when the audit log cannot tell who accepted a break', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const siem = await siemOf(runtime);
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      if (args[0] === 'listAuditRecords')
        throw new ApiError({
          status: 503,
          code: 'unavailable',
          title: 'Unavailable',
          operationId: 'listAuditRecords',
        });
      const result = (await call(...args)) as { body: IntegrationView };
      return args[0] === 'getIntegration'
        ? {
            ...result,
            body: {
              ...result.body,
              audit_forwarding: { ...result.body.audit_forwarding!, accepted_breaks: [12] },
            },
          }
        : result;
    }) as typeof call);
    renderApp({ path: paths.integration(siem.id), runtime });
    const breaks = await screen.findByRole('list', { name: 'Accepted breaks' });
    await waitFor(() => expect(breaks).toHaveTextContent('could not be read from the audit log'), {
      timeout: 5_000,
    });
    expect(breaks).not.toHaveTextContent('accepted by');
  });

  it('tells who cannot read the audit log where the reason is', async () => {
    // No role of today holds admin.manage without audit.read; `whoAmI` is what decides.
    const runtime = testRuntime({ roles: ['admin'] });
    const siem = await siemOf(runtime);
    const call = runtime.transport.call.bind(runtime.transport);
    const spy = vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      const result = (await call(...args)) as { body: unknown };
      if (args[0] === 'whoAmI') {
        const who = result.body as { permissions: { permission: string }[] };
        return {
          ...result,
          body: {
            ...who,
            permissions: who.permissions.filter((p) => p.permission !== 'audit.read'),
          },
        };
      }
      if (args[0] !== 'getIntegration') return result;
      const view = result.body as IntegrationView;
      return {
        ...result,
        body: { ...view, audit_forwarding: { ...view.audit_forwarding!, accepted_breaks: [12] } },
      };
    }) as typeof call);
    renderApp({ path: paths.integration(siem.id), runtime });
    const breaks = await screen.findByRole('list', { name: 'Accepted breaks' });
    await waitFor(() =>
      expect(breaks).toHaveTextContent(
        'Record 12: Who accepted it and why is in the audit log, which your roles cannot read.',
      ),
    );
    expect(spy.mock.calls.some(([id]) => id === 'listAuditRecords')).toBe(false);
  });

  it('says that a stopped destination takes nothing until it is reset', async () => {
    const { card } = await siemPage(broken);
    expect(valueOf(card, 'Stopped')).toHaveTextContent(
      'Yes: nothing more is sent until it is reset',
    );
  });

  it('offers no reset of a destination that is disabled, and says that nothing is sent', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const siem = await siemOf(runtime);
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      const result = (await call(...args)) as { body: IntegrationView };
      return args[0] === 'getIntegration'
        ? { ...result, body: { ...result.body, enabled: false } }
        : result;
    }) as typeof call);
    renderApp({ path: paths.integration(siem.id), runtime });
    const card = await screen.findByRole('region', { name: 'Audit forwarding' });
    expect(within(card).getByText('Disabled: nothing is sent')).toBeInTheDocument();
    const button = within(card).getByRole('button', { name: 'Reset forwarding…' });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute(
      'title',
      'The integration is disabled: it does not forward the audit log',
    );
    expect(screen.queryByText('Receives the audit log')).toBeNull();
  });

  it('shows the server’s refusal of a reset', async () => {
    const user = userEvent.setup();
    const { runtime } = await siemPage(broken);
    const dialog = await openReset();
    vi.spyOn(runtime.transport, 'call').mockRejectedValueOnce(
      new ApiError({
        status: 409,
        code: 'conflict',
        title: 'Conflict',
        detail: 'forwarding has not stopped at a break at that record: see `broken_at`',
        operationId: 'resetAuditForwarding',
      }),
    );
    await user.type(reasonIn(dialog), 'Again');
    await user.click(within(dialog).getByRole('button', { name: 'Reset' }));
    expect(await within(dialog).findByRole('alert', { name: 'Refused' })).toHaveTextContent(
      'forwarding has not stopped at a break at that record',
    );
  });

  it('is not offered by a server with no forwarder', async () => {
    const { card } = await siemPage({ roles: ['admin'], unconfigured: ['audit_forwarding'] });
    const button = within(card).getByRole('button', { name: 'Reset forwarding…' });
    await waitFor(() => expect(button).toBeDisabled());
    expect(card).toHaveTextContent('no audit forwarder is configured on this server');
  });
});

describe('The state of a destination', () => {
  const base = { enabled: true, forward_audit: true } as IntegrationView;
  const status = { last_seq: 10, failures: 0, stopped: false };

  it('puts stopped and failing before what was once taken', () => {
    expect(forwardingState({ ...base, forward_audit: false })).toBeNull();
    expect(forwardingState({ ...base, enabled: false })?.label).toBe('Disabled: nothing is sent');
    expect(forwardingState({ ...base })?.label).toBe('No status reported');
    expect(forwardingState({ ...base, audit_forwarding: status })?.tone).toBe('success');
    expect(
      forwardingState({ ...base, audit_forwarding: { ...status, stopped: true, failures: 2 } })
        ?.label,
    ).toBe('Stopped');
    expect(forwardingState({ ...base, audit_forwarding: { ...status, problem: 'x' } })?.label).toBe(
      'Failing',
    );
    expect(forwardingState({ ...base, audit_forwarding: { ...status, last_seq: 0 } })?.label).toBe(
      'Nothing taken yet',
    );
  });
});
