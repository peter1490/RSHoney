/** Alerts as evidence: how many sessions a case keeps of them, and the ones that stay put. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import type { AlertView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

async function cutAlert(runtime: TestRuntime, total: number): Promise<AlertView> {
  const r = await runtime.transport.call('listAlerts', { query: { limit: 500 } });
  const a = r.body.items.find((x) => x.sessions_cut && x.sessions_total === total);
  if (!a) throw new Error(`no cut alert of ${total} sessions`);
  return a;
}

async function caseWhere(runtime: TestRuntime, held: boolean) {
  const r = await runtime.transport.call('listCases', { query: { limit: 200 } });
  const c = r.body.items.find((x) => x.status !== 'closed' && !!x.legal_hold === held);
  if (!c) throw new Error('no such case');
  return c;
}

async function linkTo(caseId: string) {
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Link to case' }));
  const dialog = screen.getByRole('dialog', { name: 'Link this alert to a case' });
  const id = within(dialog).getByRole('textbox', { name: 'Case identifier' });
  await user.clear(id);
  await user.type(id, caseId);
  await user.click(within(dialog).getByRole('button', { name: 'Link' }));
  return dialog;
}

describe('an alert with more sessions than its list', () => {
  it('says how many are listed and what a case keeps of the others', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await cutAlert(runtime, 210);
    renderApp({ path: paths.alert(a.id), runtime });
    const listed = await screen.findByText(/sessions are listed of/);
    expect(listed).toHaveTextContent('32 sessions are listed of at least 210.');
    expect(listed).toHaveTextContent(
      'grouped by source address or decoy; otherwise only the listed ones',
    );
  });

  it('claims no total it was not given', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await cutAlert(runtime, 210);
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      const result = (await call(...args)) as { body: AlertView };
      return args[0] === 'getAlert'
        ? { ...result, body: { ...result.body, sessions_total: null } }
        : result;
    }) as typeof call);
    renderApp({ path: paths.alert(a.id), runtime });
    const listed = await screen.findByText(/sessions are listed/);
    expect(listed).toHaveTextContent(/^32 sessions are listed; the alert has more\. A case keeps/);
    expect(listed).not.toHaveTextContent('at least');
  });

  it('warns, after linking, that the case does not keep them all', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await cutAlert(runtime, 210);
    const c = await caseWhere(runtime, false);
    renderApp({ path: paths.alert(a.id), runtime });
    await linkTo(c.id);
    const kept = await screen.findByRole('alert', { name: 'Sessions kept as evidence' });
    expect(kept).toHaveTextContent(
      'The case keeps 32 of at least 210 sessions of this alert; the others may not be kept.',
    );
    expect(kept).toHaveTextContent('Attach them to the case as session items.');
  });

  it('says when the case keeps every one of them', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await cutAlert(runtime, 57);
    const c = await caseWhere(runtime, false);
    renderApp({ path: paths.alert(a.id), runtime });
    await linkTo(c.id);
    const kept = await screen.findByRole('note', { name: 'Sessions kept as evidence' });
    expect(kept).toHaveTextContent('The case keeps all 57 sessions of this alert.');
  });
});

describe('an alert that is evidence of a kept case', () => {
  it('is not moved, and the server’s words say why', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await cutAlert(runtime, 57);
    const held = await caseWhere(runtime, true);
    const other = await caseWhere(runtime, false);
    await runtime.transport.call('linkAlertToCase', {
      path: { id: a.id },
      body: { case_id: held.id },
      ifMatch: a.etag,
    });
    renderApp({ path: paths.alert(a.id), runtime });
    const dialog = await linkTo(other.id);
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'the alert is evidence of a case on legal hold and stays linked to it; attach it to the ' +
        'other case as an item',
    );
    const now = await runtime.transport.call('getAlert', { path: { id: a.id } });
    expect(now.body.case_id).toBe(held.id);
  });

  it('is read again when the link failed although it may have been stored', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const a = await cutAlert(runtime, 57);
    const c = await caseWhere(runtime, false);
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      if (args[0] !== 'linkAlertToCase') return call(...args);
      await call(...args);
      throw new ApiError({
        status: 503,
        code: 'unavailable',
        title: 'Unavailable',
        detail: 'the change is recorded and the passes keep the evidence, but the store failed',
        operationId: 'linkAlertToCase',
      });
    }) as typeof call);
    renderApp({ path: paths.alert(a.id), runtime });
    const dialog = await linkTo(c.id);
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('the change is recorded');
    await waitFor(() =>
      expect(screen.getByRole('link', { name: c.id })).toHaveAttribute(
        'href',
        expect.stringContaining(c.id),
      ),
    );
  });
});
