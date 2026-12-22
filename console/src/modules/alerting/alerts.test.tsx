import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type { AlertView } from '@/api/schemas';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { alertQuery } from './AlertsPage';
import { paths } from '@/app/paths';

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Nothing attacker-controlled became markup, a script, a link target or a download. */
function expectInert() {
  expect(document.querySelector('img, script, iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href).not.toMatch(/^\s*(javascript|data|vbscript):/i);
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

async function alerts(runtime: TestRuntime, q: string): Promise<AlertView[]> {
  const res = await runtime.transport.call('listAlerts', { query: { q, limit: 500 } });
  return res.body.items;
}

function search(router: { state: { location: { search: string } } }) {
  return new URLSearchParams(router.state.location.search);
}

describe('alert queue', () => {
  it('combines the query, the status and the severity floor', () => {
    expect(alertQuery('', 'open', '')).toBe('status:open');
    expect(alertQuery('rule:x', 'all', 'high')).toBe(
      '(rule:x) AND (severity:critical OR severity:high)',
    );
    expect(alertQuery('  ', 'bogus', 'bogus')).toBe('');
  });

  it('lists open alerts from the mock, keeps filters in the URL and opens an alert', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `${paths.alerting}?range=7d`, roles: ['analyst'] });
    const grid = await screen.findByRole('grid', { name: 'Alerts' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    expect(within(grid).queryByText('Closed')).toBeNull();

    await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'closed');
    expect(search(router).get('status')).toBe('closed');
    await waitFor(() => expect(within(grid).queryByText('Open')).toBeNull());

    await user.selectOptions(screen.getByRole('combobox', { name: 'Severity at least' }), 'high');
    expect(search(router).get('min')).toBe('high');

    const input = screen.getByRole('combobox', { name: 'Alert query' });
    await user.clear(input);
    await user.type(input, 'rule:internal-decoy-interaction');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(search(router).get('q')).toBe('rule:internal-decoy-interaction');

    await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'all');
    await waitFor(() =>
      expect(within(grid).getAllByRole('link', { name: /^Internal decoy/ }).length).toBeGreaterThan(
        0,
      ),
    );
    await user.click(within(grid).getAllByRole('link', { name: /^Internal decoy/ })[0]!);
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/alerting\/alerts\/alr_/),
    );
    expect(search(router).get('range')).toBe('7d');
  });

  it('shows the API’s query errors next to the query bar', async () => {
    renderApp({ path: `${paths.alerting}?q=${encodeURIComponent('nosuchfield:x')}` });
    expect(await screen.findByRole('alert', { name: 'Query errors' })).toBeInTheDocument();
  });

  it('renders hostile titles as text', async () => {
    renderApp({ path: `${paths.alerting}?status=all&q=rule:suspicious-user-agent` });
    const grid = await screen.findByRole('grid', { name: 'Alerts' });
    await waitFor(() =>
      expect(within(grid).getAllByText(new RegExp(escape(HOSTILE.markup))).length).toBe(1),
    );
    expectInert();
  });

  it('shows a failure state with a retry', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const real = runtime.transport.call.bind(runtime.transport);
    const spy = vi
      .spyOn(runtime.transport, 'call')
      .mockImplementation(((id: string, ...rest: unknown[]) =>
        id === 'listAlerts'
          ? Promise.reject(
              new ApiError({ status: 503, code: 'unavailable', title: 'Service unavailable' }),
            )
          : (real as (...a: unknown[]) => Promise<unknown>)(
              id,
              ...rest,
            )) as typeof runtime.transport.call);
    renderApp({ path: paths.alerting, runtime });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
    spy.mockRestore();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('grid', { name: 'Alerts' })).toBeInTheDocument();
  });

  it('acknowledges the selected open alerts', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: paths.alerting, runtime });
    const grid = await screen.findByRole('grid', { name: 'Alerts' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    const before = (await alerts(runtime, 'status:open')).length;
    const boxes = within(grid).getAllByRole('checkbox', { name: /Select row/ });
    await user.click(boxes[0]!);
    await user.click(boxes[1]!);
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect(await screen.findByText('2 alerts acknowledged')).toBeInTheDocument();
    expect((await alerts(runtime, 'status:open')).length).toBe(before - 2);
  });
});

describe('acknowledging several alerts', () => {
  it('does not say one stayed open when its answer is lost', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: paths.alerting, runtime });
    const grid = await screen.findByRole('grid', { name: 'Alerts' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    const boxes = within(grid).getAllByRole('checkbox', { name: /Select row/ });
    await user.click(boxes[0]!);
    await user.click(boxes[1]!);
    const failure = (status: number, code: 'network' | 'precondition_failed') =>
      new ApiError({ status, code, title: 'Failed', operationId: 'acknowledgeAlert' });
    const real = runtime.transport.call.bind(runtime.transport) as unknown as (
      ...a: unknown[]
    ) => Promise<unknown>;
    // The first answer is lost, the second is a refusal.
    const failures = [failure(0, 'network'), failure(412, 'precondition_failed')];
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: unknown[]) =>
      args[0] === 'acknowledgeAlert'
        ? Promise.reject(failures.shift())
        : real(...args)) as typeof runtime.transport.call);
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('1 of 2 alerts: outcome unknown')).toBeInTheDocument();
    expect(notes).toHaveTextContent('read the queue again before trying again');
    expect(notes).toHaveTextContent('1 more could not be acknowledged.');
  });
});

describe('one alert', () => {
  it('explains the severity and shows the internal-decoy call-out (W3)', async () => {
    const runtime = testRuntime({ roles: ['viewer'] });
    const [internal] = await alerts(runtime, 'rule:internal-decoy-interaction');
    if (!internal) throw new Error('no internal alert');
    renderApp({ path: paths.alert(internal.id), runtime });
    expect(await screen.findByRole('heading', { name: internal.title })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Severity meaning' })).toHaveTextContent(
      /What critical means.*internal decoy/,
    );
    expect(await screen.findByRole('region', { name: 'Internal decoy' })).toBeInTheDocument();
  });

  it('correlates an exploit alert with our exposure (W1)', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const [exploit] = await alerts(runtime, 'rule:exploit-on-product-we-run');
    if (!exploit) throw new Error('no exploit alert');
    renderApp({ path: paths.alert(exploit.id), runtime });
    const region = await screen.findByRole('region', { name: 'Exposure' });
    await waitFor(() => expect(region).not.toHaveTextContent('reading our exposure'));
    expect(within(region).getAllByRole('link').length).toBeGreaterThan(0);
  });

  it('disables triage for a viewer, with the reason', async () => {
    const runtime = testRuntime({ roles: ['viewer'] });
    const [open] = await alerts(runtime, 'status:open');
    renderApp({ path: paths.alert(open!.id), runtime });
    const ack = await screen.findByRole('button', { name: 'Acknowledge' });
    expect(ack).toBeDisabled();
    expect(ack.getAttribute('title')).toMatch(/^Your roles do not include/);
    expect(screen.getByRole('button', { name: 'Close' })).toBeDisabled();
  });

  it('acknowledges, and says so when the alert changed meanwhile (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const [a, b] = await alerts(runtime, 'status:open');
    if (!a || !b) throw new Error('no open alerts');

    renderApp({ path: paths.alert(a.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Acknowledge' }));
    expect(await screen.findByText('Alert acknowledged')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeDisabled());

    // Someone else assigns the second alert after the page read it.
    const view = renderApp({ path: paths.alert(b.id), runtime });
    const ack = await within(view.container).findByRole('button', { name: 'Acknowledge' });
    await runtime.transport.call('assignAlert', {
      path: { id: b.id },
      body: { assignee: 'user:someone-else' },
      ifMatch: b.etag,
    });
    await user.click(ack);
    expect(
      await within(view.container).findByText(/This alert changed since it was opened/),
    ).toBeInTheDocument();
  });

  it('assigns: refuses a malformed assignee, then accepts a principal', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const [a] = await alerts(runtime, 'status:open');
    renderApp({ path: paths.alert(a!.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Assign' }));
    const dialog = await screen.findByRole('dialog', { name: 'Assign this alert' });
    const input = within(dialog).getByRole('textbox', { name: 'Assignee' });
    await user.clear(input);
    await user.type(input, 'jdoe');
    await user.click(within(dialog).getByRole('button', { name: 'Assign' }));
    expect(await within(dialog).findByText(/user:<subject>/)).toBeInTheDocument();
    await user.clear(input);
    await user.type(input, 'user:jdoe');
    await user.click(within(dialog).getByRole('button', { name: 'Assign' }));
    expect(await screen.findByText('Alert assigned')).toBeInTheDocument();
    expect(await screen.findByText('user:jdoe')).toBeInTheDocument();
  });

  it('links to a case: refuses an unknown identifier, then links', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const [a] = await alerts(runtime, 'status:open');
    renderApp({ path: paths.alert(a!.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Link to case' }));
    const dialog = await screen.findByRole('dialog', { name: 'Link this alert to a case' });
    const input = within(dialog).getByRole('textbox', { name: 'Case identifier' });
    await user.type(input, 'not-a-case');
    await user.click(within(dialog).getByRole('button', { name: 'Link' }));
    expect(await within(dialog).findByText(/must match pattern|no such case/)).toBeInTheDocument();
    const open = within(dialog).getByRole('combobox', { name: 'Open case' });
    const caseId = within(open).getAllByRole('option')[1]!.getAttribute('value')!;
    await user.selectOptions(open, caseId);
    expect(input).toHaveValue(caseId);
    await user.click(within(dialog).getByRole('button', { name: 'Link' }));
    expect(await screen.findByText('Alert linked to the case')).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: caseId })).toHaveAttribute(
      'href',
      `/cases/${caseId}`,
    );
  });

  it('closes only after confirmation, with a reason', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const [a] = await alerts(runtime, 'status:open');
    renderApp({ path: paths.alert(a!.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Close' }));
    const dialog = await screen.findByRole('dialog', { name: 'Close this alert?' });
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: 'Close reason' }),
      'benign',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect((await runtime.transport.call('getAlert', { path: { id: a!.id } })).body.status).toBe(
      'open',
    );
    await user.click(screen.getByRole('button', { name: 'Close' }));
    const again = await screen.findByRole('dialog', { name: 'Close this alert?' });
    await user.selectOptions(
      within(again).getByRole('combobox', { name: 'Close reason' }),
      'benign',
    );
    await user.click(within(again).getByRole('button', { name: 'Close alert' }));
    expect(await screen.findByText('Alert closed')).toBeInTheDocument();
    const after = (await runtime.transport.call('getAlert', { path: { id: a!.id } })).body;
    expect(after).toMatchObject({ status: 'closed', close_reason: 'benign' });
  });

  it('shows a failure state for an unknown alert', async () => {
    renderApp({ path: paths.alert('alr_01hzzzzzzzzzzzzzzzzzzzzz') });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});
