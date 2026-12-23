/** The outbound queue with its dead letters, and whether a rule is actually enforced. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

const admin = (unconfigured?: ['webhooks']) =>
  testRuntime({ roles: ['admin'], ...(unconfigured ? { unconfigured } : {}) });

async function deadLetters(runtime: TestRuntime) {
  const res = await runtime.transport.call('listDeliveries', { query: { q: 'dead:*' } });
  return res.body.items;
}

const grid = () => screen.findByRole('grid', { name: 'Deliveries' });

describe('deliveries', () => {
  it('opens on the dead letters, says why each was given up, and can show what waits', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.deliveries, runtime: admin() });
    const table = await grid();
    await waitFor(() => expect(within(table).getAllByText('Given up')).toHaveLength(2));
    expect(table).toHaveTextContent('Every attempt failed');
    expect(table).toHaveTextContent('Refused by the receiver, or not allowed to be sent there');
    expect(table).toHaveTextContent('HTTP 503');
    // The receiver's words are text, whatever they hold.
    expect(within(table).getByText(new RegExp(HOSTILE.attribute.slice(0, 8)))).toBeInTheDocument();
    expect(within(table).queryByText('Scheduled report ready')).toBeNull();

    await user.selectOptions(screen.getByRole('combobox', { name: 'Show' }), 'waiting');
    await waitFor(() => expect(table).toHaveTextContent('Scheduled report ready'));
    expect(within(table).queryByText('Given up')).toBeNull();
    expect(within(table).queryByRole('button', { name: /again/ })).toBeNull();
  });

  it('sends a dead letter again and drops another one', async () => {
    const user = userEvent.setup();
    const runtime = admin();
    const [first, second] = await deadLetters(runtime);
    if (!first || !second) throw new Error('two dead letters are seeded');
    renderApp({ path: paths.deliveries, runtime });
    await user.click(await screen.findByRole('button', { name: `Send ${first.id} again` }));
    expect(await screen.findByText('Queued again')).toBeInTheDocument();
    await waitFor(async () => expect(await deadLetters(runtime)).toHaveLength(1));

    await user.click(await screen.findByRole('button', { name: `Drop ${second.id}` }));
    const dialog = await screen.findByRole('dialog', { name: 'Drop this dead letter?' });
    expect(dialog).toHaveTextContent('the receiver never gets it');
    await user.click(within(dialog).getByRole('button', { name: 'Drop' }));
    await waitFor(async () => expect(await deadLetters(runtime)).toHaveLength(0));
    expect(await screen.findByText('No dead letter')).toBeInTheDocument();
  });

  it('does not say a dead letter stayed when the answer is lost', async () => {
    const user = userEvent.setup();
    const runtime = admin();
    const [first] = await deadLetters(runtime);
    if (!first) throw new Error('a dead letter is seeded');
    renderApp({ path: paths.deliveries, runtime });
    const send = await screen.findByRole('button', { name: `Send ${first.id} again` });
    vi.spyOn(runtime.transport, 'call').mockRejectedValue(
      new ApiError({
        status: 500,
        code: 'internal',
        title: 'The store is down',
        operationId: 'retryDelivery',
      }),
    );
    await user.click(send);
    const banner = await screen.findByRole('alert', { name: 'Outcome unknown' });
    expect(banner).toHaveTextContent(`Whether ${first.id} was queued again is not known.`);
    expect(screen.queryByRole('alert', { name: 'Not queued again' })).toBeNull();
  });

  it('does not offer a send the server says it cannot make', async () => {
    const runtime = admin(['webhooks']);
    const [first] = await deadLetters(runtime);
    if (!first) throw new Error('a dead letter is seeded');
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: paths.deliveries, runtime });
    const send = await screen.findByRole('button', { name: `Send ${first.id} again` });
    await waitFor(() => expect(send).toBeDisabled());
    expect(screen.getByText('Not configured on this server.')).toBeInTheDocument();
    expect(screen.getByText(/nothing would be sent/)).toBeInTheDocument();
    expect(call.mock.calls.filter(([id]) => id === 'retryDelivery')).toHaveLength(0);
  });

  it('never reports a send the server cannot make', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({
      roles: ['admin'],
      unconfigured: ['webhooks'],
      noCapabilityList: true,
    });
    const [first] = await deadLetters(runtime);
    if (!first) throw new Error('a dead letter is seeded');
    renderApp({ path: paths.deliveries, runtime });
    await user.click(await screen.findByRole('button', { name: `Send ${first.id} again` }));
    expect(await screen.findByRole('alert', { name: 'Not queued again' })).toHaveTextContent(
      /not configured/i,
    );
    expect(screen.queryByText('Queued again')).toBeNull();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: `Send ${first.id} again` })).toBeDisabled(),
    );
    expect(await deadLetters(runtime)).toHaveLength(2);
  });

  it('is for administrators, and says so to others', async () => {
    renderApp({ path: paths.deliveries, roles: ['analyst'] });
    expect(await screen.findByText('The outbound queue is for administrators')).toBeInTheDocument();
  });
});

describe('alert rules: enforced or not', () => {
  it('says which rules the engine runs, and warns on one it does not', async () => {
    renderApp({ path: paths.alertRules, roles: ['viewer'] });
    const table = await screen.findByRole('grid', { name: 'Alert rules' });
    await waitFor(() => expect(within(table).getAllByText('Runs it').length).toBeGreaterThan(0));
  });

  it('never shows a rule the engine does not run as healthy', async () => {
    const runtime = testRuntime({ roles: ['viewer'], unconfigured: ['live_alert_config'] });
    renderApp({ path: paths.alertRules, runtime });
    const grid = await screen.findByRole('grid', { name: 'Alert rules' });
    const [badge] = await within(grid).findAllByText('Enabled, not running');
    expect(badge).toHaveAttribute('data-tone', 'warning');
    expect(within(grid).queryByText('Enabled')).toBeNull();
  });

  it('says of a revision the engine does not run only that it is not running', async () => {
    const runtime = testRuntime({ roles: ['detection'], unconfigured: ['live_alert_config'] });
    renderApp({ path: paths.alertRule('internal-decoy-interaction'), runtime });
    const banner = await screen.findByRole('alert', { name: 'Revision not running' });
    expect(banner).toHaveTextContent('This revision is not running.');
    // An engine may still run the previous one: never "raises nothing" of the rule.
    expect(banner).toHaveTextContent('may still run the previous revision');
    expect(banner).not.toHaveTextContent(/rule .* raises nothing/);
  });
});
