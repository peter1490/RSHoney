/**
 * The console while the browser is offline: nothing asked for is held back to be sent later, and
 * a page that polls keeps trying, so that it can say what it could not read.
 */

import { onlineManager } from '@tanstack/react-query';
import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { createQueryClient } from './AppProviders';
import { paths } from './paths';

const unreachable = () =>
  new ApiError({
    status: 0,
    code: 'network',
    title: 'The API could not be reached',
    detail: 'Check the connection and retry.',
  });

/** Calls fail as `fetch` does while the browser is offline. */
function network(runtime: TestRuntime) {
  type Untyped = (...args: unknown[]) => Promise<unknown>;
  const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
  const answer: Untyped = (...args) =>
    onlineManager.isOnline() ? call(...args) : Promise.reject(unreachable());
  const spy = vi
    .spyOn(runtime.transport, 'call')
    .mockImplementation(answer as unknown as typeof runtime.transport.call);
  return (id: string) => spy.mock.calls.filter((c) => c[0] === id).length;
}

afterEach(() => {
  onlineManager.setOnline(true);
});

describe('offline', () => {
  it('sends a kill switch when it is engaged, and never later', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const sent = network(runtime);
    renderApp({
      path: paths.engageKillSwitch('global'),
      runtime,
      queryClient: createQueryClient(),
    });
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Stop');
    act(() => onlineManager.setOnline(false));
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    expect(sent('engageKillSwitch')).toBe(1);
    expect(
      await within(dialog).findByRole('alert', { name: 'Outcome unknown' }),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await act(async () => {
      onlineManager.setOnline(true);
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(sent('engageKillSwitch')).toBe(1);
  });

  it('keeps reading the kill switches, and says that it could not', async () => {
    const runtime = testRuntime({ roles: ['viewer'] });
    const sent = network(runtime);
    const { queryClient } = renderApp({
      path: paths.killSwitches,
      runtime,
      queryClient: createQueryClient(),
    });
    await screen.findByRole('list', { name: 'Engaged switches' });
    const before = sent('listKillSwitches');
    act(() => onlineManager.setOnline(false));
    await act(async () => {
      void queryClient.refetchQueries();
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(sent('listKillSwitches')).toBeGreaterThan(before);
    // Read again twice, a moment apart, before the failure is shown.
    const alert = await screen.findByRole('alert', { name: 'Not up to date' }, { timeout: 5_000 });
    expect(alert).toHaveTextContent('The last refresh failed');
  });
});
