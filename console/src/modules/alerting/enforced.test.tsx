import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { paths } from '@/app/paths';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime } from '@/test/utils';

// `enforced`: whether the running engines act on a routing record as stored.

const tab = async (label: string) => {
  const grid = await screen.findByRole('grid', { name: label });
  await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
  return grid;
};

describe('what the running engines act on', () => {
  it('says a route or suppression the engines do not run', async () => {
    const runtime = testRuntime({ roles: ['detection'] });
    answerWith(runtime, 'listNotificationRoutes', (p) => ({
      ...p,
      items: p.items.map((r) => ({ ...r, enforced: false, spec: { ...r.spec, enabled: true } })),
    }));
    const view = renderApp({ path: paths.alertRouting('routes'), runtime });
    const grid = await tab('Notification routes');
    expect(within(grid).getAllByText('Enabled, not running').length).toBeGreaterThan(0);
    view.unmount();
    answerWith(runtime, 'listSuppressions', (p) => ({
      ...p,
      items: p.items.map((s) => ({
        ...s,
        enforced: false,
        spec: { ...s.spec, enabled: true, expires_at: '2027-12-01T00:00:00Z' },
      })),
    }));
    renderApp({ path: paths.alertRouting('suppressions'), runtime });
    const list = await tab('Suppressions');
    expect(within(list).getAllByText('Enabled, not running').length).toBeGreaterThan(0);
    expect(within(list).queryByText('Enabled')).toBeNull();
  });

  it.each([
    ['scanners', 'Known scanners', 'listKnownScanners'],
    ['windows', 'Maintenance windows', 'listMaintenanceWindows'],
  ] as const)('says on the %s tab what is in force and what is not', async (name, label, op) => {
    const runtime = testRuntime({ roles: ['detection'] });
    const inForce = (await runtime.transport.call(op, { query: {} })).body.items;
    expect(inForce.some((r) => r.enforced)).toBe(true);
    const view = renderApp({ path: paths.alertRouting(name), runtime });
    const grid = await tab(label);
    expect(within(grid).getAllByText('In force').length).toBeGreaterThan(0);
    view.unmount();

    // One the engines have not taken up is not said to be in force.
    const later = '2027-12-01T00:00:00Z';
    if (op === 'listKnownScanners')
      answerWith(runtime, op, (p) => ({
        ...p,
        items: p.items.map((r) => ({
          ...r,
          enforced: false,
          spec: { ...r.spec, expires_at: later },
        })),
      }));
    else
      answerWith(runtime, op, (p) => ({
        ...p,
        items: p.items.map((r) => ({
          ...r,
          enforced: false,
          spec: { ...r.spec, end: later, repeat_every: null },
        })),
      }));
    renderApp({ path: paths.alertRouting(name), runtime });
    const again = await tab(label);
    expect(within(again).getAllByText('Not in force').length).toBeGreaterThan(0);
    expect(within(again).queryByText('In force')).toBeNull();
  });
});
