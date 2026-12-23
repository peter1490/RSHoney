/** A report schedule is changed, paused and deleted. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

const schedules = async (runtime: TestRuntime) =>
  (await runtime.transport.call('listReportSchedules', { query: { limit: 200 } })).body.items;

describe('report schedules', () => {
  it('pauses a schedule, then deletes it', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['intel'] });
    const [first] = await schedules(runtime);
    if (!first) throw new Error('no schedule is seeded');
    renderApp({ path: `${paths.reports}?tab=schedules`, runtime });
    const grid = await screen.findByRole('grid', { name: 'Schedules' });
    await user.click(await within(grid).findByText(first.name));
    let dialog = await screen.findByRole('dialog', { name: `Schedule ${first.name}` });
    await user.click(within(dialog).getByRole('checkbox', { name: 'Enabled' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Schedule saved')).toBeInTheDocument();
    const saved = (await schedules(runtime)).find((s) => s.id === first.id);
    expect(saved?.enabled).toBe(!first.enabled);
    expect(saved?.recipients).toEqual(first.recipients);
    expect(saved?.revision).toBe(first.revision + 1);

    await user.click(within(grid).getByText(first.name));
    dialog = await screen.findByRole('dialog', { name: `Schedule ${first.name}` });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: `Delete ${first.name}` });
    expect(confirm).toHaveTextContent('The reports it produced stay');
    await user.click(within(confirm).getByRole('button', { name: 'Delete the schedule' }));
    await waitFor(async () =>
      expect((await schedules(runtime)).some((s) => s.id === first.id)).toBe(false),
    );
  });
});
