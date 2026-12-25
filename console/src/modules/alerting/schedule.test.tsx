import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type * as S from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import {
  calendarBody,
  calendarDraft,
  calendarProblems,
  describeCalendar,
  describeDigest,
  describeMaxSeverity,
  describeRate,
  digestBody,
  digestDraft,
  intList,
  rateBody,
  rateDraft,
} from './schedule';

describe('Route rate limits and digests, as the form reads them', () => {
  it('turns a switched-on draft into the contract object, and refuses one that is not valid', () => {
    expect(rateBody(rateDraft(null))).toBeNull();
    const on = { ...rateDraft(null), on: true };
    expect(rateBody(on)).toEqual({
      max: 20,
      per: '1h',
      overflow: 'digest',
      exempt_min_severity: null,
    });
    for (const max of ['', '0', '-1', '2.5', 'ten', '1234567890'])
      expect(rateBody({ ...on, max }), max).toBeUndefined();
    expect(rateBody({ ...on, per: '  ' })).toBeUndefined();

    expect(digestBody(digestDraft(null))).toBeNull();
    const digest = { ...digestDraft(null), on: true };
    expect(digestBody(digest)).toEqual({
      every: '1h',
      immediate_min_severity: null,
      max_items: null,
    });
    for (const maxItems of ['0', '1001', 'x'])
      expect(digestBody({ ...digest, maxItems }), maxItems).toBeUndefined();
    expect(digestBody({ ...digest, every: '' })).toBeUndefined();
  });

  it('reads a stored route back into the same draft, and describes it in words', () => {
    const rate: S.RouteRateLimit = {
      max: 1000,
      per: '10m',
      overflow: 'drop',
      exempt_min_severity: 'critical',
    };
    expect(rateBody(rateDraft(rate))).toEqual(rate);
    expect(describeRate(rate)).toBe('1,000 per 10m, then dropped; Critical and above exempt');
    expect(describeRate(null)).toBe('None');
    const digest: S.RouteDigest = {
      every: '15m',
      immediate_min_severity: 'high',
      max_items: 50,
    };
    expect(digestBody(digestDraft(digest))).toEqual(digest);
    expect(describeDigest(digest)).toBe('Every 15m, 50 listed; High and above at once');
    expect(describeDigest(undefined)).toBe('None');
  });
});

describe('Window calendars and severity caps, as the form reads them', () => {
  it('parses the number lists and says which field is not one', () => {
    expect(intList('1, -1 ,31')).toEqual({ values: [1, -1, 31], invalid: [] });
    expect(intList('1, x, 1000, 2.5').invalid).toEqual(['x', '1000', '2.5']);
    const draft = { ...calendarDraft(null), on: true, days: '1, first', months: '' };
    expect(calendarProblems(draft)).toEqual({ days: 'Not whole numbers: first' });
    expect(calendarBody(draft)).toBeUndefined();
    expect(calendarBody({ ...draft, days: '', at: ' ' })).toBeUndefined();
    expect(calendarBody(calendarDraft(null))).toBeNull();
  });

  it('keeps a stored calendar as it is, and says it in words', () => {
    const calendar: S.MaintenanceCalendar = {
      at: '02:00',
      duration: '3h',
      weekdays: ['sunday'],
      nth: [1],
      days: [],
      months: [1, 7],
      utc_offset: '+01:00',
    };
    expect(calendarBody(calendarDraft(calendar))).toEqual(calendar);
    expect(describeCalendar(calendar)).toBe('occurrence 1 of Sun months 1, 7, 02:00 +01:00 for 3h');
    expect(describeCalendar({ at: '23:30', duration: '30m' })).toBe(
      'every day, 23:30 +00:00 for 30m',
    );
    expect(describeMaxSeverity('medium')).toBe('Up to Medium');
    expect(describeMaxSeverity(null)).toBe('Every severity');
  });
});

/** The chat route of the mock, with a destination the workers deliver to. */
async function chatRoute(runtime: TestRuntime) {
  const routes = (await runtime.transport.call('listNotificationRoutes', {})).body.items;
  const chat = routes.find((r) => r.spec.name === 'chat-soc');
  if (!chat) throw new Error('no chat route');
  return chat;
}

const sent = (call: ReturnType<typeof vi.spyOn>, op: string) =>
  (call.mock.calls as unknown[][])
    .filter((c) => c[0] === op)
    .map((c) => (c[1] as { body: unknown }).body);

describe('Editing a route', () => {
  it('saves a rate limit and a digest, and shows them in the list', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const chat = await chatRoute(runtime);
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: `${paths.alertRouting('routes')}&edit=${chat.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    const limit = within(dialog).getByRole('group', { name: 'Rate limit' });
    await user.click(within(limit).getByRole('checkbox'));
    const max = within(limit).getByRole('textbox', { name: /^At most/ });
    await user.clear(max);
    await user.type(max, '0');
    expect(within(limit).getByText('A whole number, at least 1')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled();
    await user.clear(max);
    await user.type(max, '30');
    await user.selectOptions(
      within(limit).getByRole('combobox', { name: /^Beyond the limit/ }),
      'drop',
    );
    await user.selectOptions(
      within(limit).getByRole('combobox', { name: /^Never limit from/ }),
      'critical',
    );

    const digest = within(dialog).getByRole('group', { name: 'Digest' });
    await user.click(within(digest).getByRole('checkbox'));
    const items = within(digest).getByRole('textbox', { name: /^Alerts listed per digest/ });
    await user.type(items, '1001');
    expect(within(digest).getByText('From 1 to 1000')).toBeInTheDocument();
    await user.clear(items);
    await user.type(items, '200');
    await user.selectOptions(
      within(digest).getByRole('combobox', { name: /^Send at once from/ }),
      'high',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Route saved')).toBeInTheDocument();
    expect(sent(call, 'replaceNotificationRoute')).toEqual([
      expect.objectContaining({
        rate_limit: { max: 30, per: '1h', overflow: 'drop', exempt_min_severity: 'critical' },
        digest: { every: '1h', immediate_min_severity: 'high', max_items: 200 },
      }),
    ]);
    const grid = screen.getByRole('grid', { name: 'Notification routes' });
    expect(
      await within(grid).findByText('30 per 1h, then dropped; Critical and above exempt'),
    ).toBeInTheDocument();
    expect(
      within(grid).getByText('Every 1h, 200 listed; High and above at once'),
    ).toBeInTheDocument();
  });

  it('shows the server’s refusal of a duration at its field, and clears a limit switched off', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const chat = await chatRoute(runtime);
    await runtime.transport.call('replaceNotificationRoute', {
      path: { id: chat.id },
      body: {
        ...chat.spec,
        rate_limit: { max: 5, per: '10m' },
        digest: { every: '5m' },
      },
      ifMatch: chat.meta.etag,
    });
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: `${paths.alertRouting('routes')}&edit=${chat.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Route chat-soc' });
    const limit = within(dialog).getByRole('group', { name: 'Rate limit' });
    const digest = within(dialog).getByRole('group', { name: 'Digest' });
    const per = within(limit).getByRole('textbox', { name: /^Per/ });
    await user.clear(per);
    await user.type(per, '500ms');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(limit).findByText('must be at least 1s')).toBeInTheDocument();
    await user.clear(per);
    await user.type(per, '1h');
    const every = within(digest).getByRole('textbox', { name: /^Release after/ });
    await user.clear(every);
    await user.type(every, '30s');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(digest).findByText('must be at least 1m')).toBeInTheDocument();
    await user.click(within(digest).getByRole('checkbox'));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Route saved')).toBeInTheDocument();
    expect(sent(call, 'replaceNotificationRoute').at(-1)).toEqual(
      expect.objectContaining({ digest: null, rate_limit: expect.objectContaining({ max: 5 }) }),
    );
  });
});

describe('Editing a maintenance window', () => {
  it('saves a calendar with a severity cap, without repeat or end of series', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: `${paths.alertRouting('windows')}&new=1`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'New maintenance window' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Decoys/ }), 'edge-web-1');
    await user.type(within(dialog).getByRole('textbox', { name: /^Reason/ }), 'Monthly patching');
    await user.type(within(dialog).getByRole('textbox', { name: /^Repeat every/ }), '7d');
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: /^Hold back up to/ }),
      'medium',
    );
    await user.click(within(dialog).getByRole('checkbox', { name: /^Repeat on a calendar/ }));
    // A calendar replaces the repeat and its end.
    expect(within(dialog).queryByRole('textbox', { name: /^Repeat every/ })).toBeNull();
    expect(within(dialog).getByText(/at most 366 days after the start/)).toBeInTheDocument();
    const calendar = within(dialog).getByRole('group', { name: 'Calendar recurrence' });
    const days = within(calendar).getByRole('textbox', { name: /^Days of the month/ });
    await user.type(days, '1, first');
    expect(within(calendar).getByText('Not whole numbers: first')).toBeInTheDocument();
    const create = within(dialog).getByRole('button', { name: 'Create' });
    expect(create).toBeDisabled();
    await user.clear(days);
    await user.click(
      within(within(calendar).getByRole('group', { name: 'Weekdays' })).getByRole('checkbox', {
        name: 'Sun',
      }),
    );
    await user.type(within(calendar).getByRole('textbox', { name: /^Occurrence/ }), '9');
    await user.click(create);
    expect(await within(calendar).findByText('nth is 1 to 5 or -1 to -5')).toBeInTheDocument();
    const nth = within(calendar).getByRole('textbox', { name: /^Occurrence/ });
    await user.clear(nth);
    await user.type(nth, '1');
    await user.click(create);
    expect(await screen.findByText('Window created')).toBeInTheDocument();
    expect(sent(call, 'createMaintenanceWindow').at(-1)).toEqual(
      expect.objectContaining({
        max_severity: 'medium',
        repeat_every: null,
        until: null,
        calendar: expect.objectContaining({ weekdays: ['sunday'], nth: [1], days: [] }),
      }),
    );
    const grid = screen.getByRole('grid', { name: 'Maintenance windows' });
    expect(
      await within(grid).findByText('occurrence 1 of Sun, 02:00 +00:00 for 3h'),
    ).toBeInTheDocument();
    expect(within(grid).getByText('Up to Medium')).toBeInTheDocument();
  });
});
