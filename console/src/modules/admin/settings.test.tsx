import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type { RetentionView } from '@/api/schemas';
import { formatInt } from '@/lib/format';
import { DEFAULT_RETENTION } from './adminMock';
import { shortened } from './RetentionPage';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { paths } from '@/app/paths';

const notifications = () => screen.getByRole('region', { name: 'Notifications' });

async function setNumber(label: RegExp, value: string) {
  const user = userEvent.setup();
  const input = screen.getByRole('spinbutton', { name: label });
  await user.clear(input);
  await user.type(input, value);
}

async function changeWhere(
  runtime: TestRuntime,
  pick: (c: { change: { kind: string }; status: string }) => boolean,
) {
  const list = await runtime.transport.call('listAdminChanges', { query: { limit: 100 } });
  const c = list.body.items.find(pick);
  if (!c) throw new Error('no such change');
  return c;
}

async function integrationNamed(runtime: TestRuntime, name: string) {
  const list = await runtime.transport.call('listIntegrations', { query: { limit: 100 } });
  const i = list.body.items.find((x) => x.name === name);
  if (!i) throw new Error(`no integration ${name}`);
  return i;
}

/** The retention page's own answer, altered: what the mock cannot reach by itself. */
function answerRetention(runtime: TestRuntime, change: (v: RetentionView) => RetentionView) {
  const call = runtime.transport.call.bind(runtime.transport);
  vi.spyOn(runtime.transport, 'call').mockImplementation((async (
    ...args: Parameters<typeof call>
  ) => {
    const result = (await call(...args)) as { body: unknown };
    return args[0] === 'getRetention'
      ? { ...result, body: change(result.body as RetentionView) }
      : result;
  }) as typeof call);
}

/** The value beside a label in a list of the page. */
const valueOf = (list: HTMLElement, label: string) =>
  within(list).getByText(label, { selector: 'dt' }).nextElementSibling;

const retentionPage = async (runtime = testRuntime({ roles: ['admin'] })) => {
  renderApp({ path: paths.retention, runtime });
  await screen.findByRole('spinbutton', { name: /^Staging/ });
  return runtime;
};

const save = async () => {
  await userEvent.setup().click(screen.getByRole('button', { name: 'Save retention' }));
  return screen.getByRole('dialog');
};

describe('Retention', () => {
  it('saves a longer period with If-Match after a confirmation', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.retention, roles: ['admin'] });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    await setNumber(/Packet captures and payloads/, '60');
    await user.click(screen.getByRole('button', { name: 'Save retention' }));
    const dialog = screen.getByRole('dialog', { name: 'Save retention?' });
    await within(dialog).findByText('A pass under these periods would delete now:');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('Retention saved')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('spinbutton', { name: /Packet captures and payloads/ })).toHaveValue(
        60,
      ),
    );
  });

  it('warns that shortening deletes data, and routes a below-floor change to a second administrator', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.retention, roles: ['admin'] });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    await setNumber(/Packet captures and payloads/, '20');
    expect(screen.getByText(/Below the documented floor/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save retention' }));
    const dialog = screen.getByRole('dialog', { name: 'Shorten retention?' });
    expect(within(dialog).getByText(/The change itself deletes nothing/)).toHaveTextContent(
      'deletion starts one interval later, and what it deletes cannot be recovered',
    );
    await within(dialog).findByText('A pass under these periods would delete now:');
    await user.click(within(dialog).getByRole('button', { name: 'Shorten retention' }));

    await user.click(
      await screen.findByRole('button', { name: 'Request from a second administrator' }),
    );
    const request = screen.getByRole('dialog', { name: 'Request a retention change' });
    await user.type(within(request).getByRole('textbox', { name: /Reason/ }), 'Privacy review');
    await user.click(within(request).getByRole('button', { name: 'Request change' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/changes\/apv_/));
    expect(
      await screen.findByRole('table', { name: 'Current and requested settings' }),
    ).toBeInTheDocument();
  });

  it('reloads when the settings changed after they were loaded (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    renderApp({ path: paths.retention, runtime });
    await screen.findByRole('spinbutton', { name: /Packet captures and payloads/ });
    const cur = await runtime.transport.call('getRetention');
    await runtime.transport.call('replaceRetention', {
      ifMatch: cur.body.etag,
      body: { ...cur.body.settings, staging_days: 2 },
    });
    await setNumber(/Packet captures and payloads/, '60');
    await user.click(screen.getByRole('button', { name: 'Save retention' }));
    const dialog = screen.getByRole('dialog', { name: 'Save retention?' });
    await within(dialog).findByText('A pass under these periods would delete now:');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(
      await within(notifications()).findByText('Retention changed meanwhile'),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('spinbutton', { name: /^Staging/ })).toHaveValue(2),
    );
  });

  it('counts the new periods before they are saved, and nothing for recordings', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const call = vi.spyOn(runtime.transport, 'call');
    await retentionPage(runtime);
    await setNumber(/^Events, in all/, '400');
    const dialog = await save();
    const counted = await within(dialog).findByLabelText('Counted for these periods');
    const sent = call.mock.calls.find(([id]) => id === 'previewRetention')?.[1];
    expect((sent as { query: object }).query).toEqual({
      events_total_days: 400,
      credentials_days: 90,
      captures_days: 30,
      case_legal_days: 395,
    });
    const answer = await runtime.transport.call('previewRetention', sent as never);
    expect(valueOf(counted, 'Events')).toHaveTextContent(
      formatInt(answer.body.would_delete.events),
    );
    expect(dialog).toHaveTextContent('What cases keep is left out.');
    expect(dialog).toHaveTextContent('No period gets shorter.');
    expect(dialog).not.toHaveTextContent('cannot be recovered');
    expect(call.mock.calls.some(([id]) => id === 'replaceRetention')).toBe(false);
  });

  it('cannot be confirmed before the count is in', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const call = runtime.transport.call.bind(runtime.transport);
    const spy = vi
      .spyOn(runtime.transport, 'call')
      .mockImplementation(((...args: Parameters<typeof call>) =>
        args[0] === 'previewRetention'
          ? new Promise(() => undefined)
          : call(...args)) as typeof call);
    await retentionPage(runtime);
    await setNumber(/^Staging/, '2');
    const dialog = await save();
    expect(within(dialog).getByRole('status')).toHaveTextContent('Counting');
    await user.click(within(dialog).getByRole('button', { name: /Save/ }));
    expect(spy.mock.calls.some(([id]) => id === 'replaceRetention')).toBe(false);
  });

  it('says that the count is not known when the stores could not be counted', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: Parameters<typeof call>) =>
      args[0] === 'previewRetention'
        ? Promise.reject(
            new ApiError({
              status: 503,
              code: 'unavailable',
              title: 'Unavailable',
              detail: 'the stores could not be counted',
              operationId: 'previewRetention',
            }),
          )
        : call(...args)) as typeof call);
    await retentionPage(runtime);
    await setNumber(/^Staging/, '2');
    const dialog = await save();
    const unknown = await within(dialog).findByRole('alert');
    expect(unknown).toHaveTextContent('is not known');
    expect(unknown).toHaveTextContent('the stores could not be counted');
    expect(within(dialog).queryByLabelText('Counted for these periods')).toBeNull();
    // The change itself does not depend on the count.
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('Retention saved')).toBeInTheDocument();
  });

  it('shows what the last pass did, and that the server reports the settings carried out', async () => {
    await retentionPage();
    expect(screen.getByText('Enforced')).toHaveAttribute('data-tone', 'success');
    const pass = screen.getByLabelText('Last expiry pass', { selector: 'dl' });
    expect(valueOf(pass, 'Result')).toHaveTextContent(/^Ran to delete$/);
    expect(valueOf(pass, 'Events deleted')).toHaveTextContent('1,843');
    expect(valueOf(pass, 'Attempted-credential records deleted')).toHaveTextContent('212');
    expect(valueOf(pass, 'Left some for a later pass')).toHaveTextContent('No');
    expect(valueOf(pass, 'What cases keep')).toHaveTextContent('Left out');
    expect(valueOf(pass, 'Problems')).toHaveTextContent('None reported');
    expect(screen.queryByRole('list', { name: 'What this answer shows' })).toBeNull();
  });

  it('after a shorter period, shows a count and no deletion', async () => {
    const user = userEvent.setup();
    await retentionPage();
    await setNumber(/^Events from internal decoys/, '395');
    const dialog = await save();
    expect(dialog).toHaveAccessibleName('Shorten retention?');
    expect(dialog).toHaveTextContent('Getting shorter: Events from internal decoys.');
    await within(dialog).findByLabelText('Counted for these periods');
    await user.click(within(dialog).getByRole('button', { name: 'Shorten retention' }));
    expect(await screen.findByText('Not enforced')).toHaveAttribute('data-tone', 'warning');
    expect(screen.getByRole('list', { name: 'What this answer shows' })).toHaveTextContent(
      'The last pass only counted: it deleted nothing.',
    );
    const pass = screen.getByLabelText('Last expiry pass', { selector: 'dl' });
    expect(valueOf(pass, 'Result')).toHaveTextContent('Only counted: nothing was deleted');
    expect(valueOf(pass, 'Events it would delete')).toBeInTheDocument();
    expect(screen.getByText('Deletion starts one interval after a count.')).toBeInTheDocument();
  });

  it('says why as far as the answer tells: problems, a limit, an old pass', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    answerRetention(runtime, (v) => ({
      ...v,
      enforced: false,
      updated_at: '2026-12-14T11:59:00Z',
      last_pass: {
        finished_at: '2026-12-14T11:00:00Z',
        counted_only: false,
        counts: { events: 5, credential_records: 0, captures: 0, more: true },
        held: false,
        problems: ['events: the delete did not finish'],
      },
    }));
    await retentionPage(runtime);
    const why = screen.getByRole('list', { name: 'What this answer shows' });
    expect(
      within(why)
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual([
      'The last pass finished before the last change: none has run with it yet.',
      'The last pass left some for a later one.',
      'The last pass reported problems.',
    ]);
    const pass = screen.getByLabelText('Last expiry pass', { selector: 'dl' });
    expect(valueOf(pass, 'Problems')).toHaveTextContent('events: the delete did not finish');
    expect(valueOf(pass, 'What cases keep')).toHaveTextContent('No case was keeping anything');
    // The server sets `more` for a failed pass too: no limit is blamed, and nothing is "Deleted".
    expect(valueOf(pass, 'Left some for a later pass')).toHaveTextContent(/^Yes$/);
    expect(valueOf(pass, 'Result')).toHaveTextContent(/^Ran to delete, and reported problems$/);
    expect(screen.getByText('This pass ran before the last change of the settings.')).toBeVisible();
  });

  it('claims no reason it was not given', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    answerRetention(runtime, (v) => ({ ...v, enforced: false }));
    await retentionPage(runtime);
    expect(screen.getByRole('list', { name: 'What this answer shows' })).toHaveTextContent(
      /^Nothing in this answer says why\.$/,
    );
    expect(screen.getByText(/writes its reasons to its log/)).toBeInTheDocument();
  });

  it('on a server that applies no retention, says so and offers no change', async () => {
    const runtime = testRuntime({ roles: ['admin'], unconfigured: ['retention'] });
    await retentionPage(runtime);
    expect(screen.getByText('Not enforced')).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'What this answer shows' })).toHaveTextContent(
      'cannot apply retention settings',
    );
    expect(screen.getByText(/nothing was changed/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save retention' })).toBeDisabled();
    expect(screen.getByRole('spinbutton', { name: /^Staging/ })).toBeDisabled();
    expect(screen.getByText('No expiry pass is recorded.')).toBeInTheDocument();
    expect(screen.queryByLabelText('Last expiry pass', { selector: 'dl' })).toBeNull();
  });

  it('keeps the form usable where the settings are merely not carried out yet', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    answerRetention(runtime, (v) => ({ ...v, enforced: false }));
    await retentionPage(runtime);
    expect(screen.getByRole('spinbutton', { name: /^Staging/ })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Save retention' })).toBeEnabled();
  });

  it('says that the fast-storage period moves events only where a volume is set', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    await retentionPage(runtime);
    expect(screen.getByRole('spinbutton', { name: /fast storage/ })).toHaveAccessibleDescription(
      'Floor 90. No cold volume is set: events are not moved',
    );
  });

  it('names what the server says the settings do not reach, and nothing otherwise', async () => {
    const all = testRuntime({ roles: ['admin'] });
    await retentionPage(all);
    expect(screen.queryByRole('list', { name: 'Not covered' })).not.toBeInTheDocument();
    cleanup();
    const older = testRuntime({ roles: ['admin'] });
    const reason = 'no component registers session recordings yet';
    answerRetention(older, (v) => ({ ...v, not_covered: [{ what: 'captures', reason }] }));
    await retentionPage(older);
    expect(screen.getByRole('list', { name: 'Not covered' })).toHaveTextContent(
      `Session recordings: ${reason}`,
    );
  });

  it('says what no pass removes of the session recordings', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    await retentionPage(runtime);
    const pass = screen.getByLabelText('Last expiry pass', { selector: 'dl' });
    expect(valueOf(pass, 'Recordings that cannot be read')).toHaveTextContent(
      '1: what they name is kept',
    );
    expect(valueOf(pass, 'Stored files no record names')).toHaveTextContent('never deleted');
    cleanup();
    const older = testRuntime({ roles: ['admin'] });
    answerRetention(older, ({ last_pass, ...v }) => {
      const { recordings: _, ...pass } = last_pass!;
      return { ...v, last_pass: pass };
    });
    await retentionPage(older);
    expect(screen.queryByText('Recordings that cannot be read')).not.toBeInTheDocument();
  });

  it('names the volume older events move to', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    answerRetention(runtime, (v) => ({
      ...v,
      settings: { ...v.settings, events_cold_volume: 'cold' },
    }));
    await retentionPage(runtime);
    expect(screen.getByRole('spinbutton', { name: /fast storage/ })).toHaveAccessibleDescription(
      'Floor 90. Older events move to the volume cold',
    );
  });

  it('gives the legal period of cases, its floor, and what it applies to', async () => {
    const user = userEvent.setup();
    await retentionPage();
    const legal = screen.getByRole('spinbutton', { name: /legal period after closing/ });
    expect(legal).toHaveValue(395);
    expect(legal).toHaveAccessibleDescription('Floor 395. Written on a case when it is closed');
    await setNumber(/legal period after closing/, '500');
    let dialog = await save();
    expect(dialog).toHaveTextContent('for cases closed from now on');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await setNumber(/legal period after closing/, '395');
    await setNumber(/^Staging/, '2');
    dialog = await save();
    expect(dialog).not.toHaveTextContent('closed from now on');
  });

  it('says that the count keeps the internal period when it is unset', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    answerRetention(runtime, (v) => ({
      ...v,
      settings: { ...v.settings, internal_events_days: 395 },
    }));
    await retentionPage(runtime);
    await userEvent.setup().clear(screen.getByRole('spinbutton', { name: /internal decoys/ }));
    const dialog = await save();
    expect(dialog).toHaveTextContent('The count keeps the 395-day period');
  });

  it('says which of the two it is, in words', async () => {
    const first = renderApp({ path: paths.retention, roles: ['admin'] });
    expect(await screen.findByText('Enforced')).toBeInTheDocument();
    expect(screen.getByText(/The server reports these settings as carried out/)).toHaveTextContent(
      'the last expiry pass deleted under them, recently, with nothing left over and no problem.',
    );
    expect(
      screen.getByText(/Events, credentials and files that a case keeps stay\./),
    ).toBeVisible();
    first.unmount();

    const runtime = testRuntime({ roles: ['admin'] });
    answerRetention(runtime, (v) => ({ ...v, enforced: false }));
    await retentionPage(runtime);
    expect(
      screen.getByText(
        'The server does not report these settings as carried out: do not count on the stores ' +
          'following them.',
      ),
    ).toBeInTheDocument();
  });

  it('where no retention is applied, says what the periods shown are', async () => {
    await retentionPage(testRuntime({ roles: ['admin'], unconfigured: ['retention'] }));
    expect(
      screen.getByText(/The periods below are what is recorded here; they cannot be changed\./),
    ).toBeInTheDocument();
  });

  it('says that a count stopped by its limit is a minimum', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const call = runtime.transport.call.bind(runtime.transport);
    let more = false;
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (
      ...args: Parameters<typeof call>
    ) => {
      const result = (await call(...args)) as { body: { would_delete: { more: boolean } } };
      return args[0] === 'previewRetention'
        ? {
            ...result,
            body: { ...result.body, would_delete: { ...result.body.would_delete, more } },
          }
        : result;
    }) as typeof call);
    await retentionPage(runtime);
    await setNumber(/^Staging/, '2');
    let dialog = await save();
    await within(dialog).findByLabelText('Counted for these periods');
    expect(dialog).not.toHaveTextContent('At least these');
    await userEvent.setup().click(within(dialog).getByRole('button', { name: 'Cancel' }));
    more = true;
    await setNumber(/^Staging/, '3');
    dialog = await save();
    expect(
      await within(dialog).findByText('At least these: a per-run limit stopped the count.'),
    ).toBeInTheDocument();
  });

  it('where nothing can be counted, says that what would be deleted is not known', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: Parameters<typeof call>) =>
      args[0] === 'previewRetention'
        ? Promise.reject(
            new ApiError({
              status: 501,
              code: 'not_configured',
              title: 'Not configured',
              detail: 'this server has no component that applies retention settings to the stores',
              operationId: 'previewRetention',
            }),
          )
        : call(...args)) as typeof call);
    await retentionPage(runtime);
    await setNumber(/^Staging/, '2');
    const dialog = await save();
    await waitFor(() =>
      expect(dialog).toHaveTextContent('What these periods would delete is not known.'),
    );
    expect(within(dialog).queryByLabelText('Counted for these periods')).toBeNull();
  });
});

describe('Which periods get shorter', () => {
  const base = DEFAULT_RETENTION;

  it('counts a period that deletes more, an optional one that appears included', () => {
    expect(shortened(base, { ...base, captures_days: 29, internal_events_days: 395 })).toEqual([
      'Events from internal decoys',
      'Packet captures and payloads',
    ]);
  });

  it('leaves out what only moves data, the audit minimum and a period that goes away', () => {
    expect(
      shortened(base, {
        ...base,
        events_hot_days: 30,
        downsample_lag_hours: 1,
        staging_days: 1,
        audit_min_days: 395,
        aggregates_days: null,
      }),
    ).toEqual([]);
  });
});

describe('Admin changes', () => {
  it('shows who decides a shorter period what it would delete, and that the count comes first', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await changeWhere(
      runtime,
      (x) => x.change.kind === 'retention' && x.status === 'pending',
    );
    renderApp({ path: paths.adminChange(c.id), runtime });
    expect(await screen.findByText(/^Getting shorter:/)).toHaveTextContent(
      'Packet captures and payloads. The change itself deletes nothing. A pass under a period ' +
        'shorter than the last pass used only counts; deletion starts one interval later',
    );
    const counted = await screen.findByLabelText('Counted for these periods');
    expect(valueOf(counted, 'Session recordings')).toHaveTextContent('0');
  });

  it('lists changes with the status in the URL and hostile reasons as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.adminChanges, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Administrative changes' });
    await waitFor(() =>
      expect(within(grid).getByText(new RegExp('SIEM migration window'))).toBeInTheDocument(),
    );
    expect(document.querySelector('img[src="x"]')).toBeNull();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'rejected');
    expect(new URLSearchParams(router.state.location.search).get('status')).toBe('rejected');
    await waitFor(() => expect(within(grid).queryByText(/SIEM migration window/)).toBeNull());
  });

  it('refuses self-approval in the controls, then a second administrator approves and executes', async () => {
    const mine = testRuntime({ roles: ['admin'], name: 'Second Admin' });
    const c = await changeWhere(
      mine,
      (x) => x.change.kind === 'retention' && x.status === 'pending',
    );
    const first = renderApp({ path: paths.adminChange(c.id), runtime: mine });
    const decision = await screen.findByRole('group', { name: 'Decision' });
    const approve = within(decision).getByRole('button', { name: 'Approve' });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute(
      'title',
      'You requested this change: a second person must decide it',
    );
    expect(within(decision).getByRole('button', { name: 'Withdraw' })).toBeEnabled();
    const diff = screen.getByRole('table', { name: 'Current and requested settings' });
    await waitFor(() => {
      const row = within(diff).getByRole('row', { name: /captures_days/ });
      expect(within(row).getByText('30')).toBeInTheDocument();
      expect(within(row).getByText('14')).toBeInTheDocument();
    });
    first.unmount();

    const user = userEvent.setup();
    const other = testRuntime({ roles: ['admin'], name: 'Ops Admin' });
    renderApp({ path: paths.adminChange(c.id), runtime: other });
    // The other runtime has its own mock world: the same seed gives the same change.
    const panel = await screen.findByRole('group', { name: 'Decision' });
    await user.click(within(panel).getByRole('button', { name: 'Approve' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Approve this change?' })).getByRole('button', {
        name: 'Approve',
      }),
    );
    expect(await within(notifications()).findByText('Approved')).toBeInTheDocument();
    await waitFor(() =>
      expect(within(panel).getByRole('button', { name: 'Execute' })).toBeEnabled(),
    );
    await user.click(within(panel).getByRole('button', { name: 'Execute' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Execute this change now?' })).getByRole('button', {
        name: 'Execute',
      }),
    );
    expect(await within(notifications()).findByText('Executed')).toBeInTheDocument();
    const after = await other.transport.call('getRetention');
    expect(after.body.settings.captures_days).toBe(14);
    expect(after.body.approval).toBe(c.id);
  });

  it('warns about a stale change and reports the failed execution', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'], name: 'Ops Admin' });
    const c = await changeWhere(
      runtime,
      (x) => x.change.kind === 'sso_settings' && x.status === 'approved',
    );
    renderApp({ path: paths.adminChange(c.id), runtime });
    expect(await screen.findByText(/The object changed since the request/)).toBeInTheDocument();
    const panel = screen.getByRole('group', { name: 'Decision' });
    await user.click(within(panel).getByRole('button', { name: 'Execute' }));
    await user.click(
      within(screen.getByRole('dialog', { name: 'Execute this change now?' })).getByRole('button', {
        name: 'Execute',
      }),
    );
    expect(await within(notifications()).findByText('Execution failed')).toBeInTheDocument();
    expect(
      within(notifications()).getByText(/not applied\. File a new request/),
    ).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText('Failed').length).toBeGreaterThan(0));
  });
});

describe('Integrations', () => {
  it('lists integrations with the kind in the URL and hostile names as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.integrations, roles: ['admin'] });
    const grid = await screen.findByRole('grid', { name: 'Integrations' });
    await waitFor(() => expect(within(grid).getByText('SIEM intake')).toBeInTheDocument());
    expect(within(grid).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(document.querySelector('img[src="x"]')).toBeNull();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Kind' }), 'chat');
    expect(new URLSearchParams(router.state.location.search).get('kind')).toBe('chat');
    await waitFor(() => expect(within(grid).queryByText('SIEM intake')).toBeNull());
    expect(within(grid).getByText('SOC chat channel')).toBeInTheDocument();
  });

  it('sends a new secret write-only and never shows or caches it', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const chat = await integrationNamed(runtime, 'SOC chat channel');
    const call = vi.spyOn(runtime.transport, 'call');
    const { queryClient } = renderApp({ path: paths.integration(chat.id), runtime });
    expect(await screen.findByRole('heading', { name: 'SOC chat channel' })).toBeInTheDocument();
    expect(screen.getByText(/^Set .* by dev-second\.admin$/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    const value = 'n3w-webhook-secret-value';
    await user.type(screen.getByLabelText('New value for webhook_secret'), value);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('Integration saved')).toBeInTheDocument();

    const put = call.mock.calls.find(([id]) => id === 'replaceIntegration');
    const args = put?.[1] as { ifMatch?: string; body?: { secrets?: unknown } } | undefined;
    expect(args?.ifMatch).toBe(chat.etag);
    expect(args?.body?.secrets).toEqual({ webhook_secret: value });
    await waitFor(() => expect(screen.queryByLabelText('New value for webhook_secret')).toBeNull());
    expect(document.body.textContent).not.toContain(value);
    const cached = JSON.stringify(
      queryClient
        .getQueryCache()
        .getAll()
        .map((q) => q.state.data),
    );
    expect(cached).not.toContain(value);
  });

  it('shows the field errors of a refused endpoint', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.integrations, roles: ['admin'] });
    await user.click(await screen.findByRole('button', { name: 'Add integration' }));
    const dialog = screen.getByRole('dialog', { name: 'Add an integration' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Name/ }), 'Plain intake');
    await user.type(
      within(dialog).getByRole('textbox', { name: /^Endpoint/ }),
      'http://intake.soc.example',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Add integration' }));
    const problems = await within(dialog).findByRole('alert', { name: 'Problems' });
    expect(problems).toHaveTextContent(/endpoint/);
  });

  it('routes stopping audit forwarding to a second administrator', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const siem = await integrationNamed(runtime, 'SIEM intake');
    const { router } = renderApp({ path: paths.integration(siem.id), runtime });
    expect(await screen.findByText('Receives the audit log')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('checkbox', { name: 'Forward the audit log here' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await user.click(
      await screen.findByRole('button', { name: 'Request: Stop forwarding the audit log' }),
    );
    const dialog = screen.getByRole('dialog', { name: 'Request: Stop forwarding the audit log' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'SIEM migration');
    await user.click(within(dialog).getByRole('button', { name: 'Request change' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/changes\/apv_/));
  });

  it('reloads an integration that changed after it was loaded (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const t = await integrationNamed(runtime, 'Ticketing');
    renderApp({ path: paths.integration(t.id), runtime });
    expect(await screen.findByRole('heading', { name: 'Ticketing' })).toBeInTheDocument();
    await runtime.transport.call('replaceIntegration', {
      path: { id: t.id },
      ifMatch: t.etag,
      body: {
        name: t.name,
        kind: t.kind,
        endpoint: t.endpoint,
        enabled: t.enabled,
        forward_audit: t.forward_audit,
        settings: { project: 'SOC2' },
        secrets: {},
      },
    });
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await within(notifications()).findByText('The integration changed')).toBeInTheDocument();
    // The form closes: its values predate the reload and must not overwrite it.
    expect(await screen.findByText('SOC2')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
  });
});

describe('Single sign-on', () => {
  it('shows the settings read-only and says what is configured outside the console', async () => {
    renderApp({ path: paths.sso, roles: ['admin'] });
    expect(await screen.findByText('https://login.soc.example/realms/soc')).toBeInTheDocument();
    const map = screen.getByRole('table', { name: 'Group to role mapping' });
    expect(within(map).getByText('soc-admins')).toBeInTheDocument();
    const note = screen.getByText(/Configured outside the console/);
    expect(within(note).getByRole('link', { name: 'Admin changes' })).toHaveAttribute(
      'href',
      paths.adminChanges,
    );
    expect(screen.queryByRole('textbox')).toBeNull();
  });

  it('is gated for a role without administration', async () => {
    renderApp({ path: paths.sso, roles: ['auditor'] });
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
  });
});
