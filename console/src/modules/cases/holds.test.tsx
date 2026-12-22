/** Legal holds: a case reads as held only when the server says so, released only when lifted. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import type { CaseRow, CaseView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, TEST_NOW, TEST_SEED, testRuntime, type TestRuntime } from '@/test/utils';
import { holdOutcome, keptSentence } from './case/HoldPanel';
import { artifactName } from './mock';

async function pickCase(runtime: TestRuntime, test: (c: CaseRow) => boolean): Promise<CaseRow> {
  const r = await runtime.transport.call('listCases', { query: { limit: 200 } });
  const c = r.body.items.find(test);
  if (!c) throw new Error('no such mock case');
  return c;
}

const openCase = (runtime: TestRuntime) =>
  pickCase(runtime, (c) => c.status !== 'closed' && !c.legal_hold);
const heldCase = (runtime: TestRuntime) => pickCase(runtime, (c) => !!c.legal_hold);

const panel = () => screen.findByRole('region', { name: 'Evidence and legal hold' });

const valueOf = (root: HTMLElement, label: string) =>
  within(root).getByText(label, { selector: 'dt' }).nextElementSibling;

async function openDialog(button: string, name: string) {
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: button }));
  return screen.getByRole('dialog', { name });
}

async function hold(dialog: HTMLElement, button = 'Put on hold', reason = 'Complaint filed') {
  const user = userEvent.setup();
  await user.type(within(dialog).getByRole('textbox', { name: 'Reason' }), reason);
  await user.click(within(dialog).getByRole('button', { name: button }));
}

/** Answers `holdCase` with `answer` instead of (or after) the mock. */
function onHold(runtime: TestRuntime, answer: (real: () => Promise<unknown>) => Promise<unknown>) {
  const call = runtime.transport.call.bind(runtime.transport);
  return vi
    .spyOn(runtime.transport, 'call')
    .mockImplementation(((...args: Parameters<typeof call>) =>
      args[0] === 'holdCase' ? answer(() => call(...args)) : call(...args)) as typeof call);
}

const unavailable = (detail: string) =>
  new ApiError({
    status: 503,
    code: 'unavailable',
    title: 'Unavailable',
    detail,
    operationId: 'holdCase',
  });

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Putting a case on legal hold', () => {
  it('asks for a reason, says what is covered, and shows the hold once the server has it', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await openCase(runtime);
    renderApp({ path: paths.case(c.id), runtime });
    expect(valueOf(await panel(), 'Legal hold')).toHaveTextContent('Not on hold');
    expect(valueOf(await panel(), 'Evidence')).toHaveTextContent('Kept while the case is open.');
    const dialog = await openDialog('Put on legal hold…', 'Put on legal hold');
    expect(dialog).toHaveTextContent('expiry deletes nothing it refers to');
    expect(dialog).toHaveTextContent('only when it is grouped by source address or decoy');
    expect(dialog).toHaveTextContent('A note keeps nothing.');
    expect(dialog).toHaveTextContent('Lifting a hold takes two administrators.');
    expect(dialog).toHaveTextContent(
      'Where the object store has object lock, the stored files are locked too.',
    );
    expect(within(dialog).getByRole('button', { name: 'Put on hold' })).toBeDisabled();
    await hold(dialog);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(async () =>
      expect(valueOf(await panel(), 'Legal hold')).toHaveTextContent(/^On hold since .+, set by /),
    );
    expect(valueOf(await panel(), 'Why')).toHaveTextContent('Complaint filed');
    expect(valueOf(await panel(), 'Evidence')).toHaveTextContent('Kept while the hold stands.');
    expect(screen.getByText('Legal hold', { selector: '[data-tone]' })).toBeInTheDocument();
  });

  it('does not show the case as held while the request is unanswered', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await openCase(runtime);
    onHold(runtime, () => new Promise(() => undefined));
    renderApp({ path: paths.case(c.id), runtime });
    await hold(await openDialog('Put on legal hold…', 'Put on legal hold'));
    expect(valueOf(await panel(), 'Legal hold')).toHaveTextContent('Not on hold');
    expect(screen.queryByText('Legal hold', { selector: '[data-tone]' })).toBeNull();
  });

  it('says that nothing was stored when a 503 left the case without a hold', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await openCase(runtime);
    onHold(runtime, () =>
      Promise.reject(
        unavailable('the stores could not be told to keep this evidence: nothing changed'),
      ),
    );
    renderApp({ path: paths.case(c.id), runtime });
    const dialog = await openDialog('Put on legal hold…', 'Put on legal hold');
    await hold(dialog);
    const alert = await within(dialog).findByRole('alert', { name: 'Hold not confirmed' });
    expect(alert).toHaveTextContent('could not be told to keep this evidence: nothing changed');
    expect(alert).toHaveTextContent(
      'the case is not on legal hold. Nothing was stored; you can try again.',
    );
    expect(alert).not.toHaveTextContent('may have been done');
    expect(within(dialog).getByRole('button', { name: 'Put on hold' })).toBeEnabled();
  });

  it('shows the hold that a 503 recorded before the stored files could not be marked', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await openCase(runtime);
    onHold(runtime, async (real) => {
      await real();
      throw unavailable(
        'the change is recorded and the passes keep the evidence, but the object store failed ' +
          'while protecting it; `holdCase` does that again for a case on hold',
      );
    });
    renderApp({ path: paths.case(c.id), runtime });
    const dialog = await openDialog('Put on legal hold…', 'Put on legal hold');
    await hold(dialog);
    const alert = await within(dialog).findByRole('alert', { name: 'Hold not confirmed' });
    expect(alert).toHaveTextContent('the change is recorded and the passes keep the evidence');
    expect(alert).toHaveTextContent(
      'the case is on legal hold. Its stored files may not be marked: mark them again.',
    );
    expect(alert).not.toHaveTextContent('Nothing was stored');
    // The dialog now offers what the server says does that.
    expect(within(dialog).getByRole('button', { name: 'Mark again' })).toBeEnabled();
    expect(valueOf(await panel(), 'Legal hold')).toHaveTextContent(/^On hold since/);
  });

  it('says that a request with no answer may still be running', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await openCase(runtime);
    onHold(runtime, () =>
      Promise.reject(
        new ApiError({
          status: 0,
          code: 'network',
          title: 'The API could not be reached',
          operationId: 'holdCase',
        }),
      ),
    );
    renderApp({ path: paths.case(c.id), runtime });
    const dialog = await openDialog('Put on legal hold…', 'Put on legal hold');
    await hold(dialog);
    const alert = await within(dialog).findByRole('alert', { name: 'Hold not confirmed' });
    expect(alert).toHaveTextContent('The request may still be under way');
    expect(alert).not.toHaveTextContent('Nothing was stored');
  });

  it('says that the state is not known when the case cannot be read again', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await openCase(runtime);
    const call = runtime.transport.call.bind(runtime.transport);
    let asked = false;
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: Parameters<typeof call>) => {
      if (args[0] === 'holdCase') {
        asked = true;
        return Promise.reject(unavailable('the stores could not be told'));
      }
      if (args[0] === 'getCase' && asked) return Promise.reject(unavailable('down'));
      return call(...args);
    }) as typeof call);
    renderApp({ path: paths.case(c.id), runtime });
    const dialog = await openDialog('Put on legal hold…', 'Put on legal hold');
    await hold(dialog);
    const alert = await within(dialog).findByRole('alert', { name: 'Hold not confirmed' });
    expect(alert).toHaveTextContent('whether it is on hold is not known');
    expect(alert).not.toHaveTextContent('not on legal hold');
  });

  it('marks the stored files of a held case again and keeps the hold', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await heldCase(runtime);
    const before = (await runtime.transport.call('getCase', { path: { id: c.id } })).body;
    renderApp({ path: paths.case(c.id), runtime });
    const dialog = await openDialog('Mark stored files again…', 'Mark stored files again');
    expect(dialog).toHaveTextContent('The hold stays as it is');
    await hold(dialog, 'Mark again', 'The store is back');
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Stored files marked again')).toBeVisible();
    const after = (await runtime.transport.call('getCase', { path: { id: c.id } })).body;
    expect(after.legal_hold).toEqual(before.legal_hold);
  });

  it('is for administrators', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const c = await openCase(runtime);
    renderApp({ path: paths.case(c.id), runtime });
    const button = await screen.findByRole('button', { name: 'Put on legal hold…' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toMatch(/roles/);
  });

  it('is not offered by a server with no store to keep anything in', async () => {
    const runtime = testRuntime({ roles: ['admin'], unconfigured: ['evidence_holds'] });
    const c = await openCase(runtime);
    renderApp({ path: paths.case(c.id), runtime });
    const button = await screen.findByRole('button', { name: 'Put on legal hold…' });
    await waitFor(() => expect(button).toBeDisabled());
    expect(await panel()).toHaveTextContent('no store in which evidence could be held or counted');
  });
});

describe('Lifting a legal hold', () => {
  it('files a request for a second administrator and leaves the case held', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const c = await heldCase(runtime);
    const call = vi.spyOn(runtime.transport, 'call');
    const { router } = renderApp({ path: paths.case(c.id), runtime });
    const dialog = await openDialog('Request to lift the hold…', 'Request to lift the legal hold');
    expect(dialog).toHaveTextContent('stays on hold if the release fails');
    await user.type(within(dialog).getByRole('textbox', { name: 'Reason' }), 'Case judged');
    await user.click(within(dialog).getByRole('button', { name: 'Request release' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/admin\/changes\/apv_/));
    expect(screen.getByRole('region', { name: 'Notifications' })).toHaveTextContent(
      'The case stays on hold until a second administrator approves and it is executed.',
    );
    expect(call.mock.calls.find(([id]) => id === 'requestAdminChange')?.[1]).toMatchObject({
      body: { change: { kind: 'legal_hold_release', case_id: c.id }, reason: 'Case judged' },
    });
    const still = (await runtime.transport.call('getCase', { path: { id: c.id } })).body;
    expect(still.legal_hold).toBeTruthy();
    await router.navigate(paths.case(c.id));
    expect(valueOf(await panel(), 'Legal hold')).toHaveTextContent(/^On hold since/);
    expect(await panel()).toHaveTextContent('stays on hold until the release is executed');
  });

  it('marks held cases in the list, and only them', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    const all = (await runtime.transport.call('listCases', { query: { limit: 200 } })).body.items;
    const held = all.filter((c) => c.legal_hold);
    expect(held.length).toBeGreaterThan(0);
    renderApp({ path: `${paths.cases}?status=all`, runtime });
    const grid = await screen.findByRole('grid', { name: 'Cases' });
    const badges = await within(grid).findAllByText('On hold');
    expect(badges).toHaveLength(held.length);
    for (const badge of badges) expect(badge).toHaveAttribute('data-tone', 'warning');
  });
});

describe('What a hold that was not confirmed left behind', () => {
  const refused = unavailable('the stores could not be told to keep this evidence');
  const lost = new ApiError({ status: 0, code: 'network', title: 'No answer' });

  it('is told from the fresh read alone', () => {
    expect(holdOutcome(false, null, refused)).toMatch(/whether it is on hold is not known/);
    expect(holdOutcome(false, true, lost)).toBe(
      'Read again: the case is on legal hold. Its stored files may not be marked: mark them again.',
    );
    expect(holdOutcome(true, true, refused)).toBe(
      'Read again: the case is still on legal hold. Its stored files may not be marked: do it again.',
    );
    expect(holdOutcome(false, false, refused)).toBe(
      'Read again: the case is not on legal hold. Nothing was stored; you can try again.',
    );
    expect(holdOutcome(false, false, lost)).toBe(
      'Read again: the case does not show a hold. The request may still be under way: read it ' +
        'again before you try again.',
    );
  });
});

describe('A server with no case tool', () => {
  it('says that the case is not synchronised', async () => {
    const runtime = testRuntime({ roles: ['analyst'], unconfigured: ['case_sync'] });
    const c = await openCase(runtime);
    renderApp({ path: paths.case(c.id), runtime });
    expect(await screen.findByText(/This case is not synchronised\./)).toBeInTheDocument();
  });
});

describe('How long a case keeps its evidence', () => {
  const now = TEST_NOW;
  const base = { status: 'closed', closed_at: '2026-01-01T00:00:00Z' } as CaseView;

  it('follows the state the case is in', () => {
    expect(keptSentence({ ...base, status: 'open' }, now)).toBe('Kept while the case is open.');
    expect(
      keptSentence(
        { ...base, legal_hold: { reason: 'r', set_at: '2026-01-01T00:00:00Z', set_by: 'a' } },
        now,
      ),
    ).toBe('Kept while the hold stands.');
    expect(keptSentence({ ...base, retain_until: '2027-06-01T00:00:00Z' }, now)).toMatch(
      /^Kept until 2027-06-01.*the legal period after closing\.$/,
    );
    expect(keptSentence({ ...base, retain_until: '2026-02-01T00:00:00Z' }, now)).toMatch(
      /^The legal period ended 2026-02-01.*may expire\. Files attached to it are still kept\.$/,
    );
    expect(keptSentence(base, now)).toMatch(/^Closed before a date was written on it/);
  });
});

describe('Alerts and artifacts as case items', () => {
  it('says how much of a cut alert the case keeps, after attaching it and on its row', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const alerts = (await runtime.transport.call('listAlerts', { query: { limit: 500 } })).body;
    const alert = alerts.items.find((a) => a.sessions_total === 210);
    if (!alert) throw new Error('no cut alert');
    const c = await openCase(runtime);
    renderApp({ path: paths.case(c.id), runtime });
    const form = await screen.findByRole('form', { name: 'Attach an item' });
    await user.selectOptions(within(form).getByRole('combobox', { name: 'Kind' }), 'alert');
    await user.type(within(form).getByRole('textbox', { name: 'Identifier' }), alert.id);
    await user.click(within(form).getByRole('button', { name: 'Attach' }));
    const kept = await screen.findByRole('alert', { name: 'Sessions kept as evidence' });
    expect(kept).toHaveTextContent('keeps 32 of at least 210 sessions');
    const table = screen.getByRole('table', { name: 'Attached objects' });
    expect(await within(table).findByText(/At least 210 sessions/)).toHaveTextContent(
      'the alert lists only some of them. A case keeps them all only when the alert is grouped',
    );
  });

  it('accepts an art_ identifier a stored event names, and shows why another is refused', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const c = await openCase(runtime);
    renderApp({ path: paths.case(c.id), runtime });
    const form = await screen.findByRole('form', { name: 'Attach an item' });
    await user.selectOptions(within(form).getByRole('combobox', { name: 'Kind' }), 'artifact');
    const id = within(form).getByRole('textbox', { name: 'Identifier' });
    expect(id).toHaveAccessibleDescription('art_… or a SHA-256');
    await user.type(id, 'art_00000000000000000000000000');
    await user.click(within(form).getByRole('button', { name: 'Attach' }));
    expect(await within(form).findByText(/no stored event names a file/)).toHaveTextContent(
      "paste the file's SHA-256",
    );
    await user.clear(id);
    await user.type(id, artifactName(TEST_SEED, 0));
    await user.click(within(form).getByRole('button', { name: 'Attach' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Artifact attached')).toBeVisible();
  });
});
