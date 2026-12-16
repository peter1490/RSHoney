import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { discoverModuleMocks, HOSTILE } from '@/api/mock';
import type { CaseRow } from '@/api/schemas';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { caseQuery } from './CasesPage';
import { casePaths, parseAttach } from './paths';

/** Nothing attacker-controlled became markup, a script, a link target or a download. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href).not.toMatch(/^\s*(javascript|data|vbscript):/i);
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

async function cases(runtime: TestRuntime, q?: string): Promise<CaseRow[]> {
  const r = await runtime.transport.call('listCases', { query: { q, limit: 200 } });
  return r.body.items;
}

async function pickCase(runtime: TestRuntime, test: (c: CaseRow) => boolean): Promise<CaseRow> {
  const c = (await cases(runtime)).find(test);
  if (!c) throw new Error('no such mock case');
  return c;
}

function session() {
  const s = testWorld().sessions.find((x) => !x.hostile);
  if (!s) throw new Error('no session');
  return s.summary.id;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Case paths', () => {
  it('encodes ids and reads only well-formed items', () => {
    expect(casePaths.case('cas_a/b')).toBe('/cases/cas_a%2Fb');
    expect(casePaths.withItem('session', 'ses_1')).toBe('/cases?attach=session%3Ases_1');
    expect(parseAttach('session:ses_1')).toEqual({ kind: 'session', ref: 'ses_1' });
    expect(parseAttach('note:x')).toBeNull();
    expect(parseAttach(`alert:${'a'.repeat(200)}`)).toBeNull();
    expect(parseAttach(HOSTILE.scriptUrl)).toBeNull();
    expect(caseQuery('active', '')).toBe('NOT status:closed');
    expect(caseQuery('open', 'tag:w1')).toBe('status:open AND (tag:w1)');
    expect(caseQuery('all', 'x')).toBe('x');
  });
});

describe('Cases list', () => {
  it('lists cases from the API with the state filter and query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases' });
    const grid = await screen.findByRole('grid', { name: 'Cases' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    for (const row of within(grid).getAllByRole('row').slice(1))
      expect(row).not.toHaveTextContent('Closed');
    await user.click(screen.getByRole('button', { name: 'Closed' }));
    await waitFor(() => expect(router.state.location.search).toBe('?status=closed'));
    await waitFor(() => {
      const rows = within(grid).getAllByRole('row').slice(1);
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(row).toHaveTextContent('Closed');
    });
  });

  it('opens a case on Enter and renders hostile titles as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases?status=all&q=Payload' });
    const grid = await screen.findByRole('grid', { name: 'Cases' });
    const cell = await within(grid).findByText(`Payload host ${HOSTILE.markup}`);
    expectInert();
    await user.click(cell);
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/cases\/cas_/));
    expect(
      await screen.findByRole('heading', { level: 1, name: `Payload host ${HOSTILE.markup}` }),
    ).toBeInTheDocument();
    expect(await screen.findByText(new RegExp(`Attacker string seen`))).toHaveTextContent(
      HOSTILE.attribute,
    );
    expectInert();
  });

  it('shows the API’s filter errors', async () => {
    renderApp({ path: '/cases?q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
  });

  it('renders the unavailable state when the API cannot answer', async () => {
    const runtime = testRuntime({ modules: discoverModuleMocks().filter((m) => m.id !== 'cases') });
    renderApp({ path: '/cases', runtime });
    const title = await screen.findByText('Not available yet');
    expect(title.closest('[data-unavailable]')).not.toBeNull();
  });

  it('disables opening a case for a role without cases.write, with the reason', async () => {
    renderApp({ path: '/cases', roles: ['viewer'] });
    const button = await screen.findByRole('button', { name: 'Open a case' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toBeTruthy();
  });
});

describe('Opening a case', () => {
  it('opens a case and lands on it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases' });
    await user.click(await screen.findByRole('button', { name: 'Open a case' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
    await user.type(within(dialog).getByLabelText('Title'), 'Exposed VPN portal exploited');
    await user.type(within(dialog).getByLabelText('Assignee'), 'team:network');
    await user.click(within(dialog).getByRole('button', { name: 'Open case' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/cases\/cas_/));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Exposed VPN portal exploited' }),
    ).toBeInTheDocument();
  });

  it('shows the API’s field errors and stays open', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/cases' });
    await user.click(await screen.findByRole('button', { name: 'Open a case' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
    await user.type(within(dialog).getByLabelText('Title'), 'Bad assignee');
    await user.type(within(dialog).getByLabelText('Assignee'), 'network team');
    await user.click(within(dialog).getByRole('button', { name: 'Open case' }));
    const assignee = within(dialog).getByLabelText('Assignee');
    await waitFor(() => expect(assignee).toHaveAttribute('aria-invalid', 'true'));
    expect(
      within(dialog).getByText(/user:<subject>/, { selector: '[role="alert"]' }),
    ).toBeVisible();
    expect(router.state.location.pathname).toBe('/cases');
  });

  it('opens a case with the session named in the URL (W1, W3)', async () => {
    const user = userEvent.setup();
    const sid = session();
    const { router } = renderApp({ path: casePaths.withItem('session', sid) });
    const banner = await screen.findByRole('note', { name: 'Item to attach' });
    expect(banner).toHaveTextContent(sid);
    await user.click(within(banner).getByRole('button', { name: 'Open a case with it' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open a case' });
    expect(within(dialog).getByLabelText('Title')).toHaveValue(`Session ${sid}`);
    await user.click(within(dialog).getByRole('button', { name: 'Open case' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/cases\/cas_/));
    const table = await screen.findByRole('table', { name: 'Attached objects' });
    expect(within(table).getByRole('link', { name: `Session ${sid}` })).toHaveAttribute(
      'href',
      `/sessions/${sid}`,
    );
  });

  it('attaches the item from the URL to an existing case, once', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'open');
    const sid = testWorld().sessions.filter((x) => !x.hostile)[500]?.summary.id ?? '';
    renderApp({ path: casePaths.caseWithItem(c.id, 'session', sid), runtime });
    const banner = await screen.findByRole('note', { name: 'Item to attach' });
    await user.click(within(banner).getByRole('button', { name: 'Attach session' }));
    const table = await screen.findByRole('table', { name: 'Attached objects' });
    await within(table).findByRole('link', { name: `Session ${sid}` });
    await waitFor(() =>
      expect(screen.queryByRole('note', { name: 'Item to attach' })).not.toBeInTheDocument(),
    );
  });
});

describe('Case page', () => {
  it('changes the state with the entity tag read', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'open');
    const update = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: casePaths.case(c.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change the case' });
    await user.selectOptions(within(dialog).getByLabelText('State'), 'investigating');
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() =>
      expect(screen.queryByRole('dialog', { name: 'Change the case' })).not.toBeInTheDocument(),
    );
    const sent = update.mock.calls.find((call) => call[0] === 'updateCase')?.[1] as {
      ifMatch?: string;
      body?: unknown;
    };
    expect(sent.ifMatch).toBe(c.etag);
    expect(sent.body).toEqual({ status: 'investigating' });
    const header = screen.getByRole('heading', { level: 1 }).closest('header') ?? document.body;
    await within(header).findByText('Investigating');
  });

  it('refuses a stale change (412), reloads and keeps the form', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'open');
    renderApp({ path: casePaths.case(c.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change the case' });
    // Someone else changes the case meanwhile.
    await runtime.transport.call('updateCase', {
      path: { id: c.id },
      body: { title: 'Renamed elsewhere' },
      ifMatch: c.etag,
    });
    await user.selectOptions(within(dialog).getByLabelText('State'), 'investigating');
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    expect(
      await within(dialog).findByRole('alert', { name: 'Changed by someone else' }),
    ).toBeVisible();
    expect(within(dialog).getByLabelText('State')).toHaveValue('investigating');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Renamed elsewhere' }),
    ).toBeInTheDocument();
  });

  it('needs a resolution to close', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'investigating');
    renderApp({ path: casePaths.case(c.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change the case' });
    await user.selectOptions(within(dialog).getByLabelText('State'), 'closed');
    const save = within(dialog).getByRole('button', { name: 'Save changes' });
    expect(save).toBeDisabled();
    await user.type(within(dialog).getByLabelText('Resolution'), 'Sources blocked.');
    expect(save).toBeEnabled();
  });

  it('adds a note as text, and refuses an object already attached', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'open');
    const full = (await runtime.transport.call('getCase', { path: { id: c.id } })).body;
    const attached = full.items?.find((i) => i.kind === 'session')?.ref_id ?? '';
    renderApp({ path: casePaths.case(c.id), runtime });
    const note = await screen.findByRole('form', { name: 'Add a note' });
    await user.type(within(note).getByLabelText('Note'), HOSTILE.markup);
    await user.click(within(note).getByRole('button', { name: 'Add note' }));
    const notes = await screen.findByRole('list', { name: 'Notes' });
    await within(notes).findByText(HOSTILE.markup);
    expectInert();

    const form = screen.getByRole('form', { name: 'Attach an item' });
    await user.type(within(form).getByLabelText('Identifier'), attached);
    await user.click(within(form).getByRole('button', { name: 'Attach' }));
    expect(await within(form).findByText(/already attached/)).toBeVisible();

    await user.clear(within(form).getByLabelText('Identifier'));
    await user.type(within(form).getByLabelText('Identifier'), 'ses_nope');
    await user.click(within(form).getByRole('button', { name: 'Attach' }));
    await waitFor(() =>
      expect(within(form).getByLabelText('Identifier')).toHaveAttribute('aria-invalid', 'true'),
    );
  });

  it('disables every change for a viewer, with the reason', async () => {
    const runtime = testRuntime({ roles: ['viewer'] });
    const c = await pickCase(runtime, (x) => x.status === 'open');
    renderApp({ path: casePaths.case(c.id), runtime });
    for (const name of ['Change', 'Synchronise with the case tool', 'Export evidence']) {
      const b = await screen.findByRole('button', { name });
      expect(b).toBeDisabled();
      expect(b.getAttribute('title')).toBeTruthy();
    }
    const form = screen.getByRole('form', { name: 'Attach an item' });
    expect(within(form).getByRole('button', { name: 'Attach' })).toHaveAttribute('title');
  });

  it('blocks attaching to a closed case, with the reason', async () => {
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'closed');
    renderApp({ path: casePaths.case(c.id), runtime });
    const form = await screen.findByRole('form', { name: 'Attach an item' });
    expect(within(form).getByRole('button', { name: 'Attach' })).toHaveAttribute(
      'title',
      'The case is closed; reopen it first',
    );
  });

  it('shows a not-found state for an unknown case', async () => {
    const id = 'cas_0000000000000000000000000z';
    renderApp({ path: casePaths.case(id) });
    expect(await screen.findByText('Not found')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});

describe('Evidence export', () => {
  it('starts an export (202), then shows the manifest and downloads only through the API', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => x.status === 'open' && x.item_count > 1);
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile');
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:mock');
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const { router } = renderApp({ path: casePaths.case(c.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Export evidence' }));
    const dialog = await screen.findByRole('dialog', { name: 'Export evidence' });
    await user.type(within(dialog).getByLabelText(/Reason/), 'Handed to legal.');
    await user.click(within(dialog).getByRole('button', { name: 'Export' }));
    await waitFor(() => expect(router.state.location.search).toMatch(/tab=evidence&export=evx_/));
    const pending = await screen.findByRole('note', { name: 'Packaging' });
    await user.click(within(pending).getByRole('button', { name: 'Check again' }));
    const files = await screen.findByRole('table', { name: 'Files of the package' });
    expect(within(files).getByText('custody.json')).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'Custody record' })).toHaveTextContent(
      'Handed to legal.',
    );
    await user.click(within(files).getByRole('button', { name: 'Download custody.json' }));
    await waitFor(() => expect(fetchFile).toHaveBeenCalled());
    expect(fetchFile.mock.calls[0]?.[0]).toBe('downloadObject');
    expect(fetchFile.mock.calls[0]?.[2]).toBe('application/octet-stream');
  });

  it('refuses an export without a reason (field error)', async () => {
    const runtime = testRuntime();
    const c = await pickCase(runtime, () => true);
    await expect(
      runtime.transport.call('exportCaseEvidence', {
        path: { id: c.id },
        body: { reason: '  ' },
      }),
    ).rejects.toMatchObject({
      status: 422,
      fieldErrors: [expect.objectContaining({ field: 'reason' })],
    });
  });
});

describe('Synchronisation with the case tool', () => {
  it('asks first, then shows what the API reports on both sides', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const c = await pickCase(runtime, (x) => !!x.external && x.status !== 'closed');
    renderApp({ path: casePaths.case(c.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Synchronise with the case tool' }));
    const dialog = await screen.findByRole('dialog', { name: 'Synchronise with the case tool?' });
    expect(dialog).toHaveTextContent(/outside the platform/);
    await user.click(within(dialog).getByRole('button', { name: 'Synchronise' }));
    const result = await screen.findByLabelText('Synchronisation result');
    expect(result).toHaveTextContent(/Taken from the case tool.*status, assignee/);
    expect(result).toHaveTextContent(c.external?.key ?? 'CASE');
    expectInert();
  });
});
