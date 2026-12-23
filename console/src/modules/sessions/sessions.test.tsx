import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import { pcapDigestOf, type MockSession } from '@/api/mock/world';
import { renderApp, testRuntime, testWorld } from '@/test/utils';

function pick(test: (s: MockSession) => boolean, label: string): MockSession {
  const s = testWorld().sessions.find((x) => !x.hostile && test(x));
  if (!s) throw new Error(`no mock session: ${label}`);
  return s;
}

function hasCommands(s: MockSession): boolean {
  return (
    testWorld()
      .material(s.summary.id)
      ?.detail.transactions.some((t) => !!t.event.process?.command_line) ?? false
  );
}

/** Nothing attacker-controlled became markup, a script, a link target or a download. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href).not.toMatch(/^\s*(javascript|data|vbscript):/i);
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
    expect(a.hasAttribute('download')).toBe(false);
  }
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Sessions search', () => {
  it('runs the query from the URL and opens a session, keeping the time range', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/sessions?range=90d&q=severity%3Acritical' });
    const grid = await screen.findByRole('grid', { name: 'Sessions' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    const rows = within(grid).getAllByRole('row').slice(1);
    for (const row of rows) expect(row).toHaveTextContent(/Critical/);
    const first = rows[0];
    if (!first) throw new Error('no row');
    await user.click(within(first).getByText('Critical'));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/sessions\/ses_/));
    expect(router.state.location.search).toBe('?range=90d');
  });

  it('shows the API’s filter errors without losing the page', async () => {
    renderApp({ path: '/sessions?range=90d&q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
    expect(await screen.findByText('No session matches')).toBeInTheDocument();
  });

  it('pages by cursor', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/sessions?range=30d' });
    const grid = await screen.findByRole('grid', { name: 'Sessions' });
    await waitFor(() => expect(grid).toHaveAttribute('aria-rowcount', '101'));
    await user.click(screen.getByRole('button', { name: 'Load more sessions' }));
    await waitFor(() => expect(grid).toHaveAttribute('aria-rowcount', '201'));
  });

  it('exports through the API, never from the rows on screen', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile');
    const created: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation((b) => {
      created.push(b as Blob);
      return 'blob:mock';
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderApp({ path: '/sessions?range=7d&q=protocol%3Assh', runtime });
    await screen.findByRole('grid', { name: 'Sessions' });
    await user.click(screen.getByRole('button', { name: 'Export' }));
    await user.click(screen.getByRole('menuitem', { name: 'CSV' }));
    await waitFor(() => expect(fetchFile).toHaveBeenCalledTimes(1));
    expect(fetchFile.mock.calls[0]?.[0]).toBe('searchSessions');
    expect(fetchFile.mock.calls[0]?.[2]).toBe('text/csv');
    expect(created[0]?.type).toBe('application/octet-stream');
  });
});

describe('Session view', () => {
  it('shows the header, tabs and transaction detail; the tab and transaction are in the URL', async () => {
    const user = userEvent.setup();
    const s = pick(
      (x) => x.summary.protocol === 'http' && x.summary.credential_count > 0,
      'http+creds',
    );
    const { router } = renderApp({ path: `/sessions/${s.summary.id}` });
    expect(
      await screen.findByRole('heading', { level: 1, name: s.summary.id }),
    ).toBeInTheDocument();
    const tabs = screen.getByRole('tablist', { name: 'Session views' });
    expect(within(tabs).getByRole('tab', { name: /Timeline/ })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    const list = await screen.findByRole('listbox', { name: 'Transactions' });
    const options = within(list).getAllByRole('option');
    const http = options.find((o) => /GET|POST|PUT|HEAD/.test(o.textContent ?? ''));
    if (!http) throw new Error('no HTTP transaction');
    await user.click(http);
    await waitFor(() => expect(router.state.location.search).toMatch(/tx=txn_/));
    expect(await screen.findByRole('heading', { name: 'Request' })).toBeInTheDocument();

    await user.click(within(tabs).getByRole('tab', { name: /Credentials/ }));
    expect(router.state.location.search).toMatch(/tab=credentials/);
    expect(await screen.findByRole('grid', { name: 'Credential attempts' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Reveal/ })).not.toBeInTheDocument();
  });

  it('replays interactive sessions from the replay operation', async () => {
    const s = pick((x) => x.summary.protocol === 'ssh' && hasCommands(x), 'ssh+commands');
    renderApp({ path: `/sessions/${s.summary.id}?tab=terminal` });
    expect(await screen.findByRole('slider', { name: 'Playback position' })).toBeInTheDocument();
  });

  it('shows a not-found state for an unknown session', async () => {
    const id = 'ses_0000000000000000000000000z';
    renderApp({ path: `/sessions/${id}` });
    expect(
      await screen.findByRole('heading', { level: 1, name: `Session ${id}` }),
    ).toBeInTheDocument();
    expect(await screen.findByText('Not found')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});

describe('Session actions', () => {
  it('gates each action by its permission', async () => {
    const s = pick(() => true, 'any');
    renderApp({ path: `/sessions/${s.summary.id}`, roles: ['viewer'] });
    for (const name of [
      'Open case',
      'Block source',
      'Draft detection rule',
      'End session',
      'Hand over to twin',
      'Replay in lab',
    ])
      expect(await screen.findByRole('button', { name })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Watch' })).toBeEnabled();
  });

  it('says a lab replay waits for a worker, not that it runs', async () => {
    const user = userEvent.setup();
    const s = pick(() => true, 'any');
    renderApp({ path: `/sessions/${s.summary.id}`, roles: ['analyst'] });
    await user.click(await screen.findByRole('button', { name: 'Replay in lab' }));
    const notifications = await screen.findByRole('region', { name: 'Notifications' });
    expect(
      await within(notifications).findByText(
        /^Queued: it waits for a lab worker \(lab replay lrp_/,
      ),
    ).toBeInTheDocument();
    const link = await screen.findByRole('link', { name: /^Lab replay lrp_/ });
    expect(link).toHaveAttribute('href', expect.stringContaining('view=jobs'));
    expect(screen.getByText('queued: it waits for a lab worker.')).toBeInTheDocument();
    expect(screen.getByText(/A queued job waits until a worker takes it/)).toBeInTheDocument();
    expect(screen.queryByText(/completes in the background/)).toBeNull();
  });

  it('asks a reason for outward-facing actions, sends it once and reports the 202 record', async () => {
    const user = userEvent.setup();
    const s = pick((x) => !!x.summary.source_ip, 'with a source');
    const runtime = testRuntime({ roles: ['analyst'] });
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: `/sessions/${s.summary.id}`, runtime });
    const notifications = await screen.findByRole('region', { name: 'Notifications' });

    await user.click(await screen.findByRole('button', { name: 'Open case' }));
    expect(await within(notifications).findByText('Open case')).toBeInTheDocument();
    expect(within(notifications).getByText(/^(Done|Queued)/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Block source' }));
    const dialog = screen.getByRole('dialog', { name: 'Block the source address?' });
    const publish = within(dialog).getByRole('button', { name: 'Publish block' });
    expect(publish).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Exploit attempt');
    await user.click(publish);
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(await within(notifications).findByText('Block source')).toBeInTheDocument();
    const blocks = call.mock.calls.filter(
      ([id, args]) =>
        id === 'runSessionAction' &&
        (args as { path: { action: string } }).path.action === 'block_source',
    );
    expect(blocks).toHaveLength(1);
    expect((blocks[0]?.[1] as { body: unknown }).body).toEqual({
      reason: 'Exploit attempt',
      ttl_seconds: 7 * 86_400,
    });
  });
});

describe('Evidence', () => {
  /** A session with a recording, with or without credentials in it. */
  const recorded = (credentials: boolean) =>
    pick(
      (x) =>
        testWorld()
          .material(x.summary.id)
          ?.detail.links.some((l) => l.kind === 'request') === true &&
        !!x.summary.capture_sha256 &&
        (x.summary.credential_count ?? 0) > 0 === credentials,
      'capture and bodies',
    );

  /** Records the names files are saved under. */
  function savedFiles() {
    const saved: string[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:mock');
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      saved.push(this.download);
    });
    return saved;
  }

  it('downloads the packet capture and, apart, the manifest; bodies stay data', async () => {
    const user = userEvent.setup();
    const s = recorded(false);
    const manifest = s.summary.capture_sha256 ?? '';
    const runtime = testRuntime({ roles: ['analyst'] });
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile');
    const saved = savedFiles();
    renderApp({ path: `/sessions/${s.summary.id}?tab=evidence`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Packet capture' }));
    await waitFor(() => expect(saved).toEqual([`${s.summary.id}-wire.pcapng`]));
    await user.click(screen.getByRole('button', { name: 'Recording manifest' }));
    await waitFor(() => expect(saved).toHaveLength(2));
    expect(saved[1]).toBe(`${s.summary.id}-manifest.json`);
    expect(fetchFile.mock.calls.map((c) => c.slice(0, 2))).toEqual([
      ['downloadObject', { path: { sha256: pcapDigestOf(manifest) } }],
      ['downloadObject', { path: { sha256: manifest } }],
    ]);
    expect(screen.getAllByRole('button', { name: 'Show in timeline' }).length).toBeGreaterThan(0);
    // Bodies have no download control: only their hashes and a link to the timeline.
    expect(screen.queryAllByRole('button', { name: /download|save/i })).toHaveLength(0);
  });

  it('withholds the capture of a session with a credential, not its manifest', async () => {
    const s = recorded(true);
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: `/sessions/${s.summary.id}?tab=evidence`, runtime });
    expect(await screen.findByRole('button', { name: 'Packet capture' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Recording manifest' })).toBeEnabled();
    expect(screen.getByText(/^Withheld: it records a session/)).toBeInTheDocument();
    await expect(
      runtime.transport.fetchFile(
        'downloadObject',
        { path: { sha256: pcapDigestOf(s.summary.capture_sha256 ?? '') } },
        'application/octet-stream',
      ),
    ).rejects.toMatchObject({ status: 403, code: 'grant_required' });
  });

  it('offers that capture to who may read clear passwords', async () => {
    const s = recorded(true);
    renderApp({
      path: `/sessions/${s.summary.id}?tab=evidence`,
      roles: ['intel', 'analyst'],
      grants: ['credentials.cleartext'],
    });
    expect(await screen.findByRole('button', { name: 'Packet capture' })).toBeEnabled();
  });

  it('disables the downloads without evidence.download', async () => {
    renderApp({ path: `/sessions/${recorded(false).summary.id}?tab=evidence`, roles: ['viewer'] });
    expect(await screen.findByRole('button', { name: 'Packet capture' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Recording manifest' })).toBeDisabled();
  });

  it('never turns captured bytes into a blob URL while viewing them', async () => {
    const createObjectURL = vi.spyOn(URL, 'createObjectURL');
    const s = pick((x) => x.summary.protocol === 'http', 'http');
    renderApp({ path: `/sessions/${s.summary.id}` });
    expect(await screen.findByRole('heading', { name: 'Request' })).toBeInTheDocument();
    expect(createObjectURL).not.toHaveBeenCalled();
  });
});

describe('Hostile input', () => {
  const [httpId = '', sshId = ''] = testWorld().hostileSessionIds;

  it('renders a hostile HTTP session as text in every tab', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/sessions/${httpId}` });
    expect(await screen.findByRole('heading', { name: 'Request' })).toBeInTheDocument();
    expect(document.body.textContent).toContain('<img src=x onerror=');
    expectInert();
    const tabs = screen.getByRole('tablist', { name: 'Session views' });
    for (const tab of ['Credentials', 'Files', 'Attribution', 'Evidence', 'Raw event']) {
      await user.click(within(tabs).getByRole('tab', { name: new RegExp(tab) }));
      expectInert();
    }
    await user.click(within(tabs).getByRole('tab', { name: /Credentials/ }));
    expect(await screen.findByText(HOSTILE.markup)).toBeInTheDocument();
    await user.click(within(tabs).getByRole('tab', { name: /Files/ }));
    expect(await screen.findByText(HOSTILE.bidiFileName)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /download/i })).toBeNull();
    expectInert();
  });

  it('renders a hostile terminal session without executing it', async () => {
    renderApp({ path: `/sessions/${sshId}?tab=terminal` });
    expect(await screen.findByRole('slider', { name: 'Playback position' })).toBeInTheDocument();
    expectInert();
  });

  it('lists hostile sessions in search results as text', async () => {
    renderApp({ path: `/sessions?range=1d&q=id%3A${httpId}` });
    const grid = await screen.findByRole('grid', { name: 'Sessions' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBe(2));
    expectInert();
  });
});

describe('Ending a session', () => {
  type User = ReturnType<typeof userEvent.setup>;

  async function endSession(user: User) {
    await user.click(await screen.findByRole('button', { name: 'End session' }));
    const dialog = screen.getByRole('dialog', { name: 'End this session?' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Stop it');
    await user.click(within(dialog).getByRole('button', { name: 'End session' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
  }

  const session = () => pick(() => true, 'any').summary.id;

  it('says a kill switch is queued, not that the connection drops now, and links to it', async () => {
    const user = userEvent.setup();
    const id = session();
    const { router } = renderApp({ path: `/sessions/${id}` });
    await user.click(await screen.findByRole('button', { name: 'End session' }));
    const dialog = screen.getByRole('dialog', { name: 'End this session?' });
    expect(dialog).toHaveTextContent('This queues a kill switch for the session.');
    expect(dialog).not.toHaveTextContent('drops the attacker’s connection now');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));

    await endSession(user);
    const link = await screen.findByRole('link', { name: /^Kill switch ksw_/ });
    const command = (link.textContent ?? '').replace('Kill switch ', '');
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(
      within(notifications).getByText(
        `Queued: it completes in the background (kill switch ${command}).`,
      ),
    ).toBeInTheDocument();

    await user.click(link);
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/fleet/kill-switches/${command}`),
    );
    // The switch the link names exists, and it is this session's.
    expect(await screen.findByRole('heading', { name: `One session: ${id}` })).toBeInTheDocument();
  });

  it('does not call it failed when the switch was recorded and not published', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/sessions/${session()}`, faults: ['publication'] });
    await endSession(user);
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(
      await within(notifications).findByText('End session: outcome unknown'),
    ).toBeInTheDocument();
    expect(notifications).toHaveTextContent(
      'is recorded, but the kill list could not be published',
    );
    expect(notifications).not.toHaveTextContent('End session failed');
    expect(notifications).not.toHaveTextContent('Queued');
  });

  it('keeps the outcome open on a conflict: a switch is already engaged', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/sessions/${session()}` });
    await endSession(user);
    await screen.findByRole('link', { name: /^Kill switch ksw_/ });
    await endSession(user);
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(
      await within(notifications).findByText('End session: outcome unknown'),
    ).toBeInTheDocument();
    expect(notifications).toHaveTextContent('already being ended (kill switch ksw_');
  });

  /** Runs every session action through `act`; other calls go to the mock. */
  function onAction(runtime: ReturnType<typeof testRuntime>, act: () => Promise<never>) {
    type Untyped = (...args: unknown[]) => Promise<unknown>;
    const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
    const spied: Untyped = async (...args) =>
      args[0] === 'runSessionAction' ? act() : call(...args);
    return vi
      .spyOn(runtime.transport, 'call')
      .mockImplementation(spied as unknown as typeof runtime.transport.call);
  }

  it.each([
    ['Open case', null, 'Look at the cases before trying again: a second try opens a second case.'],
    ['Block source', 'Publish block', 'The address may already be in the feeds'],
    ['Hand over to twin', 'Hand over', 'The session may already be with a twin'],
  ] as const)('does not call "%s" failed when its answer is lost', async (name, go, advice) => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    onAction(runtime, () =>
      Promise.reject(
        new ApiError({
          status: 0,
          code: 'network',
          title: 'The API could not be reached',
          detail: 'Check the connection.',
          operationId: 'runSessionAction',
        }),
      ),
    );
    renderApp({ path: `/sessions/${session()}`, runtime });
    await user.click(await screen.findByRole('button', { name }));
    if (go) {
      const dialog = screen.getByRole('dialog');
      await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Stop it');
      await user.click(within(dialog).getByRole('button', { name: go }));
    }
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText(`${name}: outcome unknown`)).toBeInTheDocument();
    expect(notifications).toHaveTextContent(`Check the connection. ${advice}`);
    expect(notifications).not.toHaveTextContent(`${name} failed`);
    expect(notifications).not.toHaveTextContent('retry');
  });

  it('holds back only the action that has no answer, and never "End session"', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const call = onAction(runtime, () => new Promise<never>(() => undefined));
    const sent = () => call.mock.calls.filter(([op]) => op === 'runSessionAction').length;
    renderApp({ path: `/sessions/${session()}`, runtime });
    const openCase = await screen.findByRole('button', { name: 'Open case' });
    await user.click(openCase);
    expect(openCase).toHaveAttribute('aria-disabled', 'true');
    expect(openCase).toHaveAttribute('title', 'Sent: no answer yet');
    await user.click(openCase);
    expect(sent()).toBe(1);
    for (const name of ['Watch', 'Draft detection rule', 'Replay in lab', 'End session']) {
      const other = screen.getByRole('button', { name });
      expect(other).toBeEnabled();
      expect(other).not.toHaveAttribute('aria-disabled');
    }
    // Ending stays possible even while ending has no answer.
    await endSession(user);
    await endSession(user);
    expect(sent()).toBe(3);
  });

  it('calls a refusal a failure', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const call = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation((id, args) =>
      id === 'runSessionAction'
        ? Promise.reject(new ApiError({ status: 403, code: 'forbidden', title: 'Forbidden' }))
        : call(id, args),
    );
    renderApp({ path: `/sessions/${session()}`, runtime });
    await endSession(user);
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('End session failed')).toBeInTheDocument();
  });
});
