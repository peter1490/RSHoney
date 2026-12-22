import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type { LiveEvent, PinView } from '@/api/schemas';
import type { StreamSink } from '@/api/stream';
import { renderApp, testRuntime, testWorld, TEST_NOW, type TestRuntime } from '@/test/utils';
import { applyEvents, emptyFeed, queueEvent, resumeFeed } from './feed';
import { liveQuery } from './LivePage';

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

function event(n: number, extra: Partial<LiveEvent['session']> = {}): LiveEvent {
  const s = testWorld().sessions[n]?.summary;
  if (!s) throw new Error('no session');
  return {
    kind: 'session_updated',
    at: new Date(TEST_NOW + n * 1000).toISOString(),
    session: { ...s, ...extra },
  };
}

/** Replaces the mock's stream with one the test drives, frame by frame. */
function drivenStream(runtime: TestRuntime) {
  const sinks: StreamSink[] = [];
  const queries: (string | null | undefined)[] = [];
  const spy = vi.spyOn(runtime.transport, 'stream').mockImplementation(
    (_id, args, sink) =>
      new Promise<void>((_resolve, reject) => {
        queries.push((args as { query?: { q?: string | null } }).query?.q);
        sinks.push(sink);
        sink.onOpen?.();
        args.signal?.addEventListener('abort', () =>
          reject(new DOMException('aborted', 'AbortError')),
        );
      }),
  );
  const last = () => sinks.at(-1);
  return {
    spy,
    queries,
    send: (ev: LiveEvent) =>
      act(() => last()?.onFrame({ event: 'session', data: JSON.stringify(ev), id: null })),
    lagged: (n: number) =>
      act(() =>
        last()?.onFrame({ event: 'lagged', data: JSON.stringify({ dropped: n }), id: null }),
      ),
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('feed buffer', () => {
  it('keeps one row per session, newest first, bounded', () => {
    let f = emptyFeed('');
    f = applyEvents(f, [event(0), event(1), event(2)], 2);
    expect(f.rows.map((r) => r.key)).toEqual([event(2).session.id, event(1).session.id]);
    expect(f.evicted).toBe(1);
    f = applyEvents(f, [event(1, { transaction_count: 99 })], 2);
    expect(f.rows[0]).toMatchObject({ key: event(1).session.id, events: 2 });
    expect(f.rows[0]?.event.session.transaction_count).toBe(99);
  });

  it('queues while paused, drops the oldest beyond the bound, and resumes in order', () => {
    let f = emptyFeed('');
    for (const n of [0, 1, 2, 3]) f = queueEvent(f, event(n), 3);
    expect(f.pending).toHaveLength(3);
    expect(f.pendingDropped).toBe(1);
    f = resumeFeed(f, 10);
    expect(f.pending).toHaveLength(0);
    expect(f.rows.map((r) => r.key)).toEqual([3, 2, 1].map((n) => event(n).session.id));
  });

  it('combines the query bar and the severity floor', () => {
    expect(liveQuery('', '')).toBe('');
    expect(liveQuery('decoy:x', '')).toBe('decoy:x');
    expect(liveQuery('', 'high')).toBe('severity:critical OR severity:high');
    expect(liveQuery('actor:a', 'critical')).toBe('(actor:a) AND (severity:critical)');
    expect(liveQuery('', 'nonsense')).toBe('');
  });
});

describe('Live feed', () => {
  it('streams sessions from the mock and follows one in its session view', async () => {
    const user = userEvent.setup();
    const { router, runtime } = renderApp({ path: '/live?range=7d' });
    const grid = await screen.findByRole('grid', { name: 'Live sessions' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    expect(screen.getByRole('status', { name: 'Live feed status' })).toHaveTextContent('Live.');
    expect(runtime.transport.openStreams()).toBe(1);
    const first = within(grid).getAllByRole('row')[1];
    if (!first) throw new Error('no row');
    await user.click(within(first).getAllByText(/Started|In progress|Ended/)[0] ?? first);
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/sessions\/ses_/));
    expect(router.state.location.search).toBe('?range=7d');
    // Leaving the page closes the stream.
    await waitFor(() => expect(runtime.transport.openStreams()).toBe(0));
  });

  it('sends the filter from the URL, and the severity floor goes to the URL', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const stream = drivenStream(runtime);
    const { router } = renderApp({ path: '/live?q=protocol%3Assh', runtime });
    await waitFor(() => expect(stream.queries).toEqual(['protocol:ssh']));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Severity at least' }), 'high');
    await waitFor(() => expect(router.state.location.search).toContain('min=high'));
    await waitFor(() =>
      expect(stream.queries.at(-1)).toBe('(protocol:ssh) AND (severity:critical OR severity:high)'),
    );
  });

  it('shows the API’s filter errors and stops', async () => {
    renderApp({ path: '/live?q=event.url.original%3Ax' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/event/);
    expect(screen.getByRole('status', { name: 'Live feed status' })).toHaveTextContent(/Stopped/);
  });

  it('pauses into a bounded queue, resumes in order, and announces dropped events', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const stream = drivenStream(runtime);
    const { router } = renderApp({ path: '/live', runtime });
    const grid = await screen.findByRole('grid', { name: 'Live sessions' });
    await waitFor(() => expect(stream.spy).toHaveBeenCalled());
    await stream.send(event(0));
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));

    await user.click(screen.getByRole('button', { name: 'Pause' }));
    expect(router.state.location.search).toContain('paused=1');
    await stream.send(event(1));
    await stream.send(event(2));
    // Updates reach the page in batches (`onBatch`, at most every 250 ms): once the batch is
    // delivered, both wait in the pause queue and neither has reached the table.
    expect(await screen.findByText(/Paused: 2 updates waiting/)).toBeInTheDocument();
    expect(within(grid).getAllByRole('row')).toHaveLength(2);

    await user.click(screen.getAllByRole('button', { name: 'Resume' })[0] as HTMLElement);
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(4));
    expect(router.state.location.search).not.toContain('paused');
    expect(within(grid).getAllByRole('row')[1]).toHaveTextContent(event(2).session.id);

    await stream.lagged(7);
    expect(await screen.findByText(/The API dropped 7 events/)).toBeInTheDocument();
  });

  it('says when too many live views are open and keeps retrying', async () => {
    const runtime = testRuntime();
    vi.spyOn(runtime.transport, 'stream').mockRejectedValue(
      new ApiError({
        status: 429,
        code: 'too_many_streams',
        title: 'Too many streams',
        retryAfterSeconds: 30,
      }),
    );
    renderApp({ path: '/live', runtime });
    const status = await screen.findByRole('status', { name: 'Live feed status' });
    await waitFor(() => expect(status).toHaveTextContent(/Too many live views are open/));
    expect(status).toHaveTextContent(/retrying in 30 s/);
  });

  it('renders hostile session values as text', async () => {
    const runtime = testRuntime();
    const stream = drivenStream(runtime);
    renderApp({ path: '/live', runtime });
    const grid = await screen.findByRole('grid', { name: 'Live sessions' });
    await waitFor(() => expect(stream.spy).toHaveBeenCalled());
    await stream.send(
      event(0, {
        profile: `${HOSTILE.markup}@1`,
        decoy_id: HOSTILE.scriptUrl,
        vulns: [HOSTILE.attribute],
        actor_id: HOSTILE.traversal,
      }),
    );
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
    expect(within(grid).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(within(grid).getByText(HOSTILE.scriptUrl)).toBeInTheDocument();
    expectInert();
  });

  it('pins selected sessions for notification', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const stream = drivenStream(runtime);
    renderApp({ path: '/live', runtime });
    const grid = await screen.findByRole('grid', { name: 'Live sessions' });
    await waitFor(() => expect(stream.spy).toHaveBeenCalled());
    await stream.send(event(10));
    await user.click(await within(grid).findByRole('checkbox', { name: 'Select row 1' }));
    await user.click(screen.getByRole('button', { name: 'Pin sessions' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Pinned for notification')).toBeInTheDocument();
    const pins = await runtime.transport.call('listPins', {});
    expect(pins.body.items.some((p) => p.spec.target_id === event(10).session.id)).toBe(true);
    // The row is marked as pinned once the pins are reloaded.
    expect(await within(grid).findByText('Pinned')).toBeInTheDocument();
  });
});

describe('Pins', () => {
  async function firstPin(runtime: TestRuntime): Promise<PinView> {
    const res = await runtime.transport.call('listPins', { query: { q: 'target:session' } });
    const pin = res.body.items[0];
    if (!pin) throw new Error('no pin');
    return pin;
  }

  it('lists the caller’s pins with hostile notes as text; search and sort live in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/live/pins' });
    const grid = await screen.findByRole('grid', { name: 'Pins' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(4));
    expect(within(grid).getByText(`Copied from a ticket: ${HOSTILE.markup}`)).toBeInTheDocument();
    expect(within(grid).getByText(HOSTILE.bidiFileName)).toBeInTheDocument();
    expectInert();
    await user.click(within(grid).getByRole('button', { name: /Expires/ }));
    await waitFor(() => expect(router.state.location.search).toMatch(/sort=/));
    const box = screen.getByRole('combobox', { name: 'Pin query' });
    await user.type(box, 'target:actor{Enter}');
    await waitFor(() => expect(router.state.location.search).toContain('q=target%3Aactor'));
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
  });

  it('creates a pin, and shows the API’s field error for a bad identifier', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    renderApp({ path: '/live/pins?new=session', runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Pin for notification' });
    const id = within(dialog).getByRole('textbox', { name: /Session identifier/ });
    await user.type(id, 'ses_not-a-session');
    await user.click(within(dialog).getByRole('button', { name: 'Pin' }));
    expect(
      await within(dialog).findByText('a session or actor identifier matching `target`'),
    ).toBeInTheDocument();
    await user.clear(id);
    await user.type(id, testWorld().sessions[20]?.summary.id ?? '');
    await user.type(within(dialog).getByRole('textbox', { name: /Note/ }), HOSTILE.markup);
    await user.click(within(dialog).getByRole('button', { name: 'Pin' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    const pins = await runtime.transport.call('listPins', {});
    const made = pins.body.items.find((p) => p.spec.note === HOSTILE.markup);
    expect(made?.spec.expires_at).toBe(new Date(TEST_NOW + 30 * 86_400_000).toISOString());
  });

  it('refuses a stale edit (412), reloads, and then saves', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const pin = await firstPin(runtime);
    renderApp({ path: `/live/pins?pin=${pin.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Edit pin' });
    const note = await within(dialog).findByRole('textbox', { name: /Note/ });
    // Someone else (another tab) changes it meanwhile.
    await runtime.transport.call('replacePin', {
      path: { id: pin.id },
      body: { ...pin.spec, note: 'changed elsewhere' },
      ifMatch: pin.meta.etag,
    });
    await user.clear(note);
    await user.type(note, 'mine');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      /changed since it was opened/,
    );
    await waitFor(() => expect(note).toHaveValue('changed elsewhere'));
    await user.clear(note);
    await user.type(note, 'mine');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    const after = await runtime.transport.call('getPin', { path: { id: pin.id } });
    expect(after.body.spec.note).toBe('mine');
  });

  it('deletes a pin after confirmation, with the revision read', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const pin = await firstPin(runtime);
    const call = vi.spyOn(runtime.transport, 'call');
    const { router } = renderApp({ path: `/live/pins?pin=${pin.id}`, runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Edit pin' });
    await within(dialog).findByRole('textbox', { name: /Note/ });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: 'Delete this pin?' });
    await user.click(within(confirm).getByRole('button', { name: 'Delete pin' }));
    await waitFor(() => expect(router.state.location.search).not.toContain('pin='));
    const deletes = call.mock.calls.filter(([id]) => id === 'deletePin');
    expect(deletes).toHaveLength(1);
    expect(deletes[0]?.[1]).toMatchObject({ path: { id: pin.id }, ifMatch: pin.meta.etag });
  });

  it('does not say pins stayed when the answers to deleting them are lost', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    renderApp({ path: '/live/pins', runtime });
    const grid = await screen.findByRole('grid', { name: 'Pins' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(4));
    const boxes = within(grid).getAllByRole('checkbox', { name: /Select row/ });
    await user.click(boxes[0]!);
    await user.click(boxes[1]!);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    const real = runtime.transport.call.bind(runtime.transport) as unknown as (
      ...a: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(runtime.transport, 'call').mockImplementation(((...args: unknown[]) =>
      args[0] === 'deletePin'
        ? Promise.reject(
            new ApiError({
              status: 0,
              code: 'network',
              title: 'The API could not be reached',
              operationId: 'deletePin',
            }),
          )
        : real(...args)) as typeof runtime.transport.call);
    await user.click(screen.getByRole('button', { name: 'Delete pins' }));
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('2 pins: outcome unknown')).toBeInTheDocument();
    expect(notes).not.toHaveTextContent('could not be deleted');
  });

  it('shows a failure state with a retry', async () => {
    const runtime = testRuntime();
    const real = runtime.transport.call.bind(runtime.transport);
    vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
      id === 'listPins'
        ? Promise.reject(new ApiError({ status: 503, code: 'unavailable', title: 'Unavailable' }))
        : (real as (...a: unknown[]) => unknown)(id, ...rest)) as typeof runtime.transport.call);
    renderApp({ path: '/live/pins', runtime });
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});
