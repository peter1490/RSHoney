import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type * as S from '@/api/schemas';
import { NOW_TICK_MS } from '@/app/time';
import { renderApp, TEST_NOW, testRuntime, type TestRuntime } from '@/test/utils';
import { DriftCheck } from './LabMeasure';
import { profilesTestModules } from './testing';

function runtimeFor(roles: S.Role[] = ['deception']): TestRuntime {
  return testRuntime({ roles, modules: profilesTestModules() });
}

async function jobs(rt: TestRuntime): Promise<S.LabJobView[]> {
  const r = await rt.transport.call('listLabJobs', { query: { limit: 500 } });
  return r.body.items;
}

async function jobIn(
  rt: TestRuntime,
  state: S.LabQueueState,
  kind?: S.LabJobKind,
): Promise<S.LabJobView> {
  const j = (await jobs(rt)).find((x) => x.state === state && (!kind || x.kind === kind));
  if (!j) throw new Error(`no ${state} job`);
  return j;
}

/** Revokes every worker key of this runtime's server (its user needs `admin.manage`). */
async function revokeEveryKey(rt: TestRuntime) {
  const keys = await rt.transport.call('listLabWorkers', { query: {} });
  for (const w of keys.body.items)
    await rt.transport.call('revokeLabWorker', { path: { id: w.id } });
}

describe('Lab jobs', () => {
  it('shows each job as waiting, held or failed, and when a worker last called', async () => {
    const rt = runtimeFor();
    renderApp({ path: '/profiles?view=jobs', runtime: rt });
    const grid = await screen.findByRole('grid', { name: 'Lab jobs' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    expect(screen.getByText(/A lab worker last called/)).toHaveTextContent(
      /A queued job waits until a worker takes it/,
    );
    const failed = await jobIn(rt, 'failed');
    const held = await jobIn(rt, 'leased');
    expect(failed.detail).toMatch(/lease lapsed/);
    expect(held.lease_expires_at).toBeTruthy();
    expect(within(grid).getAllByText('Waiting for a worker').length).toBeGreaterThan(0);
    expect(within(grid).getByText('Held by a worker')).toBeInTheDocument();
    expect(within(grid).getByText('Failed')).toBeInTheDocument();
    expect(within(grid).queryByText('Running')).toBeNull();
    // The server cannot sort by tries: the header asks for nothing.
    const tries = within(grid).getByRole('columnheader', { name: 'Tries' });
    expect(within(tries).queryByRole('button')).toBeNull();
  });

  it('opens a held job and says who holds it, until when', async () => {
    const rt = runtimeFor();
    const held = await jobIn(rt, 'leased');
    renderApp({ path: `/profiles?view=jobs&job=${held.id}`, runtime: rt });
    const facts = await screen.findByRole('region', { name: `Lab job ${held.id}` });
    expect(await within(facts).findByText(/lease until/)).toHaveTextContent('lab-bench-1.example');
    expect(within(facts).getByRole('button', { name: 'Cancel job' })).toBeEnabled();
  });

  it('says a finished job reported, and promises no answer behind its link', async () => {
    const rt = runtimeFor();
    const done = await jobIn(rt, 'done', 'miss_replay');
    renderApp({ path: `/profiles?view=jobs&job=${done.id}`, runtime: rt });
    const facts = await screen.findByRole('region', { name: `Lab job ${done.id}` });
    expect(
      await within(facts).findByRole('link', { name: 'The miss and how its replay ended' }),
    ).toBeInTheDocument();
    expect(within(facts).getByText('Reported')).toBeInTheDocument();
    expect(screen.queryByText('Done')).toBeNull();
  });

  it('warns on a job whose probe sets the server did not store', async () => {
    const rt = runtimeFor();
    const done = await jobIn(rt, 'done');
    const real = rt.transport.call.bind(rt.transport) as unknown as (
      ...args: unknown[]
    ) => Promise<{ body: unknown }>;
    vi.spyOn(rt.transport, 'call').mockImplementation((async (...args: unknown[]) => {
      const res = await real(...args);
      if (args[0] !== 'listLabJobs') return res;
      const body = res.body as { items: S.LabJobView[] };
      const items = body.items.map((j) =>
        j.id === done.id ? { ...j, sets_not_stored: ['http-baseline@9'] } : j,
      );
      return { ...res, body: { ...body, items } };
    }) as unknown as typeof rt.transport.call);
    renderApp({ path: `/profiles?view=jobs&job=${done.id}`, runtime: rt });
    expect(await screen.findByRole('alert', { name: 'Probe sets not stored' })).toHaveTextContent(
      'The worker published http-baseline@9 and the server did not store it',
    );
  });

  it('cancels a waiting replay, after which the miss no longer waits for the lab', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const waiting = await jobIn(rt, 'queued', 'miss_replay');
    renderApp({ path: `/profiles?view=jobs&job=${waiting.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Cancel job' }));
    const dialog = await screen.findByRole('dialog', { name: `Cancel lab job ${waiting.id}?` });
    await user.click(within(dialog).getByRole('button', { name: 'Cancel the job' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText(/^cancelled by /)).toBeInTheDocument();
    const after = (await jobs(rt)).find((j) => j.id === waiting.id);
    expect(after?.state).toBe('failed');
    const spec = waiting.spec;
    if (spec.kind !== 'miss_replay') throw new Error('not a miss replay');
    const misses = await rt.transport.call('listMisses', { query: { limit: 500 } });
    expect(misses.body.items.find((m) => m.id === spec.miss)?.status).not.toBe('replaying');
  });

  it('shows the server’s refusal when the job already ended', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const waiting = await jobIn(rt, 'queued', 'miss_replay');
    renderApp({ path: `/profiles?view=jobs&job=${waiting.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Cancel job' }));
    await rt.transport.call('cancelLabJob', { path: { id: waiting.id } });
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel the job' }));
    expect(await screen.findByText(/the job is already finished/)).toBeInTheDocument();
  });

  it('does not let a role that could not ask for the job cancel it', async () => {
    const rt = runtimeFor(['analyst']);
    const waiting = await jobIn(rt, 'queued', 'miss_replay');
    renderApp({ path: `/profiles?view=jobs&job=${waiting.id}`, runtime: rt });
    expect(await screen.findByRole('button', { name: 'Cancel job' })).toBeDisabled();
    await expect(
      rt.transport.call('cancelLabJob', { path: { id: waiting.id } }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('warns that nothing runs when no worker with a key has called', async () => {
    const rt = runtimeFor(['admin']);
    await revokeEveryKey(rt);
    renderApp({ path: '/profiles?view=jobs', runtime: rt });
    expect(await screen.findByRole('alert', { name: 'Lab worker' })).toHaveTextContent(
      'No worker with a valid key has called: queued jobs wait until one does.',
    );
  });
});

describe('Lab worker keys', () => {
  it('shows a new key’s token once, then lists and revokes it', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor(['admin']);
    renderApp({ path: '/profiles?view=workers', runtime: rt });
    await screen.findByRole('table', { name: 'Lab worker keys' });
    await user.type(screen.getByRole('textbox', { name: 'Lab machine' }), 'bench-2.example');
    await user.click(screen.getByRole('button', { name: 'Create a worker key' }));
    const shown = await screen.findByRole('status', { name: 'New lab worker key' });
    const token = within(shown).getByLabelText('Token').textContent ?? '';
    expect(token).toMatch(/^rshl_/);
    await user.click(within(shown).getByRole('button', { name: 'I stored it' }));
    expect(screen.queryByText(token)).toBeNull();

    const table = screen.getByRole('table', { name: 'Lab worker keys' });
    const row = (await within(table).findByText('bench-2.example')).closest('tr');
    if (!row) throw new Error('no row');
    expect(row).toHaveTextContent('Valid');
    expect(row).toHaveTextContent('Never');
    await user.click(
      within(row).getByRole('button', { name: 'Revoke the key of bench-2.example' }),
    );
    const dialog = await screen.findByRole('dialog', {
      name: 'Revoke the key of bench-2.example?',
    });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke the key' }));
    await waitFor(() => expect(row).toHaveTextContent('Revoked'));
    expect(within(row).queryByRole('button', { name: /Revoke/ })).toBeNull();
  });

  it('reads the table again when the answer to a creation is cut off', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor(['admin']);
    const real = rt.transport.call.bind(rt.transport) as unknown as (
      ...args: unknown[]
    ) => Promise<unknown>;
    // The server makes the key; the answer never arrives.
    vi.spyOn(rt.transport, 'call').mockImplementation((async (...args: unknown[]) => {
      const res = await real(...args);
      if (args[0] !== 'createLabWorker') return res;
      throw new ApiError({
        status: 0,
        code: 'network',
        title: 'The API could not be reached',
        detail: 'Check the connection.',
        operationId: 'createLabWorker',
      });
    }) as unknown as typeof rt.transport.call);
    renderApp({ path: '/profiles?view=workers', runtime: rt });
    const table = await screen.findByRole('table', { name: 'Lab worker keys' });
    await user.type(screen.getByRole('textbox', { name: 'Lab machine' }), 'bench-3.example');
    await user.click(screen.getByRole('button', { name: 'Create a worker key' }));
    const alert = await screen.findByRole('alert', { name: 'Outcome unknown' });
    expect(alert).toHaveTextContent('It may have been done');
    expect(await within(table).findByText('bench-3.example')).toBeInTheDocument();
    expect(screen.getByText(/whose token you do not hold/)).toBeInTheDocument();
  });

  it('keeps the focus on what replaces the form, both ways', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/profiles?view=workers', runtime: runtimeFor(['admin']) });
    await screen.findByRole('table', { name: 'Lab worker keys' });
    await user.type(screen.getByRole('textbox', { name: 'Lab machine' }), 'bench-4.example');
    await user.click(screen.getByRole('button', { name: 'Create a worker key' }));
    const shown = await screen.findByRole('status', { name: 'New lab worker key' });
    await waitFor(() => expect(shown).toHaveFocus());
    await user.click(within(shown).getByRole('button', { name: 'I stored it' }));
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Lab machine' })).toHaveFocus());
  });

  it('says that nothing can be asked of the lab when no key is valid', async () => {
    const rt = runtimeFor(['admin']);
    await revokeEveryKey(rt);
    renderApp({ path: '/profiles?view=workers', runtime: rt });
    expect(await screen.findByRole('alert', { name: 'No valid key' })).toBeInTheDocument();
  });

  it('is for administrators', async () => {
    renderApp({ path: '/profiles?view=workers', runtime: runtimeFor(['deception']) });
    expect(
      await screen.findByText('Lab worker keys are managed by administrators'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Create a worker key' })).toBeNull();
  });
});

describe('Measurements', () => {
  it('queues a score as a job that waits, and refuses a second one', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    renderApp({ path: '/profiles/cisco-asa?tab=scorecard', runtime: rt });
    const ask = await screen.findByRole('button', { name: 'Ask the lab to score it' });
    expect(screen.getByRole('region', { name: /^Ask the lab about / })).toHaveTextContent(
      'its verdict is never a pass, and it moves no channel',
    );
    await user.click(ask);
    const queued = await screen.findByRole('status', { name: 'Queued measurement' });
    expect(queued).toHaveTextContent(/nothing is measured yet/);
    expect(queued).toHaveTextContent(/waits until a worker takes it/);
    await user.click(screen.getByRole('button', { name: 'Ask the lab to score it' }));
    expect(await screen.findByRole('alert', { name: 'Nothing was queued' })).toHaveTextContent(
      'this measurement of this version is already queued or running',
    );
  });

  it('asks for drift only with a named reference', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    renderApp({ path: '/profiles/cisco-asa?tab=scorecard', runtime: rt });
    const drift = await screen.findByRole('button', { name: 'Check for drift' });
    expect(drift).toBeDisabled();
    await user.type(screen.getByRole('textbox', { name: 'Lab reference' }), 'ref-patched');
    await user.click(drift);
    await screen.findByRole('status', { name: 'Queued measurement' });
    const job = (await jobs(rt)).find((j) => j.kind === 'drift' && j.state === 'queued');
    expect(job?.spec).toMatchObject({ kind: 'drift', reference: 'ref-patched' });
  });

  it('says nothing was queued without a worker key, in the server’s words', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor(['admin']);
    await revokeEveryKey(rt);
    renderApp({ path: '/profiles/cisco-asa?tab=scorecard', runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Ask the lab to score it' }));
    expect(await screen.findByRole('alert', { name: 'Nothing was queued' })).toHaveTextContent(
      /no fidelity lab is configured/,
    );
    expect(screen.queryByRole('status', { name: 'Queued measurement' })).toBeNull();
  });

  it('shows a lab score that never passes, and what it was measured against', async () => {
    renderApp({ path: '/profiles/cisco-asa?tab=scorecard&version=9.16.4', runtime: runtimeFor() });
    const layers = await screen.findByRole('table', { name: 'Fidelity layers' });
    expect(within(layers).getAllByText('Not measured').length).toBe(2);
    const versions = screen.getByRole('table', { name: 'Versions' });
    const row = within(versions).getByRole('button', { name: '9.16.4' }).closest('tr');
    expect(row).toHaveTextContent('Incomplete');
    expect(screen.getByText(/Measured against/)).toHaveTextContent('ref-cisco-asa-unpatched');
  });
});

describe('Drift check', () => {
  it('lists what drifted, what the lab left out, and links the alert', () => {
    render(
      <MemoryRouter>
        <DriftCheck
          drift={{
            profile: 'cisco-asa@9.16.4',
            checked_at: '2026-12-14T10:00:00Z',
            job: 'lrp_01',
            compared: 48,
            changed: 3,
            changed_probes: ['http-errors/unknown-method'],
            not_reported: 2,
            alert: 'alr_01',
            provenance: {
              reference: 'ref-patched',
              image: 'registry.example/reference/asa',
              image_digest: 'sha256:00',
              capture_ids: [],
              corpora: [],
            },
          }}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText(/compared probes differ from/)).toHaveTextContent(
      '3 of 48 compared probes differ from ref-patched',
    );
    expect(screen.getByRole('list', { name: 'Probes that drifted' })).toHaveTextContent(
      'http-errors/unknown-method',
    );
    expect(screen.getByText(/left 2 probes out of its report/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Its alert' })).toHaveAttribute(
      'href',
      '/alerting/alerts/alr_01',
    );
  });
});

describe('Probe sets', () => {
  it('refuses to delete a set a pending measurement uses, and deletes an unused one', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    renderApp({ path: '/profiles?view=corpora', runtime: rt });
    await user.click(
      await screen.findByRole('button', { name: 'Delete probe set http-baseline@7' }),
    );
    let dialog = await screen.findByRole('dialog', { name: /Delete probe set http-baseline@7/ });
    await user.click(within(dialog).getByRole('button', { name: 'Delete this version' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'a queued or running measurement uses it',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await user.click(screen.getByRole('button', { name: 'Delete probe set detector-suite@5' }));
    dialog = await screen.findByRole('dialog', { name: /Delete probe set detector-suite@5/ });
    await user.click(within(dialog).getByRole('button', { name: 'Delete this version' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() =>
      expect(
        screen.queryByRole('button', { name: 'Delete probe set detector-suite@5' }),
      ).toBeNull(),
    );
  });

  it('does not offer deletion to a role without deception.manage', async () => {
    renderApp({ path: '/profiles?view=corpora', runtime: runtimeFor(['viewer']) });
    expect(
      await screen.findByRole('button', { name: 'Delete probe set http-baseline@7' }),
    ).toBeDisabled();
  });
});

describe('A lab page left open', () => {
  afterEach(() => vi.useRealTimers());

  /** A clock the test moves, and the wait for the console to look at it again. */
  function movingClock() {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let now = TEST_NOW;
    return {
      clock: () => now,
      later: async (ms: number) => {
        now += ms;
        await act(() => vi.advanceTimersByTimeAsync(NOW_TICK_MS));
      },
    };
  }

  it('stops saying a worker holds a job once the lease lapsed, and ages the last call', async () => {
    const { clock, later } = movingClock();
    renderApp({ path: '/profiles?view=jobs', runtime: runtimeFor(), clock });
    const grid = await screen.findByRole('grid', { name: 'Lab jobs' });
    expect(await within(grid).findByText('Held by a worker')).toBeInTheDocument();
    expect(screen.getByText(/A lab worker last called/)).toHaveTextContent('2 min ago');
    await later(3_600_000);
    expect(within(grid).queryByText('Held by a worker')).toBeNull();
    expect(within(grid).getByText('Lease lapsed, waiting')).toBeInTheDocument();
    expect(screen.getByText(/A lab worker last called/)).toHaveTextContent('1 h ago');
  });

  it('calls a worker key expired once its date passes', async () => {
    const { clock, later } = movingClock();
    renderApp({ path: '/profiles?view=workers', runtime: runtimeFor(['admin']), clock });
    const table = await screen.findByRole('table', { name: 'Lab worker keys' });
    const row = (await within(table).findByText('lab-bench-1.example')).closest('tr');
    expect(row).toHaveTextContent('Valid');
    await later(51 * 24 * 3_600_000);
    expect(row).toHaveTextContent('Expired');
    expect(row).not.toHaveTextContent('Valid');
    expect(screen.getByRole('alert', { name: 'No valid key' })).toBeInTheDocument();
  });
});
