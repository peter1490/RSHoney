import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type * as S from '@/api/schemas';
import { toBase64, utf8 } from '@/lib/bytes';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';

afterEach(() => {
  vi.restoreAllMocks();
});

/** A session the mock has lab evidence for, with that evidence. */
async function sessionWithLab(): Promise<{ id: string; lab: S.SessionLabEvidence }> {
  const rt = testRuntime();
  for (const s of testWorld().sessions.filter((x) => x.summary.protocol === 'http')) {
    const r = await rt.transport.call('getSessionLabEvidence', { path: { id: s.summary.id } });
    if (r.body.replays.length > 0) return { id: s.summary.id, lab: r.body };
  }
  throw new Error('no mock session with lab evidence');
}

type Untyped = (
  op: string,
  req: unknown,
) => Promise<{ status: number; body: unknown; headers?: unknown }>;

/** Renders the Lab tab with this evidence in place of the mock's. */
function renderLab(id: string, lab: S.SessionLabEvidence) {
  const runtime = testRuntime();
  const transport = runtime.transport as unknown as { call: Untyped };
  const real = transport.call.bind(runtime.transport);
  vi.spyOn(transport, 'call').mockImplementation(async (op, req) => {
    const r = await real(op, req);
    return op === 'getSessionLabEvidence' ? { ...r, body: lab } : r;
  });
  renderApp({ path: `/sessions/${id}?tab=lab`, runtime });
}

/** A request no lab worker has taken yet, as the server records it. */
function queued(from: S.LabReplayResult): S.LabReplayResult {
  return {
    id: from.id,
    status: 'queued',
    requested_by: from.requested_by,
    requested_at: from.requested_at,
  };
}

describe('Lab evidence of a session', () => {
  it('shows a request no worker has taken as waiting, never as running', async () => {
    const { id, lab } = await sessionWithLab();
    const [first] = lab.replays;
    if (!first) throw new Error('no replay');
    renderLab(id, { ...lab, replays: [queued(first)], references: [] });
    const replay = await screen.findByRole('region', { name: `Lab replay ${first.id}` });
    expect(within(replay).getByText('Waiting for the lab')).toBeInTheDocument();
    expect(within(replay).queryByText('Running')).toBeNull();
    expect(within(replay).queryByText('Completed')).toBeNull();
  });

  it('says a request whose answer was not kept was not compared', async () => {
    const { id, lab } = await sessionWithLab();
    const [first] = lab.replays;
    const [tx] = first?.transactions ?? [];
    if (!first || !tx) throw new Error('no replayed transaction');
    const { comparison: _none, ...uncompared } = tx;
    renderLab(id, { ...lab, replays: [{ ...first, transactions: [uncompared] }], references: [] });
    const table = await screen.findByRole('table', { name: `Comparisons of replay ${first.id}` });
    expect(within(table).getByText('Not compared')).toBeInTheDocument();
    expect(within(table).queryByText('Identical')).toBeNull();
  });

  it('warns, above the replays and on the replay, when a reference misbehaved', async () => {
    const { id, lab } = await sessionWithLab();
    const [first] = lab.replays;
    if (!first) throw new Error('no replay');
    renderLab(id, { ...lab, replays: [{ ...first, reference_misbehaved: true }] });
    expect(await screen.findByRole('alert', { name: 'A reference misbehaved' })).toHaveTextContent(
      'candidate unknown flaw',
    );
    const replay = screen.getByRole('region', { name: `Lab replay ${first.id}` });
    expect(within(replay).getByText('A reference misbehaved')).toBeInTheDocument();
    expect(within(replay).getByRole('alert', { name: 'Candidate unknown flaw' })).toHaveTextContent(
      'crash, hang, error page, reset',
    );
  });
});

/** Renders the Lab tab of a session with lab evidence, the evidence changed. */
async function openLab(
  change: (lab: S.SessionLabEvidence) => S.SessionLabEvidence = (l) => l,
  runtime: TestRuntime = testRuntime(),
) {
  const { id, lab } = await sessionWithLab();
  answerWith(runtime, 'getSessionLabEvidence', change);
  const app = renderApp({ path: `/sessions/${id}?tab=lab`, runtime });
  return { ...app, id, lab };
}

const params = (router: { state: { location: { search: string } } }) =>
  new URLSearchParams(router.state.location.search);

describe('Lab replay tab', () => {
  it('shows a completed replay with its comparisons, provenance and worker', async () => {
    const user = userEvent.setup();
    const { router, lab } = await openLab();
    const [first] = lab.replays;
    if (!first) throw new Error('no replay');
    const replay = await screen.findByRole('region', { name: `Lab replay ${first.id}` });
    expect(within(replay).getByText('Completed')).toBeInTheDocument();
    expect(within(replay).getByText('lab-bench-1.example')).toBeInTheDocument();
    expect(
      within(replay).getByText('illustrative replay of the first request'),
    ).toBeInTheDocument();
    expect(within(replay).getByText(first.provenance?.image_digest ?? 'none')).toBeInTheDocument();
    const table = within(replay).getByRole('table', {
      name: `Comparisons of replay ${first.id}`,
    });
    expect(within(table).getAllByText('Different')).toHaveLength(2);
    expect(within(table).getByText('refused by the patched reference')).toBeInTheDocument();
    expect(within(replay).queryByText(/Not compared/)).toBeNull();
    // The transaction of a comparison leads to its place in the timeline.
    await user.click(within(table).getAllByRole('button', { name: /^#\d+$/ })[0]!);
    expect(params(router).get('tab')).toBeNull();
    expect(params(router).get('tx')).toBeTruthy();
  });

  it('shows each reference response against the decoy, as HTTP and as bytes', async () => {
    const user = userEvent.setup();
    const { router } = await openLab();
    const table = await screen.findByRole('table', { name: 'Reference responses' });
    const show = within(table).getAllByRole('button', { name: /^Show the response of / });
    expect(show).toHaveLength(2);
    expect(show[0]).toHaveAttribute('aria-pressed', 'true');
    const first = await screen.findByRole('region', {
      name: 'Reference response of ref-unpatched',
    });
    // The comparison is the first view: the decoy's answer is in the replay.
    expect(
      await within(first).findByRole('region', {
        name: /^Reference ref-unpatched compared with Decoy/,
      }),
    ).toBeInTheDocument();
    expect(
      within(within(first).getByRole('list', { name: 'Differences' })).getByText('header Server'),
    ).toBeInTheDocument();

    const views = within(first).getByRole('group', { name: 'Reference view' });
    await user.click(within(views).getByRole('button', { name: 'Bytes' }));
    expect(params(router).get('refview')).toBe('bytes');
    expect(
      within(first).getByRole('region', { name: /^Reference response bytes, / }),
    ).toBeInTheDocument();
    await user.click(within(views).getByRole('button', { name: 'HTTP' }));
    expect(params(router).get('refview')).toBe('http');
    expect(await within(first).findByText('from the reference ref-unpatched')).toBeInTheDocument();

    await user.click(show[1]!);
    expect(params(router).get('ref')).toContain(':ref-patched:');
    // Another reference starts on its first view again.
    expect(params(router).get('refview')).toBeNull();
    const second = screen.getByRole('region', { name: 'Reference response of ref-patched' });
    expect(within(second).getByText('Yes')).toBeInTheDocument();
  });

  it('keeps a withheld, an undecodable and a truncated answer from being read as whole', async () => {
    const user = userEvent.setup();
    await openLab((l) => {
      const [a, b] = l.references;
      if (!a || !b) throw new Error('two references expected');
      return {
        ...l,
        references_truncated: true,
        references: [
          { ...a, withheld: 'credential_session', data_b64: '' },
          { ...b, data_b64: '!!!', truncated: true, length: 70_000 },
        ],
      };
    });
    const table = await screen.findByRole('table', { name: 'Reference responses' });
    expect(within(table).getByText(/\(cut\)/)).toBeInTheDocument();
    expect(screen.getByText(/More reference responses exist than listed/)).toBeInTheDocument();
    const first = screen.getByRole('region', { name: 'Reference response of ref-unpatched' });
    expect(within(first).getByRole('note')).toHaveTextContent(/credential/i);
    expect(within(first).queryByRole('group', { name: 'Reference view' })).toBeNull();
    await user.click(
      within(table).getAllByRole('button', { name: /^Show the response of ref-patched/ })[0]!,
    );
    const second = screen.getByRole('region', { name: 'Reference response of ref-patched' });
    expect(within(second).getByText(/could not be decoded/)).toBeInTheDocument();
    expect(within(second).getByText(/Only the first part of the response/)).toBeInTheDocument();
    expect(within(second).getByText(/\(first part shown\)/)).toBeInTheDocument();
  });

  it('keeps reference bytes and lab text inert, whatever they say', async () => {
    const user = userEvent.setup();
    await openLab((l) => {
      const [a] = l.references;
      const [r] = l.replays;
      if (!a || !r) throw new Error('no evidence');
      return {
        ...l,
        replays: [{ ...r, detail: HOSTILE.markup, requested_by: HOSTILE.attribute }],
        references: [
          { ...a, data_b64: toBase64(utf8(HOSTILE.markup)), differences: [HOSTILE.markup] },
        ],
      };
    });
    const first = await screen.findByRole('region', {
      name: 'Reference response of ref-unpatched',
    });
    const views = within(first).getByRole('group', { name: 'Reference view' });
    await user.click(within(views).getByRole('button', { name: 'Bytes' }));
    await waitFor(() => expect(screen.getAllByText(HOSTILE.markup).length).toBeGreaterThan(0));
    expect(document.querySelector('img, script, iframe, [onerror]')).toBeNull();
  });

  it('names running and failed replays, and says why a failed one failed', async () => {
    const { lab } = await openLab((l) => {
      const [r] = l.replays;
      if (!r) throw new Error('no replay');
      const bare = { requested_at: r.requested_at, requested_by: null };
      return {
        ...l,
        references: [],
        replays: [
          { ...bare, id: 'lrp_01900000000000000000000001', status: 'running' as const },
          {
            ...bare,
            id: 'lrp_01900000000000000000000002',
            status: 'failed' as const,
            detail: 'the reference image did not start',
          },
        ],
      };
    });
    expect(lab.replays.length).toBeGreaterThan(0);
    const running = await screen.findByRole('region', {
      name: 'Lab replay lrp_01900000000000000000000001',
    });
    expect(within(running).getByText('Running')).toBeInTheDocument();
    expect(within(running).queryByRole('table')).toBeNull();
    const failed = screen.getByRole('region', {
      name: 'Lab replay lrp_01900000000000000000000002',
    });
    expect(within(failed).getByText('Failed')).toBeInTheDocument();
    expect(within(failed).getByText('the reference image did not start')).toBeInTheDocument();
    expect(screen.getByText('No reference response')).toBeInTheDocument();
  });

  it('says a session nobody replayed has nothing, and whether a worker is there', async () => {
    await openLab((l) => ({ ...l, replays: [], references: [] }));
    expect(await screen.findByText('No lab replay for this session')).toBeInTheDocument();
    expect(screen.getByText('No reference response')).toBeInTheDocument();
    expect(await screen.findByRole('note', { name: 'Lab worker' })).toHaveTextContent(
      /lab worker/i,
    );
  });

  it('shows the refusal when the evidence cannot be read', async () => {
    const { id } = await sessionWithLab();
    const runtime = testRuntime();
    const real = runtime.transport.call.bind(runtime.transport) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    runtime.transport.call = ((...a: unknown[]) =>
      a[0] === 'getSessionLabEvidence'
        ? Promise.reject(
            new ApiError({
              status: 403,
              code: 'forbidden',
              title: 'Forbidden',
              operationId: 'getSessionLabEvidence',
            }),
          )
        : real(...a)) as typeof runtime.transport.call;
    renderApp({ path: `/sessions/${id}?tab=lab`, runtime });
    expect(await screen.findByText('Not permitted')).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Reference responses' })).toBeNull();
  });
});
