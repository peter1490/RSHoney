import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type * as S from '@/api/schemas';
import { renderApp, testRuntime, testWorld } from '@/test/utils';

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
