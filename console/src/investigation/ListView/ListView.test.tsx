import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { ReplayFrame } from '@/api/schemas';
import type { Decision } from '@/auth';
import { renderWithProviders } from '@/test/utils';
import { UNMAPPED_TACTIC, attackMatrixOf } from '../AttackMatrix';
import { framesOfTransaction, httpFramesByTransaction } from '../HttpExchangeView';
import { ListView, listQueryParams, type ListResult } from '.';

interface Row {
  id: string;
}

const result = (over: Partial<ListResult<Row>> = {}): ListResult<Row> => ({
  rows: [{ id: 'r1' }, { id: 'r2' }],
  total: 5,
  error: null,
  isError: false,
  isPending: false,
  isFetching: false,
  hasNextPage: true,
  isFetchingNextPage: false,
  fetchNextPage: vi.fn(),
  refetch: vi.fn(),
  ...over,
});

const columns = [{ id: 'id', header: 'Id', value: (r: Row) => r.id }];

function view(props: Partial<Parameters<typeof ListView<Row>>[0]> = {}) {
  return (
    <ListView<Row>
      label="Feeds"
      noun="feed"
      placeholder="kind:address"
      query=""
      onQuery={() => {}}
      fields={[]}
      result={result()}
      columns={columns}
      rowKey={(r) => r.id}
      defaultSort={{ id: 'id', desc: false }}
      emptyTitle="No feed"
      emptyDescription="None yet."
      {...props}
    />
  );
}

describe('ListView', () => {
  it('shows the rows, the API total and "load more"', async () => {
    const user = userEvent.setup();
    const r = result();
    renderWithProviders(view({ result: r, loadMoreLabel: 'Load more feeds' }));
    expect(await screen.findByRole('grid', { name: 'Feeds' })).toBeInTheDocument();
    expect(screen.getByText(/of 5 \(2 loaded\)/)).toBeInTheDocument();
    expect(screen.getAllByLabelText('Feeds query').length).toBeGreaterThan(0);
    await user.click(screen.getByRole('button', { name: 'Load more feeds' }));
    expect(r.fetchNextPage).toHaveBeenCalled();
  });

  it('shows the API filter errors under the query, a failure state otherwise', async () => {
    const invalid = new ApiError({
      status: 400,
      code: 'invalid_filter',
      title: 'Invalid filter',
      fieldErrors: [{ field: 'q', message: 'unknown field: colour', location: 'query' }],
    });
    const { unmount } = renderWithProviders(
      view({ result: result({ rows: [], isError: true, error: invalid }) }),
    );
    expect(await screen.findByRole('alert', { name: 'Query errors' })).toHaveTextContent(
      'unknown field: colour',
    );
    unmount();
    const down = new ApiError({ status: 503, code: 'unavailable', title: 'Unavailable' });
    renderWithProviders(view({ result: result({ rows: [], isError: true, error: down }) }));
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument();
    expect(screen.queryByRole('grid')).toBeNull();
  });

  it('offers the API export, disabled with the reason when it is refused', async () => {
    const user = userEvent.setup();
    const refused: Decision = {
      allowed: false,
      mode: null,
      reason: 'Your roles do not include data.read',
      needsGrant: false,
      permission: 'data.read',
    } as unknown as Decision;
    const onExport = vi.fn(() => Promise.resolve());
    const { unmount } = renderWithProviders(view({ onExport, exportAccess: refused }));
    const menu = await screen.findByRole('button', { name: 'Export' });
    expect(menu).toBeDisabled();
    expect(menu).toHaveAttribute('title', 'Your roles do not include data.read');
    unmount();
    renderWithProviders(view({ onExport, exportHeading: 'Every matching feed row' }));
    await user.click(await screen.findByRole('button', { name: 'Export' }));
    const list = screen.getByRole('menu');
    expect(within(list).getByText('Every matching feed row')).toBeInTheDocument();
    await user.click(within(list).getByRole('menuitem', { name: 'CSV' }));
    expect(onExport).toHaveBeenCalledWith('csv');
  });

  it('turns a search into the query parameters every list operation takes', () => {
    expect(listQueryParams({ q: '', sort: '-at' })).toEqual({ q: undefined, sort: '-at' });
    const p = listQueryParams({ q: 'kind:x', range: { from: 0, to: 1000 } });
    expect(p.q).toBe('kind:x');
    expect(Object.keys(p)).toEqual(expect.arrayContaining(['from', 'to']));
  });
});

describe('shared investigation helpers', () => {
  it('groups ATT&CK techniques by tactic and keeps unknown identifiers', () => {
    const m = attackMatrixOf([
      { value: 'T1190', sources: 4 },
      { value: 'T9999', sources: 1 },
    ]);
    const cells = m.tactics.flatMap((t) => t.techniques.map((x) => `${t.id}:${x.id}`));
    expect(cells).toContain('TA0001:T1190');
    expect(cells).toContain(`${UNMAPPED_TACTIC}:T9999`);
  });

  it('pairs the request and response bytes of each HTTP transaction', () => {
    const frame = (over: Partial<ReplayFrame>): ReplayFrame =>
      ({
        kind: 'http',
        transaction: 'tx1',
        direction: 'client_to_server',
        data_b64: btoa('GET / HTTP/1.1\r\n\r\n'),
        truncated: false,
        offset_ms: 0,
        ...over,
      }) as ReplayFrame;
    const frames = [
      frame({}),
      frame({ direction: 'server_to_client', data_b64: btoa('HTTP/1.1 200 OK\r\n\r\n') }),
      frame({ transaction: 'tx2', truncated: true }),
      frame({ kind: 'terminal', transaction: 'tx1' }),
    ];
    const pairs = httpFramesByTransaction(frames);
    expect(pairs.size).toBe(2);
    const one = framesOfTransaction(frames, 'tx1');
    expect(new TextDecoder().decode(one?.response ?? new Uint8Array())).toContain('200 OK');
    expect(framesOfTransaction(frames, 'tx2')?.truncated).toBe(true);
    expect(framesOfTransaction(frames, 'tx3')).toBeNull();
  });
});
