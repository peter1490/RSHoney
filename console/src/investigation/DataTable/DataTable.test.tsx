import { act, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DataTable, sortRows, type ColumnDef } from '@/investigation';
import { formatSortParam, parseSortParam } from './useTableUrlState';
import { expectWithin } from '@/test/timing';

interface Row {
  id: string;
  ip: string;
  count: number;
  note: string;
}

const COLUMNS: ColumnDef<Row>[] = [
  { id: 'id', header: 'Id', value: (r) => r.id, required: true },
  { id: 'ip', header: 'Address', value: (r) => r.ip },
  { id: 'count', header: 'Count', value: (r) => r.count, sortDescFirst: true, align: 'end' },
  { id: 'note', header: 'Note', value: (r) => r.note, defaultHidden: true },
];

function makeRows(n: number): Row[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `r${i}`,
    ip: `192.0.2.${i % 256}`,
    count: (i * 7919) % 1000,
    note: i === 1 ? '=HYPERLINK("http://x.example")' : `n${i}`,
  }));
}

function Location() {
  const loc = useLocation();
  return <output data-testid="loc">{loc.search}</output>;
}

function renderTable(
  rows: Row[],
  props: Partial<React.ComponentProps<typeof DataTable<Row>>> = {},
  initial = '/',
) {
  return render(
    <MemoryRouter initialEntries={[initial]}>
      <DataTable
        label="Things"
        rows={rows}
        columns={COLUMNS}
        rowKey={(r) => r.id}
        height={400}
        exportName="things"
        {...props}
      />
      <Location />
    </MemoryRouter>,
  );
}

afterEach(() => vi.restoreAllMocks());

describe('DataTable', () => {
  it('renders only the visible window of 100,000 rows, quickly', () => {
    const rows = makeRows(100_000);
    const t0 = performance.now();
    renderTable(rows);
    const elapsed = performance.now() - t0;
    const grid = screen.getByRole('grid', { name: 'Things' });
    expect(grid).toHaveAttribute('aria-rowcount', '100001');
    const rendered = within(grid).getAllByRole('row');
    expect(rendered.length).toBeLessThan(60);
    expect(screen.getByText(/100,000 rows/)).toBeInTheDocument();
    expectWithin(elapsed, 3000);
  });

  it('sorts on header click and keeps the sort in the URL', async () => {
    const rows = makeRows(50);
    const max = Math.max(...rows.map((r) => r.count));
    renderTable(rows);
    await userEvent.click(screen.getByRole('button', { name: /Count/ }));
    expect(screen.getByTestId('loc').textContent).toContain('sort=-count');
    const header = screen.getByRole('columnheader', { name: /Count/ });
    expect(header).toHaveAttribute('aria-sort', 'descending');
    const firstCells = within(screen.getByRole('grid')).getAllByRole('row')[1];
    expect(firstCells).toHaveTextContent(String(max));
    await userEvent.click(screen.getByRole('button', { name: /Count/ }));
    expect(screen.getByTestId('loc').textContent).toMatch(/sort=count(&|$)/);
  });

  it('reads sort and visible columns from the URL', () => {
    renderTable(makeRows(20), {}, '/?sort=ip&cols=id,note');
    expect(screen.getByRole('columnheader', { name: /Note/ })).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: /Address/ })).not.toBeInTheDocument();
  });

  it('shows and hides columns from the column chooser', async () => {
    renderTable(makeRows(5));
    await userEvent.click(screen.getByRole('button', { name: 'Columns' }));
    await userEvent.click(screen.getByRole('menuitemcheckbox', { name: 'Note' }));
    expect(screen.getByRole('columnheader', { name: /Note/ })).toBeInTheDocument();
    expect(screen.getByTestId('loc').textContent).toContain('cols=id%2Cip%2Ccount%2Cnote');
  });

  it('selects rows with checkboxes, shift ranges and the keyboard', async () => {
    const onActions = vi.fn(() => null);
    renderTable(makeRows(30), { selectable: true, selectionActions: onActions });
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select row 2' }));
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select row 5' }), {
      shiftKey: true,
    } as never);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select row 5' }), { shiftKey: true });
    expect(screen.getByText(/selected/)).toBeInTheDocument();
    const grid = screen.getByRole('grid');
    grid.focus();
    await userEvent.keyboard('{Control>}a{/Control}');
    expect(screen.getByText(/30 selected/)).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByText(/30 selected/)).not.toBeInTheDocument();
  });

  it('opens the active row with Enter and moves with arrows', async () => {
    const open = vi.fn();
    renderTable(makeRows(10), { onRowActivate: open });
    const grid = screen.getByRole('grid');
    grid.focus();
    await userEvent.keyboard('{ArrowDown}{ArrowDown}{Enter}');
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ id: 'r1' }));
    expect(grid.getAttribute('aria-activedescendant')).toBeTruthy();
  });

  it('does not open a row for a click inside a dialog one of its cells opened', async () => {
    const open = vi.fn();
    const columns: ColumnDef<Row>[] = [
      ...COLUMNS,
      {
        id: 'more',
        header: 'More',
        value: (r) => r.id,
        cell: (r) => (
          <dialog open={r.id === 'r1'}>
            <p>What row {r.id} says</p>
          </dialog>
        ),
      },
    ];
    renderTable(makeRows(3), { onRowActivate: open, columns });
    await userEvent.click(screen.getByText('What row r1 says'));
    expect(open).not.toHaveBeenCalled();
    await userEvent.click(screen.getByText('192.0.2.1'));
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ id: 'r1' }));
  });

  it('exports CSV of visible columns with formula injection neutralised', async () => {
    const spy = vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:test');
    renderTable(makeRows(3), {}, '/?cols=id,note');
    await userEvent.click(screen.getByRole('button', { name: 'Export' }));
    await userEvent.click(screen.getByRole('menuitem', { name: /CSV/ }));
    const blob = spy.mock.calls[0]?.[0] as Blob;
    const text = await blob.text();
    expect(text.split('\r\n')[0]).toBe('Id,Note');
    expect(text).toContain(`r1,"'=HYPERLINK(""http://x.example"")"`);
  });

  it('exports complete JSON records', async () => {
    const spy = vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:test');
    renderTable(makeRows(2));
    await userEvent.click(screen.getByRole('button', { name: 'Export' }));
    await userEvent.click(screen.getByRole('menuitem', { name: /complete records/ }));
    const data = JSON.parse(await (spy.mock.calls[0]?.[0] as Blob).text()) as Row[];
    expect(data).toHaveLength(2);
    expect(data[0]).toHaveProperty('note');
  });

  it('virtualises on scroll', () => {
    renderTable(makeRows(10_000));
    const grid = screen.getByRole('grid');
    const scroller = grid.parentElement as HTMLElement;
    act(() => {
      scroller.scrollTop = 32 * 5000;
      fireEvent.scroll(scroller);
    });
    expect(within(grid).getByText('r5000')).toBeInTheDocument();
    expect(within(grid).queryByText('r0')).not.toBeInTheDocument();
  });
});

describe('sortRows and URL helpers', () => {
  it('sorts stably with nulls last', () => {
    const rows = [{ v: 2 }, { v: null }, { v: 1 }, { v: 2 }];
    const col: ColumnDef<{ v: number | null }> = { id: 'v', header: 'V', value: (r) => r.v };
    expect(sortRows(rows, col, false).map((r) => r.v)).toEqual([1, 2, 2, null]);
    expect(sortRows(rows, col, true).map((r) => r.v)).toEqual([2, 2, 1, null]);
  });

  it('parses sort parameters defensively', () => {
    expect(parseSortParam('-count')).toEqual({ id: 'count', desc: true });
    expect(parseSortParam('@timestamp')).toEqual({ id: '@timestamp', desc: false });
    expect(parseSortParam('-')).toBeNull();
    expect(parseSortParam(null)).toBeNull();
    expect(formatSortParam({ id: 'count', desc: true })).toBe('-count');
  });
});
