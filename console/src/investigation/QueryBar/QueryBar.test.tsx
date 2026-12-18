import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { QueryBar } from '@/investigation';
import type { FieldDescriptor } from '@/lib/query';

const FIELDS: FieldDescriptor[] = [
  { name: 'source.ip', type: 'ip', description: 'Source address' },
  {
    name: 'rshoney.severity',
    type: 'keyword',
    description: 'Severity',
    values: ['critical', 'high', 'medium', 'low', 'info'],
  },
  { name: 'rshoney.transactions', type: 'number', description: 'Transactions' },
];

function Harness({
  onSubmit = vi.fn(),
  saved = true,
}: {
  onSubmit?: (q: string) => void;
  saved?: boolean;
}) {
  const [q, setQ] = useState('');
  const [list, setList] = useState([
    { id: 's1', name: 'Critical only', query: 'rshoney.severity:critical' },
  ]);
  return (
    <>
      <QueryBar
        value={q}
        onSubmit={(next) => {
          setQ(next);
          onSubmit(next);
        }}
        fields={FIELDS}
        savedSearches={saved ? list : undefined}
        onSaveSearch={(name, query) =>
          setList((l) => [...l, { id: `s${l.length + 1}`, name, query }])
        }
        onDeleteSavedSearch={(id) => setList((l) => l.filter((s) => s.id !== id))}
        label="Session query"
      />
      <output data-testid="applied">{q}</output>
    </>
  );
}

describe('QueryBar', () => {
  it('autocompletes field names then values with the keyboard', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    const input = screen.getByRole('combobox', { name: 'Session query' });
    await user.click(input);
    await user.type(input, 'sev');
    const list = screen.getByRole('listbox', { name: 'Suggestions' });
    expect(within(list).getByRole('option', { name: /rshoney\.severity/ })).toBeInTheDocument();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(input).toHaveValue('rshoney.severity:');
    await user.type(input, 'cr');
    await user.keyboard('{ArrowDown}{Enter}');
    expect(input).toHaveValue('rshoney.severity:critical ');
  });

  it('submits valid queries and blocks invalid ones with an explanation', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();
    render(<Harness onSubmit={onSubmit} />);
    const input = screen.getByRole('combobox', { name: 'Session query' });
    await user.type(input, 'source.ip:(203.0.113.0/24');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toHaveTextContent(/closing parenthesis/i);
    await user.clear(input);
    await user.type(input, 'source.ip:203.0.113.0/24 AND rshoney.transactions>10');
    await user.keyboard('{Escape}{Enter}');
    expect(onSubmit).toHaveBeenCalledWith('source.ip:203.0.113.0/24 AND rshoney.transactions>10');
  });

  it('applies, saves and deletes saved searches', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByRole('button', { name: 'Saved' }));
    await user.click(screen.getByRole('menuitem', { name: /Critical only/ }));
    expect(screen.getByTestId('applied')).toHaveTextContent('rshoney.severity:critical');

    await user.click(screen.getByRole('button', { name: 'Saved' }));
    await user.click(screen.getByRole('menuitem', { name: /Save current search/ }));
    const dialog = screen.getByRole('dialog', { name: 'Save search' });
    await user.type(within(dialog).getByLabelText('Name'), 'Mine');
    await user.keyboard('{Enter}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    // Enter in the dialog must not have submitted the search form a second time with the name.
    expect(screen.getByTestId('applied')).toHaveTextContent('rshoney.severity:critical');

    await user.click(screen.getByRole('button', { name: 'Saved' }));
    expect(screen.getByRole('menuitem', { name: /Mine/ })).toBeInTheDocument();
    await user.click(screen.getByRole('menuitem', { name: /Manage saved searches/ }));
    await user.click(screen.getByRole('button', { name: 'Delete saved search Mine' }));
    expect(screen.queryByText('Mine')).not.toBeInTheDocument();
  });
});
