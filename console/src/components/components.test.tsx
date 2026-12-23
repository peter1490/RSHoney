import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfidenceBadge,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  FidelityBadge,
  IconButton,
  MenuButton,
  pageItems,
  Pagination,
  ResponseSourceBadge,
  Select,
  SeverityBadge,
  Skeleton,
  StageBadge,
  StatTile,
  TabPanel,
  Tabs,
  TextInput,
  ToastProvider,
  useToast,
} from '@/components';

describe('Button', () => {
  it('fires onClick and is disabled while loading', async () => {
    const onClick = vi.fn();
    const { rerender } = render(<Button onClick={onClick}>Save</Button>);
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(onClick).toHaveBeenCalledTimes(1);
    rerender(
      <Button onClick={onClick} loading>
        Save
      </Button>,
    );
    expect(screen.getByRole('button', { name: /Save/ })).toBeDisabled();
  });

  it('exposes toggle state and icon-only labels', () => {
    render(
      <>
        <Button pressed>Hex</Button>
        <IconButton label="Close panel" icon={<span>x</span>} />
      </>,
    );
    expect(screen.getByRole('button', { name: 'Hex' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: 'Close panel' })).toBeInTheDocument();
  });
});

describe('inputs', () => {
  it('Field wires label, hint and error to the control', () => {
    render(
      <Field label="Name" hint="As shown in reports" error="Required">
        <TextInput />
      </Field>,
    );
    const input = screen.getByLabelText('Name');
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription(/As shown in reports/);
    expect(input).toHaveAccessibleDescription(/Required/);
  });

  it('Select reports typed values and Checkbox toggles', async () => {
    const onChange = vi.fn();
    render(
      <>
        <Select
          aria-label="Speed"
          value="1"
          onChange={onChange}
          options={[
            { value: '1', label: '1×' },
            { value: '2', label: '2×' },
          ]}
        />
        <Checkbox label="Skip idle" />
      </>,
    );
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Speed' }), '2');
    expect(onChange).toHaveBeenCalledWith('2');
    const box = screen.getByRole('checkbox', { name: 'Skip idle' });
    await userEvent.click(box);
    expect(box).toBeChecked();
  });
});

describe('Tabs', () => {
  function Harness() {
    const [tab, setTab] = useState<'a' | 'b' | 'c'>('a');
    return (
      <>
        <Tabs
          label="Views"
          idPrefix="t"
          value={tab}
          onChange={setTab}
          tabs={[
            { id: 'a', label: 'Alpha' },
            { id: 'b', label: 'Beta', count: 3 },
            { id: 'c', label: 'Gamma' },
          ]}
        />
        <TabPanel idPrefix="t" tabId={tab}>
          Panel {tab}
        </TabPanel>
      </>
    );
  }

  it('moves with arrow keys (roving tabindex) and links tab and panel', async () => {
    render(<Harness />);
    const alpha = screen.getByRole('tab', { name: 'Alpha' });
    expect(alpha).toHaveAttribute('aria-selected', 'true');
    expect(alpha).toHaveAttribute('tabindex', '0');
    alpha.focus();
    await userEvent.keyboard('{ArrowRight}');
    const beta = screen.getByRole('tab', { name: /Beta/ });
    expect(beta).toHaveAttribute('aria-selected', 'true');
    expect(beta).toHaveFocus();
    expect(screen.getByRole('tabpanel')).toHaveTextContent('Panel b');
    expect(screen.getByRole('tabpanel')).toHaveAccessibleName(/Beta/);
    await userEvent.keyboard('{End}');
    expect(screen.getByRole('tab', { name: 'Gamma' })).toHaveAttribute('aria-selected', 'true');
    await userEvent.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: 'Alpha' })).toHaveAttribute('aria-selected', 'true');
  });
});

describe('Dialog', () => {
  it('opens modal with a labelled dialog, focuses the first field and closes', async () => {
    function Harness() {
      const [open, setOpen] = useState(false);
      return (
        <>
          <Button onClick={() => setOpen(true)}>Open</Button>
          <Dialog
            open={open}
            onClose={() => setOpen(false)}
            title="Rename"
            description="Pick a name"
          >
            <TextInput aria-label="New name" />
          </Dialog>
        </>
      );
    }
    render(<Harness />);
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    const dialog = screen.getByRole('dialog', { name: 'Rename' });
    expect(dialog).toHaveAccessibleDescription('Pick a name');
    expect(screen.getByLabelText('New name')).toHaveFocus();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open' })).toHaveFocus();
  });
});

describe('Toast', () => {
  it('announces status toasts politely and errors assertively, and can be dismissed', async () => {
    function Harness() {
      const toast = useToast();
      return (
        <>
          <Button onClick={() => toast.show({ title: 'Saved', tone: 'success' })}>ok</Button>
          <Button onClick={() => toast.show({ title: 'Failed', tone: 'danger' })}>bad</Button>
        </>
      );
    }
    render(
      <ToastProvider>
        <Harness />
      </ToastProvider>,
    );
    await userEvent.click(screen.getByRole('button', { name: 'ok' }));
    await userEvent.click(screen.getByRole('button', { name: 'bad' }));
    expect(screen.getByRole('status')).toHaveTextContent('Saved');
    expect(screen.getByRole('alert')).toHaveTextContent('Failed');
    await userEvent.click(
      within(screen.getByRole('alert')).getByRole('button', { name: 'Dismiss notification' }),
    );
    expect(screen.getByRole('alert')).not.toHaveTextContent('Failed');
  });
});

describe('badges', () => {
  it('always pair colour with text', () => {
    render(
      <>
        <SeverityBadge severity="critical" />
        <ResponseSourceBadge source="dressed_twin" />
        <FidelityBadge fidelity="degraded" count={3} />
        <FidelityBadge fidelity="synthetic" />
        <StageBadge stage="execution" />
        <ConfidenceBadge value={0.734} />
        <Badge tone="warning">custom</Badge>
      </>,
    );
    expect(screen.getByText('Critical')).toHaveAttribute('data-severity', 'critical');
    expect(screen.getByText('Dressed twin')).toBeInTheDocument();
    expect(screen.getByText(/Degraded ×3/)).toBeInTheDocument();
    expect(screen.getByText('Synthetic')).toBeInTheDocument();
    expect(screen.getByTitle(/Exploit stage 4 of 5/)).toHaveTextContent('Execution');
    expect(screen.getByText('73 %')).toBeInTheDocument();
  });
});

describe('Card, StatTile, states, Skeleton', () => {
  it('Card is a labelled region', () => {
    render(<Card title="Top exploits">body</Card>);
    expect(screen.getByRole('region', { name: 'Top exploits' })).toHaveTextContent('body');
  });

  it('StatTile says there is no value, instead of loading for ever', () => {
    const { container } = render(
      <StatTile label="Median hours" value={undefined} previous={3} hint="No miss closed" />,
    );
    expect(container).toHaveTextContent('Median hours—No miss closed');
    expect(container.querySelector('[class*="skeleton"]')).toBeNull();
  });

  it('StatTile shows value, change and link, and keeps its size while loading', () => {
    const { rerender, container } = render(
      <MemoryRouter>
        <StatTile label="Sessions" value={null} loading />
      </MemoryRouter>,
    );
    expect(container.querySelectorAll('[aria-hidden="true"]').length).toBeGreaterThan(0);
    rerender(
      <MemoryRouter>
        <StatTile label="Sessions" value={1500} previous={1000} to="/sessions" />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: /Sessions/ });
    expect(link).toHaveAttribute('href', '/sessions');
    expect(link).toHaveTextContent('1,500');
    expect(link).toHaveTextContent('+50');
  });

  it('EmptyState and ErrorState explain and offer a retry', async () => {
    const retry = vi.fn();
    render(
      <>
        <EmptyState title="No session matches" description="Widen the range." />
        <ErrorState
          error={
            new ApiError({
              status: 404,
              code: 'not_found',
              title: 'Not found',
              detail: 'Session S-1 not found',
            })
          }
          onRetry={retry}
        />
      </>,
    );
    expect(screen.getByText('No session matches')).toBeInTheDocument();
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Not found');
    expect(alert).toHaveTextContent('Session S-1 not found');
    await userEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
    expect(retry).toHaveBeenCalled();
  });

  it('Skeleton is hidden from assistive technology and sized', () => {
    const { container } = render(<Skeleton width={72} height={26} />);
    const el = container.firstElementChild as HTMLElement;
    expect(el).toHaveAttribute('aria-hidden', 'true');
    expect(el.style.width).toBe('72px');
  });
});

describe('Pagination', () => {
  it('computes compact page lists', () => {
    expect(pageItems(1, 1)).toEqual([1]);
    expect(pageItems(5, 10)).toEqual([1, null, 4, 5, 6, null, 10]);
    expect(pageItems(2, 5)).toEqual([1, 2, 3, 4, 5]);
    expect(pageItems(1, 0)).toEqual([]);
  });

  it('marks the current page and navigates', async () => {
    const onPage = vi.fn();
    render(<Pagination page={3} pageCount={9} onPageChange={onPage} />);
    expect(screen.getByRole('button', { name: 'Page 3' })).toHaveAttribute('aria-current', 'page');
    await userEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(onPage).toHaveBeenCalledWith(4);
  });
});

describe('MenuButton', () => {
  it('opens with the keyboard, moves with arrows, selects and restores focus', async () => {
    const first = vi.fn();
    const second = vi.fn();
    render(
      <MenuButton
        label="Export"
        items={[
          { id: 'a', label: 'CSV', onSelect: first },
          { type: 'separator', id: 's' },
          { id: 'b', label: 'JSON', onSelect: second },
        ]}
      />,
    );
    const trigger = screen.getByRole('button', { name: 'Export' });
    trigger.focus();
    await userEvent.keyboard('{ArrowDown}');
    expect(screen.getByRole('menu')).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'CSV' })).toHaveFocus();
    await userEvent.keyboard('{ArrowDown}{Enter}');
    expect(second).toHaveBeenCalled();
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });

  it('closes on Escape', async () => {
    render(
      <MenuButton label="More" items={[{ id: 'a', label: 'One', onSelect: () => undefined }]} />,
    );
    await userEvent.click(screen.getByRole('button', { name: 'More' }));
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });
});

describe('CopyButton', () => {
  it('copies lazily computed text and confirms', async () => {
    const user = userEvent.setup();
    const value = vi.fn(() => 'deadbeef');
    render(<CopyButton value={value} label="Copy hash" iconOnly={false} />);
    await user.click(screen.getByRole('button', { name: /Copy hash/ }));
    expect(value).toHaveBeenCalled();
    expect(await navigator.clipboard.readText()).toBe('deadbeef');
    expect(screen.getByRole('button', { name: /Copied/ })).toBeInTheDocument();
  });
});
