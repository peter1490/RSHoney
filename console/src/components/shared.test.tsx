import { render, renderHook, act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState, type ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { ApiError, fieldErrorsOf, fieldProblemsOf } from '@/api/errors';
import { HOSTILE } from '@/api/mock/hostile';
import type { FieldProblem } from '@/api/schemas';
import {
  Banner,
  ChangeError,
  ConfirmDialog,
  describeError,
  failureTitle,
  FieldErrors,
  KeyValues,
  ListEditor,
  LoadMore,
  ReasonDialog,
  Stepper,
  ToastProvider,
  When,
  useOperation,
} from '@/components';

const problem = (field: string, message: string): FieldProblem => ({
  field,
  message,
  location: 'body',
});

const refused = (fields: { field: string; message: string }[] = [], status = 422) =>
  new ApiError({
    status,
    code: status === 412 ? 'precondition_failed' : 'validation_failed',
    title: 'Refused',
    detail: 'The change was refused.',
    fieldErrors: fields.map((f) => problem(f.field, f.message)),
  });

describe('field errors', () => {
  it('reads the first message of each field, and nothing from other errors', () => {
    const err = refused([
      { field: 'name', message: 'too long' },
      { field: 'name', message: 'second' },
      { field: 'reason', message: 'required' },
    ]);
    expect(fieldErrorsOf(err)).toEqual({ name: 'too long', reason: 'required' });
    expect(fieldProblemsOf(err)).toHaveLength(3);
    expect(fieldErrorsOf(new Error('x'))).toEqual({});
    expect(fieldProblemsOf(null)).toEqual([]);
  });

  it('shows the refusal and its fields as an alert, as text', () => {
    const { rerender } = render(
      <ChangeError error={refused([{ field: HOSTILE.markup, message: HOSTILE.scriptUrl }])} />,
    );
    const alert = screen.getByRole('alert', { name: 'Refused' });
    expect(alert).toHaveTextContent('The change was refused.');
    expect(alert).toHaveTextContent(HOSTILE.markup);
    expect(alert.querySelector('script, img')).toBeNull();
    rerender(<ChangeError error={refused([], 412)} label="Save refused" />);
    expect(screen.getByRole('alert', { name: 'Save refused' })).toHaveTextContent(/Reload it/);
    rerender(<ChangeError error={null} />);
    expect(screen.queryByRole('alert')).toBeNull();
    rerender(<FieldErrors errors={[{ field: 'domains.0', message: 'not fictional' }]} />);
    expect(screen.getByRole('alert', { name: 'Problems' })).toHaveTextContent(
      'domains.0: not fictional',
    );
    rerender(<FieldErrors errors={[]} />);
    expect(screen.queryByRole('alert')).toBeNull();
  });
});

describe('an answer that was lost', () => {
  const lost = (operationId: string, status = 0) =>
    new ApiError({
      status,
      code: status === 0 ? 'network' : status === 422 ? 'validation_failed' : 'internal',
      title: 'The API could not be reached',
      detail: 'Check the connection.',
      operationId,
    });

  it.each([
    ['createCase', 0],
    ['deleteDecoy', 500],
    ['revokeApiKey', 0],
  ])('of a change (%s, %i) is an unknown outcome, never a refusal', (operationId, status) => {
    const error = lost(operationId, status);
    render(<ChangeError error={error} label="Creation refused" />);
    const alert = screen.getByRole('alert', { name: 'Outcome unknown' });
    expect(alert).toHaveTextContent(
      'Outcome unknown. Check the connection. It may have been done: check before you try again.',
    );
    expect(failureTitle(error, 'Creation failed')).toBe('Outcome unknown');
    expect(describeError(error)).toContain('It may have been done');
  });

  it.each([
    ['of a read', 'getCase', 0],
    ['of a POST that only reads', 'checkPersona', 0],
    ['that was a refusal', 'createCase', 422],
  ])('%s is not', (_, operationId, status) => {
    const error = lost(operationId, status);
    render(<ChangeError error={error} label="Creation refused" />);
    expect(screen.getByRole('alert', { name: 'Creation refused' })).not.toHaveTextContent(
      'may have been done',
    );
    expect(failureTitle(error, 'Creation failed')).toBe('Creation failed');
    expect(describeError(error)).not.toContain('may have been done');
  });
});

describe('Banner', () => {
  it('is a note when informative and an alert otherwise', () => {
    const { rerender } = render(<Banner label="Pushed indicators">Three indicators</Banner>);
    expect(screen.getByRole('note', { name: 'Pushed indicators' })).toHaveTextContent(
      'Three indicators',
    );
    rerender(<Banner tone="danger">Nothing was sent</Banner>);
    expect(screen.getByRole('alert')).toHaveTextContent('Nothing was sent');
  });
});

describe('ConfirmDialog', () => {
  it('asks for a reason of the required length and passes it on', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    render(
      <ConfirmDialog
        title="Delete the rule?"
        confirmLabel="Delete rule"
        reason={{ label: 'Reason', minLength: 3 }}
        onConfirm={onConfirm}
        onClose={() => {}}
      >
        <p>It stops matching.</p>
      </ConfirmDialog>,
    );
    const dialog = screen.getByRole('dialog', { name: 'Delete the rule?' });
    const confirm = within(dialog).getByRole('button', { name: 'Delete rule' });
    expect(confirm).toBeDisabled();
    expect(within(dialog).getByText('3 to 1000 characters')).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText('Reason'), '  ok');
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText('Reason'), 'ay');
    await user.click(confirm);
    expect(onConfirm).toHaveBeenCalledWith('okay');
  });

  it('stays busy while the change runs and shows a failure without closing', async () => {
    const user = userEvent.setup();
    let finish: () => void = () => {};
    const onClose = vi.fn();
    function Harness() {
      const [error, setError] = useState<unknown>(null);
      return (
        <ConfirmDialog
          title="Release?"
          confirmLabel="Release"
          tone="primary"
          error={error}
          onConfirm={() =>
            new Promise<void>((resolve, reject) => {
              finish = () => {
                setError(refused([{ field: 'reason', message: 'required' }]));
                reject(new Error('refused'));
              };
              void resolve;
            })
          }
          onClose={onClose}
        />
      );
    }
    render(<Harness />);
    const button = screen.getByRole('button', { name: 'Release' });
    await user.click(button);
    expect(button).toHaveAttribute('aria-busy', 'true');
    await act(async () => finish());
    expect(screen.getByRole('alert', { name: 'Refused' })).toHaveTextContent('reason: required');
    expect(screen.getByRole('dialog', { name: 'Release?' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalled();
  });

  it('shows a sentence given as the error', () => {
    render(
      <ConfirmDialog
        title="Close?"
        confirmLabel="Close alert"
        error="This object no longer exists."
        onConfirm={() => {}}
        onClose={() => {}}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('This object no longer exists.');
  });
});

describe('ReasonDialog', () => {
  it('bounds the reason and shows the API field error under it', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    render(
      <ReasonDialog
        title="Share?"
        description="Outward-facing."
        confirm="Share"
        minReason={10}
        fieldErrors={[problem('reason', 'Say who asked.')]}
        error="Not allowed now."
        onConfirm={onConfirm}
        onClose={() => {}}
      />,
    );
    const field = screen.getByLabelText(/^Reason/);
    expect(screen.getByText('10–1000 characters')).toBeInTheDocument();
    expect(screen.getByText('Say who asked.')).toBeInTheDocument();
    expect(screen.getByText('Not allowed now.')).toHaveAttribute('role', 'alert');
    await user.type(field, 'too short');
    expect(screen.getByRole('button', { name: 'Share' })).toBeDisabled();
    await user.type(field, '!');
    await user.click(screen.getByRole('button', { name: 'Share' }));
    expect(onConfirm).toHaveBeenCalledWith('too short!');
  });
});

describe('useOperation', () => {
  const wrapper = ({ children }: { children: ReactNode }) => (
    <ToastProvider>{children}</ToastProvider>
  );

  it('reports success, field errors and a stale object', async () => {
    const onStale = vi.fn();
    const { result } = renderHook(() => useOperation(onStale), { wrapper });
    let ok = false;
    await act(async () => {
      ok = await result.current.run(() => Promise.resolve(), { title: 'Done' });
    });
    expect(ok).toBe(true);
    await act(async () => {
      ok = await result.current.run(
        () => Promise.reject(refused([{ field: 'reason', message: 'required' }])),
        { title: 'Done' },
      );
    });
    expect(ok).toBe(false);
    expect(result.current.fieldErrors).toEqual([problem('reason', 'required')]);
    expect(result.current.error).toMatch(/\./);
    await act(async () => {
      await result.current.run(() => Promise.reject(refused([], 412)), { title: 'Done' });
    });
    expect(onStale).toHaveBeenCalledTimes(1);
    act(() => result.current.reset());
    expect(result.current.error).toBeNull();
  });
});

describe('small shared components', () => {
  it('LoadMore hides itself after the last page unless it shows the count', async () => {
    const user = userEvent.setup();
    const onLoad = vi.fn();
    const { rerender } = render(
      <LoadMore hasNext loading={false} onLoad={onLoad} label="Load more alerts" />,
    );
    await user.click(screen.getByRole('button', { name: 'Load more alerts' }));
    expect(onLoad).toHaveBeenCalled();
    rerender(<LoadMore hasNext={false} loading={false} onLoad={onLoad} />);
    expect(screen.queryByRole('button')).toBeNull();
    rerender(
      <LoadMore
        hasNext={false}
        loading={false}
        onLoad={onLoad}
        count={{ loaded: 1200, total: 4000 }}
      />,
    );
    expect(screen.getByText('1,200 loaded of 4,000')).toBeInTheDocument();
  });

  it('KeyValues labels the list and shows a dash for a missing value', () => {
    render(
      <KeyValues
        label="To publish"
        items={[
          ['Decoys', 3],
          ['Owner', null],
        ]}
      />,
    );
    const list = screen.getByLabelText('To publish');
    expect(within(list).getByText('Decoys').nextElementSibling).toHaveTextContent('3');
    expect(within(list).getByText('Owner').nextElementSibling).toHaveTextContent('—');
  });

  it('When shows a UTC time with its distance, or a dash', () => {
    const { container, rerender } = render(
      <When at="2026-12-14T10:00:00Z" now={Date.UTC(2026, 11, 14, 12)} />,
    );
    expect(container.querySelector('time')).toHaveAttribute('datetime', '2026-12-14T10:00:00Z');
    rerender(<When at={null} now={0} />);
    expect(container).toHaveTextContent('—');
  });

  it('Stepper marks the current step and the steps done', () => {
    render(<Stepper label="Steps" steps={['Persona', 'Surfaces', 'Review']} current={1} />);
    const items = within(screen.getByRole('list', { name: 'Steps' })).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('Persona (done)');
    expect(items[1]).toHaveAttribute('aria-current', 'step');
    expect(items[2]).not.toHaveAttribute('aria-current');
  });

  it('ListEditor names every control by entry and reports changes', async () => {
    const user = userEvent.setup();
    function Harness() {
      const [items, setItems] = useState(['a.example']);
      return (
        <ListEditor
          label="Domain"
          items={items}
          onChange={setItems}
          error="One domain is not fictional"
          itemError={(i) => (i === 0 ? 'not fictional' : undefined)}
        />
      );
    }
    render(<Harness />);
    const group = screen.getByRole('group', { name: 'Domains' });
    expect(within(group).getByText('One domain is not fictional')).toBeInTheDocument();
    await user.click(within(group).getByRole('button', { name: 'Add domain' }));
    await user.type(within(group).getByLabelText('Domain 2'), 'b.example');
    expect(within(group).getByLabelText('Domain 2')).toHaveValue('b.example');
    await user.click(within(group).getByRole('button', { name: 'Remove domain 1' }));
    expect(within(group).getByLabelText('Domain 1')).toHaveValue('b.example');
    expect(within(group).queryByLabelText('Domain 2')).toBeNull();
  });
});
