import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { paths } from '@/app/paths';
import { NO_ANSWER_LABEL } from '@/components/OverdueNotice';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import type { OperationId } from './contract';
import { ANSWER_TIMEOUT_MS } from './errors';
import { OverdueStore } from './overdue';

/** Calls still held back when a test ends: let go, so none reaches into the next test. */
const unanswered: (() => void)[] = [];

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(async () => {
  await act(async () => unanswered.splice(0).forEach((release) => release()));
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const passes = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
const tooLong = () => passes(ANSWER_TIMEOUT_MS + 1_000);

/** Holds back the answer to `operation` until the test lets it go (or fails it). */
function holdBack(runtime: TestRuntime, operation: OperationId) {
  const real = runtime.transport.call.bind(runtime.transport) as (
    ...a: unknown[]
  ) => Promise<unknown>;
  let release!: (failure?: Error) => void;
  const gate = new Promise<Error | undefined>((resolve) => {
    release = resolve;
  });
  unanswered.push(() => release());
  let sent = 0;
  vi.spyOn(runtime.transport, 'call').mockImplementation((async (...a: unknown[]) => {
    if (a[0] === operation) {
      sent++;
      const failure = await gate;
      if (failure) throw failure;
    }
    return real(...a);
  }) as typeof runtime.transport.call);
  return { answer: (failure?: Error) => act(async () => release(failure)), sent: () => sent };
}

const notice = () => screen.queryByRole('alert', { name: NO_ANSWER_LABEL });
const notifications = () => screen.getByRole('region', { name: 'Notifications' });

const session = testWorld().sessions.find((s) => !s.hostile && s.summary.protocol === 'http')!;

async function pinned(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: 'Watch' }));
}

describe('A change with no answer', () => {
  it('is said to be of unknown outcome after 35 s, and its late answer is told', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: `/sessions/${session.summary.id}`, runtime });
    const held = holdBack(runtime, 'runSessionAction');
    await pinned(user);
    await passes(ANSWER_TIMEOUT_MS - 2_000);
    expect(notice()).toBeNull();
    await passes(3_000);
    const banner = notice()!;
    expect(banner).toHaveTextContent('Outcome unknown.');
    expect(banner).toHaveTextContent(
      `No answer after ${ANSWER_TIMEOUT_MS / 1000} seconds to “Watch”.`,
    );
    expect(banner).toHaveTextContent('Look at your pins before trying again.');
    // In the page's main region, where it stays while the page is used.
    expect(banner.closest('main')).not.toBeNull();
    expect(held.sent()).toBe(1);

    await held.answer();
    await waitFor(() => expect(notice()).toBeNull());
    expect(await within(notifications()).findByText('“Watch” was answered')).toBeInTheDocument();
  });

  it('says a late failure that leaves the outcome open is still open', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: `/sessions/${session.summary.id}`, runtime });
    const held = holdBack(runtime, 'runSessionAction');
    await pinned(user);
    await tooLong();
    await held.answer(
      new ApiError({
        status: 0,
        code: 'network',
        title: 'Network error',
        operationId: 'runSessionAction',
      }),
    );
    const late = await within(notifications()).findByText('“Watch” was answered');
    expect(late.closest('div')!.parentElement).toHaveTextContent('Outcome unknown');
    expect(notice()).toBeNull();
  });

  it('says it for End session, which is never held back', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const runtime = testRuntime({ roles: ['analyst', 'deception'] });
    renderApp({ path: `/sessions/${session.summary.id}`, runtime });
    holdBack(runtime, 'runSessionAction');
    await user.click(await screen.findByRole('button', { name: 'End session' }));
    const dialog = screen.getByRole('dialog', { name: 'End this session?' });
    await user.type(within(dialog).getByRole('textbox', { name: /^Reason/ }), 'Data at risk');
    await user.click(within(dialog).getByRole('button', { name: 'End session' }));
    await tooLong();
    expect(notice()).toHaveTextContent('“End session”');
    expect(notice()).toHaveTextContent('Look at the kill switches before trying again.');
    expect(screen.getByRole('button', { name: 'End session' })).toBeEnabled();
  });

  it('is said inside the dialog that sent it, then on the page once it is closed', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const actor = testWorld().actors[1]!;
    const runtime = testRuntime({ roles: ['intel'] });
    renderApp({ path: `/actors/${actor.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Annotate' }));
    const dialog = await screen.findByRole('dialog', { name: 'Annotate this actor' });
    holdBack(runtime, 'updateActor');
    await user.type(within(dialog).getByRole('textbox', { name: /^Note/ }), 'Seen again');
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Context');
    await user.click(within(dialog).getByRole('button', { name: 'Add note' }));
    await tooLong();
    const inside = within(dialog).getByRole('alert', { name: NO_ANSWER_LABEL });
    expect(inside).toHaveTextContent('“Name or annotate an actor”');
    expect(inside).toHaveTextContent('Check before you try again.');
    // Said once: what is behind the dialog cannot be read.
    expect(screen.getAllByRole('alert', { name: NO_ANSWER_LABEL })).toHaveLength(1);
    await user.click(within(dialog).getAllByRole('button', { name: 'Close' })[0]!);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(notice()).toHaveTextContent('“Name or annotate an actor”');
    expect(notice()!.closest('main')).not.toBeNull();
  });

  it('warns that a secret shown once may be lost with the answer', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const runtime = testRuntime({ roles: ['admin'] });
    renderApp({ path: paths.apiKeys, runtime });
    await user.click(await screen.findByRole('button', { name: 'Create key' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create an API key' });
    holdBack(runtime, 'createApiKey');
    await user.type(within(dialog).getByRole('textbox', { name: /^Name/ }), 'ci-reader');
    await user.click(within(dialog).getByRole('button', { name: 'Create key' }));
    await tooLong();
    expect(within(dialog).getByRole('alert', { name: NO_ANSWER_LABEL })).toHaveTextContent(
      'A secret shown once may be lost with the answer',
    );
  });

  it('is said by the kill switch dialog itself while it is open, and by the page after', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const runtime = testRuntime({ roles: ['analyst'] });
    renderApp({ path: paths.killSwitches, runtime });
    await user.click(await screen.findByRole('button', { name: 'Engage a kill switch' }));
    const dialog = await screen.findByRole('dialog', { name: 'Engage a kill switch' });
    holdBack(runtime, 'engageKillSwitch');
    await user.selectOptions(within(dialog).getByRole('combobox', { name: /^Scope/ }), 'global');
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Containment');
    await user.click(within(dialog).getByRole('button', { name: 'Engage' }));
    await tooLong();
    expect(within(dialog).getByRole('alert', { name: 'No answer yet' })).toBeInTheDocument();
    expect(notice()).toBeNull();
    await user.click(within(dialog).getAllByRole('button', { name: 'Close' })[0]!);
    expect(notice()).toHaveTextContent('“Engage a kill switch”');
    expect(notice()).toHaveTextContent('Check the list of kill switches before engaging again.');
  });

  it('is not said of a read, even one asked with POST', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const runtime = testRuntime({ roles: ['intel'], grants: ['credentials.cleartext'] });
    const attempt = (
      await runtime.transport.call('listCredentialAttempts', { query: { limit: 1 } })
    ).body.items[0]!;
    renderApp({ path: `/credentials/attempts/${attempt.id}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Reveal clear text…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reveal the clear secret?' });
    holdBack(runtime, 'revealCredentialSecret');
    await user.click(within(dialog).getByRole('button', { name: 'Reveal' }));
    await tooLong();
    expect(notice()).toBeNull();
    expect(screen.queryByRole('alert', { name: NO_ANSWER_LABEL })).toBeNull();
  });
});

describe('Timing of changes', () => {
  it('publishes only what is overdue and unclaimed, with its action', () => {
    const store = new OverdueStore();
    const answered: unknown[] = [];
    store.onLateAnswer((a) => answered.push(a));
    const quick = store.begin('createCase', {});
    quick(true);
    const release = store.claim(['engageKillSwitch']);
    const claimed = store.begin('engageKillSwitch', {});
    const slow = store.begin('runSessionAction', { path: { id: 's', action: 'open_case' } });
    vi.advanceTimersByTime(ANSWER_TIMEOUT_MS);
    expect(store.snapshot().changes).toEqual([
      expect.objectContaining({ operation: 'runSessionAction', action: 'open_case' }),
    ]);
    // The claim goes: its change is said here again.
    release();
    expect(store.snapshot().changes.map((c) => c.operation)).toEqual([
      'engageKillSwitch',
      'runSessionAction',
    ]);
    slow(false, new Error('x'));
    claimed(true);
    expect(store.snapshot().changes).toEqual([]);
    // A change answered in time is not reported as late.
    expect(answered).toHaveLength(2);
  });

  it('leaves to a new claim only what is sent after it', () => {
    const store = new OverdueStore();
    store.begin('executeApproval', {});
    store.claim(['executeApproval']);
    vi.advanceTimersByTime(ANSWER_TIMEOUT_MS);
    expect(store.snapshot().changes).toHaveLength(1);
  });

  it('knows which dialog is on top', () => {
    const store = new OverdueStore();
    const closeFirst = store.dialogOpened(1);
    const closeSecond = store.dialogOpened(2);
    expect(store.snapshot().dialog).toBe(2);
    closeSecond();
    expect(store.snapshot().dialog).toBe(1);
    closeFirst();
    expect(store.snapshot().dialog).toBeNull();
  });
});
