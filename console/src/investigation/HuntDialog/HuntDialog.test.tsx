import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type * as S from '@/api/schemas';
import { MAX_HUNT_VALUES } from '@/lib/hunt';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';

afterEach(() => {
  vi.restoreAllMocks();
});

/** A session with a source address, which the hunt searches for. */
function sessionWithSource() {
  const s = testWorld().sessions.find((x) => !x.hostile && !!x.summary.source_ip);
  if (!s) throw new Error('no session with a source');
  return s;
}

/** The hunts asked of the API: the subject each names. */
function huntsAsked(call: ReturnType<typeof vi.spyOn>) {
  return (call.mock.calls as unknown[][])
    .filter((c) => c[0] === 'buildHuntQuery')
    .map((c) => (c[1] as { query: Record<string, string | undefined> }).query);
}

async function openSessionHunt(runtime: TestRuntime = testRuntime()) {
  const user = userEvent.setup();
  const s = sessionWithSource();
  renderApp({ path: `/sessions/${s.summary.id}?tab=pivots`, runtime });
  await user.click(await screen.findByRole('button', { name: 'Hunt in SIEM' }));
  const dialog = await screen.findByRole('dialog', { name: 'SIEM hunt' });
  return { user, s, dialog };
}

describe('The hunt the API writes for one subject', () => {
  it('names the session, shows what it looks for and the query in each syntax', async () => {
    const runtime = testRuntime();
    const call = vi.spyOn(runtime.transport, 'call');
    const { user, s, dialog } = await openSessionHunt(runtime);
    const kql = await within(dialog).findByRole('region', { name: 'KQL query' });
    expect(kql).toHaveTextContent(s.summary.source_ip ?? 'no source');
    expect(huntsAsked(call)).toEqual([{ session: s.summary.id }]);
    // Sources are counted; kinds with no value are not listed.
    const facts = within(dialog).getByText('Window (UTC)').closest('dl')!;
    expect(facts).toHaveTextContent(`Hunt for session ${s.summary.id}`);
    expect(within(facts).getByText('Sources')).toBeInTheDocument();
    expect(within(facts).queryByText('File hashes')).toBeNull();

    const syntax = within(dialog).getByRole('group', { name: 'Query syntax' });
    expect(within(syntax).getByRole('button', { name: 'KQL' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await user.click(within(syntax).getByRole('button', { name: 'Lucene' }));
    expect(within(dialog).getByRole('region', { name: 'Lucene query' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('region', { name: 'KQL query' })).toBeNull();
    await user.click(within(syntax).getByRole('button', { name: 'Value list' }));
    const values = within(dialog).getByRole('region', { name: 'Value list query' });
    expect(values).toHaveTextContent(s.summary.source_ip ?? 'no source');

    const write = vi.spyOn(navigator.clipboard, 'writeText');
    await user.click(within(dialog).getByRole('button', { name: 'Copy the Value list' }));
    expect(write).toHaveBeenCalledWith(values.textContent);
    await user.click(within(dialog).getAllByRole('button', { name: 'Close' }).at(-1)!);
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'SIEM hunt' })).toBeNull());
  });

  it('names the artifact of an artifact page', async () => {
    const runtime = testRuntime();
    const artifacts = await runtime.transport.call('listArtifacts', {});
    const sha256 = artifacts.body.items[0]?.sha256;
    if (!sha256) throw new Error('no artifact');
    const call = vi.spyOn(runtime.transport, 'call');
    const user = userEvent.setup();
    renderApp({ path: `/artifacts/${sha256}?tab=indicators`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Hunt in SIEM' }));
    const dialog = await screen.findByRole('dialog', { name: 'SIEM hunt' });
    const kql = await within(dialog).findByRole('region', { name: 'KQL query' });
    expect(kql).toHaveTextContent(sha256);
    expect(huntsAsked(call)).toEqual([{ artifact: sha256 }]);
  });

  it('says when nothing was found to hunt for, and what was left out', async () => {
    const runtime = testRuntime();
    answerWith(runtime, 'buildHuntQuery', (h) => ({
      ...h,
      indicators: { ...h.indicators, sources: [] },
      kql: '',
      lucene: '',
      values: '',
      count: 0,
      omitted: 2,
    }));
    const { dialog } = await openSessionHunt(runtime);
    expect(await within(dialog).findByText(/Nothing to hunt for/)).toBeInTheDocument();
    expect(within(dialog).queryByRole('group', { name: 'Query syntax' })).toBeNull();
    expect(within(dialog).getByText(/2 values were left out/)).toHaveTextContent(
      String(MAX_HUNT_VALUES),
    );
  });

  it('shows the query the API wrote as text, whatever is in it', async () => {
    const runtime = testRuntime();
    answerWith(runtime, 'buildHuntQuery', (h: S.HuntQuery) => ({
      ...h,
      title: HOSTILE.markup,
      kql: `user.name: "${HOSTILE.markup}"`,
      indicators: { ...h.indicators, accounts: [HOSTILE.markup] },
    }));
    const { dialog } = await openSessionHunt(runtime);
    const kql = await within(dialog).findByRole('region', { name: 'KQL query' });
    expect(kql.textContent).toBe(`user.name: "${HOSTILE.markup}"`);
    expect(dialog.querySelector('img, script, [onerror]')).toBeNull();
  });

  it('shows why a hunt could not be written, and tries again', async () => {
    const runtime = testRuntime();
    const real = runtime.transport.call.bind(runtime.transport) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    let failures = 1;
    runtime.transport.call = ((...a: unknown[]) => {
      if (a[0] === 'buildHuntQuery' && failures-- > 0)
        return Promise.reject(
          new ApiError({
            status: 503,
            code: 'unavailable',
            title: 'Service unavailable',
            operationId: 'buildHuntQuery',
          }),
        );
      return real(...a);
    }) as typeof runtime.transport.call;
    const { user, dialog } = await openSessionHunt(runtime);
    await user.click(await within(dialog).findByRole('button', { name: /retry|try again/i }));
    expect(await within(dialog).findByRole('region', { name: 'KQL query' })).toBeInTheDocument();
  });
});

describe('The hunt the console writes for the loaded directory matches', () => {
  it('hunts one match through the API, and every loaded one here', async () => {
    const runtime = testRuntime();
    const call = vi.spyOn(runtime.transport, 'call');
    const user = userEvent.setup();
    renderApp({ path: '/credentials/directory?range=30d', runtime });
    const grid = await screen.findByRole('grid', { name: 'Directory matches' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    const [hunt] = within(grid).getAllByRole('button', { name: /^Hunt in SIEM for / });
    const account = hunt!.getAttribute('aria-label')!.replace('Hunt in SIEM for ', '');
    await user.click(hunt!);
    const one = await screen.findByRole('dialog', { name: 'SIEM hunt' });
    await waitFor(() => expect(huntsAsked(call)).toHaveLength(1));
    expect(huntsAsked(call)[0]).toEqual({ directory_match: expect.any(String) });
    await user.click(within(one).getAllByRole('button', { name: 'Close' }).at(-1)!);

    await user.click(screen.getByRole('button', { name: 'Hunt the loaded matches' }));
    const all = await screen.findByRole('dialog', { name: 'SIEM hunt' });
    const kql = await within(all).findByRole('region', { name: 'KQL query' });
    expect(kql).toHaveTextContent('user.name');
    expect(kql).toHaveTextContent(account);
    // Written in the console: no further question to the API.
    expect(huntsAsked(call)).toHaveLength(1);
  });
});
