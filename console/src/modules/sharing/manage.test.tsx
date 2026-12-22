/** Changing what is shared: a feed, its entries and keys, and the allow-list. */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { FeedView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

afterEach(() => {
  vi.restoreAllMocks();
});

const intel = () => testRuntime({ roles: ['intel'] });

async function feedNamed(runtime: TestRuntime, name: string): Promise<FeedView> {
  const res = await runtime.transport.call('listFeeds', { query: { limit: 200 } });
  const found = res.body.items.find((f) => f.name === name);
  if (!found) throw new Error(`no feed ${name}`);
  return found;
}

/** Everything the query client holds, as text. */
const cacheText = (qc: { getQueryCache: () => { getAll: () => { state: { data: unknown } }[] } }) =>
  JSON.stringify(
    qc
      .getQueryCache()
      .getAll()
      .map((q) => q.state.data),
  );

/** The first cell of the first row under the header: opens it. */
function firstCell(grid: HTMLElement, column = 0): HTMLElement {
  const cell = within(grid).getAllByRole('row')[1]?.querySelectorAll('td')[column];
  if (!cell) throw new Error('no row');
  return cell as HTMLElement;
}

describe('a feed', () => {
  it('changes and is deleted', async () => {
    const user = userEvent.setup();
    const runtime = intel();
    const f = await feedNamed(runtime, 'Proxy block list');
    const { router } = renderApp({ path: paths.feed(f.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit Proxy block list' });
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled();
    const name = within(dialog).getByRole('textbox', { name: 'Name' });
    await user.clear(name);
    await user.type(name, 'Proxy blocks');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Proxy blocks' }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: 'Delete Proxy blocks' });
    expect(confirm).toHaveTextContent('Its keys stay valid and read an empty list');
    await user.click(within(confirm).getByRole('button', { name: 'Delete the feed' }));
    await waitFor(() => expect(router.state.location.pathname).toBe(paths.sharing));
    await expect(runtime.transport.call('getFeed', { path: { id: f.id } })).rejects.toMatchObject({
      code: 'not_found',
    });
  });

  it('changes only the name and description of an external one', async () => {
    const user = userEvent.setup();
    const runtime = intel();
    const f = await feedNamed(runtime, 'CTI partner exchange');
    renderApp({ path: paths.feed(f.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /^Edit / });
    expect(dialog).toHaveTextContent('takes a new feed and its second person');
    expect(within(dialog).queryByRole('combobox', { name: 'Format' })).toBeNull();
  });

  it('that the pipeline writes is read-only, entries included', async () => {
    const user = userEvent.setup();
    const runtime = intel();
    const f = await feedNamed(runtime, 'Firewall block list');
    type Untyped = (...args: unknown[]) => Promise<{ body: object }>;
    const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
    const altered: Untyped = async (...args) => {
      const r = await call(...args);
      return args[0] === 'getFeed' ? { ...r, body: { ...r.body, origin: 'pipeline' } } : r;
    };
    vi.spyOn(runtime.transport, 'call').mockImplementation(
      altered as unknown as typeof runtime.transport.call,
    );
    renderApp({ path: paths.feed(f.id), runtime });
    const edit = await screen.findByRole('button', { name: 'Edit' });
    expect(edit).toBeDisabled();
    expect(edit.getAttribute('title')).toMatch(/pipeline writes this feed/);
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Add entries' })).toBeDisabled();
    const grid = await screen.findByRole('grid', { name: 'Feed entries' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    await user.click(firstCell(grid, 1));
    const dialog = await screen.findByRole('dialog', { name: 'Feed entry' });
    expect(dialog).toHaveTextContent('read-only here');
    expect(within(dialog).queryByRole('button', { name: /Withdraw/ })).toBeNull();
  });

  it('has an entry corrected, then withdrawn for a reason', async () => {
    const user = userEvent.setup();
    const runtime = intel();
    const f = await feedNamed(runtime, 'Firewall block list');
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: paths.feed(f.id), runtime });
    const grid = await screen.findByRole('grid', { name: 'Feed entries' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    await user.click(firstCell(grid, 1));
    let dialog = await screen.findByRole('dialog', { name: 'Feed entry' });
    const confidence = await within(dialog).findByRole('textbox', { name: /Confidence/ });
    await user.clear(confidence);
    await user.type(confidence, '99');
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Entry saved')).toBeInTheDocument();
    expect(call.mock.calls.find(([id]) => id === 'updateFeedEntry')?.[1]).toMatchObject({
      body: { confidence: 99 },
    });

    await user.click(firstCell(grid, 1));
    dialog = await screen.findByRole('dialog', { name: 'Feed entry' });
    const withdraw = await within(dialog).findByRole('button', { name: 'Withdraw from the feed' });
    expect(withdraw).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Wrong block');
    await user.click(withdraw);
    expect(await screen.findByText('Entry withdrawn')).toBeInTheDocument();
  });

  it('gives a consumer a key shown once, and revokes it', async () => {
    const user = userEvent.setup();
    const runtime = intel();
    const f = await feedNamed(runtime, 'Firewall block list');
    const { queryClient } = renderApp({ path: paths.feed(f.id), runtime });
    const keys = await screen.findByRole('list', { name: 'Feed keys' });
    expect(keys).toHaveTextContent('edge-firewall');

    await user.click(screen.getByRole('button', { name: 'New key' }));
    const form = await screen.findByRole('dialog', { name: 'New key for Firewall block list' });
    await user.type(within(form).getByRole('textbox', { name: 'Consumer' }), 'proxy-paris');
    await user.click(within(form).getByRole('button', { name: 'Create the key' }));
    const shown = await screen.findByRole('dialog', { name: 'Copy the key now' });
    const token = within(shown).getByText(/^rshf_/).textContent ?? '';
    expect(token.length).toBeGreaterThan(20);
    expect(cacheText(queryClient)).not.toContain(token);
    await user.click(within(shown).getByRole('button', { name: 'I have stored it' }));
    expect(screen.queryByText(token)).toBeNull();

    await user.click(await screen.findByRole('button', { name: 'Revoke proxy-paris' }));
    const confirm = await screen.findByRole('dialog', { name: 'Revoke proxy-paris' });
    await user.click(within(confirm).getByRole('button', { name: 'Revoke the key' }));
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Revoke proxy-paris' })).toBeNull(),
    );
    expect(screen.getByRole('list', { name: 'Feed keys' })).toHaveTextContent('Revoked');
  });
});

describe('the allow-list', () => {
  it('changes an entry and removes it', async () => {
    const user = userEvent.setup();
    const runtime = intel();
    const before = await runtime.transport.call('listAllowEntries', { query: { limit: 200 } });
    renderApp({ path: `${paths.sharing}?tab=allow`, runtime });
    const grid = await screen.findByRole('grid', { name: 'Allow-list' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    await user.click(firstCell(grid));
    let dialog = await screen.findByRole('dialog', { name: 'Allow-list entry' });
    const note = within(dialog).getByRole('textbox', { name: /Note/ });
    await user.clear(note);
    await user.type(note, 'Reviewed this week');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(grid).toHaveTextContent('Reviewed this week'));

    await user.click(within(grid).getByText('Reviewed this week'));
    dialog = await screen.findByRole('dialog', { name: 'Allow-list entry' });
    await user.click(within(dialog).getByRole('button', { name: 'Remove' }));
    const confirm = await screen.findByRole('dialog', { name: /^Remove / });
    await user.click(within(confirm).getByRole('button', { name: 'Remove from the allow-list' }));
    await waitFor(async () => {
      const after = await runtime.transport.call('listAllowEntries', { query: { limit: 200 } });
      expect(after.body.items).toHaveLength(before.body.items.length - 1);
    });
  });
});
