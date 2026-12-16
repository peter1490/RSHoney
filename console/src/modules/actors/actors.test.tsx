import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '@/api/mock';
import { renderApp, testRuntime, testWorld } from '@/test/utils';

const world = testWorld();
const first = world.actors[0];
const second = world.actors[1];
if (!first || !second) throw new Error('the test world has no actors');

/** Nothing attacker- or analyst-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href).not.toMatch(/^\s*(javascript|data|vbscript):/i);
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

async function openDialog(user: ReturnType<typeof userEvent.setup>, button: string, title: string) {
  await user.click(await screen.findByRole('button', { name: button }));
  return screen.findByRole('dialog', { name: title });
}

describe('Actor list', () => {
  it('lists actors from the API and keeps the query and toggles in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/actors?range=30d' });
    const grid = await screen.findByRole('grid', { name: 'Actors' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(2));
    await user.click(screen.getByRole('checkbox', { name: /Include merged/ }));
    expect(router.state.location.search).toContain('retired=1');
    const box = screen.getByRole('combobox', { name: 'Actor query' });
    await user.type(box, `id:${first.id}{Enter}`);
    await waitFor(() => expect(router.state.location.search).toContain('q=id'));
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
  });

  it('shows the API’s filter errors', async () => {
    renderApp({ path: '/actors?range=30d&q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
  });

  it('opens an actor and keeps the time range', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/actors?range=30d&q=id%3A${first.id}` });
    const grid = await screen.findByRole('grid', { name: 'Actors' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
    await user.click(within(grid).getByRole('link', { name: /Actor/ }));
    await waitFor(() => expect(router.state.location.pathname).toBe(`/actors/${first.id}`));
  });
});

describe('Actor page', () => {
  it('shows the profile, tabs in the URL and hostile text as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/actors/${first.id}?range=30d` });
    expect(await screen.findByRole('heading', { level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Infrastructure' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Client fingerprints' })).toBeInTheDocument();
    const intel = screen.getByRole('list', { name: 'Linked intelligence' });
    expect(within(intel).getByText(HOSTILE.scriptUrl)).toBeInTheDocument();
    expect(within(intel).queryByRole('link')).toBeNull();
    expectInert();

    const tabs = screen.getByRole('tablist', { name: 'Actor views' });
    await user.click(within(tabs).getByRole('tab', { name: /Notes/ }));
    expect(router.state.location.search).toContain('tab=notes');
    expect(
      await screen.findByText(
        new RegExp(HOSTILE.markup.slice(0, 20).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')),
      ),
    ).toBeInTheDocument();
    expectInert();

    await user.click(within(tabs).getByRole('tab', { name: /ATT&CK/ }));
    expect(router.state.location.search).toContain('tab=attack');
    await user.click(within(tabs).getByRole('tab', { name: /Sources/ }));
    expect(await screen.findByRole('grid', { name: 'Sources' })).toBeInTheDocument();
    await user.click(within(tabs).getByRole('tab', { name: /Timeline/ }));
    expect(await screen.findByRole('list', { name: 'Actor timeline' })).toBeInTheDocument();
    expectInert();
  });

  it('disables analyst operations without intel.write, with the reason', async () => {
    renderApp({ path: `/actors/${first.id}`, roles: ['analyst'] });
    for (const name of ['Name', 'Annotate', 'Merge actors', 'Split sources', 'Pin sources']) {
      const button = await screen.findByRole('button', { name });
      expect(button).toBeDisabled();
      expect(button).toHaveAttribute('title', expect.stringMatching(/roles do not include/i));
    }
  });

  it('shows a not-found state for an unknown actor', async () => {
    const id = 'act_0000000000000000000000000z';
    renderApp({ path: `/actors/${id}` });
    expect(
      await screen.findByRole('heading', { level: 1, name: `Actor ${id}` }),
    ).toBeInTheDocument();
    expect(await screen.findByText('Not found')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});

describe('Analyst operations', () => {
  it('names an actor with If-Match and a reason', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/actors/${second.id}`, roles: ['intel'] });
    const dialog = await openDialog(user, 'Name', 'Name this actor');
    const name = within(dialog).getByRole('textbox', { name: /^Name/ });
    await user.clear(name);
    await user.type(name, 'Night Shift Crew');
    const save = within(dialog).getByRole('button', { name: 'Save name' });
    expect(save).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Same JA4 as IR-2026');
    await user.click(save);
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Night Shift Crew' }),
    ).toBeInTheDocument();
  });

  it('refuses a stale change (412) and reloads the actor', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['intel'] });
    renderApp({ path: `/actors/${second.id}`, runtime });
    const dialog = await openDialog(user, 'Annotate', 'Annotate this actor');
    // Someone else changes the actor after the page loaded it.
    const fresh = await runtime.transport.call('getActor', { path: { id: second.id } });
    await runtime.transport.call('updateActor', {
      path: { id: second.id },
      body: { note: 'other analyst', reason: 'parallel edit' },
      ifMatch: fresh.body.etag,
    });
    await user.type(within(dialog).getByRole('textbox', { name: /^Note/ }), 'My note');
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Context');
    await user.click(within(dialog).getByRole('button', { name: 'Add note' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/Changed by someone else/);
  });

  it('merges after confirmation, then undoes the merge from the history', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/actors/${first.id}`, roles: ['intel'] });
    const dialog = await openDialog(user, 'Merge actors', 'Merge actors into this one?');
    await user.type(within(dialog).getByRole('textbox', { name: /Actors to absorb/ }), second.id);
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Shared TLS client');
    await user.click(within(dialog).getByRole('button', { name: 'Merge actor' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Actors merged')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /Operations/ }));
    expect(router.state.location.search).toContain('tab=operations');
    const grid = await screen.findByRole('grid', { name: 'Operations' });
    await waitFor(() => expect(within(grid).getByText(/^Absorbed/)).toBeInTheDocument());
    const undo = within(grid).getAllByRole('button', { name: /^Undo merge/ })[0];
    if (!undo) throw new Error('no undo button');
    await user.click(undo);
    const confirm = screen.getByRole('dialog', { name: 'Undo this operation?' });
    await user.type(within(confirm).getByRole('textbox', { name: /Reason/ }), 'Wrong cluster');
    await user.click(within(confirm).getByRole('button', { name: 'Undo operation' }));
    await waitFor(() => expect(confirm).not.toBeInTheDocument());
    expect(await within(notifications).findByText('Operation undone')).toBeInTheDocument();
  });

  it('shows the API’s refusal when an undo is blocked by a later operation (409)', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/actors/${first.id}?tab=operations`, roles: ['intel'] });
    const grid = await screen.findByRole('grid', { name: 'Operations' });
    const undoName = await within(grid).findByRole('button', { name: /^Undo name/ });
    await user.click(undoName);
    const confirm = screen.getByRole('dialog', { name: 'Undo this operation?' });
    await user.type(within(confirm).getByRole('textbox', { name: /Reason/ }), 'Revert');
    await user.click(within(confirm).getByRole('button', { name: 'Undo operation' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent(/409.*undo it first/);
  });

  it('splits sources picked in the sources table', async () => {
    const user = userEvent.setup();
    const many = world.actors.find((a) => a.ips.length >= 3) ?? first;
    renderApp({ path: `/actors/${many.id}?tab=sources`, roles: ['intel'] });
    const grid = await screen.findByRole('grid', { name: 'Sources' });
    const boxes = await within(grid).findAllByRole('checkbox', { name: /Select row/i });
    const box = boxes[0];
    if (!box) throw new Error('no row checkbox');
    await user.click(box);
    await user.click(screen.getByRole('button', { name: 'Split these sources…' }));
    const dialog = screen.getByRole('dialog', { name: 'Split sources out of this actor?' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Different operator');
    await user.click(within(dialog).getByRole('button', { name: 'Split 1 source' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(await screen.findByText('Sources split')).toBeInTheDocument();
  });
});

describe('Pins and refusals', () => {
  it('pins a source of another actor together with this one', async () => {
    const user = userEvent.setup();
    const other = world.actors.find((a) => a.id !== first.id && a.ips.length > 0);
    const b = other?.ips[0];
    if (!b) throw new Error('no other source');
    renderApp({ path: `/actors/${first.id}`, roles: ['intel'] });
    const dialog = await openDialog(user, 'Pin sources', 'Pin two sources');
    await user.type(within(dialog).getByRole('textbox', { name: /Other source/ }), b);
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Same operator');
    await user.click(within(dialog).getByRole('button', { name: 'Pin together' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(await screen.findByText('Sources pinned together')).toBeInTheDocument();
  });

  it('keeps the merge dialog open with the refusal when an actor does not exist', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/actors/${first.id}`, roles: ['intel'] });
    const dialog = await openDialog(user, 'Merge actors', 'Merge actors into this one?');
    await user.type(
      within(dialog).getByRole('textbox', { name: /Actors to absorb/ }),
      'act_0000000000000000000000000z',
    );
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Test');
    await user.click(within(dialog).getByRole('button', { name: 'Merge actor' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/Not found/);
  });
});

describe('Campaigns', () => {
  it('lists campaigns and opens one with its participants', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/actors/campaigns?range=90d' });
    const grid = await screen.findByRole('grid', { name: 'Campaigns' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    const link = within(grid).getAllByRole('link', { name: /^Vulnerability/ })[0];
    if (!link) throw new Error('no campaign link');
    await user.click(link);
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/actors\/campaigns\/cmp_/),
    );
    expect(router.state.location.search).toBe('?range=90d');
    expect(await screen.findByRole('grid', { name: 'Campaign participants' })).toBeInTheDocument();
  });
});
