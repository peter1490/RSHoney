import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { QueryClient } from '@tanstack/react-query';
import { describe, expect, it } from 'vitest';
import { HOSTILE, discoverModuleMocks } from '@/api/mock';
import type * as S from '@/api/schemas';
import { TEST_NOW, renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';

function runtimeFor(roles: S.Role[] = ['deception']): TestRuntime {
  return testRuntime({ roles });
}

async function tokens(rt: TestRuntime): Promise<S.HoneytokenView[]> {
  const r = await rt.transport.call('listHoneytokens', { query: { limit: 500 } });
  return r.body.items;
}

/** A tripped token whose trip was in production, and one taken by a session. */
async function trippedToken(rt: TestRuntime, production: boolean): Promise<string> {
  const r = await rt.transport.call('listTokenTrips', {
    query: { q: `observed_on:${production ? 'production' : 'decoy'}`, limit: 500 },
  });
  const t = r.body.items.find((x) => !production || x.source_ip);
  if (!t) throw new Error('no trip');
  return t.token_id;
}

/** Nothing attacker-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

/** Neither the query cache nor the mutation cache holds the value. */
function expectNotCached(qc: QueryClient, value: string) {
  const queries = qc
    .getQueryCache()
    .getAll()
    .map((q) => q.state.data);
  const mutations = qc
    .getMutationCache()
    .getAll()
    .map((m) => m.state.data);
  expect(JSON.stringify(queries)).not.toContain(value);
  expect(JSON.stringify(mutations ?? [])).not.toContain(value);
}

describe('Honeytokens list', () => {
  it('filters by kind through the URL with the kinds the API publishes', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/honeytokens', runtime: runtimeFor(['viewer']) });
    const grid = await screen.findByRole('grid', { name: 'Honeytokens' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    const kind = screen.getByRole('combobox', { name: 'Kind' });
    await waitFor(() => expect(within(kind).getAllByRole('option').length).toBeGreaterThan(1));
    await user.selectOptions(kind, 'api_key');
    await waitFor(() => expect(router.state.location.search).toContain('kind=api_key'));
    await waitFor(() => {
      const rows = within(grid).getAllByRole('row').slice(1);
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(row).toHaveTextContent('api key');
    });
  });

  it('lists every trip of the time range, production sightings included', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({
      path: '/honeytokens?view=trips&range=90d',
      runtime: runtimeFor(['viewer']),
    });
    const grid = await screen.findByRole('grid', { name: 'Trips' });
    const all = testWorld().tokenTrips.filter((t) => t.at < TEST_NOW).length;
    await waitFor(() => expect(grid).toHaveAttribute('aria-rowcount', String(all + 1)));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Seen on' }), 'production');
    await waitFor(() => expect(router.state.location.search).toContain('on=production'));
    await waitFor(() => {
      const rows = within(grid).getAllByRole('row').slice(1);
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(row).toHaveTextContent('Production');
    });
  });

  it('disables creation for a role without deception.manage, with the reason', async () => {
    renderApp({ path: '/honeytokens', runtime: runtimeFor(['analyst']) });
    const create = await screen.findByRole('button', { name: 'Create honeytoken' });
    expect(create).toBeDisabled();
    expect(create.getAttribute('title')).toMatch(/\S/);
  });

  it('says the module is not available when the API module is not there', async () => {
    const runtime = testRuntime({
      roles: ['deception'],
      modules: discoverModuleMocks().filter((m) => m.id !== 'honeytokens'),
    });
    renderApp({ path: '/honeytokens', runtime });
    expect(await screen.findAllByText(/not available yet/i)).not.toHaveLength(0);
  });
});

describe('Creating a honeytoken', () => {
  it('creates from a published kind and shows the value once, never cached', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const { queryClient } = renderApp({ path: '/honeytokens', runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Create honeytoken' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a honeytoken' });
    const kind = await within(dialog).findByRole('combobox', { name: 'Kind' });
    await user.selectOptions(kind, 'api_key');
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Deploy key in CI');
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Location of placement 1' }),
      '/opt/ci/.env',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Create honeytoken' }));
    const value = await screen.findByLabelText('Token value');
    const secret = value.textContent ?? '';
    expect(secret).toMatch(/^devkey_/);
    expectNotCached(queryClient, secret);
    const created = (await tokens(rt)).find((t) => t.name === 'Deploy key in CI');
    expect(created?.kind).toBe('api_key');
    expect(JSON.stringify(created)).not.toContain(secret);
    await user.click(screen.getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByText(secret)).toBeNull());
    expectNotCached(queryClient, secret);
  });

  it('shows the field the API refuses (an expiry in the past)', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/honeytokens', runtime: runtimeFor() });
    await user.click(await screen.findByRole('button', { name: 'Create honeytoken' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a honeytoken' });
    await within(dialog).findByRole('combobox', { name: 'Kind' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Old token');
    await user.type(within(dialog).getByLabelText('Expires on (optional)'), '2020-01-01');
    await user.click(within(dialog).getByRole('button', { name: 'Create honeytoken' }));
    expect(await within(dialog).findByText('must be in the future')).toBeInTheDocument();
    expect(screen.queryByLabelText('Token value')).toBeNull();
  });
});

describe('Token page', () => {
  it('shows placements, trips and the path as a drawing and as a table', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor(['viewer']);
    const id = await trippedToken(rt, true);
    const { router } = renderApp({ path: `/honeytokens/${id}?tab=path`, runtime: rt });
    expect(await screen.findByRole('img', { name: /^Path of / })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Table' }));
    await waitFor(() => expect(router.state.location.search).toContain('graph=table'));
    const relations = await screen.findByRole('table', { name: 'Path relations' });
    expect(within(relations).getByText('used on')).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: /^Trips/ }));
    const trips = await screen.findByRole('grid', { name: 'Trips of this token' });
    await waitFor(() => expect(within(trips).getAllByText('Production').length).toBeGreaterThan(0));
    await user.click(screen.getByRole('tab', { name: 'Placements' }));
    expect(await screen.findByRole('table', { name: 'Placements' })).toBeInTheDocument();
  });

  it('disables edit, retire and reveal for a role without deception.manage', async () => {
    const rt = runtimeFor(['analyst']);
    const id = (await tokens(rt))[0]?.id ?? '';
    renderApp({ path: `/honeytokens/${id}`, runtime: rt });
    for (const name of ['Edit', 'Retire', 'Reveal value']) {
      const b = await screen.findByRole('button', { name });
      expect(b).toBeDisabled();
      expect(b.getAttribute('title')).toMatch(/\S/);
    }
  });

  it('reveals the value with a reason, in the dialog only, never cached', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const id = (await tokens(rt))[0]?.id ?? '';
    const { queryClient } = renderApp({ path: `/honeytokens/${id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Reveal value' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reveal the value?' });
    const go = within(dialog).getByRole('button', { name: 'Reveal value' });
    expect(go).toBeDisabled();
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Why you need the value' }),
      'Re-plant after the share was rebuilt',
    );
    await user.click(go);
    const value = await within(dialog).findByLabelText('Token value');
    const secret = value.textContent ?? '';
    expect(secret.length).toBeGreaterThan(5);
    expectNotCached(queryClient, secret);
    await user.click(within(dialog).getByRole('button', { name: 'Close and forget the value' }));
    await waitFor(() => expect(screen.queryByText(secret)).toBeNull());
  });

  it('shows the API’s refusal of a reveal without a real reason', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const id = (await tokens(rt))[0]?.id ?? '';
    renderApp({ path: `/honeytokens/${id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Reveal value' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reveal the value?' });
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Why you need the value' }),
      '    ',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Reveal value' }));
    expect(await within(dialog).findByText(/3 to 500 characters, no control/)).toBeInTheDocument();
    expect(within(dialog).queryByLabelText('Token value')).toBeNull();
  });

  it('retires a token with its tag', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const active = (await tokens(rt)).find((t) => t.state === 'active');
    if (!active) throw new Error('no active token');
    renderApp({ path: `/honeytokens/${active.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Retire' }));
    const dialog = await screen.findByRole('dialog', { name: 'Retire this honeytoken?' });
    await user.click(within(dialog).getByRole('button', { name: 'Retire token' }));
    expect(await screen.findByText('Honeytoken retired')).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Make active' })).toBeInTheDocument();
  });

  it('refuses an edit of a token that changed since it was read (412)', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const token = (await tokens(rt)).find((t) => t.state === 'active');
    if (!token) throw new Error('no token');
    renderApp({ path: `/honeytokens/${token.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit this honeytoken' });
    await rt.transport.call('updateHoneytoken', {
      path: { id: token.id },
      ifMatch: token.etag,
      body: { campaign: 'changed-elsewhere' },
    });
    const name = within(dialog).getByRole('textbox', { name: 'Name' });
    await user.clear(name);
    await user.type(name, 'Renamed');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText(/changed since it was loaded/)).toBeInTheDocument();
    // The page reloaded the token: a second save sends the new tag and succeeds.
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Honeytoken updated')).toBeInTheDocument();
  });

  it('renders hostile names, locations and trip context as text', async () => {
    const rt = runtimeFor();
    const hostile = (await tokens(rt)).find((t) => t.name === HOSTILE.markup);
    if (!hostile) throw new Error('no hostile token');
    const { unmount } = renderApp({ path: `/honeytokens/${hostile.id}`, runtime: rt });
    expect(await screen.findByRole('heading', { name: HOSTILE.markup })).toBeInTheDocument();
    expect(screen.getByText(HOSTILE.traversal)).toBeInTheDocument();
    expectInert();
    unmount();
    renderApp({ path: `/honeytokens/${hostile.id}?tab=trips`, runtime: rt });
    const trips = await screen.findByRole('grid', { name: 'Trips of this token' });
    await waitFor(() => expect(within(trips).getAllByRole('row').length).toBeGreaterThan(1));
    expect(trips.textContent).toContain('Set-Cookie');
    expectInert();
  });
});
