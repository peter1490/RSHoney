import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ListItem } from '@/api';
import { HOSTILE, discoverModuleMocks } from '@/api/mock';
import type * as S from '@/api/schemas';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

type WorldRow = ListItem<'listWorlds'>;

afterEach(() => {
  vi.restoreAllMocks();
});

function runtimeFor(roles: S.Role[] = ['deception']): TestRuntime {
  return testRuntime({ roles });
}

async function worlds(rt: TestRuntime): Promise<WorldRow[]> {
  const r = await rt.transport.call('listWorlds', { query: { limit: 500 } });
  return r.body.items;
}

async function world(rt: TestRuntime, hostile: boolean): Promise<WorldRow> {
  const w = (await worlds(rt)).find(
    (x) => (x.spec.notes ?? '').includes(HOSTILE.markup) === hostile,
  );
  if (!w) throw new Error('no world');
  return w;
}

/** Nothing attacker-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('[onerror], [onload]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

describe('World list', () => {
  it('renders the organisations and keeps the query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({
      path: '/world?q=sector%3Aretail',
      runtime: runtimeFor(['viewer']),
    });
    const grid = await screen.findByRole('grid', { name: 'Worlds' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
    await user.click(within(grid).getByText('Aurelia Retail Group'));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/world\/wrl_/));
    expect(
      await screen.findByRole('heading', { name: 'Aurelia Retail Group' }),
    ).toBeInTheDocument();
  });

  it('disables creation for a role without deception.manage, with the reason', async () => {
    renderApp({ path: '/world', runtime: runtimeFor(['analyst']) });
    const b = await screen.findByRole('button', { name: 'Create world' });
    expect(b).toBeDisabled();
    expect(b.getAttribute('title')).toMatch(/\S/);
  });

  it('says the builder is not available when the API module is not there', async () => {
    const runtime = testRuntime({
      roles: ['deception'],
      modules: discoverModuleMocks().filter((m) => m.id !== 'world'),
    });
    renderApp({ path: '/world', runtime });
    expect(await screen.findAllByText(/not available yet/i)).not.toHaveLength(0);
  });

  it('creates a fictional organisation and opens it', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/world', runtime: runtimeFor() });
    await user.click(await screen.findByRole('button', { name: 'Create world' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a fictional organisation' });
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Organisation name' }),
      'Saltmarsh Ferries',
    );
    await user.type(within(dialog).getByRole('textbox', { name: 'Sector pack' }), 'logistics');
    await user.type(within(dialog).getByRole('textbox', { name: 'Country pack' }), 'gb');
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Public domains' }),
      'saltmarsh.example',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Create world' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/world\/wrl_/));
    expect(await screen.findByRole('heading', { name: 'Saltmarsh Ferries' })).toBeInTheDocument();
  });

  it('refuses a domain that is not fictional, at its field', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/world', runtime: runtimeFor() });
    await user.click(await screen.findByRole('button', { name: 'Create world' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a fictional organisation' });
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Organisation name' }),
      'Saltmarsh Ferries',
    );
    await user.type(within(dialog).getByRole('textbox', { name: 'Sector pack' }), 'logistics');
    await user.type(within(dialog).getByRole('textbox', { name: 'Country pack' }), 'gb');
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Public domains' }),
      'saltmarsh.zzinvalid',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Create world' }));
    expect(await within(dialog).findByText(/non_fictional_domain/)).toBeInTheDocument();
  });
});

describe('World page', () => {
  it('saves the definition with its tag', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = await world(rt, false);
    renderApp({ path: `/world/${w.id}`, runtime: rt });
    const people = await screen.findByRole('spinbutton', { name: 'People' });
    await user.clear(people);
    await user.type(people, '1234');
    await user.click(screen.getByRole('button', { name: 'Save definition' }));
    expect(await screen.findByText('World saved')).toBeInTheDocument();
    expect(await screen.findByText('Revision 2')).toBeInTheDocument();
  });

  it('refuses a save over someone else’s change (412) and keeps the edits', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = await world(rt, false);
    renderApp({ path: `/world/${w.id}`, runtime: rt });
    const people = await screen.findByRole('spinbutton', { name: 'People' });
    await rt.transport.call('replaceWorld', {
      path: { id: w.id },
      ifMatch: w.meta.etag,
      body: { ...w.spec, sites: w.spec.sites + 1 },
    });
    await user.clear(people);
    await user.type(people, '777');
    await user.click(screen.getByRole('button', { name: 'Save definition' }));
    const alert = await screen.findByRole('alert', { name: 'Save refused' });
    expect(alert).toHaveTextContent(/changed this world since you loaded it/);
    expect(screen.getByRole('spinbutton', { name: 'People' })).toHaveValue(777);
  });

  it('shows the rules’ refusal at the field that caused it', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = await world(rt, false);
    renderApp({ path: `/world/${w.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Add public domain' }));
    const n = (w.spec.domains ?? []).length + 1;
    await user.type(
      screen.getByRole('textbox', { name: `Public domain ${n}` }),
      'portal.zzinvalid',
    );
    await user.click(screen.getByRole('button', { name: 'Save definition' }));
    expect(await screen.findByRole('alert', { name: 'Save refused' })).toHaveTextContent(
      /world rules refused/,
    );
    expect(screen.getByRole('textbox', { name: `Public domain ${n}` })).toHaveAccessibleDescription(
      /non_fictional_domain/,
    );
  });

  it('links each finding of the check to its field, hostile notes staying text', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = await world(rt, true);
    const { router } = renderApp({ path: `/world/${w.id}?tab=check`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Run the check' }));
    const findings = await screen.findByRole('table', { name: 'Findings' });
    expect(within(findings).getAllByText('non_fictional_domain').length).toBeGreaterThan(0);
    await user.click(within(findings).getByRole('link', { name: 'notes' }));
    await waitFor(() => expect(router.state.location.search).toContain('field=notes'));
    const notes = await screen.findByRole('textbox', { name: 'Notes' });
    await waitFor(() => expect(notes).toHaveFocus());
    expect(notes).toHaveValue(w.spec.notes ?? '');
    expect(notes).toHaveAccessibleDescription(/non_fictional_domain/);
    expectInert();
  });

  it('disables changes for a role without deception.manage, with the reason', async () => {
    const rt = runtimeFor(['viewer']);
    const w = await world(rt, false);
    renderApp({ path: `/world/${w.id}`, runtime: rt });
    const save = await screen.findByRole('button', { name: 'Save definition' });
    expect(save).toBeDisabled();
    expect(save.getAttribute('title')).toMatch(/\S/);
  });

  it('queues content generation and shows the 202 record', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = await world(rt, false);
    renderApp({ path: `/world/${w.id}?tab=content`, runtime: rt });
    await user.click(await screen.findByRole('checkbox', { name: 'mailboxes' }));
    await user.click(screen.getByRole('button', { name: 'Generate content' }));
    expect(await screen.findByText(/^Content job/)).toHaveTextContent(/cjb_.* queued/);
    expect(await screen.findByRole('table', { name: 'Content jobs' })).toHaveTextContent(
      'mailboxes',
    );
  });

  it('explains a generation the rules refuse', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = await world(rt, true);
    renderApp({ path: `/world/${w.id}?tab=content`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Generate content' }));
    const reason = await screen.findByText(/Generation is refused/);
    const alert = reason.closest('[role="alert"]');
    if (!(alert instanceof HTMLElement)) throw new Error('no alert');
    expect(within(alert).getByRole('link', { name: 'notes' })).toBeInTheDocument();
  });
});

describe('Persona fact sheet', () => {
  it('opens from the world, shows honey passwords to deception.manage and exports through the API', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const w = (await worlds(rt)).find((x) => x.spec.organisation_name === 'Lakeside Freight');
    if (!w) throw new Error('no world');
    renderApp({ path: `/world/${w.id}?tab=personas`, runtime: rt });
    const table = await screen.findByRole('table', { name: 'Personas claiming this world' });
    const link = within(table).getAllByRole('link')[0];
    if (!link) throw new Error('no persona');
    await user.click(link);
    const accounts = await screen.findByRole('table', { name: 'Accounts' });
    expect(within(accounts).getByText(/^Honey-\d+$/)).toBeInTheDocument();
    const call = vi.spyOn(rt.transport, 'call');
    const created: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation((b) => {
      created.push(b as Blob);
      return 'blob:mock';
    });
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    await user.click(screen.getByRole('button', { name: 'Export fact sheet' }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect(call.mock.calls.some((c) => c[0] === 'getPersonaFactSheet')).toBe(true);
    expect(await created[0]?.text()).toContain('"persona"');
  });

  it('redacts honey passwords for a role without deception.manage', async () => {
    const rt = runtimeFor(['viewer']);
    const w = (await worlds(rt)).find((x) => x.spec.organisation_name === 'Lakeside Freight');
    if (!w) throw new Error('no world');
    const detail = await rt.transport.call('getWorld', { path: { id: w.id } });
    const persona = detail.body.status.personas[0];
    if (!persona) throw new Error('no persona');
    renderApp({ path: `/world/personas/${persona.id}`, runtime: rt });
    const accounts = await screen.findByRole('table', { name: 'Accounts' });
    expect(within(accounts).getByText('[redacted]')).toBeInTheDocument();
    expect(within(accounts).queryByText(/^Honey-\d+$/)).toBeNull();
  });
});
