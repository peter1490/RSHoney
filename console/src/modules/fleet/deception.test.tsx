import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HOSTILE } from '@/api/mock';
import type { PersonaView } from '@/api/schemas';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { paths } from '@/app/paths';

afterEach(() => {
  vi.restoreAllMocks();
});

function deception(): TestRuntime {
  return testRuntime({ roles: ['deception'] });
}

async function personaWhere(
  runtime: TestRuntime,
  test: (p: PersonaView) => boolean,
  label: string,
): Promise<PersonaView> {
  const res = await runtime.transport.call('listPersonas', { query: { limit: 500 } });
  const p = res.body.items.find(test);
  if (!p) throw new Error(`no persona: ${label}`);
  return p;
}

const spare = (n: number) => (p: PersonaView) => p.spec.persona.endsWith(`-spare-${n}`);

describe('Personas', () => {
  it('lists personas and disables creation with the reason for a role without the permission', async () => {
    renderApp({ path: paths.personas, roles: ['analyst'] });
    const grid = await screen.findByRole('grid', { name: 'Personas' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(10));
    const create = screen.getByRole('button', { name: 'New persona' });
    expect(create).toBeDisabled();
    expect(create).toHaveAttribute('title', expect.stringMatching(/role/i));
  });

  it('checks consistency and renders hostile facts as text', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const p = await personaWhere(
      runtime,
      (x) => x.spec.facts?.['note'] === HOSTILE.markup,
      'hostile',
    );
    renderApp({ path: paths.persona(p.id), runtime });
    expect(
      await screen.findByRole('heading', { level: 1, name: p.spec.persona }),
    ).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Facts' })).toHaveTextContent(
      '<script>alert(document.cookie)</script>',
    );
    expect(document.querySelector('img, script')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Check consistency' }));
    const findings = await screen.findByRole('list', { name: 'Persona findings' });
    expect(findings).toHaveTextContent(/last_boot/);
  });

  it('redacts honey passwords for a role that cannot manage deception', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const p = await personaWhere(runtime, spare(4), 'spare 4');
    renderApp({ path: paths.persona(p.id), runtime });
    const accounts = await screen.findByRole('table', { name: 'Accounts' });
    expect(accounts).toHaveTextContent('[redacted]');
  });

  it('edits a persona as JSON, refusing what does not parse', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const p = await personaWhere(runtime, spare(5), 'spare 5');
    renderApp({ path: paths.persona(p.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /Edit/ });
    const editor = within(dialog).getByRole('textbox', { name: /Persona/ });
    await user.type(editor, '{{');
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled();
    await user.clear(editor);
    await user.click(editor);
    await user.paste(JSON.stringify({ ...p.spec, timezone: 'Europe/Paris' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Europe/Paris')).toBeInTheDocument();
  });

  it('refuses to delete a persona a decoy uses', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const d = await runtime.transport.call('listDecoys', {
      query: { q: 'lifecycle:active', limit: 1 },
    });
    const persona = d.body.items[0]?.spec.persona ?? '';
    renderApp({ path: paths.persona(persona), runtime });
    expect(
      await screen.findByRole('list', { name: 'Decoys using the persona' }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog', { name: /Delete/ });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/decoy uses this persona/);
  });
});

describe('Profile versions', () => {
  it('registers a version in development and shows its fidelity gate', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.profileVersions, roles: ['deception'] });
    const grid = await screen.findByRole('grid', { name: 'Profile versions' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(3));
    await user.click(screen.getByRole('button', { name: 'Register a version' }));
    const dialog = await screen.findByRole('dialog', { name: 'Register a profile version' });
    const channel = within(dialog).getByRole('combobox', { name: /Channel/ });
    expect(channel).toBeDisabled();
    expect(channel).toHaveValue('development');
    await user.type(
      within(dialog).getByRole('textbox', { name: /Profile version/ }),
      'openssh@9.6p1',
    );
    await user.type(
      within(dialog).getByRole('textbox', { name: /Bundle SHA-256/ }),
      'b'.repeat(64),
    );
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(paths.profileVersion('openssh@9.6p1')),
    );
    expect(
      await screen.findByRole('region', { name: 'Fidelity gate of openssh@9.6p1' }),
    ).toBeInTheDocument();
  });

  it('withdraws a version, and refuses deleting one a decoy runs', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const ref = 'fortinet-fortigate@7.2.4+r2';
    renderApp({ path: paths.profileVersion(ref), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: /Edit/ });
    const channel = within(dialog).getByRole('combobox', { name: /Channel/ });
    expect(
      within(channel)
        .getAllByRole('option')
        .map((o) => o.getAttribute('value')),
    ).toEqual(['canary', 'withdrawn']);
    await user.selectOptions(channel, 'withdrawn');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const after = await runtime.transport.call('getProfileVersion', { path: { id: ref } });
    expect(after.body.spec.channel).toBe('withdrawn');

    const used = await runtime.transport.call('listDecoys', { query: { limit: 1 } });
    const usedRef = used.body.items[0]?.spec.profiles[0]?.profile ?? '';
    const nav = screen.getByRole('navigation', { name: 'Fleet sections' });
    await user.click(within(nav).getByRole('link', { name: 'Profile versions' }));
    const grid = await screen.findByRole('grid', { name: 'Profile versions' });
    await user.click(await within(grid).findByText(usedRef));
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: /Delete/ });
    await user.click(within(confirm).getByRole('button', { name: 'Delete' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent(/decoy uses/);
  });
});

describe('Campaign templates', () => {
  it('applies an internal template: drafts, one per persona', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    renderApp({ path: paths.campaignTemplates, runtime });
    const grid = await screen.findByRole('grid', { name: 'Campaign templates' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(4));
    await user.click(within(grid).getByText('internal-files'));
    const form = await screen.findByRole('form', { name: 'Apply the template' });
    await waitFor(() =>
      expect(within(form).getByRole('combobox', { name: 'Persona of decoy 2' })).not.toHaveValue(
        '',
      ),
    );
    expect(within(form).getByRole('status', { name: 'Preview' })).toHaveTextContent(
      'Creates 2 decoys named internal-files-001 to internal-files-002',
    );
    await user.type(within(form).getByRole('textbox', { name: /Reason/ }), 'File share lure');
    await user.click(within(form).getByRole('button', { name: 'Apply the template' }));
    const result = await screen.findByRole('status', { name: 'Campaign result' });
    expect(within(result).getAllByRole('link')).toHaveLength(2);
    expect(within(result).getAllByText('Draft')).toHaveLength(2);
    expect(result).toHaveTextContent('internal-files-001');
  });

  it('cuts the default prefix of a long template name, as the server does', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const base = await runtime.transport.call('getCampaignTemplate', {
      path: { id: 'internal-files' },
    });
    const name = `long-${'n'.repeat(55)}`;
    await runtime.transport.call('createCampaignTemplate', { body: { ...base.body, name } });
    renderApp({ path: paths.campaignTemplate(name), runtime });
    const form = await screen.findByRole('form', { name: 'Apply the template' });
    await waitFor(() =>
      expect(within(form).getByRole('combobox', { name: 'Persona of decoy 2' })).not.toHaveValue(
        '',
      ),
    );
    expect(within(form).getByRole('textbox', { name: /name prefix/ })).toHaveValue(
      name.slice(0, 48),
    );
    expect(within(form).getByRole('status', { name: 'Preview' })).toHaveTextContent(
      `named ${name.slice(0, 48)}-001 to ${name.slice(0, 48)}-002`,
    );
    await user.type(within(form).getByRole('textbox', { name: /Reason/ }), 'Long name');
    await user.click(within(form).getByRole('button', { name: 'Apply the template' }));
    expect(await screen.findByRole('status', { name: 'Campaign result' })).toHaveTextContent(
      `${name.slice(0, 48)}-001`,
    );
  });

  it('applies an internet-facing template as lab drafts and files the exposure requests', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    renderApp({ path: paths.campaignTemplate('edge-vpn-30d'), runtime });
    const form = await screen.findByRole('form', { name: 'Apply the template' });
    const activate = within(form).getByRole('checkbox', { name: 'Deploy at once' });
    expect(activate).toBeDisabled();
    expect(activate).toHaveAttribute('title', expect.stringMatching(/two people/));
    await waitFor(() =>
      expect(within(form).getByRole('combobox', { name: 'Persona of decoy 10' })).not.toHaveValue(
        '',
      ),
    );
    await user.type(within(form).getByRole('textbox', { name: /Reason/ }), 'Edge campaign');
    await user.click(within(form).getByRole('button', { name: 'Apply the template' }));
    const result = await screen.findByRole('status', { name: 'Campaign result' });
    await user.click(within(result).getByRole('button', { name: 'File 10 approval requests' }));
    await waitFor(() =>
      expect(within(result).getAllByRole('status', { name: 'Approval request' })).toHaveLength(10),
    );
    const drafts = await runtime.transport.call('listDecoys', {
      query: { q: 'label:"rsh.template=edge-vpn-30d"', limit: 50 },
    });
    for (const d of drafts.body.items) expect(d.spec.exposure).toBe('lab');
  });

  it('shows the refusal of an invalid name prefix', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.campaignTemplate('internal-files'), roles: ['deception'] });
    const form = await screen.findByRole('form', { name: 'Apply the template' });
    const prefix = within(form).getByRole('textbox', { name: 'Decoy name prefix' });
    await user.clear(prefix);
    await user.type(prefix, 'bad prefix!');
    await user.type(within(form).getByRole('textbox', { name: /Reason/ }), 'Lure');
    await waitFor(() =>
      expect(within(form).getByRole('combobox', { name: 'Persona of decoy 2' })).not.toHaveValue(
        '',
      ),
    );
    await user.click(within(form).getByRole('button', { name: 'Apply the template' }));
    expect(await within(form).findByRole('alert', { name: 'Campaign refused' })).toHaveTextContent(
      /name_prefix/,
    );
  });
});
