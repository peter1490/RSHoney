import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { renderApp, testRuntime } from '@/test/utils';
import { logicText, parseLogic } from './RulesPage';
import { paths } from '@/app/paths';

describe('rule logic editor', () => {
  it('accepts a JSON object of logic keys only, never evaluating it', () => {
    expect(parseLogic('{"when": {"vuln": "*"}, "dedup": {"by": ["source.ip"]}}')).toEqual({
      ok: { when: { vuln: '*' }, dedup: { by: ['source.ip'] } },
    });
    expect(parseLogic('alert(1)')).toMatchObject({
      error: expect.stringMatching(/^Not valid JSON/),
    });
    expect(parseLogic('[1]')).toMatchObject({ error: expect.stringMatching(/JSON object/) });
    expect(parseLogic('{"__proto__": {}}')).toMatchObject({
      error: expect.stringMatching(/Unknown key/),
    });
    expect(parseLogic('{"id": "x"}')).toMatchObject({
      error: expect.stringMatching(/Unknown key "id"/),
    });
    expect(parseLogic(`{"when": "${'a'.repeat(70_000)}"}`)).toMatchObject({
      error: 'At most 64 KiB',
    });
    expect(JSON.parse(logicText(null))).toEqual({ when: {} });
  });
});

describe('alert rules', () => {
  it('explains a rule name the API does not know (a rule of a worker file)', async () => {
    renderApp({ path: paths.alertRule('low.credential-attempt'), roles: ['analyst'] });
    expect(await screen.findByText('No rule of this name is managed here')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'All alert rules' })).toBeInTheDocument();
    expect(screen.queryByText('Not found')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
  });

  it('lists rules with sort and query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.alertRules, roles: ['viewer'] });
    const grid = await screen.findByRole('grid', { name: 'Alert rules' });
    await waitFor(() =>
      expect(
        within(grid).getByRole('link', { name: 'internal-decoy-interaction' }),
      ).toBeInTheDocument(),
    );
    await user.click(screen.getByRole('button', { name: /^Version/ }));
    await waitFor(() =>
      expect(new URLSearchParams(router.state.location.search).get('alert-rules.sort')).toMatch(
        /version/,
      ),
    );
    const input = screen.getByRole('combobox', { name: 'Rule query' });
    await user.type(input, 'severity:critical');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(new URLSearchParams(router.state.location.search).get('q')).toBe('severity:critical');
    await waitFor(() =>
      expect(within(grid).queryByRole('link', { name: 'commodity-scanning' })).toBeNull(),
    );
  });

  it('disables changes for a role without detection.write, with the reason', async () => {
    renderApp({ path: paths.alertRule('internal-decoy-interaction'), roles: ['analyst'] });
    const edit = await screen.findByRole('button', { name: 'Edit' });
    expect(edit).toBeDisabled();
    expect(edit.getAttribute('title')).toMatch(/^Your roles do not include/);
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Run back-test' })).toBeDisabled();
    expect(screen.getByRole('list', { name: 'Rule logic' })).toBeInTheDocument();
  });

  it('creates a rule: shows field errors, then opens the new rule', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `${paths.alertRules}?new=1`, roles: ['detection'] });
    const dialog = await screen.findByRole('dialog', { name: 'New alert rule' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Rule id' }), 'Bad Id');
    await user.type(within(dialog).getByRole('textbox', { name: 'Title' }), 'Test rule');
    await user.click(within(dialog).getByRole('button', { name: 'Create rule' }));
    expect(
      await within(dialog).findByText(/a-z 0-9 \. _ -/, { selector: '[role="alert"]' }),
    ).toBeInTheDocument();
    const id = within(dialog).getByRole('textbox', { name: 'Rule id' });
    await user.clear(id);
    await user.type(id, 'test-rule');
    await user.click(within(dialog).getByRole('button', { name: 'Create rule' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/alerting/rules/test-rule'));
    expect(await screen.findByRole('heading', { name: 'Test rule' })).toBeInTheDocument();
  });

  it('refuses a logic change without a new version, then saves; a stale edit gets 412', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    renderApp({ path: paths.alertRule('credential-attack-real-users'), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    let dialog = await screen.findByRole('dialog', { name: /^Edit rule/ });
    const logic = within(dialog).getByRole('textbox', { name: 'Logic (JSON)' });
    await user.clear(logic);
    await user.click(logic);
    await user.paste('{"when": {"protocol": "ssh"}}');
    await user.click(within(dialog).getByRole('button', { name: 'Save rule' }));
    expect(await within(dialog).findByText(/needs a version bump/)).toBeInTheDocument();
    const version = within(dialog).getByRole('spinbutton', { name: 'Version' });
    await user.clear(version);
    await user.type(version, '2');
    await user.click(within(dialog).getByRole('button', { name: 'Save rule' }));
    expect(await screen.findByText('Rule saved')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('v2')).toBeInTheDocument();

    // Someone else saves meanwhile: the page's entity tag is stale.
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    dialog = await screen.findByRole('dialog', { name: /^Edit rule/ });
    const current = await runtime.transport.call('getAlertRule', {
      path: { id: 'credential-attack-real-users' },
    });
    await runtime.transport.call('replaceAlertRule', {
      path: { id: 'credential-attack-real-users' },
      body: { ...current.body.spec, title: 'Changed elsewhere' },
      ifMatch: current.etag ?? '',
    });
    await user.click(within(dialog).getByRole('button', { name: 'Save rule' }));
    expect(await within(dialog).findByText(/changed since it was opened/)).toBeInTheDocument();
  });

  it('back-tests a rule and follows the job to its result', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.alertRule('exploit-on-product-we-run'), roles: ['detection'] });
    await user.click(await screen.findByRole('button', { name: 'Run back-test' }));
    const job = await screen.findByRole('region', { name: 'Back-test job' });
    await waitFor(() => expect(within(job).getByText('Succeeded')).toBeInTheDocument(), {
      timeout: 3000,
    });
    expect(within(job).getByLabelText('Back-test result')).toHaveTextContent(/Sessions matched/);
  });

  it('refuses a back-test window over 31 days', async () => {
    const user = userEvent.setup();
    renderApp({ path: paths.alertRule('exploit-on-product-we-run'), roles: ['detection'] });
    const from = await screen.findByLabelText('From (UTC)');
    await user.clear(from);
    await user.type(from, '2026-10-01T00:00');
    await user.click(screen.getByRole('button', { name: 'Run back-test' }));
    expect(await screen.findByText('a window of at most 31 days')).toBeInTheDocument();
  });
});
