import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '@/api/mock';
import type { DraftView } from '@/api/schemas';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { exportable } from './DraftsPage';
import { alertingPaths } from './paths';

async function draft(runtime: TestRuntime, q: string): Promise<DraftView> {
  const [d] = (await runtime.transport.call('listRuleDrafts', { query: { q } })).body.items;
  if (!d) throw new Error(`no draft for ${q}`);
  return d;
}

describe('detection content', () => {
  it('lists drafts with sort and query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: alertingPaths.drafts, roles: ['viewer'] });
    const grid = await screen.findByRole('grid', { name: 'Rule drafts' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBe(4));
    const create = screen.getByRole('button', { name: 'Draft a rule' });
    expect(create).toBeDisabled();
    expect(create.getAttribute('title')).toMatch(/^Your roles do not include/);
    const input = screen.getByRole('combobox', { name: 'Draft query' });
    await user.type(input, 'format:yara');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(new URLSearchParams(router.state.location.search).get('q')).toBe('format:yara');
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBe(2));
  });

  it('renders a hostile condition as text in the rule and the conditions', async () => {
    const runtime = testRuntime({ roles: ['viewer'] });
    const d = await draft(runtime, 'format:suricata');
    renderApp({ path: alertingPaths.draft(d.id), runtime });
    const rule = await screen.findByLabelText('Rendered rule');
    expect(rule.textContent?.length).toBeGreaterThan(0);
    const conditions = screen.getByRole('list', { name: 'Conditions' });
    expect(conditions.textContent).toContain(JSON.stringify(HOSTILE.crlf));
    expect(document.querySelector('img, script, iframe')).toBeNull();
    const edit = screen.getByRole('button', { name: 'Edit' });
    expect(edit).toBeDisabled();
    expect(edit.getAttribute('title')).toMatch(/^Your roles do not include/);
  });

  it('refuses to export an untested definition, with the reason', async () => {
    const runtime = testRuntime({ roles: ['detection'] });
    const d = await draft(runtime, 'format:suricata');
    expect(exportable(d)).toBe(false);
    renderApp({ path: alertingPaths.draft(d.id), runtime });
    const exp = await screen.findByRole('button', { name: 'Export' });
    expect(exp).toBeDisabled();
    expect(exp.getAttribute('title')).toMatch(/Test the current definition first/);
    await expect(
      runtime.transport.call('exportRuleDraft', { path: { id: d.id }, ifMatch: d.etag }),
    ).rejects.toMatchObject({ status: 409 });
  });

  it('drafts a rule from a session (W7): refuses an empty draft, then derives conditions', async () => {
    const user = userEvent.setup();
    const session = testWorld().sessions.find((s) => !s.hostile && s.facets.urls.length > 0);
    if (!session) throw new Error('no session with a URL');
    const { router } = renderApp({ path: alertingPaths.drafts + '?new=1', roles: ['detection'] });
    let dialog = await screen.findByRole('dialog', { name: 'Draft a detection rule' });
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Empty');
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }));
    expect(await within(dialog).findByText(/1 to 16 conditions/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));

    await router.navigate(alertingPaths.draftFromSession(session.summary.id));
    dialog = await screen.findByRole('dialog', { name: 'Draft a detection rule' });
    expect(within(dialog).getByRole('textbox', { name: 'Source session' })).toHaveValue(
      session.summary.id,
    );
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'From the session');
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }));
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/alerting\/drafts\/rdr_/),
    );
    const conditions = await screen.findByRole('list', { name: 'Conditions' });
    expect(within(conditions).getAllByRole('listitem').length).toBeGreaterThan(0);
  });

  it('tests a draft: true and false positives from the job, then the draft is refreshed', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const d = await draft(runtime, 'format:suricata');
    renderApp({ path: alertingPaths.draft(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Test' }));
    const job = await screen.findByRole('region', { name: 'Draft test job' });
    await waitFor(() => expect(within(job).getByText('Succeeded')).toBeInTheDocument(), {
      timeout: 3000,
    });
    expect(within(job).getByLabelText('Test result')).toHaveTextContent(/True positives/);
    expect(within(job).getByLabelText('Test result')).toHaveTextContent(/False positives/);
    await waitFor(() => expect(screen.queryByText('Not tested yet.')).toBeNull());
  });

  it('exports a tested draft only after confirmation and shows the receipt', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const d = await draft(runtime, 'format:sigma');
    expect(exportable(d)).toBe(true);
    renderApp({ path: alertingPaths.draft(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Export' }));
    const confirm = await screen.findByRole('dialog', { name: 'Export this rule?' });
    expect(confirm).toHaveTextContent(/outside RSHoney/);
    await user.click(within(confirm).getByRole('button', { name: 'Export rule' }));
    const job = await screen.findByRole('region', { name: 'Export job' });
    await waitFor(() => expect(within(job).getByLabelText('Export receipt')).toBeInTheDocument(), {
      timeout: 3000,
    });
    await waitFor(async () => expect((await draft(runtime, `id:${d.id}`)).status).toBe('exported'));
    expect(await screen.findByLabelText('Last export')).toHaveTextContent(/rules\/sigma\//);
  });

  it('says so when the draft changed meanwhile (412)', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const d = await draft(runtime, 'format:yara');
    renderApp({ path: alertingPaths.draft(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: `Edit draft ${d.name}` });
    await runtime.transport.call('replaceRuleDraft', {
      path: { id: d.id },
      body: {
        name: 'Renamed elsewhere',
        format: d.format,
        severity: d.severity,
        conditions: d.conditions,
        attack: d.attack,
      },
      ifMatch: d.etag,
    });
    await user.click(within(dialog).getByRole('button', { name: 'Save draft' }));
    expect(await screen.findAllByText(/changed since it was opened/)).not.toHaveLength(0);
  });

  it('deletes a draft only after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['detection'] });
    const d = await draft(runtime, 'format:yara');
    const { router } = renderApp({ path: alertingPaths.draft(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const confirm = await screen.findByRole('dialog', { name: 'Delete this draft?' });
    await user.click(within(confirm).getByRole('button', { name: 'Delete draft' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/alerting/drafts'));
    await expect(
      runtime.transport.call('getRuleDraft', { path: { id: d.id } }),
    ).rejects.toMatchObject({ status: 404 });
  });

  it('shows a failure state for an unknown draft', async () => {
    renderApp({ path: alertingPaths.draft('rdr_01hzzzzzzzzzzzzzzzzzzzzz') });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});
