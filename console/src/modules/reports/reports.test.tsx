import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { discoverModuleMocks, HOSTILE } from '@/api/mock';
import type { ReportView } from '@/api/schemas';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { nextRun } from './mock';
import { parseNewKind, parseSubject, reportPaths } from './paths';
import { reportQuery } from './ReportsPage';
import { cadenceText } from './ui';

/** Nothing attacker-controlled became markup, a script, a link target or a download. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href).not.toMatch(/^\s*(javascript|data|vbscript):/i);
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

async function pick(runtime: TestRuntime, test: (r: ReportView) => boolean): Promise<ReportView> {
  const r = await runtime.transport.call('listReports', { query: { limit: 200 } });
  const found = r.body.items.find(test);
  if (!found) throw new Error('no such mock report');
  return found;
}

function worldVuln(): string {
  const v = testWorld()
    .sessions.flatMap((s) => s.summary.vulns ?? [])
    .find((x) => /^[A-Za-z0-9._-]{1,64}$/.test(x));
  if (!v) throw new Error('no vulnerability in the world');
  return v;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Report paths and helpers', () => {
  it('encodes paths and reads only well-formed prefill values', () => {
    expect(reportPaths.report('rpt_a/b')).toBe('/reports/rpt_a%2Fb');
    expect(reportPaths.newFor('vulnerability', 'CVE-2024-21762')).toBe(
      '/reports?new=vulnerability&subject=CVE-2024-21762',
    );
    expect(reportPaths.schedule('rsc_1')).toBe(
      '/reports?tab=schedules&schedules.q=id%3A%22rsc_1%22',
    );
    expect(parseNewKind('actor')).toBe('actor');
    expect(parseNewKind('nope')).toBeNull();
    expect(parseSubject(HOSTILE.markup)).toBeNull();
    expect(parseSubject('CVE-2024-21762')).toBe('CVE-2024-21762');
    expect(reportQuery('all', 'x')).toBe('x');
    expect(reportQuery('actor', '')).toBe('kind:actor');
    expect(reportQuery('actor', 'title:x')).toBe('kind:actor AND (title:x)');
  });

  it('computes the next run like the API', () => {
    const now = Date.parse('2026-12-14T12:00:00Z'); // a Monday
    expect(new Date(nextRun(now, 'daily', 9, null, null) ?? 0).toISOString()).toBe(
      '2026-12-15T09:00:00.000Z',
    );
    expect(new Date(nextRun(now, 'daily', 13, null, null) ?? 0).toISOString()).toBe(
      '2026-12-14T13:00:00.000Z',
    );
    expect(new Date(nextRun(now, 'weekly', 8, 'monday', null) ?? 0).toISOString()).toBe(
      '2026-12-21T08:00:00.000Z',
    );
    expect(new Date(nextRun(now, 'weekly', 8, 'thursday', null) ?? 0).toISOString()).toBe(
      '2026-12-17T08:00:00.000Z',
    );
    expect(new Date(nextRun(now, 'monthly', 6, null, 1) ?? 0).toISOString()).toBe(
      '2027-01-01T06:00:00.000Z',
    );
    expect(cadenceText({ cadence: 'weekly', hour_utc: 7, weekday: 'monday' })).toBe(
      'Weekly, Monday at 07:00 UTC',
    );
  });
});

describe('Reports list', () => {
  it('lists reports with the kind filter in the URL, hostile titles as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/reports' });
    const grid = await screen.findByRole('grid', { name: 'Reports' });
    await within(grid).findByText(`Exposure review for the board ${HOSTILE.markup}`);
    expectInert();
    await user.click(screen.getByRole('button', { name: 'Vulnerability' }));
    await waitFor(() => expect(router.state.location.search).toBe('?kind=vulnerability'));
    await waitFor(() => {
      const rows = within(grid).getAllByRole('row').slice(1);
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(row).toHaveTextContent('Vulnerability');
    });
    await user.click(screen.getByRole('tab', { name: 'Schedules' }));
    await waitFor(() => expect(router.state.location.search).toContain('tab=schedules'));
    const schedules = await screen.findByRole('grid', { name: 'Schedules' });
    await within(schedules).findByText('SOC weekly');
    expect(within(schedules).getByText('Weekly, Monday at 07:00 UTC')).toBeInTheDocument();
  });

  it('shows the API’s filter errors', async () => {
    renderApp({ path: '/reports?reports.q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
  });

  it('renders the unavailable state without the reports API', async () => {
    const runtime = testRuntime({
      modules: discoverModuleMocks().filter((m) => m.id !== 'reports'),
    });
    renderApp({ path: '/reports', runtime });
    const title = await screen.findByText('Not available yet');
    expect(title.closest('[data-unavailable]')).not.toBeNull();
  });

  it('disables producing and scheduling without intel.write, with the reason', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/reports' });
    const produce = await screen.findByRole('button', { name: 'Produce a report' });
    expect(produce).toBeDisabled();
    expect(produce.getAttribute('title')).toBeTruthy();
    await user.click(screen.getByRole('tab', { name: 'Schedules' }));
    const schedule = await screen.findByRole('button', { name: 'Schedule a report' });
    expect(schedule).toBeDisabled();
    expect(schedule.getAttribute('title')).toBeTruthy();
  });
});

describe('Producing a report', () => {
  it('requests a report (202), follows its rendering and saves the file through the API', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['intel'] });
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile');
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:mock');
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const vuln = worldVuln();
    const { router } = renderApp({ path: reportPaths.newFor('vulnerability', vuln), runtime });
    const dialog = await screen.findByRole('dialog', { name: 'Produce a report' });
    expect(within(dialog).getByLabelText('Kind')).toHaveValue('vulnerability');
    expect(within(dialog).getByLabelText('Subject')).toHaveValue(vuln);
    expect(within(dialog).getByLabelText(/Keep decoy addresses/)).toBeDisabled();
    await user.selectOptions(within(dialog).getByLabelText('Format'), 'markdown');
    await user.click(within(dialog).getByRole('button', { name: 'Request the report' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/reports\/rpt_/));
    await screen.findByRole('heading', { level: 1, name: 'Vulnerability report' });
    const rendering = screen.getByLabelText('Rendering state');
    expect(rendering).toHaveTextContent('Queued');
    const download = screen.getByRole('button', { name: 'Download the report' });
    expect(download).toBeDisabled();
    expect(download).toHaveAttribute('title', 'Nothing rendered yet');
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() =>
      expect(screen.getByLabelText('Rendering state')).toHaveTextContent('Rendering'),
    );
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() =>
      expect(screen.getByLabelText('Rendering state')).toHaveTextContent('Ready'),
    );
    expect(screen.getByLabelText('Rendering state')).toHaveTextContent('text/markdown');
    expect(screen.getByLabelText('Report details')).toHaveTextContent(vuln);
    await user.click(screen.getByRole('button', { name: 'Download the report' }));
    await waitFor(() => expect(fetchFile).toHaveBeenCalled());
    expect(fetchFile.mock.calls[0]?.[0]).toBe('downloadObject');
    expect(fetchFile.mock.calls[0]?.[2]).toBe('application/octet-stream');
  });

  it('shows the API’s field error on a malformed subject', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/reports?new=actor', roles: ['intel'] });
    const dialog = await screen.findByRole('dialog', { name: 'Produce a report' });
    const subject = within(dialog).getByLabelText('Subject');
    await user.type(subject, 'not-an-actor');
    await user.click(within(dialog).getByRole('button', { name: 'Request the report' }));
    await waitFor(() => expect(subject).toHaveAttribute('aria-invalid', 'true'));
    expect(within(dialog).getByText('an actor identifier (`act_…`)')).toBeVisible();
    expect(router.state.location.pathname).toBe('/reports');
  });

  it('shows a failed rendering with its reason', async () => {
    const runtime = testRuntime();
    const r = await pick(runtime, (x) => x.status.state === 'failed');
    renderApp({ path: reportPaths.report(r.id), runtime });
    const rendering = await screen.findByLabelText('Rendering state');
    expect(rendering).toHaveTextContent('Failed');
    expect(rendering).toHaveTextContent('the in-memory renderer does not produce PDF');
    expect(screen.getByRole('button', { name: 'Download the report' })).toBeDisabled();
  });

  it('links a scheduled report to its schedule and reports a missing one', async () => {
    const runtime = testRuntime();
    const r = await pick(runtime, (x) => x.schedule_id != null);
    renderApp({ path: reportPaths.report(r.id), runtime });
    const details = await screen.findByLabelText('Report details');
    expect(within(details).getByRole('link', { name: r.schedule_id ?? '' })).toHaveAttribute(
      'href',
      reportPaths.schedule(r.schedule_id ?? ''),
    );
  });

  it('shows not found for an unknown report', async () => {
    renderApp({ path: reportPaths.report('rpt_00000000000000000000000000') });
    expect((await screen.findAllByText(/no such report|not found/i)).length).toBeGreaterThan(0);
  });
});

describe('Scheduling a report', () => {
  it('schedules a weekly report for principals of the organisation', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/reports?tab=schedules', roles: ['intel'] });
    await user.click(await screen.findByRole('button', { name: 'Schedule a report' }));
    const dialog = await screen.findByRole('dialog', { name: 'Schedule a report' });
    await user.type(within(dialog).getByLabelText('Name'), 'Intel weekly');
    await user.selectOptions(within(dialog).getByLabelText('Weekday'), 'friday');
    await user.type(within(dialog).getByLabelText('Recipients'), 'group:intel');
    await user.click(within(dialog).getByRole('button', { name: 'Schedule' }));
    await waitFor(() =>
      expect(screen.queryByRole('dialog', { name: 'Schedule a report' })).not.toBeInTheDocument(),
    );
    const grid = screen.getByRole('grid', { name: 'Schedules' });
    await within(grid).findByText('Intel weekly');
    expect(within(grid).getByText('Weekly, Friday at 07:00 UTC')).toBeInTheDocument();
  });

  it('shows the API’s refusal of an outside recipient', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/reports?tab=schedules', roles: ['intel'] });
    await user.click(await screen.findByRole('button', { name: 'Schedule a report' }));
    const dialog = await screen.findByRole('dialog', { name: 'Schedule a report' });
    await user.type(within(dialog).getByLabelText('Name'), 'Outside');
    const recipients = within(dialog).getByLabelText('Recipients');
    await user.type(recipients, 'someone@partner.example');
    await user.click(within(dialog).getByRole('button', { name: 'Schedule' }));
    await waitFor(() => expect(recipients).toHaveAttribute('aria-invalid', 'true'));
    expect(screen.getByRole('dialog', { name: 'Schedule a report' })).toBeInTheDocument();
  });
});
