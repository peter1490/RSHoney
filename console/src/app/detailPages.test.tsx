import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { OperationId } from '@/api/contract';
import { detailPatterns, fill, RECORDS, recordsOf } from '@/test/pages';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';

// Every page of one record, on the mock: a listed record is shown with its own data, every tab of
// it opens without a failure or a "not mocked" answer, and a record that does not exist is said
// to be missing.

const everyone = () =>
  testRuntime({
    roles: ['admin', 'analyst', 'intel', 'detection', 'deception', 'auditor'],
    grants: ['evidence.download', 'credentials.cleartext'],
  });

type Row = Record<string, unknown> & { spec?: Record<string, unknown> };
const text = (v: unknown) => (typeof v === 'string' ? v : '');

/** What of its listed row each page must show. */
const SHOWS: Record<string, (row: Row) => string> = {
  '/actors/:id': (r) => text(r.id),
  '/actors/campaigns/:id': (r) => text(r.id),
  '/admin/api-keys/:id': (r) => text(r.name),
  '/admin/approvals/:id': (r) => text(r.reason),
  '/admin/audit/:id': (r) => text(r.hash),
  '/admin/backups/:id': (r) => text(r.id),
  '/admin/changes/:id': (r) => text(r.reason),
  '/admin/grants/:id': (r) => text(r.reason),
  '/admin/integrations/:id': (r) => text(r.endpoint),
  '/admin/licences/:id': (r) => text(r.spec?.vendor),
  '/alerting/alerts/:id': (r) => text(r.title),
  '/alerting/drafts/:id': (r) => text(r.name),
  '/alerting/rules/:id': (r) => text(r.id),
  '/artifacts/:sha256': (r) => text(r.sha256),
  '/cases/:id': (r) => text(r.title),
  '/credentials/attempts/:id': (r) => text(r.username),
  '/credentials/validity/:id': (r) => text(r.reason),
  '/exploits/:vuln': (r) => text(r.title),
  '/exploits/novelty/:id': (r) => text(r.engine_id),
  '/fleet/decoys/:id': (r) => text(r.spec?.name),
  '/fleet/farm-nodes/:id': (r) => text(r.spec?.name),
  '/fleet/kill-switches/:id': (r) => text(r.reason),
  '/fleet/personas/:id': (r) => text(r.spec?.persona),
  '/fleet/profile-versions/:id': (r) => text(r.id),
  '/fleet/sensors/:id': (r) => text(r.spec?.name),
  '/fleet/templates/:id': (r) => text(r.description),
  '/fleet/twin-pools/:id': (r) => text(r.spec?.name),
  '/honeytokens/:id': (r) => text(r.name),
  '/profiles/:name': (r) => text(r.name),
  '/reports/:id': (r) => text(r.title),
  '/sessions/:id': (r) => text(r.id),
  '/sharing/disclosures/:id': (r) => text(r.product),
  '/sharing/feeds/:id': (r) => text(r.description),
  '/world/:id': (r) => text(r.spec?.organisation_name),
  '/world/personas/:id': (r) => text(r.spec?.persona),
};

/** Titles of a failed or missing answer (`describeApiError`). */
const FAILURES = [
  'Not found',
  'Not available yet',
  'Something went wrong',
  'Request failed',
  'The API could not be reached',
  'Not permitted',
];

const main = () => document.querySelector('main')!;

async function firstRow(runtime: TestRuntime, pattern: string): Promise<{ row: Row; id: string }> {
  const source = RECORDS[pattern]!;
  const call = runtime.transport.call.bind(runtime.transport) as unknown as (
    op: OperationId,
  ) => Promise<{ body: unknown }>;
  const { body } = await call(source.op);
  const rows = (Array.isArray(body) ? body : (body as { items: Row[] }).items) as Row[];
  const [id] = await recordsOf(runtime.transport, pattern);
  return { row: rows[0]!, id: id! };
}

async function settled() {
  await waitFor(() => expect(document.querySelector('main [aria-busy="true"]')).toBeNull());
}

function failures(): string[] {
  const said = FAILURES.filter((title) =>
    within(main()).queryByText((content, el) => el?.tagName === 'P' && content === title),
  );
  if (main().textContent.includes('This view stays unavailable')) said.push('not mocked');
  return said;
}

describe('the pages of one record', () => {
  it('are all listed here', () => {
    expect(Object.keys(SHOWS).sort()).toEqual(detailPatterns());
    expect(Object.keys(RECORDS).sort()).toEqual(detailPatterns());
    expect(detailPatterns().length).toBeGreaterThanOrEqual(35);
  });

  it.each(detailPatterns())('%s shows a listed record and opens every tab', async (pattern) => {
    const user = userEvent.setup();
    const runtime = everyone();
    const { row, id } = await firstRow(runtime, pattern);
    const expected = SHOWS[pattern]!(row);
    expect(expected, 'the listed row has what the page is to show').not.toBe('');
    renderApp({ path: fill(pattern, id), runtime });
    await screen.findByRole('main');
    await waitFor(() => expect(main().textContent).toContain(expected));
    await settled();
    expect(failures()).toEqual([]);
    const tabs = within(main()).queryAllByRole('tab');
    for (const tab of tabs) {
      if (tab.getAttribute('aria-disabled') === 'true') continue;
      await user.click(tab);
      await settled();
      expect(failures(), tab.textContent).toEqual([]);
    }
  });

  it.each(detailPatterns())('%s says that a missing record is missing', async (pattern) => {
    const runtime = everyone();
    const [id] = await recordsOf(runtime.transport, pattern);
    // The last character changed: the right shape (the contract checks it), naming nothing.
    const missing = `${id!.slice(0, -1)}${id!.endsWith('7') ? '8' : '7'}`;
    renderApp({ path: fill(pattern, missing), runtime });
    await screen.findByRole('main');
    await waitFor(() =>
      expect(main().textContent).toMatch(/Not found|No rule of this name is managed here/),
    );
  });
});
