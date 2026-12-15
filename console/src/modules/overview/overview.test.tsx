import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import { parseQuery } from '@/lib/query';
import { discoverModuleMocks, HOSTILE_VALUES } from '@/api/mock';
import { renderApp, testRuntime, TEST_NOW } from '@/test/utils';
import { OVERVIEW_QUERIES } from './OverviewPage';

const DAY = 86_400_000;
const RANGE = {
  from: new Date(TEST_NOW - 7 * DAY).toISOString(),
  to: new Date(TEST_NOW).toISOString(),
};

describe('Overview page', () => {
  it('shows the key figures, each linked to the sessions behind it with the time range', async () => {
    renderApp({ path: '/overview?range=7d' });
    const figures = await screen.findByRole('region', { name: 'Key figures' });
    const sessions = await within(figures).findByRole('link', { name: /^Sessions/ });
    expect(sessions).toHaveAttribute('href', '/sessions?range=7d');
    const internal = within(figures).getByRole('link', { name: /Internal hits/ });
    const url = new URL(internal.getAttribute('href') ?? '', 'http://x.example');
    expect(url.pathname).toBe('/sessions');
    expect(url.searchParams.get('q')).toBe(OVERVIEW_QUERIES.internalHits);
    expect(url.searchParams.get('range')).toBe('7d');
    expect(await screen.findByRole('heading', { name: 'Sessions by exploit' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Decoy health' })).toBeInTheDocument();
  });

  it('renders the unavailable state when the API cannot answer', async () => {
    const runtime = testRuntime({
      modules: discoverModuleMocks().filter((m) => m.id !== 'overview'),
    });
    renderApp({ path: '/overview', runtime });
    const title = await screen.findByText('Not available yet');
    expect(title.closest('[data-unavailable]')).not.toBeNull();
    expect(title.closest('[role="status"]')).toHaveTextContent(/getOverview/);
  });
});

describe('Overview figures', () => {
  async function count(q: string): Promise<number> {
    const { transport } = testRuntime();
    let n = 0;
    let cursor: string | undefined;
    do {
      const { body } = await transport.call('searchSessions', {
        query: { q: q || undefined, ...RANGE, limit: 500, cursor },
      });
      n += body.items.length;
      cursor = body.next_cursor ?? undefined;
    } while (cursor);
    return n;
  }

  it('match the session searches their tiles link to', async () => {
    const { transport } = testRuntime();
    const { body: o } = await transport.call('getOverview', { query: RANGE });
    expect(await count('')).toBe(o.sessions.current);
    expect(await count(OVERVIEW_QUERIES.internalHits)).toBe(o.internal_hits.current);
    for (const row of o.by_exploit.slice(0, 3))
      expect(await count(OVERVIEW_QUERIES.exploit(row.key)), row.key).toBe(row.current);
    for (const row of o.by_severity)
      expect(await count(OVERVIEW_QUERIES.severity(row.key)), row.key).toBe(row.current);
  });

  it('refuses an inverted range like the API', async () => {
    const { transport } = testRuntime();
    const e = await transport
      .call('getOverview', { query: { from: RANGE.to, to: RANGE.from } })
      .catch((err: unknown) => err);
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).code).toBe('invalid_time_range');
  });

  it('quotes values in its pivots so hostile text stays one literal value', () => {
    const fields = [{ name: 'vuln', type: 'keyword' as const, description: '' }];
    for (const value of HOSTILE_VALUES) {
      const parsed = parseQuery(OVERVIEW_QUERIES.exploit(value), fields);
      expect(
        parsed.errors.filter((e) => e.severity === 'error'),
        value,
      ).toEqual([]);
      expect(parsed.ast).toMatchObject({ type: 'term', field: 'vuln', value });
    }
  });
});
