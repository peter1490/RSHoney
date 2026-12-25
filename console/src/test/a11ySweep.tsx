/**
 * axe over every route whose path starts with one of the given prefixes, with a record of the
 * mock for a detail route, and over every tab of each page. Used by `src/app/a11y.*.test.tsx`,
 * split so that the files run side by side.
 */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { axeViolations } from './axe';
import { fill, recordsOf, routePatterns } from './pages';
import { renderApp, testRuntime } from './utils';

export const PREFIXES = {
  operate: ['/overview', '/live', '/alerting', '/sessions'],
  investigate: ['/actors', '/artifacts', '/cases', '/exploits', '/credentials', '/sharing'],
  deceive: ['/reports', '/honeytokens', '/fleet', '/world', '/profiles'],
  administer: ['/admin'],
} as const;

export const everyRole = () =>
  testRuntime({
    roles: ['admin', 'analyst', 'intel', 'detection', 'deception', 'auditor'],
    grants: ['evidence.download', 'credentials.cleartext'],
  });

const loaded = () =>
  waitFor(() => expect(document.querySelector('main [aria-busy="true"]')).toBeNull());

export function sweep(prefixes: readonly string[]) {
  const patterns = routePatterns().filter((p) =>
    prefixes.some((prefix) => p === prefix || p.startsWith(`${prefix}/`)),
  );
  describe('accessibility (axe) of the pages', () => {
    it.each(patterns)('%s', { timeout: 60_000 }, async (pattern) => {
      const user = userEvent.setup();
      const runtime = everyRole();
      const path = pattern.includes(':')
        ? fill(pattern, (await recordsOf(runtime.transport, pattern))[0]!)
        : pattern;
      renderApp({ path, runtime });
      await screen.findByRole('main');
      await waitFor(() => expect(document.querySelector('main h1')).not.toBeNull());
      await loaded();
      expect(await axeViolations(), 'the page as opened').toEqual([]);
      const main = document.querySelector('main')!;
      const tabs = within(main).queryAllByRole('tab');
      for (const tab of tabs.slice(1)) {
        if (tab.getAttribute('aria-disabled') === 'true') continue;
        await user.click(tab);
        await loaded();
        expect(await axeViolations(main), `tab ${tab.textContent}`).toEqual([]);
      }
    });
  });
  return patterns;
}
