/**
 * axe-core on the rendered document. jsdom computes no layout and no colour, so the rules that
 * need them are left to the browser run (`npm run a11y`, scripts/a11y.mjs).
 */

import axe, { type RunOptions } from 'axe-core';

/** Rules that only a browser can judge: they would pass or fail on nothing here. */
export const NEEDS_LAYOUT = ['color-contrast', 'scrollable-region-focusable', 'target-size'];

const OPTIONS: RunOptions = {
  rules: Object.fromEntries(NEEDS_LAYOUT.map((id) => [id, { enabled: false }])),
  resultTypes: ['violations'],
};

/** One line per element that breaks a rule. */
export async function axeViolations(context: Element = document.body): Promise<string[]> {
  const { violations } = await axe.run(context, OPTIONS);
  return violations.flatMap((v) =>
    v.nodes.map((n) => `${v.id}: ${n.target.join(' ')} :: ${n.html.slice(0, 160)}`),
  );
}
