#!/usr/bin/env node
// axe-core on every route of the mock in a real browser, where colour and layout are computed:
// each page and each of its tabs in the light and the dark theme, every dialog, and the keyboard
// paths of the kill switch, the tables and the dialogs. One line per finding; exit status 1 on
// any.
//
//   npm run a11y [-- --only=/fleet] [--themes=light,dark] [--no-dialogs] [--no-keyboard]
//
// Needs a Chrome or Chromium (RSH_SWEEP_CHROME, and RSH_SWEEP_CHROME_FLAGS=--no-sandbox in a
// container that runs as root). It starts its own development server; nothing leaves this
// machine.

import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { startMockApp, sleep, dialogPath } from './mock-app.mjs';

const args = process.argv.slice(2);
const option = (name) => args.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const only = option('only') ?? '';
const themes = (option('themes') ?? 'light,dark').split(',');
const dialogs = !args.includes('--no-dialogs');
const keyboard = !args.includes('--no-keyboard');

const AXE = await readFile(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');

const findings = [];
const report = (where, what) => {
  findings.push(`${where}: ${what}`);
  console.log(`FAIL ${where}: ${what}`);
};

async function axe(page, where, selector = null) {
  const installed = await page.eval('!!window.axe');
  if (!installed) await page.eval(`${AXE}; true`);
  const found = await page.eval(`(async () => {
    const context = ${selector ? `document.querySelector(${JSON.stringify(selector)})` : 'document'};
    const { violations } = await window.axe.run(context, { resultTypes: ['violations'] });
    return violations.flatMap((v) => v.nodes.map((n) =>
      v.id + ' ' + n.target.join(' ') + ' :: ' + (n.failureSummary || '').replace(/\\s+/g, ' ').slice(0, 220)));
  })()`);
  for (const f of found) report(where, f);
}

const TABS = `[...document.querySelectorAll('main [role="tab"]')]
  .filter((t) => t.getAttribute('aria-disabled') !== 'true')`;

async function pages(app, theme) {
  const paths = (await app.paths()).filter((p) => p.pattern.startsWith(only));
  for (const { pattern, path } of paths) {
    const where = `[${theme}] ${pattern}`;
    try {
      // A load of its own for every page: nothing of the page before can be looked at.
      await app.load(path);
      await axe(app.page, where);
      const tabs = await app.page.eval(`${TABS}.length`);
      for (let i = 1; i < tabs; i += 1) {
        const name = await app.page.eval(
          `(() => { const t = ${TABS}[${i}]; t.click(); return t.textContent; })()`,
        );
        await app.quiet();
        await axe(app.page, `${where} [${name}]`, 'main');
      }
    } catch (error) {
      report(where, String(error));
    }
  }
  return paths;
}

/** A button of `main` by its accessible name (a label, or its text), enabled. */
const button = (matcher) => `(() => {
  const name = (b) => (b.getAttribute('aria-label') || b.textContent).trim();
  const wanted = ${matcher instanceof RegExp ? matcher.toString() : JSON.stringify(matcher)};
  return [...document.querySelectorAll('main button')].find((b) => !b.disabled &&
    (typeof wanted === 'string' ? name(b) === wanted : wanted.test(name(b))));
})()`;

async function dialogRuns(app, theme, paths) {
  // RegExps do not survive the trip out of the page: take their source.
  const list = await app.page.eval(`(async () => {
    const { DIALOGS } = await import('/src/test/dialogs.ts');
    return DIALOGS.map(([route, opener]) => [route, opener instanceof RegExp ? { source: opener.source } : opener]);
  })()`);
  for (const [route, opener] of list) {
    if (!route.startsWith(only)) continue;
    const matcher = typeof opener === 'string' ? opener : new RegExp(opener.source);
    const where = `[${theme}] dialog ${route} "${matcher}"`;
    try {
      await app.load(dialogPath(paths, route));
      await app.page.until(`!!${button(matcher)}`, { timeout: 10_000, what: 'the button' });
      await app.page.eval(
        `(() => { const b = ${button(matcher)}; b.focus(); window.__opener = b; return true; })()`,
      );
      await app.page.enter();
      await app.page.until('!!document.querySelector("dialog[open]")', {
        timeout: 10_000,
        what: 'the dialog',
      });
      await sleep(200);
      await app.quiet();
      await axe(app.page, where, 'dialog[open]');
      if (
        !(await app.page.eval(
          'document.querySelector("dialog[open]").contains(document.activeElement)',
        ))
      )
        report(where, 'the focus is not in the dialog');
      // Fifteen Tabs stay in a modal dialog (or in the browser's own chrome: the body).
      for (let i = 0; i < 15; i += 1) {
        await app.page.key('Tab', 'Tab', 9);
        const outside = await app.page.eval(`(() => {
          const d = document.querySelector('dialog[open]');
          const a = document.activeElement;
          return !!d && a !== document.body && !d.contains(a) ? a.outerHTML.slice(0, 120) : null;
        })()`);
        if (outside) {
          report(where, `Tab left the dialog for ${outside}`);
          break;
        }
      }
      await app.page.key('Escape', 'Escape', 27);
      await app.page.until('!document.querySelector("dialog[open]")', {
        timeout: 5_000,
        what: 'Escape to close it',
      });
      await sleep(100);
      const back = await app.page.eval(`(() => {
        const to = window.__opener?.isConnected ? window.__opener : document.getElementById('main');
        return document.activeElement === to;
      })()`);
      if (!back) report(where, 'the focus did not come back');
    } catch (error) {
      report(where, String(error));
    }
  }
}

const FOCUSED = `(() => {
  const a = document.activeElement;
  return a ? (a.getAttribute('aria-label') || a.textContent || a.tagName).trim().slice(0, 80) : '';
})()`;

/** Presses Tab until `test` holds of the focused element. */
async function tabTo(page, test, what, limit = 250) {
  for (let i = 0; i < limit; i += 1) {
    if (await page.eval(test)) return i;
    await page.key('Tab', 'Tab', 9);
  }
  throw new Error(
    `${what} was not reached with ${limit} Tabs (focus: ${await page.eval(FOCUSED)})`,
  );
}

const named = (name) =>
  `(document.activeElement?.getAttribute('aria-label') || document.activeElement?.textContent || '').trim() === ${JSON.stringify(name)}`;

async function keyboardRuns(app, paths) {
  const run = async (what, steps) => {
    if (only && !what.includes(only)) return;
    try {
      await steps();
      console.log(`ok keyboard: ${what}`);
    } catch (error) {
      report(`keyboard: ${what}`, String(error));
    }
  };
  const { page } = app;

  await run('the skip link leads to the page', async () => {
    await app.load('/overview');
    await page.key('Tab', 'Tab', 9);
    if (!(await page.eval(named('Skip to content'))))
      throw new Error(`first Tab: ${await page.eval(FOCUSED)}`);
    await page.enter();
    await page.until('document.activeElement === document.getElementById("main")', {
      timeout: 3000,
      what: 'the focus on main',
    });
  });

  await run('a kill switch is engaged without a pointer', async () => {
    await app.load('/fleet/kill-switches');
    await tabTo(page, named('Engage a kill switch'), 'the button');
    await page.enter();
    await page.until('!!document.querySelector("dialog[open]")', { what: 'the dialog' });
    await sleep(150);
    // The scope is a native select with the focus: the arrow keys reach the widest one.
    await tabTo(page, 'document.activeElement?.tagName === "SELECT"', 'the scope', 5);
    for (let i = 0; i < 6 && (await page.eval('document.activeElement.value')) !== 'global'; i += 1)
      await page.key('ArrowDown', 'ArrowDown', 40);
    if ((await page.eval('document.activeElement.value')) !== 'global')
      throw new Error('the arrow keys did not choose the global scope');
    await tabTo(page, 'document.activeElement?.tagName === "TEXTAREA"', 'the reason', 20);
    await page.send('Input.insertText', { text: 'Browser check' });
    await tabTo(page, named('Engage'), 'the Engage button', 20);
    await page.enter();
    await page.until(
      '[...document.querySelectorAll("dialog[open] h2")].some((h) => h.textContent === "Kill switch engaged")',
      { what: 'the engaged switch' },
    );
    await axe(page, 'keyboard: engaged', 'dialog[open]');
    await page.key('Escape', 'Escape', 27);
    await page.until('!document.querySelector("dialog[open]")', { timeout: 5000, what: 'Escape' });
  });

  await run('a table row is opened without a pointer', async () => {
    await app.load('/sessions');
    await tabTo(page, 'document.activeElement?.getAttribute("role") === "grid"', 'the table');
    await page.key('ArrowDown', 'ArrowDown', 40);
    await page.key('ArrowDown', 'ArrowDown', 40);
    await page.enter();
    await page.until('location.pathname.startsWith("/sessions/ses_")', {
      what: 'the session page',
    });
    await page.until('document.activeElement === document.getElementById("main")', {
      timeout: 5000,
      what: 'the focus on the new page',
    });
  });

  await run('tabs move with the arrow keys', async () => {
    const actor = paths.find((p) => p.pattern === '/actors/:id').path;
    await app.load(actor);
    await tabTo(page, 'document.activeElement?.getAttribute("role") === "tab"', 'the tabs');
    const first = await page.eval(FOCUSED);
    await page.key('ArrowRight', 'ArrowRight', 39);
    const second = await page.eval(FOCUSED);
    if (first === second) throw new Error('ArrowRight did not move to the next tab');
    await page.until('document.activeElement?.getAttribute("aria-selected") === "true"', {
      timeout: 3000,
      what: 'the tab selected',
    });
  });
}

let app;
try {
  for (const theme of themes) {
    app = await startMockApp({ theme });
    await app.load('/overview');
    const paths = await pages(app, theme);
    console.log(`[${theme}] ${paths.length} routes looked at`);
    if (dialogs) await dialogRuns(app, theme, paths);
    if (keyboard && theme === themes[0]) await keyboardRuns(app, paths);
    const { exceptions } = await app.page.take();
    for (const e of exceptions) report(`[${theme}] uncaught`, e);
    await app.close();
    app = undefined;
  }
} finally {
  await app?.close();
}
console.log(findings.length === 0 ? 'No finding.' : `${findings.length} finding(s).`);
process.exit(findings.length === 0 ? 0 : 1);
