#!/usr/bin/env node
// Every route of the mock at the widths the console is used at (a laptop, a small laptop, a
// tablet both ways), in a real browser: reports what spills out of the window or is cut without
// saying so, and what a dialog hides. One line per finding; exit status 1 on any.
//
//   npm run layout [-- --only=/fleet] [--sizes=1440x900,768x1024] [--shots=DIR] [--no-dialogs]
//
// Needs a Chrome or Chromium, as `a11y.mjs` does. `--shots` keeps a picture of every page at
// every size, to look at what no rule can judge.

import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { startMockApp, sleep, dialogPath } from './mock-app.mjs';

const args = process.argv.slice(2);
const option = (name) => args.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const only = option('only') ?? '';
const SHOTS = option('shots');
const dialogs = !args.includes('--no-dialogs');
const SIZES = (option('sizes') ?? '1440x900,1280x720,1024x768,768x1024')
  .split(',')
  .map((s) => s.split('x').map(Number));

/** What is wrong with the layout of the page as it stands. */
const CHECK = `(() => {
  const out = [];
  const W = document.documentElement.clientWidth;
  const name = (e) => {
    const cls = typeof e.className === 'string' ? e.className.split(' ')[0] : '';
    const text = (e.getAttribute('aria-label') || e.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 50);
    return e.tagName.toLowerCase() + (cls ? '.' + cls : '') + ' "' + text + '"';
  };
  // Also what a style clips to a pixel for screen readers only (a collapsed sidebar's names).
  const hidden = (e) => !!e.closest('.visually-hidden, [aria-hidden="true"]') || e.getClientRects().length === 0 ||
    (getComputedStyle(e).position === 'absolute' && e.getBoundingClientRect().width <= 1);
  const scrolls = (e) => {
    for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
      const o = getComputedStyle(p).overflowX;
      if (o === 'auto' || o === 'scroll' || o === 'hidden' || o === 'clip') return true;
    }
    return false;
  };
  if (document.documentElement.scrollWidth > W + 1)
    out.push('the page scrolls sideways by ' + (document.documentElement.scrollWidth - W) + ' px');
  const spilled = new Set();
  for (const e of document.querySelectorAll('body *')) {
    if (hidden(e)) continue;
    const r = e.getBoundingClientRect();
    if (r.width > 0 && r.right > W + 1 && !scrolls(e) && !spilled.has(e.parentElement)) {
      spilled.add(e);
      out.push('beyond the window by ' + Math.round(r.right - W) + ' px: ' + name(e));
    } else if (spilled.has(e.parentElement)) spilled.add(e);
    const s = getComputedStyle(e);
    // Text cut off with nothing that says so (an ellipsis says so, a scroll bar gives it back).
    const hasText = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim() !== '');
    if (hasText && e.clientWidth > 0 && e.scrollWidth > e.clientWidth + 1 &&
        (s.overflowX === 'hidden' || s.overflowX === 'clip') && s.textOverflow !== 'ellipsis')
      out.push('cut off without an ellipsis: ' + name(e));
    // A control squeezed to nothing.
    if (/^(BUTTON|A|INPUT|SELECT|TEXTAREA)$/.test(e.tagName) && s.visibility !== 'hidden' &&
        !(e.type === 'checkbox' || e.type === 'radio') && (r.width < 12 || r.height < 12) &&
        !e.classList.contains('visually-hidden') && !/skip/i.test(e.className))
      out.push('a control of ' + Math.round(r.width) + '×' + Math.round(r.height) + ' px: ' + name(e));
    // Text squeezed into a column of letters.
    if (hasText && r.width > 0 && r.width < 24 && e.textContent.trim().length > 6 &&
        r.height > 3 * parseFloat(s.lineHeight || '16'))
      out.push('text squeezed to ' + Math.round(r.width) + ' px: ' + name(e));
  }
  const main = document.querySelector('main');
  if (main && main.getBoundingClientRect().width < Math.min(520, W - 80))
    out.push('the page has only ' + Math.round(main.getBoundingClientRect().width) + ' px');
  // Controls of the top bar lying over each other.
  const top = [...document.querySelectorAll('header button, header a, header select')].filter((e) => !hidden(e));
  for (let i = 0; i < top.length; i += 1)
    for (let j = i + 1; j < top.length; j += 1) {
      const a = top[i].getBoundingClientRect();
      const b = top[j].getBoundingClientRect();
      if (top[i].contains(top[j]) || top[j].contains(top[i])) continue;
      if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1)
        out.push('lying over each other: ' + name(top[i]) + ' and ' + name(top[j]));
    }
  return [...new Set(out)].slice(0, 8);
})()`;

/** A dialog must fit in the window, or scroll inside itself. */
const DIALOG = `(() => {
  const d = document.querySelector('dialog[open]');
  if (!d) return ['no dialog'];
  const out = [];
  const r = d.getBoundingClientRect();
  if (r.left < -1 || r.right > innerWidth + 1 || r.top < -1 || r.bottom > innerHeight + 1)
    out.push('the dialog does not fit: ' + Math.round(r.width) + '×' + Math.round(r.height));
  for (const e of d.querySelectorAll('button, input, select, textarea')) {
    const b = e.getBoundingClientRect();
    if (b.width === 0) continue;
    if (b.right > r.right + 1 || b.left < r.left - 1)
      out.push('outside the dialog: ' + (e.getAttribute('aria-label') || e.textContent || e.tagName).trim().slice(0, 40));
  }
  // Its buttons at the bottom are reachable: in view, or the dialog scrolls to them.
  if (d.scrollHeight > d.clientHeight + 1 && !/auto|scroll/.test(getComputedStyle(d).overflowY)) {
    const scroller = [...d.querySelectorAll('*')].some((e) => /auto|scroll/.test(getComputedStyle(e).overflowY));
    if (!scroller) out.push('taller than the window and nothing scrolls');
  }
  return [...new Set(out)].slice(0, 8);
})()`;

const TABS = `[...document.querySelectorAll('main [role="tab"]')]
  .filter((t) => t.getAttribute('aria-disabled') !== 'true')`;

const findings = [];
const report = (where, what) => {
  findings.push(`${where}: ${what}`);
  console.log(`FAIL ${where}: ${what}`);
};
const shot = async (page, name) => {
  if (SHOTS) await page.screenshot(join(SHOTS, `${name.replace(/[^a-z0-9]+/gi, '_')}.png`));
};

const app = await startMockApp();
try {
  if (SHOTS) await mkdir(SHOTS, { recursive: true });
  await app.load('/overview');
  const paths = (await app.paths()).filter((p) => p.pattern.startsWith(only));
  for (const { pattern, path } of paths) {
    try {
      for (const [w, h] of SIZES) {
        const where = `${w}x${h} ${pattern}`;
        await app.resize(w, h);
        await app.load(path);
        for (const f of await app.page.eval(CHECK)) report(where, f);
        await shot(app.page, where);
        const tabs = await app.page.eval(`${TABS}.length`);
        for (let i = 1; i < tabs; i += 1) {
          const tab = await app.page.eval(
            `(() => { const t = ${TABS}[${i}]; t.click(); return t.textContent; })()`,
          );
          await app.quiet();
          for (const f of await app.page.eval(CHECK)) report(`${where} [${tab}]`, f);
          await shot(app.page, `${where} ${tab}`);
        }
      }
    } catch (error) {
      report(pattern, String(error));
    }
  }
  console.log(`${paths.length} routes at ${SIZES.map((s) => s.join('x')).join(', ')}`);

  if (dialogs) {
    const list = await app.page.eval(`(async () => {
      const { DIALOGS } = await import('/src/test/dialogs.ts');
      return DIALOGS.map(([route, opener]) => [route, opener instanceof RegExp ? { source: opener.source } : opener]);
    })()`);
    // The narrowest and the lowest of the sizes.
    const narrow = SIZES.reduce((a, b) => (b[0] < a[0] ? b : a));
    const low = SIZES.reduce((a, b) => (b[1] < a[1] ? b : a));
    for (const [w, h] of new Set([narrow, low])) {
      await app.resize(w, h);
      for (const [route, opener] of list) {
        if (!route.startsWith(only)) continue;
        const where = `${w}x${h} dialog ${route} ${typeof opener === 'string' ? opener : opener.source}`;
        const wanted =
          typeof opener === 'string'
            ? JSON.stringify(opener)
            : `new RegExp(${JSON.stringify(opener.source)})`;
        const find = `(() => {
          const wanted = ${wanted};
          const name = (b) => (b.getAttribute('aria-label') || b.textContent).trim();
          return [...document.querySelectorAll('main button')].find((b) => !b.disabled &&
            (typeof wanted === 'string' ? name(b) === wanted : wanted.test(name(b))));
        })()`;
        try {
          await app.load(dialogPath(paths, route));
          await app.page.until(`!!${find}`, { timeout: 10_000, what: 'the button' });
          await app.page.eval(`${find}.click()`);
          await app.page.until('!!document.querySelector("dialog[open]")', {
            timeout: 10_000,
            what: 'the dialog',
          });
          await sleep(200);
          await app.quiet();
          for (const f of await app.page.eval(DIALOG)) report(where, f);
          await shot(app.page, where);
        } catch (error) {
          report(where, String(error));
        }
      }
    }
    console.log(`${list.filter(([route]) => route.startsWith(only)).length} dialogs looked at`);
  }
  const { exceptions } = await app.page.take();
  for (const e of exceptions) report('uncaught', e);
} finally {
  await app.close();
}
console.log(findings.length === 0 ? 'No finding.' : `${findings.length} finding(s).`);
process.exit(findings.length === 0 ? 0 : 1);
