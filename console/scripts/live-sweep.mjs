#!/usr/bin/env node
// Opens every route of the console in a headless Chrome, signed in through the provider as each
// role, against a running API (the local demo: deploy/dev/demo, `demo.sh up` and `console.sh`),
// and reports what breaks. One line per page; exit status 1 on any finding.
//
//   node scripts/live-sweep.mjs [admin,analyst,viewer,auditor] [--only=/admin] [--no-links]
//
// Environment: RSH_SWEEP_CONSOLE (http://127.0.0.1:5173), RSH_SWEEP_API (http://127.0.0.1:8081),
// RSH_LIVE_API_KEY_FILE (../deploy/dev/.run/api-key, used to find identifiers for detail pages),
// RSH_SWEEP_PASSWORD (the demo's public one), RSH_SWEEP_CHROME (the installed Chrome),
// RSH_SWEEP_SHOTS (a directory: a screenshot of each failing page), RSH_SWEEP_REPORT (a JSON
// file with everything seen). Loopback only. Reads only: it changes nothing on the server.

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { Browser, CHROME, chromeAvailable } from './live-browser.mjs';
import { loadConsole, loopback, apiReader, OPERATION_OF } from './live-app.mjs';

const CONSOLE = loopback(process.env.RSH_SWEEP_CONSOLE ?? 'http://127.0.0.1:5173');
const API = loopback(process.env.RSH_SWEEP_API ?? 'http://127.0.0.1:8081');
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const KEY_FILE = process.env.RSH_LIVE_API_KEY_FILE ?? join(ROOT, '../deploy/dev/.run/api-key');
const PASSWORD = process.env.RSH_SWEEP_PASSWORD ?? 'rshoney-dev-only';
const SHOTS = process.env.RSH_SWEEP_SHOTS;
const REPORT = process.env.RSH_SWEEP_REPORT;

const args = process.argv.slice(2);
const roles = (args.find((a) => !a.startsWith('--')) ?? 'admin,analyst,viewer,auditor').split(',');
const only = args.find((a) => a.startsWith('--only='))?.slice('--only='.length) ?? '';
const followLinks = !args.includes('--no-links');

/**
 * What may be seen without being a finding, each with its reason. `match` is tested against the
 * finding's text.
 */
const ALLOWED = [
  {
    match: /^http 404 getProfileDiff not_found no such diff/,
    reason: 'the lab has compared no version of the demo profile: the tab says so',
  },
  {
    match: /^http 404 getAlertRule not_found no such alert_rule/,
    reason: 'the demo’s alerts name rules of the workers’ own file: the rule page says so',
  },
];

/** Routes that are not visited like the others, with the reason. */
const SKIPPED = { '/sign-in': 'every run signs in through it', '/*': 'the not-found page' };

/** Where the identifier of a detail route comes from: a list of the API and the row's field. */
const IDS = {
  '/alerting/alerts/:id': ['/api/v1/alerts'],
  '/alerting/rules/:id': ['/api/v1/detection/rules'],
  '/alerting/drafts/:id': ['/api/v1/detection/drafts'],
  '/sessions/:id': ['/api/v1/sessions'],
  '/actors/campaigns/:id': ['/api/v1/campaigns'],
  '/actors/:id': ['/api/v1/actors'],
  '/artifacts/:sha256': ['/api/v1/artifacts', 'sha256'],
  '/cases/:id': ['/api/v1/cases'],
  '/exploits/novelty/:id': ['/api/v1/novelty'],
  '/exploits/:vuln': ['/api/v1/exploits', 'vuln'],
  '/credentials/attempts/:id': ['/api/v1/credentials/attempts'],
  '/credentials/validity/:id': ['/api/v1/credentials/validity-checks'],
  '/sharing/feeds/:id': ['/api/v1/feeds'],
  '/sharing/disclosures/:id': ['/api/v1/disclosures'],
  '/reports/:id': ['/api/v1/reports'],
  '/honeytokens/:id': ['/api/v1/honeytokens'],
  '/fleet/decoys/:id': ['/api/v1/decoys'],
  '/fleet/kill-switches/:id': ['/api/v1/kill-switches'],
  '/fleet/sensors/:id': ['/api/v1/sensors'],
  '/fleet/farm-nodes/:id': ['/api/v1/farm-nodes'],
  '/fleet/twin-pools/:id': ['/api/v1/twin-pools'],
  '/fleet/personas/:id': ['/api/v1/personas'],
  '/fleet/profile-versions/:id': ['/api/v1/profile-versions'],
  '/fleet/templates/:id': ['/api/v1/fleet/templates', 'name'],
  '/world/personas/:id': ['/api/v1/personas'],
  '/world/:id': ['/api/v1/worlds'],
  '/profiles/:name': ['/api/v1/profiles', 'name'],
  '/admin/approvals/:id': ['/api/v1/approvals'],
  '/admin/changes/:id': ['/api/v1/admin/changes'],
  '/admin/api-keys/:id': ['/api/v1/admin/api-keys'],
  '/admin/audit/:id': ['/api/v1/admin/audit'],
  '/admin/grants/:id': ['/api/v1/admin/grants'],
  '/admin/integrations/:id': ['/api/v1/admin/integrations'],
  '/admin/licences/:id': ['/api/v1/admin/licences'],
  '/admin/backups/:id': ['/api/v1/admin/backups'],
};

/** Views opened by the URL only (tabs are found on the page and clicked). */
const VIEWS = {
  '/alerting/rules': ['?new=1'],
  '/fleet/kill-switches': ['?engage=decoy'],
};

/** Detail routes also asked for a record that does not exist: the page must say so. */
const MISSING = [
  '/sessions/:id',
  '/alerting/alerts/:id',
  '/artifacts/:sha256',
  '/cases/:id',
  '/actors/:id',
];

/** `id` with its last character changed: the right shape (the API checks it), naming nothing. */
const another = (id) => `${id.slice(0, -1)}${id.endsWith('7') ? '8' : '7'}`;

const DESCRIBE = `(() => {
  const main = document.querySelector('main') ?? document.body;
  const text = main.innerText;
  const clean = (e) => e.innerText.replace(/\\s+/g, ' ').trim().slice(0, 240);
  const visible = (e) => e.getClientRects().length > 0;
  const odd = /(?<![\\w./=-])(undefined|NaN|Invalid Date|Infinity|\\[object Object\\])(?![\\w/=-])/g;
  return {
    title: document.querySelector('main h1')?.innerText ?? '',
    alerts: [...main.querySelectorAll('[role="alert"]:not([class*="_banner_"])')]
      .filter(visible).map(clean).filter(Boolean),
    notices: [...main.querySelectorAll('[role="alert"][class*="_banner_"]')]
      .filter(visible).map(clean),
    unavailable: [...main.querySelectorAll('[data-unavailable]')].map(clean),
    empty: [...main.querySelectorAll('[class*="_state_"]:not([role])')].filter(visible).map(clean),
    rows: main.querySelectorAll('tbody tr').length,
    odd: [...text.matchAll(odd)].slice(0, 5)
      .map((m) => text.slice(Math.max(0, m.index - 60), m.index + 40).replace(/\\s+/g, ' ')),
    links: [...document.querySelectorAll('a[href^="/"]')].map((a) => a.getAttribute('href')),
    tabs: [...main.querySelectorAll('[role="tab"]:not([disabled])')].map((t) => t.id),
    length: text.length,
  };
})()`;

/** A route pattern as a regular expression over a path without its query. */
const matcher = (pattern) => new RegExp(`^${pattern.replace(/:[a-z0-9_]+/gi, '[^/]+')}$`, 'i');

async function main() {
  if (!chromeAvailable()) {
    process.stdout.write(`skipped: no Chrome at ${CHROME} (set RSH_SWEEP_CHROME)\n`);
    return 0;
  }
  const key = (await readFile(KEY_FILE, 'utf8')).trim();
  const app = await loadConsole();
  const api = apiReader(API, key);
  const routes = app.routes.filter((r) => !(r in SKIPPED) && r.includes(only));
  if (SHOTS) await mkdir(SHOTS, { recursive: true });

  // Identifiers first, read once with the development key.
  const targets = [];
  const unswept = [];
  for (const route of routes) {
    if (!route.includes(':')) {
      targets.push({ route, path: route });
      for (const view of VIEWS[route] ?? []) targets.push({ route, path: route + view });
      continue;
    }
    const source = IDS[route];
    if (!source) {
      unswept.push(`${route}: the sweep has no source of identifiers for this route`);
      continue;
    }
    const [list, field = 'id'] = source;
    const items = await api.items(list);
    const picks = route === '/sessions/:id' ? onePerProtocol(items) : items.slice(0, 1);
    const at = (id) => route.replace(/:[a-z0-9_]+/i, encodeURIComponent(id));
    for (const item of picks) targets.push({ route, path: at(item[field]) });
    if (picks.length === 0) targets.push({ route, path: null, why: `${list} lists nothing` });
    else if (MISSING.includes(route))
      targets.push({ route, path: at(another(picks[0][field])), missing: true });
  }

  const browser = await Browser.launch();
  const results = [];
  try {
    for (const role of roles) results.push(...(await sweepRole(browser, app, role, targets)));
  } finally {
    await browser.close();
  }

  let findings = unswept.length;
  for (const line of unswept) process.stdout.write(`FAIL  -        ${line}\n`);
  for (const r of results) findings += r.findings.length;
  const failed = results.filter((r) => r.findings.length > 0).length;
  process.stdout.write(
    `\n${results.length} pages, ${failed} with findings, ${findings} findings in all\n`,
  );
  if (REPORT) await writeFile(REPORT, JSON.stringify({ results, unswept }, null, 1));
  return findings === 0 ? 0 : 1;
}

function onePerProtocol(items) {
  const seen = new Map();
  for (const item of items) if (!seen.has(item.protocol)) seen.set(item.protocol, item);
  return [...seen.values()];
}

async function sweepRole(browser, app, role, targets) {
  let problems = [];
  const page = await browser.newPage({
    onAnswer: (answer) => {
      const id = OPERATION_OF(app.operations, answer.method, new URL(answer.url).pathname);
      if (!id || answer.status >= 300) return;
      const wrong = app.validator.response(id, answer.status, answer.body);
      if (wrong.length > 0) problems.push(`contract ${id}: ${wrong.slice(0, 3).join('; ')}`);
    },
  });
  const email = `${role}@rsh-dev.test`;
  await page.signIn(CONSOLE, email, PASSWORD);

  const results = [];
  const visited = new Set();
  const links = new Set();
  const tabbed = new Set();

  const visit = async (target, tab = null, open = true) => {
    const name = tab ? `${target.path} [${tab.replace(/^.*-tab-/, '')}]` : target.path;
    if (open) problems = [];
    if (open && tab) await page.click(`[id="${tab}"]`);
    else if (open) await page.route(target.path);
    const stuck = await page.settle();
    const seen = await page.take();
    const view = await page.eval(DESCRIBE);
    for (const link of view.links) links.add(link);
    const { findings, notes, reads } = judge(app, target, seen, view, stuck);
    findings.push(...problems);
    const kept = [];
    for (const finding of findings) {
      const allowed = ALLOWED.find((a) => a.match.test(finding));
      if (allowed) notes.push(`allowed (${allowed.reason}): ${finding.slice(0, 60)}`);
      else kept.push(finding);
    }
    results.push({ role, path: name, findings: kept, notes, reads, title: view.title });
    const status = kept.length > 0 ? 'FAIL' : 'ok  ';
    const extra = [...kept, ...notes].join(' | ');
    process.stdout.write(
      `${status}  ${role.padEnd(8)} ${name}  (${reads})${extra && `  ${extra}`}\n`,
    );
    if (kept.length > 0 && SHOTS)
      await page.screenshot(
        join(SHOTS, `${role}${name.replace(/[^a-z0-9]+/gi, '_').slice(0, 80)}.png`),
      );
    return view;
  };

  const sweep = async (target) => {
    if (!target.path) {
      process.stdout.write(`skip  ${role.padEnd(8)} ${target.route}  (${target.why})\n`);
      return;
    }
    visited.add(target.path);
    const view = await visit(target);
    // The tabs of a route once: the second session of another protocol has other tabs.
    for (const tab of view.tabs.slice(1)) {
      const seenKey = `${target.path}|${tab}`;
      if (!tabbed.has(seenKey)) {
        tabbed.add(seenKey);
        await visit(target, tab);
      }
    }
  };

  // Where signing in lands: judged as it is, before anything it read is cached.
  await visit({ route: '/overview', path: '/overview after sign-in' }, null, false);

  for (const target of targets) await sweep(target);

  // What the pages link to, with real identifiers: two of each route not visited yet.
  if (followLinks && !only) {
    const count = new Map();
    for (const link of [...links]) {
      const path = link.split('?')[0];
      const route = app.routes.find((r) => r.includes(':') && matcher(r).test(path));
      if (!route || visited.has(path) || visited.has(link)) continue;
      if ((count.get(route) ?? 0) >= 2) continue;
      count.set(route, (count.get(route) ?? 0) + 1);
      visited.add(link);
      await visit({ route, path: link });
    }
  }
  await page.close();
  return results;
}

/** Turns what a page said and asked into findings and notes. */
function judge(app, target, seen, view, stuck) {
  const findings = [];
  const notes = [];
  const counts = new Map();
  let reads = 0;
  const refusals = [];
  for (const request of seen.requests) {
    const url = new URL(request.url, CONSOLE);
    if (!url.pathname.startsWith('/api/')) continue;
    reads += 1;
    const key = `${request.method} ${url.pathname}${url.search}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
    const id = OPERATION_OF(app.operations, request.method, url.pathname) ?? url.pathname;
    if (url.origin !== new URL(CONSOLE).origin) findings.push(`request to ${url.origin}`);
    if (request.failed) findings.push(`request failed ${id}: ${request.failed}`);
    if (request.status === null && !request.failed) continue;
    if (request.status >= 400) {
      const code = request.body?.code ?? '';
      const text = `http ${request.status} ${id} ${code} ${(request.body?.detail ?? '').slice(0, 120)}`;
      if (request.status === 501 && code === 'not_configured') notes.push(`not configured: ${id}`);
      else if (target.missing && request.status === 404) refusals.push(text);
      else findings.push(text.trim());
    }
  }
  for (const [key, n] of counts) if (n >= 8) findings.push(`asked ${n} times: ${key}`);
  for (const e of seen.exceptions) findings.push(`exception: ${e}`);
  for (const line of seen.console) {
    // Chrome's own echo of an answer already counted above.
    if (/Failed to load resource/.test(line)) continue;
    findings.push(`console ${line}`);
  }
  for (const alert of view.alerts) {
    if (target.missing && /not found|no such|does not exist/i.test(alert)) continue;
    findings.push(`alert: ${alert}`);
  }
  for (const text of view.odd) findings.push(`odd text: …${text}…`);
  if (stuck)
    findings.push(
      `still loading after 15 s (${stuck.busy} placeholders, ${stuck.pending.length} requests)`,
    );
  if (/No page at this address/.test(view.empty.join(' ')))
    findings.push('no page at this address');
  if (view.length < 20) findings.push(`empty page (${view.length} characters)`);
  if (target.missing && refusals.length > 0 && view.alerts.length + view.empty.length === 0)
    findings.push('a record that does not exist is not reported as such');
  const listed = seen.requests
    .filter((r) => r.status === 200 && Array.isArray(r.body?.items) && r.body.items.length > 0)
    .map(
      (r) =>
        `${OPERATION_OF(app.operations, r.method, new URL(r.url).pathname)}=${r.body.items.length}`,
    );
  if (view.empty.length > 0)
    notes.push(
      `says: ${view.empty.join(' / ').slice(0, 160)}${
        view.rows === 0 && listed.length > 0 ? ` (lists answered: ${listed.join(', ')})` : ''
      }`,
    );
  for (const u of view.unavailable) notes.push(`unavailable: ${u.slice(0, 120)}`);
  for (const n of view.notices) notes.push(`notice: ${n.slice(0, 120)}`);
  return { findings: [...new Set(findings)], notes: [...new Set(notes)], reads };
}

process.exitCode = await main().catch((error) => {
  process.stderr.write(`${error.stack ?? error}\n`);
  return 2;
});
