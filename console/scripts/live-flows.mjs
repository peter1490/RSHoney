#!/usr/bin/env node
// The flows an analyst uses, clicked through in a headless Chrome against the local demo
// (deploy/dev/demo: `demo.sh up`, `demo.sh attack`, `console.sh`) and checked through the API.
// It CHANGES the demo: it acknowledges an alert, opens a case, holds and releases it, produces a
// report, and engages then releases a kill switch on a demo decoy. Run it on a demo you own.
//
//   node scripts/live-flows.mjs [name-of-a-flow …]
//
// Environment: as `live-sweep.mjs`, plus RSH_SWEEP_HTTP_PORT (the demo's web decoy, 28080).

import { createHash } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Browser, CHROME, chromeAvailable, sleep } from './live-browser.mjs';
import { apiReader, loadConsole, loopback, OPERATION_OF } from './live-app.mjs';

const CONSOLE = loopback(process.env.RSH_SWEEP_CONSOLE ?? 'http://127.0.0.1:5173');
const API = loopback(process.env.RSH_SWEEP_API ?? 'http://127.0.0.1:8081');
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const KEY_FILE = process.env.RSH_LIVE_API_KEY_FILE ?? join(ROOT, '../deploy/dev/.run/api-key');
const PASSWORD = process.env.RSH_SWEEP_PASSWORD ?? 'rshoney-dev-only';
const HTTP_PORT = Number(process.env.RSH_SWEEP_HTTP_PORT ?? 28080);

const wanted = process.argv.slice(2);
const results = [];

function check(condition, what) {
  if (!condition) throw new Error(what);
}

/** Opens the first row of a list by a cell of it that holds no link and no control of its own. */
async function openFirstRow(page) {
  await page.until(
    `(() => {
      const cell = [...document.querySelectorAll('main [role="grid"] tr[aria-rowindex="2"] td')]
        .find((c) => c.innerText.trim() && !c.querySelector('a, button, input, label'));
      cell?.setAttribute('data-flow', 'row');
      return !!cell;
    })()`,
    { what: 'a row in the list' },
  );
  await page.click('main [data-flow="row"]');
}

/** Retries an API reading until it satisfies `ok`, for what the server does in the background. */
async function eventually(read, ok, what, timeout = 30_000) {
  const end = Date.now() + timeout;
  for (;;) {
    const value = await read();
    if (ok(value)) return value;
    if (Date.now() > end) throw new Error(`timed out: ${what} (${JSON.stringify(value)})`);
    await sleep(500);
  }
}

const listens = (port) =>
  new Promise((resolve) => {
    const socket = connect({ host: '127.0.0.1', port });
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => resolve(false));
  });

async function main() {
  if (!chromeAvailable()) {
    process.stdout.write(`skipped: no Chrome at ${CHROME} (set RSH_SWEEP_CHROME)\n`);
    return 0;
  }
  const app = await loadConsole();
  const api = apiReader(API, (await readFile(KEY_FILE, 'utf8')).trim());
  const downloads = await mkdtemp(join(tmpdir(), 'rsh-flows-'));
  const browser = await Browser.launch();
  const pages = new Map();
  const contract = [];

  /** The signed-in page of one person, made on first use. */
  const as = async (name) => {
    let page = pages.get(name);
    if (!page) {
      page = await browser.newPage({
        onAnswer: (answer) => {
          const id = OPERATION_OF(app.operations, answer.method, new URL(answer.url).pathname);
          if (!id || answer.status >= 300) return;
          const wrong = app.validator.response(id, answer.status, answer.body);
          if (wrong.length > 0) contract.push(`${id}: ${wrong.slice(0, 2).join('; ')}`);
        },
      });
      await page.signIn(CONSOLE, `${name}@rsh-dev.test`, PASSWORD);
      await page.downloadsTo(downloads);
      await page.settle();
      pages.set(name, page);
    }
    return page;
  };

  const open = async (page, path) => {
    await page.route(path);
    const stuck = await page.settle();
    check(stuck === null, `${path} is still loading ${JSON.stringify(stuck)}`);
  };
  const text = (page) => page.eval('document.querySelector("main").innerText');
  const says = (page, needle, what = needle) =>
    page.until(`document.querySelector("main").innerText.includes(${JSON.stringify(needle)})`, {
      what,
    });
  const toast = (page, needle) =>
    page.until(`document.body.innerText.includes(${JSON.stringify(needle)})`, {
      what: `the notice "${needle}"`,
    });
  /** A button or a link of the page, or of the open dialog, by its words. */
  const press = (page, label, scopes = ['main']) =>
    page.click(scopes.flatMap((in_) => [`${in_} button`, `${in_} a`]).join(', '), label);
  const inDialog = (page, label) => press(page, label, ['dialog[open]']);
  const pathOf = (page) => page.eval('location.pathname');

  const flow = async (name, run) => {
    if (wanted.length > 0 && !wanted.includes(name)) return;
    contract.length = 0;
    for (const page of pages.values()) await page.take();
    let failure = null;
    let detail = '';
    try {
      detail = (await run()) ?? '';
    } catch (error) {
      failure = error.message;
    }
    const noise = [];
    for (const page of pages.values()) {
      const seen = await page.take();
      noise.push(...seen.exceptions.map((e) => `exception: ${e}`));
      noise.push(...seen.console.filter((l) => !l.includes('Failed to load resource')));
      for (const r of seen.requests)
        if (r.status >= 400 && r.body?.code !== 'not_configured')
          noise.push(
            `http ${r.status} ${r.method} ${new URL(r.url).pathname} ${r.body?.code ?? ''} ${(r.body?.detail ?? '').slice(0, 100)}`,
          );
    }
    noise.push(...contract.map((c) => `contract ${c}`));
    const ok = failure === null && noise.length === 0;
    results.push({ name, ok });
    process.stdout.write(
      `${ok ? 'ok  ' : 'FAIL'}  ${name.padEnd(12)} ${failure ?? detail}${
        noise.length > 0 ? `  [${[...new Set(noise)].join(' | ')}]` : ''
      }\n`,
    );
    if (failure)
      for (const [who, page] of pages)
        await page.screenshot(join(downloads, `${name}-${who}.png`)).catch(() => {});
  };

  let sshSession = null;
  let caseId = null;

  await flow('sessions', async () => {
    const page = await as('analyst');
    await open(page, '/sessions');
    await page.type('main input[role="combobox"]', 'protocol:ssh');
    await page.enter();
    await page.until('location.search.includes("q=protocol")', { what: 'the query in the URL' });
    await page.settle();
    const expected = await api.items('/api/v1/sessions?q=protocol%3Assh');
    check(expected.length > 0, 'the API has no SSH session');
    const count =
      'document.querySelectorAll(\'main [role="grid"] tr[aria-rowindex]:not([aria-rowindex="1"])\').length';
    await page.until(`${count} === ${expected.length}`, {
      what: `${expected.length} rows for the SSH sessions of the API`,
    });
    const rows = expected.length;
    await openFirstRow(page);
    await page.until('/^\\/sessions\\/ses_/.test(location.pathname)', { what: 'the session page' });
    await page.settle();
    sshSession = (await pathOf(page)).split('/')[2];
    return `filtered to ${rows} SSH sessions, opened ${sshSession}`;
  });

  await flow('replay', async () => {
    const page = await as('analyst');
    // The session with the shell commands: the one with a command in its replay.
    const sessions = await api.items('/api/v1/sessions?q=protocol%3Assh');
    let target = null;
    for (const s of sessions) {
      const { body } = await api.get(`/api/v1/sessions/${s.id}/replay?kind=terminal`);
      if ((body?.frames?.length ?? 0) > 0) {
        target = s.id;
        break;
      }
    }
    check(target, 'no SSH session has a terminal stream');
    sshSession = target;
    await open(page, `/sessions/${target}`);
    check((await text(page)).includes('Timeline'), 'no timeline');
    await page.click('main [role="tab"]', 'Terminal replay');
    check((await page.settle()) === null, 'the replay is still loading');
    check(!(await text(page)).includes('Request failed'), 'the replay failed');
    await page.click('main [role="tabpanel"] button', 'Play').catch(() => {});
    await sleep(1500);
    const shown = await page.eval('document.querySelector(\'main [role="tabpanel"]\').innerText');
    return `terminal replay of ${target}: ${shown.replace(/\s+/g, ' ').slice(0, 90)}`;
  });

  await flow('evidence', async () => {
    const page = await as('analyst');
    const sessions = await api.items('/api/v1/sessions');
    const plain = sessions.find((s) => s.capture_sha256 && !s.credential_count);
    const held = sessions.find((s) => s.capture_sha256 && s.credential_count > 0);
    check(plain && held, 'the demo has no recorded session with and without a credential');

    await open(page, `/sessions/${plain.id}?tab=evidence`);
    let before = new Set(await readdir(downloads));
    const save = async (label, matching) => {
      await press(page, label);
      const name = await eventually(
        async () =>
          (await readdir(downloads)).find((n) => !before.has(n) && matching.test(n)) ?? null,
        (n) => n !== null,
        `a download matching ${matching}`,
      );
      await sleep(300);
      before = new Set(await readdir(downloads));
      const file = await readFile(join(downloads, name));
      return { file, digest: createHash('sha256').update(file).digest('hex') };
    };
    const capture = await save('Packet capture', /\.pcapng$/);
    check(capture.file.readUInt32LE(0) === 0x0a0d0d0a, 'the capture is not a pcapng file');
    check((await text(page)).includes(capture.digest), 'the capture is not the digest shown');
    const manifest = await save('Recording manifest', /manifest\.json$/);
    check(manifest.digest === plain.capture_sha256, 'the manifest is not the session’s digest');

    await open(page, `/sessions/${held.id}?tab=evidence`);
    await says(page, 'Withheld: it records a session that holds a credential');
    check(
      await page.eval(
        '[...document.querySelectorAll("main button")].find((b) => b.innerText.includes("Packet capture")).disabled',
      ),
      'the capture of a session with a credential is offered',
    );
    return `capture of ${capture.file.length} bytes and its manifest; withheld with a credential`;
  });

  await flow('alert', async () => {
    const page = await as('analyst');
    // Only an open alert can be acknowledged: an earlier run may have taken the newest.
    await open(page, '/alerting?q=status%3Aopen');
    await openFirstRow(page);
    await page.until('location.pathname.startsWith("/alerting/alerts/")', { what: 'the alert' });
    await page.settle();
    const id = (await pathOf(page)).split('/')[3];
    await press(page, 'Acknowledge');
    await toast(page, 'Alert acknowledged');
    const { body } = await api.get(`/api/v1/alerts/${id}`);
    check(body.status === 'acknowledged', `the API says ${body.status}`);
    await page.settle();
    await says(page, 'Acknowledged');
    return `${id} acknowledged`;
  });

  await flow('case', async () => {
    const page = await as('analyst');
    check(sshSession, 'no session from the earlier flow');
    await open(page, `/sessions/${sshSession}`);
    await page.click('main [role="tab"]', 'Evidence');
    await page.settle();
    await press(page, 'Add to a case');
    await page.until('location.search.includes("attach=")', { what: 'the case list' });
    await page.settle();
    await press(page, 'Open a case');
    await page.type('dialog[open] input', 'Live flow: SSH shell on a decoy');
    await inDialog(page, 'Open case');
    await page.until('/^\\/cases\\/cas/.test(location.pathname)', { what: 'the new case' });
    await page.settle();
    caseId = (await pathOf(page)).split('/')[2];
    const items = async () => (await api.get(`/api/v1/cases/${caseId}`)).body.items ?? [];
    if (!(await items()).some((i) => i.ref_id === sshSession)) {
      await page.click('main form[aria-label="Attach an item"] button', 'Attach');
      await eventually(
        items,
        (list) => list.some((i) => i.ref_id === sshSession),
        'the attachment',
      );
    }
    await page.settle();
    // An alert of the list, attached from its own page's link to the case.
    const alert = (await api.items('/api/v1/alerts'))[0];
    await open(page, `/cases/${caseId}?attach=${encodeURIComponent(`alert:${alert.id}`)}`);
    await press(page, 'Attach alert');
    await eventually(items, (list) => list.some((i) => i.ref_id === alert.id), 'the alert');
    await page.settle();
    await page.click('main [role="tab"]', 'Timeline');
    check((await page.settle()) === null, 'the case timeline is still loading');
    return `${caseId} with a session and an alert`;
  });

  await flow('hold', async () => {
    const analyst = await as('analyst');
    check(caseId, 'no case from the earlier flow');
    const state = async () => (await api.get(`/api/v1/cases/${caseId}`)).body;
    await open(analyst, `/cases/${caseId}`);
    const admin = await as('admin');
    const holder = (await analyst.eval(
      '[...document.querySelectorAll("main button")].some((b) => b.innerText.includes("Put on legal hold") && !b.disabled)',
    ))
      ? analyst
      : admin;
    if (holder === admin) await open(admin, `/cases/${caseId}`);
    await press(holder, 'Put on legal hold');
    await holder.type('dialog[open] textarea', 'Live flow: keep the evidence of this session.');
    await inDialog(holder, 'Put on hold');
    await eventually(state, (c) => !!c.legal_hold, 'the hold');
    await says(holder, 'On hold since');
    await open(admin, `/cases/${caseId}`);
    await press(admin, 'Request to lift the hold');
    await admin.type('dialog[open] textarea', 'Live flow: the hold was a test.');
    await inDialog(admin, 'Request release');
    await admin.until('location.pathname.startsWith("/admin/changes/")', { what: 'the request' });
    const change = await pathOf(admin);
    const second = await as('admin2');
    await open(second, change);
    await press(second, 'Approve');
    await inDialog(second, 'Approve');
    await toast(second, 'Approved');
    await second.settle();
    await press(second, 'Execute');
    await inDialog(second, 'Execute');
    await eventually(state, (c) => !c.legal_hold, 'the release');
    await open(analyst, `/cases/${caseId}`);
    await says(analyst, 'Not on hold');
    return `held by ${holder === admin ? 'admin' : 'analyst'}, lifted by two admins`;
  });

  await flow('artifact', async () => {
    const page = await as('analyst');
    await open(page, '/artifacts');
    await openFirstRow(page);
    await page.until('/^\\/artifacts\\/[0-9a-f]{64}/.test(location.pathname)', {
      what: 'the artifact',
    });
    await page.settle();
    const tabs = await page.eval(
      '[...document.querySelectorAll(\'main [role="tab"]\')].map((t) => t.id)',
    );
    for (const tab of tabs) {
      await page.click(`[id="${tab}"]`);
      check((await page.settle()) === null, `${tab} is still loading`);
    }
    return `${(await pathOf(page)).slice(11, 27)}…, ${tabs.length} tabs`;
  });

  await flow('report', async () => {
    // Producing a report takes `intel.write`: the analyst's button is disabled, by design.
    const page = await as('intel');
    await open(page, '/reports');
    await press(page, 'Produce a report');
    await inDialog(page, 'Request the report');
    await page.until('/^\\/reports\\/[a-z]+_/.test(location.pathname)', { what: 'the report' });
    const id = (await pathOf(page)).split('/')[2];
    const report = await eventually(
      async () => (await api.get(`/api/v1/reports/${id}`)).body,
      (r) => !['queued', 'running', 'pending'].includes(r.status?.state),
      'the rendering',
      60_000,
    );
    check(report.status?.state === 'ready', `the report is ${JSON.stringify(report.status)}`);
    await page.until(
      '[...document.querySelectorAll("main button")].some((b) => b.innerText.includes("Download the report") && !b.disabled)',
      { what: 'the download button' },
    );
    const before = new Set(await readdir(downloads));
    await press(page, 'Download the report');
    const name = await eventually(
      async () =>
        (await readdir(downloads)).find((n) => !before.has(n) && !n.endsWith('.crdownload')) ??
        null,
      (n) => n !== null,
      'the report file',
    );
    await sleep(300);
    const file = await readFile(join(downloads, name));
    check(file.length > 0, 'the file is empty');
    return `${id}: ${name} (${file.length} bytes)`;
  });

  await flow('retention', async () => {
    const page = await as('admin');
    await open(page, '/admin/retention');
    const shown = (await text(page)).replace(/\s+/g, ' ');
    check(!shown.includes('Request failed'), 'the page shows a failure');
    return shown.slice(0, 160);
  });

  await flow('killswitch', async () => {
    const admin = await as('admin');
    const decoys = await api.items('/api/v1/decoys');
    let web = null;
    for (const d of decoys)
      if ((d.spec?.surfaces ?? []).some((s) => s.port === 80 || s.port === 443)) web = d;
    web ??= decoys.find((d) => /web/i.test(d.spec?.name ?? '')) ?? decoys[0];
    check(web, 'no decoy');
    check(await listens(HTTP_PORT), `the web decoy does not listen on ${HTTP_PORT} before`);
    await open(admin, `/fleet/kill-switches?engage=decoy&target=${web.id}`);
    await admin.type('dialog[open] textarea', 'Live flow: stop the web decoy.');
    await inDialog(admin, 'Engage');
    await eventually(
      () => listens(HTTP_PORT),
      (up) => !up,
      'the decoy stops listening',
    );
    const engaged = (await api.items('/api/v1/kill-switches')).find(
      (k) => !k.released_at && JSON.stringify(k).includes(web.id),
    );
    check(engaged, 'the API lists no engaged switch for the decoy');
    await inDialog(admin, 'Close').catch(() => {});
    await open(admin, `/fleet/kill-switches/${engaged.id}`);
    await says(admin, 'Release');
    // The release card of the page, not another card's request.
    await admin.eval(`[...document.querySelectorAll('main section[aria-labelledby]')]
      .find((s) => document.getElementById(s.getAttribute('aria-labelledby'))?.innerText.trim() === 'Release')
      ?.setAttribute('data-flow', 'release')`);
    await admin.type('[data-flow="release"] textarea', 'Live flow: the stop was a test.');
    await press(admin, 'Request approval', ['[data-flow="release"]']);
    const approval = await eventually(
      async () =>
        (await api.items('/api/v1/approvals')).find(
          (a) => a.kind === 'killswitch.release' && JSON.stringify(a).includes(engaged.id),
        ) ?? null,
      (a) => a !== null,
      'the release request',
    );
    const second = await as('admin2');
    await open(second, `/admin/approvals/${approval.id}`);
    await press(second, 'Approve');
    await inDialog(second, 'Approve');
    await toast(second, 'Approved');
    await second.settle();
    check(!(await listens(HTTP_PORT)), 'an approval alone released the decoy');
    await press(second, 'Execute');
    await inDialog(second, 'Execute');
    await eventually(
      () => listens(HTTP_PORT),
      (up) => up,
      'the decoy listens again',
      60_000,
    );
    await open(admin, '/fleet/kill-switches');
    return `${engaged.id} on ${web.id}: stopped, released by two people, listening again`;
  });

  for (const page of pages.values()) await page.close().catch(() => {});
  await browser.close();
  const failed = results.filter((r) => !r.ok).length;
  process.stdout.write(`\n${results.length} flows, ${failed} failed\n`);
  if (failed === 0) await rm(downloads, { recursive: true, force: true });
  else process.stdout.write(`screenshots and downloads: ${downloads}\n`);
  return failed === 0 ? 0 : 1;
}

process.exitCode = await main().catch((error) => {
  process.stderr.write(`${error.stack ?? error}\n`);
  return 2;
});
