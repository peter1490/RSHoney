// The console on its mock in a headless browser, for the checks that need layout, colour and a
// real keyboard (`a11y.mjs`, `layout.mjs`): a development server of this directory on a free
// loopback port, signed in with every role.

import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import { Browser, CHROME, chromeAvailable, sleep } from './live-browser.mjs';

export { sleep };

const ROOT = fileURLToPath(new URL('..', import.meta.url));

/** The address of a route of the dialog list: its record filled in, its tab's query kept. */
export function dialogPath(paths, route) {
  const [pattern, query] = route.split('?');
  const base = paths.find((p) => p.pattern === pattern)?.path ?? pattern;
  return query ? `${base}?${query}` : base;
}

export const EVERY_ROLE = {
  name: 'Browser Check',
  roles: ['admin', 'analyst', 'intel', 'detection', 'deception', 'auditor'],
  grants: ['evidence.download', 'credentials.cleartext'],
};

/** Waits for the page's data: no skeleton or spinner left, and a title. */
const READY = `!!document.querySelector('main h1') &&
  !document.querySelector('main [aria-busy="true"], main [class*="skeleton"]')`;

export async function startMockApp({ theme = 'light', width = 1440, height = 900 } = {}) {
  if (!chromeAvailable())
    throw new Error(`no browser at ${CHROME}: set RSH_SWEEP_CHROME to a Chrome or Chromium`);
  // The mock answers at once; 3 000 sessions are plenty for what is looked at here.
  process.env.VITE_RSH_MOCK_LATENCY_MS ??= '0';
  process.env.VITE_RSH_MOCK_SESSIONS ??= '3000';
  const server = await createServer({
    root: ROOT,
    logLevel: 'error',
    // The files are read once: an edit made while the check runs does not reload the page.
    server: { host: '127.0.0.1', port: 0, strictPort: false, hmr: false, watch: null },
  });
  await server.listen();
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`;
  const browser = await Browser.launch();
  // Closed once, and waited for by whoever asks again: a run stopped from outside fails what it
  // was doing, and its own end must not overtake the closing of the browser.
  let closing;
  const shut = () => (closing ??= browser.close());
  // Stopped from outside: the browser started here is stopped with the run.
  const stop = () => void shut().finally(() => process.exit(130));
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  const page = await browser.newPage();
  await page.send('Page.addScriptToEvaluateOnNewDocument', {
    source:
      `sessionStorage.setItem('rsh.dev-identity', ${JSON.stringify(JSON.stringify(EVERY_ROLE))});` +
      `localStorage.setItem('rsh.theme', ${JSON.stringify(theme)});`,
  });

  const app = {
    page,
    origin,
    async resize(w, h) {
      await page.send('Emulation.setDeviceMetricsOverride', {
        width: w,
        height: h,
        deviceScaleFactor: 1,
        mobile: false,
      });
    },
    /**
     * Loads the application at `path`. A network interface that comes or goes on the machine (a
     * container starting elsewhere) makes Chrome drop what is under way, so a load it cut short
     * is done again, three times at most, and says so. Nothing else is tried again.
     */
    async load(path) {
      for (let attempt = 1; ; attempt += 1) {
        const before = {
          requests: page.seen.requests.length,
          console: page.seen.console.length,
          exceptions: page.seen.exceptions.length,
        };
        const sent = () => page.seen.requests.slice(before.requests);
        const cut = () => sent().some((r) => r.failed === 'net::ERR_NETWORK_CHANGED');
        let failure;
        try {
          await page.load(`${origin}${path}`);
          await page.until(READY, { timeout: 60_000, what: `the page ${path}` });
          await app.quiet();
        } catch (error) {
          failure = error;
        }
        if (cut() && attempt < 3) {
          console.log(`the network changed while ${path} was loading: loading it again`);
          continue;
        }
        // The router's page for a route that threw: nothing of the route could be looked at.
        const broke = `document.body.innerText.includes('This page failed to render')`;
        if (!failure && (await page.eval(broke))) failure = new Error(`${path} failed to render`);
        if (!failure) return;
        const state = await page
          .eval(
            `[document.readyState, document.querySelector('main h1')?.textContent ?? 'no title',
              document.body.innerText.replace(/\\s+/g, ' ').slice(0, 200)].join(' | ')`,
          )
          .catch(() => 'the page does not answer');
        const said = [
          `${sent().length} requests`,
          ...sent()
            .filter((r) => r.failed || r.status >= 400)
            .slice(0, 3)
            .map((r) => `failed: ${r.url} ${r.failed ?? r.status}`),
          ...sent()
            .filter((r) => r.status === null && !r.failed)
            .slice(0, 3)
            .map((r) => `unanswered: ${r.url}`),
          ...page.seen.exceptions.slice(before.exceptions).slice(0, 3),
          ...page.seen.console.slice(before.console).slice(0, 3),
        ].join('; ');
        throw new Error(`${failure.message}: ${state} | ${said}`);
      }
    },
    async quiet() {
      await page.until(
        `!document.querySelector('main [aria-busy="true"], main [class*="skeleton"]')`,
        { what: 'the data' },
      );
      await sleep(150);
    },
    /** Every route with a record of the mock in place of its identifier. */
    async paths() {
      return page.eval(`(async () => {
        const pages = await import('/src/test/pages.ts');
        const { createDevRuntime } = await import('/src/app/devRuntime.ts');
        const { transport } = createDevRuntime();
        const out = [];
        for (const pattern of pages.routePatterns()) {
          if (!pattern.includes(':')) { out.push({ pattern, path: pattern }); continue; }
          const [id] = await pages.recordsOf(transport, pattern);
          out.push({ pattern, path: pages.fill(pattern, id) });
        }
        return out;
      })()`);
    },
    async close() {
      process.off('SIGINT', stop);
      process.off('SIGTERM', stop);
      await shut();
      await server.close();
    },
  };
  await app.resize(width, height);
  return app;
}
