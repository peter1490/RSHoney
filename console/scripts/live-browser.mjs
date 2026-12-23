// A small driver of an installed Google Chrome over the DevTools protocol, for the checks of the
// console against a running API (`live-sweep.mjs`, `live-flows.mjs`). No dependency: Node's own
// `WebSocket` and `child_process`. Loopback only: the browser is told to resolve no other name,
// and only the process started here is stopped, with its own temporary profile.

import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const CHROME =
  process.env.RSH_SWEEP_CHROME ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

export const chromeAvailable = () => existsSync(CHROME);

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const SIGN_IN = 'Continue with single sign-on';
/** Elements that say something is still being read. */
const BUSY = '[class*="skeleton"], [class*="spinner"], [aria-busy="true"]';

/** One connection to the browser; sessions of its pages are multiplexed on it. */
class Cdp {
  #socket;
  #next = 0;
  #pending = new Map();
  #listeners = new Set();

  static async open(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', () => reject(new Error(`cannot connect to ${url}`)), {
        once: true,
      });
    });
    return new Cdp(socket);
  }

  constructor(socket) {
    this.#socket = socket;
    socket.addEventListener('message', (event) => {
      const message = JSON.parse(event.data);
      if (message.id !== undefined) {
        const waiting = this.#pending.get(message.id);
        if (!waiting) return;
        this.#pending.delete(message.id);
        if (message.error) waiting.reject(new Error(`${waiting.method}: ${message.error.message}`));
        else waiting.resolve(message.result);
        return;
      }
      for (const listener of this.#listeners) listener(message);
    });
    socket.addEventListener('close', () => {
      for (const waiting of this.#pending.values()) waiting.reject(new Error('browser closed'));
      this.#pending.clear();
    });
  }

  send(method, params = {}, sessionId = undefined) {
    const id = ++this.#next;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject, method });
      this.#socket.send(JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) }));
    });
  }

  listen(listener) {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  close() {
    this.#socket.close();
  }
}

export class Browser {
  #child;
  #profile;
  cdp;

  static async launch() {
    const profile = await mkdtemp(join(tmpdir(), 'rsh-sweep-'));
    const child = spawn(
      CHROME,
      [
        '--headless=new',
        '--remote-debugging-port=0',
        `--user-data-dir=${profile}`,
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-default-apps',
        '--disable-extensions',
        '--disable-sync',
        '--disable-features=Translate,MediaRouter,OptimizationHints',
        '--metrics-recording-only',
        '--mute-audio',
        '--no-pings',
        '--password-store=basic',
        '--use-mock-keychain',
        // No name but this machine's is resolved: the sweep cannot leave the loopback.
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost',
        '--window-size=1440,1000',
        // Whatever this machine needs besides, said by whoever runs it (a container running as
        // root needs --no-sandbox, for instance).
        ...(process.env.RSH_SWEEP_CHROME_FLAGS?.split(' ').filter(Boolean) ?? []),
        'about:blank',
      ],
      { stdio: 'ignore' },
    );
    const browser = new Browser();
    browser.#child = child;
    browser.#profile = profile;
    try {
      const file = join(profile, 'DevToolsActivePort');
      let lines = [];
      for (let i = 0; i < 100 && lines.length < 2; i += 1) {
        if (child.exitCode !== null) throw new Error(`Chrome exited (${child.exitCode})`);
        await sleep(100);
        lines = await readFile(file, 'utf8').then(
          (text) => text.trim().split('\n'),
          () => [],
        );
      }
      if (lines.length < 2) throw new Error('Chrome did not open its DevTools port');
      browser.cdp = await Cdp.open(`ws://127.0.0.1:${lines[0]}${lines[1]}`);
      await browser.cdp.send('Target.setDiscoverTargets', { discover: true });
    } catch (error) {
      await browser.close();
      throw error;
    }
    return browser;
  }

  get pid() {
    return this.#child.pid;
  }

  /** A page in a context of its own: nothing is shared with other pages (cookies, storage). */
  async newPage(options = {}) {
    const { browserContextId } = await this.cdp.send('Target.createBrowserContext');
    const { targetId } = await this.cdp.send('Target.createTarget', {
      url: 'about:blank',
      browserContextId,
    });
    const page = new Page(this.cdp, targetId, browserContextId, options);
    await page.attach();
    return page;
  }

  async close() {
    this.cdp?.close();
    const child = this.#child;
    if (child && child.exitCode === null && child.signalCode === null) {
      const gone = new Promise((resolve) => child.once('exit', resolve));
      child.kill('SIGTERM');
      await Promise.race([gone, sleep(5000)]);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await gone;
      }
    }
    await rm(this.#profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

/** One page, with what it said and asked since the last `take()`. */
export class Page {
  #cdp;
  #targetId;
  #contextId;
  #sessionId = null;
  #off = () => {};
  #inflight = new Map();
  #lastNetwork = Date.now();
  #bodies = [];
  /** Called with every finished JSON answer of the API: `{ method, url, status, body }`. */
  #onAnswer;
  seen = { exceptions: [], console: [], requests: [] };

  constructor(cdp, targetId, contextId, { onAnswer } = {}) {
    this.#cdp = cdp;
    this.#targetId = targetId;
    this.#contextId = contextId;
    this.#onAnswer = onAnswer;
  }

  send(method, params) {
    return this.#cdp.send(method, params, this.#sessionId);
  }

  async attach() {
    const { sessionId } = await this.#cdp.send('Target.attachToTarget', {
      targetId: this.#targetId,
      flatten: true,
    });
    this.#sessionId = sessionId;
    this.#off = this.#cdp.listen((m) => {
      if (m.sessionId === sessionId) this.#event(m.method, m.params);
    });
    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('Log.enable');
    await this.send('Network.enable', { maxResourceBufferSize: 32e6, maxTotalBufferSize: 64e6 });
  }

  #event(method, params) {
    if (method === 'Runtime.exceptionThrown') {
      const d = params.exceptionDetails;
      this.seen.exceptions.push((d.exception?.description ?? d.text).split('\n')[0]);
    } else if (method === 'Runtime.consoleAPICalled') {
      if (!['error', 'warning', 'assert'].includes(params.type)) return;
      const text = params.args
        .map((a) => a.description?.split('\n')[0] ?? a.value ?? a.type)
        .join(' ');
      this.seen.console.push(`${params.type}: ${String(text).slice(0, 300)}`);
    } else if (method === 'Log.entryAdded') {
      const e = params.entry;
      // A failed load is counted from the network events, with its operation.
      if (e.source === 'network' || !['error', 'warning'].includes(e.level)) return;
      this.seen.console.push(`${e.level}: ${e.text.slice(0, 300)}`);
    } else if (method === 'Network.requestWillBeSent') {
      const record = {
        id: params.requestId,
        method: params.request.method,
        url: params.request.url,
        type: params.type,
        status: null,
        mime: '',
        failed: null,
      };
      this.seen.requests.push(record);
      if (/^https?:/.test(record.url)) this.#inflight.set(params.requestId, record);
      this.#lastNetwork = Date.now();
    } else if (method === 'Network.responseReceived') {
      const record = this.#inflight.get(params.requestId);
      if (!record) return;
      record.status = params.response.status;
      record.mime = params.response.mimeType;
      // A live stream stays open for as long as its page does.
      if (record.mime === 'text/event-stream') this.#inflight.delete(params.requestId);
    } else if (method === 'Network.loadingFinished') {
      const record = this.#inflight.get(params.requestId);
      this.#inflight.delete(params.requestId);
      this.#lastNetwork = Date.now();
      if (record && this.#onAnswer && /json/.test(record.mime) && record.url.includes('/api/'))
        this.#bodies.push(this.#answer(record));
    } else if (method === 'Network.loadingFailed') {
      const record = this.#inflight.get(params.requestId);
      this.#inflight.delete(params.requestId);
      this.#lastNetwork = Date.now();
      // Cancelled: a page left while a request was still on its way.
      if (record && !params.canceled) record.failed = params.errorText;
    }
  }

  async #answer(record) {
    try {
      const { body, base64Encoded } = await this.send('Network.getResponseBody', {
        requestId: record.id,
      });
      const text = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body;
      record.body = JSON.parse(text);
      await this.#onAnswer(record);
    } catch {
      // The page dropped the body before it was read; the status is still recorded.
    }
  }

  /** What happened since the last call. */
  async take() {
    await Promise.allSettled(this.#bodies.splice(0));
    const taken = this.seen;
    this.seen = { exceptions: [], console: [], requests: [] };
    return taken;
  }

  async eval(expression, { userGesture = false } = {}) {
    const result = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
      userGesture,
    });
    if (result.exceptionDetails)
      throw new Error(
        result.exceptionDetails.exception?.description ?? result.exceptionDetails.text,
      );
    return result.result.value;
  }

  /** Waits until `expression` is truthy; returns its value, or throws after `timeout`. */
  async until(expression, { timeout = 15_000, what = expression } = {}) {
    const end = Date.now() + timeout;
    for (;;) {
      const value = await this.eval(expression).catch(() => null);
      if (value) return value;
      if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
      await sleep(100);
    }
  }

  async load(url) {
    await this.send('Page.navigate', { url });
    await this.until('document.readyState === "complete"', { what: `the load of ${url}` });
  }

  /** Changes the route inside the running application: the sign-in lives in its memory. */
  async route(path) {
    await this.eval(
      `history.pushState(null, '', ${JSON.stringify(path)});
       dispatchEvent(new PopStateEvent('popstate', { state: null }));`,
    );
    await sleep(120);
  }

  /** Waits for the page to stop reading; says what is still busy after `timeout`. */
  async settle({ quiet = 500, timeout = 15_000 } = {}) {
    const end = Date.now() + timeout;
    for (;;) {
      const busy = await this.eval(`document.querySelectorAll(${JSON.stringify(BUSY)}).length`);
      const idle = this.#inflight.size === 0 && Date.now() - this.#lastNetwork >= quiet;
      if (idle && busy === 0) return null;
      if (Date.now() > end)
        return { busy, pending: [...this.#inflight.values()].map((r) => r.url) };
      await sleep(100);
    }
  }

  /**
   * A real click (a user gesture, needed for the sign-in window) on the first visible element
   * that matches `selector` and, when given, holds `text`.
   */
  async click(selector, text = null, { timeout = 10_000, exact = false } = {}) {
    const find = `(() => {
      const wanted = ${JSON.stringify(text)};
      const label = (e) => (e.getAttribute('aria-label') || e.innerText || e.value || '').trim();
      const found = [...document.querySelectorAll(${JSON.stringify(selector)})].find(
        (e) => e.getClientRects().length > 0 && !e.disabled &&
          (wanted === null || (${exact} ? label(e) === wanted : label(e).includes(wanted))),
      );
      if (!found) return null;
      found.scrollIntoView({ block: 'center', inline: 'center' });
      const r = found.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + Math.min(r.height / 2, 20) };
    })()`;
    const at = await this.until(find, { timeout, what: `${selector} "${text ?? ''}"` });
    for (const type of ['mousePressed', 'mouseReleased'])
      await this.send('Input.dispatchMouseEvent', {
        type,
        x: at.x,
        y: at.y,
        button: 'left',
        clickCount: 1,
      });
    await sleep(80);
  }

  /** Types `value` into the field matching `selector`, replacing what it holds. */
  async type(selector, value) {
    await this.until(
      `(() => {
        const e = document.querySelector(${JSON.stringify(selector)});
        if (!e) return false;
        e.focus();
        e.select?.();
        return true;
      })()`,
      { what: `the field ${selector}` },
    );
    await this.send('Input.insertText', { text: value });
    await sleep(50);
  }

  async key(key, code = key, keyCode = 0) {
    for (const type of ['keyDown', 'keyUp'])
      await this.send('Input.dispatchKeyEvent', {
        type,
        key,
        code,
        windowsVirtualKeyCode: keyCode,
        ...(key === 'Enter' && type === 'keyDown' && { text: '\r' }),
      });
    await sleep(80);
  }

  enter() {
    return this.key('Enter', 'Enter', 13);
  }

  async screenshot(file) {
    const { data } = await this.send('Page.captureScreenshot', { format: 'png' });
    await writeFile(file, Buffer.from(data, 'base64'));
  }

  /** Lets downloads of this page land in `directory`. */
  async downloadsTo(directory) {
    await this.#cdp.send('Browser.setDownloadBehavior', {
      behavior: 'allow',
      downloadPath: directory,
      browserContextId: this.#contextId,
    });
  }

  /**
   * Signs in through the console's own button and the provider's pop-up window, as a person
   * does. `origin` is the console's.
   */
  async signIn(origin, email, password) {
    await this.load(`${origin}/sign-in`);
    const popup = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('no sign-in window opened')), 15_000);
      const off = this.#cdp.listen((m) => {
        const info = m.params?.targetInfo;
        if (m.method === 'Target.targetCreated' && info?.openerId === this.#targetId) {
          clearTimeout(timer);
          off();
          resolve(info.targetId);
        }
      });
    });
    await this.click('button', SIGN_IN);
    const window = new Page(this.#cdp, await popup, this.#contextId);
    await window.attach();
    await window.until('!!document.querySelector("input[name=password]")', {
      what: 'the provider’s form',
    });
    await window.type('input[name=login]', email);
    await window.type('input[name=password]', password);
    await window.eval('document.querySelector("form").requestSubmit()');
    window.#off();
    await this.until('location.pathname !== "/sign-in" && !!document.querySelector("main")', {
      what: `the console after ${email} signed in`,
    });
  }

  async close() {
    this.#off();
    await this.#cdp.send('Target.disposeBrowserContext', { browserContextId: this.#contextId });
  }
}
