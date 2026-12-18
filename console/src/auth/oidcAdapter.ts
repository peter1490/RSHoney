/**
 * Single sign-on as the contract defines it: an OIDC public client (`console_client_id` from
 * `getAuthConfig`) using the authorization code flow with PKCE (S256), whose access token the API
 * accepts as a bearer token.
 *
 * - The provider's page opens in a pop-up window, so this page (and the PKCE verifier, which
 *   never leaves memory) survives the round trip; `public/oidc-callback.html` posts the code back
 *   to this window, same origin only, and closes.
 * - Tokens are held in memory only: never in localStorage, sessionStorage, cookies or the URL.
 * - Silent renewal: before the access token expires it is renewed in the background, with the
 *   refresh token when the provider issued one, otherwise (or when that fails) by a silent
 *   authorization request (`prompt=none`) in a hidden frame, answered from the provider's own
 *   session. After a reload, the same silent request signs in again without a window
 *   (`restore()`), when this browser signed in before: a hint without any secret
 *   (`rsh.sso.hint`, the value `1`) says so, and is removed on sign-out. When the provider cannot
 *   answer silently (no session, a refused frame), sign-in falls back to the pop-up.
 * - The state value binds every answer to its request; a mismatch is refused.
 */

import { toBase64 } from '@/lib/bytes';
import type { AuthConfig } from '@/api/schemas';
import type { AuthAdapter } from './types';

interface Discovery {
  authorization_endpoint: string;
  token_endpoint: string;
}

interface Tokens {
  access: string;
  refresh: string | null;
  expiresAt: number;
}

interface CallbackMessage {
  type: 'rsh-oidc-callback';
  code: string | null;
  state: string | null;
  error: string | null;
}

/** A hidden frame for a silent request (injectable for tests). */
export interface SilentFrame {
  /** The frame's window, the only source whose answer is accepted. */
  window: Window | null;
  remove(): void;
}

export interface SilentFrameHandlers {
  /** The frame cannot answer silently (blocked by a policy, or showing the provider's page). */
  onUnusable(reason: string): void;
}

/** Timers used for proactive renewal (injectable for tests). */
export interface RenewalTimers {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

export interface OidcAdapterOptions {
  /** Reads the public sign-in configuration (`getAuthConfig`). */
  loadConfig: () => Promise<AuthConfig>;
  /** Absolute URL of `oidc-callback.html` on this origin. */
  redirectUri: string;
  fetch?: typeof fetch;
  openWindow?: (url: string) => Window | null;
  /** Opens a hidden frame on `url` (default: an invisible, sandboxed `<iframe>`). */
  openFrame?: (url: string, handlers: SilentFrameHandlers) => SilentFrame | null;
  messageTarget?: Pick<Window, 'addEventListener' | 'removeEventListener'>;
  origin?: string;
  random?: (length: number) => Uint8Array;
  digest?: (data: Uint8Array) => Promise<Uint8Array>;
  now?: () => number;
  /** How long to wait for the provider, milliseconds (default 5 minutes). */
  timeoutMs?: number;
  /** How long a silent request may take, milliseconds (default 8 seconds). */
  silentTimeoutMs?: number;
  /** Renew this long before the access token expires, milliseconds (default 60 seconds). */
  renewBeforeMs?: number;
  /**
   * Where the "signed in before" hint is kept (no secret: the value `1`). Default
   * `localStorage`; `null` keeps none, so a reload never tries a silent sign-in.
   */
  hintStorage?: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null;
  /** Timers of the proactive renewal (default `setTimeout`); `null` disables it. */
  timers?: RenewalTimers | null;
}

const HINT_KEY = 'rsh.sso.hint';

/** Provider answers to `prompt=none` that mean "a person must sign in": forget the hint. */
const INTERACTION_ERRORS = new Set([
  'login_required',
  'interaction_required',
  'consent_required',
  'account_selection_required',
]);

class SilentError extends Error {
  readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

function base64url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function isHttpsOrLocal(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

/** Only a short error code from the provider is ever shown (it arrives through a URL). */
function safeErrorCode(value: string | null): string {
  return (value ?? 'unknown').replace(/[^a-z_]/gi, '').slice(0, 40) || 'unknown';
}

function defaultStorage(): Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
}

/**
 * An invisible frame for `prompt=none`. It reports itself unusable when the page's content
 * security policy refuses to frame the provider, or when a page that is not this origin's
 * callback stays loaded (the provider showing a page instead of answering).
 */
function defaultOpenFrame(url: string, handlers: SilentFrameHandlers): SilentFrame | null {
  if (typeof document === 'undefined') return null;
  const frame = document.createElement('iframe');
  frame.setAttribute('aria-hidden', 'true');
  frame.tabIndex = -1;
  frame.title = 'Single sign-on renewal';
  frame.referrerPolicy = 'no-referrer';
  frame.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
  frame.style.cssText =
    'position:absolute;width:0;height:0;border:0;visibility:hidden;pointer-events:none';
  let providerOrigin = '';
  try {
    providerOrigin = new URL(url).origin;
  } catch {
    return null;
  }
  let grace: ReturnType<typeof setTimeout> | null = null;
  const onViolation = (e: SecurityPolicyViolationEvent) => {
    if (e.blockedURI && e.blockedURI.startsWith(providerOrigin))
      handlers.onUnusable('The page policy does not allow the provider in a frame.');
  };
  const onLoad = () => {
    if (grace !== null) clearTimeout(grace);
    grace = null;
    let sameOrigin = false;
    try {
      sameOrigin = frame.contentWindow?.location.origin === window.location.origin;
    } catch {
      sameOrigin = false;
    }
    // Our callback posts its answer as soon as it runs; any other page gets a short grace for
    // a scripted redirect, then the provider is taken to want an interactive sign-in.
    if (!sameOrigin)
      grace = setTimeout(
        () => handlers.onUnusable('The provider did not answer without a sign-in page.'),
        2_000,
      );
  };
  document.addEventListener('securitypolicyviolation', onViolation);
  frame.addEventListener('load', onLoad);
  document.body.appendChild(frame);
  frame.src = url;
  return {
    window: frame.contentWindow,
    remove() {
      if (grace !== null) clearTimeout(grace);
      document.removeEventListener('securitypolicyviolation', onViolation);
      frame.removeEventListener('load', onLoad);
      frame.remove();
    },
  };
}

const REAL_TIMERS: RenewalTimers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

export function createOidcAdapter(options: OidcAdapterOptions): AuthAdapter {
  const doFetch =
    options.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const openWindow =
    options.openWindow ??
    ((url: string) => window.open(url, 'rsh-sign-in', 'popup,width=520,height=680'));
  const openFrame = options.openFrame ?? defaultOpenFrame;
  const target = options.messageTarget ?? window;
  const origin = options.origin ?? window.location.origin;
  const random = options.random ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n)));
  const digest =
    options.digest ??
    (async (data: Uint8Array) =>
      new Uint8Array(await crypto.subtle.digest('SHA-256', data as Uint8Array<ArrayBuffer>)));
  const now = options.now ?? (() => Date.now());
  const timeoutMs = options.timeoutMs ?? 5 * 60_000;
  const silentTimeoutMs = options.silentTimeoutMs ?? 8_000;
  const renewBeforeMs = options.renewBeforeMs ?? 60_000;
  const hints = options.hintStorage === undefined ? defaultStorage() : options.hintStorage;
  const timers = options.timers === undefined ? REAL_TIMERS : options.timers;

  let tokens: Tokens | null = null;
  let client: { clientId: string; scope: string; discovery: Discovery } | null = null;
  let renewal: Promise<Tokens | null> | null = null;
  let renewTimer: unknown = null;
  /** Bumped on sign-out: a renewal that started before must not sign back in. */
  let epoch = 0;

  const hint = {
    get: () => {
      try {
        return hints?.getItem(HINT_KEY) === '1';
      } catch {
        return false;
      }
    },
    set: () => {
      try {
        hints?.setItem(HINT_KEY, '1');
      } catch {
        // Storage refused (private mode, quota): only the reload convenience is lost.
      }
    },
    clear: () => {
      try {
        hints?.removeItem(HINT_KEY);
      } catch {
        // As above.
      }
    },
  };

  async function discover(): Promise<{ clientId: string; scope: string; discovery: Discovery }> {
    if (client) return client;
    const config = await options.loadConfig();
    if (!config.console_client_id)
      throw new Error('Single sign-on is not configured for the console (no console client).');
    const url =
      config.discovery_url ??
      (config.issuer
        ? `${config.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`
        : null);
    if (!url || !isHttpsOrLocal(url)) throw new Error('Single sign-on has no usable provider.');
    const res = await doFetch(url, { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`The sign-in provider did not answer (${res.status}).`);
    const doc = (await res.json()) as Partial<Discovery>;
    if (
      typeof doc.authorization_endpoint !== 'string' ||
      typeof doc.token_endpoint !== 'string' ||
      !isHttpsOrLocal(doc.authorization_endpoint) ||
      !isHttpsOrLocal(doc.token_endpoint)
    )
      throw new Error('The sign-in provider description is incomplete.');
    const scopes = config.scopes.filter((x) => /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(x));
    client = {
      clientId: config.console_client_id,
      scope: ['openid', ...scopes.filter((x) => x !== 'openid')].join(' '),
      discovery: {
        authorization_endpoint: doc.authorization_endpoint,
        token_endpoint: doc.token_endpoint,
      },
    };
    return client;
  }

  async function tokenRequest(endpoint: string, form: Record<string, string>): Promise<Tokens> {
    const res = await doFetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams(form).toString(),
      credentials: 'omit',
      cache: 'no-store',
    });
    if (!res.ok) throw new Error(`The sign-in provider refused the token request (${res.status}).`);
    const body = (await res.json()) as Record<string, unknown>;
    if (typeof body.access_token !== 'string' || body.access_token === '')
      throw new Error('The sign-in provider returned no access token.');
    const expiresIn =
      typeof body.expires_in === 'number' && Number.isFinite(body.expires_in) && body.expires_in > 0
        ? body.expires_in
        : 300;
    return {
      access: body.access_token,
      refresh: typeof body.refresh_token === 'string' ? body.refresh_token : null,
      expiresAt: now() + expiresIn * 1000,
    };
  }

  /** A PKCE authorization request: the URL, its state and the verifier (memory only). */
  async function authorization(prompt?: 'none') {
    const { clientId, scope, discovery } = await discover();
    const verifier = base64url(random(32));
    const challenge = base64url(await digest(new TextEncoder().encode(verifier)));
    const state = base64url(random(16));
    const url = new URL(discovery.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: options.redirectUri,
      scope,
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      ...(prompt ? { prompt } : {}),
    }).toString();
    return { url: url.toString(), state, verifier, clientId, discovery };
  }

  /**
   * Waits for the callback page's message from `source`. `closed` ends the wait early (the
   * pop-up was closed); `unusable` lets a silent frame give up early.
   */
  function waitForCallback(
    source: Window,
    state: string,
    limitMs: number,
    closed: () => boolean,
    onTimeout: () => void,
    register?: (fail: (reason: string) => void) => void,
  ): Promise<CallbackMessage> {
    return new Promise((resolve, reject) => {
      const started = now();
      const onMessage = (event: MessageEvent) => {
        if (event.origin !== origin || event.source !== source) return;
        const data = event.data as Partial<CallbackMessage> | null;
        if (!data || data.type !== 'rsh-oidc-callback') return;
        cleanup();
        if (data.state !== state)
          reject(new Error('The sign-in answer does not match this request.'));
        else resolve(data as CallbackMessage);
      };
      const timer = setInterval(() => {
        if (closed()) {
          cleanup();
          reject(new Error('The sign-in window was closed.'));
        } else if (now() - started > limitMs) {
          cleanup();
          onTimeout();
          reject(new SilentError('Sign-in timed out.', 'timeout'));
        }
      }, 250);
      const cleanup = () => {
        clearInterval(timer);
        target.removeEventListener('message', onMessage as EventListener);
      };
      register?.((reason) => {
        cleanup();
        reject(new SilentError(reason, 'frame_unusable'));
      });
      target.addEventListener('message', onMessage as EventListener);
    });
  }

  /** A silent authorization (`prompt=none`) in a hidden frame; throws `SilentError` on failure. */
  async function silent(): Promise<Tokens> {
    const req = await authorization('none');
    let fail: ((reason: string) => void) | null = null;
    let early: string | null = null;
    const frame = openFrame(req.url, {
      onUnusable: (reason) => {
        if (fail) fail(reason);
        else early = reason;
      },
    });
    if (!frame || !frame.window)
      throw new SilentError('A hidden frame cannot be opened here.', 'frame_unusable');
    try {
      const answer = await waitForCallback(
        frame.window,
        req.state,
        silentTimeoutMs,
        () => false,
        () => undefined,
        (f) => {
          fail = f;
          if (early !== null) f(early);
        },
      );
      if (answer.error || !answer.code) {
        const code = safeErrorCode(answer.error);
        throw new SilentError(`The sign-in provider asks for a sign-in: ${code}.`, code);
      }
      return await tokenRequest(req.discovery.token_endpoint, {
        grant_type: 'authorization_code',
        code: answer.code,
        redirect_uri: options.redirectUri,
        client_id: req.clientId,
        code_verifier: req.verifier,
      });
    } finally {
      frame.remove();
    }
  }

  function clearSchedule() {
    if (renewTimer !== null && timers) timers.clear(renewTimer);
    renewTimer = null;
  }

  /** Renews ahead of expiry; a failed renewal keeps the current token until it expires. */
  function schedule() {
    clearSchedule();
    if (!tokens || !timers) return;
    const delay = Math.max(5_000, tokens.expiresAt - now() - renewBeforeMs);
    renewTimer = timers.set(() => {
      renewTimer = null;
      void renew();
    }, delay);
  }

  function accept(next: Tokens) {
    tokens = next;
    hint.set();
    schedule();
  }

  /**
   * One renewal at a time (a rotated refresh token must not be spent twice): the refresh token
   * first, then the silent frame. Resolves with the tokens held afterwards, or null.
   */
  function renew(): Promise<Tokens | null> {
    if (renewal) return renewal;
    const started = epoch;
    const current = tokens;
    renewal = (async () => {
      let next: Tokens | null = null;
      if (current?.refresh && client) {
        try {
          next = await tokenRequest(client.discovery.token_endpoint, {
            grant_type: 'refresh_token',
            refresh_token: current.refresh,
            client_id: client.clientId,
          });
          if (!next.refresh) next = { ...next, refresh: current.refresh };
        } catch {
          next = null;
        }
      }
      if (!next) {
        try {
          next = await silent();
        } catch (err) {
          if (err instanceof SilentError && INTERACTION_ERRORS.has(err.code)) hint.clear();
          next = null;
        }
      }
      if (epoch !== started) return null;
      if (next) accept(next);
      else if (tokens && tokens.expiresAt <= now()) tokens = null;
      return tokens;
    })().finally(() => {
      renewal = null;
    });
    return renewal;
  }

  return {
    kind: 'oidc',
    isSignedIn: () => tokens !== null,
    canRestore: () => tokens === null && hint.get(),
    async restore() {
      if (tokens) return true;
      if (!hint.get()) return false;
      try {
        return (await renew()) !== null;
      } catch {
        return false;
      }
    },
    async getAccessToken() {
      if (!tokens) return null;
      if (tokens.expiresAt - now() > 30_000) return tokens.access;
      const renewed = await renew();
      if (renewed) return renewed.access;
      return tokens && tokens.expiresAt > now() ? tokens.access : null;
    },
    async signIn() {
      // Opened first, inside the click, so pop-up blockers allow it; pointed at the provider next.
      const popup = openWindow('about:blank');
      if (!popup) throw new Error('Allow pop-up windows for this site to sign in.');
      try {
        const req = await authorization();
        popup.location.href = req.url;
        const answer = await waitForCallback(
          popup,
          req.state,
          timeoutMs,
          () => popup.closed,
          () => popup.close(),
        );
        if (answer.error || !answer.code)
          throw new Error(`The sign-in provider refused: ${safeErrorCode(answer.error)}.`);
        accept(
          await tokenRequest(req.discovery.token_endpoint, {
            grant_type: 'authorization_code',
            code: answer.code,
            redirect_uri: options.redirectUri,
            client_id: req.clientId,
            code_verifier: req.verifier,
          }),
        );
      } catch (err) {
        if (!popup.closed) popup.close();
        throw err;
      }
    },
    async signOut() {
      epoch += 1;
      tokens = null;
      clearSchedule();
      hint.clear();
    },
    expire() {
      // The API refused the token: drop it, keep the hint so that a silent sign-in is tried.
      epoch += 1;
      tokens = null;
      clearSchedule();
    },
  };
}
