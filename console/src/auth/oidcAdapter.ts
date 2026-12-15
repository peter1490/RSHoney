/**
 * Single sign-on as the contract defines it: an OIDC public client (`console_client_id` from
 * `getAuthConfig`) using the authorization code flow with PKCE (S256), whose access token the API
 * accepts as a bearer token.
 *
 * - The provider's page opens in a pop-up window, so this page (and the PKCE verifier, which
 *   never leaves memory) survives the round trip; `public/oidc-callback.html` posts the code back
 *   to this window, same origin only, and closes.
 * - Tokens are held in memory only: never in localStorage, sessionStorage, cookies or the URL.
 *   Reloading the page means signing in again (the provider usually answers without a prompt).
 * - The state value binds the answer to the request; a mismatch is refused.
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

export interface OidcAdapterOptions {
  /** Reads the public sign-in configuration (`getAuthConfig`). */
  loadConfig: () => Promise<AuthConfig>;
  /** Absolute URL of `oidc-callback.html` on this origin. */
  redirectUri: string;
  fetch?: typeof fetch;
  openWindow?: (url: string) => Window | null;
  messageTarget?: Pick<Window, 'addEventListener' | 'removeEventListener'>;
  origin?: string;
  random?: (length: number) => Uint8Array;
  digest?: (data: Uint8Array) => Promise<Uint8Array>;
  now?: () => number;
  /** How long to wait for the provider, milliseconds (default 5 minutes). */
  timeoutMs?: number;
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

export function createOidcAdapter(options: OidcAdapterOptions): AuthAdapter {
  const doFetch =
    options.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const openWindow =
    options.openWindow ??
    ((url: string) => window.open(url, 'rsh-sign-in', 'popup,width=520,height=680'));
  const target = options.messageTarget ?? window;
  const origin = options.origin ?? window.location.origin;
  const random = options.random ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n)));
  const digest =
    options.digest ??
    (async (data: Uint8Array) =>
      new Uint8Array(await crypto.subtle.digest('SHA-256', data as Uint8Array<ArrayBuffer>)));
  const now = options.now ?? (() => Date.now());
  const timeoutMs = options.timeoutMs ?? 5 * 60_000;

  let tokens: Tokens | null = null;
  let client: { clientId: string; scope: string; discovery: Discovery } | null = null;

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
    const expiresIn = typeof body.expires_in === 'number' ? body.expires_in : 300;
    return {
      access: body.access_token,
      refresh: typeof body.refresh_token === 'string' ? body.refresh_token : null,
      expiresAt: now() + expiresIn * 1000,
    };
  }

  function waitForCallback(popup: Window, state: string): Promise<CallbackMessage> {
    return new Promise((resolve, reject) => {
      const started = now();
      const onMessage = (event: MessageEvent) => {
        if (event.origin !== origin || event.source !== popup) return;
        const data = event.data as Partial<CallbackMessage> | null;
        if (!data || data.type !== 'rsh-oidc-callback') return;
        cleanup();
        if (data.state !== state)
          reject(new Error('The sign-in answer does not match this request.'));
        else resolve(data as CallbackMessage);
      };
      const timer = setInterval(() => {
        if (popup.closed) {
          cleanup();
          reject(new Error('The sign-in window was closed.'));
        } else if (now() - started > timeoutMs) {
          cleanup();
          popup.close();
          reject(new Error('Sign-in timed out.'));
        }
      }, 500);
      const cleanup = () => {
        clearInterval(timer);
        target.removeEventListener('message', onMessage as EventListener);
      };
      target.addEventListener('message', onMessage as EventListener);
    });
  }

  return {
    kind: 'oidc',
    isSignedIn: () => tokens !== null,
    async getAccessToken() {
      if (!tokens) return null;
      if (tokens.expiresAt - now() > 30_000) return tokens.access;
      if (tokens.refresh && client) {
        try {
          tokens = await tokenRequest(client.discovery.token_endpoint, {
            grant_type: 'refresh_token',
            refresh_token: tokens.refresh,
            client_id: client.clientId,
          });
          return tokens.access;
        } catch {
          tokens = null;
          return null;
        }
      }
      return tokens.expiresAt > now() ? tokens.access : null;
    },
    async signIn() {
      // Opened first, inside the click, so pop-up blockers allow it; pointed at the provider next.
      const popup = openWindow('about:blank');
      if (!popup) throw new Error('Allow pop-up windows for this site to sign in.');
      try {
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
        }).toString();
        popup.location.href = url.toString();
        const answer = await waitForCallback(popup, state);
        if (answer.error || !answer.code)
          throw new Error(`The sign-in provider refused: ${safeErrorCode(answer.error)}.`);
        tokens = await tokenRequest(discovery.token_endpoint, {
          grant_type: 'authorization_code',
          code: answer.code,
          redirect_uri: options.redirectUri,
          client_id: clientId,
          code_verifier: verifier,
        });
      } catch (err) {
        if (!popup.closed) popup.close();
        throw err;
      }
    },
    async signOut() {
      tokens = null;
    },
    expire() {
      tokens = null;
    },
  };
}
