import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { permissionModes } from '@/api/access';
import { OPERATION_IDS, OPERATIONS, type OperationMeta } from '@/api/contract';
import { whoAmIFor } from '@/api/mock';
import type { AuthConfig, Grant, Role, WhoAmI } from '@/api/schemas';
import { safeNext } from '@/app/pages/SignInPage';
import { toBase64 } from '@/lib/bytes';
import { sha256 } from '@/lib/sha256';
import { renderApp, testRuntime, TEST_NOW } from '@/test/utils';
import { createOidcAdapter, decideOperation, decidePermission, ROLES, rolesFor } from '@/auth';
import { createDevAdapter } from './devAdapter';

const NOW = TEST_NOW;

function who(over: Partial<WhoAmI> & { roles?: Role[] } = {}): WhoAmI {
  const roles = over.roles ?? ['analyst'];
  return {
    id: 'u1',
    kind: 'user',
    roles,
    permissions: permissionModes(roles),
    grants: [],
    ...over,
  };
}

function grant(permission: Grant['permission'], expiresAt: number, revoked = false): Grant {
  return {
    id: 'grt_01h0000000000000000000000a',
    permission,
    principal: 'u1',
    reason: 'case 42',
    created_at: new Date(NOW - 3_600_000).toISOString(),
    created_by: 'admin',
    expires_at: new Date(expiresAt).toISOString(),
    ...(revoked ? { revoked_at: new Date(NOW - 60_000).toISOString(), revoked_by: 'admin' } : {}),
  };
}

describe('permissions come from the API', () => {
  it('reads roles and modes from the contract role matrix', () => {
    expect(rolesFor('evidence.download')).toEqual([
      'analyst',
      'intel',
      'detection',
      'deception',
      'admin',
    ]);
    expect(rolesFor('audit.read')).toEqual(['admin', 'auditor']);
    expect(permissionModes(['intel'])).toContainEqual({
      permission: 'credentials.cleartext',
      mode: 'named_grant',
    });
    expect(permissionModes(['viewer', 'admin'])).toContainEqual({
      permission: 'decoys.expose',
      mode: 'two_person',
    });
    expect(ROLES).toContain('auditor');
  });

  it('decides from whoAmI: direct, two-person, named grants with expiry', () => {
    expect(decidePermission(who({ roles: ['viewer'] }), 'data.read', NOW).allowed).toBe(true);
    expect(decidePermission(who({ roles: ['viewer'] }), 'cases.write', NOW)).toMatchObject({
      allowed: false,
      reason: expect.stringContaining('Open and edit cases'),
    });
    const intel = who({ roles: ['intel'] });
    expect(decidePermission(intel, 'credentials.cleartext', NOW)).toMatchObject({
      allowed: false,
      needsGrant: true,
    });
    const granted = { ...intel, grants: [grant('credentials.cleartext', NOW + 60_000)] };
    expect(decidePermission(granted, 'credentials.cleartext', NOW)).toMatchObject({
      allowed: true,
      mode: 'named_grant',
    });
    // Expired or revoked grants count for nothing.
    expect(
      decidePermission(
        { ...intel, grants: [grant('credentials.cleartext', NOW - 1)] },
        'credentials.cleartext',
        NOW,
      ).allowed,
    ).toBe(false);
    expect(
      decidePermission(
        { ...intel, grants: [grant('credentials.cleartext', NOW + 60_000, true)] },
        'credentials.cleartext',
        NOW,
      ).allowed,
    ).toBe(false);
    expect(decidePermission(who({ roles: ['deception'] }), 'decoys.expose', NOW)).toMatchObject({
      allowed: true,
      mode: 'two_person',
    });
    // API keys hold direct permissions only.
    expect(
      decidePermission({ ...granted, kind: 'api_key' }, 'credentials.cleartext', NOW).allowed,
    ).toBe(false);
    expect(decidePermission(null, 'data.read', NOW).allowed).toBe(false);
  });

  it('never grants what whoAmI does not report, whatever the roles say', () => {
    const stripped = { ...who({ roles: ['admin'] }), permissions: [] };
    for (const id of OPERATION_IDS) {
      const kind = (OPERATIONS[id] as OperationMeta).access.kind;
      expect(decideOperation(stripped, id, NOW).allowed, id).toBe(
        kind === 'public' || kind === 'authenticated',
      );
    }
    expect(decideOperation(stripped, 'whoAmI', NOW).allowed).toBe(true);
    expect(decideOperation(null, 'getAuthConfig', NOW).allowed).toBe(true);
    expect(decideOperation(null, 'whoAmI', NOW).allowed).toBe(false);
  });

  it('agrees with the mock identity the API would report for each role', () => {
    for (const role of ROLES) {
      const identity = whoAmIFor(
        { id: 'p', displayName: 'P', email: 'p@soc.example', roles: [role], grants: [] },
        NOW,
      );
      expect(identity.permissions).toEqual(permissionModes([role]));
    }
  });
});

describe('development sign-in adapter', () => {
  it('keeps only the identity, never a secret, and rejects tampered values', async () => {
    const storage = window.sessionStorage;
    const a = createDevAdapter(storage);
    expect(a.isSignedIn()).toBe(false);
    await a.signIn({ identity: { name: 'Ana Lyst', roles: ['analyst'], grants: [] } });
    expect(a.principal()).toMatchObject({
      displayName: 'Ana Lyst',
      roles: ['analyst'],
      email: 'ana.lyst@soc.example',
    });
    expect(await a.getAccessToken()).toBeNull();
    expect(JSON.parse(storage.getItem('rsh.dev-identity') ?? '{}')).toEqual({
      name: 'Ana Lyst',
      roles: ['analyst'],
      grants: [],
    });
    storage.setItem('rsh.dev-identity', JSON.stringify({ name: 'x', roles: ['root'], grants: [] }));
    expect(createDevAdapter(storage).isSignedIn()).toBe(false);
    storage.setItem('rsh.dev-identity', '{not json');
    expect(createDevAdapter(storage).isSignedIn()).toBe(false);
    await a.signOut();
    expect(storage.getItem('rsh.dev-identity')).toBeNull();
  });
});

// OIDC -------------------------------------------------------------------------------------

const ORIGIN = 'https://console.example';
const ACCESS = 'access-token-value-SECRET';
const REFRESH = 'refresh-token-value-SECRET';

const AUTH_CONFIG: AuthConfig = {
  api_base: '/api/v1',
  api_key_prefix: 'rshk_',
  audiences: ['rshoney'],
  console_client_id: 'rsh-console',
  issuer: 'https://idp.example',
  groups_claim: 'groups',
  node_credential_prefix: 'rshn_',
  openapi: '/api/v1/openapi.json',
  role_mapping: [],
  scopes: ['openid', 'profile', 'email', 'bad scope"'],
};

function base64url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function oidcHarness() {
  const popup = { closed: false, close: vi.fn(), location: { href: '' } };
  popup.close.mockImplementation(() => {
    popup.closed = true;
  });
  const listeners = new Set<(e: unknown) => void>();
  const messageTarget = {
    addEventListener: (_: string, l: EventListener) => listeners.add(l as (e: unknown) => void),
    removeEventListener: (_: string, l: EventListener) =>
      listeners.delete(l as (e: unknown) => void),
  };
  const tokenBodies: URLSearchParams[] = [];
  const fetchFake = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === 'https://idp.example/.well-known/openid-configuration')
      return Response.json({
        authorization_endpoint: 'https://idp.example/authorize',
        token_endpoint: 'https://idp.example/token',
      });
    if (url === 'https://idp.example/token') {
      expect(init?.credentials).toBe('omit');
      tokenBodies.push(new URLSearchParams(String(init?.body)));
      return Response.json({ access_token: ACCESS, refresh_token: REFRESH, expires_in: 3600 });
    }
    return new Response('', { status: 404 });
  });
  let counter = 0;
  const adapter = createOidcAdapter({
    loadConfig: async () => AUTH_CONFIG,
    redirectUri: `${ORIGIN}/oidc-callback.html`,
    fetch: fetchFake as unknown as typeof fetch,
    openWindow: () => popup as unknown as Window,
    messageTarget: messageTarget as unknown as Window,
    origin: ORIGIN,
    random: (n) => new Uint8Array(n).map(() => (counter += 7) & 0xff),
    digest: async (d) => sha256(d),
    now: () => NOW,
  });
  const authorizeUrl = async () => {
    await vi.waitFor(() => expect(popup.location.href).toContain('https://idp.example/authorize'));
    return new URL(popup.location.href);
  };
  const answer = (data: unknown, origin = ORIGIN, source: unknown = popup) => {
    for (const l of [...listeners]) l({ origin, source, data });
  };
  return { adapter, popup, fetchFake, tokenBodies, authorizeUrl, answer };
}

describe('OIDC adapter (authorization code with PKCE)', () => {
  it('signs in through the provider with S256 and keeps tokens in memory only', async () => {
    const h = oidcHarness();
    const signingIn = h.adapter.signIn({});
    const url = await h.authorizeUrl();
    const p = url.searchParams;
    expect(p.get('response_type')).toBe('code');
    expect(p.get('client_id')).toBe('rsh-console');
    expect(p.get('code_challenge_method')).toBe('S256');
    expect(p.get('scope')).toBe('openid profile email');
    expect(p.get('redirect_uri')).toBe(`${ORIGIN}/oidc-callback.html`);
    // Messages from another origin or window are ignored.
    h.answer(
      { type: 'rsh-oidc-callback', code: 'x', state: p.get('state') },
      'https://evil.example',
    );
    h.answer({ type: 'rsh-oidc-callback', code: 'x', state: p.get('state') }, ORIGIN, {});
    h.answer({ type: 'rsh-oidc-callback', code: 'the-code', state: p.get('state') });
    await signingIn;
    const body = h.tokenBodies[0];
    expect(body?.get('grant_type')).toBe('authorization_code');
    expect(body?.get('code')).toBe('the-code');
    const verifier = body?.get('code_verifier') ?? '';
    expect(base64url(sha256(new TextEncoder().encode(verifier)))).toBe(p.get('code_challenge'));
    expect(h.adapter.isSignedIn()).toBe(true);
    expect(await h.adapter.getAccessToken()).toBe(ACCESS);
    // Nothing reaches storage or the URL.
    for (const store of [window.localStorage, window.sessionStorage]) {
      for (let i = 0; i < store.length; i++) {
        const value = store.getItem(store.key(i) ?? '') ?? '';
        expect(value).not.toContain(ACCESS);
        expect(value).not.toContain(REFRESH);
      }
    }
    expect(window.location.href).not.toContain(ACCESS);
    await h.adapter.signOut();
    expect(await h.adapter.getAccessToken()).toBeNull();
  });

  it('refuses an answer for another request and shows only a sanitised provider error', async () => {
    const h = oidcHarness();
    const first = h.adapter.signIn({});
    await h.authorizeUrl();
    h.answer({ type: 'rsh-oidc-callback', code: 'x', state: 'forged' });
    await expect(first).rejects.toThrow('does not match');
    expect(h.popup.close).toHaveBeenCalled();
    expect(h.tokenBodies).toHaveLength(0);

    const h2 = oidcHarness();
    const second = h2.adapter.signIn({});
    const url = await h2.authorizeUrl();
    h2.answer({
      type: 'rsh-oidc-callback',
      error: 'access_denied<script>alert(1)</script>',
      state: url.searchParams.get('state'),
    });
    await expect(second).rejects.toThrow(
      'The sign-in provider refused: access_deniedscriptalertscript.',
    );
    expect(h2.adapter.isSignedIn()).toBe(false);
  });

  it('refuses a provider that is not served over HTTPS', async () => {
    const h = oidcHarness();
    const adapter = createOidcAdapter({
      loadConfig: async () => ({ ...AUTH_CONFIG, issuer: 'http://idp.example' }),
      redirectUri: `${ORIGIN}/oidc-callback.html`,
      fetch: h.fetchFake as unknown as typeof fetch,
      openWindow: () => h.popup as unknown as Window,
      origin: ORIGIN,
    });
    await expect(adapter.signIn({})).rejects.toThrow('no usable provider');
    expect(h.fetchFake).not.toHaveBeenCalled();
  });
});

describe('sign-in boundary', () => {
  it('only accepts same-origin paths after sign-in, never the sign-in page itself', () => {
    expect(safeNext('/sessions?q=a')).toBe('/sessions?q=a');
    expect(safeNext('//evil.example')).toBe('/overview');
    expect(safeNext('https://evil.example')).toBe('/overview');
    expect(safeNext('/\\evil.example')).toBe('/overview');
    expect(safeNext('/sign-in?next=/sign-in')).toBe('/overview');
    expect(safeNext(null)).toBe('/overview');
  });

  it('redirects to sign-in, then back to the requested page', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/honeytokens?range=7d', roles: null });
    expect(await screen.findByRole('heading', { name: 'RSHoney console' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/sign-in');
    await user.click(await screen.findByRole('button', { name: 'Viewer' }));
    expect(screen.getByRole('checkbox', { name: 'Viewer' })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Analyst' })).not.toBeChecked();
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/honeytokens'));
    expect(router.state.location.search).toBe('?range=7d');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Honeytokens' }),
    ).toBeInTheDocument();
  });

  it('requires at least one role in dev sign-in', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/sign-in', roles: null });
    await user.click(await screen.findByRole('checkbox', { name: 'Analyst' }));
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(screen.getByText('Choose at least one role.')).toHaveAttribute('role', 'alert');
  });

  it('on expiry during use: one redirect to sign-in, then back to the same URL, no loop', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const { router, queryClient } = renderApp({ path: '/sessions?q=protocol%3Assh', runtime });
    expect(await screen.findByRole('heading', { level: 1, name: 'Sessions' })).toBeInTheDocument();
    const signInVisits: string[] = [];
    const unsubscribe = router.subscribe((state) => {
      if (state.location.pathname === '/sign-in') signInVisits.push(state.location.search);
    });
    // The API revokes the session: every call now answers 401, several at once.
    runtime.revoke();
    await act(async () => {
      await queryClient.invalidateQueries();
    });
    await waitFor(() => expect(router.state.location.pathname).toBe('/sign-in'));
    const params = new URLSearchParams(router.state.location.search);
    expect(params.get('next')).toBe('/sessions?q=protocol%3Assh');
    expect(params.get('reason')).toBe('expired');
    expect(await screen.findByText(/Your session ended/)).toBeInTheDocument();
    expect(new Set(signInVisits).size).toBe(1);
    await user.click(await screen.findByRole('button', { name: 'SOC analyst' }));
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/sessions'));
    expect(router.state.location.search).toBe('?q=protocol%3Assh');
    expect(await screen.findByRole('heading', { level: 1, name: 'Sessions' })).toBeInTheDocument();
    expect(new Set(signInVisits).size).toBe(1);
    unsubscribe();
  });
});
