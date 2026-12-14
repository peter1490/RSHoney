import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { safeNext } from '@/app/pages/SignInPage';
import { renderApp } from '@/test/utils';
import {
  createDevAdapter,
  createOidcAdapter,
  decide,
  devUser,
  PERMISSIONS,
  ROLES,
  rolesFor,
} from '@/auth';

describe('permissions (docs/05 §4)', () => {
  it('matches the documented matrix', () => {
    expect(ROLES.every((r) => PERMISSIONS.read[r] === 'allow')).toBe(true);
    expect(rolesFor('download_evidence')).toEqual([
      'analyst',
      'intel',
      'detection',
      'deception',
      'admin',
    ]);
    expect(rolesFor('publish_blocking')).toEqual(['analyst', 'intel', 'admin']);
    expect(rolesFor('kill_switch')).toEqual(['analyst', 'deception', 'admin']);
    expect(rolesFor('read_audit')).toEqual(['admin', 'auditor']);
    expect(PERMISSIONS.expose_internet).toEqual({ deception: 'approval', admin: 'approval' });
    expect(PERMISSIONS.change_egress_policy).toEqual({ admin: 'approval' });
    expect(PERMISSIONS.view_clear_passwords).toEqual({ intel: 'grant', admin: 'grant' });
  });

  it('decides with roles, named grants and second approvers', () => {
    const viewer = { roles: ['viewer' as const], grants: [] };
    expect(decide(viewer, 'read').allowed).toBe(true);
    expect(decide(viewer, 'edit_cases')).toMatchObject({
      allowed: false,
      reason: expect.stringContaining('Open and edit cases'),
    });
    const intel = { roles: ['intel' as const], grants: [] };
    expect(decide(intel, 'view_clear_passwords')).toMatchObject({
      allowed: false,
      reason: expect.stringContaining('named grant'),
    });
    expect(
      decide({ ...intel, grants: ['view_clear_passwords' as const] }, 'view_clear_passwords'),
    ).toMatchObject({ allowed: true, mode: 'grant' });
    // A grant without a role that offers it does nothing.
    expect(
      decide({ roles: ['analyst'], grants: ['view_clear_passwords'] }, 'view_clear_passwords')
        .allowed,
    ).toBe(false);
    expect(decide({ roles: ['deception'], grants: [] }, 'expose_internet')).toMatchObject({
      allowed: true,
      mode: 'approval',
    });
    expect(decide({ roles: ['viewer', 'analyst'], grants: [] }, 'kill_switch').mode).toBe('allow');
    expect(decide(null, 'read').allowed).toBe(false);
  });
});

describe('adapters', () => {
  it('dev adapter keeps the identity per tab and rejects tampered values', async () => {
    const storage = window.sessionStorage;
    const a = createDevAdapter(storage);
    expect(await a.currentUser()).toBeNull();
    await a.signIn({ user: devUser('Ana Lyst', ['analyst']) });
    expect(await a.currentUser()).toMatchObject({
      name: 'Ana Lyst',
      roles: ['analyst'],
      email: 'ana.lyst@soc.example',
    });
    storage.setItem(
      'rsh.dev-user',
      JSON.stringify({ id: 'x', name: 'x', email: 'x', roles: ['root'], grants: [] }),
    );
    expect(await a.currentUser()).toBeNull();
    storage.setItem('rsh.dev-user', '{not json');
    expect(await a.currentUser()).toBeNull();
    await a.signOut();
    expect(storage.getItem('rsh.dev-user')).toBeNull();
  });

  it('OIDC adapter asks the backend and filters unknown roles', async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            id: 'u1',
            name: 'Real',
            email: 'r@example',
            roles: ['analyst', 'superuser'],
            grants: ['view_clear_passwords', 'x'],
          }),
          { status: 200 },
        ),
    );
    const navigate = vi.fn();
    const a = createOidcAdapter({ apiBase: '/api/v1/', fetchImpl, navigate });
    expect(await a.currentUser()).toEqual({
      id: 'u1',
      name: 'Real',
      email: 'r@example',
      roles: ['analyst'],
      grants: ['view_clear_passwords'],
    });
    expect(fetchImpl).toHaveBeenCalledWith(
      '/api/v1/auth/me',
      expect.objectContaining({ credentials: 'include' }),
    );
    await a.signIn({ returnTo: '//evil.example/' });
    expect(navigate).toHaveBeenCalledWith('/api/v1/auth/login?return_to=%2F');
    const signedOut = createOidcAdapter({
      apiBase: '/api',
      fetchImpl: vi.fn(async () => new Response('', { status: 401 })),
      navigate,
    });
    expect(await signedOut.currentUser()).toBeNull();
  });

  it('only accepts same-origin paths after sign-in', () => {
    expect(safeNext('/sessions?q=a')).toBe('/sessions?q=a');
    expect(safeNext('//evil.example')).toBe('/overview');
    expect(safeNext('https://evil.example')).toBe('/overview');
    expect(safeNext('/\\evil.example')).toBe('/overview');
    expect(safeNext(null)).toBe('/overview');
  });
});

describe('auth boundary', () => {
  it('redirects to sign-in, then back to the requested page', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/honeytokens?range=7d', roles: null });
    expect(await screen.findByRole('heading', { name: 'RSHoney console' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/sign-in');
    await user.click(screen.getByRole('button', { name: 'Viewer' }));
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
});
