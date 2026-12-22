import { useQueryClient } from '@tanstack/react-query';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { decideOperation, decidePermission, type Decision } from '@/api/access';
import type { OperationId } from '@/api/contract';
import { isApiError } from '@/api/errors';
import type { Permission, WhoAmI } from '@/api/schemas';
import type { SessionSignal } from '@/api/session';
import { useNotConfigured } from '@/api/notConfigured';
import { useTransport } from '@/api/TransportProvider';
import { ClockContext } from '@/app/time/TimeProvider';
import type { AuthAdapter, SignInRequest } from './types';

/**
 * `expired`: the API answered 401 during use; the app sends the user to sign in once, with the
 * URL to come back to.
 */
export type AuthStatus = 'loading' | 'signed-out' | 'expired' | 'signed-in' | 'error';

export interface AuthContextValue {
  status: AuthStatus;
  /** Who the API says the caller is (`whoAmI`), when signed in. */
  identity: WhoAmI | null;
  adapter: AuthAdapter;
  error: string | null;
  signIn: (request: SignInRequest) => Promise<void>;
  signOut: () => Promise<void>;
  /**
   * Signs in again without interaction when the adapter can (silent single sign-on after a
   * reload or an expired token). Resolves true when signed in afterwards; never throws.
   */
  restore: () => Promise<boolean>;
  /** Whether `restore()` is worth trying now. */
  canRestore: boolean;
  /** Decision for one permission, from `whoAmI` (modes and active named grants). */
  decide: (permission: Permission) => Decision;
  /** Decision for an operation, from its declared access in the contract. */
  decideOperation: (id: OperationId) => Decision;
}

interface State {
  status: AuthStatus;
  identity: WhoAmI | null;
  error: string | null;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function message(err: unknown): string {
  return err instanceof Error ? err.message : 'Sign-in failed';
}

export function AuthProvider({
  adapter,
  session,
  children,
}: {
  adapter: AuthAdapter;
  session: SessionSignal;
  children: ReactNode;
}) {
  const transport = useTransport();
  const queryClient = useQueryClient();
  const clock = useContext(ClockContext);
  const [state, setState] = useState<State>(() => ({
    // A held sign-in, or one the provider may give back silently (after a reload), is checked
    // before anything is shown.
    status: adapter.isSignedIn() || adapter.canRestore?.() ? 'loading' : 'signed-out',
    identity: null,
    error: null,
  }));

  const fetchIdentity = useCallback(async (): Promise<WhoAmI> => {
    const result = await transport.call('whoAmI');
    return result.body;
  }, [transport]);

  useEffect(() => {
    if (!adapter.isSignedIn() && !adapter.canRestore?.()) return;
    let live = true;
    const run = async () => {
      if (!adapter.isSignedIn() && !(await adapter.restore?.())) {
        if (live) setState({ status: 'signed-out', identity: null, error: null });
        return;
      }
      try {
        const identity = await fetchIdentity();
        if (live) setState({ status: 'signed-in', identity, error: null });
      } catch (err) {
        if (!live) return;
        if (isApiError(err) && err.isUnauthenticated)
          setState({ status: 'signed-out', identity: null, error: null });
        else setState({ status: 'error', identity: null, error: message(err) });
      }
    };
    void run();
    return () => {
      live = false;
    };
  }, [adapter, fetchIdentity]);

  const restore = useCallback(async (): Promise<boolean> => {
    if (!adapter.restore || !(adapter.isSignedIn() || adapter.canRestore?.())) return false;
    try {
      if (!(await adapter.restore())) return false;
      const identity = await fetchIdentity();
      queryClient.clear();
      setState({ status: 'signed-in', identity, error: null });
      return true;
    } catch {
      adapter.expire();
      return false;
    }
  }, [adapter, fetchIdentity, queryClient]);

  // A 401 during use: drop the sign-in once; later 401s of the same burst change nothing.
  useEffect(
    () =>
      session.subscribe(() => {
        adapter.expire();
        setState((s) =>
          s.status === 'signed-in' ? { status: 'expired', identity: null, error: null } : s,
        );
        queryClient.clear();
      }),
    [session, adapter, queryClient],
  );

  const signIn = useCallback(
    async (request: SignInRequest) => {
      await adapter.signIn(request);
      try {
        const identity = await fetchIdentity();
        queryClient.clear();
        setState({ status: 'signed-in', identity, error: null });
      } catch (err) {
        adapter.expire();
        throw err;
      }
    },
    [adapter, fetchIdentity, queryClient],
  );

  const signOut = useCallback(async () => {
    await adapter.signOut();
    queryClient.clear();
    setState({ status: 'signed-out', identity: null, error: null });
  }, [adapter, queryClient]);

  const value = useMemo<AuthContextValue>(
    () => ({
      ...state,
      adapter,
      signIn,
      signOut,
      restore,
      // Read with the state it belongs to: it changes only with a sign-in, a sign-out or a 401.
      canRestore: state.status !== 'signed-in' && (adapter.canRestore?.() ?? false),
      decide: (p) => decidePermission(state.identity, p, clock()),
      decideOperation: (id) => decideOperation(state.identity, id, clock()),
    }),
    [state, adapter, signIn, signOut, restore, clock],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}

/** Decision for one permission (allowed, mode, reason to show next to a disabled control). */
export function usePermission(permission: Permission): Decision {
  return useAuth().decide(permission);
}

/**
 * Decision for an operation, from its declared access (`x-rsh-access`) and `whoAmI`, and from
 * what the server has said it has not configured: once it answered `not_configured`, the
 * operation (or that variant of it) is refused with the server's words.
 */
export function useOperationAccess(id: OperationId, variant?: string): Decision {
  const decision = useAuth().decideOperation(id);
  const missing = useNotConfigured(id, variant);
  return decision.allowed && missing
    ? { ...decision, allowed: false, reason: missing.detail, notConfigured: true }
    : decision;
}

/** True when the caller holds the permission in a mode that lets them act now. */
export function useCan(permission: Permission): boolean {
  return usePermission(permission).allowed;
}
