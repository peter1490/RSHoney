import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { decide, type Capability, type Decision } from './permissions';
import type { AuthAdapter, SignInRequest, User } from './types';

export type AuthStatus = 'loading' | 'signed-out' | 'signed-in' | 'error';

export interface AuthContextValue {
  status: AuthStatus;
  user: User | null;
  adapter: AuthAdapter;
  error: string | null;
  signIn: (request: SignInRequest) => Promise<void>;
  signOut: () => Promise<void>;
  decide: (capability: Capability) => Decision;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ adapter, children }: { adapter: AuthAdapter; children: ReactNode }) {
  const [state, setState] = useState<{
    status: AuthStatus;
    user: User | null;
    error: string | null;
  }>({ status: 'loading', user: null, error: null });

  useEffect(() => {
    let live = true;
    adapter.currentUser().then(
      (user) => {
        if (live) setState({ status: user ? 'signed-in' : 'signed-out', user, error: null });
      },
      (err: unknown) => {
        if (live)
          setState({
            status: 'error',
            user: null,
            error: err instanceof Error ? err.message : String(err),
          });
      },
    );
    return () => {
      live = false;
    };
  }, [adapter]);

  const signIn = useCallback(
    async (request: SignInRequest) => {
      const user = await adapter.signIn(request);
      if (user) setState({ status: 'signed-in', user, error: null });
    },
    [adapter],
  );

  const signOut = useCallback(async () => {
    await adapter.signOut();
    setState({ status: 'signed-out', user: null, error: null });
  }, [adapter]);

  const value = useMemo<AuthContextValue>(
    () => ({ ...state, adapter, signIn, signOut, decide: (c) => decide(state.user, c) }),
    [state, adapter, signIn, signOut],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}

/** Permission decision for the signed-in user (allowed, mode, reason for a disabled control). */
export function usePermission(capability: Capability): Decision {
  return useAuth().decide(capability);
}

/** True when the signed-in user holds the capability in any mode. */
export function useCan(capability: Capability): boolean {
  return usePermission(capability).allowed;
}
