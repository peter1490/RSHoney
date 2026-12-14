import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router';
import { paths } from '@/app/paths';
import { ErrorState, Spinner } from '@/components';
import { useAuth } from './AuthProvider';

/** Auth boundary: children render only for a signed-in user; others go to the sign-in page. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { status, error } = useAuth();
  const location = useLocation();
  if (status === 'loading') {
    return (
      <div style={{ display: 'grid', placeItems: 'center', minHeight: '100vh' }}>
        <Spinner label="Checking your session" />
      </div>
    );
  }
  if (status === 'error') {
    return (
      <div style={{ display: 'grid', placeItems: 'center', minHeight: '100vh' }}>
        <ErrorState
          error={new Error(error ?? 'Session check failed')}
          title="Could not check your session"
          onRetry={() => window.location.reload()}
        />
      </div>
    );
  }
  if (status === 'signed-out') {
    const next = location.pathname + location.search;
    return <Navigate to={`${paths.signIn}?next=${encodeURIComponent(next)}`} replace />;
  }
  return <>{children}</>;
}
