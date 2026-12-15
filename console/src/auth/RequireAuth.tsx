import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router';
import { paths } from '@/app/paths';
import { ErrorState, Spinner } from '@/components';
import { useAuth } from './AuthProvider';

/**
 * Auth boundary: children render only for a signed-in caller. Others go to the sign-in page,
 * once, with the current URL to come back to; the sign-in page is outside this boundary, so an
 * expired session cannot loop.
 */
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
  if (status === 'signed-out' || status === 'expired') {
    const next = location.pathname + location.search + location.hash;
    const reason = status === 'expired' ? '&reason=expired' : '';
    return <Navigate to={`${paths.signIn}?next=${encodeURIComponent(next)}${reason}`} replace />;
  }
  return <>{children}</>;
}
