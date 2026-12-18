import { lazy, Suspense, useEffect, useState } from 'react';
import { Navigate, useNavigate, useSearchParams } from 'react-router';
import { useAuth, type DevIdentity } from '@/auth';
import { Badge, Button, Spinner } from '@/components';
import { config } from '../config';
import { paths } from '../paths';
import { BrandMark } from '../shell/Sidebar';
import styles from './pages.module.css';

/** Production builds replace this with `null`, so the picker is not bundled. */
const DevSignIn = import.meta.env.PROD ? null : lazy(() => import('./DevSignIn'));

/**
 * Only same-origin paths are accepted as a post-sign-in destination (no open redirect), and
 * never the sign-in page itself (no loop).
 */
export function safeNext(value: string | null): string {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\'))
    return paths.overview;
  if (
    value === paths.signIn ||
    value.startsWith(`${paths.signIn}?`) ||
    value.startsWith(`${paths.signIn}/`)
  )
    return paths.overview;
  return value;
}

/** Sign-in: single sign-on, or the development identity picker against the mock. */
export function SignInPage() {
  const { status, adapter, signIn, restore, canRestore } = useAuth();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const next = safeNext(params.get('next'));
  const expired = params.get('reason') === 'expired';
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // An expired or missing token is first renewed silently from the provider's session; the
  // button is offered only when that fails.
  const [silent, setSilent] = useState<'trying' | 'done'>(() =>
    canRestore && status !== 'loading' ? 'trying' : 'done',
  );
  useEffect(() => {
    if (silent !== 'trying') return;
    let live = true;
    void restore().then(() => {
      if (live) setSilent('done');
    });
    return () => {
      live = false;
    };
  }, [silent, restore]);

  if (status === 'signed-in') return <Navigate to={next} replace />;

  const sso = async () => {
    setBusy(true);
    setError(null);
    try {
      await signIn({});
      navigate(next, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  };
  const dev = async (identity: DevIdentity) => {
    await signIn({ identity });
    navigate(next, { replace: true });
  };

  return (
    <div className={styles.center}>
      <main className={styles.panel}>
        <div className={styles.brand}>
          <BrandMark />
          <h1 style={{ fontSize: 'var(--text-lg)' }}>RSHoney console</h1>
          <Badge tone={config.environment === 'production' ? 'danger' : 'info'}>
            {config.environment}
          </Badge>
        </div>
        {expired && (
          <p className={styles.note} role="status">
            Your session ended. Sign in again to return to the page you were on.
          </p>
        )}
        {status === 'loading' ? (
          <Spinner label="Checking your session" />
        ) : silent === 'trying' ? (
          <Spinner label="Renewing your session" />
        ) : adapter.kind === 'dev' && DevSignIn ? (
          <Suspense fallback={<Spinner label="Loading" />}>
            <DevSignIn onSubmit={dev} />
          </Suspense>
        ) : (
          <div className={styles.form}>
            <p>Sign in with your organisation account. Multi-factor authentication is required.</p>
            <Button variant="primary" onClick={() => void sso()} loading={busy}>
              Continue with single sign-on
            </Button>
            {error && (
              <p className={styles.error} role="alert">
                {error}
              </p>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
