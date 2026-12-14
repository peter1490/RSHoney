import { useState, type FormEvent } from 'react';
import { Navigate, useNavigate, useSearchParams } from 'react-router';
import {
  devUser,
  ROLE_DESCRIPTION,
  ROLE_LABEL,
  ROLES,
  useAuth,
  type Capability,
  type Role,
} from '@/auth';
import { Badge, Button, Checkbox, Field, Spinner, TextInput } from '@/components';
import { config } from '../config';
import { paths } from '../paths';
import { BrandMark } from '../shell/Sidebar';
import styles from './pages.module.css';

/** Only same-origin paths are accepted as a post-sign-in destination (no open redirect). */
export function safeNext(value: string | null): string {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\'))
    return paths.overview;
  return value;
}

const PRESETS: { label: string; name: string; roles: Role[]; grants: Capability[] }[] = [
  { label: 'SOC analyst', name: 'Dev Analyst', roles: ['analyst'], grants: [] },
  { label: 'Viewer', name: 'Dev Viewer', roles: ['viewer'], grants: [] },
  {
    label: 'Intel + clear text',
    name: 'Dev Intel',
    roles: ['intel'],
    grants: ['view_clear_passwords'],
  },
  { label: 'Deception', name: 'Dev Deception', roles: ['deception'], grants: [] },
  { label: 'Admin', name: 'Dev Admin', roles: ['admin'], grants: [] },
];

/**
 * Sign-in. With single sign-on it hands over to the backend; in development it lets you pick a
 * name, roles and named grants, so that role-aware navigation and actions can be exercised.
 */
export function SignInPage() {
  const { status, adapter, signIn } = useAuth();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const next = safeNext(params.get('next'));
  const [name, setName] = useState('Dev Analyst');
  const [roles, setRoles] = useState<Role[]>(['analyst']);
  const [clearText, setClearText] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (status === 'signed-in') return <Navigate to={next} replace />;

  const toggleRole = (role: Role, on: boolean) =>
    setRoles((rs) => (on ? [...rs, role] : rs.filter((r) => r !== role)));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (adapter.kind === 'dev' && roles.length === 0) {
      setError('Choose at least one role.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (adapter.kind === 'dev') {
        await signIn({ user: devUser(name, roles, clearText ? ['view_clear_passwords'] : []) });
        navigate(next, { replace: true });
      } else {
        await signIn({ returnTo: next });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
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
        {status === 'loading' ? (
          <Spinner label="Checking your session" />
        ) : adapter.kind === 'oidc' ? (
          <form className={styles.form} onSubmit={submit}>
            <p>Sign in with your organisation account. Multi-factor authentication is required.</p>
            <Button variant="primary" type="submit" loading={busy}>
              Continue with single sign-on
            </Button>
            {error && (
              <p className={styles.error} role="alert">
                {error}
              </p>
            )}
          </form>
        ) : (
          <form className={styles.form} onSubmit={submit} aria-describedby="dev-signin-note">
            <p id="dev-signin-note" className={styles.note}>
              Development sign-in: no password, identity kept in this browser tab only. Production
              builds always use single sign-on.
            </p>
            <div className={styles.presets}>
              <span>Presets:</span>
              {PRESETS.map((p) => (
                <Button
                  key={p.label}
                  size="sm"
                  type="button"
                  onClick={() => {
                    setName(p.name);
                    setRoles(p.roles);
                    setClearText(p.grants.includes('view_clear_passwords'));
                  }}
                >
                  {p.label}
                </Button>
              ))}
            </div>
            <Field label="Display name">
              <TextInput
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={80}
                required
              />
            </Field>
            <fieldset className={styles.roles}>
              <legend>Roles (docs/05 §4)</legend>
              {ROLES.map((r) => (
                <span key={r}>
                  <Checkbox
                    label={ROLE_LABEL[r]}
                    checked={roles.includes(r)}
                    onChange={(e) => toggleRole(r, e.target.checked)}
                  />
                  <span className={styles.roleHint}>{ROLE_DESCRIPTION[r]}</span>
                </span>
              ))}
            </fieldset>
            <Checkbox
              label="Named grant: see attempted passwords in clear (Intel and Admin only, audited)"
              checked={clearText}
              onChange={(e) => setClearText(e.target.checked)}
            />
            {error && (
              <p className={styles.error} role="alert">
                {error}
              </p>
            )}
            <Button variant="primary" type="submit" loading={busy}>
              Sign in
            </Button>
          </form>
        )}
      </main>
    </div>
  );
}
