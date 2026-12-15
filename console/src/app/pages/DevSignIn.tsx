/**
 * The development identity picker. Loaded only when `import.meta.env.PROD` is false (see
 * `SignInPage`), so production bundles do not contain it.
 */

import { useState, type FormEvent } from 'react';
import type { Permission, Role } from '@/api/schemas';
import { PERMISSION_LABEL, ROLE_DESCRIPTION, ROLE_LABEL, ROLES, roleMode } from '@/auth';
import type { DevIdentity } from '@/auth';
import { Button, Checkbox, Field, TextInput } from '@/components';
import styles from './pages.module.css';

const PRESETS: { label: string; identity: DevIdentity }[] = [
  { label: 'SOC analyst', identity: { name: 'Dev Analyst', roles: ['analyst'], grants: [] } },
  { label: 'Viewer', identity: { name: 'Dev Viewer', roles: ['viewer'], grants: [] } },
  {
    label: 'Intel + clear text',
    identity: { name: 'Dev Intel', roles: ['intel'], grants: ['credentials.cleartext'] },
  },
  { label: 'Deception', identity: { name: 'Dev Deception', roles: ['deception'], grants: [] } },
  { label: 'Admin', identity: { name: 'Dev Admin', roles: ['admin'], grants: [] } },
];

/** Permissions some role holds through a named grant (offered as development grants). */
const GRANTABLE = (Object.keys(PERMISSION_LABEL) as Permission[]).filter((p) =>
  ROLES.some((r) => roleMode(r, p) === 'named_grant'),
);

export default function DevSignIn({
  onSubmit,
}: {
  onSubmit: (identity: DevIdentity) => Promise<void>;
}) {
  const [name, setName] = useState('Dev Analyst');
  const [roles, setRoles] = useState<Role[]>(['analyst']);
  const [grants, setGrants] = useState<Permission[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const toggle = <T,>(list: T[], value: T, on: boolean) =>
    on ? [...list, value] : list.filter((v) => v !== value);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (roles.length === 0) {
      setError('Choose at least one role.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onSubmit({ name, roles, grants });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
      setBusy(false);
    }
  };

  return (
    <form className={styles.form} onSubmit={submit} aria-describedby="dev-signin-note">
      <p id="dev-signin-note" className={styles.note}>
        Development sign-in against the mock API: no password, no token. The identity (roles only)
        is kept in this browser tab. Production builds always use single sign-on.
      </p>
      <div className={styles.presets}>
        <span>Presets:</span>
        {PRESETS.map((p) => (
          <Button
            key={p.label}
            size="sm"
            type="button"
            onClick={() => {
              setName(p.identity.name);
              setRoles(p.identity.roles);
              setGrants(p.identity.grants);
            }}
          >
            {p.label}
          </Button>
        ))}
      </div>
      <Field label="Display name">
        <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required />
      </Field>
      <fieldset className={styles.roles}>
        <legend>Roles</legend>
        {ROLES.map((r) => (
          <span key={r}>
            <Checkbox
              label={ROLE_LABEL[r]}
              checked={roles.includes(r)}
              onChange={(e) => setRoles((rs) => toggle(rs, r, e.target.checked))}
            />
            <span className={styles.roleHint}>{ROLE_DESCRIPTION[r]}</span>
          </span>
        ))}
      </fieldset>
      {GRANTABLE.map((p) => (
        <Checkbox
          key={p}
          label={`Named grant: ${PERMISSION_LABEL[p]}`}
          checked={grants.includes(p)}
          onChange={(e) => setGrants((gs) => toggle(gs, p, e.target.checked))}
        />
      ))}
      {error && (
        <p className={styles.error} role="alert">
          {error}
        </p>
      )}
      <Button variant="primary" type="submit" loading={busy}>
        Sign in
      </Button>
    </form>
  );
}
