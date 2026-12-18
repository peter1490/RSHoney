import { NavLink, useLocation } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import styles from './credentials.module.css';
import { paths } from '@/app/paths';

const LINKS = [
  { to: paths.credentials, label: 'Attempts', end: true },
  { to: paths.credentialPatterns, label: 'Patterns', end: false },
  { to: paths.credentialDirectory, label: 'Directory matches', end: false },
  { to: paths.honeyCredentials, label: 'Honey credentials', end: false },
  { to: paths.validityChecks, label: 'Validity checks', end: false },
] as const;

/** Switches between the credential views; every view keeps the time range. */
export function CredentialsNav() {
  const { search } = useLocation();
  return (
    <nav aria-label="Credential views" className={styles.nav}>
      {LINKS.map((l) => (
        <NavLink
          key={l.to}
          end={l.end}
          to={withGlobalParams(l.to, search)}
          className={styles.navLink}
        >
          {l.label}
        </NavLink>
      ))}
    </nav>
  );
}
