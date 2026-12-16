import { NavLink, useLocation } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import { credentialPaths } from './paths';
import styles from './credentials.module.css';

const LINKS = [
  { to: credentialPaths.attempts, label: 'Attempts', end: true },
  { to: credentialPaths.patterns, label: 'Patterns', end: false },
  { to: credentialPaths.directory, label: 'Directory matches', end: false },
  { to: credentialPaths.honey, label: 'Honey credentials', end: false },
  { to: credentialPaths.validity, label: 'Validity checks', end: false },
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
