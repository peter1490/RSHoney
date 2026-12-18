import { NavLink, useLocation } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import styles from './actors.module.css';
import { paths } from '@/app/paths';

/** Switches between the actor list and the campaign list; both keep the time range. */
export function ActorsNav() {
  const { search } = useLocation();
  return (
    <nav aria-label="Actors and campaigns" className={styles.nav}>
      <NavLink end to={withGlobalParams(paths.actors, search)} className={styles.navLink}>
        Actors
      </NavLink>
      <NavLink to={withGlobalParams(paths.campaigns, search)} className={styles.navLink}>
        Campaigns
      </NavLink>
    </nav>
  );
}
