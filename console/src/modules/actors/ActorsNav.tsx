import { NavLink, useLocation } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import { actorPaths } from './paths';
import styles from './actors.module.css';

/** Switches between the actor list and the campaign list; both keep the time range. */
export function ActorsNav() {
  const { search } = useLocation();
  return (
    <nav aria-label="Actors and campaigns" className={styles.nav}>
      <NavLink end to={withGlobalParams(actorPaths.list, search)} className={styles.navLink}>
        Actors
      </NavLink>
      <NavLink to={withGlobalParams(actorPaths.campaigns, search)} className={styles.navLink}>
        Campaigns
      </NavLink>
    </nav>
  );
}
