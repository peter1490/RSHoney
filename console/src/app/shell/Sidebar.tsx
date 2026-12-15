import { PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { Link, NavLink, useLocation } from 'react-router';
import { useAuth } from '@/auth';
import { moduleStatus } from '@/modules/discovery';
import { MODULE_GROUP_LABEL } from '@/modules/types';
import { navigationFor } from '@/modules/registry';
import { paths } from '../paths';
import { withGlobalParams } from '../navigation';
import styles from './Shell.module.css';

export function BrandMark() {
  return (
    <svg className={styles.brandMark} viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 2 21 7v10l-9 5-9-5V7z" fill="var(--color-brand)" />
      <path d="M12 7.5 16.5 10v5L12 17.5 7.5 15v-5z" fill="var(--color-sidebar-bg)" opacity="0.9" />
    </svg>
  );
}

/** Module navigation, grouped as in docs/05 §2 and filtered by the caller's permissions. */
export function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  const { decide } = useAuth();
  const location = useLocation();
  const groups = navigationFor((p) => decide(p).allowed);
  return (
    <aside className={styles.sidebar} aria-label="Sidebar">
      <Link
        to={withGlobalParams(paths.overview, location.search)}
        className={styles.brand}
        aria-label="RSHoney console, overview"
      >
        <BrandMark />
        <span className={styles.brandText}>RSHoney</span>
      </Link>
      <nav className={styles.nav} aria-label="Modules">
        {groups.map(({ group, modules }) => (
          <div key={group} className={styles.group}>
            <div className={styles.groupLabel} id={`nav-${group}`}>
              {MODULE_GROUP_LABEL[group]}
            </div>
            <ul className={styles.navList} aria-labelledby={`nav-${group}`}>
              {modules.map((m) => {
                const Icon = m.icon;
                return (
                  <li key={m.id}>
                    <NavLink
                      to={withGlobalParams(m.path, location.search)}
                      className={styles.navLink}
                      title={collapsed ? m.title : undefined}
                    >
                      <Icon size={16} className={styles.navIcon} aria-hidden="true" />
                      <span className={styles.navLabel}>{m.title}</span>
                      {moduleStatus(m.id) === 'placeholder' && (
                        <span className={styles.soon}>soon</span>
                      )}
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className={styles.sidebarFoot}>
        <button
          type="button"
          className={styles.collapseButton}
          onClick={onToggle}
          aria-expanded={!collapsed}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? (
            <PanelLeftOpen size={16} aria-hidden="true" />
          ) : (
            <PanelLeftClose size={16} aria-hidden="true" />
          )}
          <span className={styles.collapseText}>Collapse</span>
        </button>
      </div>
    </aside>
  );
}
