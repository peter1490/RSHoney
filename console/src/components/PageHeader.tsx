import type { ReactNode } from 'react';
import { Link } from 'react-router';
import styles from './Page.module.css';

export interface Crumb {
  label: string;
  to?: string;
}

export interface PageHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  /** Badges and markers next to the title. */
  meta?: ReactNode;
  actions?: ReactNode;
  breadcrumbs?: Crumb[];
}

/** The top of every page: one <h1>, optional breadcrumbs, description and actions. */
export function PageHeader({ title, description, meta, actions, breadcrumbs }: PageHeaderProps) {
  return (
    <header className={styles.header}>
      <div className={styles.titles}>
        {breadcrumbs && breadcrumbs.length > 0 && (
          <nav aria-label="Breadcrumb">
            <ol className={styles.crumbs}>
              {breadcrumbs.map((c) => (
                <li key={c.label}>
                  {c.to ? (
                    <Link to={c.to}>{c.label}</Link>
                  ) : (
                    <span aria-current="page">{c.label}</span>
                  )}
                </li>
              ))}
            </ol>
          </nav>
        )}
        <div className={styles.titleRow}>
          <h1>{title}</h1>
          {meta}
        </div>
        {description && <p className={styles.description}>{description}</p>}
      </div>
      {actions && <div className={styles.actions}>{actions}</div>}
    </header>
  );
}

/** Standard page container (padding and vertical rhythm). */
export function Page({ children, label }: { children: ReactNode; label?: string }) {
  return (
    <div className={styles.page} aria-label={label}>
      {children}
    </div>
  );
}
