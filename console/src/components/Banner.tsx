import { AlertTriangle, Info } from 'lucide-react';
import type { ReactNode } from 'react';
import { cx } from './Button';
import styles from './Notice.module.css';

export interface BannerProps {
  /** `info` is a note; `warning` and `danger` are announced as alerts. */
  tone?: 'info' | 'warning' | 'danger';
  children: ReactNode;
  /** Accessible name of the banner. */
  label?: string;
}

/** A message across the content: an informative note or an alert, with its icon. */
export function Banner({ tone = 'info', children, label }: BannerProps) {
  const Icon = tone === 'info' ? Info : AlertTriangle;
  return (
    <div
      className={cx(styles.banner, styles[`banner_${tone}`])}
      role={tone === 'info' ? 'note' : 'alert'}
      aria-label={label}
    >
      <Icon size={16} aria-hidden="true" />
      <div className={styles.bannerBody}>{children}</div>
    </div>
  );
}
