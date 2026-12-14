import { AlertOctagon, Inbox } from 'lucide-react';
import type { ReactNode } from 'react';
import { ApiError } from '@/api/client';
import { Button, cx } from './Button';
import styles from './State.module.css';

export interface EmptyStateProps {
  title: string;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
}

/** "Nothing here" with what to do next. */
export function EmptyState({ title, description, icon, action, compact }: EmptyStateProps) {
  return (
    <div className={cx(styles.state, compact && styles.compact)}>
      <span className={styles.icon} aria-hidden="true">
        {icon ?? <Inbox size={18} />}
      </span>
      <p className={styles.title}>{title}</p>
      {description && <p className={styles.description}>{description}</p>}
      {action}
    </div>
  );
}

export interface ErrorStateProps {
  error: unknown;
  title?: string;
  onRetry?: () => void;
  compact?: boolean;
}

function describe(error: unknown): { title: string; message: string } {
  if (error instanceof ApiError) {
    if (error.status === 404) return { title: 'Not found', message: error.message };
    if (error.status === 403)
      return { title: 'Not permitted', message: 'Your role does not allow this view.' };
    return { title: `Request failed (${error.status})`, message: error.message };
  }
  if (error instanceof Error) return { title: 'Something went wrong', message: error.message };
  return { title: 'Something went wrong', message: String(error) };
}

/** A failed load, with the reason and a retry. */
export function ErrorState({ error, title, onRetry, compact }: ErrorStateProps) {
  const d = describe(error);
  return (
    <div className={cx(styles.state, compact && styles.compact)} role="alert">
      <span className={cx(styles.icon, styles.errorIcon)} aria-hidden="true">
        <AlertOctagon size={18} />
      </span>
      <p className={styles.title}>{title ?? d.title}</p>
      <p className={styles.description}>{d.message}</p>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}
