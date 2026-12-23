import { AlertOctagon, Construction, Inbox } from 'lucide-react';
import type { ReactNode } from 'react';
import { ApiError, errorSentence, outcomeUnknown } from '@/api/errors';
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

/** Title and sentence for an error, the same in error states and toasts. */
export function describeApiError(error: unknown): {
  title: string;
  message: string;
  unavailable: boolean;
} {
  if (error instanceof ApiError) {
    const detail = error.detail ?? '';
    const base = { unavailable: false };
    if (error.isNotConfigured)
      return {
        title: 'Not configured on this server',
        message: detail || error.title,
        unavailable: true,
      };
    if (error.isUnavailable)
      return {
        title: 'Not available yet',
        message:
          error.code === 'not_mocked'
            ? `${detail} This view stays unavailable until then.`
            : 'The API does not offer this yet.',
        unavailable: true,
      };
    if (error.isNotFound) return { ...base, title: 'Not found', message: detail || error.title };
    if (error.code === 'grant_required')
      return {
        ...base,
        title: 'Needs a named grant',
        message: detail || 'Ask an administrator for a named grant; every use is audited.',
      };
    if (error.isForbidden)
      return {
        ...base,
        title: 'Not permitted',
        message: detail || 'Your roles do not allow this.',
      };
    if (error.isPreconditionFailed)
      return {
        ...base,
        title: 'Changed by someone else',
        message: 'It changed since you loaded it. Reload, check the new version, and try again.',
      };
    if (error.isPreconditionRequired)
      return {
        ...base,
        title: 'Reload needed',
        message: 'Load the latest version before changing it.',
      };
    if (error.isRateLimited)
      return {
        ...base,
        title: 'Too many requests',
        message:
          error.retryAfterSeconds !== null
            ? `Try again in ${error.retryAfterSeconds} s.`
            : 'Try again in a moment.',
      };
    // A change whose answer says neither that it was made nor that it was refused.
    if (outcomeUnknown(error))
      return {
        ...base,
        title: 'Outcome unknown',
        message: `${errorSentence(error)} It may have been done: check before you try again.`,
      };
    if (error.code === 'network')
      return { ...base, title: 'The API could not be reached', message: detail || error.title };
    return {
      ...base,
      title: error.status ? `Request failed (${error.status})` : 'Request failed',
      message: detail || error.title,
    };
  }
  if (error instanceof Error)
    return { title: 'Something went wrong', message: error.message, unavailable: false };
  return { title: 'Something went wrong', message: String(error), unavailable: false };
}

/** One line for a toast: the error's title and sentence. */
export function describeError(error: unknown): string {
  const d = describeApiError(error);
  return `${d.title}. ${d.message}`.trim();
}

/**
 * The title or name of the notice of a failed change: `failed` when nothing was changed, never
 * when it may have been.
 */
export function failureTitle(error: unknown, failed: string, unknown = 'Outcome unknown'): string {
  return outcomeUnknown(error) ? unknown : failed;
}

/** A failed load, with the reason and a retry. */
export function ErrorState({ error, title, onRetry, compact }: ErrorStateProps) {
  const d = describeApiError(error);
  if (d.unavailable)
    return (
      <div
        className={cx(styles.state, compact && styles.compact)}
        role="status"
        data-unavailable=""
      >
        <span className={styles.icon} aria-hidden="true">
          <Construction size={18} />
        </span>
        <p className={styles.title}>{d.title}</p>
        <p className={styles.description}>{d.message}</p>
      </div>
    );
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
