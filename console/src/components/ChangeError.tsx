import { errorSentence, fieldProblemsOf, isApiError, outcomeUnknown } from '@/api/errors';
import styles from './Notice.module.css';

export interface ChangeErrorProps {
  /** The failure of the last attempt; nothing is shown without one. */
  error: unknown;
  /** Accessible name of the alert (default "Refused"). */
  label?: string;
}

/**
 * Why a change did not succeed: the API's detail (a 412 asks to reload, a 501 says what the
 * server has not configured, or "not available yet") and the field errors it named, as an alert.
 * One that may have been made reads "Outcome unknown", whatever `label` says. Everything is
 * rendered as text.
 */
export function ChangeError({ error, label }: ChangeErrorProps) {
  if (!error) return null;
  const e = isApiError(error) ? error : null;
  const unsure = outcomeUnknown(error);
  const fields = fieldProblemsOf(error);
  const title = unsure
    ? `${errorSentence(error)} It may have been done: check before you try again.`
    : e
      ? e.isPreconditionFailed
        ? 'It changed since you loaded it. Reload it, check the new version, and try again.'
        : e.isNotConfigured
          ? `Not configured on this server: ${e.detail ?? e.title}`
          : e.isUnavailable
            ? `Not available yet: ${e.detail ?? e.title}`
            : (e.detail ?? e.title)
      : error instanceof Error
        ? error.message
        : String(error);
  return (
    <div
      role="alert"
      aria-label={unsure ? 'Outcome unknown' : (label ?? 'Refused')}
      className={styles.errors}
    >
      <p className={styles.errorText}>
        {unsure && <strong>Outcome unknown. </strong>}
        {title}
      </p>
      {fields.length > 0 && (
        <ul className={styles.list}>
          {fields.map((f, i) => (
            <li key={`${f.field}-${i}`}>
              <span className="mono">{f.field}</span>: {f.message}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export interface FieldErrorsProps {
  errors: readonly { field: string; message: string }[];
  /** Accessible name of the list (default "Problems"). */
  label?: string;
}

/** Field errors of a refused change, as a list announced as an alert (rendered as text). */
export function FieldErrors({ errors, label = 'Problems' }: FieldErrorsProps) {
  if (errors.length === 0) return null;
  return (
    <ul className={styles.errors} role="alert" aria-label={label}>
      {errors.map((e, i) => (
        <li key={i}>
          <span className={styles.mono}>{e.field}</span>: {e.message}
        </li>
      ))}
    </ul>
  );
}
