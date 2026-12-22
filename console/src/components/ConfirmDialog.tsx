import { useState, type ReactNode } from 'react';
import { isApiError } from '@/api/errors';
import { Button } from './Button';
import { ChangeError } from './ChangeError';
import { Dialog } from './Dialog';
import { Field, Textarea } from './Input';
import styles from './Notice.module.css';

/** Longest reason the API accepts with a change. */
const MAX_REASON = 1000;

export interface ConfirmDialogProps {
  title: string;
  description?: ReactNode;
  /** Label of the confirming button: it names the action. */
  confirmLabel: string;
  /** `danger` (default) for destructive or outward-facing changes. */
  tone?: 'danger' | 'primary';
  /** Asks for a reason (at least `minLength` characters, default 1) and passes it to `onConfirm`. */
  reason?: { label: string; hint?: string; minLength?: number } | null;
  /** A change in flight. A promise returned by `onConfirm` keeps the dialog busy too. */
  busy?: boolean;
  /** The last failure: a sentence, or the error itself (its detail and field errors are shown). */
  error?: unknown;
  onConfirm: (reason: string) => unknown;
  onClose: () => void;
  /** What the change does, shown above the reason. */
  children?: ReactNode;
  /**
   * Why the change cannot be asked for (what the server said it has not configured). A
   * `not_configured` error disables the button by itself.
   */
  disabledReason?: string | null;
}

/**
 * Asks before a destructive or outward-facing change; the confirm button names the action. It
 * sends once per click (Enter in a field submits too) and stays open on failure, so the error
 * and its fields can be read; the caller closes it on success.
 */
export function ConfirmDialog({
  title,
  description,
  confirmLabel,
  tone = 'danger',
  reason,
  busy = false,
  error,
  onConfirm,
  onClose,
  children,
  disabledReason,
}: ConfirmDialogProps) {
  const [text, setText] = useState('');
  const [pending, setPending] = useState(false);
  const minLength = reason?.minLength ?? 1;
  // Asking again changes nothing when the server has nothing configured to do it.
  const refused =
    disabledReason ?? (isApiError(error) && error.isNotConfigured ? error.detail : null);
  const ready = !refused && (!reason || text.trim().length >= minLength);
  const working = busy || pending;
  const submit = async () => {
    if (!ready || working) return;
    const result = onConfirm(text.trim());
    if (!(result instanceof Promise)) return;
    setPending(true);
    try {
      await result;
    } catch {
      // The caller shows the failure (`error`).
    } finally {
      setPending(false);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={description}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={tone}
            disabled={!ready}
            title={refused ?? undefined}
            loading={working}
            onClick={() => void submit()}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {children}
        {reason && (
          <Field
            label={reason.label}
            hint={reason.hint ?? `${minLength} to ${MAX_REASON} characters`}
          >
            <Textarea
              value={text}
              onChange={(e) => setText(e.target.value)}
              rows={3}
              maxLength={MAX_REASON}
              required
            />
          </Field>
        )}
        {disabledReason && !error && (
          <p role="alert" className={styles.errors}>
            Not configured on this server: {disabledReason}.
          </p>
        )}
        {typeof error === 'string' ? (
          <p role="alert" className={styles.errors}>
            {error}
          </p>
        ) : (
          <ChangeError error={error} />
        )}
      </form>
    </Dialog>
  );
}
