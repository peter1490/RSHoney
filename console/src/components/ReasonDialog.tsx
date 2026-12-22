import { useState, type ReactNode } from 'react';
import type { FieldProblem } from '@/api/schemas';
import { Button, cx } from './Button';
import { Dialog } from './Dialog';
import { Field, Textarea } from './Input';
import styles from './Notice.module.css';

export interface ReasonDialogProps {
  title: string;
  description: ReactNode;
  /** Label of the confirming button. */
  confirm: string;
  danger?: boolean;
  /** Extra fields shown above the reason. */
  children?: ReactNode;
  /** Extra condition for the confirm button (fields above are valid). */
  ready?: boolean;
  busy?: boolean;
  /** Field errors from the API (422), shown under the field they name. */
  fieldErrors?: readonly FieldProblem[];
  /** A refusal that is not about a field (403, 409, 412), shown above the buttons. */
  error?: string | null;
  /** Why it cannot be asked for (what the server said it has not configured). */
  disabledReason?: string | null;
  onConfirm: (reason: string) => void;
  onClose: () => void;
  /** Bounds the API applies to the reason. */
  minReason?: number;
  maxReason?: number;
}

/**
 * Confirmation of an analyst operation with the reason the API records with it (bounded by
 * `minReason` and `maxReason`). The dialog stays open on a refusal so the analyst can read why
 * and correct the input. Pair it with `useOperation` (`@/api/useOperation`).
 */
export function ReasonDialog({
  title,
  description,
  confirm,
  danger,
  children,
  ready = true,
  busy,
  fieldErrors = [],
  error,
  disabledReason,
  onConfirm,
  onClose,
  minReason = 1,
  maxReason = 1000,
}: ReasonDialogProps) {
  const [reason, setReason] = useState('');
  const trimmed = reason.trim();
  const ok = ready && !disabledReason && trimmed.length >= minReason && reason.length <= maxReason;
  const reasonError = fieldErrors.find((e) => e.field === 'reason')?.message;
  const submit = () => {
    if (ok && !busy) onConfirm(trimmed);
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={description}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={danger ? 'danger' : 'primary'}
            disabled={!ok}
            title={disabledReason ?? undefined}
            loading={busy}
            onClick={submit}
          >
            {confirm}
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {children}
        <Field
          label="Reason (recorded with the operation and in the audit log)"
          hint={`${minReason}–${maxReason} characters`}
          error={reasonError}
        >
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={maxReason}
            required
          />
        </Field>
        {disabledReason && !error && (
          <p role="alert" className={cx(styles.banner, styles.banner_warning)}>
            Not configured on this server: {disabledReason}.
          </p>
        )}
        {error && (
          <p role="alert" className={cx(styles.banner, styles.banner_warning)}>
            {error}
          </p>
        )}
      </form>
    </Dialog>
  );
}
