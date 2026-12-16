import { useState, type ReactNode } from 'react';
import { Button, Dialog, Field, Textarea } from '@/components';
import { ChangeError, styles } from './ui';

export interface ConfirmDialogProps {
  title: string;
  description?: ReactNode;
  confirmLabel: string;
  /** `danger` for destructive or outward-facing changes. */
  tone?: 'danger' | 'primary';
  /** Asks for a reason (1–1000 characters) and passes it to `onConfirm`. */
  reason?: { label: string; hint?: string } | null;
  onConfirm: (reason: string) => Promise<unknown>;
  onClose: () => void;
  /** The last failure, shown in the dialog (field errors included). */
  error?: unknown;
  children?: ReactNode;
}

/**
 * Confirmation of a change, with an optional reason. Sends once per click; the dialog stays open
 * on failure so the error and its fields can be read.
 */
export function ConfirmDialog({
  title,
  description,
  confirmLabel,
  tone = 'danger',
  reason,
  onConfirm,
  onClose,
  error,
  children,
}: ConfirmDialogProps) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const ready = !reason || text.trim().length > 0;
  const submit = async () => {
    if (!ready || busy) return;
    setBusy(true);
    try {
      await onConfirm(text.trim());
    } catch {
      // The caller shows the error (`error`).
    } finally {
      setBusy(false);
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
          <Button variant={tone} disabled={!ready} loading={busy} onClick={() => void submit()}>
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
          <Field label={reason.label} hint={reason.hint ?? '1 to 1000 characters'}>
            <Textarea
              value={text}
              onChange={(e) => setText(e.target.value)}
              rows={3}
              maxLength={1000}
            />
          </Field>
        )}
        <ChangeError error={error} />
      </form>
    </Dialog>
  );
}
