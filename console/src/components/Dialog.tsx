import { X } from 'lucide-react';
import { useEffect, useId, useLayoutEffect, useRef, type ReactNode, type RefObject } from 'react';
import { useModalOnTop } from '@/api/overdue';
import { cx, IconButton } from './Button';
import { OverdueNotice } from './OverdueNotice';
import styles from './Dialog.module.css';

const FOCUSABLE = 'a[href], button, input, select, textarea, [tabindex]';

export interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  size?: 'sm' | 'md' | 'lg' | 'xl';
  /** Element to focus when the dialog opens; defaults to the first focusable element. */
  initialFocus?: RefObject<HTMLElement | null>;
}

/**
 * Modal dialog on the native <dialog> element: focus is contained by the browser, Escape closes,
 * the backdrop click closes, and focus returns to the element that opened it.
 */
export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = 'md',
  initialFocus,
}: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const descId = useId();
  const onCloseRef = useRef(onClose);
  useLayoutEffect(() => {
    onCloseRef.current = onClose;
  });

  // What is behind a modal dialog cannot be read: a change with no answer is said in it.
  const onTop = useModalOnTop(open);

  useEffect(() => {
    const el = ref.current;
    if (!el || !open) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!el.open) el.showModal();
    // Text too long for the window with nothing to focus in it: the keyboard scrolls the body.
    const body = bodyRef.current;
    if (body && body.scrollHeight > body.clientHeight && !body.querySelector(FOCUSABLE))
      body.tabIndex = 0;
    const target =
      initialFocus?.current ??
      el.querySelector<HTMLElement>(
        // A disabled control takes no focus (the fixed name of a record being edited).
        '[data-autofocus]:enabled, input:enabled, select:enabled, textarea:enabled, ' +
          'button:enabled:not([data-dialog-close])',
      ) ??
      // Nothing to fill in yet: the Close button, so that the focus is in the dialog.
      el.querySelector<HTMLElement>('button');
    target?.focus();
    const onCancel = (e: Event) => {
      e.preventDefault();
      onCloseRef.current();
    };
    el.addEventListener('cancel', onCancel);
    return () => {
      el.removeEventListener('cancel', onCancel);
      if (el.open) el.close();
      // The opener may be gone (a button of a page left behind): the page takes the focus.
      if (previous && previous !== document.body && previous.isConnected) previous.focus();
      else document.getElementById('main')?.focus();
    };
  }, [open, initialFocus]);

  if (!open) return null;
  return (
    // The backdrop is part of the <dialog> box: a click whose target is the dialog itself is outside the content.
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions
    <dialog
      ref={ref}
      className={cx(styles.dialog, size !== 'md' && styles[size])}
      aria-labelledby={titleId}
      aria-describedby={description ? descId : undefined}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={styles.inner}>
        <div className={styles.header}>
          <div>
            <h2 id={titleId}>{title}</h2>
            {description && (
              <p id={descId} className={styles.description}>
                {description}
              </p>
            )}
          </div>
          <IconButton
            label="Close"
            icon={<X size={16} />}
            size="sm"
            onClick={onClose}
            data-dialog-close=""
          />
        </div>
        {onTop && <OverdueNotice className={styles.overdue} />}
        {children && (
          <div ref={bodyRef} className={styles.body}>
            {children}
          </div>
        )}
        {footer && <div className={styles.footer}>{footer}</div>}
      </div>
    </dialog>
  );
}
