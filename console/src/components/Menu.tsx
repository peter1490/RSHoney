import { Check } from 'lucide-react';
import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Button, cx, type ButtonProps } from './Button';
import styles from './Menu.module.css';

export type MenuEntry =
  | {
      type?: 'item';
      id: string;
      label: ReactNode;
      description?: ReactNode;
      icon?: ReactNode;
      onSelect: () => void;
      disabled?: boolean;
      danger?: boolean;
      /** Renders a checkable item (role menuitemcheckbox) that keeps the menu open. */
      checked?: boolean;
    }
  | { type: 'separator'; id: string }
  | { type: 'heading'; id: string; label: ReactNode };

export interface MenuButtonProps extends Omit<ButtonProps, 'onClick' | 'children'> {
  label: ReactNode;
  /** Accessible name when `label` is not text. */
  ariaLabel?: string;
  items: readonly MenuEntry[];
  align?: 'start' | 'end';
  /** Hides the visible label (icon-only trigger); `ariaLabel` is then required. */
  iconOnly?: boolean;
}

/**
 * Menu button (WAI-ARIA menu pattern): arrow keys move, Home/End jump, Escape closes and returns
 * focus, typing a letter jumps to the next matching item, clicking outside closes.
 */
export function MenuButton({
  label,
  ariaLabel,
  items,
  align = 'start',
  iconOnly,
  variant = 'secondary',
  size = 'md',
  ...buttonProps
}: MenuButtonProps) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const wrapperRef = useRef<HTMLDivElement>(null);

  const focusables = () =>
    Array.from(
      menuRef.current?.querySelectorAll<HTMLButtonElement>('[role^="menuitem"]:not(:disabled)') ??
        [],
    );

  useEffect(() => {
    if (!open) return;
    focusables()[0]?.focus();
    const onDown = (e: MouseEvent) => {
      if (!wrapperRef.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [open]);

  const close = (restoreFocus: boolean) => {
    setOpen(false);
    if (restoreFocus) buttonRef.current?.focus();
  };

  const onMenuKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const list = focusables();
    const idx = list.indexOf(document.activeElement as HTMLButtonElement);
    let next: HTMLButtonElement | undefined;
    if (e.key === 'ArrowDown') next = list[(idx + 1) % list.length];
    else if (e.key === 'ArrowUp') next = list[(idx - 1 + list.length) % list.length];
    else if (e.key === 'Home') next = list[0];
    else if (e.key === 'End') next = list[list.length - 1];
    else if (e.key === 'Escape') {
      e.preventDefault();
      close(true);
      return;
    } else if (e.key === 'Tab') {
      setOpen(false);
      return;
    } else if (e.key.length === 1 && /\S/.test(e.key)) {
      const lower = e.key.toLowerCase();
      const ordered = [...list.slice(idx + 1), ...list.slice(0, idx + 1)];
      next = ordered.find((el) => (el.textContent ?? '').trim().toLowerCase().startsWith(lower));
    }
    if (next) {
      e.preventDefault();
      next.focus();
    }
  };

  return (
    <div className={styles.wrapper} ref={wrapperRef}>
      <Button
        ref={buttonRef}
        variant={variant}
        size={size}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={ariaLabel}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' && !open) {
            e.preventDefault();
            setOpen(true);
          }
        }}
        {...buttonProps}
      >
        {iconOnly ? null : label}
      </Button>
      {open && (
        <div
          id={menuId}
          role="menu"
          aria-label={ariaLabel ?? (typeof label === 'string' ? label : undefined)}
          ref={menuRef}
          className={cx(styles.menu, align === 'end' && styles.end)}
          onKeyDown={onMenuKeyDown}
          tabIndex={-1}
        >
          {items.map((item) => {
            if (item.type === 'separator')
              return <div key={item.id} role="separator" className={styles.separator} />;
            if (item.type === 'heading')
              return (
                <div key={item.id} className={styles.heading} role="presentation">
                  {item.label}
                </div>
              );
            const checkable = item.checked !== undefined;
            return (
              <button
                key={item.id}
                type="button"
                role={checkable ? 'menuitemcheckbox' : 'menuitem'}
                aria-checked={checkable ? item.checked : undefined}
                tabIndex={-1}
                disabled={item.disabled}
                className={cx(styles.item, item.danger && styles.danger)}
                onClick={() => {
                  item.onSelect();
                  if (!checkable) close(true);
                }}
              >
                {checkable ? (
                  <span className={styles.check}>
                    {item.checked ? <Check size={14} aria-hidden="true" /> : null}
                  </span>
                ) : (
                  item.icon
                )}
                <span className={styles.text}>
                  <span>{item.label}</span>
                  {item.description && (
                    <span className={styles.description}>{item.description}</span>
                  )}
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
