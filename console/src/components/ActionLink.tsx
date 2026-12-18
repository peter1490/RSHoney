import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { Button, cx, type ButtonSize, type ButtonVariant } from './Button';
import styles from './Button.module.css';

export interface ActionLinkProps {
  /** Console path (built with `paths`, never a URL taken from data). */
  to: string;
  children: ReactNode;
  icon?: ReactNode;
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Rendered as a disabled button, with `title` as the reason. */
  disabled?: boolean;
  title?: string;
}

/**
 * A step that leads to another page (push indicators to a feed, open the disclosure builder…),
 * shown like a button. Disabled when the caller may not take the step, with the reason as a
 * tooltip: the control stays visible so that the analyst learns the step exists.
 */
export function ActionLink({
  to,
  children,
  icon,
  variant = 'secondary',
  size = 'sm',
  disabled,
  title,
}: ActionLinkProps) {
  if (disabled)
    return (
      <Button variant={variant} size={size} icon={icon} disabled title={title}>
        {children}
      </Button>
    );
  return (
    <Link
      to={to}
      title={title}
      className={cx(styles.button, styles[variant], size !== 'md' && styles[size])}
      style={{ textDecoration: 'none' }}
    >
      {icon}
      {children}
    </Link>
  );
}
