/**
 * Controls that follow the caller's access decisions (`@/auth`): a gate around a page section
 * and a button the caller's roles may refuse. Disabled controls say why, so a refusal is never
 * a dead end.
 *
 * Imported from `@/components/access` (not the `@/components` index, which `@/auth` uses).
 */

import type { ReactNode } from 'react';
import type { OperationId } from '@/api/contract';
import { useAuth, useOperationAccess } from '@/auth';
import { Button, type ButtonProps } from './Button';
import { EmptyState } from './EmptyState';

/**
 * Renders `children` when the caller may call `operation`; otherwise says which permission is
 * missing (the API would refuse it: the console avoids the dead end).
 */
export function Gate({ operation, children }: { operation: OperationId; children: ReactNode }) {
  const d = useAuth().decideOperation(operation);
  if (!d.allowed)
    return <EmptyState title="Not available with your roles" description={d.reason} />;
  return <>{children}</>;
}

/**
 * A button the caller's access to `operation` may refuse: disabled, with the reason as its title
 * (their roles, or what the server said it has not configured). `disabledReason` disables it for
 * another reason (the object's state).
 */
export function GatedButton({
  operation,
  operationVariant,
  disabledReason,
  disabled,
  ...props
}: ButtonProps & {
  operation: OperationId;
  /** The part of the operation this button asks for, when the server refuses by part. */
  operationVariant?: string;
  disabledReason?: string | null;
}) {
  const access = useOperationAccess(operation, operationVariant);
  const reason = !access.allowed ? access.reason : (disabledReason ?? null);
  return (
    <Button
      {...props}
      disabled={disabled || !access.allowed || !!disabledReason}
      title={reason ?? props.title}
    />
  );
}
