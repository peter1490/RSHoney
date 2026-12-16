/**
 * Two-person changes of the fleet (docs/05 §4: "making the platform more exposed takes two
 * people"). The API refuses such a change with 409 `approval_required`; the console files the
 * request with `createApproval` and shows it as pending. A second person approves it elsewhere
 * (admin module), then the requester executes it.
 */

import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import type { ApprovalKind, ApprovalView, Permission } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useOperationAccess, usePermission } from '@/auth';
import { Button, Field, Textarea } from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useCreateApproval } from './data';
import { ChangeError, styles } from './ui';

export const APPROVAL_KIND_LABEL: Partial<Record<ApprovalKind, string>> = {
  'decoy.exposure': 'Internet exposure',
  'decoy.egress_policy': 'Egress policy',
  'decoy.twin_policy': 'Twin policy',
  'killswitch.release': 'Kill-switch release',
};

/**
 * Permission the API checks before filing a request of each fleet kind. The contract states it
 * only in the `ApprovalKind` description, so it is repeated here; a kind not listed falls back
 * to `admin.manage`, as the API does for administrative kinds.
 */
export const APPROVAL_KIND_PERMISSION: Partial<Record<ApprovalKind, Permission>> = {
  'decoy.exposure': 'decoys.expose',
  'killswitch.release': 'decoys.expose',
  'decoy.egress_policy': 'policy.change',
  'decoy.twin_policy': 'policy.change',
};

/** Whether the caller may file a request of this kind: `createApproval` and the kind's permission. */
export function useApprovalAccess(kind: ApprovalKind) {
  const operation = useOperationAccess('createApproval');
  const permission = usePermission(APPROVAL_KIND_PERMISSION[kind] ?? 'admin.manage');
  return operation.allowed ? permission : operation;
}

/** Files a two-person request. */
export function useFileApproval() {
  const m = useCreateApproval();
  return {
    ...m,
    file: async (
      kind: ApprovalKind,
      objectId: string,
      reason: string,
      change?: Record<string, unknown> | null,
    ): Promise<ApprovalView> => {
      const res = await m.mutateAsync({
        body: { kind, object_id: objectId, reason, ...(change ? { change } : {}) },
      });
      return res.body;
    },
  };
}

/** A filed request, waiting for a second person (or its current status). */
export function ApprovalStatus({ approval }: { approval: ApprovalView }) {
  const location = useLocation();
  const pending = approval.effective_status === 'pending';
  return (
    <div role="status" aria-label="Approval request" className={styles.info}>
      <p style={{ margin: 0 }}>
        <strong>
          {pending
            ? 'Pending approval'
            : `Approval ${approval.effective_status.replace(/_/g, ' ')}`}
        </strong>{' '}
        — {APPROVAL_KIND_LABEL[approval.kind] ?? approval.kind}: <span>{approval.summary}</span>
      </p>
      <p className={styles.small} style={{ margin: 0 }}>
        Request{' '}
        <Link to={withGlobalParams(paths.approval(approval.id), location.search)}>
          {approval.id}
        </Link>{' '}
        by {approval.requested_by}, expires {formatTimestamp(approval.expires_at)}.{' '}
        {pending ? 'Nothing changes until a second person approves it and you execute it.' : ''}
      </p>
    </div>
  );
}

export interface ApprovalRequestProps {
  kind: ApprovalKind;
  objectId: string;
  change?: Record<string, unknown> | null;
  /** What needs the second approver, as a sentence start ("Internet exposure of this decoy"). */
  what: string;
  onFiled?: (approval: ApprovalView) => void;
}

/**
 * The request form shown when a change needs a second approver: a reason, then
 * `createApproval`. The control is disabled, with the reason, when the caller cannot file it.
 */
export function ApprovalRequest({ kind, objectId, change, what, onFiled }: ApprovalRequestProps) {
  const access = useApprovalAccess(kind);
  const approval = useFileApproval();
  const [reason, setReason] = useState('');
  const [filed, setFiled] = useState<ApprovalView | null>(null);
  const trimmed = reason.trim();
  const submit = async () => {
    if (!trimmed) return;
    try {
      const a = await approval.file(kind, objectId, trimmed, change);
      setFiled(a);
      onFiled?.(a);
    } catch {
      // Shown below from the mutation's error.
    }
  };
  if (filed) return <ApprovalStatus approval={filed} />;
  return (
    <div className={styles.stack}>
      <p className={styles.notice} style={{ margin: 0 }}>
        {what} needs a second approver. File a request: nothing changes until another person
        approves it.
      </p>
      {!access.allowed && (
        <p className={styles.small} style={{ margin: 0 }}>
          You cannot file this request: {access.reason}. Ask someone who holds it.
        </p>
      )}
      <Field label="Reason for the request (recorded in the audit log)">
        <Textarea
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          rows={3}
          maxLength={1000}
        />
      </Field>
      <div className={styles.actions}>
        <Button
          variant="primary"
          onClick={() => void submit()}
          disabled={!access.allowed || !trimmed}
          loading={approval.isPending}
          title={access.allowed ? undefined : access.reason}
        >
          Request approval
        </Button>
      </div>
      <ChangeError error={approval.error} label="Approval request refused" />
    </div>
  );
}
