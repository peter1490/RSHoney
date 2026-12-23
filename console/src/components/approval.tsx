/**
 * The shared "needs a second person" presentation (docs/05 §4). A permission held in
 * `two_person` mode lets a change through only after a second person approves it: the API
 * answers 409 `approval_required` (naming the request when one exists), or the console files the
 * request with `createApproval`. Every module shows such a change the same way, with a link to
 * the approval page of the Administration module, where the second person decides.
 *
 * Imported from `@/components/approval` (not the `@/components` index, which `@/auth` uses).
 */

import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import { isApiError, useApiMutation } from '@/api';
import type { ApiModule } from '@/api/contract';
import type { ApprovalKind, ApprovalView, Permission } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useOperationAccess, usePermission } from '@/auth';
import { formatTimestamp } from '@/lib/format';
import { Banner } from './Banner';
import { Button } from './Button';
import { ChangeError } from './ChangeError';
import { Field, Textarea } from './Input';
import styles from './Notice.module.css';

/** What each kind of request changes (`ApprovalKind`). */
export const APPROVAL_KIND_LABEL: Readonly<Record<ApprovalKind, string>> = {
  'decoy.exposure': 'Expose a decoy to the internet',
  'killswitch.release': 'Release a kill switch',
  'decoy.egress_policy': 'Change a decoy’s egress policy',
  'decoy.twin_policy': 'Change a decoy’s twin qualification policy',
  'credentials.validity_check': 'Check credentials against the directory',
  'artifact.sharing': 'Share an artifact with a partner',
  'profile.gate_override': 'Override a profile’s fidelity gate',
  'feed.external_publication': 'Publish to an external feed',
  'intel.disclosure': 'Disclose to a third party',
  'admin.sso_change': 'Change single sign-on',
  'admin.retention_below_floor': 'Retention below its floor',
  'admin.audit_forwarding_off': 'Stop forwarding the audit log',
  'admin.legal_hold_release': 'Lift a legal hold',
};

/** A kind's label, or the kind itself when the contract adds one the console does not know. */
export function approvalKindLabel(kind: string): string {
  return (APPROVAL_KIND_LABEL as Readonly<Record<string, string>>)[kind] ?? kind;
}

/**
 * Permission the API checks before filing a request of each kind (`ApprovalKind::permission`).
 * The contract states it only in the `ApprovalKind` description, so it is repeated here.
 */
export const APPROVAL_KIND_PERMISSION: Readonly<Record<ApprovalKind, Permission>> = {
  'decoy.exposure': 'decoys.expose',
  'killswitch.release': 'decoys.expose',
  'decoy.egress_policy': 'policy.change',
  'decoy.twin_policy': 'policy.change',
  'credentials.validity_check': 'credentials.cleartext',
  'artifact.sharing': 'evidence.download',
  'profile.gate_override': 'deception.manage',
  'feed.external_publication': 'feeds.publish',
  'intel.disclosure': 'intel.write',
  'admin.sso_change': 'admin.manage',
  'admin.retention_below_floor': 'admin.manage',
  'admin.audit_forwarding_off': 'admin.manage',
  'admin.legal_hold_release': 'admin.manage',
};

/**
 * Whether the caller may file a request of this kind: `createApproval`, the kind's permission,
 * and whether the server said it cannot carry out requests of this kind.
 */
export function useApprovalAccess(kind: ApprovalKind) {
  const operation = useOperationAccess('createApproval', kind);
  const permission = usePermission(APPROVAL_KIND_PERMISSION[kind]);
  return operation.allowed ? permission : operation;
}

/**
 * Files a two-person request (`createApproval`). `invalidates` names the modules to refetch
 * (default: the module of `createApproval`).
 */
export function useFileApproval(invalidates?: readonly ApiModule[]) {
  const m = useApiMutation('createApproval', invalidates ? { invalidates } : undefined);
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

/** A filed request: its state, what it changes, who asked, until when, and its page. */
export function ApprovalStatus({ approval }: { approval: ApprovalView }) {
  const location = useLocation();
  const pending = approval.effective_status === 'pending';
  return (
    <div role="status" aria-label="Approval request" className={styles.info}>
      <p>
        <strong>
          {pending
            ? 'Pending approval'
            : `Approval ${approval.effective_status.replace(/_/g, ' ')}`}
        </strong>{' '}
        — {approvalKindLabel(approval.kind)}: <span>{approval.summary}</span>
      </p>
      <p className={styles.small}>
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

export interface ApprovalNeededProps {
  /** The request the API named or the console filed, when there is one. */
  approvalId?: string | null;
  /** Whether the console filed it (true) or the API named an existing one (false). */
  filed?: boolean;
  /** What waits for the second person ("publishing this feed"). */
  what: string;
}

/** A change the API held for a second person (409 `approval_required`), with the way to it. */
export function ApprovalNeeded({ approvalId, filed = false, what }: ApprovalNeededProps) {
  const location = useLocation();
  const link = (to: string) => withGlobalParams(to, location.search);
  return (
    <div className={styles.form}>
      <Banner label="Approval requested">
        <span>
          {filed
            ? `The API asks a second person to approve ${what}: an approval request was filed.`
            : approvalId
              ? `The API asks a second person to approve ${what}, under an existing request.`
              : `The API asks a second person to approve ${what}.`}{' '}
          Nothing changes until it is approved.
        </span>
      </Banner>
      <p className={styles.errorText}>
        {approvalId ? (
          <>
            <Link to={link(paths.approval(approvalId))} className={styles.refLink}>
              Open the approval request
            </Link>{' '}
            <span className={styles.muted}>({approvalId})</span> or the{' '}
          </>
        ) : (
          'Follow it in the '
        )}
        <Link to={link(paths.approvals())} className={styles.refLink}>
          approvals inbox
        </Link>
        .
      </p>
    </div>
  );
}

/** The request the API names in a 409 `approval_required`, or null for any other error. */
export function approvalRequiredBy(error: unknown): { approvalId: string | null } | null {
  return isApiError(error) && error.isApprovalRequired
    ? { approvalId: error.approvalId ?? null }
    : null;
}

export interface ApprovalRequestProps {
  kind: ApprovalKind;
  objectId: string;
  change?: Record<string, unknown> | null;
  /** What needs the second approver, as a sentence start ("Internet exposure of this decoy"). */
  what: string;
  /** Modules to refetch once the request is filed (default: the module of `createApproval`). */
  invalidates?: readonly ApiModule[];
  onFiled?: (approval: ApprovalView) => void;
}

/**
 * The request form shown when a change needs a second approver: a reason, then
 * `createApproval`, then the filed request. The control is disabled, with the reason, when the
 * caller cannot file it.
 */
export function ApprovalRequest({
  kind,
  objectId,
  change,
  what,
  invalidates,
  onFiled,
}: ApprovalRequestProps) {
  const access = useApprovalAccess(kind);
  const approval = useFileApproval(invalidates);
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
    <div className={styles.form}>
      <p className={styles.notice}>
        {what} needs a second approver. File a request: nothing changes until another person
        approves it.
      </p>
      {!access.allowed && (
        <p className={`${styles.small} ${styles.errorText}`}>
          {access.notConfigured
            ? `Not configured on this server: ${access.reason}`
            : `You cannot file this request: ${access.reason}. Ask someone who holds it.`}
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
