import { useState } from 'react';
import { Link } from 'react-router';
import { isApiError, useApiMutation } from '@/api';
import type { ApprovalKind } from '@/api/schemas';
import { paths } from '@/app/paths';
import { Banner } from './ui';
import styles from './sharing.module.css';

/** The shared approval request filed for a change, or the one the API named. */
export interface FiledApproval {
  id: string;
  /** Filed by the console (true) or named by the API's answer (false). */
  filed: boolean;
}

/**
 * The shared two-person path. Today the API carries external feeds and disclosures through their
 * own decision operations (`decideFeedPublication`, `decideDisclosure`), and neither `createFeed`
 * nor `createDisclosure` declares `approval_required`. Should the API answer 409
 * `approval_required` anyway, the change is filed as a shared approval request (`createApproval`,
 * kinds `feed.external_publication` and `intel.disclosure`), or the request the API names is
 * used, and the dialog shows it pending with a link to it.
 */
export function useApprovalFallback(kind: ApprovalKind) {
  const m = useApiMutation('createApproval');
  const [approval, setApproval] = useState<FiledApproval | null>(null);
  /** True when `err` asked for an approval and the request is now pending. */
  const handle = async (
    err: unknown,
    objectId: string,
    change: Record<string, unknown>,
    reason: string,
  ): Promise<boolean> => {
    if (!isApiError(err) || !err.isApprovalRequired) return false;
    if (err.approvalId) {
      setApproval({ id: err.approvalId, filed: false });
      return true;
    }
    const r = await m.mutateAsync({
      body: { kind, object_id: objectId, change, reason: reason || 'Requested from the console.' },
    });
    setApproval({ id: r.body.id, filed: true });
    return true;
  };
  return { approval, handle, isPending: m.isPending };
}

/** "Waiting for a second person", with the link to the request. */
export function ApprovalPending({ approval, what }: { approval: FiledApproval; what: string }) {
  return (
    <div className={styles.form}>
      <Banner label="Approval requested">
        <span>
          {approval.filed
            ? `The API asks a second person to approve ${what}: an approval request was filed.`
            : `The API asks a second person to approve ${what}, under an existing request.`}{' '}
          Nothing changes until it is approved.
        </span>
      </Banner>
      <p>
        <Link to={paths.approval(approval.id)} className={styles.refLink}>
          Open the approval request
        </Link>{' '}
        <span className={styles.muted}>({approval.id})</span> or the{' '}
        <Link to={paths.approvals} className={styles.refLink}>
          approvals inbox
        </Link>
        .
      </p>
    </div>
  );
}
