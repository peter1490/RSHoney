import { useState } from 'react';
import { isApiError } from '@/api';
import type { ApprovalKind } from '@/api/schemas';
import { useFileApproval } from '@/components/approval';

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
 * used, and the dialog shows it pending with a link to it (`ApprovalNeeded` of
 * `@/components/approval`).
 */
export function useApprovalFallback(kind: ApprovalKind) {
  const m = useFileApproval();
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
    const filed = await m.file(kind, objectId, reason || 'Requested from the console.', change);
    setApproval({ id: filed.id, filed: true });
    return true;
  };
  return { approval, handle, isPending: m.isPending };
}
