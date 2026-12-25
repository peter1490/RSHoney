/**
 * How a change is named, and what to look at before asking again, when it has had no answer and
 * its outcome is unknown.
 */

import { OPERATIONS, type OperationId } from '@/api/contract';
import type { SessionAction } from '@/api/schemas';
import { ACTION_LABEL, CHECK_FIRST } from '@/domain/sessionActions';

/** Changes whose answer carries a secret the server shows only once. */
const SHOWN_ONCE: ReadonlySet<OperationId> = new Set([
  'createApiKey',
  'createFeedKey',
  'createLabWorker',
  'createWebhook',
  'issueFarmNodeCredential',
  'issueSensorCredential',
  'rotateNodeCredential',
  'rotateWebhookSecret',
]);

const CHECK: Partial<Record<OperationId, string>> = {
  engageKillSwitch: 'Check the list of kill switches before engaging again.',
  executeApproval: 'Read the request again: it may have been executed.',
  executeAdminChange: 'Read the request again: it may have been executed.',
};

export function changeText(
  operation: OperationId,
  action: string | null,
): { name: string; advice: string } {
  if (operation === 'runSessionAction' && action !== null && action in ACTION_LABEL)
    return {
      name: ACTION_LABEL[action as SessionAction],
      advice: CHECK_FIRST[action as SessionAction],
    };
  // The contract's own words, without what they add in brackets.
  const name = OPERATIONS[operation].summary.replace(/\s*\([^()]*\)$/, '');
  if (SHOWN_ONCE.has(operation))
    return {
      name,
      advice:
        'Check before you try again. A secret shown once may be lost with the answer: if it ' +
        'was made, revoke or rotate it.',
    };
  return { name, advice: CHECK[operation] ?? 'Check before you try again.' };
}
