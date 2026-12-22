import type { OperationId } from './contract';

/**
 * Operations whose answer carries a secret shown once or revealed on request (API keys, node
 * credentials, feed keys, lab worker keys, webhook secrets, honeytoken values, clear-text
 * credentials). They are only called
 * through `useSecretMutation`: the answer lives in the calling component's memory, is never put
 * in the query cache, and is dropped on navigation. A test checks this list against the
 * contract (every operation whose success schema holds such a value).
 */
export const SECRET_OPERATIONS = [
  'createApiKey',
  'createFeedKey',
  'createHoneytoken',
  'createLabWorker',
  'createWebhook',
  'issueFarmNodeCredential',
  'issueSensorCredential',
  'revealCredentialSecret',
  'revealHoneytokenValue',
  'rotateNodeCredential',
  'rotateWebhookSecret',
] as const satisfies readonly OperationId[];

export type SecretOperationId = (typeof SECRET_OPERATIONS)[number];

export function isSecretOperation(id: string): id is SecretOperationId {
  return (SECRET_OPERATIONS as readonly string[]).includes(id);
}
