import { useState } from 'react';
import { useInvalidateModules } from '@/api';
import type { IssuedNodeCredential, NodeCredentialView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  CopyButton,
  EmptyState,
  ErrorState,
  Field,
  TextInput,
  useToast,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { ConfirmDialog } from './ConfirmDialog';
import {
  useIssueFarmNodeCredential,
  useIssueSensorCredential,
  useNodeCredentials,
  useRevokeNodeCredential,
} from './data';
import { ChangeError, LoadMore, styles } from './ui';

/** `ttl_days` bounds of the API configuration default (`node_credential_max_days`). */
const MAX_DAYS = 90;

/** The token, shown once: kept in this component's memory only, never cached or stored. */
function IssuedToken({ issued, onDone }: { issued: IssuedNodeCredential; onDone: () => void }) {
  return (
    <div className={styles.secret} role="status" aria-label="Issued credential">
      <p style={{ margin: 0 }}>
        <strong>Copy the token now: it is shown once.</strong> Store it on the node; the console
        does not keep it.
      </p>
      <p className={styles.row} style={{ margin: 0 }}>
        <code className={styles.code} aria-label="Token">
          {issued.token}
        </code>
        <CopyButton value={issued.token} label="Copy the token" />
      </p>
      <p className={styles.small} style={{ margin: 0 }}>
        Credential <span className="mono">{issued.id}</span>, expires{' '}
        {formatTimestamp(issued.expires_at)}.
      </p>
      <div>
        <Button onClick={onDone}>I stored it</Button>
      </div>
    </div>
  );
}

function IssueForm({
  pending,
  error,
  allowed,
  reason,
  onIssue,
}: {
  pending: boolean;
  error: unknown;
  allowed: boolean;
  reason: string;
  onIssue: (days: number) => void;
}) {
  const [days, setDays] = useState(String(MAX_DAYS));
  const n = Number(days);
  const valid = Number.isInteger(n) && n >= 1 && n <= MAX_DAYS;
  return (
    <form
      className={styles.inline}
      onSubmit={(e) => {
        e.preventDefault();
        if (valid && allowed) onIssue(n);
      }}
    >
      <Field label="Lifetime (days)" hint={`1 to ${MAX_DAYS}`}>
        <TextInput
          type="number"
          min={1}
          max={MAX_DAYS}
          value={days}
          onChange={(e) => setDays(e.target.value)}
        />
      </Field>
      <Button
        type="submit"
        variant="primary"
        disabled={!allowed || !valid}
        title={allowed ? undefined : reason}
        loading={pending}
      >
        Issue a credential
      </Button>
      <ChangeError error={error} label="Credential refused" />
    </form>
  );
}

/** Issues a sensor's credential (`issueSensorCredential`). */
export function IssueSensorCredential({ sensorId }: { sensorId: string }) {
  const access = useOperationAccess('issueSensorCredential');
  const issue = useIssueSensorCredential();
  // The list refetches (it holds no token); the token stays in this component only.
  const invalidate = useInvalidateModules();
  return issue.result ? (
    <IssuedToken issued={issue.result.body} onDone={issue.clear} />
  ) : (
    <IssueForm
      pending={issue.isPending}
      error={issue.error}
      allowed={access.allowed}
      reason={access.reason}
      onIssue={(days) =>
        void issue
          .reveal({ path: { id: sensorId }, body: { ttl_days: days } })
          .then(() => invalidate(['fleet']))
          .catch(() => undefined)
      }
    />
  );
}

/** Issues a farm node's credential (`issueFarmNodeCredential`). */
export function IssueFarmNodeCredential({ name }: { name: string }) {
  const access = useOperationAccess('issueFarmNodeCredential');
  const issue = useIssueFarmNodeCredential();
  const invalidate = useInvalidateModules();
  return issue.result ? (
    <IssuedToken issued={issue.result.body} onDone={issue.clear} />
  ) : (
    <IssueForm
      pending={issue.isPending}
      error={issue.error}
      allowed={access.allowed}
      reason={access.reason}
      onIssue={(days) =>
        void issue
          .reveal({ path: { id: name }, body: { ttl_days: days } })
          .then(() => invalidate(['fleet']))
          .catch(() => undefined)
      }
    />
  );
}

/** A credential's node, as text. */
export function nodeLabel(c: NodeCredentialView): string {
  return c.node.kind === 'sensor' ? `Sensor ${c.node.sensor_id}` : `Farm node ${c.node.name}`;
}

/**
 * Node credentials (never the tokens): creation, last use, expiry, revocation, with "Revoke"
 * (`revokeNodeCredential`, If-Match from the row). `q` narrows to one node.
 */
export function CredentialList({ q, showNode }: { q: string; showNode?: boolean }) {
  const read = useOperationAccess('listNodeCredentials');
  const revokeAccess = useOperationAccess('revokeNodeCredential');
  const list = useNodeCredentials({ q, sort: '-created_at' }, read.allowed);
  const revoke = useRevokeNodeCredential();
  const toast = useToast();
  const [target, setTarget] = useState<NodeCredentialView | null>(null);
  if (!read.allowed)
    return <EmptyState title="Credentials are not shown to your roles" description={read.reason} />;
  if (list.isError && list.rows.length === 0)
    return <ErrorState error={list.error} onRetry={() => void list.refetch()} compact />;
  return (
    <>
      <table className={styles.table} aria-label="Node credentials">
        <thead>
          <tr>
            <th scope="col">Credential</th>
            {showNode && <th scope="col">Node</th>}
            <th scope="col">Issued</th>
            <th scope="col">Last used</th>
            <th scope="col">Expires</th>
            <th scope="col">State</th>
            <th scope="col">
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {list.rows.length === 0 && !list.isPending && (
            <tr>
              <td colSpan={showNode ? 7 : 6} className={styles.muted}>
                No credential.
              </td>
            </tr>
          )}
          {list.rows.map((c) => (
            <tr key={c.id}>
              <td className="mono">{c.id}</td>
              {showNode && <td>{nodeLabel(c)}</td>}
              <td>
                {formatTimestamp(c.created_at)} by {c.created_by}
              </td>
              <td>{c.last_used_at ? formatTimestamp(c.last_used_at) : 'Never'}</td>
              <td>{formatTimestamp(c.expires_at)}</td>
              <td>
                {c.revoked_at ? (
                  <Badge tone="neutral">Revoked {formatTimestamp(c.revoked_at)}</Badge>
                ) : (
                  <Badge tone="success">Valid</Badge>
                )}
              </td>
              <td>
                {!c.revoked_at && (
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={!revokeAccess.allowed}
                    title={revokeAccess.allowed ? undefined : revokeAccess.reason}
                    aria-label={`Revoke ${c.id}`}
                    onClick={() => {
                      revoke.reset();
                      setTarget(c);
                    }}
                  >
                    Revoke
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <LoadMore
        hasNext={!!list.hasNextPage}
        loading={list.isFetchingNextPage}
        onLoad={() => void list.fetchNextPage()}
        label="Load more credentials"
      />
      {target && (
        <ConfirmDialog
          title={`Revoke ${target.id}`}
          description={`${nodeLabel(target)} can no longer pull its desired state or kill switches with it.`}
          confirmLabel="Revoke"
          onConfirm={async () => {
            await revoke.mutateAsync({ path: { id: target.id }, ifMatch: target.etag });
            setTarget(null);
            toast.show({ title: `${target.id} revoked`, tone: 'success' });
          }}
          onClose={() => setTarget(null)}
          error={revoke.error}
        />
      )}
    </>
  );
}
