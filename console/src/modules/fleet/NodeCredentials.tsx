import { useState } from 'react';
import { useInvalidateModules } from '@/api';
import type { IssuedNodeCredential, NodeCredentialView } from '@/api/schemas';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  ChangeError,
  ConfirmDialog,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  TextInput,
  useToast,
  ScrollRegion,
} from '@/components';
import { formatDuration, formatTimestamp } from '@/lib/format';
import {
  useIssueFarmNodeCredential,
  useIssueSensorCredential,
  useNodeCredentials,
  useRevokeNodeCredential,
  useRotateNodeCredential,
} from './data';
import { styles } from './ui';
import { MAX_ROTATION_OVERLAP_SECONDS, ROTATION_OVERLAP_SECONDS } from './vocab';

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
        {issued.replaces && (
          <>
            {' '}
            It replaces <span className="mono">{issued.replaces}</span>.
          </>
        )}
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
 * Why the API refuses to rotate this credential (`rotateNodeCredential` answers 409 unless the
 * credential is live and was not rotated before), or `null` when it may rotate.
 */
export function rotationRefusal(c: NodeCredentialView, now: number): string | null {
  if (c.revoked_at) return 'Revoked: issue a new credential instead';
  if (c.replaced_by) return `Already rotated once (replaced by ${c.replaced_by})`;
  if (Date.parse(c.expires_at) <= now) return 'Expired: issue a new credential instead';
  return null;
}

/** State of a credential, as a badge: revoked, expired, in its rotation overlap, or valid. */
function CredentialState({ c, now }: { c: NodeCredentialView; now: number }) {
  if (c.revoked_at) return <Badge tone="neutral">Revoked {formatTimestamp(c.revoked_at)}</Badge>;
  if (Date.parse(c.expires_at) <= now) return <Badge tone="neutral">Expired</Badge>;
  if (c.replaced_by)
    return <Badge tone="warning">Overlap until {formatTimestamp(c.expires_at)}</Badge>;
  return <Badge tone="success">Valid</Badge>;
}

const MAX_OVERLAP_MINUTES = MAX_ROTATION_OVERLAP_SECONDS / 60;

/**
 * Rotation of one credential (`rotateNodeCredential`, If-Match from the row): states how long
 * the old credential keeps working, then shows the new token once. The token lives in this
 * dialog only; closing it drops the token.
 */
function RotateDialog({
  credential,
  onClose,
}: {
  credential: NodeCredentialView;
  onClose: () => void;
}) {
  const now = useNowTicking();
  const rotate = useRotateNodeCredential();
  // The list refetches (it holds no token) to show `replaced_by`; the token stays here.
  const invalidate = useInvalidateModules();
  const [minutes, setMinutes] = useState(String(ROTATION_OVERLAP_SECONDS / 60));
  const [days, setDays] = useState(String(MAX_DAYS));
  const overlap = Number(minutes);
  const lifetime = Number(days);
  const overlapValid = Number.isInteger(overlap) && overlap >= 0 && overlap <= MAX_OVERLAP_MINUTES;
  const lifetimeValid = Number.isInteger(lifetime) && lifetime >= 1 && lifetime <= MAX_DAYS;
  const ready = overlapValid && lifetimeValid;
  const expires = Date.parse(credential.expires_at);
  const until = Math.min(expires, now + overlap * 60_000);
  const submit = () => {
    if (!ready || rotate.isPending) return;
    void rotate
      .reveal({
        path: { id: credential.id },
        ifMatch: credential.etag,
        body: { overlap_seconds: overlap * 60, ttl_days: lifetime },
      })
      .then(() => invalidate(['fleet']))
      .catch(() => undefined);
  };
  if (rotate.result)
    return (
      <Dialog open onClose={onClose} title={`New credential for ${nodeLabel(credential)}`}>
        <IssuedToken
          issued={rotate.result.body}
          onDone={() => {
            rotate.clear();
            onClose();
          }}
        />
      </Dialog>
    );
  return (
    <Dialog
      open
      onClose={onClose}
      title={`Rotate ${credential.id}`}
      description={`${nodeLabel(credential)} gets a new token, shown once.`}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="danger" disabled={!ready} loading={rotate.isPending} onClick={submit}>
            Rotate
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Field
          label="Overlap (minutes)"
          hint={`How long the old credential keeps working: 0 (revoke it at once) to ${MAX_OVERLAP_MINUTES} (7 days).`}
          error={overlapValid ? undefined : `A whole number from 0 to ${MAX_OVERLAP_MINUTES}`}
        >
          <TextInput
            type="number"
            min={0}
            max={MAX_OVERLAP_MINUTES}
            value={minutes}
            onChange={(e) => setMinutes(e.target.value)}
          />
        </Field>
        <Field label="Lifetime of the new credential (days)" hint={`1 to ${MAX_DAYS}`}>
          <TextInput
            type="number"
            min={1}
            max={MAX_DAYS}
            value={days}
            onChange={(e) => setDays(e.target.value)}
          />
        </Field>
        {overlapValid && (
          <p className={styles.notice} aria-label="Overlap" style={{ margin: 0 }}>
            {overlap === 0
              ? 'The old credential is revoked at once: the node is cut off until it has the new token.'
              : `The old credential keeps working for ${formatDuration(overlap * 60_000)}, until ${formatTimestamp(until)}${until === expires ? ' (its own expiry)' : ''}, then expires. A credential rotates once.`}
          </p>
        )}
        <ChangeError error={rotate.error} label="Rotation refused" />
      </form>
    </Dialog>
  );
}

/**
 * Node credentials (never the tokens): creation, last use, expiry, revocation and rotation
 * (`replaced_by`, and `replaces` read from the replaced row), with "Rotate" and "Revoke"
 * (If-Match from the row). `q` narrows to one node.
 */
export function CredentialList({ q, showNode }: { q: string; showNode?: boolean }) {
  const now = useNowTicking();
  const read = useOperationAccess('listNodeCredentials');
  const revokeAccess = useOperationAccess('revokeNodeCredential');
  const rotateAccess = useOperationAccess('rotateNodeCredential');
  const list = useNodeCredentials({ q, sort: '-created_at' }, read.allowed);
  const revoke = useRevokeNodeCredential();
  const toast = useToast();
  const [target, setTarget] = useState<NodeCredentialView | null>(null);
  const [rotating, setRotating] = useState<NodeCredentialView | null>(null);
  if (!read.allowed)
    return <EmptyState title="Credentials are not shown to your roles" description={read.reason} />;
  if (list.isError && list.rows.length === 0)
    return <ErrorState error={list.error} onRetry={() => void list.refetch()} compact />;
  const replaces = new Map(
    list.rows.flatMap((c) => (c.replaced_by ? [[c.replaced_by, c.id] as const] : [])),
  );
  return (
    <>
      <ScrollRegion label="Node credentials, scrolls sideways">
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
            {list.rows.map((c) => {
              const refusal = rotateAccess.allowed ? rotationRefusal(c, now) : rotateAccess.reason;
              const replaced = replaces.get(c.id);
              return (
                <tr key={c.id}>
                  <td>
                    <span className="mono">{c.id}</span>
                    {c.replaced_by && (
                      <div className={styles.small}>
                        Replaced by <span className="mono">{c.replaced_by}</span>
                      </div>
                    )}
                    {replaced && (
                      <div className={styles.small}>
                        Replaces <span className="mono">{replaced}</span>
                      </div>
                    )}
                  </td>
                  {showNode && <td>{nodeLabel(c)}</td>}
                  <td>
                    {formatTimestamp(c.created_at)} by {c.created_by}
                  </td>
                  <td>{c.last_used_at ? formatTimestamp(c.last_used_at) : 'Never'}</td>
                  <td>{formatTimestamp(c.expires_at)}</td>
                  <td>
                    <CredentialState c={c} now={now} />
                  </td>
                  <td>
                    <div className={styles.inline}>
                      <Button
                        size="sm"
                        disabled={refusal !== null}
                        title={refusal ?? undefined}
                        aria-label={`Rotate ${c.id}`}
                        onClick={() => setRotating(c)}
                      >
                        Rotate
                      </Button>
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
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
      <LoadMore
        hasNext={!!list.hasNextPage}
        loading={list.isFetchingNextPage}
        onLoad={() => void list.fetchNextPage()}
        label="Load more credentials"
      />
      {rotating && <RotateDialog credential={rotating} onClose={() => setRotating(null)} />}
      {target && (
        <ConfirmDialog
          title={`Revoke ${target.id}`}
          description={`${nodeLabel(target)} can no longer pull its desired state or kill switches with it. Revoking does not stop a machine that still runs: it keeps what it holds and stops everything a day after its last kill list.`}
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
