import { RefreshCw, Undo2, X } from 'lucide-react';
import { useState } from 'react';
import { isApiError } from '@/api';
import type { ClusterOperation, ClusterOpStatus } from '@/api/schemas';
import { usePermission } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  ErrorState,
  KeyValues,
  ReasonDialog,
  SkeletonText,
  useOperation,
  type BadgeTone,
} from '@/components';
import { EntityLink, JsonTree } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { useClusterOperation, useUndoActorOperation } from './data';
import styles from './actors.module.css';

export const CLUSTER_KIND_LABEL: Record<string, string> = {
  merge: 'Merge',
  split: 'Split',
  pin_together: 'Pin together',
  pin_apart: 'Pin apart',
  undo: 'Undo',
};

const STATUS_LABEL: Record<ClusterOpStatus, string> = {
  pending: 'Waiting for the clustering engine',
  applied: 'Applied',
  refused: 'Refused',
};

const STATUS_TONE: Record<ClusterOpStatus, BadgeTone> = {
  pending: 'info',
  applied: 'success',
  refused: 'danger',
};

/** Why a queued request cannot be undone from here, or '' (the API decides the rest: 409). */
function undoBlocked(op: ClusterOperation): string {
  if (op.kind === 'undo') return 'An undo cannot be undone; request the operation again';
  if (op.status === 'pending') return 'The clustering engine has not applied it yet';
  if (op.status === 'refused') return 'The engine refused it: nothing to undo';
  return '';
}

/**
 * A request queued for the clustering engine (`getClusterOperation`): merge, split and pins are
 * applied by the engine in the workers, so the API answers 202 with the request and the page
 * follows it, asking again while it is pending. Once applied it names the engine's own
 * operation (`engine_operation`) and the actors it created; refused, it says why (and the
 * actor's current revision when the request was stale). Undo names the request's `id`, as the
 * contract says: the workers resolve it to the engine's operation.
 */
export function ClusterRequest({
  id,
  onFollow,
  onClose,
  onReload,
}: {
  id: string;
  /** Follow another request (the undo the engine was asked for). */
  onFollow: (id: string) => void;
  onClose: () => void;
  /** Reload the actor, which the applied request changed. */
  onReload: () => void;
}) {
  const q = useClusterOperation(id);
  const perm = usePermission('intel.write');
  const undo = useUndoActorOperation();
  const op = useOperation();
  const [confirm, setConfirm] = useState(false);

  const close = (
    <Button
      size="sm"
      variant="ghost"
      icon={<X size={14} aria-hidden="true" />}
      aria-label="Stop following this request"
      onClick={onClose}
    />
  );

  if (q.isPending)
    return (
      <Card title="Request to the clustering engine" actions={close}>
        <SkeletonText lines={4} lineHeight={16} />
      </Card>
    );
  if (q.isError)
    return (
      <Card title="Request to the clustering engine" actions={close}>
        {isApiError(q.error) && q.error.isNotFound ? (
          <p className={styles.muted} role="note">
            No request <span className={styles.mono}>{id}</span> is known to the API.
          </p>
        ) : (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} compact />
        )}
      </Card>
    );

  const r = q.data;
  const blocked = !perm.allowed ? perm.reason : undoBlocked(r);
  const kind = CLUSTER_KIND_LABEL[r.kind] ?? r.kind;
  const created =
    (r.new_actor_ids ?? []).length > 0 ? (
      <span className={styles.meta}>
        {(r.new_actor_ids ?? []).map((a) => (
          <EntityLink key={a} kind="actor" id={a} plain />
        ))}
      </span>
    ) : (r.new_actors ?? []).length > 0 ? (
      <span className={styles.mono}>{(r.new_actors ?? []).join(', ')}</span>
    ) : (
      '—'
    );

  return (
    <Card
      title={`${kind} queued for the clustering engine`}
      subtitle="Merge, split and pins are applied by the clustering engine in the workers"
      actions={
        <span className={styles.meta}>
          <Badge tone={STATUS_TONE[r.status]}>{STATUS_LABEL[r.status]}</Badge>
          {r.status === 'pending' ? (
            <Button
              size="sm"
              icon={<RefreshCw size={14} aria-hidden="true" />}
              loading={q.isFetching}
              onClick={() => void q.refetch()}
            >
              Check again
            </Button>
          ) : (
            <Button
              size="sm"
              icon={<Undo2 size={14} aria-hidden="true" />}
              disabled={!!blocked}
              title={blocked || 'Undo through the API, which queues it for the engine'}
              onClick={() => {
                op.reset();
                setConfirm(true);
              }}
            >
              Undo
            </Button>
          )}
          {close}
        </span>
      }
    >
      <div className={styles.form}>
        {r.status === 'pending' && (
          <p className={styles.muted} role="status" aria-label="Waiting for the clustering engine">
            The engine has not taken the request yet. This page asks again every few seconds.
          </p>
        )}
        {r.status === 'refused' && (
          <Banner tone="warning" label="Refused by the clustering engine">
            The clustering engine refused the request{r.detail ? `: ${r.detail}` : '.'}
            {r.current_revision !== null && r.current_revision !== undefined
              ? ` The actor's cluster is now at revision ${r.current_revision}: reload it and ask again.`
              : ''}
          </Banner>
        )}
        {r.status === 'applied' && (
          <p className={styles.muted} role="note">
            Applied: the actor changed.{' '}
            <Button size="sm" variant="ghost" onClick={onReload}>
              Reload the actor
            </Button>
          </p>
        )}
        <KeyValues
          label="Clustering request"
          items={[
            ['Request', <span className={styles.mono}>{r.id}</span>],
            ['Operation', kind],
            ['Requested', `${formatTimestamp(r.requested_at)} by ${r.requested_by}`],
            [
              'Actor',
              r.actor ? (
                <EntityLink kind="actor" id={r.actor} plain />
              ) : (
                <span className={styles.mono}>{r.cluster_actor}</span>
              ),
            ],
            ['Engine cluster', <span className={styles.mono}>{r.cluster_actor}</span>],
            [
              'Expected revision',
              r.expected_revision !== null && r.expected_revision !== undefined
                ? String(r.expected_revision)
                : 'Any',
            ],
            [
              'Engine operation',
              r.engine_operation ? (
                <span className={styles.meta}>
                  <span className={styles.mono}>{r.engine_operation}</span>
                  <CopyButton
                    value={r.engine_operation}
                    label="Copy the engine's operation identifier"
                  />
                </span>
              ) : r.status === 'pending' ? (
                'Not applied yet'
              ) : (
                '—'
              ),
            ],
            ['Actors created', created],
            ...(r.detail && r.status !== 'refused'
              ? [['Engine report', <span className={styles.note}>{r.detail}</span>] as const]
              : []),
          ]}
        />
        <details>
          <summary>The request as the engine reads it</summary>
          <JsonTree value={r.action} label="Engine action" defaultExpandDepth={2} />
        </details>
      </div>
      {confirm && (
        <ReasonDialog
          title="Undo this request?"
          description={`${kind} (${formatTimestamp(r.requested_at)}, by ${r.requested_by}). The undo names this request; the clustering engine restores what its operation ${r.engine_operation ?? ''} changed, and refuses when a later operation depends on it.`}
          confirm="Undo operation"
          danger
          busy={op.busy}
          error={op.error}
          fieldErrors={op.fieldErrors}
          onClose={() => setConfirm(false)}
          onConfirm={(reason) =>
            void op
              .run(
                async () => {
                  const res = await undo.run(r.id, reason);
                  if (res.status === 202) onFollow(res.body.id);
                  else onReload();
                  return res;
                },
                (res) =>
                  res.status === 202
                    ? {
                        title: 'Undo queued for the clustering engine',
                        description: 'This page follows it.',
                      }
                    : { title: 'Operation undone' },
              )
              .then((ok) => ok && setConfirm(false))
          }
        />
      )}
    </Card>
  );
}

/** One earlier request of this view, in a line: its state and the engine's operation. */
export function ClusterRequestRow({
  id,
  onFollow,
}: {
  id: string;
  onFollow: (id: string) => void;
}) {
  const q = useClusterOperation(id);
  const r = q.data;
  return (
    <li className={styles.meta}>
      <span className={styles.mono}>{id}</span>
      {q.isPending ? (
        <span className={styles.muted}>Loading…</span>
      ) : q.isError || !r ? (
        <Badge tone="neutral">Unknown</Badge>
      ) : (
        <>
          <span>{CLUSTER_KIND_LABEL[r.kind] ?? r.kind}</span>
          <Badge tone={STATUS_TONE[r.status]}>{STATUS_LABEL[r.status]}</Badge>
          {r.engine_operation && (
            <span className={styles.mono} title="The clustering engine's operation">
              {r.engine_operation}
            </span>
          )}
          <span className={styles.muted}>{formatTimestamp(r.requested_at)}</span>
        </>
      )}
      <Button size="sm" variant="ghost" onClick={() => onFollow(id)}>
        Show
      </Button>
    </li>
  );
}

/**
 * The requests to the clustering engine made from this view, newest first (held in the URL,
 * `requests`): the contract lists none, so a request is reachable only by its identifier.
 */
export function ClusterRequests({
  ids,
  onFollow,
  onForget,
  onReload,
}: {
  ids: readonly string[];
  onFollow: (id: string) => void;
  onForget: (id: string) => void;
  onReload: () => void;
}) {
  const [first, ...rest] = ids;
  if (!first) return null;
  return (
    <>
      <ClusterRequest
        key={first}
        id={first}
        onFollow={onFollow}
        onClose={() => onForget(first)}
        onReload={onReload}
      />
      {rest.length > 0 && (
        <Card title="Earlier requests in this view" subtitle="Requests to the clustering engine">
          <ul className={styles.plainList} aria-label="Earlier requests to the clustering engine">
            {rest.map((id) => (
              <ClusterRequestRow key={id} id={id} onFollow={onFollow} />
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}
