import { Undo2 } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import type { ActorOperation, AnalystAction } from '@/api/schemas';
import { usePermission } from '@/auth';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Badge, Button, EmptyState, ErrorState, ReasonDialog, useOperation } from '@/components';
import { DataTable, EntityLink, type ColumnDef } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { ClusterRequests } from './ClusterRequest';
import { useActorOperations, useUndoActorOperation } from './data';
import styles from './actors.module.css';

const KIND_LABEL: Record<AnalystAction['kind'], string> = {
  merge: 'Merge',
  split: 'Split',
  pin_together: 'Pin together',
  pin_apart: 'Pin apart',
  name: 'Name',
  annotate: 'Annotate',
  undo: 'Undo',
};

/** One line saying what an operation did (identifiers and values as text). */
export function describeAction(a: AnalystAction): string {
  switch (a.kind) {
    case 'merge':
      return `Absorbed ${a.absorbed.join(', ')} into ${a.survivor}`;
    case 'split':
      return `Moved ${a.sources.length} source(s) to ${a.new_actor ?? 'a new actor'}${a.name ? ` (“${a.name}”)` : ''}`;
    case 'pin_together':
      return `Pinned ${a.a} and ${a.b} together`;
    case 'pin_apart':
      return `Pinned ${a.a} and ${a.b} apart`;
    case 'name':
      return a.name ? `Named “${a.name}”` : 'Cleared the name';
    case 'annotate':
      return `Note: ${a.note.length > 120 ? `${a.note.slice(0, 120)}…` : a.note}`;
    case 'undo':
      return `Undid ${a.op}`;
  }
}

/** Why an operation cannot be undone from here, or '' (the API decides the rest: 409). */
function undoBlocked(op: ActorOperation): string {
  if (op.action.kind === 'undo') return 'An undo cannot be undone';
  if (op.undone) return 'Already undone';
  if (!op.active) return 'Not in force';
  return '';
}

/**
 * The API has no list of the requests waiting for the clustering engine: only those made in this
 * view can be followed. Every ask is recorded in the audit log, under the actor.
 */
function QueuedElsewhere({ actorId }: { actorId: string }) {
  const { search } = useLocation();
  const audit = usePermission('audit.read');
  return (
    <p className={styles.muted}>
      Requests made elsewhere that still wait for the clustering engine are not listed: the API has
      no list of them. Once applied they appear below.{' '}
      {audit.allowed ? (
        <Link to={withGlobalParams(paths.auditQuery(`object_id:"${actorId}"`), search)}>
          What was asked, in the audit log
        </Link>
      ) : (
        'The audit log, which your role does not read, has what was asked.'
      )}
    </p>
  );
}

/**
 * The operation history of an actor (`listActorOperations`) with undo, and above it the requests
 * queued for the clustering engine from this view (merge, split, pins: `getClusterOperation`,
 * with the engine's own operation once applied). Undo asks for a reason and confirmation; the
 * API refuses it (409) when a later operation in force depends on it, and the dialog shows why.
 * An undo the API queues for the engine (202) is followed like the other requests.
 */
export function ActorOperationsTab({
  actorId,
  requests = [],
  onFollow,
  onForget,
  onReload,
}: {
  actorId: string;
  /** Requests to the clustering engine followed in this view, newest first. */
  requests?: readonly string[];
  onFollow: (id: string) => void;
  onForget: (id: string) => void;
  /** Reload the actor, once a request changed it. */
  onReload: () => void;
}) {
  const list = useActorOperations(actorId);
  const perm = usePermission('intel.write');
  const undo = useUndoActorOperation();
  const op = useOperation();
  const [target, setTarget] = useState<ActorOperation | null>(null);

  const columns: ColumnDef<ActorOperation>[] = [
    {
      id: 'at',
      header: 'When (UTC)',
      value: (o) => o.at,
      cell: (o) => <span className="num">{formatTimestamp(o.at)}</span>,
      width: 168,
      sortDescFirst: true,
    },
    {
      id: 'kind',
      header: 'Operation',
      value: (o) => KIND_LABEL[o.action.kind],
      width: 120,
    },
    {
      id: 'what',
      header: 'What',
      value: (o) => describeAction(o.action),
      cell: (o) => <span className={styles.note}>{describeAction(o.action)}</span>,
      width: 320,
      sortable: false,
    },
    {
      id: 'actor',
      header: 'Actors',
      value: (o) => o.actors,
      cell: (o) => <OperationActors ids={o.actors} />,
      width: 220,
      sortable: false,
      defaultHidden: true,
    },
    { id: 'author', header: 'Author', value: (o) => o.author, width: 150 },
    {
      id: 'reason',
      header: 'Reason',
      value: (o) => o.reason,
      cell: (o) => <span className={styles.note}>{o.reason}</span>,
      width: 240,
      sortable: false,
    },
    {
      id: 'state',
      header: 'State',
      value: (o) => (o.undone ? 'undone' : o.active ? 'in force' : 'recorded'),
      cell: (o) =>
        o.undone ? (
          <Badge tone="neutral" title={`Undone by ${o.undone.author}: ${o.undone.reason}`}>
            Undone
          </Badge>
        ) : o.active ? (
          <Badge tone="success">In force</Badge>
        ) : (
          <Badge tone="neutral">Recorded</Badge>
        ),
      width: 100,
      sortable: false,
    },
    {
      id: 'undo',
      header: 'Undo',
      value: () => null,
      cell: (o) => {
        const blocked = !perm.allowed ? perm.reason : undoBlocked(o);
        return (
          <Button
            size="sm"
            variant="ghost"
            icon={<Undo2 size={14} aria-hidden="true" />}
            disabled={!!blocked}
            title={blocked || undefined}
            aria-label={`Undo ${KIND_LABEL[o.action.kind].toLowerCase()} of ${formatTimestamp(o.at)}`}
            onClick={() => {
              op.reset();
              setTarget(o);
            }}
          >
            Undo
          </Button>
        );
      },
      width: 110,
      sortable: false,
    },
  ];

  if (list.isError && list.rows.length === 0)
    return <ErrorState error={list.error} onRetry={() => void list.refetch()} />;

  return (
    <>
      <ClusterRequests ids={requests} onFollow={onFollow} onForget={onForget} onReload={onReload} />
      <QueuedElsewhere actorId={actorId} />
      <DataTable
        label="Operations"
        stateKey="ops"
        rows={list.rows}
        columns={columns}
        rowKey={(o) => o.id}
        defaultSort={{ id: 'at', desc: true }}
        loading={list.isPending}
        height={360}
        exportName={`actor-${actorId}-operations`}
        emptyState={
          <EmptyState
            title="No operation yet"
            description="Names, notes, merges, splits and pins appear here."
          />
        }
      />
      {list.hasNextPage && (
        <div className={styles.loadMore}>
          <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
            Load more operations
          </Button>
        </div>
      )}
      {target && (
        <ReasonDialog
          title="Undo this operation?"
          description={`${describeAction(target.action)} (${formatTimestamp(target.at)}, by ${target.author}). Undo restores what it changed; it is refused when a later operation still depends on it.`}
          confirm="Undo operation"
          danger
          busy={op.busy}
          error={op.error}
          fieldErrors={op.fieldErrors}
          onClose={() => setTarget(null)}
          onConfirm={(reason) =>
            void op
              .run(
                async () => {
                  const res = await undo.run(target.id, reason);
                  if (res.status === 202) onFollow(res.body.id);
                  else onReload();
                  return res;
                },
                (res) =>
                  res.status === 202
                    ? {
                        title: 'Undo queued for the clustering engine',
                        description: 'This tab follows it.',
                      }
                    : { title: 'Operation undone', description: describeAction(target.action) },
              )
              .then((ok) => ok && setTarget(null))
          }
        />
      )}
    </>
  );
}

/** Actors an operation changed, as links. */
export function OperationActors({ ids }: { ids: readonly string[] }) {
  return (
    <span className={styles.meta}>
      {ids.map((id) => (
        <EntityLink key={id} kind="actor" id={id} plain />
      ))}
    </span>
  );
}
