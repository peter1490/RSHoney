import { useState } from 'react';
import type { KillSwitch, DecoyView, DecoyWritten } from '@/api/schemas';
import { useOperationAccess, type Decision } from '@/auth';
import { Button, ConfirmDialog, useToast, Dialog } from '@/components';
import { facesInternet } from './addresses';
import { useDeleteDecoy, useInternalRanges, useSetDecoyLifecycle } from './data';
import { needsAttention, PublicationResult } from './PublicationResult';
import { DecoyEditDialog } from './DecoyEditDialog';
import { DecoyRotateDialog } from './DecoyRotateDialog';
import { isStale, styles } from './ui';
import {
  EXPOSURE_CLASS_LABEL,
  activateLabel,
  canDelete,
  canRotate,
  canTransition,
  isInternetFacing,
  transitionReason,
  type LifecycleTarget,
} from './vocab';

type Open = LifecycleTarget | 'rotate' | 'edit' | 'delete' | null;

/** A control's state: allowed, or disabled with the first reason (role first, then state). */
function gate(access: Decision, rule: string): { disabled: boolean; title?: string } {
  if (!access.allowed) return { disabled: true, title: access.reason };
  if (rule) return { disabled: true, title: rule };
  return { disabled: false };
}

export interface DecoyActionsProps {
  decoy: DecoyView;
  /** Entity tag of the revision shown, sent as `If-Match`. */
  etag: string;
  /** Engaged kill switches covering the decoy (activation is refused while any is engaged). */
  covering: readonly KillSwitch[];
  onReload: () => void;
  onDeleted: () => void;
}

/**
 * The changes of a decoy: deploy or resume, pause, rotate (W5), edit (`replaceDecoy`), retire,
 * delete. Each goes through a confirmation; every change carries the entity tag read, so a
 * decoy changed meanwhile is refused (412) and reloaded instead of overwritten.
 */
export function DecoyActions({ decoy, etag, covering, onReload, onDeleted }: DecoyActionsProps) {
  const [open, setOpen] = useState<Open>(null);
  const toast = useToast();
  const lifecycleAccess = useOperationAccess('setDecoyLifecycle');
  const rotateAccess = useOperationAccess('rotateDecoy');
  const replaceAccess = useOperationAccess('replaceDecoy');
  const deleteAccess = useOperationAccess('deleteDecoy');
  const lifecycle = useSetDecoyLifecycle();
  const ranges = useInternalRanges();
  const [written, setWritten] = useState<DecoyWritten | null>(null);
  const remove = useDeleteDecoy();
  const state = decoy.spec.lifecycle;
  const name = decoy.spec.name ?? decoy.id;

  const show = (o: Open) => {
    lifecycle.reset();
    remove.reset();
    setOpen(o);
  };
  const close = () => setOpen(null);

  const setState = async (target: LifecycleTarget) => {
    const res = await lifecycle.mutateAsync({
      path: { id: decoy.id },
      body: { state: target },
      ifMatch: etag,
    });
    close();
    const now = res.body.spec.lifecycle.replace(/_/g, ' ');
    // The record changed; whether the nodes have it is kept on screen when they do not.
    if (needsAttention(res.body)) return setWritten(res.body);
    toast.show({
      title: `${name} is now ${now}`,
      ...(res.body.publication
        ? { description: `Published as generation ${res.body.publication.generation}.` }
        : {}),
      tone: 'success',
    });
  };

  const reload = (
    <Button
      onClick={() => {
        onReload();
        lifecycle.reset();
        remove.reset();
      }}
    >
      Reload the decoy
    </Button>
  );

  const addresses = decoy.spec.addresses.join(', ') || 'no address';
  const activate = activateLabel(state);

  return (
    <div className={styles.row}>
      <Button
        variant="primary"
        {...gate(lifecycleAccess, transitionReason(state, 'active'))}
        onClick={() => show('active')}
      >
        {activate}
      </Button>
      <Button
        {...gate(lifecycleAccess, transitionReason(state, 'paused'))}
        onClick={() => show('paused')}
      >
        Pause
      </Button>
      <Button
        {...gate(
          rotateAccess,
          canRotate(state) ? '' : 'Only an active, burned, paused or rotating decoy can be rotated',
        )}
        onClick={() => show('rotate')}
      >
        Rotate
      </Button>
      <Button
        {...gate(replaceAccess, state === 'retired' ? 'A retired decoy cannot be edited' : '')}
        onClick={() => show('edit')}
      >
        Edit
      </Button>
      <Button
        variant="danger"
        {...gate(lifecycleAccess, transitionReason(state, 'retired'))}
        onClick={() => show('retired')}
      >
        Retire
      </Button>
      <Button
        variant="danger"
        {...gate(deleteAccess, canDelete(state) ? '' : 'Retire the decoy before deleting it')}
        onClick={() => show('delete')}
      >
        Delete
      </Button>

      {open === 'active' && canTransition(state, 'active') && (
        <ConfirmDialog
          title={`${activate} ${name}`}
          description={
            isInternetFacing(decoy.spec.exposure)
              ? `It will answer on ${addresses}, reachable from the internet (${EXPOSURE_CLASS_LABEL[decoy.spec.exposure].toLowerCase()}).`
              : facesInternet(decoy.spec, ranges.data?.ranges ?? [])
                ? `It will answer on ${addresses}, which is not an internal address: it is reachable from the internet whatever its class says, and deploying it takes the exposure approval.`
                : `It will answer on ${addresses}.`
          }
          confirmLabel={activate}
          tone="primary"
          onConfirm={() => setState('active')}
          onClose={close}
          error={lifecycle.error}
        >
          <p className={styles.small} style={{ margin: 0 }}>
            The decoy is added to the signed desired state; the sensors and farm nodes apply it at
            their next pull.
          </p>
          {covering.length > 0 && (
            <p className={styles.notice} style={{ margin: 0 }}>
              An engaged kill switch covers this decoy: the API refuses to start it until the switch
              is released.
            </p>
          )}
          {isStale(lifecycle.error) && reload}
        </ConfirmDialog>
      )}
      {open === 'paused' && (
        <ConfirmDialog
          title={`Pause ${name}`}
          description={`It stops answering on ${addresses}; it stays in the desired state and can be resumed.`}
          confirmLabel="Pause"
          tone="primary"
          onConfirm={() => setState('paused')}
          onClose={close}
          error={lifecycle.error}
        >
          {isStale(lifecycle.error) && reload}
        </ConfirmDialog>
      )}
      {open === 'retired' && (
        <ConfirmDialog
          title={`Retire ${name}`}
          description="The decoy stops answering for good and leaves the desired state. Its addresses and persona are released; a retired decoy is never deployed again."
          confirmLabel="Retire"
          onConfirm={() => setState('retired')}
          onClose={close}
          error={lifecycle.error}
        >
          {isStale(lifecycle.error) && reload}
        </ConfirmDialog>
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${name}`}
          description="The decoy record is deleted. Its sessions and evidence stay."
          confirmLabel="Delete"
          onConfirm={async () => {
            await remove.mutateAsync({ path: { id: decoy.id }, ifMatch: etag });
            close();
            toast.show({ title: `${name} deleted`, tone: 'success' });
            onDeleted();
          }}
          onClose={close}
          error={remove.error}
        >
          {isStale(remove.error) && reload}
        </ConfirmDialog>
      )}
      {written && (
        <Dialog
          open
          onClose={() => setWritten(null)}
          title={`${name} is now ${written.spec.lifecycle.replace(/_/g, ' ')}`}
          footer={
            <Button variant="primary" onClick={() => setWritten(null)}>
              Close
            </Button>
          }
        >
          <PublicationResult
            result={written}
            recorded="Decoy state saved"
            retry="Publish the desired state again from the Desired state page."
          />
        </Dialog>
      )}
      {open === 'rotate' && (
        <DecoyRotateDialog decoy={decoy} etag={etag} onClose={close} onReload={onReload} />
      )}
      {open === 'edit' && (
        <DecoyEditDialog decoy={decoy} etag={etag} onClose={close} onReload={onReload} />
      )}
    </div>
  );
}
