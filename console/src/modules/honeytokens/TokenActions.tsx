import type { SuccessBody } from '@/api';
import { Archive, Eye, Pencil, RotateCcw } from 'lucide-react';
import { useState } from 'react';
import { isApiError } from '@/api';
import { useOperationAccess } from '@/auth';
import {
  Button,
  CopyButton,
  Dialog,
  Field,
  TextInput,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { useRevealValue, useUpdateHoneytoken } from './data';
import styles from './honeytokens.module.css';

type TokenDetail = SuccessBody<'getHoneytoken'>;

function errorOf(err: unknown, field: string): string | undefined {
  if (!isApiError(err)) return undefined;
  return err.fieldErrors.find((f) => f.field === field)?.message;
}

const EDIT_FIELDS = ['name', 'description', 'campaign', 'tags', ''];

function Refusal({ err, fields = [] }: { err: unknown; fields?: readonly string[] }) {
  if (!err) return null;
  if (
    isApiError(err) &&
    err.fieldErrors.length > 0 &&
    err.fieldErrors.every((f) => fields.includes(f.field) && f.field !== '')
  )
    return null;
  return (
    <p className={styles.danger} role="alert">
      {isApiError(err) && err.isPreconditionFailed
        ? 'This token changed since it was loaded. It was reloaded: check it and try again.'
        : describeError(err)}
    </p>
  );
}

function EditDialog({
  token,
  etag,
  onClose,
  onStale,
}: {
  token: TokenDetail;
  etag: string;
  onClose: () => void;
  onStale: () => void;
}) {
  const update = useUpdateHoneytoken();
  const toast = useToast();
  const [name, setName] = useState(token.name);
  const [description, setDescription] = useState(token.description ?? '');
  const [campaign, setCampaign] = useState(token.campaign ?? '');
  const [tags, setTags] = useState((token.tags ?? []).join(', '));

  const submit = async () => {
    try {
      await update.mutateAsync({
        path: { id: token.id },
        ifMatch: etag,
        body: {
          name,
          description,
          campaign,
          tags: tags
            .split(',')
            .map((t) => t.trim())
            .filter((t) => t !== ''),
        },
      });
      toast.show({ title: 'Honeytoken updated', tone: 'success' });
      onClose();
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) onStale();
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Edit this honeytoken"
      description="The value and the placements do not change. The edit is audited."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={update.isPending} onClick={() => void submit()}>
            Save
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Name" error={errorOf(update.error, 'name')}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field
          label="Description"
          hint="Empty clears it."
          error={errorOf(update.error, 'description')}
        >
          <Textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={3}
            maxLength={2000}
          />
        </Field>
        <Field label="Campaign" hint="Empty clears it." error={errorOf(update.error, 'campaign')}>
          <TextInput
            value={campaign}
            onChange={(e) => setCampaign(e.target.value)}
            maxLength={200}
          />
        </Field>
        <Field label="Tags" hint="Separated by commas." error={errorOf(update.error, 'tags')}>
          <TextInput value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <Refusal err={update.error} fields={EDIT_FIELDS} />
      </form>
    </Dialog>
  );
}

function StateDialog({
  token,
  etag,
  onClose,
  onStale,
}: {
  token: TokenDetail;
  etag: string;
  onClose: () => void;
  onStale: () => void;
}) {
  const update = useUpdateHoneytoken();
  const toast = useToast();
  const retiring = token.state === 'active';
  const submit = async () => {
    try {
      await update.mutateAsync({
        path: { id: token.id },
        ifMatch: etag,
        body: { state: retiring ? 'retired' : 'active' },
      });
      toast.show({
        title: retiring ? 'Honeytoken retired' : 'Honeytoken active again',
        tone: 'success',
      });
      onClose();
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) onStale();
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={retiring ? 'Retire this honeytoken?' : 'Make this honeytoken active again?'}
      description={
        retiring
          ? 'A retired token is no longer planted. Trips are still recorded and flagged as late; the value stays valid where it was planted until you remove it there.'
          : 'The token is watched as planted again.'
      }
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={retiring ? 'danger' : 'primary'}
            loading={update.isPending}
            onClick={() => void submit()}
          >
            {retiring ? 'Retire token' : 'Make active'}
          </Button>
        </>
      }
    >
      <Refusal err={update.error} />
    </Dialog>
  );
}

/**
 * The audited reveal: a reason first (3 to 500 characters, recorded before the value is
 * opened), then the value in this dialog's memory only, dropped when it closes.
 */
function RevealDialog({ token, onClose }: { token: TokenDetail; onClose: () => void }) {
  const reveal = useRevealValue();
  const [reason, setReason] = useState('');
  const shown = reveal.result?.body ?? null;
  const close = () => {
    reveal.clear();
    onClose();
  };
  const submit = async () => {
    if (reason.length < 3) return;
    try {
      await reveal.reveal({ path: { id: token.id }, body: { reason } });
    } catch {
      // Shown below.
    }
  };
  return (
    <Dialog
      open
      onClose={close}
      title="Reveal the value?"
      description="The reveal is written to the audit log with your reason before the value is opened."
      footer={
        shown ? (
          <Button variant="primary" onClick={close}>
            Close and forget the value
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={reason.length < 3}
              title={reason.length < 3 ? 'Give a reason (at least 3 characters)' : undefined}
              loading={reveal.isPending}
              onClick={() => void submit()}
            >
              Reveal value
            </Button>
          </>
        )
      }
    >
      {shown ? (
        <div className={styles.form} role="status" aria-label="Revealed value">
          {shown.username && (
            <>
              <span className={styles.muted}>User name</span>
              <code className={styles.value} aria-label="User name">
                {shown.username}
              </code>
            </>
          )}
          <span className={styles.muted}>Value</span>
          <code className={styles.value} aria-label="Token value">
            {shown.value}
          </code>
          <div className={styles.row}>
            <CopyButton value={shown.value} label="Copy the value" iconOnly={false} />
          </div>
        </div>
      ) : (
        <form
          className={styles.form}
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <Field
            label="Why you need the value"
            hint="3 to 500 characters, recorded in the audit log."
            error={errorOf(reveal.error, 'reason')}
          >
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              maxLength={500}
            />
          </Field>
          {reveal.error && !errorOf(reveal.error, 'reason') && (
            <p className={styles.danger} role="alert">
              {describeError(reveal.error)}
            </p>
          )}
        </form>
      )}
    </Dialog>
  );
}

type Open = 'edit' | 'state' | 'reveal' | null;

/** Edit, retire or reactivate, and reveal: each disabled with its reason when the role lacks it. */
export function TokenActions({
  token,
  etag,
  onStale,
}: {
  token: TokenDetail;
  etag: string | null;
  onStale: () => void;
}) {
  const edit = useOperationAccess('updateHoneytoken');
  const reveal = useOperationAccess('revealHoneytokenValue');
  const [open, setOpen] = useState<Open>(null);
  const noTag = 'The token carries no entity tag';
  return (
    <>
      <Button
        size="sm"
        icon={<Pencil size={14} aria-hidden="true" />}
        disabled={!edit.allowed || !etag}
        title={!edit.allowed ? edit.reason : !etag ? noTag : undefined}
        onClick={() => setOpen('edit')}
      >
        Edit
      </Button>
      <Button
        size="sm"
        icon={
          token.state === 'active' ? (
            <Archive size={14} aria-hidden="true" />
          ) : (
            <RotateCcw size={14} aria-hidden="true" />
          )
        }
        disabled={!edit.allowed || !etag}
        title={!edit.allowed ? edit.reason : !etag ? noTag : undefined}
        onClick={() => setOpen('state')}
      >
        {token.state === 'active' ? 'Retire' : 'Make active'}
      </Button>
      <Button
        size="sm"
        variant="danger"
        icon={<Eye size={14} aria-hidden="true" />}
        disabled={!reveal.allowed}
        title={!reveal.allowed ? reveal.reason : undefined}
        onClick={() => setOpen('reveal')}
      >
        Reveal value
      </Button>
      {open === 'edit' && etag && (
        <EditDialog token={token} etag={etag} onClose={() => setOpen(null)} onStale={onStale} />
      )}
      {open === 'state' && etag && (
        <StateDialog token={token} etag={etag} onClose={() => setOpen(null)} onStale={onStale} />
      )}
      {open === 'reveal' && <RevealDialog token={token} onClose={() => setOpen(null)} />}
    </>
  );
}
