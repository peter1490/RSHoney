import { useState } from 'react';
import type { AllowCategory, AllowKind, AllowPatch, AllowView, HashAlgorithm } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  ConfirmDialog,
  describeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import {
  useCreateAllowEntry,
  useDeleteAllowEntry,
  useListsRefusal,
  useUpdateAllowEntry,
} from './data';
import { ALLOW_CATEGORY_LABEL, ALLOW_KIND_LABEL } from './ui';
import styles from './sharing.module.css';
import { fieldErrorsOf } from '@/api';

const CATEGORIES: readonly AllowCategory[] = [
  'research_scanner',
  'content_delivery',
  'shared_egress',
  'own_organisation',
  'partner',
  'operator',
];
const KINDS: readonly AllowKind[] = ['network', 'domain', 'hash', 'fingerprint'];
const ALGORITHMS: readonly HashAlgorithm[] = ['sha256', 'sha1', 'md5', 'sha512'];

/**
 * Adds an allow-list entry (`createAllowEntry`), or changes or removes one
 * (`updateAllowEntry`, `deleteAllowEntry`, If-Match): allow-listed values are never published.
 */
export function AllowEntryDialog({
  current,
  onClose,
}: {
  current?: AllowView;
  onClose: () => void;
}) {
  const create = useCreateAllowEntry();
  const update = useUpdateAllowEntry();
  const remove = useDeleteAllowEntry();
  const canUpdate = useOperationAccess('updateAllowEntry');
  const canDelete = useOperationAccess('deleteAllowEntry');
  const toast = useToast();
  const held = useListsRefusal();
  /** While the workers cannot read the lists, a change to them is no plain success. */
  const done = (title: string, refused: string | null | undefined = held) =>
    toast.show(
      refused
        ? {
            title,
            description:
              'The workers were unable to read part of the lists and hold values back from their feeds: they may not have taken this change.',
            tone: 'warning',
            durationMs: 0,
          }
        : { title, tone: 'success' },
    );
  const [category, setCategory] = useState<AllowCategory>(current?.category ?? 'research_scanner');
  const [kind, setKind] = useState<AllowKind>(current?.kind ?? 'network');
  const [value, setValue] = useState(current?.value ?? '');
  const [algorithm, setAlgorithm] = useState<HashAlgorithm>(current?.algorithm ?? 'sha256');
  const [method, setMethod] = useState(current?.method ?? 'ja3');
  const [note, setNote] = useState(current?.note ?? '');
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const submit = async () => {
    setError(null);
    try {
      if (current) {
        const patch: AllowPatch = {
          category,
          value: value.trim(),
          note: note.trim(),
          ...(kind === 'hash' ? { algorithm } : {}),
          ...(kind === 'fingerprint' ? { method: method.trim() } : {}),
        };
        const res = await update.save(current, patch);
        done('Allow-list entry saved', res.body.refused ?? held);
      } else {
        const res = await create.create({
          category,
          kind,
          value: value.trim(),
          note: note.trim(),
          algorithm: kind === 'hash' ? algorithm : null,
          method: kind === 'fingerprint' ? method.trim() || null : null,
        });
        done('Added to the allow-list', res.body.refused ?? held);
      }
      onClose();
    } catch (err) {
      setError(err);
    }
  };
  if (current && confirming)
    return (
      <ConfirmDialog
        title={`Remove ${current.value}`}
        description="Feed entries this kept from being served are served again from the next poll."
        confirmLabel="Remove from the allow-list"
        error={remove.error}
        onClose={() => setConfirming(false)}
        onConfirm={async () => {
          await remove.remove(current);
          done('Removed from the allow-list');
          onClose();
        }}
      />
    );
  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? 'Allow-list entry' : 'Add to the allow-list'}
      description="Feeds refuse every value the allow-list matches: research scanners, content-delivery networks, shared egress, our own and partner addresses and names."
      footer={
        <>
          {current && (
            <Button
              variant="danger"
              disabled={!canDelete.allowed}
              title={canDelete.allowed ? undefined : canDelete.reason}
              onClick={() => {
                remove.reset();
                setConfirming(true);
              }}
            >
              Remove
            </Button>
          )}
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={create.isPending || update.isPending}
            disabled={value.trim() === '' || (!!current && !canUpdate.allowed)}
            title={current && !canUpdate.allowed ? canUpdate.reason : undefined}
            onClick={() => void submit()}
          >
            {current ? 'Save' : 'Add'}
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
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger">{describeError(error)}</Banner>
        )}
        <div className={styles.row}>
          <Field label="Category" error={errors.category}>
            <Select<AllowCategory>
              value={category}
              onChange={setCategory}
              options={CATEGORIES.map((c) => ({ value: c, label: ALLOW_CATEGORY_LABEL[c] }))}
            />
          </Field>
          <Field label="Matches" error={errors.kind}>
            <Select<AllowKind>
              value={kind}
              onChange={setKind}
              disabled={!!current}
              options={KINDS.map((k) => ({ value: k, label: ALLOW_KIND_LABEL[k] }))}
            />
          </Field>
        </div>
        <Field
          label="Value"
          hint={
            kind === 'network'
              ? 'An address or a CIDR network'
              : kind === 'domain'
                ? 'The domain, its subdomains and its parents'
                : kind === 'hash'
                  ? 'A hex digest'
                  : 'A fingerprint'
          }
          error={errors.value}
        >
          <TextInput value={value} onChange={(e) => setValue(e.target.value)} mono />
        </Field>
        {kind === 'hash' && (
          <Field label="Algorithm" error={errors.algorithm}>
            <Select<HashAlgorithm>
              value={algorithm}
              onChange={setAlgorithm}
              options={ALGORITHMS.map((a) => ({ value: a, label: a.toUpperCase() }))}
            />
          </Field>
        )}
        {kind === 'fingerprint' && (
          <Field label="Method" hint="ja3, ja4, hassh…" error={errors.method}>
            <TextInput value={method} onChange={(e) => setMethod(e.target.value)} mono />
          </Field>
        )}
        <Field label="Note (recorded in the audit trail)" error={errors.note}>
          <Textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={2}
            maxLength={1000}
          />
        </Field>
      </form>
    </Dialog>
  );
}
