import { useState } from 'react';
import type { AllowCategory, AllowKind, HashAlgorithm } from '@/api/schemas';
import {
  Banner,
  Button,
  describeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { useCreateAllowEntry } from './data';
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

/** Adds an allow-list entry (`createAllowEntry`): allow-listed values are never published. */
export function AllowEntryDialog({ onClose }: { onClose: () => void }) {
  const create = useCreateAllowEntry();
  const toast = useToast();
  const [category, setCategory] = useState<AllowCategory>('research_scanner');
  const [kind, setKind] = useState<AllowKind>('network');
  const [value, setValue] = useState('');
  const [algorithm, setAlgorithm] = useState<HashAlgorithm>('sha256');
  const [method, setMethod] = useState('ja3');
  const [note, setNote] = useState('');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const submit = async () => {
    setError(null);
    try {
      await create.create({
        category,
        kind,
        value: value.trim(),
        note: note.trim(),
        algorithm: kind === 'hash' ? algorithm : null,
        method: kind === 'fingerprint' ? method.trim() || null : null,
      });
      toast.show({ title: 'Added to the allow-list', tone: 'success' });
      onClose();
    } catch (err) {
      setError(err);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title="Add to the allow-list"
      description="Feeds refuse every value the allow-list matches: research scanners, content-delivery networks, shared egress, our own and partner addresses and names."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={create.isPending}
            disabled={value.trim() === ''}
            onClick={() => void submit()}
          >
            Add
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
