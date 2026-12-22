/**
 * Changing (`updateFeed`) and deleting (`deleteFeed`) a feed, both with the tag read. On an
 * external feed only the name and the description change: anything that would widen what leaves
 * takes a new feed and its second person. A pipeline feed is read-only through the API.
 */

import { useState } from 'react';
import { fieldErrorsOf } from '@/api';
import type { FeedDetail, FeedFormat, FeedPatch, IndicatorKind, Tlp } from '@/api/schemas';
import {
  Banner,
  Button,
  Checkbox,
  ConfirmDialog,
  describeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { useDeleteFeed, useUpdateFeed } from './data';
import { FORMAT_LABEL, KIND_LABEL, TLP_LABEL } from './ui';
import styles from './sharing.module.css';

const DAY_S = 86_400;
const KINDS = Object.keys(KIND_LABEL) as IndicatorKind[];
const FORMATS = Object.keys(FORMAT_LABEL) as FeedFormat[];
const TLPS = Object.keys(TLP_LABEL) as Tlp[];

export function EditFeedDialog({ feed, onClose }: { feed: FeedDetail; onClose: () => void }) {
  const update = useUpdateFeed();
  const toast = useToast();
  const external = feed.audience === 'external';
  const [name, setName] = useState(feed.name);
  const [description, setDescription] = useState(feed.description ?? '');
  const [kinds, setKinds] = useState<IndicatorKind[]>(feed.kinds);
  const [format, setFormat] = useState<FeedFormat>(feed.format);
  const [minConfidence, setMinConfidence] = useState(String(feed.min_confidence));
  const [ttlDays, setTtlDays] = useState(String(feed.max_ttl_secs / DAY_S));
  const [maxEntries, setMaxEntries] = useState(String(feed.max_entries));
  const [tlp, setTlp] = useState<Tlp | ''>(feed.tlp ?? '');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);

  // Only what differs is sent.
  const patch: FeedPatch = {};
  if (name.trim() !== feed.name) patch.name = name.trim();
  if (description.trim() !== (feed.description ?? '')) patch.description = description.trim();
  if (!external) {
    if ([...kinds].sort().join() !== [...feed.kinds].sort().join()) patch.kinds = kinds;
    if (format !== feed.format) patch.format = format;
    if (Number(minConfidence) !== feed.min_confidence) patch.min_confidence = Number(minConfidence);
    if (Math.round(Number(ttlDays) * DAY_S) !== feed.max_ttl_secs)
      patch.max_ttl_secs = Math.round(Number(ttlDays) * DAY_S);
    if (Number(maxEntries) !== feed.max_entries) patch.max_entries = Number(maxEntries);
    if (tlp !== '' && tlp !== (feed.tlp ?? '')) patch.tlp = tlp;
  }
  const changed = Object.keys(patch).length > 0;
  const whole = (v: string) => /^\d+$/.test(v.trim());
  const valid =
    name.trim() !== '' &&
    (external ||
      (kinds.length > 0 && whole(minConfidence) && Number(ttlDays) > 0 && whole(maxEntries)));

  const submit = async () => {
    if (!changed || !valid) return;
    setError(null);
    try {
      await update.save(feed, patch);
      toast.show({ title: 'Feed saved', tone: 'success' });
      onClose();
    } catch (err) {
      setError(err);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Edit ${feed.name}`}
      description="Purpose, audience and recipient do not change."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!changed || !valid}
            loading={update.isPending}
            onClick={() => void submit()}
          >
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
        {external && (
          <Banner tone="info">
            Only the name and the description of an external feed change. Anything that would widen
            what leaves takes a new feed and its second person.
          </Banner>
        )}
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger">{describeError(error)}</Banner>
        )}
        <Field label="Name" error={errors.name}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field label="Description" error={errors.description}>
          <Textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            maxLength={2000}
          />
        </Field>
        {!external && (
          <>
            <fieldset className={styles.row}>
              <legend>Kinds carried</legend>
              {KINDS.map((k) => (
                <Checkbox
                  key={k}
                  label={KIND_LABEL[k]}
                  checked={kinds.includes(k)}
                  onChange={(e) =>
                    setKinds((cur) => (e.target.checked ? [...cur, k] : cur.filter((x) => x !== k)))
                  }
                />
              ))}
            </fieldset>
            <div className={styles.row}>
              <Field label="Format" error={errors.format}>
                <Select<FeedFormat>
                  value={format}
                  onChange={setFormat}
                  options={FORMATS.map((f) => ({ value: f, label: FORMAT_LABEL[f] }))}
                />
              </Field>
              <Field label="Lowest confidence (0–100)" error={errors.min_confidence}>
                <TextInput
                  value={minConfidence}
                  onChange={(e) => setMinConfidence(e.target.value)}
                  inputMode="numeric"
                />
              </Field>
              <Field label="Longest lifetime (days)" error={errors.max_ttl_secs}>
                <TextInput
                  value={ttlDays}
                  onChange={(e) => setTtlDays(e.target.value)}
                  inputMode="decimal"
                />
              </Field>
              <Field label="Most entries" error={errors.max_entries}>
                <TextInput
                  value={maxEntries}
                  onChange={(e) => setMaxEntries(e.target.value)}
                  inputMode="numeric"
                />
              </Field>
              <Field label="Marking (TLP)" error={errors.tlp}>
                <Select<Tlp | ''>
                  value={tlp}
                  onChange={setTlp}
                  options={[
                    ...(feed.tlp ? [] : [{ value: '' as const, label: 'Not set' }]),
                    ...TLPS.map((t) => ({ value: t, label: TLP_LABEL[t] })),
                  ]}
                />
              </Field>
            </div>
          </>
        )}
      </form>
    </Dialog>
  );
}

export function DeleteFeedDialog({
  feed,
  onClose,
  onDeleted,
}: {
  feed: FeedDetail;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const remove = useDeleteFeed();
  const toast = useToast();
  return (
    <ConfirmDialog
      title={`Delete ${feed.name}`}
      description="The feed and its entries are deleted. Its keys stay valid and read an empty list from the next poll, so what the feed held is no longer blocked."
      confirmLabel="Delete the feed"
      onClose={onClose}
      error={remove.error}
      onConfirm={async () => {
        await remove.remove(feed);
        toast.show({ title: `${feed.name} deleted`, tone: 'success' });
        onDeleted();
      }}
    />
  );
}
