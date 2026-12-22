/**
 * One entry of a feed: what it is, its correction (`updateFeedEntry`: expiry, confidence, tags)
 * and its withdrawal (`withdrawFeedEntries`) for a wrong block. A pipeline feed is read-only:
 * the allow-list is how a value stops being served.
 */

import { useState } from 'react';
import { fieldErrorsOf } from '@/api';
import type { EntryPatch, FeedDetail, FeedEntryView, PublishedEntry } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  describeError,
  Dialog,
  ErrorState,
  Field,
  Skeleton,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useFeedEntry, useUpdateFeedEntry, useWithdrawEntries } from './data';
import { KIND_LABEL, SOURCE_CLASS_LABEL } from './ui';
import styles from './sharing.module.css';

/** An API time as the value of a `datetime-local` field, in UTC. */
const toInput = (iso: string) => iso.slice(0, 16);
const fromInput = (v: string) => `${v}:00.000Z`;

function Facts({ entry }: { entry: PublishedEntry }) {
  return (
    <dl className={styles.kv} aria-label="Entry">
      <dt>Value</dt>
      <dd className={styles.mono}>
        {entry.method ? `${entry.method}:` : ''}
        {entry.value}
      </dd>
      <dt>Kind</dt>
      <dd>{KIND_LABEL[entry.kind]}</dd>
      <dt>Source class</dt>
      <dd>{SOURCE_CLASS_LABEL[entry.source_class]}</dd>
      <dt>Sessions</dt>
      <dd>{formatInt(entry.session_count)}</dd>
      <dt>Published</dt>
      <dd>
        {formatTimestamp(entry.published_at)} by {entry.published_by}
      </dd>
      <dt>Expires</dt>
      <dd>{formatTimestamp(entry.expires)}</dd>
    </dl>
  );
}

export function EntryDialog({
  feed,
  row,
  onClose,
}: {
  feed: FeedDetail;
  /** The row chosen in the list. */
  row: PublishedEntry;
  onClose: () => void;
}) {
  const writable = feed.origin !== 'pipeline';
  const read = useFeedEntry(feed.id, writable ? row.key : null);
  return (
    <Dialog open onClose={onClose} title="Feed entry" size="lg">
      {!writable ? (
        <div className={styles.form}>
          <Banner tone="info">
            The pipeline writes this feed: it is read-only here. Add an allow-list entry to stop a
            value being served.
          </Banner>
          <Facts entry={row} />
        </div>
      ) : read.data ? (
        <Edit feed={feed} view={read.data.body} etag={read.data.etag ?? ''} onClose={onClose} />
      ) : read.isError ? (
        <ErrorState error={read.error} onRetry={() => void read.refetch()} compact />
      ) : (
        <Skeleton height={200} />
      )}
    </Dialog>
  );
}

function Edit({
  feed,
  view,
  etag,
  onClose,
}: {
  feed: FeedDetail;
  view: FeedEntryView;
  etag: string;
  onClose: () => void;
}) {
  const access = useOperationAccess('updateFeedEntry');
  const update = useUpdateFeedEntry();
  const remove = useWithdrawEntries();
  const toast = useToast();
  const [confidence, setConfidence] = useState(String(view.confidence));
  const [expires, setExpires] = useState(toInput(view.expires));
  const [tags, setTags] = useState(view.tags.join(', '));
  const [reason, setReason] = useState('');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const nextTags = tags
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);

  const patch: EntryPatch = {};
  if (Number(confidence) !== view.confidence) patch.confidence = Number(confidence);
  if (expires !== toInput(view.expires)) patch.expires = fromInput(expires);
  if (nextTags.join() !== view.tags.join()) patch.tags = nextTags;
  const changed = Object.keys(patch).length > 0;

  const save = async () => {
    setError(null);
    try {
      await update.save(feed.id, view.key, patch, etag);
      toast.show({ title: 'Entry saved', tone: 'success' });
      onClose();
    } catch (err) {
      setError(err);
    }
  };

  const withdraw = async () => {
    setError(null);
    try {
      const { body } = await remove.withdraw(feed.id, [view.key], reason.trim());
      const unannounced = body.unannounced.length > 0;
      toast.show(
        body.withdrawn.length > 0
          ? {
              title: 'Entry withdrawn',
              description: unannounced
                ? 'The plain list no longer serves it; TAXII readers could not be told it was revoked.'
                : 'It leaves the list at the next poll.',
              tone: unannounced ? 'info' : 'success',
            }
          : { title: 'Nothing withdrawn: the feed does not hold this entry', tone: 'info' },
      );
      onClose();
    } catch (err) {
      setError(err);
    }
  };

  return (
    <div className={styles.form}>
      {error !== null && Object.keys(errors).length === 0 && (
        <Banner tone="danger">{describeError(error)}</Banner>
      )}
      <Facts entry={view} />
      {!access.allowed ? (
        <p className={styles.muted}>Changing or withdrawing it: {access.reason}.</p>
      ) : (
        <>
          <form
            className={styles.form}
            onSubmit={(e) => {
              e.preventDefault();
              if (changed) void save();
            }}
          >
            <div className={styles.row}>
              <Field label="Confidence (0–100)" error={errors.confidence}>
                <TextInput
                  value={confidence}
                  onChange={(e) => setConfidence(e.target.value)}
                  inputMode="numeric"
                />
              </Field>
              <Field label="Expires (UTC)" error={errors.expires}>
                <TextInput
                  type="datetime-local"
                  value={expires}
                  onChange={(e) => setExpires(e.target.value)}
                />
              </Field>
              <Field label="Tags" hint="Comma-separated." error={errors.tags}>
                <TextInput value={tags} onChange={(e) => setTags(e.target.value)} mono />
              </Field>
            </div>
            <div>
              <Button
                variant="primary"
                disabled={!changed}
                loading={update.isPending}
                onClick={() => void save()}
              >
                Save changes
              </Button>
            </div>
          </form>
          <Field
            label="Reason for withdrawing (recorded in the audit log)"
            hint="For a wrong block. Only a new publication puts it back; the allow-list refuses that too."
            error={errors.reason}
          >
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              maxLength={1000}
            />
          </Field>
          <div>
            <Button
              variant="danger"
              disabled={reason.trim() === ''}
              loading={remove.isPending}
              onClick={() => void withdraw()}
            >
              Withdraw from the feed
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
