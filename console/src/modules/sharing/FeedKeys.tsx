/**
 * The keys a firewall or proxy reads a feed's plain list with (`listFeedKeys`, `createFeedKey`,
 * `revokeFeedKey`; `feeds.publish`). A new key's token is shown once and never kept.
 */

import { KeyRound } from 'lucide-react';
import { useState } from 'react';
import { fieldErrorsOf } from '@/api';
import type { FeedDetail, FeedKeyView } from '@/api/schemas';
import { useTimeRange } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  ConfirmDialog,
  CopyButton,
  describeError,
  Dialog,
  ErrorState,
  Field,
  LoadMore,
  Skeleton,
  TextInput,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useCreateFeedKey, useFeedKeys, useRevokeFeedKey } from './data';
import styles from './sharing.module.css';

const DAY = 86_400_000;

function keyState(k: FeedKeyView, now: number): 'revoked' | 'expired' | 'active' {
  if (k.revoked_at) return 'revoked';
  return Date.parse(k.expires_at) <= now ? 'expired' : 'active';
}

export function FeedKeys({ feed }: { feed: FeedDetail }) {
  const access = useOperationAccess('listFeedKeys');
  const createAccess = useOperationAccess('createFeedKey');
  const revokeAccess = useOperationAccess('revokeFeedKey');
  const { now } = useTimeRange();
  const keys = useFeedKeys(feed.id, access.allowed);
  const revoke = useRevokeFeedKey();
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<FeedKeyView | null>(null);
  const published = feed.effective_publication === 'active';
  const blocked = !createAccess.allowed
    ? createAccess.reason
    : published
      ? null
      : 'This feed is not published';
  return (
    <Card title="Keys" subtitle="What a firewall or proxy reads this feed with">
      {!access.allowed ? (
        <p className={styles.muted}>Keys are not shown: {access.reason}.</p>
      ) : (
        <div className={styles.form}>
          {keys.isPending ? (
            <Skeleton height={60} />
          ) : keys.isError ? (
            <ErrorState error={keys.error} onRetry={() => void keys.refetch()} compact />
          ) : keys.rows.length === 0 ? (
            <p className={styles.muted}>No key: nothing reads this feed with one.</p>
          ) : (
            <ul className={styles.list} aria-label="Feed keys">
              {keys.rows.map((k) => {
                const state = keyState(k, now);
                return (
                  <li key={k.id}>
                    <strong>{k.name}</strong>{' '}
                    <Badge tone={state === 'active' ? 'success' : 'neutral'}>
                      {state === 'active' ? 'Active' : state === 'revoked' ? 'Revoked' : 'Expired'}
                    </Badge>
                    <div className={styles.muted}>
                      Expires {formatTimestamp(k.expires_at)}.{' '}
                      {k.last_used_at
                        ? `Last read ${formatTimestamp(k.last_used_at)} from ${k.last_used_from ?? 'an unknown address'}.`
                        : 'Never used.'}
                    </div>
                    {state !== 'revoked' && (
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={!revokeAccess.allowed}
                        title={revokeAccess.allowed ? undefined : revokeAccess.reason}
                        aria-label={`Revoke ${k.name}`}
                        onClick={() => {
                          revoke.reset();
                          setRevoking(k);
                        }}
                      >
                        Revoke
                      </Button>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
          <LoadMore
            hasNext={keys.hasNextPage}
            loading={keys.isFetchingNextPage}
            onLoad={() => void keys.fetchNextPage()}
            label="Load more keys"
          />
          <div>
            <Button
              size="sm"
              icon={<KeyRound size={14} aria-hidden="true" />}
              disabled={blocked !== null}
              title={blocked ?? undefined}
              onClick={() => setCreating(true)}
            >
              New key
            </Button>
          </div>
        </div>
      )}
      {creating && <CreateKeyDialog feed={feed} now={now} onClose={() => setCreating(false)} />}
      {revoking && (
        <ConfirmDialog
          title={`Revoke ${revoking.name}`}
          description="What uses this key can no longer read the feed: it keeps whatever it last fetched."
          confirmLabel="Revoke the key"
          error={revoke.error}
          onClose={() => setRevoking(null)}
          onConfirm={async () => {
            await revoke.revoke(feed.id, revoking.id);
            setRevoking(null);
          }}
        />
      )}
    </Card>
  );
}

function CreateKeyDialog({
  feed,
  now,
  onClose,
}: {
  feed: FeedDetail;
  now: number;
  onClose: () => void;
}) {
  const create = useCreateFeedKey();
  const [name, setName] = useState('');
  const [days, setDays] = useState('90');
  const d = Number(days);
  const ok = name.trim() !== '' && /^\d+$/.test(days.trim()) && d >= 1;
  const created = create.result?.body ?? null;
  const errors = fieldErrorsOf(create.error);

  const submit = async () => {
    if (!ok) return;
    try {
      await create.create(feed.id, {
        name: name.trim(),
        expires_at: new Date(now + d * DAY).toISOString(),
      });
    } catch {
      // Shown in the dialog.
    }
  };
  const close = () => {
    create.clear();
    onClose();
  };

  if (created)
    return (
      <Dialog
        open
        onClose={close}
        title="Copy the key now"
        description="This is the only time the key is shown. Store it in the consumer's configuration; the console does not keep it."
        footer={
          <Button variant="primary" onClick={close}>
            I have stored it
          </Button>
        }
      >
        <div className={styles.form}>
          <div className={styles.row} aria-label="Feed key token">
            <span className={styles.mono}>{created.token}</span>
            <CopyButton value={created.token} label="Copy key" />
          </div>
          <p className={styles.muted}>
            It reads <span className={styles.mono}>/api/v1/feeds/{feed.id}/list</span> as a bearer
            token or as the password of HTTP Basic authentication, and nothing else.
          </p>
        </div>
      </Dialog>
    );

  return (
    <Dialog
      open
      onClose={close}
      title={`New key for ${feed.name}`}
      description="One key per consumer, so that one can be revoked alone."
      footer={
        <>
          <Button variant="ghost" onClick={close}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ok}
            loading={create.isPending}
            onClick={() => void submit()}
          >
            Create the key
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
        {create.error && Object.keys(errors).length === 0 && (
          <Banner tone="danger">{describeError(create.error)}</Banner>
        )}
        <Field label="Consumer" hint="Which system holds the key." error={errors.name}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field label="Valid for (days)" error={errors.expires_at}>
          <TextInput value={days} onChange={(e) => setDays(e.target.value)} inputMode="numeric" />
        </Field>
      </form>
    </Dialog>
  );
}
