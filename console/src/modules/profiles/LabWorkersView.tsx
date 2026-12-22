import { useEffect, useRef, useState } from 'react';
import { isApiError, outcomeUnknown } from '@/api';
import type * as S from '@/api/schemas';
import { useNowTicking } from '@/app/time';
import { usePermission } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  ChangeError,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  ErrorState,
  Field,
  SkeletonText,
  TextInput,
  useToast,
} from '@/components';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { useCreateLabWorker, useLabWorkers, useRevokeLabWorker } from './data';
import styles from './profiles.module.css';

/** Only guards the date arithmetic; the server holds the real bound and names it. */
const MAX_DAYS = 36_500;

type KeyState = 'active' | 'expired' | 'revoked';

export function workerKeyState(w: S.LabWorkerView, now: number): KeyState {
  if (w.revoked_at) return 'revoked';
  return Date.parse(w.expires_at) <= now ? 'expired' : 'active';
}

const KEY_BADGE: Record<KeyState, { tone: 'success' | 'neutral' | 'danger'; label: string }> = {
  active: { tone: 'success', label: 'Valid' },
  expired: { tone: 'neutral', label: 'Expired' },
  revoked: { tone: 'danger', label: 'Revoked' },
};

function fieldError(err: unknown, field: string): string | undefined {
  return isApiError(err) ? err.fieldErrors.find((f) => f.field === field)?.message : undefined;
}

/** The new key, shown once: kept in this component's memory only, never cached or stored. */
function NewToken({ created, onDone }: { created: S.CreatedLabWorker; onDone: () => void }) {
  const panel = useRef<HTMLDivElement>(null);
  // The form that held the focus is gone: the token is what to read and copy now.
  useEffect(() => panel.current?.focus(), []);
  return (
    <div
      ref={panel}
      tabIndex={-1}
      className={styles.notice}
      role="status"
      aria-label="New lab worker key"
    >
      <p>
        <strong>Copy the token now: it is shown once.</strong> Give it to <code>rsh-lab serve</code>{' '}
        on the lab machine; the console does not keep it.
      </p>
      <p className={styles.row}>
        <code className="mono" aria-label="Token">
          {created.token}
        </code>
        <CopyButton value={created.token} label="Copy the token" />
      </p>
      <p>
        Key <span className="mono">{created.worker.id}</span> “{created.worker.name}”, expires{' '}
        {formatTimestamp(created.worker.expires_at)}.
      </p>
      <Button onClick={onDone}>I stored it</Button>
    </div>
  );
}

function CreateWorker() {
  const access = usePermission('admin.manage');
  const create = useCreateLabWorker();
  const now = useNowTicking();
  const [name, setName] = useState('');
  const [days, setDays] = useState('');
  const nameInput = useRef<HTMLInputElement>(null);
  const stored = useRef(false);
  // Back to the form after the token panel: the focus goes with it.
  useEffect(() => {
    if (create.result || !stored.current) return;
    stored.current = false;
    nameInput.current?.focus();
  }, [create.result]);
  const n = Number(days);
  // Empty: the server applies its own default.
  const daysOk = days === '' || (Number.isInteger(n) && n >= 1 && n <= MAX_DAYS);
  const ok = name.trim() !== '' && daysOk && access.allowed;
  if (create.result)
    return (
      <NewToken
        created={create.result.body}
        onDone={() => {
          stored.current = true;
          create.clear();
          setName('');
        }}
      />
    );
  return (
    <form
      className={styles.row}
      aria-label="Create a lab worker key"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        void create
          .create({
            name: name.trim(),
            ...(days === '' ? {} : { expires_at: new Date(now + n * 86_400_000).toISOString() }),
          })
          .catch(() => undefined);
      }}
    >
      <Field label="Lab machine" error={fieldError(create.error, 'name')}>
        <TextInput
          ref={nameInput}
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={200}
        />
      </Field>
      <Field
        label="Lifetime (days)"
        hint="Empty: the server’s default, 90 days at most."
        error={fieldError(create.error, 'expires_at')}
      >
        <TextInput type="number" min={1} value={days} onChange={(e) => setDays(e.target.value)} />
      </Field>
      <Button
        type="submit"
        variant="primary"
        disabled={!ok}
        title={access.allowed ? undefined : access.reason}
        loading={create.isPending}
      >
        Create a worker key
      </Button>
      <ChangeError error={create.error} label="Key refused" />
      {outcomeUnknown(create.error) && (
        <p className={styles.muted}>
          The table below is read again. A key it lists whose token you do not hold cannot be
          recovered: revoke it.
        </p>
      )}
    </form>
  );
}

/**
 * The keys of the lab workers (`admin.manage`). A key lets one machine take lab jobs and report
 * results, and nothing else; whoever holds it can report results that were never measured.
 */
export function LabWorkersView() {
  const access = usePermission('admin.manage');
  const now = useNowTicking();
  const list = useLabWorkers(access.allowed);
  const revoke = useRevokeLabWorker();
  const toast = useToast();
  const [target, setTarget] = useState<S.LabWorkerView | null>(null);

  if (!access.allowed)
    return (
      <EmptyState
        title="Lab worker keys are managed by administrators"
        description={access.reason}
      />
    );
  const usable = list.rows.filter((w) => workerKeyState(w, now) === 'active');
  return (
    <div className={styles.panel}>
      <p className={styles.muted}>
        A lab worker (<code>rsh-lab serve</code>) connects out to the server with its own key, takes
        jobs and reports results. Keep a key on the lab machine only: whoever holds it can report a
        clean drift check or a score that was never measured.
      </p>
      {!list.isPending && !list.isError && usable.length === 0 && (
        <Banner tone="warning" label="No valid key">
          No lab worker key is valid: nothing can be asked of the lab, and jobs already queued wait
          (they fail after 7 days).
        </Banner>
      )}
      <Card title="New key">
        <CreateWorker />
      </Card>
      {list.isError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : list.isPending ? (
        <SkeletonText lines={3} />
      ) : list.rows.length === 0 ? (
        <EmptyState compact title="No lab worker key yet" />
      ) : (
        <table className={styles.table} aria-label="Lab worker keys">
          <thead>
            <tr>
              <th scope="col">Machine</th>
              <th scope="col">Key</th>
              <th scope="col">State</th>
              <th scope="col">Last call</th>
              <th scope="col">Created</th>
              <th scope="col">Expires</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {list.rows.map((w) => {
              const state = workerKeyState(w, now);
              return (
                <tr key={w.id}>
                  <th scope="row">{w.name}</th>
                  <td className="mono">{w.id}</td>
                  <td>
                    <Badge tone={KEY_BADGE[state].tone}>{KEY_BADGE[state].label}</Badge>
                    {w.revoked_at && (
                      <span className={styles.muted}> {formatTimestamp(w.revoked_at)}</span>
                    )}
                  </td>
                  <td>{w.last_used_at ? formatRelative(w.last_used_at, now) : 'Never'}</td>
                  <td>
                    {formatTimestamp(w.created_at)} by {w.created_by}
                  </td>
                  <td>{formatTimestamp(w.expires_at)}</td>
                  <td>
                    {!w.revoked_at && (
                      <Button
                        size="sm"
                        variant="danger"
                        aria-label={`Revoke the key of ${w.name}`}
                        onClick={() => {
                          revoke.reset();
                          setTarget(w);
                        }}
                      >
                        Revoke
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {list.hasNextPage && (
        <div className={styles.rowEnd}>
          <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
            Load more keys
          </Button>
        </div>
      )}
      {target && (
        <ConfirmDialog
          title={`Revoke the key of ${target.name}?`}
          description="The key takes no more jobs, and a job it holds lapses: it is tried again, or fails after its last try. What it already reported stays: ask for it again if the machine is not trusted."
          confirmLabel="Revoke the key"
          busy={revoke.isPending}
          error={revoke.error}
          onClose={() => setTarget(null)}
          onConfirm={async () => {
            try {
              await revoke.mutateAsync({ path: { id: target.id } });
              toast.show({ title: `Key of ${target.name} revoked`, tone: 'success' });
              setTarget(null);
            } catch {
              // Shown in the dialog.
            }
          }}
        />
      )}
    </div>
  );
}
