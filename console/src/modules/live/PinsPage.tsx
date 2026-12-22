import { BellPlus, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useLocation } from 'react-router';
import { isApiError, outcomeUnknown, useNotConfigured, type ApiError } from '@/api';
import type { Pin, PinTargetKind, PinView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useTimeRange } from '@/app/time';
import {
  Button,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  NotConfiguredNotice,
  Page,
  PageHeader,
  Select,
  SkeletonText,
  TextInput,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { DataTable, QueryBar, useTableUrlState, type SortState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { PIN_TARGET_LABEL, pinColumns } from './columns';
import { useCreatePin, useDeletePin, usePin, usePinFields, usePins, useReplacePin } from './data';
import styles from './live.module.css';
import { paths } from '@/app/paths';

const DAY = 86_400_000;
const DEFAULT_DAYS = 30;
const MAX_DAYS = 90;
const DEFAULT_SORT: SortState = { id: 'created_at', desc: true };

/** The API's message for one body field, if it refused it. */
export function fieldError(error: unknown, field: string): string | undefined {
  if (!isApiError(error)) return undefined;
  return error.fieldErrors.find((f) => f.field === field || f.field.endsWith(`.${field}`))?.message;
}

function daysValid(text: string): number | null {
  const n = Number.parseInt(text, 10);
  return Number.isInteger(n) && n >= 1 && n <= MAX_DAYS && String(n) === text.trim() ? n : null;
}

/** What went wrong with a change, in a sentence (412 and 404 get their own words). */
function changeError(error: ApiError | unknown): string {
  if (isApiError(error) && error.isPreconditionFailed)
    return 'This pin changed since it was opened. It was reloaded: check it and save again.';
  if (isApiError(error) && error.isNotFound) return 'This pin no longer exists.';
  return describeError(error);
}

function CreatePinDialog({
  initialTarget,
  initialId,
  now,
  onClose,
}: {
  initialTarget: PinTargetKind;
  initialId: string;
  now: number;
  onClose: () => void;
}) {
  const create = useCreatePin();
  const toast = useToast();
  const [target, setTarget] = useState<PinTargetKind>(initialTarget);
  const [targetId, setTargetId] = useState(initialId);
  const [note, setNote] = useState('');
  const [days, setDays] = useState(String(DEFAULT_DAYS));
  const refused = useNotConfigured('pinForNotification');
  const valid = daysValid(days);
  const submit = async () => {
    if (!targetId.trim() || valid === null) return;
    const pin: Pin = {
      target,
      target_id: targetId.trim(),
      note: note.trim() === '' ? null : note,
      // The API's default lifetime is 30 days; another choice is sent explicitly.
      expires_at: valid === DEFAULT_DAYS ? null : new Date(now + valid * DAY).toISOString(),
    };
    try {
      await create.create(pin);
      toast.show({ title: 'Pinned for notification', tone: 'success' });
      onClose();
    } catch {
      // Shown in the dialog.
    }
  };
  const err = create.error;
  const general =
    err && !err.fieldErrors.length
      ? err.code === 'already_exists'
        ? 'You already pinned this target.'
        : describeError(err)
      : null;
  return (
    <Dialog
      open
      onClose={onClose}
      title="Pin for notification"
      description="You are told when this session or actor shows activity again, until the pin expires."
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={create.isPending}
            disabled={!targetId.trim() || valid === null || !!refused}
            title={refused?.detail}
            onClick={() => void submit()}
          >
            Pin
          </Button>
        </>
      }
    >
      <NotConfiguredNotice operation="pinForNotification" consequence="Nothing was pinned." />
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Kind of target">
          <Select
            value={target}
            onChange={setTarget}
            options={[
              { value: 'session', label: 'Session' },
              { value: 'actor', label: 'Actor' },
            ]}
          />
        </Field>
        <Field
          label={target === 'session' ? 'Session identifier' : 'Actor identifier'}
          hint={target === 'session' ? 'ses_…' : 'act_…'}
          error={fieldError(err, 'target_id')}
        >
          <TextInput mono value={targetId} onChange={(e) => setTargetId(e.target.value)} />
        </Field>
        <Field
          label="Note (optional)"
          hint="At most 500 characters"
          error={fieldError(err, 'note')}
        >
          <Textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={3}
            maxLength={500}
          />
        </Field>
        <Field
          label="Expires in (days)"
          hint={`1 to ${MAX_DAYS} days`}
          error={valid === null ? `Between 1 and ${MAX_DAYS} days` : fieldError(err, 'expires_at')}
        >
          <TextInput
            type="number"
            min={1}
            max={MAX_DAYS}
            value={days}
            onChange={(e) => setDays(e.target.value)}
          />
        </Field>
        {general && (
          <p role="alert" className={styles.errors}>
            {general}
          </p>
        )}
      </form>
    </Dialog>
  );
}

function EditPinDialog({ id, now, onClose }: { id: string; now: number; onClose: () => void }) {
  const pin = usePin(id);
  const replace = useReplacePin();
  const refused = useNotConfigured('replacePin');
  const remove = useDeletePin();
  const toast = useToast();
  const view = pin.data?.body;
  const etag = pin.data?.etag ?? view?.meta.etag ?? null;
  const [draft, setDraft] = useState<{ note: string; days: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const note = draft?.note ?? view?.spec.note ?? '';
  const days = draft?.days ?? '';
  const valid = days === '' ? null : daysValid(days);
  const [problem, setProblem] = useState<string | null>(null);

  const save = async () => {
    if (!view || !etag) return;
    const expires =
      valid !== null ? new Date(now + valid * DAY).toISOString() : (view.spec.expires_at ?? null);
    try {
      await replace.replace(
        view.id,
        { ...view.spec, note: note.trim() === '' ? null : note, expires_at: expires },
        etag,
      );
      toast.show({ title: 'Pin saved', tone: 'success' });
      onClose();
    } catch (err) {
      setProblem(changeError(err));
      if (isApiError(err) && err.isPreconditionFailed) {
        setDraft(null);
        void pin.refetch();
      }
    }
  };

  const doDelete = async () => {
    if (!view) return;
    setConfirmDelete(false);
    try {
      await remove.remove({ ...view, meta: { ...view.meta, etag: etag ?? view.meta.etag } });
      toast.show({ title: 'Pin deleted', tone: 'success' });
      onClose();
    } catch (err) {
      setProblem(changeError(err));
      if (isApiError(err) && err.isPreconditionFailed) void pin.refetch();
    }
  };

  const err = replace.error;
  return (
    <>
      <Dialog
        open={!confirmDelete}
        onClose={onClose}
        title="Edit pin"
        size="sm"
        footer={
          <>
            <Button
              variant="danger"
              icon={<Trash2 size={14} aria-hidden="true" />}
              disabled={!view || remove.isPending}
              onClick={() => setConfirmDelete(true)}
            >
              Delete
            </Button>
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={replace.isPending}
              disabled={!view || (days !== '' && valid === null) || !!refused}
              title={refused?.detail}
              onClick={() => void save()}
            >
              Save
            </Button>
          </>
        }
      >
        <NotConfiguredNotice operation="replacePin" consequence="The pin was not changed." />
        {pin.isPending ? (
          <SkeletonText lines={4} />
        ) : pin.isError ? (
          <ErrorState error={pin.error} onRetry={() => void pin.refetch()} compact />
        ) : view ? (
          <form
            className={styles.form}
            onSubmit={(e) => {
              e.preventDefault();
              void save();
            }}
          >
            <p className={styles.muted}>
              {PIN_TARGET_LABEL[view.spec.target]}{' '}
              <span className="mono">{view.spec.target_id}</span>
              {view.spec.expires_at ? `, expires ${formatTimestamp(view.spec.expires_at)} UTC` : ''}
              {' · revision '}
              {formatInt(view.meta.revision)}
            </p>
            <Field label="Note" hint="At most 500 characters" error={fieldError(err, 'note')}>
              <Textarea
                value={note}
                onChange={(e) => setDraft({ note: e.target.value, days })}
                rows={3}
                maxLength={500}
              />
            </Field>
            <Field
              label="New expiry (days from now)"
              hint={`Leave empty to keep the current expiry; 1 to ${MAX_DAYS} days`}
              error={
                days !== '' && valid === null
                  ? `Between 1 and ${MAX_DAYS} days`
                  : fieldError(err, 'expires_at')
              }
            >
              <TextInput
                type="number"
                min={1}
                max={MAX_DAYS}
                value={days}
                onChange={(e) => setDraft({ note, days: e.target.value })}
              />
            </Field>
            {problem && (
              <p role="alert" className={styles.errors}>
                {problem}
              </p>
            )}
          </form>
        ) : null}
      </Dialog>
      {confirmDelete && (
        <Dialog
          open
          onClose={() => setConfirmDelete(false)}
          title="Delete this pin?"
          description="You will no longer be told about new activity of this target."
          size="sm"
          footer={
            <>
              <Button variant="ghost" onClick={() => setConfirmDelete(false)}>
                Cancel
              </Button>
              <Button variant="danger" onClick={() => void doDelete()}>
                Delete pin
              </Button>
            </>
          }
        />
      )}
    </>
  );
}

/**
 * The caller's pins (docs/05 §2.2: any session or actor can be pinned for notification). List,
 * search and sort in the URL; the pin being edited is `?pin=<id>`, a new pin `?new=session|actor`
 * (with `target=<id>` to prefill it).
 */
export function PinsPage() {
  const location = useLocation();
  const { now } = useTimeRange();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [editing] = useSearchParamState('pin', '');
  const [creating] = useSearchParamState('new', '');
  const [prefill] = useSearchParamState('target', '');
  const setParams = useSetSearchParams();
  const columns = useMemo(() => pinColumns(now), [now]);
  const { sort } = useTableUrlState(undefined, columns, DEFAULT_SORT);
  const fields = usePinFields();
  const list = usePins(query, formatSortParam(sort) ?? undefined);
  const remove = useDeletePin();
  const [confirmMany, setConfirmMany] = useState<PinView[] | null>(null);
  const filterErrors =
    isApiError(list.error) && list.error.code === 'invalid_filter' ? list.error.fieldErrors : [];

  const deleteMany = async (views: PinView[]) => {
    setConfirmMany(null);
    const errors: unknown[] = [];
    for (const v of views) {
      try {
        await remove.remove(v);
      } catch (err) {
        errors.push(err);
      }
    }
    if (errors.length) void list.refetch();
    const unknown = errors.filter(outcomeUnknown).length;
    const refused = errors.length - unknown;
    const pins = (n: number) => `${n} pin${n > 1 ? 's' : ''}`;
    toast.show({
      title: unknown
        ? `${pins(unknown)}: outcome unknown`
        : refused
          ? `${pins(refused)} could not be deleted`
          : 'Pins deleted',
      description: unknown
        ? `No answer says whether they were deleted: read the list again before trying again.${
            refused ? ` ${refused} more could not be deleted.` : ''
          }`
        : refused
          ? 'They changed or were deleted meanwhile; the list was reloaded.'
          : undefined,
      tone: errors.length ? 'warning' : 'success',
    });
  };

  return (
    <Page>
      <PageHeader
        title="My pins"
        description="Sessions and actors you asked to be told about. Pins are personal and always expire."
        breadcrumbs={[{ label: 'Live feed', to: withGlobalParams(paths.live, location.search) }]}
        actions={
          <Button
            variant="primary"
            icon={<BellPlus size={14} aria-hidden="true" />}
            onClick={() => setParams({ new: 'session', pin: null }, false)}
          >
            New pin
          </Button>
        }
      />
      <div className={styles.controls}>
        <QueryBar
          value={query}
          onSubmit={setQuery}
          fields={fields.fields}
          label="Pin query"
          placeholder="e.g. target:actor expires_at:>2026-12-01"
          busy={list.isFetching}
        />
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
      </div>
      {list.isError && list.rows.length === 0 && filterErrors.length === 0 ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Pins"
            rows={list.rows}
            columns={columns}
            rowKey={(v) => v.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            selectable
            loading={list.isPending}
            onRowActivate={(v) => setParams({ pin: v.id, new: null }, false)}
            height={420}
            exportName="pins"
            countSuffix={
              list.total !== null && list.total > list.rows.length
                ? ` of ${formatInt(list.total)}`
                : null
            }
            selectionActions={(rows) => (
              <Button
                size="sm"
                variant="danger"
                icon={<Trash2 size={14} aria-hidden="true" />}
                onClick={() => setConfirmMany(rows)}
              >
                Delete
              </Button>
            )}
            emptyState={
              <EmptyState
                title={query ? 'No pin matches' : 'No pin yet'}
                description="Pin a session or an actor from the live feed, a session or here."
              />
            }
          />
          {list.hasNextPage && (
            <div style={{ display: 'flex', justifyContent: 'center' }}>
              <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                Load more pins
              </Button>
            </div>
          )}
        </>
      )}
      {(creating === 'session' || creating === 'actor') && (
        <CreatePinDialog
          initialTarget={creating}
          initialId={prefill}
          now={now}
          onClose={() => setParams({ new: null, target: null })}
        />
      )}
      {editing && (
        <EditPinDialog
          key={editing}
          id={editing}
          now={now}
          onClose={() => setParams({ pin: null })}
        />
      )}
      {confirmMany && (
        <Dialog
          open
          onClose={() => setConfirmMany(null)}
          title={`Delete ${confirmMany.length} pin${confirmMany.length > 1 ? 's' : ''}?`}
          description="You will no longer be told about new activity of these targets."
          size="sm"
          footer={
            <>
              <Button variant="ghost" onClick={() => setConfirmMany(null)}>
                Cancel
              </Button>
              <Button variant="danger" onClick={() => void deleteMany(confirmMany)}>
                Delete pins
              </Button>
            </>
          }
        />
      )}
    </Page>
  );
}
