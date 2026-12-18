import { Combine, GitFork, Link2, NotebookPen, PenLine } from 'lucide-react';
import { useState } from 'react';
import type { ActorDetail, PinMode } from '@/api/schemas';
import { usePermission } from '@/auth';
import {
  Button,
  Checkbox,
  Field,
  ReasonDialog,
  Select,
  Textarea,
  TextInput,
  useOperation,
} from '@/components';
import { formatInt } from '@/lib/format';
import { useMergeActors, usePinActorSources, useSplitActor, useUpdateActor } from './data';
import styles from './actors.module.css';

export type ActorDialog = 'name' | 'note' | 'merge' | 'split' | 'pin';

const ACTOR_ID = /^act_[0-9a-hjkmnp-tv-z]{26}$/;

/** Actor identifiers typed or pasted by the analyst (one per line, comma or space separated). */
export function parseActorIds(text: string): { ids: string[]; invalid: string[] } {
  const parts = text
    .split(/[\s,]+/)
    .map((p) => p.trim())
    .filter(Boolean);
  const ids = [...new Set(parts.filter((p) => ACTOR_ID.test(p)))];
  return { ids, invalid: parts.filter((p) => !ACTOR_ID.test(p)) };
}

/** Why the actor cannot be changed, or '' when it can (beside the permission). */
export function lockedReason(actor: ActorDetail): string {
  if (actor.status === 'merged')
    return `Merged into ${actor.merged_into ?? 'another actor'}: change the survivor instead`;
  if (actor.status !== 'live') return `This actor is ${actor.status}; only live actors change`;
  return '';
}

/**
 * Analyst operations on an actor (docs/05 §2.4): name, annotate, merge, split and pin sources.
 * Each is sent once with the actor's entity tag and a reason; merge and split ask for
 * confirmation. Merge, split and pins may be queued for the clustering engine (202 with a
 * `ClusterOperation`): the page then follows the request rather than claim it done. Buttons the
 * caller cannot use are disabled with the reason.
 */
export function ActorActions({
  actor,
  open,
  onOpen,
  preselected,
  onStale,
  onQueued,
}: {
  actor: ActorDetail;
  open: ActorDialog | null;
  onOpen: (dialog: ActorDialog | null) => void;
  /** Sources picked in the sources table, for a split. */
  preselected: readonly string[];
  onStale: () => void;
  /** A merge, split or pin the API queued for the clustering engine (202): follow it. */
  onQueued: (requestId: string) => void;
}) {
  const perm = usePermission('intel.write');
  const locked = lockedReason(actor);
  const disabledReason = !perm.allowed ? perm.reason : locked;
  const buttons: { id: ActorDialog; label: string; icon: React.ReactNode; danger?: boolean }[] = [
    { id: 'name', label: 'Name', icon: <PenLine size={14} aria-hidden="true" /> },
    { id: 'note', label: 'Annotate', icon: <NotebookPen size={14} aria-hidden="true" /> },
    { id: 'merge', label: 'Merge actors', icon: <Combine size={14} aria-hidden="true" /> },
    { id: 'split', label: 'Split sources', icon: <GitFork size={14} aria-hidden="true" /> },
    { id: 'pin', label: 'Pin sources', icon: <Link2 size={14} aria-hidden="true" /> },
  ];
  const splitImpossible = actor.sources.length < 2 ? 'A split needs at least two sources' : '';
  return (
    <>
      {buttons.map((b) => {
        const reason = disabledReason || (b.id === 'split' ? splitImpossible : '');
        return (
          <Button
            key={b.id}
            size="sm"
            icon={b.icon}
            disabled={!!reason}
            title={reason || undefined}
            onClick={() => onOpen(b.id)}
          >
            {b.label}
          </Button>
        );
      })}
      {open === 'name' && (
        <NameDialog actor={actor} onClose={() => onOpen(null)} onStale={onStale} />
      )}
      {open === 'note' && (
        <NoteDialog actor={actor} onClose={() => onOpen(null)} onStale={onStale} />
      )}
      {open === 'merge' && (
        <MergeDialog
          actor={actor}
          onClose={() => onOpen(null)}
          onStale={onStale}
          onQueued={onQueued}
        />
      )}
      {open === 'split' && (
        <SplitDialog
          actor={actor}
          preselected={preselected}
          onClose={() => onOpen(null)}
          onStale={onStale}
          onQueued={onQueued}
        />
      )}
      {open === 'pin' && (
        <PinDialog
          actor={actor}
          onClose={() => onOpen(null)}
          onStale={onStale}
          onQueued={onQueued}
        />
      )}
    </>
  );
}

interface DialogProps {
  actor: ActorDetail;
  onClose: () => void;
  onStale: () => void;
}

interface QueuedProps {
  /** The API queued the operation for the clustering engine (202 with the request). */
  onQueued: (requestId: string) => void;
}

const QUEUED = {
  title: 'Queued for the clustering engine',
  description: 'The engine applies it in the workers; the operations tab follows the request.',
};

/** Sends an operation; a 202 hands the queued request to `onQueued` instead of claiming it done. */
async function queuedOr<R extends { status: number; body: unknown }>(
  send: () => Promise<R>,
  onQueued: (requestId: string) => void,
): Promise<R> {
  const res = await send();
  if (res.status === 202) {
    const id = (res.body as { id?: unknown }).id;
    if (typeof id === 'string') onQueued(id);
  }
  return res;
}

function NameDialog({ actor, onClose, onStale }: DialogProps) {
  const update = useUpdateActor();
  const op = useOperation(onStale);
  const [name, setName] = useState(actor.name ?? '');
  const trimmed = name.trim();
  const nameError = op.fieldErrors.find((e) => e.field === 'name')?.message;
  return (
    <ReasonDialog
      title="Name this actor"
      description="The name shows wherever the actor appears. Leave it empty to clear the name."
      confirm={trimmed ? 'Save name' : 'Clear name'}
      ready={trimmed.length <= 200 && trimmed !== (actor.name ?? '')}
      busy={op.busy}
      error={op.error}
      fieldErrors={op.fieldErrors}
      onClose={onClose}
      onConfirm={(reason) =>
        void op
          .run(() => update.run(actor, { name: trimmed || null, reason }), {
            title: trimmed ? 'Actor named' : 'Name cleared',
            description: trimmed ? `Now “${trimmed}”.` : undefined,
          })
          .then((ok) => ok && onClose())
      }
    >
      <Field label="Name" hint="1–200 characters" error={nameError}>
        <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
      </Field>
    </ReasonDialog>
  );
}

function NoteDialog({ actor, onClose, onStale }: DialogProps) {
  const update = useUpdateActor();
  const op = useOperation(onStale);
  const [note, setNote] = useState('');
  const noteError = op.fieldErrors.find((e) => e.field === 'note')?.message;
  return (
    <ReasonDialog
      title="Annotate this actor"
      description="Notes are kept with the actor, oldest first. Undoing the operation removes the note."
      confirm="Add note"
      ready={note.trim().length > 0 && note.length <= 4000}
      busy={op.busy}
      error={op.error}
      fieldErrors={op.fieldErrors}
      onClose={onClose}
      onConfirm={(reason) =>
        void op
          .run(() => update.run(actor, { note, reason }), { title: 'Note added' })
          .then((ok) => ok && onClose())
      }
    >
      <Field label="Note" hint="1–4000 characters" error={noteError}>
        <Textarea
          value={note}
          onChange={(e) => setNote(e.target.value)}
          rows={5}
          maxLength={4000}
        />
      </Field>
    </ReasonDialog>
  );
}

function MergeDialog({ actor, onClose, onStale, onQueued }: DialogProps & QueuedProps) {
  const merge = useMergeActors();
  const op = useOperation(onStale);
  const [text, setText] = useState('');
  const { ids, invalid } = parseActorIds(text);
  const self = ids.includes(actor.id);
  const inputError =
    op.fieldErrors.find((e) => e.field === 'actors')?.message ??
    (invalid.length
      ? `Not actor identifiers: ${invalid.slice(0, 3).join(', ')}`
      : self
        ? 'An actor cannot absorb itself'
        : ids.length > 50
          ? 'At most 50 actors at once'
          : undefined);
  return (
    <ReasonDialog
      title="Merge actors into this one?"
      description={`The actors listed are absorbed into ${actor.name ?? actor.id}: their sources move here and they become “merged”. This actor keeps its identifier. Undo restores them.`}
      confirm={ids.length > 1 ? `Merge ${ids.length} actors` : 'Merge actor'}
      danger
      ready={ids.length > 0 && ids.length <= 50 && invalid.length === 0 && !self}
      busy={op.busy}
      error={op.error}
      fieldErrors={op.fieldErrors}
      onClose={onClose}
      onConfirm={(reason) =>
        void op
          .run(
            () => queuedOr(() => merge.run(actor, { actors: ids, reason }), onQueued),
            (res) =>
              res.status === 202
                ? QUEUED
                : {
                    title: 'Actors merged',
                    description: `${formatInt(ids.length)} absorbed into ${actor.name ?? actor.id}.`,
                  },
          )
          .then((ok) => ok && onClose())
      }
    >
      <Field
        label="Actors to absorb"
        hint="Actor identifiers (act_…), one per line"
        error={inputError}
      >
        <Textarea value={text} onChange={(e) => setText(e.target.value)} rows={3} mono />
      </Field>
    </ReasonDialog>
  );
}

function SplitDialog({
  actor,
  preselected,
  onClose,
  onStale,
  onQueued,
}: DialogProps & QueuedProps & { preselected: readonly string[] }) {
  const split = useSplitActor();
  const op = useOperation(onStale);
  const all = actor.sources.map((s) => s.source);
  const [picked, setPicked] = useState<Set<string>>(
    () => new Set(preselected.filter((p) => all.includes(p))),
  );
  const [name, setName] = useState('');
  const proper = picked.size > 0 && picked.size < all.length;
  const toggle = (s: string, on: boolean) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (on) next.add(s);
      else next.delete(s);
      return next;
    });
  return (
    <ReasonDialog
      title="Split sources out of this actor?"
      description="The sources you pick move to a new actor (its lineage records the split). Pick some of the sources, not all. Undo moves them back."
      confirm={`Split ${picked.size} ${picked.size === 1 ? 'source' : 'sources'}`}
      danger
      ready={proper && name.trim().length <= 200}
      busy={op.busy}
      error={op.error}
      fieldErrors={op.fieldErrors}
      onClose={onClose}
      onConfirm={(reason) =>
        void op
          .run(
            () =>
              queuedOr(
                () =>
                  split.run(actor, {
                    sources: [...picked],
                    reason,
                    ...(name.trim() ? { name: name.trim() } : {}),
                  }),
                onQueued,
              ),
            (res) =>
              res.status === 202
                ? QUEUED
                : { title: 'Sources split', description: `${picked.size} moved to a new actor.` },
          )
          .then((ok) => ok && onClose())
      }
    >
      <fieldset className={styles.form}>
        <legend>
          Sources to move ({picked.size} of {all.length})
        </legend>
        {op.fieldErrors.find((e) => e.field === 'sources') && (
          <p role="alert" className={styles.muted}>
            {op.fieldErrors.find((e) => e.field === 'sources')?.message}
          </p>
        )}
        {all.slice(0, 500).map((s) => (
          <Checkbox
            key={s}
            label={<span className={styles.mono}>{s}</span>}
            checked={picked.has(s)}
            onChange={(e) => toggle(s, e.target.checked)}
          />
        ))}
      </fieldset>
      <Field label="Name of the new actor (optional)" hint="1–200 characters">
        <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
      </Field>
    </ReasonDialog>
  );
}

function PinDialog({ actor, onClose, onStale, onQueued }: DialogProps & QueuedProps) {
  const pin = usePinActorSources();
  const op = useOperation(onStale);
  const sources = actor.sources.map((s) => s.source);
  const [a, setA] = useState(sources[0] ?? '');
  const [b, setB] = useState('');
  const [mode, setMode] = useState<PinMode>('together');
  const bTrim = b.trim();
  return (
    <ReasonDialog
      title="Pin two sources"
      description="“Together” keeps two sources in the same actor (the other source moves here); “apart” keeps them in different actors, and later merges or splits that break it are refused."
      confirm={mode === 'together' ? 'Pin together' : 'Pin apart'}
      ready={!!a && bTrim.length > 0 && bTrim !== a}
      busy={op.busy}
      error={op.error}
      fieldErrors={op.fieldErrors}
      onClose={onClose}
      onConfirm={(reason) =>
        void op
          .run(
            () => queuedOr(() => pin.run(actor, { a, b: bTrim, mode, reason }), onQueued),
            (res) =>
              res.status === 202
                ? QUEUED
                : {
                    title: mode === 'together' ? 'Sources pinned together' : 'Sources pinned apart',
                  },
          )
          .then((ok) => ok && onClose())
      }
    >
      <Field
        label="Source of this actor"
        error={op.fieldErrors.find((e) => e.field === 'a')?.message}
      >
        <Select value={a} onChange={setA} options={sources.map((s) => ({ value: s, label: s }))} />
      </Field>
      <Field
        label="Other source"
        hint="A source identifier, as the actor pages list them"
        error={op.fieldErrors.find((e) => e.field === 'b')?.message}
      >
        <TextInput value={b} onChange={(e) => setB(e.target.value)} mono />
      </Field>
      <Field label="Direction">
        <Select<PinMode>
          value={mode}
          onChange={setMode}
          options={[
            { value: 'together', label: 'Together (same actor)' },
            { value: 'apart', label: 'Apart (different actors)' },
          ]}
        />
      </Field>
    </ReasonDialog>
  );
}
