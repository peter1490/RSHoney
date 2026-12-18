import { useState } from 'react';
import { fieldErrorsOf, isApiError } from '@/api';
import type { CaseItem, CaseView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  Card,
  describeError,
  EmptyState,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useAddCaseItem } from '../data';
import { ITEM_KIND_LABEL, ItemRef } from '../ui';
import styles from '../cases.module.css';
import { ATTACHABLE_KINDS, type AttachableKind } from '@/app/paths';

const REF_HINT: Record<AttachableKind, string> = {
  alert: 'alr_…',
  session: 'ses_…',
  artifact: 'art_… or a SHA-256',
  token_trip: 'trp_…',
};

/** Why items cannot be added now, or null. */
export function addBlocked(c: CaseView, allowed: boolean, reason: string): string | null {
  if (!allowed) return reason;
  if (c.status === 'closed') return 'The case is closed; reopen it first';
  return null;
}

function AddItemForm({ c, blocked }: { c: CaseView; blocked: string | null }) {
  const add = useAddCaseItem();
  const toast = useToast();
  const [kind, setKind] = useState<AttachableKind>('session');
  const [ref, setRef] = useState('');
  const [comment, setComment] = useState('');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const submit = async () => {
    setError(null);
    try {
      await add.add(c.id, { kind, ref_id: ref.trim(), text: comment.trim() || null });
      setRef('');
      setComment('');
      toast.show({ title: `${ITEM_KIND_LABEL[kind]} attached`, tone: 'success' });
    } catch (err) {
      setError(err);
    }
  };
  return (
    <form
      className={styles.form}
      aria-label="Attach an item"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      {error !== null && Object.keys(errors).length === 0 && (
        <Banner tone={isApiError(error) && error.code === 'already_exists' ? 'warning' : 'danger'}>
          {describeError(error)}
        </Banner>
      )}
      <div className={styles.row}>
        <Field label="Kind">
          <Select<AttachableKind>
            value={kind}
            onChange={setKind}
            disabled={blocked !== null}
            options={ATTACHABLE_KINDS.map((k) => ({ value: k, label: ITEM_KIND_LABEL[k] }))}
          />
        </Field>
        <Field label="Identifier" hint={REF_HINT[kind]} error={errors.ref_id}>
          <TextInput
            value={ref}
            onChange={(e) => setRef(e.target.value)}
            disabled={blocked !== null}
            maxLength={128}
            mono
          />
        </Field>
      </div>
      <Field label="Comment (optional)" error={errors.text}>
        <TextInput
          value={comment}
          onChange={(e) => setComment(e.target.value)}
          disabled={blocked !== null}
          maxLength={2000}
        />
      </Field>
      <div className={styles.actions}>
        <Button
          type="submit"
          variant="primary"
          size="sm"
          loading={add.isPending}
          disabled={blocked !== null || ref.trim() === ''}
          title={blocked ?? undefined}
        >
          Attach
        </Button>
      </div>
    </form>
  );
}

function AddNoteForm({ c, blocked }: { c: CaseView; blocked: string | null }) {
  const add = useAddCaseItem();
  const toast = useToast();
  const [text, setText] = useState('');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const submit = async () => {
    setError(null);
    try {
      await add.add(c.id, { kind: 'note', text });
      setText('');
      toast.show({ title: 'Note added', tone: 'success' });
    } catch (err) {
      setError(err);
    }
  };
  return (
    <form
      className={styles.form}
      aria-label="Add a note"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      {error !== null && Object.keys(errors).length === 0 && (
        <Banner tone="danger">{describeError(error)}</Banner>
      )}
      <Field label="Note" error={errors.text}>
        <Textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={3}
          maxLength={20_000}
          disabled={blocked !== null}
        />
      </Field>
      <div className={styles.actions}>
        <Button
          type="submit"
          size="sm"
          loading={add.isPending}
          disabled={blocked !== null || text.trim() === ''}
          title={blocked ?? undefined}
        >
          Add note
        </Button>
      </div>
    </form>
  );
}

/**
 * Items of a case: attached alerts, sessions, artifacts and token trips as links (references are
 * text, never markup), notes as plain text, and forms to attach an item or write a note
 * (`addCaseItem`). Disabled with the reason when the role cannot write cases or the case is closed.
 */
export function ItemsPanel({ c }: { c: CaseView }) {
  const access = useOperationAccess('addCaseItem');
  const blocked = addBlocked(c, access.allowed, access.reason);
  const items = c.items ?? [];
  const objects = items.filter((i) => i.kind !== 'note');
  const notes = items.filter((i) => i.kind === 'note');
  return (
    <div className={styles.panel}>
      <Card title="Attached objects" subtitle={`${objects.length} attached`}>
        {objects.length === 0 ? (
          <EmptyState compact title="Nothing attached yet" />
        ) : (
          <table className={styles.table} aria-label="Attached objects">
            <thead>
              <tr>
                <th scope="col">Kind</th>
                <th scope="col">Object</th>
                <th scope="col">Comment</th>
                <th scope="col">Attached</th>
              </tr>
            </thead>
            <tbody>
              {objects.map((i: CaseItem) => (
                <tr key={i.id}>
                  <td>{ITEM_KIND_LABEL[i.kind]}</td>
                  <td>{i.ref_id ? <ItemRef kind={i.kind} refId={i.ref_id} /> : '—'}</td>
                  <td>{i.text ?? '—'}</td>
                  <td>
                    <span className="num">{formatTimestamp(i.added_at)}</span>
                    <span className={styles.muted}> by {i.added_by}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Attach an alert, session, artifact or token trip">
        <AddItemForm c={c} blocked={blocked} />
      </Card>
      <Card title="Notes" subtitle={`${notes.length} written`}>
        {notes.length > 0 && (
          <ul className={styles.timeline} aria-label="Notes">
            {notes.map((n) => (
              <li key={n.id}>
                <span className={styles.time}>
                  {formatTimestamp(n.added_at)} · {n.added_by}
                </span>
                <p className={styles.note}>{n.text}</p>
              </li>
            ))}
          </ul>
        )}
        <AddNoteForm c={c} blocked={blocked} />
      </Card>
    </div>
  );
}
