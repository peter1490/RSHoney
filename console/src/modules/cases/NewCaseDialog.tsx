import { useState } from 'react';
import type { NewCase, Severity } from '@/api/schemas';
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
  failureTitle,
} from '@/components';
import { SEVERITIES, SEVERITY_LABEL } from '@/domain/vocab';
import { useAddCaseItem, useCreateCase } from './data';
import { ITEM_KIND_LABEL } from './ui';
import styles from './cases.module.css';
import { type AttachTarget } from '@/app/paths';
import { fieldErrorsOf, outcomeUnknown } from '@/api';

const NO_SEVERITY = '';

/** Splits a comma or space separated tag list. */
export function parseTags(raw: string): string[] {
  return [...new Set(raw.split(/[\s,]+/).filter(Boolean))];
}

/**
 * Opens a case (`createCase`) and, when the page was opened with an item (`attach` in the URL),
 * attaches it (`addCaseItem`). Field errors of the API are shown next to their field.
 */
export function NewCaseDialog({
  attach,
  onClose,
  onCreated,
}: {
  attach: AttachTarget | null;
  onClose: () => void;
  onCreated: (caseId: string) => void;
}) {
  const create = useCreateCase();
  const addItem = useAddCaseItem();
  const toast = useToast();
  const [title, setTitle] = useState(attach ? `${ITEM_KIND_LABEL[attach.kind]} ${attach.ref}` : '');
  const [severity, setSeverity] = useState<Severity | ''>(NO_SEVERITY);
  const [assignee, setAssignee] = useState('');
  const [tags, setTags] = useState('');
  const [description, setDescription] = useState('');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const busy = create.isPending || addItem.isPending;

  const submit = async () => {
    setError(null);
    const body: NewCase = {
      title: title.trim(),
      severity: severity || null,
      assignee: assignee.trim() || null,
      tags: parseTags(tags),
      description: description.trim() || null,
    };
    let caseId: string;
    try {
      caseId = (await create.create(body)).body.id;
    } catch (err) {
      setError(err);
      return;
    }
    if (attach) {
      try {
        await addItem.add(caseId, { kind: attach.kind, ref_id: attach.ref });
      } catch (err) {
        const what = ITEM_KIND_LABEL[attach.kind].toLowerCase();
        const unsure = `The case was opened. Attaching the ${what}: outcome unknown`;
        toast.show({
          title: failureTitle(err, `The case was opened, but the ${what} was not attached`, unsure),
          description: describeError(err),
          // An unknown outcome stays on screen until it is closed.
          tone: outcomeUnknown(err) ? 'danger' : 'warning',
        });
      }
    }
    toast.show({ title: 'Case opened', tone: 'success' });
    onCreated(caseId);
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Open a case"
      description={
        attach
          ? `The ${ITEM_KIND_LABEL[attach.kind].toLowerCase()} from the link is attached once the case exists.`
          : 'Attach alerts, sessions, artifacts and notes once it exists.'
      }
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={title.trim() === ''}
            onClick={() => void submit()}
          >
            Open case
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
        {attach && (
          <Banner>
            <span>
              Attaches {ITEM_KIND_LABEL[attach.kind].toLowerCase()}{' '}
              <span className="mono">{attach.ref}</span>
            </span>
          </Banner>
        )}
        <Field label="Title" error={errors.title}>
          <TextInput value={title} onChange={(e) => setTitle(e.target.value)} maxLength={300} />
        </Field>
        <div className={styles.row}>
          <Field label="Severity" error={errors.severity}>
            <Select<Severity | ''>
              value={severity}
              onChange={setSeverity}
              options={[
                { value: NO_SEVERITY, label: 'Not set' },
                ...SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] })),
              ]}
            />
          </Field>
          <Field label="Assignee" hint="user:<subject> or team:<name>" error={errors.assignee}>
            <TextInput
              value={assignee}
              onChange={(e) => setAssignee(e.target.value)}
              placeholder="team:network"
              mono
            />
          </Field>
        </div>
        <Field label="Tags" hint="Separated by spaces or commas" error={errors.tags}>
          <TextInput value={tags} onChange={(e) => setTags(e.target.value)} mono />
        </Field>
        <Field label="Description" error={errors.description}>
          <Textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={4} />
        </Field>
      </form>
    </Dialog>
  );
}
