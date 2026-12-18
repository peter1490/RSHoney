import { useState } from 'react';
import type { CaseStatus, CaseView, Severity, UpdateCase } from '@/api/schemas';
import { fieldErrorsOf, isApiError } from '@/api';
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
import { SEVERITIES, SEVERITY_LABEL } from '@/domain/vocab';
import { CASE_STATUSES } from '../catalog';
import { useUpdateCase } from '../data';
import { parseTags } from '../NewCaseDialog';
import { STATUS_LABEL } from '../ui';
import styles from '../cases.module.css';

/** The fields that differ from the case as read (the API rejects a change that changes nothing). */
export function changesOf(
  c: CaseView,
  form: {
    status: CaseStatus;
    resolution: string;
    severity: Severity | '';
    assignee: string;
    title: string;
    tags: string;
    description: string;
  },
): UpdateCase {
  const body: UpdateCase = {};
  if (form.status !== c.status) body.status = form.status;
  if (form.status === 'closed' && form.resolution.trim() !== (c.resolution ?? ''))
    body.resolution = form.resolution.trim();
  if (form.severity && form.severity !== c.severity) body.severity = form.severity;
  const assignee = form.assignee.trim() || null;
  if (assignee !== (c.assignee ?? null)) body.assignee = assignee;
  if (form.title.trim() !== c.title) body.title = form.title.trim();
  const tags = parseTags(form.tags);
  if (tags.join(',') !== (c.tags ?? []).join(',')) body.tags = tags;
  if (form.description.trim() !== (c.description ?? '')) body.description = form.description.trim();
  return body;
}

/**
 * Changes the state, assignee, severity, title, tags or description of a case with `updateCase`,
 * sending the entity tag read (`If-Match`). A 412 reloads the case and keeps the form so the
 * analyst can check the new version and send again.
 */
export function EditCaseDialog({
  current,
  onClose,
  onReload,
}: {
  current: CaseView;
  onClose: () => void;
  onReload: () => void;
}) {
  const update = useUpdateCase();
  const toast = useToast();
  const [status, setStatus] = useState<CaseStatus>(current.status);
  const [resolution, setResolution] = useState(current.resolution ?? '');
  const [severity, setSeverity] = useState<Severity | ''>(current.severity ?? '');
  const [assignee, setAssignee] = useState(current.assignee ?? '');
  const [title, setTitle] = useState(current.title);
  const [tags, setTags] = useState((current.tags ?? []).join(' '));
  const [description, setDescription] = useState(current.description ?? '');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const stale = isApiError(error) && error.isPreconditionFailed;
  const body = changesOf(current, {
    status,
    resolution,
    severity,
    assignee,
    title,
    tags,
    description,
  });
  const nothing = Object.keys(body).length === 0;
  const closing = status === 'closed' && current.status !== 'closed';

  const submit = async () => {
    setError(null);
    try {
      await update.update(current, body);
      toast.show({ title: 'Case updated', tone: 'success' });
      onClose();
    } catch (err) {
      setError(err);
      if (isApiError(err) && err.isPreconditionFailed) onReload();
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Change the case"
      description="Every change is recorded in the case timeline."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={update.isPending}
            disabled={nothing || (closing && resolution.trim() === '')}
            onClick={() => void submit()}
          >
            Save changes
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
        {stale && (
          <Banner tone="warning" label="Changed by someone else">
            <span>
              Someone changed this case after you opened it. It was reloaded: check the new version
              in the page, then save again.
            </span>
          </Banner>
        )}
        {error !== null && !stale && Object.keys(errors).length === 0 && (
          <Banner tone="danger">{describeError(error)}</Banner>
        )}
        <div className={styles.row}>
          <Field label="State" error={errors.status}>
            <Select<CaseStatus>
              value={status}
              onChange={setStatus}
              options={CASE_STATUSES.map((s) => ({ value: s, label: STATUS_LABEL[s] }))}
            />
          </Field>
          <Field label="Severity" error={errors.severity}>
            <Select<Severity | ''>
              value={severity}
              onChange={setSeverity}
              options={[
                { value: '', label: 'Not set', disabled: current.severity != null },
                ...SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] })),
              ]}
            />
          </Field>
          <Field
            label="Assignee"
            hint="user:<subject> or team:<name>; empty unassigns"
            error={errors.assignee}
          >
            <TextInput value={assignee} onChange={(e) => setAssignee(e.target.value)} mono />
          </Field>
        </div>
        {status === 'closed' && (
          <Field
            label="Resolution"
            hint={closing ? 'Required to close the case' : undefined}
            error={errors.resolution}
          >
            <Textarea
              value={resolution}
              onChange={(e) => setResolution(e.target.value)}
              rows={3}
              maxLength={2000}
            />
          </Field>
        )}
        <Field label="Title" error={errors.title}>
          <TextInput value={title} onChange={(e) => setTitle(e.target.value)} maxLength={300} />
        </Field>
        <Field label="Tags" hint="Separated by spaces or commas" error={errors.tags}>
          <TextInput value={tags} onChange={(e) => setTags(e.target.value)} mono />
        </Field>
        <Field label="Description" error={errors.description}>
          <Textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={4} />
        </Field>
        {errors.body && <p className={styles.errors}>{errors.body}</p>}
      </form>
    </Dialog>
  );
}
